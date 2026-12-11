//! Providerless account-wide admission and weekly exhaustion policy (#881 PR-1).
//!
//! Callers supply authorized allowance evidence and a clock. Units are allowance units,
//! never token prices, API list prices, or claimed subscription savings. A cloned ledger
//! shares one atomic in-memory pool across workspaces and host labels. Separate processes
//! and hosts must use the same authoritative ledger through their coordinator; creating a
//! new ledger does not establish another entitlement. Persistence and transport are outside
//! this module. Unobserved external consumption makes positive capacity unknown.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Production account-wide admission route. Unlike AccountAdmissionLedger,
/// this talks to one explicitly provisioned durable coordinator across processes
/// and hosts. Units are operator-authorized allowance bounds for the entire
/// dispatch, never inferred token counts or model prices.
#[derive(Debug, Clone)]
pub struct CoordinatorAccountAdmission {
    client: crate::peer_quota::authority::PeerQuotaClient,
    account_id: u64,
    host_id: u64,
    dispatch_units: u64,
    weekly_exhaustion: Option<WeeklyAllowanceExhausted>,
}

impl CoordinatorAccountAdmission {
    pub(crate) fn compatible_authority(&self, other: &Self) -> bool {
        self.account_id != other.account_id || self.client.same_authority(&other.client)
    }

    pub(crate) fn account_id(&self) -> u64 {
        self.account_id
    }

    pub(crate) fn separately_entitled_from(&self, other: &Self) -> bool {
        self.account_id != other.account_id && self.client.same_authority(&other.client)
    }

    pub fn new(
        client: crate::peer_quota::authority::PeerQuotaClient,
        account_id: u64,
        host_id: u64,
        dispatch_units: u64,
    ) -> Result<Self, crate::peer_quota::PeerQuotaError> {
        if account_id == 0 || host_id == 0 || dispatch_units == 0 {
            return Err(crate::peer_quota::PeerQuotaError::InvalidRequest);
        }
        Ok(Self {
            client,
            account_id,
            host_id,
            dispatch_units,
            weekly_exhaustion: None,
        })
    }

    pub(crate) fn with_weekly_exhaustion(
        mut self,
        observation: Option<WeeklyAllowanceExhausted>,
    ) -> Self {
        self.weekly_exhaustion = observation;
        self
    }

    pub(crate) fn weekly_exhaustion(&self) -> Option<WeeklyAllowanceExhausted> {
        self.weekly_exhaustion
    }

    pub fn reserve(
        &self,
    ) -> Result<CoordinatorAccountReservation, crate::peer_quota::PeerQuotaError> {
        let request = self
            .client
            .reserve(self.account_id, self.host_id, self.dispatch_units)?;
        Ok(CoordinatorAccountReservation {
            client: self.client.clone(),
            request,
            claim_attempted: false,
        })
    }

    pub(crate) fn settle_claim(
        &self,
        request: crate::peer_quota::PeerAdmissionRequest,
    ) -> Result<Option<crate::peer_quota::PeerUsageReceipt>, crate::peer_quota::PeerQuotaError>
    {
        if request.account_id != self.account_id
            || request.host_id != self.host_id
            || request.reserved_units != self.dispatch_units
        {
            return Err(crate::peer_quota::PeerQuotaError::ReservationConflict);
        }
        self.client.settle_claim(request)
    }

    pub(crate) fn cancel_unclaimed(
        &self,
        request: crate::peer_quota::PeerAdmissionRequest,
    ) -> Result<(), crate::peer_quota::PeerQuotaError> {
        self.client.cancel_unclaimed(request)
    }
}

/// A durable reservation, with a one-shot dispatch claim. An uncertain claim
/// must never be retried into another provider invocation. A dropped unclaimed
/// reservation may be refunded; a claimed/uncertain one requires the authority's
/// trusted allowance observer, even if a local process exits or tokens are zero.
#[derive(Debug)]
pub struct CoordinatorAccountReservation {
    client: crate::peer_quota::authority::PeerQuotaClient,
    request: crate::peer_quota::PeerAdmissionRequest,
    claim_attempted: bool,
}

impl CoordinatorAccountReservation {
    pub fn request(&self) -> crate::peer_quota::PeerAdmissionRequest {
        self.request
    }

    pub fn claim(&mut self) -> Result<(), crate::peer_quota::PeerQuotaError> {
        self.claim_inner(None)
    }

    pub(crate) fn claim_inner(
        &mut self,
        attempt: Option<crate::peer_quota::authority::QuotaAttempt>,
    ) -> Result<(), crate::peer_quota::PeerQuotaError> {
        if self.claim_attempted {
            return Err(crate::peer_quota::PeerQuotaError::AlreadyClaimed);
        }
        // Fence locally before I/O. A lost response can mean a committed claim.
        self.claim_attempted = true;
        match attempt {
            Some(attempt) => self.client.claim_attempt(self.request, attempt),
            None => self.client.claim(self.request),
        }
    }
}

impl Drop for CoordinatorAccountReservation {
    fn drop(&mut self) {
        if !self.claim_attempted {
            // Failure deliberately leaves the hold at the authority. Never
            // synthesize a local refund or retry using a per-host allowance.
            let _ = self.client.cancel_unclaimed(self.request);
        }
    }
}

/// Allowance identity deliberately contains no workspace, host, process, or runtime ID.
/// Distinct authentication/billing paths remain isolated; any explicit entitlement linking
/// must resolve to the same canonical key before entering this module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SharedAllowanceKey {
    provider: String,
    account_id: String,
    auth_mode: String,
    billing_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{field} must be a non-empty identifier without surrounding whitespace or control characters"
)]
pub struct InvalidIdentifier {
    pub field: &'static str,
}

fn validate_identifier(value: &str, field: &'static str) -> Result<(), InvalidIdentifier> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(InvalidIdentifier { field });
    }
    Ok(())
}

impl SharedAllowanceKey {
    pub fn new(
        provider: impl Into<String>,
        account_id: impl Into<String>,
        auth_mode: impl Into<String>,
        billing_path: impl Into<String>,
    ) -> Result<Self, InvalidIdentifier> {
        let key = Self {
            provider: provider.into(),
            account_id: account_id.into(),
            auth_mode: auth_mode.into(),
            billing_path: billing_path.into(),
        };
        for (value, field) in [
            (key.provider.as_str(), "provider"),
            (key.account_id.as_str(), "account_id"),
            (key.auth_mode.as_str(), "auth_mode"),
            (key.billing_path.as_str(), "billing_path"),
        ] {
            validate_identifier(value, field)?;
        }
        Ok(key)
    }

    pub fn provider(&self) -> &str {
        &self.provider
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn auth_mode(&self) -> &str {
        &self.auth_mode
    }

    pub fn billing_path(&self) -> &str {
        &self.billing_path
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AllowanceWindow {
    Session,
    Weekly,
}

/// Evidence must cover other processes/hosts and external account usage, not just this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalUsageStatus {
    Covered,
    Uncovered,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedCapacityObservation {
    pub observed_at_secs: u64,
    pub reset_at_secs: Option<u64>,
    pub window: AllowanceWindow,
    pub remaining_units: Option<u64>,
    pub exhausted: bool,
}

impl AuthorizedCapacityObservation {
    fn has_valid_reset(&self) -> bool {
        self.reset_at_secs
            .is_none_or(|reset| reset > self.observed_at_secs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapacityStatus {
    Unknown,
    Stale,
    Exhausted,
    Available { remaining_units: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityEvidence {
    pub observation: Option<AuthorizedCapacityObservation>,
    pub external_usage: ExternalUsageStatus,
}

impl CapacityEvidence {
    pub fn status(&self, now_secs: u64, max_observation_age_secs: u64) -> CapacityStatus {
        let Some(observation) = &self.observation else {
            return CapacityStatus::Unknown;
        };
        if observation.observed_at_secs > now_secs || !observation.has_valid_reset() {
            return CapacityStatus::Unknown;
        }
        let Some(expires_at_secs) = observation
            .observed_at_secs
            .checked_add(max_observation_age_secs)
        else {
            return CapacityStatus::Stale;
        };
        if now_secs > expires_at_secs
            || observation
                .reset_at_secs
                .is_some_and(|reset| reset <= now_secs)
        {
            return CapacityStatus::Stale;
        }
        if observation.exhausted || observation.remaining_units == Some(0) {
            return CapacityStatus::Exhausted;
        }
        if self.external_usage != ExternalUsageStatus::Covered {
            return CapacityStatus::Unknown;
        }
        match observation.remaining_units {
            Some(remaining_units) => CapacityStatus::Available { remaining_units },
            None => CapacityStatus::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionTierRole {
    Strategist,
    Manager,
    Worker,
    Review,
    Retry,
    Rework,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReserveBasis {
    Policy,
    AuthorizedEvidence,
}

/// Supplied explicitly, including an explicit zero if policy requires no reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalAcceptanceReserve {
    pub units: u64,
    pub basis: ReserveBasis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionPolicy {
    pub max_observation_age_secs: u64,
    pub final_acceptance_reserve: FinalAcceptanceReserve,
    /// Explicit policy exception; never inferred from a cheaper runtime or host.
    pub permit_other_roles_to_use_final_reserve: bool,
}

/// Stable identity across runtime relaunches; a new process must reuse this assignment ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssignmentIdentity {
    workspace_id: String,
    assignment_id: String,
}

impl AssignmentIdentity {
    pub fn new(
        workspace_id: impl Into<String>,
        assignment_id: impl Into<String>,
    ) -> Result<Self, InvalidIdentifier> {
        let identity = Self {
            workspace_id: workspace_id.into(),
            assignment_id: assignment_id.into(),
        };
        validate_identifier(&identity.workspace_id, "workspace_id")?;
        validate_identifier(&identity.assignment_id, "assignment_id")?;
        Ok(identity)
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn assignment_id(&self) -> &str {
        &self.assignment_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReservationId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationPurpose {
    Standard,
    /// Only Strategist acceptance work may draw the reserve without a policy exception.
    FinalAcceptance,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationRequest {
    pub assignment: AssignmentIdentity,
    pub key: SharedAllowanceKey,
    pub role: ExecutionTierRole,
    pub purpose: ReservationPurpose,
    pub units: u64,
    pub decision_gates_intact: bool,
    pub now_secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FullCycleCost {
    pub coordinator_units: u64,
    pub execution_units: u64,
    pub review_units: u64,
    pub retry_rework_units: u64,
    /// Additional classification, not an extra charge on top of the role totals.
    pub failed_or_rework_units: u64,
    pub overrun_units: u64,
    pub total_units: u64,
}

impl FullCycleCost {
    fn add(
        &mut self,
        role: ExecutionTierRole,
        actual: u64,
        overrun: u64,
        failed_or_rework: bool,
    ) -> Result<(), AdmissionError> {
        let bucket = match role {
            ExecutionTierRole::Strategist | ExecutionTierRole::Manager => {
                &mut self.coordinator_units
            }
            ExecutionTierRole::Worker => &mut self.execution_units,
            ExecutionTierRole::Review => &mut self.review_units,
            ExecutionTierRole::Retry | ExecutionTierRole::Rework => &mut self.retry_rework_units,
        };
        *bucket = bucket
            .checked_add(actual)
            .ok_or(AdmissionError::ArithmeticOverflow)?;
        self.total_units = self
            .total_units
            .checked_add(actual)
            .ok_or(AdmissionError::ArithmeticOverflow)?;
        self.overrun_units = self
            .overrun_units
            .checked_add(overrun)
            .ok_or(AdmissionError::ArithmeticOverflow)?;
        if failed_or_rework {
            self.failed_or_rework_units = self
                .failed_or_rework_units
                .checked_add(actual)
                .ok_or(AdmissionError::ArithmeticOverflow)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciliation {
    pub reserved_units: u64,
    pub actual_observed_units: u64,
    pub released_units: u64,
    pub overrun_units: u64,
    pub assignment_cost: FullCycleCost,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdmissionError {
    #[error("safety, approval, independent review, and acceptance gates must remain intact")]
    SafetyReviewBypassed,
    #[error("capacity is {status:?} for {window:?}")]
    CapacityUnavailable {
        window: AllowanceWindow,
        status: CapacityStatus,
    },
    #[error("no allowance windows have been registered for this account")]
    UnknownAllowance,
    #[error(
        "insufficient {window:?} capacity: {available_units} available, {required_units} required"
    )]
    InsufficientCapacity {
        window: AllowanceWindow,
        available_units: u64,
        required_units: u64,
    },
    #[error("reservation units must be positive")]
    InvalidUnits,
    #[error("observation does not match the registered window")]
    WindowMismatch,
    #[error("an observation cannot replace newer or conflicting evidence at the same timestamp")]
    ObservationRegression,
    #[error("reservation does not exist or was already reconciled")]
    UnknownReservation,
    #[error("allowance arithmetic overflow")]
    ArithmeticOverflow,
    #[error("admission ledger lock poisoned; reconciliation is required")]
    LedgerPoisoned,
}

#[derive(Debug)]
struct WindowState {
    evidence: CapacityEvidence,
    last_observation: Option<AuthorizedCapacityObservation>,
    /// Missing reset information in a refresh must not erase the known boundary.
    known_reset_at_secs: Option<u64>,
    /// Conservative ceiling: refreshing evidence never replenishes an unreset window.
    ceiling: Option<u64>,
    consumed: u64,
}

impl WindowState {
    fn status(&self, now_secs: u64, max_observation_age_secs: u64) -> CapacityStatus {
        let status = self.evidence.status(now_secs, max_observation_age_secs);
        if matches!(
            status,
            CapacityStatus::Available { .. } | CapacityStatus::Exhausted
        ) && self
            .known_reset_at_secs
            .is_some_and(|reset| reset <= now_secs)
        {
            CapacityStatus::Stale
        } else {
            status
        }
    }
}

#[derive(Debug)]
struct Reservation {
    request: ReservationRequest,
}

#[derive(Debug, Default)]
struct LedgerState {
    windows: BTreeMap<SharedAllowanceKey, BTreeMap<AllowanceWindow, WindowState>>,
    reservations: BTreeMap<ReservationId, Reservation>,
    assignments: BTreeMap<AssignmentIdentity, FullCycleCost>,
    next_reservation_id: u64,
}

/// All clones use the same mutex; a check and its reservation are one atomic operation.
/// Every applicable session/weekly window must be registered, even when evidence is missing.
/// Caller policy must not omit a limiting window. No account/window is created by `reserve`.
#[derive(Debug, Clone)]
pub struct AccountAdmissionLedger {
    policy: AdmissionPolicy,
    state: Arc<Mutex<LedgerState>>,
}

impl AccountAdmissionLedger {
    pub fn new(policy: AdmissionPolicy) -> Self {
        Self {
            policy,
            state: Arc::new(Mutex::new(LedgerState::default())),
        }
    }

    /// Refresh authoritative evidence without minting quota by replaying a snapshot.
    /// Only an observation at/after the previous known reset can replenish the ceiling.
    /// Held reservations survive refresh/reset; reconciliation charges the current window
    /// conservatively when the provider cannot attribute usage on either side of a reset.
    pub fn update_capacity(
        &self,
        key: SharedAllowanceKey,
        window: AllowanceWindow,
        evidence: CapacityEvidence,
    ) -> Result<(), AdmissionError> {
        if evidence
            .observation
            .as_ref()
            .is_some_and(|observation| observation.window != window)
        {
            return Err(AdmissionError::WindowMismatch);
        }
        let observation = evidence
            .observation
            .as_ref()
            .filter(|observation| observation.has_valid_reset());
        let mut state = self
            .state
            .lock()
            .map_err(|_| AdmissionError::LedgerPoisoned)?;
        let windows = state.windows.entry(key).or_default();
        if let Some(existing) = windows.get_mut(&window) {
            if let (Some(previous), Some(next)) =
                (&existing.last_observation, &evidence.observation)
            {
                if next.observed_at_secs < previous.observed_at_secs
                    || (next.observed_at_secs == previous.observed_at_secs && next != previous)
                {
                    return Err(AdmissionError::ObservationRegression);
                }
            }
            // Missing or invalid evidence blocks admission without modifying trusted
            // reset history, ordering, or the ceiling.
            if let Some(next) = observation {
                if existing
                    .known_reset_at_secs
                    .is_some_and(|reset| next.observed_at_secs >= reset)
                {
                    existing.ceiling = observation_ceiling(next);
                    existing.consumed = 0;
                    existing.known_reset_at_secs = None;
                }
                if let Some(remaining) = observation_ceiling(next) {
                    existing.ceiling = Some(match existing.ceiling {
                        Some(ceiling) => ceiling.min(existing.consumed.saturating_add(remaining)),
                        None => remaining,
                    });
                }
                if let Some(reset) = next.reset_at_secs {
                    existing.known_reset_at_secs = Some(reset);
                }
                existing.last_observation = Some(next.clone());
            }
            existing.evidence = evidence;
        } else {
            let ceiling = observation.and_then(observation_ceiling);
            let last_observation = observation.cloned();
            let known_reset_at_secs = observation.and_then(|observation| observation.reset_at_secs);
            windows.insert(
                window,
                WindowState {
                    evidence,
                    last_observation,
                    known_reset_at_secs,
                    ceiling,
                    consumed: 0,
                },
            );
        }
        Ok(())
    }

    pub fn reserve(&self, request: ReservationRequest) -> Result<ReservationId, AdmissionError> {
        if !request.decision_gates_intact {
            return Err(AdmissionError::SafetyReviewBypassed);
        }
        let required = self.required_units(request.role, request.purpose, request.units)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| AdmissionError::LedgerPoisoned)?;
        self.reserve_locked(&mut state, request, required)
    }

    fn reserve_locked(
        &self,
        state: &mut LedgerState,
        request: ReservationRequest,
        required: u64,
    ) -> Result<ReservationId, AdmissionError> {
        let windows = state
            .windows
            .get(&request.key)
            .ok_or(AdmissionError::UnknownAllowance)?;
        let held = state
            .reservations
            .values()
            .filter(|reservation| reservation.request.key == request.key)
            .try_fold(0_u64, |total, reservation| {
                total
                    .checked_add(reservation.request.units)
                    .ok_or(AdmissionError::ArithmeticOverflow)
            })?;
        for (window, allowance) in windows {
            let status = allowance.status(request.now_secs, self.policy.max_observation_age_secs);
            let CapacityStatus::Available { remaining_units } = status else {
                return Err(AdmissionError::CapacityUnavailable {
                    window: *window,
                    status,
                });
            };
            let available = allowance
                .ceiling
                .unwrap_or(0)
                .saturating_sub(allowance.consumed)
                .min(remaining_units)
                .saturating_sub(held);
            if available < required {
                return Err(AdmissionError::InsufficientCapacity {
                    window: *window,
                    available_units: available,
                    required_units: required,
                });
            }
        }
        let next_id = state
            .next_reservation_id
            .checked_add(1)
            .ok_or(AdmissionError::ArithmeticOverflow)?;
        let id = ReservationId(next_id);
        state.reservations.insert(id, Reservation { request });
        state.next_reservation_id = next_id;
        Ok(id)
    }

    /// Reserve a fallback on this ledger for the original assignment. Register the
    /// affected account's current weekly evidence with `update_capacity` first.
    /// Confirmation and the alternative hold share one lock so a concurrent
    /// refresh cannot change the affected window between them.
    pub fn reserve_weekly_fallback(
        &self,
        context: &WeeklyExhaustionContext,
        assignment: &AssignmentIdentity,
        purpose: ReservationPurpose,
        units: u64,
    ) -> Result<(WeeklyExhaustionEvaluation, Option<ReservationId>), AdmissionError> {
        let required = self.required_units(context.affected.role, purpose, units)?;
        let max_age = context
            .max_observation_age_secs
            .min(self.policy.max_observation_age_secs);
        let mut state = self
            .state
            .lock()
            .map_err(|_| AdmissionError::LedgerPoisoned)?;
        let mut status = context
            .trusted_observation
            .status(context.now_secs, max_age);
        let mut known_reset_at_secs = None;
        if let Some(observation) = context
            .trusted_observation
            .observation
            .as_ref()
            .filter(|obs| {
                status == CapacityStatus::Exhausted && obs.window == AllowanceWindow::Weekly
            })
        {
            status = CapacityStatus::Unknown;
            if let Some(window) = state
                .windows
                .get(&context.affected.shared_key)
                .and_then(|windows| windows.get(&AllowanceWindow::Weekly))
            {
                status = window.status(context.now_secs, max_age);
                if window
                    .last_observation
                    .as_ref()
                    .is_some_and(|latest| observation.observed_at_secs < latest.observed_at_secs)
                {
                    status = CapacityStatus::Stale;
                }
                known_reset_at_secs = window.known_reset_at_secs;
            }
        }
        let (mut evaluation, reservation) =
            evaluate_weekly_exhaustion_with(context, status, known_reset_at_secs, |candidate| {
                let status = candidate.trusted_status.status(context.now_secs, max_age);
                let CapacityStatus::Available { remaining_units } = status else {
                    return Ok(None);
                };
                if remaining_units < required {
                    return Ok(None);
                }
                let weekly = state
                    .windows
                    .get(&candidate.shared_key)
                    .and_then(|windows| windows.get(&AllowanceWindow::Weekly));
                if !weekly.is_some_and(|window| {
                    matches!(
                        window.status(context.now_secs, max_age),
                        CapacityStatus::Available { .. }
                    )
                }) {
                    return Ok(None);
                }
                match self.reserve_locked(
                    &mut state,
                    ReservationRequest {
                        assignment: assignment.clone(),
                        key: candidate.shared_key.clone(),
                        role: context.affected.role,
                        purpose,
                        units,
                        decision_gates_intact: context.decision_gates_intact,
                        now_secs: context.now_secs,
                    },
                    required,
                ) {
                    Ok(reservation) => Ok(Some(reservation)),
                    Err(
                        AdmissionError::UnknownAllowance
                        | AdmissionError::CapacityUnavailable { .. }
                        | AdmissionError::InsufficientCapacity { .. },
                    ) => Ok(None),
                    Err(error) => Err(error),
                }
            })?;
        if let (
            Some(warning),
            ExhaustionResolution::FallbackToRoute {
                route_id,
                checkpoint_id,
                ..
            },
        ) = (&mut evaluation.warning, &evaluation.resolution)
        {
            warning.action_summary = match checkpoint_id {
                Some(id) => {
                    format!("Reserved route {route_id} to resume verified checkpoint {id}.")
                }
                None => format!("Reserved route {route_id} before launch."),
            };
        }
        Ok((evaluation, reservation))
    }

    fn required_units(
        &self,
        role: ExecutionTierRole,
        purpose: ReservationPurpose,
        units: u64,
    ) -> Result<u64, AdmissionError> {
        if units == 0 {
            return Err(AdmissionError::InvalidUnits);
        }
        let protected = if (role == ExecutionTierRole::Strategist
            && purpose == ReservationPurpose::FinalAcceptance)
            || self.policy.permit_other_roles_to_use_final_reserve
        {
            0
        } else {
            self.policy.final_acceptance_reserve.units
        };
        units
            .checked_add(protected)
            .ok_or(AdmissionError::ArithmeticOverflow)
    }

    /// Actual units must be observed allowance consumption, not a model/token estimate.
    /// Overruns are charged in full and can block subsequent admission. On any arithmetic
    /// error the held reservation is retained and no partial reconciliation is published.
    pub fn reconcile(
        &self,
        reservation_id: ReservationId,
        actual_observed_units: u64,
        failed_or_rework: bool,
    ) -> Result<Reconciliation, AdmissionError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| AdmissionError::LedgerPoisoned)?;
        let request = &state
            .reservations
            .get(&reservation_id)
            .ok_or(AdmissionError::UnknownReservation)?
            .request;
        let overrun = actual_observed_units.saturating_sub(request.units);
        let mut cost = state
            .assignments
            .get(&request.assignment)
            .cloned()
            .unwrap_or_default();
        cost.add(
            request.role,
            actual_observed_units,
            overrun,
            failed_or_rework,
        )?;
        let windows = state
            .windows
            .get(&request.key)
            .ok_or(AdmissionError::UnknownAllowance)?;
        for allowance in windows.values() {
            allowance
                .consumed
                .checked_add(actual_observed_units)
                .ok_or(AdmissionError::ArithmeticOverflow)?;
        }
        let result = Reconciliation {
            reserved_units: request.units,
            actual_observed_units,
            released_units: request.units.saturating_sub(actual_observed_units),
            overrun_units: overrun,
            assignment_cost: cost.clone(),
        };
        let request = state
            .reservations
            .remove(&reservation_id)
            .ok_or(AdmissionError::UnknownReservation)?
            .request;
        if let Some(windows) = state.windows.get_mut(&request.key) {
            for allowance in windows.values_mut() {
                allowance.consumed += actual_observed_units;
            }
        }
        state.assignments.insert(request.assignment, cost);
        Ok(result)
    }

    pub fn assignment_cost(
        &self,
        assignment: &AssignmentIdentity,
    ) -> Result<FullCycleCost, AdmissionError> {
        let state = self
            .state
            .lock()
            .map_err(|_| AdmissionError::LedgerPoisoned)?;
        Ok(state
            .assignments
            .get(assignment)
            .cloned()
            .unwrap_or_default())
    }
}

fn observation_ceiling(observation: &AuthorizedCapacityObservation) -> Option<u64> {
    if observation.exhausted {
        Some(0)
    } else {
        observation.remaining_units
    }
}

/// Both judgment and independent review capability must meet the affected role's floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleCapabilityFloor {
    pub judgment: u32,
    pub independent_review: u32,
}

impl RoleCapabilityFloor {
    fn meets(self, required: Self) -> bool {
        self.judgment >= required.judgment && self.independent_review >= required.independent_review
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedRoute {
    pub runtime: String,
    pub role: ExecutionTierRole,
    pub role_floor: RoleCapabilityFloor,
    pub shared_key: SharedAllowanceKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlternativeRoute {
    pub route_id: String,
    pub runtime: String,
    pub role: ExecutionTierRole,
    pub role_floor: RoleCapabilityFloor,
    pub role_floor_met: bool,
    pub shared_key: SharedAllowanceKey,
    pub introduces_new_charge: bool,
    pub prior_charge_authorized: bool,
    /// Authorized account-wide evidence for this route's shared key, not a host estimate.
    pub trusted_status: CapacityEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExhaustionStage {
    PreLaunch,
    MidExecution,
}

/// An explicit zero-remaining observation for a provider's weekly window.
/// The producer must bind it to the allowance it actually observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WeeklyAllowanceExhausted {
    pub observed_at_secs: u64,
    pub reset_at_secs: Option<u64>,
}

impl WeeklyAllowanceExhausted {
    pub(crate) fn is_current(self, now_secs: u64, max_age_secs: u64) -> bool {
        self.observed_at_secs > 0
            && now_secs
                .checked_sub(self.observed_at_secs)
                .is_some_and(|age| age <= max_age_secs)
            && self.reset_at_secs.is_none_or(|reset| reset > now_secs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeeklyExhaustionContext {
    pub affected: AffectedRoute,
    /// The caller binds this authorized observation to the affected canonical allowance.
    /// Generic quota or rate-limit errors are insufficient evidence for this field.
    pub trusted_observation: CapacityEvidence,
    /// Verified by the caller for the original assignment and its predetermined next step.
    pub verified_checkpoint_id: Option<String>,
    pub stage: ExhaustionStage,
    pub candidates: Vec<AlternativeRoute>,
    pub decision_gates_intact: bool,
    pub now_secs: u64,
    pub max_observation_age_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeeklyExhaustionWarning {
    pub level: &'static str,
    pub runtime: String,
    pub role: ExecutionTierRole,
    pub reset_at_secs: Option<u64>,
    pub action_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExhaustionResolution {
    /// Unknown/stale evidence is not converted into a confirmed exhaustion event or quota.
    NotConfirmed { status: CapacityStatus },
    FallbackToRoute {
        route_id: String,
        runtime: String,
        checkpoint_id: Option<String>,
    },
    PreserveCheckpoint {
        checkpoint_id: Option<String>,
        reset_at_secs: Option<u64>,
        resume_guidance: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WeeklyExhaustionEvaluation {
    pub warning: Option<WeeklyExhaustionWarning>,
    pub resolution: ExhaustionResolution,
}

/// Find the first eligible proposal in caller policy order. Dispatch requires a reservation
/// on the selected entitlement and a claim where the authority uses a dispatch fence.
pub fn evaluate_weekly_exhaustion(context: &WeeklyExhaustionContext) -> WeeklyExhaustionEvaluation {
    let status = context
        .trusted_observation
        .status(context.now_secs, context.max_observation_age_secs);
    match evaluate_weekly_exhaustion_with(context, status, None, |_| {
        Ok::<_, std::convert::Infallible>(Some(()))
    }) {
        Ok((evaluation, _)) => evaluation,
        Err(impossible) => match impossible {},
    }
}

fn evaluate_weekly_exhaustion_with<R, E>(
    context: &WeeklyExhaustionContext,
    status: CapacityStatus,
    known_reset_at_secs: Option<u64>,
    mut admit: impl FnMut(&AlternativeRoute) -> Result<Option<R>, E>,
) -> Result<(WeeklyExhaustionEvaluation, Option<R>), E> {
    let weekly = context
        .trusted_observation
        .observation
        .as_ref()
        .is_some_and(|observation| observation.window == AllowanceWindow::Weekly);
    if !weekly || status != CapacityStatus::Exhausted {
        return Ok((
            WeeklyExhaustionEvaluation {
                warning: None,
                resolution: ExhaustionResolution::NotConfirmed { status },
            },
            None,
        ));
    }
    let reset_at_secs = known_reset_at_secs.or_else(|| {
        context
            .trusted_observation
            .observation
            .as_ref()
            .and_then(|observation| observation.reset_at_secs)
    });
    let checkpoint = context
        .verified_checkpoint_id
        .as_ref()
        .filter(|id| validate_identifier(id, "checkpoint_id").is_ok())
        .cloned();
    let may_resume = context.stage == ExhaustionStage::PreLaunch || checkpoint.is_some();
    let eligible = context.candidates.iter().filter(|candidate| {
        context.decision_gates_intact
            && may_resume
            && candidate.shared_key != context.affected.shared_key
            && candidate.role == context.affected.role
            && candidate.role_floor_met
            && candidate.role_floor.meets(context.affected.role_floor)
            && (!candidate.introduces_new_charge || candidate.prior_charge_authorized)
            && validate_identifier(&candidate.route_id, "route_id").is_ok()
            && context
                .candidates
                .iter()
                .filter(|route| route.route_id == candidate.route_id)
                .count()
                == 1
            && validate_identifier(&candidate.runtime, "runtime").is_ok()
            && candidate
                .trusted_status
                .observation
                .as_ref()
                .is_some_and(|observation| observation.window == AllowanceWindow::Weekly)
            && matches!(
                candidate
                    .trusted_status
                    .status(context.now_secs, context.max_observation_age_secs),
                CapacityStatus::Available { .. }
            )
    });
    let mut admitted = None;
    for candidate in eligible {
        if let Some(reservation) = admit(candidate)? {
            admitted = Some((candidate, reservation));
            break;
        }
    }
    let (resolution, action_summary, reservation) = if let Some((candidate, reservation)) = admitted
    {
        let action = match &checkpoint {
            Some(id) => format!("Resume verified checkpoint {id} on route {} after admission with safety, review, and acceptance gates intact.", candidate.route_id),
            None => format!("Admit route {} before launch with safety, review, and acceptance gates intact.", candidate.route_id),
        };
        (
            ExhaustionResolution::FallbackToRoute {
                route_id: candidate.route_id.clone(),
                runtime: candidate.runtime.clone(),
                checkpoint_id: checkpoint,
            },
            action,
            Some(reservation),
        )
    } else {
        let reset_guidance = match reset_at_secs {
            Some(reset) => format!(
                "Wait until reset at {reset}, then obtain fresh authorized capacity evidence"
            ),
            None => "Obtain a trusted reset time or fresh authorized capacity evidence".to_owned(),
        };
        let reason = if !context.decision_gates_intact {
            "Restore safety, approval, independent review, and acceptance gates before any admission. "
        } else if !may_resume {
            "No verified checkpoint is available; verify a recoverable checkpoint before resuming. "
        } else {
            "No independently funded route meets all admission requirements. "
        };
        let guidance = format!("{reason}{reset_guidance}, or obtain operator authorization for a separately funded route with verified capacity and equivalent role/review capability. Preserve the checkpoint and all decision gates.");
        (
            ExhaustionResolution::PreserveCheckpoint {
                checkpoint_id: checkpoint,
                reset_at_secs,
                resume_guidance: guidance.clone(),
            },
            guidance,
            None,
        )
    };
    Ok((
        WeeklyExhaustionEvaluation {
            warning: Some(WeeklyExhaustionWarning {
                level: "WARNING",
                runtime: context.affected.runtime.clone(),
                role: context.affected.role,
                reset_at_secs,
                action_summary,
            }),
            resolution,
        },
        reservation,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::thread;

    fn key() -> SharedAllowanceKey {
        SharedAllowanceKey::new("provider", "account", "subscription", "chat").unwrap()
    }

    fn evidence(remaining_units: Option<u64>) -> CapacityEvidence {
        CapacityEvidence {
            observation: Some(AuthorizedCapacityObservation {
                observed_at_secs: 100,
                reset_at_secs: Some(1_000),
                window: AllowanceWindow::Weekly,
                remaining_units,
                exhausted: remaining_units == Some(0),
            }),
            external_usage: ExternalUsageStatus::Covered,
        }
    }

    fn policy(reserve: u64) -> AdmissionPolicy {
        AdmissionPolicy {
            max_observation_age_secs: 20,
            final_acceptance_reserve: FinalAcceptanceReserve {
                units: reserve,
                basis: ReserveBasis::Policy,
            },
            permit_other_roles_to_use_final_reserve: false,
        }
    }

    fn ledger(remaining: u64, reserve: u64) -> AccountAdmissionLedger {
        let ledger = AccountAdmissionLedger::new(policy(reserve));
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, evidence(Some(remaining)))
            .unwrap();
        ledger
    }

    fn request(workspace: &str, role: ExecutionTierRole, units: u64) -> ReservationRequest {
        ReservationRequest {
            assignment: AssignmentIdentity::new(workspace, "stable-assignment").unwrap(),
            key: key(),
            role,
            purpose: ReservationPurpose::Standard,
            units,
            decision_gates_intact: true,
            now_secs: 100,
        }
    }

    fn final_acceptance_request(workspace: &str, units: u64) -> ReservationRequest {
        ReservationRequest {
            purpose: ReservationPurpose::FinalAcceptance,
            ..request(workspace, ExecutionTierRole::Strategist, units)
        }
    }

    fn candidate(route_id: &str) -> AlternativeRoute {
        AlternativeRoute {
            route_id: route_id.to_owned(),
            runtime: "alternative-runtime".to_owned(),
            role: ExecutionTierRole::Manager,
            role_floor: RoleCapabilityFloor {
                judgment: 3,
                independent_review: 2,
            },
            role_floor_met: true,
            shared_key: SharedAllowanceKey::new(
                "provider",
                "separate-account",
                "subscription",
                "chat",
            )
            .unwrap(),
            introduces_new_charge: false,
            prior_charge_authorized: false,
            trusted_status: evidence(Some(50)),
        }
    }

    fn exhaustion(stage: ExhaustionStage) -> WeeklyExhaustionContext {
        WeeklyExhaustionContext {
            affected: AffectedRoute {
                runtime: "affected-runtime".to_owned(),
                role: ExecutionTierRole::Manager,
                role_floor: RoleCapabilityFloor {
                    judgment: 3,
                    independent_review: 2,
                },
                shared_key: key(),
            },
            trusted_observation: evidence(Some(0)),
            verified_checkpoint_id: None,
            stage,
            candidates: vec![candidate("separate-entitlement")],
            decision_gates_intact: true,
            now_secs: 100,
            max_observation_age_secs: 20,
        }
    }

    fn assert_preserved(result: &WeeklyExhaustionEvaluation, checkpoint: Option<&str>) {
        assert_eq!(result.warning.as_ref().unwrap().level, "WARNING");
        let ExhaustionResolution::PreserveCheckpoint {
            checkpoint_id,
            resume_guidance,
            ..
        } = &result.resolution
        else {
            panic!(
                "expected checkpoint preservation, got {:?}",
                result.resolution
            );
        };
        assert_eq!(checkpoint_id.as_deref(), checkpoint);
        assert!(resume_guidance.contains("authorized capacity evidence"));
        assert!(resume_guidance.contains("operator authorization"));
        assert!(resume_guidance.contains("decision gates"));
    }

    #[test]
    fn identifiers_are_validated_and_identity_has_no_host_or_workspace_dimension() {
        for fields in [
            ["", "account", "subscription", "chat"],
            ["provider", " ", "subscription", "chat"],
            ["provider", "account", "", "chat"],
            ["provider", "account", "subscription", "chat\n"],
        ] {
            assert!(SharedAllowanceKey::new(fields[0], fields[1], fields[2], fields[3]).is_err());
        }
        assert!(AssignmentIdentity::new("workspace", "").is_err());
        assert!(AssignmentIdentity::new("\tworkspace", "assignment").is_err());
        assert_eq!(
            (
                key().provider(),
                key().account_id(),
                key().auth_mode(),
                key().billing_path()
            ),
            ("provider", "account", "subscription", "chat")
        );
        let identity = AssignmentIdentity::new("workspace", "assignment").unwrap();
        assert_eq!(
            (identity.workspace_id(), identity.assignment_id()),
            ("workspace", "assignment")
        );
    }

    #[test]
    fn two_workspaces_and_host_handles_contend_on_one_pool() {
        let first_host = ledger(100, 10);
        let second_host = first_host.clone();
        let first = first_host
            .reserve(request("workspace-a", ExecutionTierRole::Worker, 60))
            .unwrap();
        assert!(matches!(
            second_host.reserve(request("workspace-b", ExecutionTierRole::Worker, 31)),
            Err(AdmissionError::InsufficientCapacity {
                available_units: 40,
                required_units: 41,
                ..
            })
        ));
        first_host.reconcile(first, 90, false).unwrap();
        assert!(second_host
            .reserve(request("workspace-b", ExecutionTierRole::Worker, 1))
            .is_err());
        let acceptance = second_host
            .reserve(final_acceptance_request("workspace-b", 10))
            .unwrap();
        second_host.reconcile(acceptance, 10, false).unwrap();
        assert!(first_host
            .reserve(request("workspace-a", ExecutionTierRole::Strategist, 1))
            .is_err());
    }

    #[test]
    fn each_authentication_and_billing_dimension_is_isolated() {
        let ledger = ledger(10, 0);
        let keys = [
            SharedAllowanceKey::new("provider", "account", "api-key", "chat").unwrap(),
            SharedAllowanceKey::new("provider", "account", "subscription", "metered-api").unwrap(),
            SharedAllowanceKey::new("provider", "other-account", "subscription", "chat").unwrap(),
            SharedAllowanceKey::new("other-provider", "account", "subscription", "chat").unwrap(),
        ];
        let id = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 10))
            .unwrap();
        ledger.reconcile(id, 10, false).unwrap();
        for independent_key in keys {
            ledger
                .update_capacity(
                    independent_key.clone(),
                    AllowanceWindow::Weekly,
                    evidence(Some(10)),
                )
                .unwrap();
            let mut separate = request("workspace", ExecutionTierRole::Worker, 10);
            separate.key = independent_key;
            assert!(ledger.reserve(separate).is_ok());
        }
    }

    #[test]
    fn missing_stale_inverted_and_external_usage_never_fabricate_capacity() {
        let missing = CapacityEvidence {
            observation: None,
            external_usage: ExternalUsageStatus::Covered,
        };
        assert_eq!(missing.status(100, 20), CapacityStatus::Unknown);
        assert_eq!(evidence(None).status(100, 20), CapacityStatus::Unknown);
        assert_eq!(evidence(Some(90)).status(121, 20), CapacityStatus::Stale);
        assert_eq!(evidence(Some(90)).status(99, 20), CapacityStatus::Unknown);
        assert_eq!(
            evidence(Some(90)).status(120, 20),
            CapacityStatus::Available {
                remaining_units: 90
            }
        );
        assert_eq!(
            evidence(Some(90)).status(1_000, u64::MAX),
            CapacityStatus::Stale
        );
        for external_usage in [ExternalUsageStatus::Unknown, ExternalUsageStatus::Uncovered] {
            let mut external = evidence(Some(90));
            external.external_usage = external_usage;
            assert_eq!(external.status(100, 20), CapacityStatus::Unknown);
        }
        let mut maximum_time = evidence(Some(1));
        let observation = maximum_time.observation.as_mut().unwrap();
        observation.observed_at_secs = u64::MAX - 1;
        observation.reset_at_secs = None;
        assert_eq!(maximum_time.status(u64::MAX, 2), CapacityStatus::Stale);
        assert_eq!(
            maximum_time.status(u64::MAX, 1),
            CapacityStatus::Available { remaining_units: 1 }
        );
        for (sample, now, expected) in [
            (missing, 100, CapacityStatus::Unknown),
            (evidence(None), 100, CapacityStatus::Unknown),
            (evidence(Some(90)), 121, CapacityStatus::Stale),
            (maximum_time, u64::MAX, CapacityStatus::Stale),
        ] {
            let ledger = AccountAdmissionLedger::new(policy(0));
            ledger
                .update_capacity(key(), AllowanceWindow::Weekly, sample)
                .unwrap();
            let mut attempt = request("workspace", ExecutionTierRole::Worker, 1);
            attempt.now_secs = now;
            assert!(
                matches!(ledger.reserve(attempt), Err(AdmissionError::CapacityUnavailable { status, .. }) if status == expected)
            );
        }
    }

    #[test]
    fn all_registered_windows_limit_admission_and_missing_accounts_fail_closed() {
        let ledger = AccountAdmissionLedger::new(policy(0));
        assert_eq!(
            ledger.reserve(request("workspace", ExecutionTierRole::Worker, 1)),
            Err(AdmissionError::UnknownAllowance)
        );
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, evidence(Some(100)))
            .unwrap();
        assert_eq!(
            ledger.update_capacity(key(), AllowanceWindow::Session, evidence(Some(5))),
            Err(AdmissionError::WindowMismatch)
        );
        let mut session = evidence(Some(5));
        session.observation.as_mut().unwrap().window = AllowanceWindow::Session;
        ledger
            .update_capacity(key(), AllowanceWindow::Session, session)
            .unwrap();
        assert!(matches!(
            ledger.reserve(request("workspace", ExecutionTierRole::Worker, 6)),
            Err(AdmissionError::InsufficientCapacity {
                window: AllowanceWindow::Session,
                ..
            })
        ));
        let id = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 5))
            .unwrap();
        ledger.reconcile(id, 5, false).unwrap();
        assert!(ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 1))
            .is_err());
    }

    #[test]
    fn concurrent_reservations_are_atomic_and_protect_final_acceptance() {
        let ledger = ledger(100, 20);
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|index| {
                let ledger = ledger.clone();
                let barrier = barrier.clone();
                thread::spawn(move || {
                    barrier.wait();
                    ledger.reserve(request(
                        &format!("workspace-{index}"),
                        ExecutionTierRole::Worker,
                        20,
                    ))
                })
            })
            .collect();
        let reservations: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter_map(Result::ok)
            .collect();
        assert_eq!(reservations.len(), 4);
        for id in reservations {
            ledger.reconcile(id, 20, false).unwrap();
        }
        assert!(ledger
            .reserve(request("manager", ExecutionTierRole::Manager, 1))
            .is_err());
        assert!(ledger
            .reserve(final_acceptance_request("final", 20))
            .is_ok());
    }

    #[test]
    fn ordinary_strategist_work_cannot_draw_final_acceptance_reserve() {
        let ledger = ledger(100, 20);
        let work = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 80))
            .unwrap();
        ledger.reconcile(work, 80, false).unwrap();
        assert!(matches!(
            ledger.reserve(request("planning", ExecutionTierRole::Strategist, 20)),
            Err(AdmissionError::InsufficientCapacity {
                available_units: 20,
                required_units: 40,
                ..
            })
        ));
        let mut acceptance = final_acceptance_request("final", 20);
        for role in [
            ExecutionTierRole::Manager,
            ExecutionTierRole::Worker,
            ExecutionTierRole::Review,
            ExecutionTierRole::Retry,
            ExecutionTierRole::Rework,
        ] {
            acceptance.role = role;
            assert!(matches!(
                ledger.reserve(acceptance.clone()),
                Err(AdmissionError::InsufficientCapacity { .. })
            ));
        }
        acceptance.role = ExecutionTierRole::Strategist;
        assert!(ledger.reserve(acceptance).is_ok());
    }

    #[test]
    fn full_cycle_cost_and_retry_rework_survive_runtime_relaunches() {
        let ledger = ledger(200, 20);
        let assignment = request("workspace", ExecutionTierRole::Worker, 1).assignment;
        for (role, reserved, actual, failed) in [
            (ExecutionTierRole::Strategist, 10, 8, false),
            (ExecutionTierRole::Manager, 20, 12, false),
            (ExecutionTierRole::Worker, 30, 25, true),
            (ExecutionTierRole::Review, 10, 7, false),
            (ExecutionTierRole::Retry, 10, 15, true),
            (ExecutionTierRole::Rework, 20, 18, true),
        ] {
            let relaunched_handle = ledger.clone();
            let id = relaunched_handle
                .reserve(request("workspace", role, reserved))
                .unwrap();
            let reconciliation = relaunched_handle.reconcile(id, actual, failed).unwrap();
            assert_eq!(
                reconciliation.released_units,
                reserved.saturating_sub(actual)
            );
            assert_eq!(
                reconciliation.overrun_units,
                actual.saturating_sub(reserved)
            );
            assert_eq!(
                relaunched_handle.reconcile(id, 0, false),
                Err(AdmissionError::UnknownReservation)
            );
        }
        assert_eq!(
            ledger.assignment_cost(&assignment).unwrap(),
            FullCycleCost {
                coordinator_units: 20,
                execution_units: 25,
                review_units: 7,
                retry_rework_units: 33,
                failed_or_rework_units: 58,
                overrun_units: 5,
                total_units: 85,
            }
        );
        assert!(ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 96))
            .is_err());
        assert_eq!(
            ledger
                .assignment_cost(
                    &AssignmentIdentity::new("other-workspace", "stable-assignment").unwrap()
                )
                .unwrap(),
            FullCycleCost::default()
        );
    }

    #[test]
    fn reconciliation_releases_unused_units_and_overruns_block_following_work() {
        let ledger = ledger(100, 10);
        let id = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 90))
            .unwrap();
        assert_eq!(ledger.reconcile(id, 40, false).unwrap().released_units, 50);
        let next = ledger
            .reserve(request("workspace", ExecutionTierRole::Retry, 50))
            .unwrap();
        assert_eq!(ledger.reconcile(next, 65, true).unwrap().overrun_units, 15);
        assert!(ledger
            .reserve(request("workspace", ExecutionTierRole::Strategist, 1))
            .is_err());
    }

    #[test]
    fn refresh_replay_and_evidence_withdrawal_cannot_recredit_consumption() {
        let ledger = ledger(100, 0);
        let id = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 80))
            .unwrap();
        ledger.reconcile(id, 80, false).unwrap();
        ledger
            .update_capacity(
                key(),
                AllowanceWindow::Weekly,
                CapacityEvidence {
                    observation: None,
                    external_usage: ExternalUsageStatus::Covered,
                },
            )
            .unwrap();
        assert!(matches!(
            ledger.reserve(request("workspace", ExecutionTierRole::Worker, 1)),
            Err(AdmissionError::CapacityUnavailable {
                status: CapacityStatus::Unknown,
                ..
            })
        ));
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, evidence(Some(100)))
            .unwrap();
        assert!(ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 21))
            .is_err());
        let mut refresh = evidence(Some(100));
        refresh.observation.as_mut().unwrap().observed_at_secs = 101;
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, refresh)
            .unwrap();
        let mut refreshed_attempt = request("workspace", ExecutionTierRole::Worker, 21);
        refreshed_attempt.now_secs = 101;
        assert!(matches!(
            ledger.reserve(refreshed_attempt),
            Err(AdmissionError::InsufficientCapacity {
                available_units: 20,
                ..
            })
        ));
        assert_eq!(
            ledger.update_capacity(key(), AllowanceWindow::Weekly, evidence(Some(100))),
            Err(AdmissionError::ObservationRegression)
        );
    }

    #[test]
    fn refresh_without_reset_time_retains_known_boundary_and_clears_consumption() {
        let ledger = ledger(100, 0);
        let completed = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 80))
            .unwrap();
        ledger.reconcile(completed, 80, false).unwrap();
        let mut refresh = evidence(Some(100));
        let observation = refresh.observation.as_mut().unwrap();
        observation.observed_at_secs = 101;
        observation.reset_at_secs = None;
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, refresh.clone())
            .unwrap();
        let mut next = request("workspace", ExecutionTierRole::Worker, 21);
        next.now_secs = 101;
        assert!(matches!(
            ledger.reserve(next.clone()),
            Err(AdmissionError::InsufficientCapacity {
                available_units: 20,
                ..
            })
        ));
        refresh.observation.as_mut().unwrap().observed_at_secs = 1_000;
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, refresh.clone())
            .unwrap();
        next.now_secs = 1_000;
        next.units = 100;
        let after_reset = ledger.reserve(next.clone()).unwrap();
        ledger.reconcile(after_reset, 80, false).unwrap();
        // The retained boundary is consumed once; replay must not replenish again.
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, refresh)
            .unwrap();
        next.units = 21;
        assert!(matches!(
            ledger.reserve(next),
            Err(AdmissionError::InsufficientCapacity {
                available_units: 20,
                ..
            })
        ));
    }

    #[test]
    fn omitted_reset_does_not_extend_admission_past_the_known_boundary() {
        let ledger = ledger(100, 0);
        let mut refresh = evidence(Some(100));
        let observation = refresh.observation.as_mut().unwrap();
        observation.observed_at_secs = 999;
        observation.reset_at_secs = None;
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, refresh)
            .unwrap();

        let mut next = request("other-workspace", ExecutionTierRole::Worker, 1);
        next.now_secs = 999;
        assert!(ledger.reserve(next.clone()).is_ok());
        next.now_secs = 1_000;
        assert_eq!(
            ledger.reserve(next),
            Err(AdmissionError::CapacityUnavailable {
                window: AllowanceWindow::Weekly,
                status: CapacityStatus::Stale,
            })
        );
    }

    #[test]
    fn invalid_reset_cannot_replace_valid_capacity_history() {
        let ledger = ledger(100, 0);
        let mut invalid = evidence(Some(0));
        let observation = invalid.observation.as_mut().unwrap();
        observation.observed_at_secs = 101;
        observation.reset_at_secs = Some(101);
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, invalid)
            .unwrap();

        let mut next = request("workspace", ExecutionTierRole::Worker, 100);
        next.now_secs = 101;
        assert_eq!(
            ledger.reserve(next.clone()),
            Err(AdmissionError::CapacityUnavailable {
                window: AllowanceWindow::Weekly,
                status: CapacityStatus::Unknown,
            })
        );
        let mut corrected = evidence(Some(100));
        corrected.observation.as_mut().unwrap().observed_at_secs = 101;
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, corrected)
            .unwrap();
        assert!(ledger.reserve(next).is_ok());
    }

    #[test]
    fn verified_reset_replenishes_capacity_but_keeps_outstanding_reservations() {
        let ledger = ledger(100, 0);
        let completed = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 80))
            .unwrap();
        ledger.reconcile(completed, 80, false).unwrap();
        let pending = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 20))
            .unwrap();
        let mut reset = evidence(Some(100));
        let observation = reset.observation.as_mut().unwrap();
        observation.observed_at_secs = 1_000;
        observation.reset_at_secs = Some(2_000);
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, reset)
            .unwrap();
        let mut next = request("other", ExecutionTierRole::Worker, 81);
        next.now_secs = 1_000;
        assert!(ledger.reserve(next.clone()).is_err());
        ledger.reconcile(pending, 10, false).unwrap();
        next.units = 90;
        assert!(ledger.reserve(next).is_ok());
    }

    #[test]
    fn explicit_reserve_policy_exception_does_not_bypass_decision_gates() {
        let mut explicit_policy = policy(100);
        explicit_policy.permit_other_roles_to_use_final_reserve = true;
        explicit_policy.final_acceptance_reserve.basis = ReserveBasis::AuthorizedEvidence;
        let ledger = AccountAdmissionLedger::new(explicit_policy);
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, evidence(Some(10)))
            .unwrap();
        let mut attempt = request("workspace", ExecutionTierRole::Review, 10);
        attempt.decision_gates_intact = false;
        assert_eq!(
            ledger.reserve(attempt.clone()),
            Err(AdmissionError::SafetyReviewBypassed)
        );
        attempt.decision_gates_intact = true;
        assert!(ledger.reserve(attempt).is_ok());
        assert_eq!(
            ledger.reserve(request("workspace", ExecutionTierRole::Worker, 0)),
            Err(AdmissionError::InvalidUnits)
        );
    }

    #[test]
    fn overflow_is_fail_closed_and_does_not_release_the_reservation() {
        let protected = ledger(10, u64::MAX);
        let ledger = ledger(u64::MAX, 0);
        let first = ledger
            .reserve(request("workspace", ExecutionTierRole::Worker, 1))
            .unwrap();
        let second = ledger
            .reserve(request("workspace", ExecutionTierRole::Retry, 1))
            .unwrap();
        ledger.reconcile(first, u64::MAX, false).unwrap();
        assert_eq!(
            ledger.reconcile(second, 1, true),
            Err(AdmissionError::ArithmeticOverflow)
        );
        assert_eq!(ledger.reconcile(second, 0, true).unwrap().reserved_units, 1);
        assert_eq!(
            protected.reserve(request("workspace", ExecutionTierRole::Worker, 1)),
            Err(AdmissionError::ArithmeticOverflow)
        );
    }

    #[test]
    fn prelaunch_warning_excludes_same_account_even_on_a_fresh_host() {
        let mut context = exhaustion(ExhaustionStage::PreLaunch);
        let mut same_account = candidate("different-host-same-allowance");
        same_account.shared_key = key();
        same_account.runtime = "fresh-runtime".to_owned();
        context.candidates.insert(0, same_account);
        let result = evaluate_weekly_exhaustion(&context);
        assert_eq!(
            result.resolution,
            ExhaustionResolution::FallbackToRoute {
                route_id: "separate-entitlement".to_owned(),
                runtime: "alternative-runtime".to_owned(),
                checkpoint_id: None
            }
        );
        let warning = result.warning.unwrap();
        assert_eq!(
            (
                warning.level,
                warning.runtime.as_str(),
                warning.role,
                warning.reset_at_secs
            ),
            (
                "WARNING",
                "affected-runtime",
                ExecutionTierRole::Manager,
                Some(1_000)
            )
        );
        assert!(warning.action_summary.contains("separate-entitlement"));
        assert!(warning.action_summary.contains("before launch"));
    }

    #[test]
    fn mid_execution_requires_and_resumes_from_verified_checkpoint() {
        let mut context = exhaustion(ExhaustionStage::MidExecution);
        let mut same_account = candidate("same-account-on-another-host");
        same_account.shared_key = key();
        context.candidates.insert(0, same_account);
        assert_preserved(&evaluate_weekly_exhaustion(&context), None);
        context.verified_checkpoint_id = Some("verified-checkpoint".to_owned());
        let result = evaluate_weekly_exhaustion(&context);
        assert_eq!(
            result.resolution,
            ExhaustionResolution::FallbackToRoute {
                route_id: "separate-entitlement".to_owned(),
                runtime: "alternative-runtime".to_owned(),
                checkpoint_id: Some("verified-checkpoint".to_owned())
            }
        );
        let warning = result.warning.unwrap();
        assert_eq!(warning.level, "WARNING");
        assert_eq!(warning.runtime, "affected-runtime");
        assert_eq!(warning.role, ExecutionTierRole::Manager);
        assert_eq!(warning.reset_at_secs, Some(1_000));
        assert!(warning
            .action_summary
            .contains("Resume verified checkpoint verified-checkpoint"));
        context.verified_checkpoint_id = Some(" ".to_owned());
        assert_preserved(&evaluate_weekly_exhaustion(&context), None);
    }

    #[test]
    fn fallback_cannot_resolve_an_ambiguous_route_id_to_the_exhausted_account() {
        let mut context = exhaustion(ExhaustionStage::PreLaunch);
        let mut duplicate = context.candidates[0].clone();
        duplicate.shared_key = context.affected.shared_key.clone();
        context.candidates.push(duplicate);
        assert_preserved(&evaluate_weekly_exhaustion(&context), None);
    }

    #[test]
    fn checkpoint_fallback_reserves_separate_allowance_across_workspaces() {
        let ledger = ledger(100, 5);
        let other_workspace = ledger.clone();
        let original = request("workspace-a", ExecutionTierRole::Manager, 75);
        let strategist = ledger
            .reserve(request("workspace-a", ExecutionTierRole::Strategist, 10))
            .unwrap();
        ledger.reconcile(strategist, 10, false).unwrap();
        let interrupted = ledger.reserve(original.clone()).unwrap();
        ledger.reconcile(interrupted, 75, true).unwrap();

        let mut context = exhaustion(ExhaustionStage::MidExecution);
        context.now_secs = 101;
        context.verified_checkpoint_id = Some("original-checkpoint".to_owned());
        context
            .trusted_observation
            .observation
            .as_mut()
            .unwrap()
            .observed_at_secs = 101;
        ledger
            .update_capacity(
                key(),
                AllowanceWindow::Weekly,
                context.trusted_observation.clone(),
            )
            .unwrap();
        let mut blocked = request("workspace-b", ExecutionTierRole::Worker, 1);
        blocked.now_secs = 101;
        assert_eq!(
            other_workspace.reserve(blocked),
            Err(AdmissionError::CapacityUnavailable {
                window: AllowanceWindow::Weekly,
                status: CapacityStatus::Exhausted,
            })
        );

        let separate = context.candidates[0].shared_key.clone();
        let mut session = evidence(Some(40));
        session.observation.as_mut().unwrap().window = AllowanceWindow::Session;
        ledger
            .update_capacity(separate.clone(), AllowanceWindow::Session, session)
            .unwrap();
        let (blocked, hold) = ledger
            .reserve_weekly_fallback(&context, &original.assignment, original.purpose, 30)
            .unwrap();
        assert_preserved(&blocked, Some("original-checkpoint"));
        assert!(
            hold.is_none(),
            "a session-only ledger cannot reserve weekly fallback"
        );
        ledger
            .update_capacity(
                separate.clone(),
                AllowanceWindow::Weekly,
                evidence(Some(50)),
            )
            .unwrap();
        let competing = other_workspace
            .reserve(ReservationRequest {
                key: separate.clone(),
                ..request("workspace-b", ExecutionTierRole::Worker, 10)
            })
            .unwrap();
        let mut same_entitlement = candidate("new-host");
        same_entitlement.shared_key = key();
        let mut paid = candidate("paid-api");
        paid.shared_key = SharedAllowanceKey::new("provider", "account", "api-key", "api").unwrap();
        paid.introduces_new_charge = true;
        ledger
            .update_capacity(
                paid.shared_key.clone(),
                AllowanceWindow::Weekly,
                evidence(Some(50)),
            )
            .unwrap();
        context.candidates.insert(0, same_entitlement);
        context.candidates.insert(1, paid);

        let (blocked, hold) = ledger
            .reserve_weekly_fallback(&context, &original.assignment, original.purpose, 30)
            .unwrap();
        assert_preserved(&blocked, Some("original-checkpoint"));
        assert!(hold.is_none());

        other_workspace.reconcile(competing, 0, false).unwrap();
        context.candidates[2].trusted_status = evidence(Some(34));
        let (blocked, hold) = ledger
            .reserve_weekly_fallback(&context, &original.assignment, original.purpose, 30)
            .unwrap();
        assert_preserved(&blocked, Some("original-checkpoint"));
        assert!(hold.is_none());
        context.candidates[2].trusted_status = evidence(Some(50));

        let (resumed, reservation) = ledger
            .reserve_weekly_fallback(&context, &original.assignment, original.purpose, 30)
            .unwrap();
        assert_eq!(
            resumed.resolution,
            ExhaustionResolution::FallbackToRoute {
                route_id: "separate-entitlement".to_owned(),
                runtime: "alternative-runtime".to_owned(),
                checkpoint_id: Some("original-checkpoint".to_owned()),
            }
        );
        let warning = resumed.warning.unwrap();
        assert_eq!(warning.reset_at_secs, Some(1_000));
        assert_eq!(
            warning.action_summary,
            "Reserved route separate-entitlement to resume verified checkpoint original-checkpoint."
        );
        assert!(matches!(
            other_workspace.reserve(ReservationRequest {
                key: separate,
                ..request("workspace-b", ExecutionTierRole::Worker, 6)
            }),
            Err(AdmissionError::InsufficientCapacity {
                window: AllowanceWindow::Session,
                available_units: 10,
                required_units: 11,
            })
        ));
        let cost = ledger
            .reconcile(reservation.unwrap(), 25, false)
            .unwrap()
            .assignment_cost;
        assert_eq!(cost.coordinator_units, 110);
        assert_eq!(cost.failed_or_rework_units, 75);
        assert_eq!(cost.total_units, 110);
    }

    #[test]
    fn weekly_fallback_expires_at_the_retained_reset_even_when_evidence_omits_it() {
        let ledger = AccountAdmissionLedger::new(policy(0));
        let mut context = exhaustion(ExhaustionStage::PreLaunch);
        let candidate = &context.candidates[0];
        ledger
            .update_capacity(
                candidate.shared_key.clone(),
                AllowanceWindow::Weekly,
                candidate.trusted_status.clone(),
            )
            .unwrap();
        let assignment = request("workspace", ExecutionTierRole::Manager, 50).assignment;
        let reserve = |context: &WeeklyExhaustionContext| {
            ledger
                .reserve_weekly_fallback(context, &assignment, ReservationPurpose::Standard, 50)
                .unwrap()
        };
        let assert_blocked = |context: &WeeklyExhaustionContext, status| {
            let (evaluation, reservation) = reserve(context);
            assert_eq!(
                evaluation.resolution,
                ExhaustionResolution::NotConfirmed { status }
            );
            assert!(evaluation.warning.is_none());
            assert!(reservation.is_none());
        };

        let mut known = context.trusted_observation.clone();
        known.observation.as_mut().unwrap().reset_at_secs = Some(110);
        let observation = context.trusted_observation.observation.as_mut().unwrap();
        observation.observed_at_secs = 105;
        observation.reset_at_secs = None;
        context.now_secs = 109;
        assert_blocked(&context, CapacityStatus::Unknown);

        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, known)
            .unwrap();
        ledger
            .update_capacity(
                key(),
                AllowanceWindow::Weekly,
                context.trusted_observation.clone(),
            )
            .unwrap();
        let (before_reset, reservation) = reserve(&context);
        assert_eq!(before_reset.warning.unwrap().reset_at_secs, Some(110));
        ledger.reconcile(reservation.unwrap(), 0, false).unwrap();

        for now in [110, 111] {
            context.now_secs = now;
            assert_blocked(&context, CapacityStatus::Stale);
        }

        let mut current = context.trusted_observation.clone();
        current.observation.as_mut().unwrap().observed_at_secs = 111;
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, current.clone())
            .unwrap();
        assert_blocked(&context, CapacityStatus::Stale);
        context.trusted_observation = current;
        let (after_refresh, reservation) = reserve(&context);
        assert!(after_refresh.warning.is_some());
        ledger.reconcile(reservation.unwrap(), 0, false).unwrap();

        context.max_observation_age_secs = 100;
        context.now_secs = 132;
        assert_blocked(&context, CapacityStatus::Stale);

        context.now_secs = 111;
        let mut withdrawn = context.trusted_observation.clone();
        withdrawn.observation = None;
        ledger
            .update_capacity(key(), AllowanceWindow::Weekly, withdrawn)
            .unwrap();
        assert_blocked(&context, CapacityStatus::Unknown);
    }

    #[test]
    fn new_charges_require_prior_authorization_and_separate_billing_is_eligible() {
        let mut context = exhaustion(ExhaustionStage::PreLaunch);
        let alternative = &mut context.candidates[0];
        alternative.shared_key =
            SharedAllowanceKey::new("provider", "account", "api-key", "metered-api").unwrap();
        alternative.introduces_new_charge = true;
        assert_preserved(&evaluate_weekly_exhaustion(&context), None);
        context.candidates[0].prior_charge_authorized = true;
        assert!(matches!(
            evaluate_weekly_exhaustion(&context).resolution,
            ExhaustionResolution::FallbackToRoute { .. }
        ));
    }

    #[test]
    fn no_route_preserves_checkpoint_and_provides_reset_or_operator_guidance() {
        let mut context = exhaustion(ExhaustionStage::MidExecution);
        context.verified_checkpoint_id = Some("checkpoint".to_owned());
        context.candidates.clear();
        let result = evaluate_weekly_exhaustion(&context);
        assert_preserved(&result, Some("checkpoint"));
        let warning = result.warning.unwrap();
        assert!(warning.action_summary.contains("Wait until reset at 1000"));
        context
            .trusted_observation
            .observation
            .as_mut()
            .unwrap()
            .reset_at_secs = None;
        let result = evaluate_weekly_exhaustion(&context);
        assert_preserved(&result, Some("checkpoint"));
        let warning = result.warning.unwrap();
        assert_eq!(warning.reset_at_secs, None);
        assert!(warning
            .action_summary
            .contains("Obtain a trusted reset time"));
    }

    #[test]
    fn cheaper_or_fresh_candidates_cannot_weaken_role_or_review_floors() {
        for failure in 0..12 {
            let mut context = exhaustion(ExhaustionStage::MidExecution);
            context.verified_checkpoint_id = Some("checkpoint".to_owned());
            let alternative = &mut context.candidates[0];
            match failure {
                0 => alternative.role_floor_met = false,
                1 => alternative.role_floor.judgment = 2,
                2 => alternative.role_floor.independent_review = 1,
                3 => alternative.role = ExecutionTierRole::Worker,
                4 => alternative.trusted_status = evidence(None),
                5 => {
                    alternative
                        .trusted_status
                        .observation
                        .as_mut()
                        .unwrap()
                        .observed_at_secs = 50
                }
                6 => alternative.trusted_status.external_usage = ExternalUsageStatus::Uncovered,
                7 => context.decision_gates_intact = false,
                8 => alternative.trusted_status.observation = None,
                9 => alternative.trusted_status = evidence(Some(0)),
                10 => {
                    alternative
                        .trusted_status
                        .observation
                        .as_mut()
                        .unwrap()
                        .window = AllowanceWindow::Session
                }
                11 => {
                    alternative
                        .trusted_status
                        .observation
                        .as_mut()
                        .unwrap()
                        .observed_at_secs = 101
                }
                _ => unreachable!(),
            }
            assert_preserved(&evaluate_weekly_exhaustion(&context), Some("checkpoint"));
        }
    }

    #[test]
    fn unknown_stale_or_session_exhaustion_does_not_claim_weekly_exhaustion() {
        for sample in [
            evidence(None),
            CapacityEvidence {
                observation: None,
                external_usage: ExternalUsageStatus::Unknown,
            },
            {
                let mut stale = evidence(Some(0));
                stale.observation.as_mut().unwrap().observed_at_secs = 50;
                stale
            },
            {
                let mut session = evidence(Some(0));
                session.observation.as_mut().unwrap().window = AllowanceWindow::Session;
                session
            },
        ] {
            let mut context = exhaustion(ExhaustionStage::PreLaunch);
            context.trusted_observation = sample;
            let result = evaluate_weekly_exhaustion(&context);
            assert!(result.warning.is_none());
            assert!(matches!(
                result.resolution,
                ExhaustionResolution::NotConfirmed { .. }
            ));
        }
        let mut explicit = exhaustion(ExhaustionStage::PreLaunch);
        explicit
            .trusted_observation
            .observation
            .as_mut()
            .unwrap()
            .remaining_units = None;
        assert_eq!(
            explicit.trusted_observation.status(100, 20),
            CapacityStatus::Exhausted
        );
        assert!(evaluate_weekly_exhaustion(&explicit).warning.is_some());
    }
}
