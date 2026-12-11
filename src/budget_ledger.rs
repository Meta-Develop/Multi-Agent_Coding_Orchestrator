//! Workspace-scoped rolling consumption ledger.
#![allow(dead_code)]
//!
//! Per-run in-memory ledgers draw down from this authenticated journal so an
//! unattended supervise/autopilot loop cannot spend an unbounded amount across
//! individually-within-budget runs. Corruption, a missing MAC chain, or an
//! unknown event kind fail closed. Provider rate-limit reports latch the pool
//! for the remainder of the configured window and do not retry.
//! The latch is a workspace guard. Its expiry is local policy and carries no
//! evidence of which provider entitlement ran out or when it resets.

use crate::{
    artifacts::{repository_auth_writer, state_auth::AuthenticationDomain},
    llm::ProviderError,
    optimizer::quota_pools::{ConsumptionLedger, LedgerEntry, PoolKey, QuotaConfig, ResetWindow},
    state_journal::{AuthenticatedStateJournal, JournalRecord, JournalSpec},
    supervise::{ChargePricing, ChargePricingBasis, PricingContractProvenance},
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub const BUDGET_LEDGER_ROOT_NAME: &str = "authenticated-budget-ledger-v1";
pub const BUDGET_LEDGER_ROOT_LOCK: &str = ".authenticated-budget-ledger.lock";
pub const DEFAULT_ROLLING_WINDOW_SECONDS: u64 = 24 * 60 * 60;
pub const DEFAULT_RATE_LIMIT_POOL: &str = "workspace";

const LEDGER_FORMAT_VERSION: u32 = 1;
const INSTANCE_ID: &str = "workspace";
const INSTANCE_LOCK_NAME: &str = ".budget-ledger.lock";

pub(crate) enum BudgetLedgerJournalSpec {}

impl JournalSpec for BudgetLedgerJournalSpec {
    const FORMAT_VERSION: u32 = LEDGER_FORMAT_VERSION;
    const NAMESPACE: &'static str = "workspace_rolling_budget";
    const ROOT_NAME: &'static str = BUDGET_LEDGER_ROOT_NAME;
    const ROOT_LOCK_NAME: &'static str = BUDGET_LEDGER_ROOT_LOCK;
    const INSTANCE_LOCK_NAME: &'static str = INSTANCE_LOCK_NAME;
    const HEAD_FILE_NAME: &'static str = ".head.json";
    const RECORD_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0workspace-rolling-budget-record\0v1\0");
    const HEAD_DOMAIN: AuthenticationDomain =
        AuthenticationDomain::new(b"MACO\0workspace-rolling-budget-head\0v1\0");
    const MAX_RECORDS: usize = 4_096;
    const MAX_RECORD_BYTES: u64 = 64 * 1024;
    const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_PHASE_BYTES: usize = 32;
    const MAX_SUBJECT_BYTES: usize = 128;
    const MAX_INSTANCE_ID_BYTES: usize = 64;
}

type BudgetJournal = AuthenticatedStateJournal<BudgetLedgerJournalSpec>;

// Bound contract metadata before dispatch, leaving room for the settlement
// allocation, event fields and authenticated journal envelope in a 64 KiB record.
pub(crate) const MAX_PRICING_PROVENANCE_BYTES: usize =
    BudgetLedgerJournalSpec::MAX_RECORD_BYTES as usize / 4;

pub(crate) fn validate_pricing_provenance_size(
    provenance: &PricingContractProvenance,
) -> Result<()> {
    if serde_json::to_vec(provenance)?.len() > MAX_PRICING_PROVENANCE_BYTES {
        bail!(
            "pricing_contract provenance exceeds the rolling journal binding limit of {} bytes",
            MAX_PRICING_PROVENANCE_BYTES
        );
    }
    Ok(())
}

thread_local! {
    static BINDING: RefCell<Option<RollingBudgetBinding>> = const { RefCell::new(None) };
}

/// Operator-configured rolling window and hard ceilings for one workspace.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RollingBudgetQuota {
    pub max_tokens: Option<usize>,
    pub max_cost_usd: Option<f64>,
    pub window_seconds: u64,
}

impl RollingBudgetQuota {
    pub fn validate(self) -> Result<Self> {
        if self.window_seconds == 0 {
            bail!("rolling budget window must be greater than zero seconds");
        }
        if self.max_tokens == Some(0) {
            bail!("rolling token quota must be greater than zero");
        }
        if self
            .max_cost_usd
            .is_some_and(|cost| !cost.is_finite() || cost <= 0.0)
        {
            bail!("rolling cost quota must be finite and greater than zero");
        }
        if self.max_tokens.is_none() && self.max_cost_usd.is_none() {
            bail!("rolling budget requires a token or cost ceiling");
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RollingBudgetBinding {
    pub repo: PathBuf,
    pub quota: RollingBudgetQuota,
    pub run_id: String,
}

/// Restores the previous thread-local rolling-budget bind on drop.
#[derive(Debug)]
pub struct RollingBudgetBindGuard {
    previous: Option<RollingBudgetBinding>,
}

impl Drop for RollingBudgetBindGuard {
    fn drop(&mut self) {
        BINDING.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

pub fn bind_rolling_budget(
    repo: impl Into<PathBuf>,
    quota: RollingBudgetQuota,
    run_id: impl Into<String>,
) -> Result<RollingBudgetBindGuard> {
    let quota = quota.validate()?;
    let run_id = run_id.into();
    if run_id.is_empty() {
        bail!("rolling budget run id cannot be empty");
    }
    let binding = RollingBudgetBinding {
        repo: repo.into(),
        quota,
        run_id,
    };
    Ok(BINDING.with(|slot| RollingBudgetBindGuard {
        previous: slot.borrow_mut().replace(binding),
    }))
}

pub fn current_rolling_binding() -> Option<RollingBudgetBinding> {
    BINDING.with(|slot| slot.borrow().clone())
}

/// Returns true when a runtime surfaced a provider rate-limit.
pub fn provider_error_is_rate_limited(error: &ProviderError) -> bool {
    matches!(error, ProviderError::RateLimited(_))
}

/// Records a provider rate-limit on the bound workspace ledger.
///
/// Missing bind or a corrupt ledger fails closed so callers cannot retry
/// unbounded after `ProviderError::RateLimited`.
/// Weekly exhaustion requires a separate, authorized allowance observation.
pub fn record_bound_provider_error(error: &ProviderError) -> Result<()> {
    let ProviderError::RateLimited(detail) = error else {
        return Ok(());
    };
    let binding = current_rolling_binding().context(
        "provider rate limit reported with no workspace rolling budget bound; refusing unbounded retry",
    )?;
    let mut ledger = WorkspaceBudgetLedger::open_or_create(&binding.repo)?;
    ledger.record_rate_limited(
        DEFAULT_RATE_LIMIT_POOL,
        detail,
        binding.quota.window_seconds,
        unix_now()?,
    )
}

/// Records a typed provider error against the bound workspace ledger and
/// returns an `anyhow` error that remains downcastable to the original type.
///
/// Recording failures are retained as named context around the provider error
/// instead of replacing it, so callers can still classify the exact provider
/// failure while reporting why the fail-closed latch could not be persisted.
pub fn record_bound_provider_error_preserving_source(error: ProviderError) -> anyhow::Error {
    match record_bound_provider_error(&error) {
        Ok(()) => anyhow::Error::new(error),
        Err(recording_error) => anyhow::Error::new(error).context(format!(
            "failed to record provider error on bound workspace rolling budget ledger: {recording_error:#}"
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
enum BudgetLedgerEvent {
    Reservation {
        version: u32,
        reservation_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pricing: Option<ChargePricing>,
        tokens: usize,
        #[serde(default)]
        requests: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool: Option<PoolKey>,
        unix_seconds: u64,
    },
    ReservationFloor {
        reservation_id: String,
        tokens: usize,
        unix_seconds: u64,
    },
    ReservationReconciled {
        version: u32,
        reservation_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pricing: Option<ChargePricing>,
        tokens: usize,
        requests: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool: Option<PoolKey>,
        unix_seconds: u64,
        #[serde(default, skip_serializing_if = "is_false")]
        recovered_after_process_death: bool,
    },
    Consume {
        version: u32,
        run_id: String,
        tokens: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
        unix_seconds: u64,
    },
    PoolConsume {
        version: u32,
        completion_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pricing: Option<ChargePricing>,
        pool: PoolKey,
        tokens: u64,
        requests: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
        unix_seconds: u64,
    },
    RateLimited {
        version: u32,
        pool: String,
        detail: String,
        unix_seconds: u64,
        until_unix_seconds: u64,
    },
}

impl BudgetLedgerEvent {
    fn phase(&self) -> &'static str {
        match self {
            Self::Reservation { .. } => "reservation",
            Self::ReservationFloor { .. } => "reservation_floor",
            Self::ReservationReconciled { .. } => "reservation_reconciled",
            Self::Consume { .. } => "consume",
            Self::PoolConsume { .. } => "pool_consume",
            Self::RateLimited { .. } => "rate_limited",
        }
    }

    fn subject(&self) -> Option<&str> {
        match self {
            Self::Reservation { reservation_id, .. }
            | Self::ReservationFloor { reservation_id, .. }
            | Self::ReservationReconciled { reservation_id, .. }
                if journal_subject_ok(reservation_id) =>
            {
                Some(reservation_id.as_str())
            }
            Self::Consume { run_id, .. } if journal_subject_ok(run_id) => Some(run_id.as_str()),
            Self::PoolConsume { completion_id, .. } if journal_subject_ok(completion_id) => {
                Some(completion_id.as_str())
            }
            Self::RateLimited { pool, .. } if journal_subject_ok(pool) => Some(pool.as_str()),
            _ => None,
        }
    }

    fn unix_seconds(&self) -> u64 {
        match self {
            Self::Reservation { unix_seconds, .. }
            | Self::ReservationFloor { unix_seconds, .. }
            | Self::ReservationReconciled { unix_seconds, .. }
            | Self::Consume { unix_seconds, .. }
            | Self::PoolConsume { unix_seconds, .. }
            | Self::RateLimited { unix_seconds, .. } => *unix_seconds,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RollingBudgetUsage {
    pub tokens: usize,
    pub cost_usd: Option<f64>,
    pub rate_limited_pools: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RateLimitLatch {
    pub pool: String,
    pub detail: String,
    pub until_unix_seconds: u64,
}

/// One completed local run-budget reconciliation attributed to a quota pool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletedPoolConsumption {
    pub completion_id: String,
    pub pool: PoolKey,
    pub tokens: u64,
    pub requests: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    pub unix_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolConsumptionRecordOutcome {
    Recorded,
    AlreadyRecorded,
}

/// Authenticated local consumption projected for one pool's declared window.
#[derive(Debug, Clone, PartialEq)]
pub struct PoolConsumptionUsage {
    pub tokens: u64,
    pub requests: u64,
    pub cost_usd: Option<f64>,
    pub observation_revision: String,
}

/// One aggregate admission persisted before the caller may invoke a provider.
#[derive(Debug, Clone, PartialEq)]
pub struct DurableBudgetReservation {
    pub reservation_id: String,
    pub tokens: usize,
    pub requests: u64,
    pub cost_usd: Option<f64>,
    pub pool: Option<PoolKey>,
    pub unix_seconds: u64,
}

/// One terminal reconciliation. An optional pool makes aggregate and pool
/// accounting one authenticated event, eliminating a two-append crash window.
#[derive(Debug, Clone, PartialEq)]
pub struct DurableBudgetReconciliation {
    pub reservation_id: String,
    pub tokens: usize,
    pub requests: u64,
    pub cost_usd: Option<f64>,
    pub pool: Option<PoolKey>,
    pub unix_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurableReservationRecordOutcome {
    Recorded,
    AlreadyRecorded,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum BudgetJournalCapacityError {
    #[error("workspace rolling budget journal has insufficient record capacity for durable reservation reconciliation")]
    Records,
    #[error("workspace rolling budget journal has insufficient byte capacity for durable reservation reconciliation")]
    Bytes,
}

pub struct WorkspaceBudgetLedger {
    journal: BudgetJournal,
    events: Vec<BudgetLedgerEvent>,
    append_needs_recovery: bool,
}

impl std::fmt::Debug for WorkspaceBudgetLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceBudgetLedger")
            .field("events", &self.events.len())
            .finish_non_exhaustive()
    }
}

impl WorkspaceBudgetLedger {
    #[cfg(all(test, unix))]
    pub(crate) fn event_count(&self) -> usize {
        self.events.len()
    }

    #[cfg(all(test, unix))]
    pub(crate) fn seed_history(repo: &Path, count: usize, unix_seconds: u64) -> Result<()> {
        let mut journal = Self::open_or_create(repo)?.journal;
        let event = BudgetLedgerEvent::Consume {
            version: LEDGER_FORMAT_VERSION,
            run_id: "history".into(),
            tokens: 1,
            cost_usd: None,
            unix_seconds,
        };
        for _ in 0..count {
            journal.append(event.phase(), event.subject(), &event)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn settled_pricing(&self) -> Vec<&ChargePricing> {
        self.events
            .iter()
            .filter_map(|event| match event {
                BudgetLedgerEvent::ReservationReconciled { pricing, .. }
                | BudgetLedgerEvent::PoolConsume { pricing, .. } => pricing.as_ref(),
                _ => None,
            })
            .collect()
    }

    pub fn open_or_create(repo: impl AsRef<Path>) -> Result<Self> {
        let authenticator = repository_auth_writer(repo.as_ref())
            .context("failed to open repository authentication for the rolling budget ledger")?
            .into_authenticator()
            .context("failed to bind repository authentication for the rolling budget ledger")?;
        let journal = BudgetJournal::open_or_initialize(authenticator, INSTANCE_ID)
            .context("workspace rolling budget journal is corrupt or unavailable")?;
        let events = replay_events(journal.records())?;
        let mut ledger = Self {
            journal,
            events,
            append_needs_recovery: false,
        };
        ledger.recover_unsettled_reservations()?;
        Ok(ledger)
    }

    /// Persist aggregate admission before dispatch can start. The append also
    /// reserves bounded journal capacity for a stop floor and a terminal event.
    pub fn record_reservation(
        &mut self,
        reservation: DurableBudgetReservation,
    ) -> Result<DurableReservationRecordOutcome> {
        self.record_reservation_with_pricing(reservation, None)
    }

    pub fn record_reservation_with_pricing(
        &mut self,
        reservation: DurableBudgetReservation,
        pricing: Option<ChargePricing>,
    ) -> Result<DurableReservationRecordOutcome> {
        self.resync_after_failed_publish()?;
        validate_durable_reservation(&reservation)?;
        if let Some(existing) = self.reservation(&reservation.reservation_id) {
            if existing == reservation
                && self.reservation_pricing(&reservation.reservation_id) == pricing
                && !self.reservation_is_terminal(&reservation.reservation_id)
            {
                return Ok(DurableReservationRecordOutcome::AlreadyRecorded);
            }
            bail!(
                "workspace budget reservation id '{}' was already recorded with different or terminal data",
                reservation.reservation_id
            );
        }
        let pending_after = self
            .unsettled_reservations()
            .len()
            .checked_add(1)
            .context("workspace budget pending reservation count overflowed")?;
        self.ensure_non_stop_append_capacity(pending_after)?;
        self.publish(BudgetLedgerEvent::Reservation {
            version: LEDGER_FORMAT_VERSION,
            pricing,
            reservation_id: reservation.reservation_id,
            tokens: reservation.tokens,
            requests: reservation.requests,
            cost_usd: reservation.cost_usd,
            pool: reservation.pool,
            unix_seconds: reservation.unix_seconds,
        })?;
        Ok(DurableReservationRecordOutcome::Recorded)
    }

    /// Persist a higher observed token floor while retaining stop and terminal slots.
    pub(crate) fn record_reservation_floor(
        &mut self,
        reservation_id: String,
        tokens: usize,
        unix_seconds: u64,
    ) -> Result<()> {
        self.record_reservation_floor_inner(reservation_id, tokens, unix_seconds, None)
    }

    /// Use a stop-floor slot while retaining space for the rest of the flush and settlement.
    pub(crate) fn record_stop_reservation_floor(
        &mut self,
        reservation_id: String,
        tokens: usize,
        unix_seconds: u64,
        remaining_other_stop_floors: usize,
    ) -> Result<()> {
        self.record_reservation_floor_inner(
            reservation_id,
            tokens,
            unix_seconds,
            Some(remaining_other_stop_floors),
        )
    }

    fn record_reservation_floor_inner(
        &mut self,
        reservation_id: String,
        tokens: usize,
        unix_seconds: u64,
        remaining_other_stop_floors: Option<usize>,
    ) -> Result<()> {
        self.resync_after_failed_publish()?;
        let pending = self.unsettled_reservations();
        let reservation = pending.get(&reservation_id).with_context(|| {
            format!("workspace budget floor references non-pending reservation '{reservation_id}'")
        })?;
        if tokens <= reservation.tokens {
            return Ok(());
        }
        if let Some(remaining) = remaining_other_stop_floors {
            self.ensure_append_capacity(
                pending
                    .len()
                    .checked_add(remaining)
                    .context("workspace budget stop-floor reservation count overflowed")?,
            )?;
        } else {
            self.ensure_non_stop_append_capacity(pending.len())?;
        }
        self.publish(BudgetLedgerEvent::ReservationFloor {
            reservation_id,
            tokens,
            unix_seconds: unix_seconds.max(reservation.unix_seconds),
        })
    }

    /// Atomically replace one durable reservation with conservative aggregate
    /// consumption and, when known, the exact quota-pool consumption.
    pub fn reconcile_reservation(
        &mut self,
        reconciliation: DurableBudgetReconciliation,
    ) -> Result<DurableReservationRecordOutcome> {
        self.reconcile_reservation_with_pricing(reconciliation, None)
    }

    pub fn reconcile_reservation_with_pricing(
        &mut self,
        reconciliation: DurableBudgetReconciliation,
        pricing: Option<ChargePricing>,
    ) -> Result<DurableReservationRecordOutcome> {
        self.reconcile_reservation_inner(reconciliation, false, pricing)
    }

    fn reconcile_reservation_inner(
        &mut self,
        reconciliation: DurableBudgetReconciliation,
        recovered_after_process_death: bool,
        pricing: Option<ChargePricing>,
    ) -> Result<DurableReservationRecordOutcome> {
        self.resync_after_failed_publish()?;
        validate_durable_reconciliation(&reconciliation)?;
        let reservation = self
            .reservation(&reconciliation.reservation_id)
            .with_context(|| {
                format!(
                    "workspace budget reconciliation references unknown reservation '{}'",
                    reconciliation.reservation_id
                )
            })?;
        let frozen_contract = self
            .reservation_pricing(&reconciliation.reservation_id)
            .and_then(|pricing| pricing.contract);
        if frozen_contract
            != pricing
                .as_ref()
                .and_then(|pricing| pricing.contract.clone())
        {
            bail!("workspace budget reconciliation changed its frozen pricing contract");
        }
        if let Some(terminal) = self.reservation_terminal(&reconciliation.reservation_id) {
            if matches!(
                terminal,
                BudgetLedgerEvent::ReservationReconciled {
                    pricing: held_pricing,
                    tokens,
                    requests,
                    cost_usd,
                    pool,
                    ..
                } if *held_pricing == pricing
                    && *tokens == reconciliation.tokens
                    && *requests == reconciliation.requests
                    && *cost_usd == reconciliation.cost_usd
                    && *pool == reconciliation.pool
            ) {
                return Ok(DurableReservationRecordOutcome::AlreadyRecorded);
            }
            bail!(
                "workspace budget reservation '{}' already has a conflicting terminal event",
                reservation.reservation_id
            );
        }
        if let Some(floor) = self
            .reservation_floor(&reconciliation.reservation_id)
            .filter(|floor| reconciliation.tokens < *floor)
        {
            bail!(
                "workspace budget reconciliation '{}' settles {} tokens below its persisted floor of {floor}",
                reconciliation.reservation_id,
                reconciliation.tokens
            );
        }
        let pending_after = self
            .unsettled_reservations()
            .len()
            .checked_sub(1)
            .context("workspace budget reconciliation lost its pending reservation")?;
        self.ensure_append_capacity(pending_after)?;
        self.publish(BudgetLedgerEvent::ReservationReconciled {
            version: LEDGER_FORMAT_VERSION,
            pricing,
            reservation_id: reconciliation.reservation_id,
            tokens: reconciliation.tokens,
            requests: reconciliation.requests,
            cost_usd: reconciliation.cost_usd,
            pool: reconciliation.pool,
            unix_seconds: reconciliation.unix_seconds.max(reservation.unix_seconds),
            recovered_after_process_death,
        })?;
        Ok(DurableReservationRecordOutcome::Recorded)
    }

    fn recover_unsettled_reservations(&mut self) -> Result<()> {
        let pending = self
            .unsettled_reservations()
            .into_values()
            .collect::<Vec<_>>();
        if pending.is_empty() {
            return Ok(());
        }
        let recovered_at = unix_now()
            .context("failed to timestamp conservative workspace budget crash recovery")?;
        for mut reservation in pending {
            let initial = self
                .reservation(&reservation.reservation_id)
                .context("workspace budget recovery lost the initial reservation")?;
            let mut pricing = self.reservation_pricing(&reservation.reservation_id);
            if reservation.tokens > initial.tokens {
                reservation.cost_usd = None;
                if let Some(pricing) = &mut pricing {
                    pricing.basis = ChargePricingBasis::Unpriced;
                }
            }
            self.reconcile_reservation_inner(
                DurableBudgetReconciliation {
                    reservation_id: reservation.reservation_id,
                    tokens: reservation.tokens,
                    requests: reservation.requests,
                    cost_usd: reservation.cost_usd,
                    pool: reservation.pool,
                    unix_seconds: recovered_at.max(reservation.unix_seconds),
                },
                true,
                pricing,
            )?;
        }
        Ok(())
    }

    fn reservation(&self, reservation_id: &str) -> Option<DurableBudgetReservation> {
        self.events.iter().find_map(|event| match event {
            BudgetLedgerEvent::Reservation {
                reservation_id: event_id,
                tokens,
                requests,
                cost_usd,
                pool,
                unix_seconds,
                ..
            } if event_id == reservation_id => Some(DurableBudgetReservation {
                reservation_id: event_id.clone(),
                tokens: *tokens,
                requests: *requests,
                cost_usd: *cost_usd,
                pool: pool.clone(),
                unix_seconds: *unix_seconds,
            }),
            _ => None,
        })
    }

    fn reservation_pricing(&self, reservation_id: &str) -> Option<ChargePricing> {
        self.events.iter().find_map(|event| match event {
            BudgetLedgerEvent::Reservation {
                reservation_id: event_id,
                pricing,
                ..
            } if event_id == reservation_id => pricing.clone(),
            _ => None,
        })
    }

    /// Highest persisted floor for a reservation; `None` when none was recorded.
    fn reservation_floor(&self, reservation_id: &str) -> Option<usize> {
        self.events
            .iter()
            .filter_map(|event| match event {
                BudgetLedgerEvent::ReservationFloor {
                    reservation_id: event_id,
                    tokens,
                    ..
                } if event_id == reservation_id => Some(*tokens),
                _ => None,
            })
            .max()
    }

    pub(crate) fn pending_reservation_floor(&self, reservation_id: &str) -> Option<usize> {
        if self.reservation_is_terminal(reservation_id) {
            return None;
        }
        self.reservation_floor(reservation_id)
    }

    fn reservation_terminal(&self, reservation_id: &str) -> Option<&BudgetLedgerEvent> {
        self.events.iter().find(|event| match event {
            BudgetLedgerEvent::ReservationReconciled {
                reservation_id: event_id,
                ..
            } => event_id == reservation_id,
            _ => false,
        })
    }

    pub(crate) fn reservation_is_terminal(&self, reservation_id: &str) -> bool {
        self.reservation_terminal(reservation_id).is_some()
    }

    fn unsettled_reservations(&self) -> BTreeMap<String, DurableBudgetReservation> {
        let mut pending = BTreeMap::new();
        for event in &self.events {
            match event {
                BudgetLedgerEvent::Reservation {
                    reservation_id,
                    tokens,
                    requests,
                    cost_usd,
                    pool,
                    unix_seconds,
                    ..
                } => {
                    pending.insert(
                        reservation_id.clone(),
                        DurableBudgetReservation {
                            reservation_id: reservation_id.clone(),
                            tokens: *tokens,
                            requests: *requests,
                            cost_usd: *cost_usd,
                            pool: pool.clone(),
                            unix_seconds: *unix_seconds,
                        },
                    );
                }
                BudgetLedgerEvent::ReservationFloor {
                    reservation_id,
                    tokens,
                    ..
                } => {
                    if let Some(reservation) = pending.get_mut(reservation_id) {
                        reservation.tokens = reservation.tokens.max(*tokens);
                    }
                }
                BudgetLedgerEvent::ReservationReconciled { reservation_id, .. } => {
                    pending.remove(reservation_id);
                }
                BudgetLedgerEvent::Consume { .. }
                | BudgetLedgerEvent::PoolConsume { .. }
                | BudgetLedgerEvent::RateLimited { .. } => {}
            }
        }
        pending
    }

    fn ensure_non_stop_append_capacity(&self, pending: usize) -> Result<()> {
        self.ensure_append_capacity(
            pending
                .checked_mul(2)
                .context("workspace budget stop-floor and terminal reservation count overflowed")?,
        )
    }

    fn ensure_append_capacity(&self, reserved_future_records: usize) -> Result<()> {
        let records_after = self
            .journal
            .records()
            .len()
            .checked_add(1)
            .context("workspace budget journal record count overflowed")?;
        let records_with_reserve = records_after
            .checked_add(reserved_future_records)
            .context("workspace budget journal terminal reservation count overflowed")?;
        if records_with_reserve > BudgetLedgerJournalSpec::MAX_RECORDS {
            return Err(BudgetJournalCapacityError::Records.into());
        }
        let used_bytes = self
            .journal
            .records()
            .iter()
            .try_fold(0_u64, |total, record| {
                let encoded = serde_json::to_vec(record)
                    .context("failed to measure workspace budget journal capacity")?;
                total
                    .checked_add(
                        u64::try_from(encoded.len())
                            .context("workspace budget journal record length overflowed")?
                            .checked_add(1)
                            .context("workspace budget encoded record length overflowed")?,
                    )
                    .context("workspace budget journal byte count overflowed")
            })?;
        let bounded_future_records = u64::try_from(
            reserved_future_records
                .checked_add(1)
                .context("workspace budget journal capacity count overflowed")?,
        )
        .context("workspace budget journal capacity does not fit u64")?;
        let reserved_bytes = bounded_future_records
            .checked_mul(BudgetLedgerJournalSpec::MAX_RECORD_BYTES)
            .context("workspace budget journal reserved byte count overflowed")?;
        if used_bytes
            .checked_add(reserved_bytes)
            .is_none_or(|total| total > BudgetLedgerJournalSpec::MAX_TOTAL_BYTES)
        {
            return Err(BudgetJournalCapacityError::Bytes.into());
        }
        Ok(())
    }

    pub fn record_consumption(
        &mut self,
        run_id: impl Into<String>,
        tokens: usize,
        cost_usd: Option<f64>,
        now_unix_seconds: u64,
    ) -> Result<()> {
        self.resync_after_failed_publish()?;
        if tokens == 0 && cost_usd.is_none() {
            return Ok(());
        }
        if cost_usd.is_some_and(|cost| !cost.is_finite() || cost < 0.0) {
            bail!("rolling budget consumption cost must be finite and non-negative");
        }
        let event = BudgetLedgerEvent::Consume {
            version: LEDGER_FORMAT_VERSION,
            run_id: run_id.into(),
            tokens,
            cost_usd,
            unix_seconds: now_unix_seconds,
        };
        self.ensure_non_stop_append_capacity(self.unsettled_reservations().len())?;
        self.publish(event)
    }

    /// Persist one completed run-budget reconciliation for a quota pool.
    ///
    /// Repeating the exact completion is a no-op. Reusing its stable ID with
    /// different pool or usage data fails closed instead of double-counting.
    pub fn record_completed_pool_consumption(
        &mut self,
        completion: CompletedPoolConsumption,
    ) -> Result<PoolConsumptionRecordOutcome> {
        self.record_completed_pool_consumption_with_pricing(completion, None)
    }

    pub fn record_completed_pool_consumption_with_pricing(
        &mut self,
        completion: CompletedPoolConsumption,
        pricing: Option<ChargePricing>,
    ) -> Result<PoolConsumptionRecordOutcome> {
        self.resync_after_failed_publish()?;
        validate_completed_pool_consumption(&completion)?;
        for event in &self.events {
            let BudgetLedgerEvent::PoolConsume {
                pricing: held_pricing,
                completion_id,
                pool,
                tokens,
                requests,
                cost_usd,
                ..
            } = event
            else {
                continue;
            };
            if completion_id != &completion.completion_id {
                continue;
            }
            if pool == &completion.pool
                && held_pricing == &pricing
                && *tokens == completion.tokens
                && *requests == completion.requests
                && *cost_usd == completion.cost_usd
            {
                return Ok(PoolConsumptionRecordOutcome::AlreadyRecorded);
            }
            bail!(
                "workspace quota completion id '{}' was already recorded with different data",
                completion.completion_id
            );
        }
        self.ensure_non_stop_append_capacity(self.unsettled_reservations().len())?;
        self.publish(BudgetLedgerEvent::PoolConsume {
            version: LEDGER_FORMAT_VERSION,
            pricing,
            completion_id: completion.completion_id,
            pool: completion.pool,
            tokens: completion.tokens,
            requests: completion.requests,
            cost_usd: completion.cost_usd,
            unix_seconds: completion.unix_seconds,
        })?;
        Ok(PoolConsumptionRecordOutcome::Recorded)
    }

    pub fn record_rate_limited(
        &mut self,
        pool: impl Into<String>,
        detail: impl Into<String>,
        window_seconds: u64,
        now_unix_seconds: u64,
    ) -> Result<()> {
        self.resync_after_failed_publish()?;
        if window_seconds == 0 {
            bail!("rate-limit latch window must be greater than zero seconds");
        }
        let pool = pool.into();
        if pool.is_empty() {
            bail!("rate-limit pool cannot be empty");
        }
        let until_unix_seconds = now_unix_seconds
            .checked_add(window_seconds)
            .context("rate-limit latch window overflowed")?;
        let event = BudgetLedgerEvent::RateLimited {
            version: LEDGER_FORMAT_VERSION,
            pool,
            detail: detail.into(),
            unix_seconds: now_unix_seconds,
            until_unix_seconds,
        };
        self.ensure_non_stop_append_capacity(self.unsettled_reservations().len())?;
        self.publish(event)
    }

    pub fn usage_in_window(
        &self,
        window_seconds: u64,
        now_unix_seconds: u64,
    ) -> Result<RollingBudgetUsage> {
        self.usage_in_window_excluding(window_seconds, now_unix_seconds, &BTreeSet::new())
    }

    /// Project aggregate usage while excluding reservations already represented
    /// by the current process's in-memory commitment totals.
    pub fn usage_in_window_excluding(
        &self,
        window_seconds: u64,
        now_unix_seconds: u64,
        excluded_reservation_ids: &BTreeSet<String>,
    ) -> Result<RollingBudgetUsage> {
        if self.append_needs_recovery {
            bail!("workspace rolling budget journal must recover its partially published record");
        }
        if window_seconds == 0 {
            bail!("rolling budget window must be greater than zero seconds");
        }
        let start = now_unix_seconds.saturating_sub(window_seconds);
        let pending = self.unsettled_reservations();
        let mut tokens = 0_usize;
        let mut cost_usd = 0.0_f64;
        let mut cost_complete = true;
        let mut rate_limited_pools = Vec::new();
        for event in &self.events {
            if event.unix_seconds() < start {
                continue;
            }
            match event {
                BudgetLedgerEvent::Reservation { reservation_id, .. } => {
                    if excluded_reservation_ids.contains(reservation_id) {
                        continue;
                    }
                    let Some(reservation) = pending.get(reservation_id) else {
                        continue;
                    };
                    // Age the pending commitment from admission, with its latest token floor.
                    tokens = tokens
                        .checked_add(reservation.tokens)
                        .context("rolling reserved token consumption overflowed")?;
                    match reservation.cost_usd {
                        Some(cost) => cost_usd = checked_cost_add(cost_usd, cost)?,
                        None if reservation.tokens > 0 => cost_complete = false,
                        None => {}
                    }
                }
                BudgetLedgerEvent::ReservationFloor { .. } => {}
                BudgetLedgerEvent::ReservationReconciled {
                    tokens: consumed,
                    cost_usd: observed,
                    ..
                } => {
                    tokens = tokens
                        .checked_add(*consumed)
                        .context("rolling reconciled token consumption overflowed")?;
                    match observed {
                        Some(cost) => cost_usd = checked_cost_add(cost_usd, *cost)?,
                        None if *consumed > 0 => cost_complete = false,
                        None => {}
                    }
                }
                BudgetLedgerEvent::Consume {
                    tokens: consumed,
                    cost_usd: observed,
                    ..
                } => {
                    tokens = tokens
                        .checked_add(*consumed)
                        .context("rolling token consumption overflowed")?;
                    match observed {
                        Some(cost) => {
                            cost_usd = checked_cost_add(cost_usd, *cost)?;
                        }
                        None if *consumed > 0 => cost_complete = false,
                        None => {}
                    }
                }
                BudgetLedgerEvent::PoolConsume {
                    tokens: consumed,
                    cost_usd: observed,
                    ..
                } => {
                    let consumed = usize::try_from(*consumed)
                        .context("pool token consumption does not fit this platform")?;
                    tokens = tokens
                        .checked_add(consumed)
                        .context("rolling token consumption overflowed")?;
                    match observed {
                        Some(cost) => {
                            cost_usd = checked_cost_add(cost_usd, *cost)?;
                        }
                        None if consumed > 0 => cost_complete = false,
                        None => {}
                    }
                }
                BudgetLedgerEvent::RateLimited {
                    pool,
                    until_unix_seconds,
                    ..
                } if *until_unix_seconds > now_unix_seconds
                    && !rate_limited_pools.iter().any(|seen| seen == pool) =>
                {
                    rate_limited_pools.push(pool.clone());
                }
                BudgetLedgerEvent::RateLimited { .. } => {}
            }
        }
        Ok(RollingBudgetUsage {
            tokens,
            cost_usd: cost_complete.then_some(cost_usd),
            rate_limited_pools,
        })
    }

    /// Project authenticated completed usage for one exact quota-pool window.
    pub fn pool_usage(
        &self,
        pool: &PoolKey,
        now_unix_seconds: u64,
    ) -> Result<PoolConsumptionUsage> {
        if self.append_needs_recovery {
            bail!("workspace rolling budget journal must recover its partially published record");
        }
        let window_start = pool_window_start(pool.window, now_unix_seconds)?;
        let mut tokens = 0_u64;
        let mut requests = 0_u64;
        let mut cost_usd = 0.0_f64;
        let mut cost_complete = true;
        let mut observation_revision = "authenticated-workspace-ledger-empty".to_string();
        for event in &self.events {
            let (completion_id, event_pool, event_tokens, event_requests, event_cost, unix_seconds) =
                match event {
                    BudgetLedgerEvent::PoolConsume {
                        completion_id,
                        pool,
                        tokens,
                        requests,
                        cost_usd,
                        unix_seconds,
                        ..
                    } => (
                        completion_id.as_str(),
                        pool,
                        *tokens,
                        *requests,
                        *cost_usd,
                        *unix_seconds,
                    ),
                    BudgetLedgerEvent::ReservationReconciled {
                        reservation_id,
                        tokens,
                        requests,
                        cost_usd,
                        pool: Some(pool),
                        unix_seconds,
                        ..
                    } => (
                        reservation_id.as_str(),
                        pool,
                        u64::try_from(*tokens).context("reconciled pool tokens do not fit u64")?,
                        *requests,
                        *cost_usd,
                        *unix_seconds,
                    ),
                    _ => continue,
                };
            if event_pool != pool || window_start.is_some_and(|start| unix_seconds < start) {
                continue;
            }
            tokens = tokens
                .checked_add(event_tokens)
                .context("quota pool token consumption overflowed")?;
            requests = requests
                .checked_add(event_requests)
                .context("quota pool request consumption overflowed")?;
            match event_cost {
                Some(cost) => cost_usd = checked_cost_add(cost_usd, cost)?,
                None if event_tokens > 0 || event_requests > 0 => cost_complete = false,
                None => {}
            }
            observation_revision.clear();
            observation_revision.push_str(completion_id);
        }
        Ok(PoolConsumptionUsage {
            tokens,
            requests,
            cost_usd: cost_complete.then_some(cost_usd),
            observation_revision,
        })
    }

    /// Build the selector's local observation snapshot directly from this
    /// authenticated journal. No provider data or network operation is used.
    pub fn quota_consumption_ledger(
        &self,
        config: &QuotaConfig,
        now_unix_seconds: u64,
    ) -> Result<ConsumptionLedger> {
        config
            .validate()
            .map_err(|error| anyhow::anyhow!("operator quota config is invalid: {error}"))?;
        let mut projection = ConsumptionLedger::new();
        for entitlement in &config.pools {
            let usage = self.pool_usage(&entitlement.key(), now_unix_seconds)?;
            projection
                .insert_snapshot(
                    entitlement.key(),
                    LedgerEntry::from_workspace_usage(
                        usage.tokens,
                        usage.requests,
                        usage.observation_revision,
                    ),
                )
                .map_err(|error| {
                    anyhow::anyhow!("failed to project authenticated quota consumption: {error}")
                })?;
        }
        Ok(projection)
    }

    pub fn active_rate_limit(&self, pool: &str, now_unix_seconds: u64) -> Option<RateLimitLatch> {
        self.events.iter().rev().find_map(|event| match event {
            BudgetLedgerEvent::RateLimited {
                pool: event_pool,
                detail,
                until_unix_seconds,
                ..
            } if event_pool == pool && *until_unix_seconds > now_unix_seconds => {
                Some(RateLimitLatch {
                    pool: event_pool.clone(),
                    detail: detail.clone(),
                    until_unix_seconds: *until_unix_seconds,
                })
            }
            _ => None,
        })
    }

    pub fn any_active_rate_limit(&self, now_unix_seconds: u64) -> Option<RateLimitLatch> {
        self.events.iter().rev().find_map(|event| match event {
            BudgetLedgerEvent::RateLimited {
                pool,
                detail,
                until_unix_seconds,
                ..
            } if *until_unix_seconds > now_unix_seconds => Some(RateLimitLatch {
                pool: pool.clone(),
                detail: detail.clone(),
                until_unix_seconds: *until_unix_seconds,
            }),
            _ => None,
        })
    }

    fn publish(&mut self, event: BudgetLedgerEvent) -> Result<()> {
        let previous_len = self.events.len();
        if let Err(error) = self.journal.append(event.phase(), event.subject(), &event) {
            self.append_needs_recovery = true;
            let error = error.context("failed to persist a rolling budget journal record");
            return match self.resync_after_failed_publish() {
                Ok(())
                    if self.events.len() > previous_len && self.events.last() == Some(&event) =>
                {
                    Ok(())
                }
                Ok(()) => Err(error),
                Err(recovery) => Err(error.context(format!("{recovery:#}"))),
            };
        }
        self.events.push(event);
        Ok(())
    }

    pub(crate) fn has_unrecovered_append(&self) -> bool {
        self.append_needs_recovery
    }

    pub(crate) fn resync_after_failed_publish(&mut self) -> Result<()> {
        if self.append_needs_recovery {
            // A numbered record can already exist even though the append failed.
            self.journal
                .recover_failed_append()
                .context("failed to recover a partially published rolling budget journal")?;
            self.events = replay_events(self.journal.records())?;
            self.append_needs_recovery = false;
        }
        Ok(())
    }
}

fn replay_events(records: &[JournalRecord]) -> Result<Vec<BudgetLedgerEvent>> {
    let mut events = Vec::with_capacity(records.len());
    let mut pool_completion_ids = BTreeSet::new();
    let mut reservations = BTreeMap::new();
    let mut reservation_contracts = BTreeMap::new();
    let mut reservation_terminals = BTreeSet::new();
    let mut reservation_floors = BTreeMap::<String, usize>::new();
    for record in records {
        let event = serde_json::from_value::<BudgetLedgerEvent>(record.payload.clone())
            .context("workspace rolling budget journal contains an unknown or corrupt event")?;
        if record.phase != event.phase() {
            bail!("workspace rolling budget journal phase does not match its payload");
        }
        match &event {
            BudgetLedgerEvent::Reservation {
                version,
                reservation_id,
                pricing,
                tokens,
                requests,
                cost_usd,
                pool,
                unix_seconds,
                ..
            } => {
                if *version != LEDGER_FORMAT_VERSION {
                    bail!("unsupported workspace budget reservation version {version}");
                }
                let reservation = DurableBudgetReservation {
                    reservation_id: reservation_id.clone(),
                    tokens: *tokens,
                    requests: *requests,
                    cost_usd: *cost_usd,
                    pool: pool.clone(),
                    unix_seconds: *unix_seconds,
                };
                validate_durable_reservation(&reservation)?;
                reservation_contracts.insert(
                    reservation_id.clone(),
                    pricing
                        .as_ref()
                        .and_then(|pricing| pricing.contract.clone()),
                );
                if reservations
                    .insert(reservation_id.clone(), reservation)
                    .is_some()
                {
                    bail!(
                        "workspace budget ledger contains duplicate reservation id '{}'",
                        reservation_id
                    );
                }
            }
            BudgetLedgerEvent::ReservationFloor {
                reservation_id,
                tokens,
                unix_seconds,
            } => {
                let reservation = reservations
                    .get_mut(reservation_id)
                    .filter(|_| !reservation_terminals.contains(reservation_id))
                    .with_context(|| {
                        format!(
                            "workspace budget floor references non-pending reservation '{reservation_id}'"
                        )
                    })?;
                if *unix_seconds < reservation.unix_seconds {
                    bail!("workspace budget floor predates reservation '{reservation_id}'");
                }
                if *tokens > reservation.tokens {
                    reservation.tokens = *tokens;
                    reservation.cost_usd = None;
                }
                let floor = reservation_floors
                    .entry(reservation_id.clone())
                    .or_insert(0);
                *floor = (*floor).max(*tokens);
            }
            BudgetLedgerEvent::ReservationReconciled {
                version,
                reservation_id,
                pricing,
                tokens,
                requests,
                cost_usd,
                pool,
                unix_seconds,
                recovered_after_process_death,
                ..
            } => {
                if *version != LEDGER_FORMAT_VERSION {
                    bail!("unsupported workspace budget reconciliation version {version}");
                }
                validate_durable_reconciliation(&DurableBudgetReconciliation {
                    reservation_id: reservation_id.clone(),
                    tokens: *tokens,
                    requests: *requests,
                    cost_usd: *cost_usd,
                    pool: pool.clone(),
                    unix_seconds: *unix_seconds,
                })?;
                let reservation = reservations.get(reservation_id).with_context(|| {
                    format!(
                        "workspace budget reconciliation references unknown reservation '{}'",
                        reservation_id
                    )
                })?;
                if reservation_contracts
                    .get(reservation_id)
                    .and_then(Option::as_ref)
                    != pricing
                        .as_ref()
                        .and_then(|pricing| pricing.contract.as_ref())
                {
                    bail!("workspace budget reconciliation changed its frozen pricing contract");
                }
                if *unix_seconds < reservation.unix_seconds {
                    bail!(
                        "workspace budget reconciliation predates reservation '{}'",
                        reservation_id
                    );
                }
                if reservation_floors
                    .get(reservation_id)
                    .is_some_and(|floor| *tokens < *floor)
                {
                    bail!(
                        "workspace budget reconciliation '{}' settles below its persisted floor",
                        reservation_id
                    );
                }
                if *recovered_after_process_death
                    && (*pool != reservation.pool
                        || *requests != reservation.requests
                        || *tokens != reservation.tokens
                        || *cost_usd != reservation.cost_usd)
                {
                    bail!(
                        "workspace budget recovered reconciliation '{}' is not the conservative reservation charge",
                        reservation_id
                    );
                }
                if !reservation_terminals.insert(reservation_id.clone()) {
                    bail!(
                        "workspace budget reservation '{}' has duplicate or conflicting terminal events",
                        reservation_id
                    );
                }
            }
            BudgetLedgerEvent::Consume {
                version,
                run_id,
                cost_usd,
                ..
            } => {
                if *version != LEDGER_FORMAT_VERSION {
                    bail!("unsupported rolling budget consume version {version}");
                }
                if run_id.is_empty() {
                    bail!("rolling budget consume event is missing a run id");
                }
                if cost_usd.is_some_and(|cost| !cost.is_finite() || cost < 0.0) {
                    bail!("rolling budget consume event has an invalid cost");
                }
            }
            BudgetLedgerEvent::PoolConsume {
                version,
                completion_id,
                pool,
                tokens,
                requests,
                cost_usd,
                unix_seconds,
                ..
            } => {
                let completion = CompletedPoolConsumption {
                    completion_id: completion_id.clone(),
                    pool: pool.clone(),
                    tokens: *tokens,
                    requests: *requests,
                    cost_usd: *cost_usd,
                    unix_seconds: *unix_seconds,
                };
                if *version != LEDGER_FORMAT_VERSION {
                    bail!("unsupported workspace quota pool consumption version {version}");
                }
                validate_completed_pool_consumption(&completion)?;
                if !pool_completion_ids.insert(completion_id.clone()) {
                    bail!(
                        "workspace quota pool ledger contains duplicate completion id '{}'",
                        completion_id
                    );
                }
            }
            BudgetLedgerEvent::RateLimited {
                version,
                pool,
                until_unix_seconds,
                unix_seconds,
                ..
            } => {
                if *version != LEDGER_FORMAT_VERSION {
                    bail!("unsupported rolling budget rate-limit version {version}");
                }
                if pool.is_empty() {
                    bail!("rolling budget rate-limit event is missing a pool");
                }
                if *until_unix_seconds < *unix_seconds {
                    bail!("rolling budget rate-limit latch ends before it starts");
                }
            }
        }
        events.push(event);
    }
    let pending = reservations
        .len()
        .checked_sub(reservation_terminals.len())
        .context("workspace budget replay has more terminals than reservations")?;
    let records_with_terminals = records
        .len()
        .checked_add(pending)
        .context("workspace budget replay terminal count overflowed")?;
    if records_with_terminals > BudgetLedgerJournalSpec::MAX_RECORDS {
        bail!(
            "workspace rolling budget journal cannot reconcile every durable reservation within its record bound"
        );
    }
    let used_bytes = records.iter().try_fold(0_u64, |total, record| {
        let encoded = serde_json::to_vec(record)
            .context("failed to measure replayed workspace budget journal")?;
        total
            .checked_add(
                u64::try_from(encoded.len())
                    .context("workspace budget replay record length overflowed")?
                    .checked_add(1)
                    .context("workspace budget replay encoded length overflowed")?,
            )
            .context("workspace budget replay byte count overflowed")
    })?;
    let terminal_bytes = u64::try_from(pending)
        .context("workspace budget replay pending count does not fit u64")?
        .checked_mul(BudgetLedgerJournalSpec::MAX_RECORD_BYTES)
        .context("workspace budget replay terminal byte reservation overflowed")?;
    if used_bytes
        .checked_add(terminal_bytes)
        .is_none_or(|total| total > BudgetLedgerJournalSpec::MAX_TOTAL_BYTES)
    {
        bail!(
            "workspace rolling budget journal cannot reconcile every durable reservation within its byte bound"
        );
    }
    Ok(events)
}

fn validate_reservation_id(reservation_id: &str) -> Result<()> {
    if reservation_id.is_empty()
        || reservation_id.len() > 512
        || reservation_id.chars().any(char::is_control)
    {
        bail!("workspace budget reservation id is invalid");
    }
    Ok(())
}

fn validate_durable_reservation(reservation: &DurableBudgetReservation) -> Result<()> {
    validate_reservation_id(&reservation.reservation_id)?;
    if reservation.tokens == 0 {
        bail!("workspace budget reservation must reserve at least one token");
    }
    if reservation
        .cost_usd
        .is_some_and(|cost| !cost.is_finite() || cost < 0.0)
    {
        bail!("workspace budget reservation cost must be finite and non-negative");
    }
    match &reservation.pool {
        Some(pool) => {
            pool.validate().map_err(|error| {
                anyhow::anyhow!("workspace budget reservation pool is invalid: {error}")
            })?;
            if reservation.requests == 0 {
                bail!("workspace budget pool reservation must record a request");
            }
        }
        None if reservation.requests != 0 => {
            bail!("workspace budget aggregate reservation cannot record pool requests");
        }
        None => {}
    }
    Ok(())
}

fn validate_durable_reconciliation(reconciliation: &DurableBudgetReconciliation) -> Result<()> {
    validate_reservation_id(&reconciliation.reservation_id)?;
    if reconciliation
        .cost_usd
        .is_some_and(|cost| !cost.is_finite() || cost < 0.0)
    {
        bail!("workspace budget reconciliation cost must be finite and non-negative");
    }
    match &reconciliation.pool {
        Some(pool) => {
            pool.validate().map_err(|error| {
                anyhow::anyhow!("workspace budget reconciliation pool is invalid: {error}")
            })?;
            if reconciliation.requests == 0 {
                bail!("workspace budget pool reconciliation must record a request");
            }
        }
        None if reconciliation.requests != 0 => {
            bail!("workspace budget aggregate reconciliation cannot record pool requests");
        }
        None => {}
    }
    Ok(())
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn validate_completed_pool_consumption(completion: &CompletedPoolConsumption) -> Result<()> {
    if completion.completion_id.is_empty()
        || completion.completion_id.len() > 512
        || completion.completion_id.chars().any(char::is_control)
    {
        bail!("workspace quota completion id is invalid");
    }
    completion
        .pool
        .validate()
        .map_err(|error| anyhow::anyhow!("workspace quota pool key is invalid: {error}"))?;
    if completion.tokens == 0 && completion.requests == 0 && completion.cost_usd.is_none() {
        bail!("workspace quota completion must record tokens, requests, or cost");
    }
    if completion
        .cost_usd
        .is_some_and(|cost| !cost.is_finite() || cost < 0.0)
    {
        bail!("workspace quota completion cost must be finite and non-negative");
    }
    Ok(())
}

fn pool_window_start(window: ResetWindow, now_unix_seconds: u64) -> Result<Option<u64>> {
    match window {
        ResetWindow::None => Ok(None),
        ResetWindow::RollingHours { hours: 0 } => {
            bail!("rolling quota window hours must be greater than zero")
        }
        ResetWindow::RollingHours { hours } => {
            let seconds = u64::from(hours)
                .checked_mul(60 * 60)
                .context("rolling quota window overflowed")?;
            Ok(Some(now_unix_seconds.saturating_sub(seconds)))
        }
        ResetWindow::CalendarMonth => Ok(Some(calendar_month_start(now_unix_seconds)?)),
    }
}

fn calendar_month_start(now_unix_seconds: u64) -> Result<u64> {
    let days = i64::try_from(now_unix_seconds / 86_400)
        .context("calendar quota timestamp is outside the supported range")?;
    let (year, month) = civil_year_month_from_days(days);
    let first_day = days_from_civil(year, month, 1);
    u64::try_from(first_day)
        .context("calendar quota month starts before the unix epoch")?
        .checked_mul(86_400)
        .context("calendar quota month start overflowed")
}

// Gregorian civil-date conversions adapted from the public-domain algorithms
// by Howard Hinnant. Inputs and outputs are whole days relative to 1970-01-01.
fn civil_year_month_from_days(days: i64) -> (i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month)
}

fn days_from_civil(mut year: i64, month: i64, day: i64) -> i64 {
    if month <= 2 {
        year -= 1;
    }
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn journal_subject_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= BudgetLedgerJournalSpec::MAX_SUBJECT_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
}

pub(crate) fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the unix epoch")?
        .as_secs())
}

fn checked_cost_add(left: f64, right: f64) -> Result<f64> {
    let total = left + right;
    if total.is_finite() {
        Ok(total)
    } else {
        bail!("rolling cost consumption overflowed")
    }
}

pub(crate) fn rolling_cost_exceeds(value: f64, limit: f64) -> bool {
    value - limit > f64::EPSILON * value.abs().max(limit.abs()) * 8.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use git2::Repository;
    use std::fs;
    use tempfile::TempDir;

    fn pricing(revision: &str) -> ChargePricing {
        use crate::llm::pricing_contract::{
            price_map_sha256, OperatorPricingContract, PricingScope,
        };
        use crate::supervise::{ChargePricingBasis, PricingContractProvenance};
        let prices = BTreeMap::from([(
            "synthetic-model".to_string(),
            crate::llm::provider::ModelPricing {
                input_usd_per_million_tokens: 2.0,
                output_usd_per_million_tokens: 3.0,
            },
        )]);
        let contract = OperatorPricingContract {
            schema_version: 1,
            contract_id: "synthetic-contract".into(),
            revision: revision.into(),
            effective_date: "2000-01-01".into(),
            valid_through: "9999-12-31".into(),
            source_reference: "urn:synthetic:test-only".into(),
            source_attribution: "Synthetic test rates".into(),
            currency: "USD".into(),
            unit: "per_million_tokens".into(),
            billing: "flat_input_output".into(),
            scopes: vec![PricingScope {
                runtime: crate::runtime_adapter::RuntimeId::Codex,
                model: "synthetic-model".into(),
                account_id: "synthetic-account".into(),
                plan_id: "synthetic-plan".into(),
            }],
            price_map_sha256: price_map_sha256(&prices).unwrap(),
        };
        let validated = contract.validate(&prices).unwrap();
        ChargePricing {
            basis: ChargePricingBasis::OperatorContractEstimate,
            contract: Some(PricingContractProvenance {
                contract,
                normalized_sha256: validated.content_sha256().to_string(),
                plan_id: "synthetic-plan".into(),
            }),
            runtime: Some("codex".into()),
            model: Some("synthetic-model".into()),
        }
    }

    #[test]
    fn pricing_provenance_survives_rolling_replay_recovery_and_contract_changes() {
        use crate::supervise::ChargePricingBasis;
        let (_temp, repo) = repository();
        let first = pricing("revision-1");
        let mut second = pricing("revision-2");
        second.basis = ChargePricingBasis::ConservativeReservation;
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            let held = reservation("first/reservation/1", 40, 1);
            ledger
                .record_reservation_with_pricing(held.clone(), Some(first.clone()))
                .unwrap();
            assert!(ledger
                .record_reservation_with_pricing(held, Some(second.clone()))
                .is_err());
            let terminal = DurableBudgetReconciliation {
                reservation_id: "first/reservation/1".into(),
                tokens: 10,
                requests: 0,
                cost_usd: Some(0.000023),
                pool: None,
                unix_seconds: 2,
            };
            assert!(ledger
                .reconcile_reservation_with_pricing(terminal.clone(), Some(second.clone()))
                .is_err());
            ledger
                .reconcile_reservation_with_pricing(terminal.clone(), Some(first.clone()))
                .unwrap();
            assert_eq!(
                ledger
                    .reconcile_reservation_with_pricing(terminal.clone(), Some(first.clone()))
                    .unwrap(),
                DurableReservationRecordOutcome::AlreadyRecorded
            );
            assert!(ledger
                .reconcile_reservation_with_pricing(terminal, Some(second.clone()))
                .is_err());
            ledger
                .record_reservation_with_pricing(
                    reservation("second/reservation/1", 50, 3),
                    Some(second.clone()),
                )
                .unwrap();
        }
        let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert!(matches!(
            &ledger.events[1],
            BudgetLedgerEvent::ReservationReconciled { pricing: Some(held), .. }
                if held == &first
        ));
        assert!(matches!(
            ledger.events.last().unwrap(),
            BudgetLedgerEvent::ReservationReconciled {
                pricing: Some(held), recovered_after_process_death: true, ..
            } if held == &second
        ));
        let unpriced = ChargePricing {
            basis: ChargePricingBasis::Unpriced,
            ..Default::default()
        };
        let completion = CompletedPoolConsumption {
            completion_id: "unpriced/pool/1".into(),
            pool: pool("codex", ResetWindow::None),
            tokens: 7,
            requests: 1,
            cost_usd: None,
            unix_seconds: unix_now().unwrap(),
        };
        ledger
            .record_completed_pool_consumption_with_pricing(
                completion.clone(),
                Some(unpriced.clone()),
            )
            .unwrap();
        assert_eq!(
            ledger
                .record_completed_pool_consumption_with_pricing(
                    completion.clone(),
                    Some(unpriced.clone()),
                )
                .unwrap(),
            PoolConsumptionRecordOutcome::AlreadyRecorded
        );
        assert!(ledger
            .record_completed_pool_consumption_with_pricing(completion, Some(first.clone()))
            .is_err());
        drop(ledger);
        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert!(matches!(
            reopened.events.last().unwrap(),
            BudgetLedgerEvent::PoolConsume { pricing: Some(held), cost_usd: None, .. }
                if held == &unpriced
        ));
        assert_eq!(
            reopened
                .usage_in_window(u64::MAX, unix_now().unwrap())
                .unwrap()
                .cost_usd,
            None
        );
        // Historical records have no provenance and remain readable without inventing it.
        let legacy: BudgetLedgerEvent = serde_json::from_value(serde_json::json!({
            "kind": "reservation", "version": 1, "reservation_id": "legacy/1",
            "tokens": 10, "unix_seconds": 1
        }))
        .unwrap();
        assert!(matches!(
            legacy,
            BudgetLedgerEvent::Reservation { pricing: None, .. }
        ));
    }

    fn repository() -> (TempDir, PathBuf) {
        let temp = TempDir::new().expect("temporary directory");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize repository");
        (temp, repo)
    }

    fn quota(max_tokens: usize) -> RollingBudgetQuota {
        RollingBudgetQuota {
            max_tokens: Some(max_tokens),
            max_cost_usd: None,
            window_seconds: DEFAULT_ROLLING_WINDOW_SECONDS,
        }
    }

    fn pool(runtime: &str, window: ResetWindow) -> PoolKey {
        PoolKey {
            runtime: crate::optimizer::ids::RuntimeSlug::new(runtime).expect("runtime"),
            account: crate::optimizer::quota_pools::AccountId::new("operator").expect("account"),
            window,
        }
    }

    fn completion(id: &str, pool: PoolKey, tokens: u64, now: u64) -> CompletedPoolConsumption {
        CompletedPoolConsumption {
            completion_id: id.to_string(),
            pool,
            tokens,
            requests: 1,
            cost_usd: Some(tokens as f64 / 100.0),
            unix_seconds: now,
        }
    }

    fn journal_record_paths(repo: &Path) -> Vec<PathBuf> {
        let dir = repo
            .join(".git")
            .join("maco")
            .join("state")
            .join(BUDGET_LEDGER_ROOT_NAME)
            .join(INSTANCE_ID);
        let mut paths = fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("read budget journal {}: {error}", dir.display()))
            .map(|entry| entry.expect("journal entry").path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        name.ends_with(".json")
                            && !name.starts_with('.')
                            && name
                                .trim_end_matches(".json")
                                .bytes()
                                .all(|byte| byte.is_ascii_digit())
                    })
            })
            .collect::<Vec<_>>();
        paths.sort();
        paths
    }

    fn raw_journal(repo: &Path) -> BudgetJournal {
        let authenticator = repository_auth_writer(repo)
            .expect("repository auth writer")
            .into_authenticator()
            .expect("repository authenticator");
        BudgetJournal::open_or_initialize(authenticator, INSTANCE_ID).expect("raw budget journal")
    }

    fn reservation(id: &str, tokens: usize, now: u64) -> DurableBudgetReservation {
        DurableBudgetReservation {
            reservation_id: id.to_string(),
            tokens,
            requests: 0,
            cost_usd: Some(tokens as f64 / 100.0),
            pool: None,
            unix_seconds: now,
        }
    }

    fn reservation_for_pool(
        id: &str,
        tokens: usize,
        pool: PoolKey,
        now: u64,
    ) -> DurableBudgetReservation {
        DurableBudgetReservation {
            reservation_id: id.to_string(),
            tokens,
            requests: 1,
            cost_usd: Some(tokens as f64 / 100.0),
            pool: Some(pool),
            unix_seconds: now,
        }
    }

    fn reconciliation(
        id: &str,
        tokens: usize,
        pool: Option<PoolKey>,
        now: u64,
    ) -> DurableBudgetReconciliation {
        DurableBudgetReconciliation {
            reservation_id: id.to_string(),
            tokens,
            requests: if pool.is_some() { 1 } else { 0 },
            cost_usd: Some(tokens as f64 / 100.0),
            pool,
            unix_seconds: now,
        }
    }

    #[test]
    fn persist_replay_preserves_consumption_across_reopen() {
        let (_temp, repo) = repository();
        {
            let mut ledger =
                WorkspaceBudgetLedger::open_or_create(&repo).expect("create rolling ledger");
            ledger
                .record_consumption("run-a", 40, Some(0.4), 1_000)
                .expect("persist consume");
            ledger
                .record_consumption("run-a", 25, Some(0.25), 1_010)
                .expect("persist second consume");
            let usage = ledger
                .usage_in_window(DEFAULT_ROLLING_WINDOW_SECONDS, 1_020)
                .expect("usage");
            assert_eq!(usage.tokens, 65);
            assert_eq!(usage.cost_usd, Some(0.65));
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).expect("replay rolling ledger");
        let usage = reopened
            .usage_in_window(DEFAULT_ROLLING_WINDOW_SECONDS, 1_020)
            .expect("replayed usage");
        assert_eq!(usage.tokens, 65);
        assert_eq!(usage.cost_usd, Some(0.65));
        assert!(usage.rate_limited_pools.is_empty());
    }

    #[test]
    fn durable_reconciliation_is_atomic_idempotent_and_pool_visible() {
        let (_temp, repo) = repository();
        let key = pool("gpt-5.6-sol", ResetWindow::RollingHours { hours: 1 });
        let reservation_id = "run-a/session-a/reservation/1";
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("create");
            assert_eq!(
                ledger
                    .record_reservation(reservation(reservation_id, 40, 10_000))
                    .expect("reserve"),
                DurableReservationRecordOutcome::Recorded
            );
            let terminal = reconciliation(reservation_id, 12, Some(key.clone()), 10_010);
            assert_eq!(
                ledger
                    .reconcile_reservation(terminal.clone())
                    .expect("reconcile"),
                DurableReservationRecordOutcome::Recorded
            );
            let mut retry = terminal.clone();
            retry.unix_seconds = 10_020;
            assert_eq!(
                ledger
                    .reconcile_reservation(retry)
                    .expect("idempotent reconciliation"),
                DurableReservationRecordOutcome::AlreadyRecorded
            );
            let conflict = reconciliation(reservation_id, 13, Some(key.clone()), 10_020);
            assert!(ledger
                .reconcile_reservation(conflict)
                .expect_err("conflicting reconciliation")
                .to_string()
                .contains("conflicting terminal"));
            assert_eq!(ledger.events.len(), 2, "one reservation and one terminal");
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).expect("reopen");
        let aggregate = reopened.usage_in_window(3_600, 10_100).expect("aggregate");
        assert_eq!(aggregate.tokens, 12);
        assert_eq!(aggregate.cost_usd, Some(0.12));
        let pool_usage = reopened.pool_usage(&key, 10_100).expect("pool usage");
        assert_eq!(pool_usage.tokens, 12);
        assert_eq!(pool_usage.requests, 1);
        assert_eq!(pool_usage.cost_usd, Some(0.12));
        assert_eq!(pool_usage.observation_revision, reservation_id);
    }

    #[cfg(unix)]
    #[test]
    fn settlement_recovers_after_numbered_floor_publication_sync_failure() {
        let (_temp, repo) = repository();
        let id = "run/session/reservation/1";
        let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        ledger.record_reservation(reservation(id, 20, 100)).unwrap();

        // Fail both the append's post-publication sync and its immediate recovery.
        crate::state_journal::fail_next_journal_directory_syncs(2);
        let error = ledger
            .record_reservation_floor(id.into(), 80, 101)
            .unwrap_err();
        assert!(format!("{error:#}").contains("injected checkpoint journal directory sync failure"));
        assert_eq!(journal_record_paths(&repo).len(), 2);
        assert_eq!(ledger.events.len(), 1);

        let settlement = DurableBudgetReconciliation {
            reservation_id: id.into(),
            tokens: 80,
            requests: 0,
            cost_usd: Some(0.2),
            pool: None,
            unix_seconds: 102,
        };
        assert_eq!(
            ledger.reconcile_reservation(settlement.clone()).unwrap(),
            DurableReservationRecordOutcome::Recorded
        );
        assert_eq!(
            ledger.reconcile_reservation(settlement).unwrap(),
            DurableReservationRecordOutcome::AlreadyRecorded
        );
        assert_eq!(ledger.events.len(), 3);
        assert_eq!(journal_record_paths(&repo).len(), 3);
        drop(ledger);
        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        let usage = reopened.usage_in_window(60, 102).unwrap();
        assert_eq!(usage.tokens, 80);
        assert_eq!(usage.cost_usd, Some(0.2));
    }

    #[cfg(unix)]
    #[test]
    fn reconciliation_succeeds_when_numbered_record_is_recovered_after_sync_failure() {
        let (_temp, repo) = repository();
        let id = "run/session/reservation/1";
        let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        ledger.record_reservation(reservation(id, 20, 100)).unwrap();
        let settlement = reconciliation(id, 50, None, 101);

        // The numbered reconciliation lands before the directory sync fails.
        crate::state_journal::fail_next_journal_directory_syncs(1);
        assert_eq!(
            ledger.reconcile_reservation(settlement.clone()).unwrap(),
            DurableReservationRecordOutcome::Recorded
        );
        assert!(ledger.unsettled_reservations().is_empty());
        assert_eq!(journal_record_paths(&repo).len(), 2);
        drop(ledger);

        let mut reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(
            reopened.reconcile_reservation(settlement).unwrap(),
            DurableReservationRecordOutcome::AlreadyRecorded
        );
        assert_eq!(reopened.event_count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn crash_recovery_clears_cost_only_for_a_floor_raised_reservation() {
        let (_temp, repo) = repository();
        let unbumped = "run/session/reservation/unbumped";
        let bumped = "run/session/reservation/bumped";
        let estimate = pricing("revision-1");
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            for id in [unbumped, bumped] {
                ledger
                    .record_reservation_with_pricing(
                        reservation(id, 20, 100),
                        Some(estimate.clone()),
                    )
                    .unwrap();
            }
            ledger
                .record_reservation_floor(bumped.into(), 80, 101)
                .unwrap();
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert!(reopened.unsettled_reservations().is_empty());
        assert!(matches!(
            reopened.reservation_terminal(bumped),
            Some(BudgetLedgerEvent::ReservationReconciled {
                tokens: 80,
                cost_usd: None,
                pricing: Some(ChargePricing { basis: ChargePricingBasis::Unpriced, contract, .. }),
                recovered_after_process_death: true,
                ..
            }) if contract == &estimate.contract
        ));
        assert!(matches!(
            reopened.reservation_terminal(unbumped),
            Some(BudgetLedgerEvent::ReservationReconciled {
                tokens: 20,
                cost_usd: Some(cost),
                pricing: Some(pricing),
                recovered_after_process_death: true,
                ..
            }) if *cost == 0.2 && pricing == &estimate
        ));
        let usage = reopened.usage_in_window(60, unix_now().unwrap()).unwrap();
        assert_eq!(usage.tokens, 100);
        assert_eq!(usage.cost_usd, None);
    }

    #[cfg(unix)]
    #[test]
    fn interleaved_reservation_floors_count_once_and_yield_to_terminals() {
        let (_temp, repo) = repository();
        let a = "run/session/reservation/a";
        let b = "run/session/reservation/b";
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            ledger.record_reservation(reservation(a, 20, 100)).unwrap();
            ledger.record_reservation(reservation(b, 10, 101)).unwrap();
            for (id, tokens, now) in [
                (a, 35, 102),
                (b, 40, 103),
                (a, 75, 104),
                (a, 75, 105),
                (a, 50, 106),
            ] {
                ledger
                    .record_reservation_floor(id.to_string(), tokens, now)
                    .unwrap();
            }
            assert_eq!(ledger.events.len(), 5);

            let pending = ledger.usage_in_window(60, 106).unwrap();
            assert_eq!(pending.tokens, 115);
            assert_eq!(pending.cost_usd, Some(0.20 + 0.10));
            let excluded = BTreeSet::from([a.to_string()]);
            assert_eq!(
                ledger
                    .usage_in_window_excluding(60, 106, &excluded)
                    .unwrap()
                    .tokens,
                40
            );
            let before = ledger.events.len();
            assert!(ledger
                .reconcile_reservation(reconciliation(a, 12, None, 107))
                .is_err());
            assert_eq!(ledger.events.len(), before);
            ledger
                .reconcile_reservation(reconciliation(a, 75, None, 107))
                .unwrap();
            assert_eq!(ledger.usage_in_window(60, 107).unwrap().tokens, 115);
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert!(matches!(
            reopened.events.last(),
            Some(BudgetLedgerEvent::ReservationReconciled {
                reservation_id,
                tokens: 40,
                recovered_after_process_death: true,
                ..
            }) if reservation_id == b
        ));
        let recovered_at = unix_now().unwrap();
        assert_eq!(
            reopened
                .usage_in_window(recovered_at, recovered_at)
                .unwrap()
                .tokens,
            115
        );
    }

    #[cfg(unix)]
    #[test]
    fn floor_raised_reservation_reopens_after_crash_recovery() {
        let (_temp, repo) = repository();
        let id = "run-crashed/session-a/reservation/floor";
        let estimate = pricing("floor-recovery");
        let now = unix_now().unwrap();
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            ledger
                .record_reservation_with_pricing(reservation(id, 20, now), Some(estimate.clone()))
                .unwrap();
            ledger
                .record_reservation_floor(id.to_string(), 38, now)
                .unwrap();
        }

        for operation in [
            "recover floor-raised reservation",
            "replay recovered reservation",
        ] {
            let ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect(operation);
            assert_eq!(ledger.events.len(), 3);
            assert!(ledger.unsettled_reservations().is_empty());
            assert!(matches!(
                ledger.events.last(),
                Some(BudgetLedgerEvent::ReservationReconciled {
                    pricing: Some(recovered_pricing),
                    reservation_id,
                    tokens: 38,
                    cost_usd: None,
                    recovered_after_process_death: true,
                    ..
                }) if reservation_id == id
                    && recovered_pricing.basis == ChargePricingBasis::Unpriced
                    && recovered_pricing.contract == estimate.contract
            ));
            let usage = ledger
                .usage_in_window(DEFAULT_ROLLING_WINDOW_SECONDS, unix_now().unwrap())
                .unwrap();
            assert_eq!(usage.tokens, 38);
            assert_eq!(usage.cost_usd, None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn replay_rejects_reconciliation_below_persisted_floor() {
        let (_temp, repo) = repository();
        let id = "run/session/reservation/floor";
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            ledger.record_reservation(reservation(id, 20, 100)).unwrap();
            ledger
                .record_reservation_floor(id.to_string(), 50, 101)
                .unwrap();
            // Bypass the application write guard to persist an invalid terminal.
            ledger
                .publish(BudgetLedgerEvent::ReservationReconciled {
                    version: LEDGER_FORMAT_VERSION,
                    pricing: None,
                    reservation_id: id.to_string(),
                    tokens: 12,
                    requests: 0,
                    cost_usd: Some(0.12),
                    pool: None,
                    unix_seconds: 102,
                    recovered_after_process_death: false,
                })
                .unwrap();
        }

        let error = WorkspaceBudgetLedger::open_or_create(&repo)
            .expect_err("replay must reject a terminal below the persisted floor");
        assert!(
            format!("{error:#}").contains("settles below its persisted floor"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn unresolved_reservation_recovers_conservatively_and_ages_out() {
        let (_temp, repo) = repository();
        let reservation_id = "run-crashed/session-a/reservation/1";
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("create");
            ledger
                .record_reservation(reservation(reservation_id, 40, 1))
                .expect("reserve before crash");
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).expect("recover");
        let recovered_at = unix_now().expect("current timestamp");
        assert_eq!(reopened.events.len(), 2, "one recovery terminal appended");
        assert!(matches!(
            reopened.events.last(),
            Some(BudgetLedgerEvent::ReservationReconciled {
                reservation_id: recovered_id,
                tokens: 40,
                requests: 0,
                pool: None,
                recovered_after_process_death: true,
                ..
            }) if recovered_id == reservation_id
        ));
        assert_eq!(
            reopened
                .usage_in_window(DEFAULT_ROLLING_WINDOW_SECONDS, recovered_at)
                .expect("recovered usage")
                .tokens,
            40
        );
        assert_eq!(
            reopened
                .usage_in_window(
                    DEFAULT_ROLLING_WINDOW_SECONDS,
                    recovered_at + DEFAULT_ROLLING_WINDOW_SECONDS + 1,
                )
                .expect("aged usage")
                .tokens,
            0
        );
        drop(reopened);

        let idempotent_reopen =
            WorkspaceBudgetLedger::open_or_create(&repo).expect("idempotent reopen");
        assert_eq!(
            idempotent_reopen.events.len(),
            2,
            "reopen must not append a second terminal"
        );
    }

    #[test]
    fn unresolved_reservation_recovers_recorded_pool_and_request_attribution() {
        let (_temp, repo) = repository();
        let reservation_id = "run-crashed/session-a/reservation/pool";
        let key = pool("codex", ResetWindow::None);
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("create");
            ledger
                .record_reservation(reservation_for_pool(reservation_id, 40, key.clone(), 1))
                .expect("reserve before crash with pool attribution");
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).expect("recover");
        assert!(matches!(
            reopened.events.last(),
            Some(BudgetLedgerEvent::ReservationReconciled {
                reservation_id: recovered_id,
                tokens: 40,
                requests: 1,
                pool: Some(recovered_pool),
                recovered_after_process_death: true,
                ..
            }) if recovered_id == reservation_id && recovered_pool == &key
        ));
        let recovered_at = unix_now().expect("current timestamp");
        let pool_usage = reopened.pool_usage(&key, recovered_at).expect("pool usage");
        assert_eq!(pool_usage.tokens, 40);
        assert_eq!(pool_usage.requests, 1);
    }

    #[test]
    fn replay_rejects_duplicate_unknown_and_conflicting_reservation_events() {
        let (_duplicate_temp, duplicate_repo) = repository();
        {
            let mut journal = raw_journal(&duplicate_repo);
            let event = BudgetLedgerEvent::Reservation {
                version: LEDGER_FORMAT_VERSION,
                pricing: None,
                reservation_id: "duplicate/reservation/1".to_string(),
                tokens: 10,
                requests: 0,
                cost_usd: None,
                pool: None,
                unix_seconds: 100,
            };
            journal
                .append(event.phase(), event.subject(), &event)
                .expect("first reservation");
            journal
                .append(event.phase(), event.subject(), &event)
                .expect("duplicate reservation");
        }
        assert!(WorkspaceBudgetLedger::open_or_create(&duplicate_repo)
            .expect_err("duplicate reservation must fail closed")
            .to_string()
            .contains("duplicate reservation"));

        let (_unknown_temp, unknown_repo) = repository();
        {
            let mut journal = raw_journal(&unknown_repo);
            let event = BudgetLedgerEvent::ReservationReconciled {
                version: LEDGER_FORMAT_VERSION,
                pricing: None,
                reservation_id: "unknown/reservation/1".to_string(),
                tokens: 10,
                requests: 0,
                cost_usd: None,
                pool: None,
                unix_seconds: 100,
                recovered_after_process_death: false,
            };
            journal
                .append(event.phase(), event.subject(), &event)
                .expect("unknown terminal");
        }
        assert!(WorkspaceBudgetLedger::open_or_create(&unknown_repo)
            .expect_err("unknown terminal must fail closed")
            .to_string()
            .contains("unknown reservation"));

        let (_terminal_temp, terminal_repo) = repository();
        {
            let mut journal = raw_journal(&terminal_repo);
            let reservation = BudgetLedgerEvent::Reservation {
                version: LEDGER_FORMAT_VERSION,
                pricing: None,
                reservation_id: "terminal/reservation/1".to_string(),
                tokens: 10,
                requests: 0,
                cost_usd: None,
                pool: None,
                unix_seconds: 100,
            };
            let first = BudgetLedgerEvent::ReservationReconciled {
                version: LEDGER_FORMAT_VERSION,
                pricing: None,
                reservation_id: "terminal/reservation/1".to_string(),
                tokens: 4,
                requests: 0,
                cost_usd: None,
                pool: None,
                unix_seconds: 101,
                recovered_after_process_death: false,
            };
            let conflicting = BudgetLedgerEvent::ReservationReconciled {
                version: LEDGER_FORMAT_VERSION,
                pricing: None,
                reservation_id: "terminal/reservation/1".to_string(),
                tokens: 5,
                requests: 0,
                cost_usd: None,
                pool: None,
                unix_seconds: 102,
                recovered_after_process_death: false,
            };
            for event in [reservation, first, conflicting] {
                journal
                    .append(event.phase(), event.subject(), &event)
                    .expect("append replay fixture");
            }
        }
        assert!(WorkspaceBudgetLedger::open_or_create(&terminal_repo)
            .expect_err("conflicting terminals must fail closed")
            .to_string()
            .contains("duplicate or conflicting terminal"));
    }

    #[test]
    fn durable_reservation_refuses_without_terminal_journal_capacity() {
        let (_temp, repo) = repository();
        let ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("create");
        assert!(ledger
            .ensure_append_capacity(BudgetLedgerJournalSpec::MAX_RECORDS)
            .expect_err("terminal capacity must be reserved")
            .to_string()
            .contains("insufficient record capacity"));
    }

    #[cfg(unix)]
    #[test]
    fn durable_reservation_preserves_stop_floor_and_terminal_capacity() {
        let limit = BudgetLedgerJournalSpec::MAX_RECORDS;
        let now = unix_now().unwrap();
        let history = BudgetLedgerEvent::Consume {
            version: LEDGER_FORMAT_VERSION,
            run_id: "history".into(),
            tokens: 1,
            cost_usd: None,
            unix_seconds: now,
        };
        for padding in [1, 0] {
            let (_temp, repo) = repository();
            let existing = limit - 3 + padding;
            {
                let mut journal = raw_journal(&repo);
                for _ in 0..existing {
                    journal
                        .append(history.phase(), history.subject(), &history)
                        .unwrap();
                }
            }

            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            let id = "last/reservation/1";
            let admission = ledger.record_reservation(reservation(id, 20, now));
            if padding == 1 {
                assert!(admission.unwrap_err().is::<BudgetJournalCapacityError>());
                assert_eq!(ledger.event_count(), limit - 2);
                continue;
            }

            assert_eq!(
                admission.unwrap(),
                DurableReservationRecordOutcome::Recorded
            );
            assert_eq!(ledger.event_count(), limit - 2);
            assert!(ledger
                .record_reservation_floor(id.into(), 40, now)
                .unwrap_err()
                .is::<BudgetJournalCapacityError>());
            ledger
                .record_stop_reservation_floor(id.into(), 40, now, 0)
                .unwrap();
            assert_eq!(ledger.event_count(), limit - 1);
            drop(ledger);

            let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            assert_eq!(recovered.event_count(), limit);
            assert!(recovered.unsettled_reservations().is_empty());
            assert_eq!(
                recovered
                    .usage_in_window(DEFAULT_ROLLING_WINDOW_SECONDS, unix_now().unwrap())
                    .unwrap()
                    .tokens,
                existing + 40
            );
            drop(recovered);
            assert_eq!(
                WorkspaceBudgetLedger::open_or_create(&repo)
                    .unwrap()
                    .event_count(),
                limit
            );
        }
    }

    #[test]
    fn completed_pool_consumption_is_idempotent_and_feeds_legacy_aggregate() {
        let (_temp, repo) = repository();
        let key = pool("gpt-5.6-sol", ResetWindow::RollingHours { hours: 1 });
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("create");
            assert_eq!(
                ledger
                    .record_completed_pool_consumption(completion(
                        "run-a/reservation/1",
                        key.clone(),
                        25,
                        10_000,
                    ))
                    .expect("record"),
                PoolConsumptionRecordOutcome::Recorded
            );
            let mut retried = completion("run-a/reservation/1", key.clone(), 25, 10_010);
            retried.unix_seconds = 10_010;
            assert_eq!(
                ledger
                    .record_completed_pool_consumption(retried)
                    .expect("idempotent retry"),
                PoolConsumptionRecordOutcome::AlreadyRecorded
            );
            let mismatch = completion("run-a/reservation/1", key.clone(), 26, 10_000);
            assert!(ledger
                .record_completed_pool_consumption(mismatch)
                .expect_err("mismatched retry")
                .to_string()
                .contains("different data"));
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).expect("reopen");
        let usage = reopened.pool_usage(&key, 10_100).expect("pool usage");
        assert_eq!(usage.tokens, 25);
        assert_eq!(usage.requests, 1);
        assert_eq!(usage.cost_usd, Some(0.25));
        assert_eq!(usage.observation_revision, "run-a/reservation/1");
        let aggregate = reopened.usage_in_window(3_600, 10_100).expect("aggregate");
        assert_eq!(aggregate.tokens, 25);
        assert_eq!(aggregate.cost_usd, Some(0.25));
    }

    #[test]
    fn pool_windows_and_selector_projection_use_only_matching_completed_events() {
        let (_temp, repo) = repository();
        let rolling = pool("rolling", ResetWindow::RollingHours { hours: 1 });
        let monthly = pool("monthly", ResetWindow::CalendarMonth);
        let completion_id = format!(
            "nested-driver-test-{}/session/{}/reservation/1",
            "a".repeat(64),
            "b".repeat(64)
        );
        let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("create");
        ledger
            .record_completed_pool_consumption(completion(
                "old/reservation/1",
                rolling.clone(),
                40,
                1_000,
            ))
            .expect("old rolling");
        ledger
            .record_completed_pool_consumption(completion(
                &completion_id,
                rolling.clone(),
                12,
                10_000,
            ))
            .expect("new rolling");
        ledger
            .record_completed_pool_consumption(completion(
                "month/reservation/1",
                monthly.clone(),
                9,
                2_700_000,
            ))
            .expect("monthly");
        assert_eq!(
            ledger.pool_usage(&rolling, 10_000).expect("rolling").tokens,
            12
        );
        assert_eq!(
            ledger
                .pool_usage(&monthly, 3_000_000)
                .expect("monthly")
                .tokens,
            9
        );
        assert_eq!(
            calendar_month_start(3_000_000).expect("February 1970"),
            2_678_400
        );

        let config = QuotaConfig {
            version: crate::optimizer::quota_pools::QUOTA_CONFIG_VERSION,
            pools: vec![crate::optimizer::quota_pools::EntitlementDescriptor {
                runtime: rolling.runtime.clone(),
                account: rolling.account.clone(),
                pool_kind: crate::optimizer::quota_pools::PoolKind::Metered,
                window: rolling.window,
                nominal_capacity: crate::optimizer::quota_pools::NominalCapacity::Unknown,
                rate_limits: crate::optimizer::quota_pools::RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: crate::optimizer::quota_pools::ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: Some(1),
            }],
        };
        let projection = ledger
            .quota_consumption_ledger(&config, 10_000)
            .expect("authenticated projection");
        let entry = projection.entries.get(&rolling).expect("rolling entry");
        assert_eq!(entry.tokens, 12);
        assert_eq!(entry.requests, 1);
        assert_eq!(
            entry.observation_revision,
            format!(
                "sha256:{}",
                crate::artifacts::state_auth::sha256_hex(completion_id.as_bytes())
            )
        );
        assert_eq!(
            entry.source,
            crate::optimizer::quota_pools::ConsumptionSource::LocalObserved
        );
    }

    #[test]
    fn window_excludes_consumption_outside_the_rolling_horizon() {
        let (_temp, repo) = repository();
        let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("ledger");
        ledger
            .record_consumption("run-old", 90, None, 100)
            .expect("old consume");
        ledger
            .record_consumption("run-new", 12, None, 10_000)
            .expect("new consume");
        let usage = ledger
            .usage_in_window(1_000, 10_000)
            .expect("windowed usage");
        assert_eq!(usage.tokens, 12);
    }

    #[test]
    fn corrupt_pool_journal_fails_closed_on_replay() {
        let (_temp, repo) = repository();
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("create");
            ledger
                .record_completed_pool_consumption(completion(
                    "run-a/reservation/1",
                    pool("codex", ResetWindow::None),
                    10,
                    50,
                ))
                .expect("persist");
        }
        let record = journal_record_paths(&repo)
            .into_iter()
            .next()
            .expect("published record");
        fs::write(&record, b"{\"version\":1}\n").expect("tamper record");
        let error = WorkspaceBudgetLedger::open_or_create(&repo)
            .expect_err("tampered journal must fail closed");
        let message = format!("{error:#}");
        assert!(
            message.contains("workspace rolling budget journal is corrupt or unavailable"),
            "missing workspace journal corruption cause: {message}"
        );
        assert!(
            message.contains("workspace_rolling_budget first record locator is malformed"),
            "missing locator-malformed cause: {message}"
        );
    }

    #[test]
    fn rate_limit_latches_the_pool_until_the_window() {
        let (_temp, repo) = repository();
        {
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("create");
            ledger
                .record_rate_limited(DEFAULT_RATE_LIMIT_POOL, "cooldown", 60, 500)
                .expect("latch");
            let latch = ledger
                .active_rate_limit(DEFAULT_RATE_LIMIT_POOL, 520)
                .expect("active latch");
            assert_eq!(latch.until_unix_seconds, 560);
            assert!(ledger
                .active_rate_limit(DEFAULT_RATE_LIMIT_POOL, 560)
                .is_none());
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).expect("replay latch");
        assert!(reopened
            .active_rate_limit(DEFAULT_RATE_LIMIT_POOL, 559)
            .is_some());
        let usage = reopened.usage_in_window(60, 520).expect("usage");
        assert_eq!(usage.rate_limited_pools, vec![DEFAULT_RATE_LIMIT_POOL]);
    }

    #[test]
    fn bound_provider_rate_limit_records_and_unbound_rate_limit_fails_closed() {
        let (_temp, repo) = repository();
        let error = ProviderError::RateLimited("retry later".to_string());
        assert!(provider_error_is_rate_limited(&error));
        assert!(record_bound_provider_error(&error)
            .expect_err("unbound rate limit must fail closed")
            .to_string()
            .contains("no workspace rolling budget bound"));

        let _guard = bind_rolling_budget(&repo, quota(1_000), "run-bound").expect("bind");
        record_bound_provider_error(&error).expect("record bound rate limit");
        drop(_guard);

        let ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("reopen");
        assert!(ledger
            .active_rate_limit(DEFAULT_RATE_LIMIT_POOL, unix_now().expect("now"))
            .is_some());
    }

    #[test]
    fn bound_provider_recording_failure_preserves_typed_source_and_named_context() {
        let detail = "retry after 60 seconds";
        let error = record_bound_provider_error_preserving_source(ProviderError::RateLimited(
            detail.to_string(),
        ));

        assert_eq!(
            error.downcast_ref::<ProviderError>(),
            Some(&ProviderError::RateLimited(detail.to_string()))
        );
        let message = format!("{error:#}");
        assert!(message
            .contains("failed to record provider error on bound workspace rolling budget ledger"));
        assert!(message.contains("no workspace rolling budget bound"));
    }

    #[test]
    fn quota_validation_rejects_nonsense() {
        assert!(RollingBudgetQuota {
            max_tokens: None,
            max_cost_usd: None,
            window_seconds: DEFAULT_ROLLING_WINDOW_SECONDS,
        }
        .validate()
        .is_err());
        assert!(RollingBudgetQuota {
            max_tokens: Some(0),
            max_cost_usd: None,
            window_seconds: 10,
        }
        .validate()
        .is_err());
        assert!(RollingBudgetQuota {
            max_tokens: None,
            max_cost_usd: Some(f64::NAN),
            window_seconds: 10,
        }
        .validate()
        .is_err());
    }
}
