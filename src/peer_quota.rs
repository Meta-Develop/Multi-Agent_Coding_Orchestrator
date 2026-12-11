//! Coordinator-owned, account-wide peer quota accounting.
//!
//! The coordinator must serialize operations on ONE authoritative ledger and
//! durably publish each successful mutation before dispatching work or returning
//! a receipt. A peer's cached copy is never an admission authority. Transport,
//! authentication, durable storage, and quota-window reconciliation are supplied
//! by the coordinator; this module is the deterministic accounting contract.
//!
//! All identities are nonzero numeric references allocated by that authority.
//! Resolve account/host labels outside this module: never derive separate account
//! IDs for different hosts using the same subscription. Numeric references and
//! closed schemas deliberately provide no storage for credentials, arbitrary
//! labels, auth payloads, or error text from an untrusted service.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub mod authority;

/// Fixed, credential-free failures. Messages describe the recovery action and
/// never echo a request, serialized input, or transport error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(deny_unknown_fields)]
pub enum PeerQuotaError {
    #[error("shared ledger unavailable; restore coordinator connectivity and reload authoritative state")]
    LedgerUnavailable,
    #[error("shared ledger corrupt; restore and reconcile authoritative account usage")]
    LedgerCorrupt,
    #[error("account usage snapshot stale; reconcile usage at the coordinator before retrying")]
    LedgerStale,
    #[error("clock skew detected; synchronize the coordinator clock before retrying")]
    ClockSkew,
    #[error("account absent; reconcile this account at the coordinator before retrying")]
    AccountUnknown,
    #[error("account quota exhausted; wait for settlement or reconcile a new quota window")]
    QuotaExhausted,
    #[error("invalid request; use nonzero numeric references and a positive reservation")]
    InvalidRequest,
    #[error(
        "reservation already exists with different parameters; use a new reservation reference"
    )]
    ReservationConflict,
    #[error("reservation already settled; use a new reservation reference for new work")]
    AlreadySettled,
    #[error("reservation absent; recover the coordinator admission receipt before settling")]
    ReservationUnknown,
    #[error("settlement conflicts with the recorded host or usage; reconcile at the coordinator")]
    SettlementConflict,
    #[error("usage arithmetic overflow; reconcile authoritative account accounting")]
    ArithmeticOverflow,
    #[error("shared quota authority identity changed; restore the explicitly trusted coordinator binding")]
    AuthorityMismatch,
    #[error("reservation was already claimed; recover its dispatch instead of launching it again")]
    AlreadyClaimed,
    #[error("final usage requires a durable dispatch claim")]
    ReservationNotClaimed,
    #[error("shared quota storage is unsupported on this platform")]
    UnsupportedPlatform,
}

/// Units are integers in a single coordinator-configured accounting unit and
/// quota window. The request cannot override the account's ceiling or freshness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerAdmissionRequest {
    pub account_id: u64,
    pub host_id: u64,
    pub reservation_id: u64,
    pub reserved_units: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PeerAdmissionDecision {
    Admitted(PeerAdmissionRequest),
    Refused(PeerQuotaError),
}

/// Final cumulative usage for one reservation, including zero for cancelled
/// work. Partial reports must retain their reservation until a final settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerUsageSettlement {
    pub account_id: u64,
    pub host_id: u64,
    pub reservation_id: u64,
    pub actual_units: u64,
}

/// Immutable settlement receipt. Replayed identical settlements return this
/// original receipt without charging twice; changed replays are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerUsageReceipt {
    pub settlement: PeerUsageSettlement,
    pub reserved_units: u64,
    pub combined_used_units: u64,
    pub remaining_reserved_units: u64,
    pub settled_at_secs: u64,
}

/// One account's combined usage and all hosts' pending work. Private fields
/// prevent callers from releasing reservations or granting per-host allowances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountQuotaState {
    quota_limit: u64,
    used_units: u64,
    observed_at_secs: u64,
    updated_at_secs: u64,
    #[serde(deserialize_with = "unique_map")]
    reservations: BTreeMap<u64, PeerAdmissionRequest>,
    #[serde(deserialize_with = "unique_map")]
    settlements: BTreeMap<u64, PeerUsageReceipt>,
}

impl AccountQuotaState {
    /// Initialize only from reconciled, authoritative usage for this window.
    /// Usage above the ceiling is retained, so future admissions fail closed.
    pub fn new(quota_limit: u64, used_units: u64, observed_at_secs: u64) -> Self {
        Self {
            quota_limit,
            used_units,
            observed_at_secs,
            updated_at_secs: observed_at_secs,
            reservations: BTreeMap::new(),
            settlements: BTreeMap::new(),
        }
    }

    pub fn used_units(&self) -> u64 {
        self.used_units
    }

    pub fn quota_limit(&self) -> u64 {
        self.quota_limit
    }

    pub fn reserved_units(&self) -> Result<u64, PeerQuotaError> {
        self.reservations.values().try_fold(0_u64, |sum, item| {
            sum.checked_add(item.reserved_units)
                .ok_or(PeerQuotaError::ArithmeticOverflow)
        })
    }
}

/// The sole admission authority for a coordinator, keyed strictly by account.
/// No automatic creation/reset occurs when state is missing, stale, or corrupt.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedQuotaLedger {
    max_staleness_secs: u64,
    max_clock_skew_secs: u64,
    #[serde(deserialize_with = "unique_map")]
    accounts: BTreeMap<u64, AccountQuotaState>,
}

impl SharedQuotaLedger {
    pub fn new(
        max_staleness_secs: u64,
        max_clock_skew_secs: u64,
        accounts: BTreeMap<u64, AccountQuotaState>,
    ) -> Result<Self, PeerQuotaError> {
        let ledger = Self {
            max_staleness_secs,
            max_clock_skew_secs,
            accounts,
        };
        ledger.validate()?;
        Ok(ledger)
    }

    /// Fail closed on missing, malformed, credential-bearing, or inconsistent
    /// snapshots. Parse diagnostics are discarded to avoid echoing auth payloads.
    pub fn from_json(snapshot: Option<&str>) -> Result<Self, PeerQuotaError> {
        let snapshot = snapshot.ok_or(PeerQuotaError::LedgerUnavailable)?;
        let ledger: Self =
            serde_json::from_str(snapshot).map_err(|_| PeerQuotaError::LedgerCorrupt)?;
        ledger.validate()?;
        Ok(ledger)
    }

    pub fn account(&self, account_id: u64) -> Option<&AccountQuotaState> {
        self.accounts.get(&account_id)
    }

    /// Refresh a window from a trusted, account-wide observation. Refreshes can
    /// only tighten the ceiling and increase accounted usage; they never mint
    /// capacity, discard uncertain work, or silently roll to another window.
    /// Provisioning a new window requires an explicit administrative migration.
    pub fn reconcile_account(
        &mut self,
        account_id: u64,
        quota_limit: u64,
        observed_used_units: u64,
        observed_at_secs: u64,
    ) -> Result<(), PeerQuotaError> {
        self.validate()?;
        let state = self
            .accounts
            .get_mut(&account_id)
            .ok_or(PeerQuotaError::AccountUnknown)?;
        if observed_at_secs <= state.observed_at_secs || observed_at_secs < state.updated_at_secs {
            return Err(PeerQuotaError::ClockSkew);
        }
        let used = state.used_units.max(observed_used_units);
        used.checked_add(state.reserved_units()?)
            .ok_or(PeerQuotaError::ArithmeticOverflow)?;
        state.quota_limit = state.quota_limit.min(quota_limit);
        state.used_units = used;
        state.observed_at_secs = observed_at_secs;
        state.updated_at_secs = observed_at_secs;
        Ok(())
    }

    fn validate(&self) -> Result<(), PeerQuotaError> {
        if self.max_staleness_secs == 0 || self.max_clock_skew_secs > self.max_staleness_secs {
            return Err(PeerQuotaError::LedgerCorrupt);
        }
        for (&account_id, state) in &self.accounts {
            if account_id == 0 || state.updated_at_secs < state.observed_at_secs {
                return Err(PeerQuotaError::LedgerCorrupt);
            }
            let pending = state.reserved_units()?;
            state
                .used_units
                .checked_add(pending)
                .ok_or(PeerQuotaError::ArithmeticOverflow)?;
            for (&id, request) in &state.reservations {
                if !valid_request(*request)
                    || request.account_id != account_id
                    || request.reservation_id != id
                    || state.settlements.contains_key(&id)
                {
                    return Err(PeerQuotaError::LedgerCorrupt);
                }
            }
            let mut settled_units = 0_u64;
            for (&id, receipt) in &state.settlements {
                let settlement = receipt.settlement;
                settled_units = settled_units
                    .checked_add(settlement.actual_units)
                    .ok_or(PeerQuotaError::LedgerCorrupt)?;
                if settled_units > state.used_units {
                    return Err(PeerQuotaError::LedgerCorrupt);
                }
                if settlement.account_id != account_id
                    || settlement.host_id == 0
                    || id == 0
                    || settlement.reservation_id != id
                    || receipt.reserved_units == 0
                    || receipt.combined_used_units < settlement.actual_units
                    || receipt.combined_used_units > state.used_units
                    || receipt.settled_at_secs > state.updated_at_secs
                    || receipt
                        .combined_used_units
                        .checked_add(receipt.remaining_reserved_units)
                        .is_none()
                {
                    return Err(PeerQuotaError::LedgerCorrupt);
                }
            }
        }
        Ok(())
    }

    fn check_clock(&self, state: &AccountQuotaState, now: u64) -> Result<(), PeerQuotaError> {
        if state.updated_at_secs.saturating_sub(now) > self.max_clock_skew_secs {
            return Err(PeerQuotaError::ClockSkew);
        }
        Ok(())
    }

    fn admit(
        &mut self,
        request: PeerAdmissionRequest,
        now: u64,
    ) -> Result<PeerAdmissionRequest, PeerQuotaError> {
        self.validate()?;
        if !valid_request(request) {
            return Err(PeerQuotaError::InvalidRequest);
        }
        let state = self
            .accounts
            .get(&request.account_id)
            .ok_or(PeerQuotaError::AccountUnknown)?;
        self.check_clock(state, now)?;
        if now.saturating_sub(state.observed_at_secs) > self.max_staleness_secs {
            return Err(PeerQuotaError::LedgerStale);
        }
        if state.settlements.contains_key(&request.reservation_id) {
            return Err(PeerQuotaError::AlreadySettled);
        }
        let committed = state
            .used_units
            .checked_add(state.reserved_units()?)
            .ok_or(PeerQuotaError::ArithmeticOverflow)?;
        // An overrun disproves the configured dispatch bound for this account.
        // Keep the latch for the window, including across snapshot refreshes.
        if state
            .settlements
            .values()
            .any(|receipt| receipt.settlement.actual_units > receipt.reserved_units)
        {
            return Err(PeerQuotaError::QuotaExhausted);
        }
        if let Some(existing) = state.reservations.get(&request.reservation_id) {
            if *existing != request {
                return Err(PeerQuotaError::ReservationConflict);
            }
            if committed > state.quota_limit {
                return Err(PeerQuotaError::QuotaExhausted);
            }
            return Ok(*existing);
        }
        let total = committed
            .checked_add(request.reserved_units)
            .ok_or(PeerQuotaError::ArithmeticOverflow)?;
        if total > state.quota_limit {
            return Err(PeerQuotaError::QuotaExhausted);
        }
        // Every fallible check precedes mutation; a refusal cannot free capacity.
        let state = self
            .accounts
            .get_mut(&request.account_id)
            .ok_or(PeerQuotaError::AccountUnknown)?;
        state.reservations.insert(request.reservation_id, request);
        state.updated_at_secs = state.updated_at_secs.max(now);
        Ok(request)
    }

    fn settle(
        &mut self,
        settlement: PeerUsageSettlement,
        now: u64,
    ) -> Result<PeerUsageReceipt, PeerQuotaError> {
        self.validate()?;
        if settlement.account_id == 0 || settlement.host_id == 0 || settlement.reservation_id == 0 {
            return Err(PeerQuotaError::InvalidRequest);
        }
        let state = self
            .accounts
            .get(&settlement.account_id)
            .ok_or(PeerQuotaError::AccountUnknown)?;
        self.check_clock(state, now)?;
        if let Some(receipt) = state.settlements.get(&settlement.reservation_id) {
            return if receipt.settlement == settlement {
                Ok(*receipt)
            } else {
                Err(PeerQuotaError::SettlementConflict)
            };
        }
        let reservation = state
            .reservations
            .get(&settlement.reservation_id)
            .ok_or(PeerQuotaError::ReservationUnknown)?;
        if reservation.host_id != settlement.host_id {
            return Err(PeerQuotaError::SettlementConflict);
        }
        let used = state
            .used_units
            .checked_add(settlement.actual_units)
            .ok_or(PeerQuotaError::ArithmeticOverflow)?;
        let pending = state
            .reserved_units()?
            .checked_sub(reservation.reserved_units)
            .ok_or(PeerQuotaError::LedgerCorrupt)?;
        used.checked_add(pending)
            .ok_or(PeerQuotaError::ArithmeticOverflow)?;
        let receipt = PeerUsageReceipt {
            settlement,
            reserved_units: reservation.reserved_units,
            combined_used_units: used,
            remaining_reserved_units: pending,
            settled_at_secs: state.updated_at_secs.max(now),
        };
        let state = self
            .accounts
            .get_mut(&settlement.account_id)
            .ok_or(PeerQuotaError::AccountUnknown)?;
        state.used_units = used;
        state.updated_at_secs = receipt.settled_at_secs;
        state.reservations.remove(&settlement.reservation_id);
        state.settlements.insert(settlement.reservation_id, receipt);
        // Record actual overruns, even beyond the ceiling. Never hide usage by
        // capping it at the reservation. Settlement never renews snapshot TTL.
        Ok(receipt)
    }
}

/// Call only at the coordinator with exclusive access to authoritative state.
/// Missing/unreachable storage is represented by `None`, never an empty ledger.
/// All peer work is checked conservatively, including model-bearing work.
pub fn admit_peer_work(
    ledger: Option<&mut SharedQuotaLedger>,
    request: PeerAdmissionRequest,
    now_secs: u64,
) -> PeerAdmissionDecision {
    match ledger
        .ok_or(PeerQuotaError::LedgerUnavailable)
        .and_then(|ledger| ledger.admit(request, now_secs))
    {
        Ok(reservation) => PeerAdmissionDecision::Admitted(reservation),
        Err(reason) => PeerAdmissionDecision::Refused(reason),
    }
}

/// Final settlement is permitted on stale snapshots to account for completed
/// work, but cannot make stale state eligible for new admission.
pub fn settle_peer_usage(
    ledger: Option<&mut SharedQuotaLedger>,
    settlement: PeerUsageSettlement,
    now_secs: u64,
) -> Result<PeerUsageReceipt, PeerQuotaError> {
    ledger
        .ok_or(PeerQuotaError::LedgerUnavailable)?
        .settle(settlement, now_secs)
}

fn valid_request(request: PeerAdmissionRequest) -> bool {
    request.account_id != 0
        && request.host_id != 0
        && request.reservation_id != 0
        && request.reserved_units != 0
}

// serde's ordinary BTreeMap decoding silently replaces duplicate keys. A
// corrupted snapshot must not silently drop an account or pending reservation.
fn unique_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<u64, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct UniqueMap<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for UniqueMap<V> {
        type Value = BTreeMap<u64, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of unique numeric references")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut access: A,
        ) -> Result<Self::Value, A::Error> {
            let mut map = BTreeMap::new();
            while let Some((key, value)) = access.next_entry()? {
                if map.insert(key, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate numeric reference"));
                }
            }
            Ok(map)
        }
    }
    deserializer.deserialize_map(UniqueMap(std::marker::PhantomData))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const ACCOUNT: u64 = 1;
    // Non-secret coordinator references for the peers labelled host-a/host-b.
    const HOST_A: u64 = 11;
    const HOST_B: u64 = 12;

    fn ledger() -> SharedQuotaLedger {
        SharedQuotaLedger::new(
            60,
            2,
            BTreeMap::from([(ACCOUNT, AccountQuotaState::new(100, 20, 1_000))]),
        )
        .unwrap()
    }

    fn request(host_id: u64, reservation_id: u64, reserved_units: u64) -> PeerAdmissionRequest {
        PeerAdmissionRequest {
            account_id: ACCOUNT,
            host_id,
            reservation_id,
            reserved_units,
        }
    }

    fn settlement(request: PeerAdmissionRequest, actual_units: u64) -> PeerUsageSettlement {
        PeerUsageSettlement {
            account_id: request.account_id,
            host_id: request.host_id,
            reservation_id: request.reservation_id,
            actual_units,
        }
    }

    fn admit(ledger: &mut SharedQuotaLedger, request: PeerAdmissionRequest, now: u64) {
        assert_eq!(
            admit_peer_work(Some(ledger), request, now),
            PeerAdmissionDecision::Admitted(request)
        );
    }

    #[test]
    fn hosts_share_one_account_ceiling_including_pending_reservations() {
        let mut ledger = ledger();
        let host_a = request(HOST_A, 1, 60);
        admit(&mut ledger, host_a, 1_000);
        assert_eq!(
            admit_peer_work(Some(&mut ledger), request(HOST_B, 2, 21), 1_001),
            PeerAdmissionDecision::Refused(PeerQuotaError::QuotaExhausted)
        );
        admit(&mut ledger, request(HOST_B, 2, 20), 1_001);
        assert_eq!(ledger.account(ACCOUNT).unwrap().reserved_units(), Ok(80));
        for host in [HOST_A, HOST_B] {
            assert_eq!(
                admit_peer_work(Some(&mut ledger), request(host, 3, 1), 1_002),
                PeerAdmissionDecision::Refused(PeerQuotaError::QuotaExhausted)
            );
        }
        assert_eq!(ledger.accounts.len(), 1);
    }

    #[test]
    fn settlement_releases_deltas_and_replays_do_not_double_charge() {
        let mut ledger = ledger();
        let a = request(HOST_A, 1, 60);
        let b = request(HOST_B, 2, 20);
        admit(&mut ledger, a, 1_000);
        admit(&mut ledger, b, 1_000);
        let receipt = settle_peer_usage(Some(&mut ledger), settlement(a, 35), 1_001).unwrap();
        assert_eq!(receipt.reserved_units, 60);
        assert_eq!(receipt.combined_used_units, 55);
        assert_eq!(receipt.remaining_reserved_units, 20);
        assert_eq!(
            settle_peer_usage(Some(&mut ledger), settlement(a, 35), 1_002),
            Ok(receipt)
        );
        admit(&mut ledger, request(HOST_A, 3, 25), 1_002);
        let receipt = settle_peer_usage(Some(&mut ledger), settlement(b, 0), 1_003).unwrap();
        assert_eq!(receipt.combined_used_units, 55);
        assert_eq!(receipt.remaining_reserved_units, 25);
        assert_eq!(
            admit_peer_work(Some(&mut ledger), a, 1_003),
            PeerAdmissionDecision::Refused(PeerQuotaError::AlreadySettled)
        );
    }

    #[test]
    fn actual_overruns_are_recorded_and_block_further_admission() {
        let mut ledger = ledger();
        let a = request(HOST_A, 1, 30);
        admit(&mut ledger, a, 1_000);
        let receipt = settle_peer_usage(Some(&mut ledger), settlement(a, 90), 1_001).unwrap();
        assert_eq!(receipt.combined_used_units, 110);
        assert_eq!(receipt.remaining_reserved_units, 0);
        assert_eq!(
            admit_peer_work(Some(&mut ledger), request(HOST_B, 2, 1), 1_002),
            PeerAdmissionDecision::Refused(PeerQuotaError::QuotaExhausted)
        );
    }

    #[test]
    fn unavailable_stale_and_future_snapshots_fail_closed() {
        let a = request(HOST_A, 1, 10);
        assert_eq!(
            admit_peer_work(None, a, 1_000),
            PeerAdmissionDecision::Refused(PeerQuotaError::LedgerUnavailable)
        );
        assert_eq!(
            SharedQuotaLedger::from_json(None),
            Err(PeerQuotaError::LedgerUnavailable)
        );
        let mut ledger = ledger();
        assert_eq!(
            admit_peer_work(Some(&mut ledger), a, 997),
            PeerAdmissionDecision::Refused(PeerQuotaError::ClockSkew)
        );
        admit(&mut ledger, a, 998); // Within the explicit skew tolerance.
        admit(&mut ledger, request(HOST_B, 2, 10), 1_060); // TTL boundary.
        settle_peer_usage(Some(&mut ledger), settlement(a, 5), 1_061).unwrap();
        assert_eq!(
            admit_peer_work(Some(&mut ledger), request(HOST_A, 3, 1), 1_061),
            PeerAdmissionDecision::Refused(PeerQuotaError::LedgerStale)
        );
    }

    #[test]
    fn conflicting_requests_and_settlements_leave_state_unchanged() {
        let mut ledger = ledger();
        let a = request(HOST_A, 1, 30);
        admit(&mut ledger, a, 1_000);
        admit(&mut ledger, a, 1_000);
        let before = serde_json::to_string(&ledger).unwrap();
        assert_eq!(
            admit_peer_work(Some(&mut ledger), request(HOST_B, 1, 30), 1_001),
            PeerAdmissionDecision::Refused(PeerQuotaError::ReservationConflict)
        );
        let wrong_host = settlement(request(HOST_B, 1, 30), 20);
        assert_eq!(
            settle_peer_usage(Some(&mut ledger), wrong_host, 1_001),
            Err(PeerQuotaError::SettlementConflict)
        );
        assert_eq!(before, serde_json::to_string(&ledger).unwrap());
        settle_peer_usage(Some(&mut ledger), settlement(a, 20), 1_001).unwrap();
        let before = serde_json::to_string(&ledger).unwrap();
        assert_eq!(
            settle_peer_usage(Some(&mut ledger), settlement(a, 21), 1_002),
            Err(PeerQuotaError::SettlementConflict)
        );
        assert_eq!(before, serde_json::to_string(&ledger).unwrap());
    }

    #[test]
    fn corruption_and_overflow_never_grant_capacity() {
        for snapshot in ["", "{}", "not-json"] {
            assert_eq!(
                SharedQuotaLedger::from_json(Some(snapshot)),
                Err(PeerQuotaError::LedgerCorrupt)
            );
        }
        let mut ledger = ledger();
        ledger.accounts.get_mut(&ACCOUNT).unwrap().used_units = u64::MAX;
        let before = serde_json::to_string(&ledger).unwrap();
        assert_eq!(
            admit_peer_work(Some(&mut ledger), request(HOST_A, 1, 1), 1_000),
            PeerAdmissionDecision::Refused(PeerQuotaError::ArithmeticOverflow)
        );
        assert_eq!(before, serde_json::to_string(&ledger).unwrap());
        let duplicate_accounts = r#"{"max_staleness_secs":60,"max_clock_skew_secs":2,"accounts":{"1":{"quota_limit":100,"used_units":20,"observed_at_secs":1000,"updated_at_secs":1000,"reservations":{},"settlements":{}},"1":{"quota_limit":100,"used_units":0,"observed_at_secs":1000,"updated_at_secs":1000,"reservations":{},"settlements":{}}}}"#;
        assert_eq!(
            SharedQuotaLedger::from_json(Some(duplicate_accounts)),
            Err(PeerQuotaError::LedgerCorrupt)
        );
    }

    #[test]
    fn cumulative_settlements_cannot_exceed_recorded_usage_or_overflow() {
        for (actual_units, used_units) in [(40, 40), (u64::MAX, u64::MAX)] {
            let mut ledger = ledger();
            let state = ledger.accounts.get_mut(&ACCOUNT).unwrap();
            state.used_units = used_units;
            for (host_id, reservation_id) in [(HOST_A, 1), (HOST_B, 2)] {
                state.settlements.insert(
                    reservation_id,
                    PeerUsageReceipt {
                        settlement: settlement(request(host_id, reservation_id, 40), actual_units),
                        reserved_units: 40,
                        combined_used_units: used_units,
                        remaining_reserved_units: 0,
                        settled_at_secs: 1_000,
                    },
                );
            }
            let before = serde_json::to_string(&ledger).unwrap();
            assert_eq!(ledger.validate(), Err(PeerQuotaError::LedgerCorrupt));
            assert_eq!(
                SharedQuotaLedger::from_json(Some(&before)),
                Err(PeerQuotaError::LedgerCorrupt)
            );
            assert_eq!(
                admit_peer_work(Some(&mut ledger), request(HOST_A, 3, 1), 1_000),
                PeerAdmissionDecision::Refused(PeerQuotaError::LedgerCorrupt)
            );
            assert_eq!(before, serde_json::to_string(&ledger).unwrap());
        }
    }

    fn assert_numeric_payload(value: &Value) {
        match value {
            Value::Object(fields) => {
                for child in fields.values() {
                    assert_numeric_payload(child);
                }
            }
            Value::Number(_) => {}
            _ => panic!(
                "quota payload must contain only closed schema objects and numeric references"
            ),
        }
    }
    #[test]
    fn credentials_cannot_enter_ledger_decisions_settlements_or_receipts() {
        let mut ledger = ledger();
        let a = request(HOST_A, 1, 30);
        let decision = admit_peer_work(Some(&mut ledger), a, 1_000);
        let receipt = settle_peer_usage(Some(&mut ledger), settlement(a, 20), 1_001).unwrap();
        let snapshot = serde_json::to_string(&ledger).unwrap();
        assert_eq!(
            SharedQuotaLedger::from_json(Some(&snapshot)).unwrap(),
            ledger
        );
        let values = [
            serde_json::to_value(&ledger).unwrap(),
            serde_json::to_value(a).unwrap(),
            serde_json::to_value(decision).unwrap(),
            serde_json::to_value(receipt.settlement).unwrap(),
            serde_json::to_value(receipt).unwrap(),
        ];
        for value in &values {
            assert_numeric_payload(value);
        }
        for key in [
            "credentials",
            "token",
            "access_token",
            "refresh_token",
            "auth",
            "authorization",
        ] {
            for (index, value) in values.iter().enumerate() {
                let mut contaminated = value.clone();
                // For the externally tagged decision, inject inside its payload.
                let target = if index == 2 {
                    contaminated.get_mut("Admitted").unwrap()
                } else {
                    &mut contaminated
                };
                target
                    .as_object_mut()
                    .unwrap()
                    .insert(key.into(), json!("secret-sentinel"));
                let raw = contaminated.to_string();
                let rejected = match index {
                    0 => SharedQuotaLedger::from_json(Some(&raw)).is_err(),
                    1 => serde_json::from_str::<PeerAdmissionRequest>(&raw).is_err(),
                    2 => serde_json::from_str::<PeerAdmissionDecision>(&raw).is_err(),
                    3 => serde_json::from_str::<PeerUsageSettlement>(&raw).is_err(),
                    4 => serde_json::from_str::<PeerUsageReceipt>(&raw).is_err(),
                    _ => unreachable!(),
                };
                assert!(rejected);
                assert!(!snapshot.contains(key));
            }
        }
        let mut contaminated = serde_json::to_value(a).unwrap();
        contaminated["account_id"] = json!("secret-sentinel");
        assert!(serde_json::from_value::<PeerAdmissionRequest>(contaminated).is_err());
        let mut contaminated = serde_json::to_value(&ledger).unwrap();
        contaminated["accounts"]["1"]["access_token"] = json!("secret-sentinel");
        assert_eq!(
            SharedQuotaLedger::from_json(Some(&contaminated.to_string())),
            Err(PeerQuotaError::LedgerCorrupt)
        );
        let refusal = admit_peer_work(None, a, 1_000);
        let refusal = serde_json::to_string(&refusal).unwrap();
        assert!(!refusal.contains("secret-sentinel"));
    }
}
