//! Durable single-coordinator authority and authenticated one-shot SSH client.
//!
//! The store is provisioned once on the authority host, on a local filesystem.
//! Never copy it to peers or put it on a network filesystem. Independent hosts
//! contact the same authority; transport failure never creates a local ledger.
//! SSH forced-command wrappers bind the authenticated principal to a numeric
//! host and account reference. Only the local trusted observer supplies final
//! usage; SSH can apply that observation without supplying an amount.

use super::*;
use crate::safe_state::{AtomicStateWriter, KernelStateLock, SafeRoot};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    time::{Duration, Instant},
};

const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WIRE_BYTES: usize = 4096;
#[cfg(unix)]
const LOCK_NAME: &str = ".peer-quota-authority.lock";
const STATE_NAME: &str = "peer-quota-authority.json";
const MAX_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityIdentity {
    pub authority_id: u64,
    pub generation: u64,
}

impl AuthorityIdentity {
    fn validate(self) -> Result<(), PeerQuotaError> {
        if self.authority_id == 0 || self.generation == 0 {
            return Err(PeerQuotaError::InvalidRequest);
        }
        Ok(())
    }
}

/// Digest of the coordinator's stable, authenticated SSH journal identity.
pub type QuotaAttempt = [u8; 32];

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttemptClaim {
    attempt: QuotaAttempt,
    request: PeerAdmissionRequest,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    authority: AuthorityIdentity,
    next_reservation_id: u64,
    claimed: BTreeSet<u64>,
    #[serde(
        default,
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    attempts: BTreeMap<u64, AttemptClaim>,
    #[serde(
        default,
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    cancelled: BTreeMap<u64, PeerAdmissionRequest>,
    #[serde(
        default,
        deserialize_with = "unique_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    observations: BTreeMap<u64, PeerUsageSettlement>,
    ledger: SharedQuotaLedger,
}

impl Snapshot {
    fn validate(&self, expected: AuthorityIdentity) -> Result<(), PeerQuotaError> {
        if self.authority != expected {
            return Err(PeerQuotaError::AuthorityMismatch);
        }
        self.ledger.validate()?;
        let mut seen = BTreeSet::new();
        for account in self.ledger.accounts.values() {
            for id in account
                .reservations
                .keys()
                .chain(account.settlements.keys())
            {
                if *id > self.next_reservation_id || !seen.insert(*id) {
                    return Err(PeerQuotaError::LedgerCorrupt);
                }
            }
        }
        if !self.claimed.is_subset(&seen) {
            return Err(PeerQuotaError::LedgerCorrupt);
        }
        let mut attempts = BTreeSet::new();
        for (&id, claim) in &self.attempts {
            let request = claim.request;
            let bound = self
                .ledger
                .account(request.account_id)
                .is_some_and(|account| {
                    account.reservations.get(&id) == Some(&request)
                        || account.settlements.get(&id).is_some_and(|receipt| {
                            receipt.settlement.host_id == request.host_id
                                && receipt.reserved_units == request.reserved_units
                        })
                });
            if request.reservation_id != id
                || claim.attempt == [0; 32]
                || !self.claimed.contains(&id)
                || !bound
                || !attempts.insert((request.host_id, claim.attempt))
            {
                return Err(PeerQuotaError::LedgerCorrupt);
            }
        }
        for (&id, request) in &self.cancelled {
            if request.reservation_id != id
                || !valid_request(*request)
                || !self.ledger.accounts.contains_key(&request.account_id)
                || id > self.next_reservation_id
                || !seen.insert(id)
            {
                return Err(PeerQuotaError::LedgerCorrupt);
            }
        }
        for (&id, usage) in &self.observations {
            let bound = self
                .ledger
                .account(usage.account_id)
                .and_then(|account| account.reservations.get(&id));
            if usage.reservation_id != id
                || !self.claimed.contains(&id)
                || bound.is_none_or(|request| request.host_id != usage.host_id)
            {
                return Err(PeerQuotaError::LedgerCorrupt);
            }
        }
        Ok(())
    }

    fn attempt_claim(&self, host_id: u64, attempt: QuotaAttempt) -> Option<PeerAdmissionRequest> {
        self.attempts.values().find_map(|saved| {
            (saved.request.host_id == host_id && saved.attempt == attempt).then_some(saved.request)
        })
    }

    fn reconcile_observed_attempts(
        &mut self,
        account_id: u64,
        now: u64,
    ) -> Result<bool, PeerQuotaError> {
        let mut changed = false;
        for (&id, usage) in &self.observations {
            if usage.account_id == account_id && self.attempts.contains_key(&id) {
                self.ledger.settle(*usage, now)?;
                changed = true;
            }
        }
        if changed {
            self.observations.retain(|id, usage| {
                usage.account_id != account_id || !self.attempts.contains_key(id)
            });
        }
        Ok(changed)
    }

    fn check_observed_overrun(&self, account_id: u64) -> Result<(), PeerQuotaError> {
        let Some(account) = self.ledger.account(account_id) else {
            return Err(PeerQuotaError::AccountUnknown);
        };
        // If exact accounting overflows, the durable observation still stops
        // subsequent dispatches while the original reservation stays charged.
        if account.reservations.values().any(|request| {
            self.observations
                .get(&request.reservation_id)
                .is_some_and(|usage| usage.actual_units > request.reserved_units)
        }) {
            return Err(PeerQuotaError::QuotaExhausted);
        }
        Ok(())
    }
}

/// An existing, owner-private authority directory; no implicit initialization.
/// Local filesystem durability is a deployment prerequisite. Unix ownership,
/// no-follow reads, inode-fenced locks and atomic fsync writes are verified.
/// Unsupported storage platforms fail closed rather than claiming ACL safety.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerQuotaStore {
    directory: PathBuf,
    identity: AuthorityIdentity,
    timeout: Duration,
}

impl PeerQuotaStore {
    pub fn new(
        directory: impl Into<PathBuf>,
        identity: AuthorityIdentity,
        timeout: Duration,
    ) -> Result<Self, PeerQuotaError> {
        identity.validate()?;
        let directory = directory.into();
        if !directory.is_absolute() || timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(PeerQuotaError::InvalidRequest);
        }
        Ok(Self {
            directory,
            identity,
            timeout,
        })
    }

    pub fn identity(&self) -> AuthorityIdentity {
        self.identity
    }

    /// Administrative bootstrap only. Refuses existing state, even corrupt
    /// state. Dispatch and SSH endpoint code never call this method.
    pub fn provision(&self, ledger: SharedQuotaLedger) -> Result<(), PeerQuotaError> {
        ledger.validate()?;
        if ledger
            .accounts
            .values()
            .any(|state| !state.reservations.is_empty() || !state.settlements.is_empty())
        {
            return Err(PeerQuotaError::InvalidRequest);
        }
        self.with_lock(|root, lock| {
            if root
                .direct_child_exists(STATE_NAME)
                .map_err(|_| PeerQuotaError::LedgerUnavailable)?
            {
                return Err(PeerQuotaError::ReservationConflict);
            }
            self.publish(
                root,
                lock,
                &Snapshot {
                    authority: self.identity,
                    next_reservation_id: 0,
                    claimed: BTreeSet::new(),
                    attempts: BTreeMap::new(),
                    cancelled: BTreeMap::new(),
                    observations: BTreeMap::new(),
                    ledger,
                },
            )
        })
    }

    #[cfg(unix)]
    fn with_lock<T>(
        &self,
        operation: impl FnOnce(&SafeRoot, &KernelStateLock) -> Result<T, PeerQuotaError>,
    ) -> Result<T, PeerQuotaError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // open_existing never creates a directory or repairs permissions.
        let root = SafeRoot::open_existing(&self.directory)
            .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
        let metadata = std::fs::symlink_metadata(root.path())
            .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
        if metadata.permissions().mode() & 0o7777 != 0o700
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(PeerQuotaError::LedgerUnavailable);
        }
        #[cfg(target_os = "linux")]
        verify_local_filesystem(&root)?;
        let lock = KernelStateLock::acquire_direct_with_timeout(&root, LOCK_NAME, self.timeout)
            .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
        operation(&root, &lock)
    }

    #[cfg(not(unix))]
    fn with_lock<T>(
        &self,
        _operation: impl FnOnce(&SafeRoot, &KernelStateLock) -> Result<T, PeerQuotaError>,
    ) -> Result<T, PeerQuotaError> {
        Err(PeerQuotaError::UnsupportedPlatform)
    }

    fn publish(
        &self,
        root: &SafeRoot,
        lock: &KernelStateLock,
        snapshot: &Snapshot,
    ) -> Result<(), PeerQuotaError> {
        snapshot.validate(self.identity)?;
        let bytes = serde_json::to_vec(snapshot).map_err(|_| PeerQuotaError::LedgerCorrupt)?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(PeerQuotaError::LedgerCorrupt);
        }
        AtomicStateWriter::write_direct_fenced(root, STATE_NAME, &bytes, || {
            lock.verify_direct_binding(root)
        })
        .map_err(|_| PeerQuotaError::LedgerUnavailable)
    }

    fn access<T>(
        &self,
        operation: impl FnOnce(&mut Snapshot) -> Result<T, PeerQuotaError>,
    ) -> Result<T, PeerQuotaError> {
        self.access_mutation(|snapshot| operation(snapshot).map(|result| (result, true)))
    }

    fn access_mutation<T>(
        &self,
        operation: impl FnOnce(&mut Snapshot) -> Result<(T, bool), PeerQuotaError>,
    ) -> Result<T, PeerQuotaError> {
        self.with_lock(|root, lock| {
            let bytes = Self::read_snapshot(root)?;
            let mut snapshot: Snapshot =
                serde_json::from_slice(&bytes).map_err(|_| PeerQuotaError::LedgerCorrupt)?;
            snapshot.validate(self.identity)?;
            lock.verify_direct_binding(root)
                .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
            let (result, write) = operation(&mut snapshot)?;
            if write {
                self.publish(root, lock, &snapshot)?;
            }
            lock.verify_direct_binding(root)
                .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
            Ok(result)
        })
    }

    #[cfg(unix)]
    fn read_snapshot(root: &SafeRoot) -> Result<Vec<u8>, PeerQuotaError> {
        use crate::safe_state::BoundedRegularReader;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        BoundedRegularReader::read_tree_no_follow_validated(
            root.path().join(STATE_NAME),
            MAX_STATE_BYTES,
            |metadata| {
                if metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.permissions().mode() & 0o7777 != 0o600
                {
                    anyhow::bail!("shared quota snapshot ownership or permissions are invalid");
                }
                Ok(())
            },
        )
        .map_err(|_| PeerQuotaError::LedgerUnavailable)
    }

    #[cfg(not(unix))]
    fn read_snapshot(_: &SafeRoot) -> Result<Vec<u8>, PeerQuotaError> {
        Err(PeerQuotaError::UnsupportedPlatform)
    }

    pub fn reserve(
        &self,
        account_id: u64,
        host_id: u64,
        units: u64,
        now: u64,
    ) -> Result<PeerAdmissionRequest, PeerQuotaError> {
        #[cfg(all(test, target_os = "linux"))]
        let now = NEXT_RESERVE_TIME_FOR_TEST.take().unwrap_or(now);
        self.access_mutation(|snapshot| {
            // A restarted coordinator may no longer have its local reservation ID.
            // Retry final, trusted observations before testing the shared ceiling.
            let reconciled = snapshot.reconcile_observed_attempts(account_id, now)?;
            let result = (|| {
                snapshot.check_observed_overrun(account_id)?;
                let id = snapshot
                    .next_reservation_id
                    .checked_add(1)
                    .ok_or(PeerQuotaError::ArithmeticOverflow)?;
                let request = PeerAdmissionRequest {
                    account_id,
                    host_id,
                    reservation_id: id,
                    reserved_units: units,
                };
                let result = snapshot.ledger.admit(request, now)?;
                snapshot.next_reservation_id = id;
                Ok(result)
            })();
            let changed = reconciled || result.is_ok();
            Ok((result, changed))
        })?
    }

    /// The durable claim is the at-most-once dispatch fence. A lost reply keeps
    /// the reservation charged and cannot be replayed into another launch.
    pub fn claim(&self, request: PeerAdmissionRequest, now: u64) -> Result<(), PeerQuotaError> {
        self.claim_inner(request, None, now)
    }

    fn claim_inner(
        &self,
        request: PeerAdmissionRequest,
        attempt: Option<QuotaAttempt>,
        now: u64,
    ) -> Result<(), PeerQuotaError> {
        self.access(|snapshot| {
            if attempt == Some([0; 32]) {
                return Err(PeerQuotaError::InvalidRequest);
            }
            if snapshot.claimed.contains(&request.reservation_id)
                || attempt.is_some_and(|key| snapshot.attempt_claim(request.host_id, key).is_some())
            {
                return Err(PeerQuotaError::AlreadyClaimed);
            }
            require_pending(snapshot, request)?;
            snapshot.check_observed_overrun(request.account_id)?;
            // The admission replay checks freshness and clock without minting a
            // reservation. Never let a replay recreate a missing reservation.
            snapshot.ledger.admit(request, now)?;
            #[cfg(all(test, unix))]
            if let Some(hook) = CLAIM_HOOK_FOR_TEST.with(std::cell::RefCell::take) {
                hook();
            }
            snapshot.claimed.insert(request.reservation_id);
            if let Some(attempt) = attempt {
                snapshot
                    .attempts
                    .insert(request.reservation_id, AttemptClaim { attempt, request });
            }
            Ok(())
        })
    }

    /// Local authority lookup for an independently measured attempt. The hash
    /// is a correlation key. A match does not establish final usage.
    pub fn claimed_attempt(
        &self,
        account_id: u64,
        host_id: u64,
        attempt: QuotaAttempt,
    ) -> Result<Option<PeerAdmissionRequest>, PeerQuotaError> {
        if account_id == 0 || host_id == 0 || attempt == [0; 32] {
            return Err(PeerQuotaError::InvalidRequest);
        }
        self.access_mutation(|snapshot| {
            let request = snapshot
                .attempt_claim(host_id, attempt)
                .filter(|request| request.account_id == account_id);
            Ok((request, false))
        })
    }

    pub fn cancel_unclaimed(
        &self,
        request: PeerAdmissionRequest,
        _now: u64,
    ) -> Result<(), PeerQuotaError> {
        self.access_mutation(|snapshot| {
            if snapshot.claimed.contains(&request.reservation_id) {
                return Err(PeerQuotaError::AlreadyClaimed);
            }
            // Identical cancellations can be retried after an uncertain reply.
            if let Some(saved) = snapshot.cancelled.get(&request.reservation_id) {
                return if saved == &request {
                    Ok(((), false))
                } else {
                    Err(PeerQuotaError::SettlementConflict)
                };
            }
            // Predecessor snapshots encoded never-claimed cancellation as a
            // zero settlement. Accept its replay while writing a cancellation.
            if let Some(receipt) = snapshot
                .ledger
                .account(request.account_id)
                .and_then(|s| s.settlements.get(&request.reservation_id))
            {
                if receipt.settlement.host_id == request.host_id
                    && receipt.reserved_units == request.reserved_units
                    && receipt.settlement.actual_units == 0
                {
                    return Ok(((), false));
                }
                return Err(PeerQuotaError::SettlementConflict);
            }
            require_pending(snapshot, request)?;
            let account = snapshot
                .ledger
                .accounts
                .get_mut(&request.account_id)
                .ok_or(PeerQuotaError::AccountUnknown)?;
            account.reservations.remove(&request.reservation_id);
            snapshot.cancelled.insert(request.reservation_id, request);
            Ok(((), true))
        })
    }

    /// Trusted authority-side observer only. Record final allowance units
    /// tied to one durable claim, including verified success, failure or
    /// cancellation. Partial counters and peer journals cannot supply this.
    /// Staging keeps the hold until the coordinator reconciles it.
    pub fn record_observed_usage(
        &self,
        usage: PeerUsageSettlement,
        now: u64,
    ) -> Result<PeerAdmissionRequest, PeerQuotaError> {
        self.access_mutation(|snapshot| {
            if usage.account_id == 0 || usage.host_id == 0 || usage.reservation_id == 0 {
                return Err(PeerQuotaError::InvalidRequest);
            }
            let state = snapshot
                .ledger
                .account(usage.account_id)
                .ok_or(PeerQuotaError::AccountUnknown)?;
            let (request, existing) =
                if let Some(receipt) = state.settlements.get(&usage.reservation_id) {
                    (
                        PeerAdmissionRequest {
                            account_id: receipt.settlement.account_id,
                            host_id: receipt.settlement.host_id,
                            reservation_id: receipt.settlement.reservation_id,
                            reserved_units: receipt.reserved_units,
                        },
                        Some(receipt.settlement),
                    )
                } else {
                    let request = *state
                        .reservations
                        .get(&usage.reservation_id)
                        .ok_or(PeerQuotaError::ReservationUnknown)?;
                    (
                        request,
                        snapshot.observations.get(&usage.reservation_id).copied(),
                    )
                };
            if request.host_id != usage.host_id || existing.is_some_and(|saved| saved != usage) {
                return Err(PeerQuotaError::SettlementConflict);
            }
            if !snapshot.claimed.contains(&usage.reservation_id) {
                return Err(PeerQuotaError::ReservationNotClaimed);
            }
            if existing.is_none() {
                snapshot.ledger.check_clock(state, now)?;
                snapshot.observations.insert(usage.reservation_id, usage);
            }
            Ok((request, existing.is_none()))
        })
    }

    /// Immediate settlement for the trusted authority-side observer.
    pub fn settle_observed(
        &self,
        usage: PeerUsageSettlement,
        now: u64,
    ) -> Result<PeerUsageReceipt, PeerQuotaError> {
        let request = self.record_observed_usage(usage, now)?;
        self.reconcile_claim(request, now)?
            .ok_or(PeerQuotaError::LedgerCorrupt)
    }

    fn reconcile_claim(
        &self,
        request: PeerAdmissionRequest,
        now: u64,
    ) -> Result<Option<PeerUsageReceipt>, PeerQuotaError> {
        self.access_mutation(|snapshot| {
            if !valid_request(request) {
                return Err(PeerQuotaError::InvalidRequest);
            }
            if let Some(cancelled) = snapshot.cancelled.get(&request.reservation_id) {
                return Err(if cancelled == &request {
                    PeerQuotaError::ReservationNotClaimed
                } else {
                    PeerQuotaError::SettlementConflict
                });
            }
            let state = snapshot
                .ledger
                .account(request.account_id)
                .ok_or(PeerQuotaError::AccountUnknown)?;
            if let Some(receipt) = state.settlements.get(&request.reservation_id) {
                if receipt.settlement.host_id != request.host_id
                    || receipt.reserved_units != request.reserved_units
                {
                    return Err(PeerQuotaError::SettlementConflict);
                }
                if !snapshot.claimed.contains(&request.reservation_id) {
                    return Err(PeerQuotaError::ReservationNotClaimed);
                }
                return Ok((Some(*receipt), false));
            }
            require_pending(snapshot, request)?;
            if !snapshot.claimed.contains(&request.reservation_id) {
                return Err(PeerQuotaError::ReservationNotClaimed);
            }
            let Some(usage) = snapshot.observations.get(&request.reservation_id).copied() else {
                return Ok((None, false));
            };
            let receipt = snapshot.ledger.settle(usage, now)?;
            snapshot.observations.remove(&request.reservation_id);
            Ok((Some(receipt), true))
        })
    }

    pub fn reconcile_account(
        &self,
        account: u64,
        ceiling: u64,
        used: u64,
        observed_at: u64,
    ) -> Result<(), PeerQuotaError> {
        self.access(|snapshot| {
            snapshot
                .ledger
                .reconcile_account(account, ceiling, used, observed_at)
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static NEXT_RESERVE_TIME_FOR_TEST: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn set_next_reserve_time_for_test(now: u64) {
    assert!(NEXT_RESERVE_TIME_FOR_TEST.replace(Some(now)).is_none());
}

#[cfg(all(test, unix))]
thread_local! {
    static CLAIM_HOOK_FOR_TEST: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
pub(crate) fn set_claim_hook_for_test(hook: impl FnOnce() + 'static) {
    CLAIM_HOOK_FOR_TEST.with(|slot| {
        assert!(slot.replace(Some(Box::new(hook))).is_none());
    });
}

#[cfg(target_os = "linux")]
fn verify_local_filesystem(root: &SafeRoot) -> Result<(), PeerQuotaError> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    };
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.path())
        .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
    let metadata = directory
        .metadata()
        .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
    if metadata.dev() != root.identity().device || metadata.ino() != root.identity().file {
        return Err(PeerQuotaError::LedgerUnavailable);
    }
    let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
        return Err(PeerQuotaError::LedgerUnavailable);
    }
    let filesystem = unsafe { filesystem.assume_init() };
    // Fail closed on remote/FUSE/unknown locking semantics. ext*, XFS, Btrfs,
    // tmpfs, overlay and ZFS are known local authority storage types. Loss of
    // volatile storage still refuses admission; it never reinitializes state.
    if !matches!(
        filesystem.f_type as u64,
        0xef53 | 0x58465342 | 0x9123683e | 0x01021994 | 0x794c7630 | 0x2fc12fc1
    ) {
        return Err(PeerQuotaError::LedgerUnavailable);
    }
    root.verify().map_err(|_| PeerQuotaError::LedgerUnavailable)
}

fn require_pending(
    snapshot: &Snapshot,
    request: PeerAdmissionRequest,
) -> Result<(), PeerQuotaError> {
    let pending = snapshot
        .ledger
        .account(request.account_id)
        .ok_or(PeerQuotaError::AccountUnknown)?
        .reservations
        .get(&request.reservation_id)
        .ok_or(PeerQuotaError::ReservationUnknown)?;
    if pending != &request {
        return Err(PeerQuotaError::ReservationConflict);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Operation {
    Reserve { account_id: u64, units: u64 },
    Claim(PeerAdmissionRequest),
    ClaimAttempt(PeerAdmissionRequest, QuotaAttempt),
    Cancel(PeerAdmissionRequest),
    Settle(PeerAdmissionRequest),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    authority: AuthorityIdentity,
    operation: Operation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Receipt {
    Reserved(PeerAdmissionRequest),
    Done,
    Settlement(Option<PeerUsageReceipt>),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    authority: AuthorityIdentity,
    operation: Operation,
    result: Result<Receipt, PeerQuotaError>,
}

/// Explicit transport, installed by the operator, never supplied by a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerQuotaClient {
    CoordinatorLocal(PeerQuotaStore),
    Ssh(SshPeerQuotaClient),
}

impl PeerQuotaClient {
    pub(crate) fn same_authority(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::CoordinatorLocal(a), Self::CoordinatorLocal(b)) => {
                a.directory == b.directory && a.identity == b.identity
            }
            (Self::Ssh(a), Self::Ssh(b)) => {
                // Registry-backed configs own different temporary known_hosts
                // files. Compare the fixed authority/principal/command binding,
                // not those transient paths or an RPC timeout.
                a.authority == b.authority
                    && a.host_id == b.host_id
                    && a.ssh_binary == b.ssh_binary
                    && a.config.host_id() == b.config.host_id()
                    && a.config.host() == b.config.host()
                    && a.config.port() == b.config.port()
                    && a.config.user() == b.config.user()
                    && a.config.identity_file() == b.config.identity_file()
                    && a.config.helper_path() == b.config.helper_path()
            }
            _ => false,
        }
    }

    pub fn reserve(
        &self,
        account: u64,
        host: u64,
        units: u64,
    ) -> Result<PeerAdmissionRequest, PeerQuotaError> {
        match self.call(
            host,
            Operation::Reserve {
                account_id: account,
                units,
            },
        )? {
            Receipt::Reserved(request)
                if request.account_id == account
                    && request.host_id == host
                    && request.reserved_units == units
                    && valid_request(request) =>
            {
                Ok(request)
            }
            _ => Err(PeerQuotaError::LedgerCorrupt),
        }
    }

    pub fn claim(&self, request: PeerAdmissionRequest) -> Result<(), PeerQuotaError> {
        match self.call(request.host_id, Operation::Claim(request))? {
            Receipt::Done => Ok(()),
            _ => Err(PeerQuotaError::LedgerCorrupt),
        }
    }

    pub(crate) fn claim_attempt(
        &self,
        request: PeerAdmissionRequest,
        attempt: QuotaAttempt,
    ) -> Result<(), PeerQuotaError> {
        match self.call(request.host_id, Operation::ClaimAttempt(request, attempt))? {
            Receipt::Done => Ok(()),
            _ => Err(PeerQuotaError::LedgerCorrupt),
        }
    }

    pub fn cancel_unclaimed(&self, request: PeerAdmissionRequest) -> Result<(), PeerQuotaError> {
        match self.call(request.host_id, Operation::Cancel(request))? {
            Receipt::Done => Ok(()),
            _ => Err(PeerQuotaError::LedgerCorrupt),
        }
    }

    /// Apply authority-observed final usage, if available. No usage amount
    /// comes from the client. Retry the same admission receipt after a lost
    /// response or once the authority has received a trusted observation.
    pub fn settle_claim(
        &self,
        request: PeerAdmissionRequest,
    ) -> Result<Option<PeerUsageReceipt>, PeerQuotaError> {
        if !valid_request(request) {
            return Err(PeerQuotaError::InvalidRequest);
        }
        match self.call(request.host_id, Operation::Settle(request))? {
            Receipt::Settlement(None) => Ok(None),
            Receipt::Settlement(Some(receipt))
                if receipt.settlement.account_id == request.account_id
                    && receipt.settlement.host_id == request.host_id
                    && receipt.settlement.reservation_id == request.reservation_id
                    && receipt.reserved_units == request.reserved_units
                    && receipt.combined_used_units >= receipt.settlement.actual_units
                    && receipt
                        .combined_used_units
                        .checked_add(receipt.remaining_reserved_units)
                        .is_some() =>
            {
                Ok(Some(receipt))
            }
            _ => Err(PeerQuotaError::LedgerCorrupt),
        }
    }

    fn call(&self, host: u64, operation: Operation) -> Result<Receipt, PeerQuotaError> {
        match self {
            Self::CoordinatorLocal(store) => execute(store, host, operation, now()?),
            Self::Ssh(client) => client.call(host, operation),
        }
    }
}

fn now() -> Result<u64, PeerQuotaError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| PeerQuotaError::ClockSkew)
}

fn execute(
    store: &PeerQuotaStore,
    trusted_host: u64,
    operation: Operation,
    now: u64,
) -> Result<Receipt, PeerQuotaError> {
    if trusted_host == 0 {
        return Err(PeerQuotaError::InvalidRequest);
    }
    match operation {
        Operation::Reserve { account_id, units } => store
            .reserve(account_id, trusted_host, units, now)
            .map(Receipt::Reserved),
        Operation::Claim(request) if request.host_id == trusted_host => {
            store.claim(request, now).map(|_| Receipt::Done)
        }
        Operation::ClaimAttempt(request, attempt) if request.host_id == trusted_host => store
            .claim_inner(request, Some(attempt), now)
            .map(|_| Receipt::Done),
        Operation::Cancel(request) if request.host_id == trusted_host => {
            store.cancel_unclaimed(request, now).map(|_| Receipt::Done)
        }
        Operation::Settle(request) if request.host_id == trusted_host => {
            store.reconcile_claim(request, now).map(Receipt::Settlement)
        }
        _ => Err(PeerQuotaError::AuthorityMismatch),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPeerQuotaClient {
    config: Box<crate::executor::SshConfig>,
    ssh_binary: PathBuf,
    authority: AuthorityIdentity,
    host_id: u64,
    timeout: Duration,
}

impl SshPeerQuotaClient {
    /// The fixed helper path must point to an operator-owned forced-command
    /// wrapper for peer-quota-authority. Its host ID is derived from the
    /// authenticated SSH principal, never request JSON. Registry trust pins the
    /// reviewed peer key/generation and is revalidated before and after RPC.
    pub fn new(
        config: crate::executor::SshConfig,
        ssh_binary: PathBuf,
        authority: AuthorityIdentity,
        host_id: u64,
        timeout: Duration,
    ) -> Result<Self, PeerQuotaError> {
        authority.validate()?;
        if !config.has_registry_trust()
            || host_id == 0
            || timeout.is_zero()
            || timeout > MAX_TIMEOUT
            || config.limits().connect_timeout_millis > timeout.as_millis() as u64
        {
            return Err(PeerQuotaError::InvalidRequest);
        }
        crate::executor::OpenSshTransport::new(&ssh_binary)
            .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
        Ok(Self {
            config: Box::new(config),
            ssh_binary,
            authority,
            host_id,
            timeout,
        })
    }

    fn call(&self, host: u64, operation: Operation) -> Result<Receipt, PeerQuotaError> {
        use crate::process_runner::{
            run_process, ContainmentPolicy, EnvironmentMode, ProcessSpec, StdinMode,
        };
        if host != self.host_id {
            return Err(PeerQuotaError::AuthorityMismatch);
        }
        let deadline = Instant::now() + self.timeout;
        self.config
            .revalidate_until(Some(deadline))
            .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
        let transport = crate::executor::OpenSshTransport::new(&self.ssh_binary)
            .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
        let request = encode_frame(&Request {
            authority: self.authority,
            operation,
        })?;
        let directory = self
            .config
            .identity_file()
            .parent()
            .ok_or(PeerQuotaError::InvalidRequest)?;
        let mut environment =
            BTreeMap::from([("SSH_ASKPASS_REQUIRE".to_string(), "never".to_string())]);
        // Windows needs its OS directory, never the caller's auth environment.
        if let Ok(root) = std::env::var("SystemRoot") {
            environment.insert("SystemRoot".to_string(), root);
        }
        let mut spec = ProcessSpec::direct(
            "shared-quota-authority",
            &self.ssh_binary,
            transport.command_arguments(&self.config),
            directory,
            MAX_WIRE_BYTES + 4,
        )
        .with_containment(ContainmentPolicy::TrustedBestEffort)
        .with_environment(EnvironmentMode::ClearAndSet(environment));
        spec.stdin = StdinMode::Bytes(request);
        spec.max_stdin_bytes = MAX_WIRE_BYTES + 4;
        spec.timeout = Some(
            deadline
                .checked_duration_since(Instant::now())
                .ok_or(PeerQuotaError::LedgerUnavailable)?,
        );
        let output = run_process(spec).map_err(|_| PeerQuotaError::LedgerUnavailable)?;
        if output.timed_out
            || output.process_error.is_some()
            || output.stdin_error.is_some()
            || output.stdout.is_truncated()
            || !output.status.is_some_and(|s| s.success())
        {
            return Err(PeerQuotaError::LedgerUnavailable);
        }
        self.config
            .revalidate_until(Some(deadline))
            .map_err(|_| PeerQuotaError::LedgerUnavailable)?;
        let reply: Reply = decode_frame(output.stdout.as_bytes())?;
        if reply.authority != self.authority || reply.operation != operation {
            return Err(PeerQuotaError::AuthorityMismatch);
        }
        reply.result
    }
}

fn encode_frame(value: &impl Serialize) -> Result<Vec<u8>, PeerQuotaError> {
    let bytes = serde_json::to_vec(value).map_err(|_| PeerQuotaError::LedgerCorrupt)?;
    if bytes.len() > MAX_WIRE_BYTES {
        return Err(PeerQuotaError::InvalidRequest);
    }
    let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
    frame.extend(bytes);
    Ok(frame)
}

fn decode_frame<T: serde::de::DeserializeOwned>(frame: &[u8]) -> Result<T, PeerQuotaError> {
    let prefix: [u8; 4] = frame
        .get(..4)
        .ok_or(PeerQuotaError::LedgerCorrupt)?
        .try_into()
        .map_err(|_| PeerQuotaError::LedgerCorrupt)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size > MAX_WIRE_BYTES || frame.len() != size + 4 {
        return Err(PeerQuotaError::LedgerCorrupt);
    }
    serde_json::from_slice(&frame[4..]).map_err(|_| PeerQuotaError::LedgerCorrupt)
}

/// Serve exactly one bounded frame over authenticated SSH stdio. The wrapper
/// supplies all authority/storage/host configuration from trusted local policy.
/// No daemon, discovery, provider call, or initialization occurs here.
#[cfg(unix)]
pub fn serve_stdio_once(
    store: &PeerQuotaStore,
    trusted_host: u64,
    trusted_account: u64,
) -> Result<(), PeerQuotaError> {
    use std::os::fd::AsRawFd;
    let deadline = Instant::now() + MAX_TIMEOUT;
    let input = std::io::stdin().lock();
    let read = |bytes: &mut [u8]| -> Result<(), PeerQuotaError> {
        let mut offset = 0;
        while offset < bytes.len() {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(PeerQuotaError::LedgerUnavailable)?;
            let mut fd = libc::pollfd {
                fd: input.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut fd, 1, remaining.as_millis().max(1) as i32) };
            if ready < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            if ready <= 0 {
                return Err(PeerQuotaError::LedgerUnavailable);
            }
            // Read the descriptor directly: polling a BufReader's descriptor
            // after it prefetched payload bytes can otherwise stall forever.
            let count = unsafe {
                libc::read(
                    input.as_raw_fd(),
                    bytes[offset..].as_mut_ptr().cast(),
                    bytes.len() - offset,
                )
            };
            if count < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            if count <= 0 {
                return Err(PeerQuotaError::LedgerUnavailable);
            }
            offset += count as usize;
        }
        Ok(())
    };
    let mut prefix = [0; 4];
    read(&mut prefix)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size > MAX_WIRE_BYTES {
        return Err(PeerQuotaError::InvalidRequest);
    }
    let mut frame = prefix.to_vec();
    frame.resize(size + 4, 0);
    read(&mut frame[4..])?;
    let request: Request = decode_frame(&frame)?;
    let account = match request.operation {
        Operation::Reserve { account_id, .. } => account_id,
        Operation::Claim(r)
        | Operation::ClaimAttempt(r, _)
        | Operation::Cancel(r)
        | Operation::Settle(r) => r.account_id,
    };
    let result = if request.authority != store.identity()
        || account != trusted_account
        || trusted_account == 0
    {
        Err(PeerQuotaError::AuthorityMismatch)
    } else {
        execute(store, trusted_host, request.operation, now()?)
    };
    let reply = encode_frame(&Reply {
        authority: store.identity(),
        operation: request.operation,
        result,
    })?;
    let output = std::io::stdout().lock();
    let mut offset = 0;
    while offset < reply.len() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(PeerQuotaError::LedgerUnavailable)?;
        let mut fd = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut fd, 1, remaining.as_millis().max(1) as i32) };
        if ready < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if ready <= 0 {
            return Err(PeerQuotaError::LedgerUnavailable);
        }
        // A <= PIPE_BUF write after POLLOUT cannot wait for an entire frame.
        let size = (reply.len() - offset).min(512);
        let count =
            unsafe { libc::write(output.as_raw_fd(), reply[offset..].as_ptr().cast(), size) };
        if count < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if count <= 0 {
            return Err(PeerQuotaError::LedgerUnavailable);
        }
        offset += count as usize;
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn serve_stdio_once(_: &PeerQuotaStore, _: u64, _: u64) -> Result<(), PeerQuotaError> {
    Err(PeerQuotaError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests;
