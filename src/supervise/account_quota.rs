//! Operator-owned shared-account dispatch routes, captured once by the run
//! budget ledger so scheduler threads cannot lose a thread-local binding.
//!
//! Bind before entering supervise/autopilot. All runtimes using one entitlement
//! must map to its SAME account ID and authority, irrespective of execution
//! host/workspace. No binding leaves existing local admission unchanged.

use crate::{
    account_admission::{CoordinatorAccountAdmission, CoordinatorAccountReservation},
    peer_quota::{PeerQuotaError, PeerUsageReceipt},
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    marker::PhantomData,
    rc::Rc,
    sync::{Arc, Mutex},
};

#[derive(Debug, Clone)]
pub struct SharedAccountRoute {
    pub runtime: String,
    pub admission: CoordinatorAccountAdmission,
}

thread_local! {
    static ROUTES: RefCell<Option<Vec<SharedAccountRoute>>> = const { RefCell::new(None) };
}

#[derive(Debug)]
pub struct SharedAccountBindGuard {
    previous: Option<Vec<SharedAccountRoute>>,
    _thread: PhantomData<Rc<()>>,
}

impl Drop for SharedAccountBindGuard {
    fn drop(&mut self) {
        ROUTES.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

/// Install explicit trusted operator configuration, never untrusted plan data.
/// Different runtime aliases may share an admission route, but duplicate keys
/// are refused rather than silently overwriting a required account guard.
pub fn bind_shared_account_routes(
    routes: Vec<SharedAccountRoute>,
) -> Result<SharedAccountBindGuard, PeerQuotaError> {
    validate_routes(&routes)?;
    Ok(ROUTES.with(|slot| SharedAccountBindGuard {
        previous: slot.replace(Some(routes)),
        _thread: PhantomData,
    }))
}

fn validate_routes(routes: &[SharedAccountRoute]) -> Result<(), PeerQuotaError> {
    let mut seen = std::collections::BTreeSet::new();
    if routes.len() > 32 {
        return Err(PeerQuotaError::InvalidRequest);
    }
    for route in routes {
        if !matches!(
            route.runtime.as_str(),
            "codex"
                | "claude-code"
                | "cursor"
                | "gemini-cli"
                | "grok"
                | "deepseek"
                | "vibe"
                | "fake"
        ) || !seen.insert(&route.runtime)
        {
            return Err(PeerQuotaError::InvalidRequest);
        }
        if routes
            .iter()
            .any(|other| !route.admission.compatible_authority(&other.admission))
        {
            return Err(PeerQuotaError::AuthorityMismatch);
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub(crate) struct SharedAccountDispatch {
    routes: BTreeMap<String, CoordinatorAccountAdmission>,
    reservations: Arc<Mutex<DispatchReservations>>,
}

type DispatchReservations = BTreeMap<u64, (String, DispatchClaim)>;

#[derive(Debug)]
enum DispatchClaim {
    Pending(CoordinatorAccountReservation),
    Uncertain,
    Claimed(CoordinatorAccountReservation),
}

pub(crate) fn capture() -> Result<Option<SharedAccountDispatch>, PeerQuotaError> {
    let routes = ROUTES
        .with(|slot| slot.borrow().clone())
        .unwrap_or_default();
    validate_routes(&routes)?;
    Ok((!routes.is_empty()).then(|| SharedAccountDispatch {
        routes: routes
            .iter()
            .map(|route| (route.runtime.clone(), route.admission.clone()))
            .collect(),
        reservations: Arc::new(Mutex::new(BTreeMap::new())),
    }))
}

impl SharedAccountDispatch {
    pub(crate) fn has_route(&self, runtime: &str) -> bool {
        self.routes.contains_key(runtime)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, DispatchReservations>, PeerQuotaError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
        loop {
            match self.reservations.try_lock() {
                Ok(held) => return Ok(held),
                Err(std::sync::TryLockError::WouldBlock)
                    if std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                _ => return Err(PeerQuotaError::LedgerUnavailable),
            }
        }
    }

    pub(crate) fn reserve(&self, id: u64, runtime: &str) -> Result<(), PeerQuotaError> {
        let Some(route) = self.routes.get(runtime) else {
            return Ok(());
        };
        let reservation = route.reserve()?;
        let mut reservations = self.lock()?;
        if reservations.contains_key(&id) {
            return Err(PeerQuotaError::ReservationConflict);
        }
        reservations.insert(
            id,
            (runtime.to_owned(), DispatchClaim::Pending(reservation)),
        );
        Ok(())
    }

    pub(crate) fn claim(&self, id: u64, runtime: &str) -> Result<(), PeerQuotaError> {
        let mut reservation = {
            let mut held = self.lock()?;
            match held.get_mut(&id) {
                Some((reserved_runtime, claim)) if reserved_runtime == runtime => {
                    match std::mem::replace(claim, DispatchClaim::Uncertain) {
                        DispatchClaim::Pending(reservation) => reservation,
                        previous => {
                            *claim = previous;
                            return Err(PeerQuotaError::AlreadyClaimed);
                        }
                    }
                }
                Some(_) => return Err(PeerQuotaError::ReservationConflict),
                None if self.routes.contains_key(runtime) => {
                    return Err(PeerQuotaError::ReservationUnknown)
                }
                None => return Ok(()),
            }
        };
        reservation.claim()?;
        let mut held = self.lock()?;
        let (_, claim) = held
            .get_mut(&id)
            .ok_or(PeerQuotaError::ReservationUnknown)?;
        *claim = DispatchClaim::Claimed(reservation);
        Ok(())
    }

    /// Reconcile only successfully claimed work using the pinned authority.
    /// An unknown outcome or unavailable observation retains the durable hold.
    pub(crate) fn finish(&self, id: u64) -> Result<Option<PeerUsageReceipt>, PeerQuotaError> {
        let reservation = self.lock()?.remove(&id);
        match reservation {
            Some((_, DispatchClaim::Claimed(reservation))) => reservation.settle_claim(),
            // Dropping Pending refunds a reservation fenced against launch.
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests;
