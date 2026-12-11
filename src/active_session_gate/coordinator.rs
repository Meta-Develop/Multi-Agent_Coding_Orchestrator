use std::{
    cell::RefCell,
    collections::BTreeMap,
    io,
    marker::PhantomData,
    rc::Rc,
    sync::{Arc, Mutex, MutexGuard, TryLockError},
    time::{Duration, SystemTime},
};

use serde::Serialize;

use super::{ActiveSessionGate, GateObservation, HOOK_POLL};
use crate::process_runner::ProcessCancellation;

struct WorkerContext {
    coordinator: Arc<ActiveSessionCoordinator>,
    cancellation: ProcessCancellation,
}

thread_local! {
    static WORKER_CONTEXT: RefCell<Option<WorkerContext>> =
        const { RefCell::new(None) };
}

/// Capture this on the assignment thread before creating runner or monitor
/// threads. Forward the Arc explicitly across those thread boundaries.
pub(crate) fn current_worker_coordinator() -> Option<Arc<ActiveSessionCoordinator>> {
    WORKER_CONTEXT.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|context| context.coordinator.clone())
    })
}

pub(crate) fn current_worker_cancellation() -> Option<ProcessCancellation> {
    WORKER_CONTEXT.with(|slot| {
        slot.borrow()
            .as_ref()
            .map(|context| context.cancellation.clone())
    })
}

pub(crate) struct WorkerCoordinatorBinding {
    previous: Option<WorkerContext>,
    thread_affine: PhantomData<Rc<()>>,
}

impl Drop for WorkerCoordinatorBinding {
    fn drop(&mut self) {
        WORKER_CONTEXT.with(|slot| slot.replace(self.previous.take()));
    }
}

pub(crate) fn bind_worker_coordinator(
    coordinator: Option<Arc<ActiveSessionCoordinator>>,
    cancellation: &ProcessCancellation,
) -> WorkerCoordinatorBinding {
    WorkerCoordinatorBinding {
        previous: WORKER_CONTEXT.with(|slot| {
            slot.replace(coordinator.map(|coordinator| WorkerContext {
                coordinator,
                cancellation: cancellation.clone(),
            }))
        }),
        thread_affine: PhantomData,
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum ActiveSessionEventKind {
    ActiveSessionDetected,
    ActiveSessionCleared,
    SpawnHeld,
    WorkersPaused,
    WorkersResumed,
}

#[derive(Serialize)]
pub(crate) struct ActiveSessionEvent {
    schema_version: u32,
    timestamp: String,
    kind: ActiveSessionEventKind,
    match_count: usize,
    worker_count: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerState {
    Registered,
    Running,
    StopRequired,
    Stopped,
    Resuming,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WorkerDirective {
    Run,
    Stop,
    Hold,
    Resume,
}

#[derive(Default)]
struct State {
    observation: Option<GateObservation>,
    observation_current: bool,
    spawn_held_recorded: bool,
    workers: BTreeMap<u64, WorkerState>,
    next_worker: u64,
    unverified_cleanup: bool,
    events: Vec<ActiveSessionEvent>,
}

impl State {
    fn is_clear(&self) -> bool {
        self.observation_current
            && self
                .observation
                .is_some_and(|observation| observation.permitted)
    }

    fn permits_dispatch(&self) -> bool {
        self.is_clear() && !self.workers_owe_transition()
    }

    fn workers_owe_transition(&self) -> bool {
        self.workers.values().any(|state| {
            matches!(
                state,
                WorkerState::StopRequired | WorkerState::Stopped | WorkerState::Resuming
            )
        })
    }

    fn event(&mut self, kind: ActiveSessionEventKind, worker_count: usize) -> io::Result<()> {
        let timestamp = crate::orchestration_event::format_rfc3339_utc(SystemTime::now())
            .map_err(io::Error::other)?;
        self.events.push(ActiveSessionEvent {
            schema_version: 1,
            timestamp,
            kind,
            match_count: self
                .observation
                .map_or(0, |observation| observation.match_count),
            worker_count,
        });
        Ok(())
    }

    fn released_worker_count(&self) -> usize {
        self.workers
            .values()
            .filter(|&&state| state != WorkerState::Registered)
            .count()
    }

    fn record_held_dispatch(&mut self) -> io::Result<()> {
        let held = self
            .observation
            .is_some_and(|observation| !observation.permitted)
            || self.workers_owe_transition();
        if held && !self.spawn_held_recorded {
            self.event(
                ActiveSessionEventKind::SpawnHeld,
                self.released_worker_count(),
            )?;
            self.spawn_held_recorded = true;
        }
        Ok(())
    }

    fn reset_held_dispatch(&mut self) {
        if self.permits_dispatch() {
            self.spawn_held_recorded = false;
        }
    }
}

/// One detector, hold latch and redacted receipt queue per supervisor run.
/// Every released tree owes a verified stop and resume once a hold is observed.
pub(crate) struct ActiveSessionCoordinator {
    detector: Arc<ActiveSessionGate>,
    refresh_lock: Mutex<()>,
    state: Mutex<State>,
}

impl ActiveSessionCoordinator {
    pub(crate) fn new(detector: Arc<ActiveSessionGate>) -> Self {
        Self {
            detector,
            refresh_lock: Mutex::new(()),
            state: Mutex::new(State::default()),
        }
    }

    fn state(&self) -> io::Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("active-session coordinator state unavailable"))
    }

    fn operational_state(&self) -> io::Result<MutexGuard<'_, State>> {
        let state = self.state()?;
        if state.unverified_cleanup {
            return Err(io::Error::other(
                "active-session worker cleanup is unverified",
            ));
        }
        Ok(state)
    }

    pub(crate) fn poll_interval(&self) -> Duration {
        self.detector.poll_interval()
    }

    /// Publish fresh evidence. An idle observation permits a verified thaw
    /// but leaves dispatch closed until all stop/resume obligations resolve.
    #[cfg(test)]
    pub(crate) fn refresh(&self, has_pending_dispatch: bool) -> io::Result<GateObservation> {
        self.refresh_interruptible(has_pending_dispatch, &|| false)
    }

    pub(crate) fn refresh_interruptible(
        &self,
        has_pending_dispatch: bool,
        interrupted: &dyn Fn() -> bool,
    ) -> io::Result<GateObservation> {
        // Serialize observation through publication while keeping the state
        // readable during detection so workers can act on published stops.
        let _refresh = loop {
            if interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match self.refresh_lock.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::WouldBlock) => std::thread::sleep(HOOK_POLL),
                Err(TryLockError::Poisoned(_)) => {
                    return Err(io::Error::other(
                        "active-session detector refresh unavailable",
                    ));
                }
            }
        };
        self.operational_state()?.observation_current = false;
        let observation = self.detector.check_interruptible(interrupted)?;
        let mut state = self.operational_state()?;
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let was_blocked = state.observation.is_some_and(|old| !old.permitted);
        state.observation = Some(observation);
        state.observation_current = true;
        if !observation.permitted {
            for worker in state.workers.values_mut() {
                if matches!(*worker, WorkerState::Running | WorkerState::Resuming) {
                    *worker = WorkerState::StopRequired;
                }
            }
            if !was_blocked {
                let count = state.released_worker_count();
                state.event(ActiveSessionEventKind::ActiveSessionDetected, count)?;
            }
        } else if was_blocked {
            let count = state.released_worker_count();
            state.event(ActiveSessionEventKind::ActiveSessionCleared, count)?;
        }
        state.reset_held_dispatch();
        if has_pending_dispatch {
            state.record_held_dispatch()?;
        }
        Ok(observation)
    }

    pub(crate) fn permits_dispatch(&self) -> io::Result<bool> {
        Ok(self.operational_state()?.permits_dispatch())
    }

    /// Register while a contained tree still waits behind its start gate.
    pub(crate) fn register_worker(self: &Arc<Self>) -> io::Result<ActiveSessionWorker> {
        let mut state = self.operational_state()?;
        let id = state.next_worker;
        state.next_worker = id
            .checked_add(1)
            .ok_or_else(|| io::Error::other("active-session worker identity exhausted"))?;
        state.workers.insert(id, WorkerState::Registered);
        Ok(ActiveSessionWorker {
            coordinator: Arc::clone(self),
            id,
        })
    }

    /// Buffer a redacted spawn-held receipt once per hold if admission is
    /// closed. Stop and resume acknowledgements buffer their own receipts.
    pub(crate) fn submit_spawn_held(&self) -> io::Result<()> {
        self.operational_state()?.record_held_dispatch()
    }

    pub(crate) fn take_events(&self) -> io::Result<Vec<ActiveSessionEvent>> {
        Ok(std::mem::take(&mut self.state()?.events))
    }

    pub(crate) fn verify_finished(&self) -> io::Result<()> {
        if !self.operational_state()?.workers.is_empty() {
            return Err(io::Error::other("active-session workers remain registered"));
        }
        Ok(())
    }
}

/// Keep this token until the runner verifies that its tree has exited or
/// completed cleanup. A dropped live token permanently closes dispatch.
pub(crate) struct ActiveSessionWorker {
    coordinator: Arc<ActiveSessionCoordinator>,
    id: u64,
}

impl ActiveSessionWorker {
    /// Invoke the bounded start-gate release only if dispatch still permits it.
    /// The callback must not call the coordinator. On any callback failure,
    /// retain the token through verified cleanup.
    pub(crate) fn try_release<T>(&self, release: impl FnOnce() -> T) -> io::Result<Option<T>> {
        let mut state = self.coordinator.operational_state()?;
        if state.workers.get(&self.id) != Some(&WorkerState::Registered) {
            return Err(io::Error::other("active-session worker already released"));
        }
        if !state.permits_dispatch() {
            state.record_held_dispatch()?;
            return Ok(None);
        }
        state.workers.insert(self.id, WorkerState::Running);
        Ok(Some(release()))
    }

    pub(crate) fn directive(&self) -> io::Result<WorkerDirective> {
        let state = self.coordinator.operational_state()?;
        Ok(match state.workers.get(&self.id) {
            Some(WorkerState::Running | WorkerState::Resuming) => WorkerDirective::Run,
            Some(WorkerState::StopRequired) => WorkerDirective::Stop,
            Some(WorkerState::Stopped) if state.is_clear() => WorkerDirective::Resume,
            Some(WorkerState::Stopped) => WorkerDirective::Hold,
            _ => {
                return Err(io::Error::other(
                    "active-session worker has not been released",
                ))
            }
        })
    }

    /// Call only after verifying the entire owned tree is stopped.
    pub(crate) fn acknowledge_stopped(&self) -> io::Result<()> {
        let mut state = self.coordinator.operational_state()?;
        if state.workers.get(&self.id) != Some(&WorkerState::StopRequired) {
            return Err(io::Error::other(
                "active-session worker has no outstanding stop",
            ));
        }
        state.workers.insert(self.id, WorkerState::Stopped);
        state.event(ActiveSessionEventKind::WorkersPaused, 1)
    }

    /// Authorize and request thaw under the publication lock. Confirm outside
    /// it so a pending stop remains observable while the kernel settles.
    pub(crate) fn try_resume(
        &self,
        request: impl FnOnce() -> io::Result<()>,
        confirm: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<bool> {
        let mut state = self.coordinator.operational_state()?;
        if state.workers.get(&self.id) != Some(&WorkerState::Stopped) || !state.is_clear() {
            return Ok(false);
        }
        request()?;
        state.workers.insert(self.id, WorkerState::Resuming);
        drop(state);

        let confirmed = confirm();
        let mut state = self.coordinator.operational_state()?;
        if state.workers.get(&self.id) == Some(&WorkerState::StopRequired) {
            return match confirmed {
                Ok(()) => Ok(false),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(false),
                Err(error) => Err(error),
            };
        }
        confirmed?;
        state.workers.insert(self.id, WorkerState::Running);
        state.event(ActiveSessionEventKind::WorkersResumed, 1)?;
        state.reset_held_dispatch();
        Ok(true)
    }

    /// Retire the token after verified tree exit or cancellation/failure
    /// cleanup. An unreleased token can also simply be dropped.
    pub(crate) fn finish(self) -> io::Result<()> {
        let mut state = self.coordinator.state()?;
        state.workers.remove(&self.id);
        state.reset_held_dispatch();
        Ok(())
    }
}

impl Drop for ActiveSessionWorker {
    fn drop(&mut self) {
        if let Ok(mut state) = self.coordinator.state() {
            if let Some(worker) = state.workers.remove(&self.id) {
                state.unverified_cleanup |= worker != WorkerState::Registered;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        thread,
    };

    use super::*;
    use crate::active_session_gate::{
        ActiveSessionGateConfig, DetectorConfig, ProcessTableProvider,
    };

    const SYNC_TIMEOUT: Duration = Duration::from_secs(10);

    struct BlockingProcessTable {
        checks: AtomicUsize,
        entered: mpsc::Sender<()>,
        publish: Mutex<mpsc::Receiver<()>>,
    }

    impl ProcessTableProvider for BlockingProcessTable {
        fn process_basenames(&self) -> io::Result<Vec<String>> {
            match self.checks.fetch_add(1, Ordering::Relaxed) {
                0 | 2 => {}
                1 => return Ok(vec!["protected-fixture".into()]),
                3 => {
                    self.entered.send(()).unwrap();
                    self.publish
                        .lock()
                        .unwrap()
                        .recv_timeout(SYNC_TIMEOUT)
                        .expect("coordinator operations must finish while detection is blocked");
                }
                _ => panic!("unexpected detector call"),
            }
            Ok(vec!["ordinary-fixture".into()])
        }
    }

    #[test]
    fn blocked_refresh_preserves_stop_and_withholds_stale_clear() {
        let (entered, started) = mpsc::channel();
        let (allow_publish, publish) = mpsc::channel();
        let config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
            basenames: vec!["protected-fixture".into()],
        });
        let detector = ActiveSessionGate::with_process_table(
            config,
            BlockingProcessTable {
                checks: AtomicUsize::new(0),
                entered,
                publish: Mutex::new(publish),
            },
        )
        .unwrap();
        let coordinator = Arc::new(ActiveSessionCoordinator::new(Arc::new(detector)));
        assert!(coordinator.refresh(false).unwrap().permitted);

        let stopping = coordinator.register_worker().unwrap();
        let stopped = coordinator.register_worker().unwrap();
        assert_eq!(stopping.try_release(|| ()).unwrap(), Some(()));
        assert_eq!(stopped.try_release(|| ()).unwrap(), Some(()));
        assert!(!coordinator.refresh(false).unwrap().permitted);
        stopped.acknowledge_stopped().unwrap();
        assert!(coordinator.refresh(false).unwrap().permitted);
        assert_eq!(stopped.directive().unwrap(), WorkerDirective::Resume);

        let waiting = coordinator.register_worker().unwrap();
        thread::scope(|scope| {
            let refresh = scope.spawn(|| coordinator.refresh(true));
            started.recv_timeout(SYNC_TIMEOUT).unwrap();
            let polls = std::cell::Cell::new(0);
            let cancelled = || {
                let previous = polls.get();
                polls.set(previous + 1);
                previous > 0
            };
            assert_eq!(
                coordinator
                    .refresh_interruptible(false, &cancelled)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Interrupted
            );
            assert_eq!(stopping.directive().unwrap(), WorkerDirective::Stop);
            stopping.acknowledge_stopped().unwrap();
            assert_eq!(stopped.directive().unwrap(), WorkerDirective::Hold);
            assert!(!stopped
                .try_resume(|| panic!("stale clear thawed a worker"), || Ok(()))
                .unwrap());

            // Remove the stop obligations to isolate the refresh admission gate.
            stopping.finish().unwrap();
            stopped.finish().unwrap();
            assert!(!coordinator.permits_dispatch().unwrap());
            assert_eq!(waiting.try_release(|| ()).unwrap(), None);

            allow_publish.send(()).unwrap();
            assert!(refresh.join().unwrap().unwrap().permitted);
        });

        assert!(coordinator.permits_dispatch().unwrap());
        assert_eq!(waiting.try_release(|| ()).unwrap(), Some(()));
        waiting.finish().unwrap();
        coordinator.verify_finished().unwrap();
    }

    #[test]
    fn thaw_confirmation_does_not_block_another_workers_stop() {
        let (entered, _) = mpsc::channel();
        let (_, publish) = mpsc::channel();
        let config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
            basenames: vec!["protected-fixture".into()],
        });
        let detector = ActiveSessionGate::with_process_table(
            config,
            BlockingProcessTable {
                checks: AtomicUsize::new(0),
                entered,
                publish: Mutex::new(publish),
            },
        )
        .unwrap();
        let coordinator = Arc::new(ActiveSessionCoordinator::new(Arc::new(detector)));
        assert!(coordinator.refresh(false).unwrap().permitted);
        let stopping = coordinator.register_worker().unwrap();
        let resuming = coordinator.register_worker().unwrap();
        assert_eq!(stopping.try_release(|| ()).unwrap(), Some(()));
        assert_eq!(resuming.try_release(|| ()).unwrap(), Some(()));
        assert!(!coordinator.refresh(false).unwrap().permitted);
        resuming.acknowledge_stopped().unwrap();
        assert!(coordinator.refresh(false).unwrap().permitted);

        let (confirming, started) = mpsc::channel();
        let (allow_confirmation, confirm) = mpsc::channel();
        thread::scope(|scope| {
            let resuming = &resuming;
            let thaw = scope.spawn(move || {
                resuming.try_resume(
                    || Ok(()),
                    || {
                        confirming.send(()).unwrap();
                        confirm.recv_timeout(SYNC_TIMEOUT).unwrap();
                        Ok(())
                    },
                )
            });
            started.recv_timeout(SYNC_TIMEOUT).unwrap();
            assert_eq!(stopping.directive().unwrap(), WorkerDirective::Stop);
            stopping.acknowledge_stopped().unwrap();
            stopping.finish().unwrap();
            assert!(!coordinator.permits_dispatch().unwrap());
            allow_confirmation.send(()).unwrap();
            assert!(thaw.join().unwrap().unwrap());
        });
        assert!(coordinator.permits_dispatch().unwrap());
        resuming.finish().unwrap();
    }
}
