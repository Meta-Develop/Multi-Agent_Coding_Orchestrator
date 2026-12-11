use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};

use super::AssignmentExecutionOutcome;
use crate::active_session_gate::{
    coordinator::{bind_worker_coordinator, ActiveSessionCoordinator},
    EVENT_PATH,
};
use crate::artifacts::ArtifactFileDisposition;
use crate::process_runner::ProcessCancellation;
use crate::supervise::{
    supervisor_active_session_detector, with_supervisor_artifacts, SharedSupervisorArtifacts,
};

pub(super) const ACTIVE_SESSION_CANCELLATION_POLL: Duration = Duration::from_millis(100);
pub(super) const ACTIVE_SESSION_ADMISSION_POLL: Duration = Duration::from_millis(10);

pub(super) struct SchedulerActiveSessionGate<'a, 'writer> {
    coordinator: Arc<ActiveSessionCoordinator>,
    artifacts: &'a Mutex<SharedSupervisorArtifacts<'writer>>,
    next_check: Instant,
}

impl<'a, 'writer> SchedulerActiveSessionGate<'a, 'writer> {
    pub(super) fn configured(
        artifacts: &'a Mutex<SharedSupervisorArtifacts<'writer>>,
    ) -> Option<Self> {
        Some(Self {
            coordinator: Arc::new(ActiveSessionCoordinator::new(
                supervisor_active_session_detector()?,
            )),
            artifacts,
            next_check: Instant::now(),
        })
    }

    pub(super) fn coordinator(&self) -> Arc<ActiveSessionCoordinator> {
        Arc::clone(&self.coordinator)
    }

    pub(super) fn drain_events(&self) -> Result<()> {
        let events = self.coordinator.take_events()?;
        if events.is_empty() {
            return Ok(());
        }
        with_supervisor_artifacts(self.artifacts, |writer, _| {
            for event in events {
                writer
                    .append_json_line(EVENT_PATH, &event, ArtifactFileDisposition::PrivateEvidence)
                    .context("failed to persist active-session receipt")?;
            }
            Ok(())
        })
    }

    pub(super) fn time_until_check(&self) -> Duration {
        self.next_check.saturating_duration_since(Instant::now())
    }

    pub(super) fn observe(
        &mut self,
        has_pending_dispatch: bool,
        interrupted: &dyn Fn() -> bool,
    ) -> Result<()> {
        self.coordinator
            .refresh_interruptible(has_pending_dispatch, interrupted)?;
        self.next_check = Instant::now() + self.coordinator.poll_interval();
        self.drain_events()
    }

    pub(super) fn ready_after_acknowledgements(&self) -> Result<bool> {
        Ok(self.coordinator.permits_dispatch()?)
    }

    pub(super) fn verify_finished(&self) -> Result<()> {
        Ok(self.coordinator.verify_finished()?)
    }

    pub(super) fn permits_dispatch(&mut self, cancellation: &ProcessCancellation) -> Result<bool> {
        Self::ensure_not_cancelled(cancellation)?;
        // While held, poll at the configured cadence. A newly opened
        // latch still needs a fresh detector check for the next dispatch.
        if !self.time_until_check().is_zero() && !self.coordinator.permits_dispatch()? {
            self.coordinator.submit_spawn_held()?;
            return Ok(false);
        }
        self.observe(true, &|| cancellation.is_cancelled())?;
        Self::ensure_not_cancelled(cancellation)?;
        self.coordinator.submit_spawn_held()?;
        Ok(self.coordinator.permits_dispatch()?)
    }

    pub(super) fn ensure_not_cancelled(cancellation: &ProcessCancellation) -> Result<()> {
        if cancellation.is_cancelled() {
            bail!("supervisor assignment scheduling was cancelled");
        }
        Ok(())
    }

    pub(super) fn wait_for_next_check(&self, cancellation: &ProcessCancellation) -> Result<()> {
        loop {
            Self::ensure_not_cancelled(cancellation)?;
            let remaining = self.time_until_check();
            if remaining.is_zero() {
                return Ok(());
            }
            thread::sleep(remaining.min(ACTIVE_SESSION_CANCELLATION_POLL));
        }
    }

    fn monitor_serial(
        &mut self,
        cancellation: &ProcessCancellation,
        has_pending_dispatch: bool,
        finished: mpsc::Receiver<()>,
    ) -> Result<()> {
        let completed = std::cell::Cell::new(false);
        let interrupted = || {
            let finished =
                completed.get() || !matches!(finished.try_recv(), Err(mpsc::TryRecvError::Empty));
            completed.set(finished);
            finished || cancellation.is_cancelled()
        };
        loop {
            let timeout = self
                .time_until_check()
                .min(ACTIVE_SESSION_CANCELLATION_POLL);
            match finished.recv_timeout(timeout) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) if cancellation.is_cancelled() => {
                    return Ok(());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if self.time_until_check().is_zero() {
                        let result = self.observe(has_pending_dispatch, &interrupted);
                        if interrupted() {
                            return Ok(());
                        }
                        result?;
                    }
                }
            }
        }
    }
}

pub(super) fn execute_with_serial_active_session_monitor(
    gate: Option<&mut SchedulerActiveSessionGate<'_, '_>>,
    cancellation: &ProcessCancellation,
    has_pending_dispatch: bool,
    execute: impl FnOnce() -> Result<AssignmentExecutionOutcome>,
) -> Result<(AssignmentExecutionOutcome, Result<()>)> {
    let _worker_gate =
        bind_worker_coordinator(gate.as_ref().map(|gate| gate.coordinator()), cancellation);
    let Some(gate) = gate else {
        return Ok((execute()?, Ok(())));
    };
    // Keep assignment execution on the caller's thread so its previously
    // bound routing, runtime and input context stays in scope.
    thread::scope(|scope| {
        let (finished, completion) = mpsc::channel();
        let monitor = thread::Builder::new()
            .spawn_scoped(scope, move || {
                let result = gate.monitor_serial(cancellation, has_pending_dispatch, completion);
                if result.is_err() {
                    cancellation.cancel();
                }
                result
            })
            .context("failed to start supervisor active-session monitor")?;
        let outcome = execute();
        drop(finished);
        let monitor_result = monitor
            .join()
            .unwrap_or_else(|_| Err(anyhow!("supervisor active-session monitor panicked")));
        Ok((outcome?, monitor_result))
    })
}
