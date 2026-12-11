use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use super::AssignmentExecutionOutcome;
use crate::active_session_gate::{record_event, ActiveSessionGate, GateObservation};
use crate::process_runner::ProcessCancellation;

pub(super) const ACTIVE_SESSION_CANCELLATION_POLL: Duration = Duration::from_millis(100);
pub(super) const ACTIVE_SESSION_ADMISSION_POLL: Duration = Duration::from_millis(10);

#[derive(Default)]
struct SchedulerActiveSessionState {
    held: bool,
    spawn_held_recorded: bool,
}

impl SchedulerActiveSessionState {
    fn observe(
        &mut self,
        run_dir: &Path,
        observation: GateObservation,
        active_count: usize,
        has_pending_dispatch: bool,
    ) -> Result<()> {
        let record = |kind| {
            record_event(run_dir, kind, observation.match_count, active_count)
                .with_context(|| format!("failed to record supervisor {kind} event"))
        };
        if observation.permitted {
            if self.held {
                record("active_session_cleared")?;
                *self = Self::default();
            }
        } else {
            if !self.held {
                record("active_session_detected")?;
                self.held = true;
            }
            if has_pending_dispatch && !self.spawn_held_recorded {
                record("spawn_held")?;
                self.spawn_held_recorded = true;
            }
        }
        Ok(())
    }
}

pub(super) struct SchedulerActiveSessionGate<'a> {
    detector: ActiveSessionGate,
    run_dir: &'a Path,
    state: SchedulerActiveSessionState,
    next_check: Instant,
}

impl<'a> SchedulerActiveSessionGate<'a> {
    pub(super) fn from_env(run_dir: &'a Path) -> Option<Self> {
        Some(Self {
            detector: ActiveSessionGate::from_env()?,
            run_dir,
            state: SchedulerActiveSessionState::default(),
            next_check: Instant::now(),
        })
    }

    pub(super) fn time_until_check(&self) -> Duration {
        self.next_check.saturating_duration_since(Instant::now())
    }

    pub(super) fn observe(
        &mut self,
        active_count: usize,
        has_pending_dispatch: bool,
    ) -> Result<()> {
        let observation = self.detector.check();
        self.next_check = Instant::now() + self.detector.poll_interval();
        self.state.observe(
            self.run_dir,
            observation,
            active_count,
            has_pending_dispatch,
        )
    }

    pub(super) fn permits_dispatch(
        &mut self,
        active_count: usize,
        cancellation: &ProcessCancellation,
    ) -> Result<bool> {
        Self::ensure_not_cancelled(cancellation)?;
        // A hold can only clear on a new observation. Every new dispatch
        // outside a hold also needs a fresh check.
        if !self.state.held || self.time_until_check().is_zero() {
            self.observe(active_count, true)?;
        }
        Self::ensure_not_cancelled(cancellation)?;
        Ok(!self.state.held)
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
        loop {
            let timeout = self
                .time_until_check()
                .min(ACTIVE_SESSION_CANCELLATION_POLL);
            match finished.recv_timeout(timeout) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) if cancellation.is_cancelled() => {
                    return Ok(())
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if self.time_until_check().is_zero() {
                        self.observe(1, has_pending_dispatch)?;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[test]
fn active_session_gate_scheduler_rechecks_before_releasing_held_dispatch() -> Result<()> {
    use std::fs;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    use serde_json::Value;

    use crate::active_session_gate::{
        ActiveSessionGateConfig, DetectorConfig, ProcessTableProvider,
    };

    #[derive(Clone, Default)]
    struct FixtureTable(Arc<AtomicBool>);

    impl ProcessTableProvider for FixtureTable {
        fn process_basenames(&self) -> std::io::Result<Vec<String>> {
            let basename = if self.0.load(Ordering::SeqCst) {
                "protected-fixture"
            } else {
                "ordinary-fixture"
            };
            Ok(vec![basename.to_owned()])
        }
    }

    let run_dir = tempfile::tempdir()?;
    let fixture = FixtureTable::default();
    let detector = ActiveSessionGate::with_process_table(
        ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
            basenames: vec!["protected-fixture".to_owned()],
        }),
        fixture.clone(),
    )?;
    let mut gate = SchedulerActiveSessionGate {
        detector,
        run_dir: run_dir.path(),
        state: SchedulerActiveSessionState::default(),
        next_check: Instant::now(),
    };
    let cancellation = ProcessCancellation::new();

    assert!(gate.permits_dispatch(0, &cancellation)?);
    fixture.0.store(true, Ordering::SeqCst);
    gate.observe(1, true)?;
    gate.observe(1, true)?;
    gate.next_check = Instant::now() + Duration::from_secs(60);
    fixture.0.store(false, Ordering::SeqCst);
    assert!(!gate.permits_dispatch(0, &cancellation)?);

    let cancelled = cancellation.child_scope();
    cancelled.cancel();
    assert!(gate.wait_for_next_check(&cancelled).is_err());
    assert!(gate.state.held);
    gate.next_check = Instant::now();
    assert!(gate.permits_dispatch(0, &cancellation)?);

    let events = fs::read_to_string(run_dir.path().join("active-session-gate.jsonl"))?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<serde_json::Result<Vec<_>>>()?;
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["kind"], "active_session_detected");
    assert_eq!(events[0]["match_count"], 1);
    assert_eq!(events[1]["kind"], "spawn_held");
    assert_eq!(events[1]["worker_count"], 1);
    assert_eq!(events[2]["kind"], "active_session_cleared");
    assert_eq!(events[2]["match_count"], 0);
    Ok(())
}

pub(super) fn execute_with_serial_active_session_monitor(
    gate: Option<&mut SchedulerActiveSessionGate<'_>>,
    cancellation: &ProcessCancellation,
    has_pending_dispatch: bool,
    execute: impl FnOnce() -> Result<AssignmentExecutionOutcome>,
) -> Result<(AssignmentExecutionOutcome, Result<()>)> {
    let Some(gate) = gate else {
        return Ok((execute()?, Ok(())));
    };
    // Keep serial assignment execution on the caller's thread so its bound
    // routing, runtime, and input context stays in scope.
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
        let monitor_result = monitor.join().unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "supervisor active-session monitor panicked"
            ))
        });
        Ok((outcome?, monitor_result))
    })
}
