#[cfg(target_os = "linux")]
use super::SYSTEMD_OPERATION_GRACE;
use super::{
    ensure_not_cancelled, ensure_setup_budget, process_ownership_error, FixedProcessDeadline,
    ProcessCancellation, ProcessDeadlines, ProcessRunError, ProcessSpec, POLL_INTERVAL,
};
#[cfg(target_os = "linux")]
use crate::active_session_gate::coordinator::{ActiveSessionWorker, WorkerDirective};
use crate::active_session_gate::{
    coordinator::{
        current_worker_cancellation, current_worker_coordinator, ActiveSessionCoordinator,
    },
    record_event, ActiveSessionGate, GateObservation, ObservationHistory,
};
use std::{
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(super) enum ActiveSessionAdmission {
    Supervised(Arc<ActiveSessionCoordinator>),
    Standalone {
        gate: ActiveSessionGate,
        receipt: Receipt,
    },
}

pub(super) struct AdmissionClearance {
    #[cfg(target_os = "linux")]
    held: Duration,
    #[cfg(target_os = "linux")]
    observed_at: Instant,
}

pub(super) struct Receipt {
    run_dir: Option<PathBuf>,
    history: Mutex<ObservationHistory>,
}

impl Receipt {
    fn record(&self, kind: &str, observation: GateObservation, workers: usize) {
        tracing::debug!(kind, match_count = observation.match_count, workers);
        if let Some(dir) = &self.run_dir {
            if let Err(error) = record_event(dir, kind, observation.match_count, workers) {
                tracing::warn!(kind, error_kind = ?error.kind(), "active-session receipt append failed");
            }
        }
    }

    fn observe(&self, observation: GateObservation) {
        let mut history = self.history.lock().unwrap_or_else(|err| err.into_inner());
        for kind in history.transitions(observation) {
            self.record(kind, observation, 0);
        }
    }
}

impl ActiveSessionAdmission {
    pub(super) fn from_spec(spec: &ProcessSpec) -> io::Result<Option<Self>> {
        if spec.active_session_low_load {
            return Ok(None);
        }
        if let Some(coordinator) = current_worker_coordinator() {
            return Ok(Some(Self::Supervised(coordinator)));
        }
        let gate = match &spec.active_session_gate_config {
            Some(config) => ActiveSessionGate::new(config.clone())?,
            None => match ActiveSessionGate::from_env() {
                Some(gate) => gate,
                None => return Ok(None),
            },
        };
        Ok(Some(Self::Standalone {
            gate,
            receipt: Receipt {
                run_dir: spec.active_session_gate_run_dir.clone(),
                history: Mutex::default(),
            },
        }))
    }

    fn poll_interval(&self) -> Duration {
        match self {
            Self::Supervised(coordinator) => coordinator.poll_interval(),
            Self::Standalone { gate, .. } => gate.poll_interval(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn register_worker(&self) -> io::Result<Option<Arc<ActiveSessionWorker>>> {
        match self {
            Self::Supervised(coordinator) => coordinator.register_worker().map(Arc::new).map(Some),
            Self::Standalone { .. } => Ok(None),
        }
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn release(
        &self,
        worker: Option<&ActiveSessionWorker>,
        deadlines: &mut ProcessDeadlines,
        cancellation: &ProcessCancellation,
        label: &str,
        command: &str,
        revalidate_entry: impl Fn() -> io::Result<()>,
        mut validate_authority: Option<impl FnMut() -> io::Result<()>>,
        mut release: impl FnMut(&ProcessDeadlines, Instant) -> io::Result<bool>,
    ) -> Result<io::Result<()>, ProcessRunError> {
        let phase = "active-session start gate";
        loop {
            ensure_not_cancelled(cancellation, label, command, phase)?;
            deadlines.fixed.ensure_budget(label, command, phase)?;
            ensure_setup_budget(deadlines.setup(), label, command, phase)?;
            if let Err(error) = revalidate_entry() {
                return Ok(Err(error));
            }
            // A hold observed after the expensive custody check requires another
            // revalidation before the next final detector check.
            let mut clearance = self.wait(cancellation, label, command, deadlines)?;
            if !clearance.held.is_zero() {
                continue;
            }
            let mut release_window = SYSTEMD_OPERATION_GRACE;
            if let Some(validate) = validate_authority.as_mut() {
                if let Err(error) = validate() {
                    return Ok(Err(error));
                }
                // The authority check can include a CAM round trip. Observe again
                // before signalling, and start over after any resulting hold.
                clearance = self.wait(cancellation, label, command, deadlines)?;
                if !clearance.held.is_zero() {
                    continue;
                }
                // Also catch authority changes during that final observation.
                if let Err(error) = validate() {
                    return Ok(Err(error));
                }
                release_window += coding_agent_manager_lib::account_authority::REQUEST_IO_DEADLINE;
            }
            // Polling cadence is independent of the bounded custody and
            // authority checks that can follow the last clear observation.
            let clear_until = clearance.observed_at + release_window;
            let mut check_and_signal = || {
                ensure_not_cancelled(cancellation, label, command, phase)?;
                ensure_setup_budget(deadlines.setup(), label, command, phase)?;
                deadlines.fixed.ensure_budget(label, command, phase)?;
                Ok(release(deadlines, clear_until))
            };
            let mut signal = || match check_and_signal() {
                Ok(Ok(false)) => None,
                Ok(Ok(true)) => Some(Ok(Ok(()))),
                Ok(Err(error)) => Some(Ok(Err(error))),
                Err(error) => Some(Err(error)),
            };
            let attempt = match worker {
                Some(worker) => worker.try_release(signal).map_err(|source| {
                    process_ownership_error(label.to_owned(), command.to_owned(), source)
                })?,
                None => signal(),
            };
            if let Some(result) = attempt {
                return result;
            }
        }
    }

    // A clear check on the first observation consumes the ordinary setup budget.
    pub(super) fn wait(
        &self,
        cancellation: &ProcessCancellation,
        label: &str,
        command: &str,
        deadlines: &mut ProcessDeadlines,
    ) -> Result<AdmissionClearance, ProcessRunError> {
        let phase = "active-session admission";
        let fixed = deadlines.fixed;
        let worker_cancellation = current_worker_cancellation();
        let check_budget = |elapsed, held| {
            ensure_not_cancelled(cancellation, label, command, phase)?;
            if let Some(worker) = worker_cancellation.as_ref().filter(|_| held) {
                ensure_not_cancelled(worker, label, command, phase)?;
            }
            fixed.ensure_budget(label, command, phase)?;
            ensure_setup_budget(elapsed, label, command, phase)
        };
        let mut held_at: Option<Instant> = None;
        loop {
            let held = held_at.is_some();
            let elapsed = if held { None } else { deadlines.elapsed };
            let interrupted = || {
                let now = Instant::now();
                cancellation.is_cancelled()
                    || (held
                        && worker_cancellation
                            .as_ref()
                            .is_some_and(ProcessCancellation::is_cancelled))
                    || fixed.expired_at(now)
                    || elapsed.is_some_and(|deadline| now >= deadline)
            };
            check_budget(elapsed, held)?;
            let ready = match self {
                Self::Supervised(coordinator) => coordinator
                    .refresh_interruptible(true, &interrupted)
                    .and_then(|(_, observed_at)| {
                        coordinator
                            .permits_dispatch()
                            .map(|ready| (ready, observed_at))
                    }),
                Self::Standalone { gate, receipt } => {
                    gate.check_interruptible(&interrupted).map(|observation| {
                        let observed_at = Instant::now();
                        receipt.observe(observation);
                        if !observation.permitted && held_at.is_none() {
                            receipt.record("spawn_held", observation, 0);
                        }
                        (observation.permitted, observed_at)
                    })
                }
            };
            check_budget(elapsed, held)?;
            let (ready, _observed_at) = ready.map_err(|source| {
                process_ownership_error(label.to_owned(), command.to_owned(), source)
            })?;
            if ready {
                let held = held_at.map_or(Duration::ZERO, |at: Instant| at.elapsed());
                deadlines.extend_for_hold(held, label, command)?;
                return Ok(AdmissionClearance {
                    #[cfg(target_os = "linux")]
                    held,
                    #[cfg(target_os = "linux")]
                    observed_at: _observed_at,
                });
            }
            held_at.get_or_insert_with(Instant::now);
            let next_poll = Instant::now() + self.poll_interval();
            loop {
                check_budget(None, true)?;
                let remaining = next_poll.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                thread::sleep(remaining.min(POLL_INTERVAL));
            }
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn start_gate_revalidates_authority_after_an_admission_hold() {
    use std::{cell::Cell, collections::VecDeque};

    use crate::active_session_gate::{
        ActiveSessionGateConfig, DetectorConfig, ProcessTableProvider,
    };

    struct FixtureTable(Mutex<VecDeque<&'static str>>);
    impl ProcessTableProvider for FixtureTable {
        fn process_basenames(&self) -> io::Result<Vec<String>> {
            Ok(vec![self.0.lock().unwrap().pop_front().unwrap().to_owned()])
        }
    }

    let mut config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
        basenames: vec!["protected-fixture".into()],
    });
    config.poll_interval = Duration::from_millis(1);
    let gate = ActiveSessionGate::with_process_table(
        config,
        FixtureTable(Mutex::new(VecDeque::from([
            "protected-fixture",
            "ordinary-fixture",
            "ordinary-fixture",
        ]))),
    )
    .unwrap();
    let coordinator = Arc::new(ActiveSessionCoordinator::new(Arc::new(gate)));
    let worker = coordinator.register_worker().unwrap();
    let admission = ActiveSessionAdmission::Supervised(Arc::clone(&coordinator));
    let mut deadlines = ProcessDeadlines {
        elapsed: None,
        fixed: FixedProcessDeadline::default(),
    };
    let package_checks = Cell::new(0);
    let result = admission.release(
        Some(&worker),
        &mut deadlines,
        &ProcessCancellation::new(),
        "fixture",
        "fixture",
        || {
            package_checks.set(package_checks.get() + 1);
            Ok(())
        },
        Some(|| {
            assert_eq!(package_checks.get(), 2);
            assert!(coordinator.permits_dispatch().unwrap());
            Err(io::Error::other(
                "fixture authority changed during the hold",
            ))
        }),
        |_, _| panic!("changed authority must not release the target"),
    );
    assert_eq!(
        result.unwrap().unwrap_err().to_string(),
        "fixture authority changed during the hold"
    );
    worker.finish().unwrap();
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn start_gate_observes_a_hold_that_begins_during_authority_validation() {
    use std::cell::Cell;
    use std::sync::atomic::AtomicU8;

    use crate::active_session_gate::{
        ActiveSessionGateConfig, DetectorConfig, ProcessTableProvider,
    };

    struct FixtureTable(Arc<AtomicU8>);
    impl ProcessTableProvider for FixtureTable {
        fn process_basenames(&self) -> io::Result<Vec<String>> {
            let first_held_sample = self
                .0
                .compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok();
            Ok(vec![if first_held_sample {
                "protected-fixture".into()
            } else {
                "ordinary-fixture".into()
            }])
        }
    }

    let state = Arc::new(AtomicU8::new(0));
    let mut config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
        basenames: vec!["protected-fixture".into()],
    });
    config.poll_interval = Duration::from_millis(1);
    let gate =
        ActiveSessionGate::with_process_table(config, FixtureTable(Arc::clone(&state))).unwrap();
    let admission = ActiveSessionAdmission::Standalone {
        gate,
        receipt: Receipt {
            run_dir: None,
            history: Mutex::default(),
        },
    };
    let mut deadlines = ProcessDeadlines {
        elapsed: None,
        fixed: FixedProcessDeadline::default(),
    };
    let checks = Cell::new(0);
    let error = admission
        .release(
            None,
            &mut deadlines,
            &ProcessCancellation::new(),
            "fixture",
            "fixture",
            || Ok(()),
            Some(|| {
                if checks.replace(checks.get() + 1) == 0 {
                    state.store(1, Ordering::SeqCst);
                    return Ok(());
                }
                assert_eq!(state.load(Ordering::SeqCst), 2);
                Err(io::Error::other(
                    "fixture authority invalidated during hold",
                ))
            }),
            |_, _| panic!("protected transition must renew the authority check"),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "fixture authority invalidated during hold"
    );
}

#[derive(Default)]
struct ClockState {
    held_at: Option<Instant>,
    held_total: Duration,
    failed: bool,
    cancelled: bool,
}

#[derive(Clone, Default)]
pub(super) struct ActiveSessionClock(Arc<Mutex<ClockState>>);

impl ActiveSessionClock {
    fn state(&self) -> MutexGuard<'_, ClockState> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn observed_at(&self, now: Instant) -> Instant {
        let state = self.state();
        let held_so_far = state
            .held_at
            .map_or(Duration::ZERO, |at| now.saturating_duration_since(at));
        now.checked_sub(state.held_total.saturating_add(held_so_far))
            .unwrap_or(now)
    }

    pub(super) fn is_held(&self) -> bool {
        self.state().held_at.is_some()
    }

    pub(super) fn failed(&self) -> bool {
        self.state().failed
    }

    pub(super) fn cancelled(&self) -> bool {
        self.state().cancelled
    }
}

pub(super) struct ActiveSessionMonitor {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    pub(super) clock: ActiveSessionClock,
}

impl ActiveSessionMonitor {
    pub(super) fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn start(
        admission: ActiveSessionAdmission,
        owned: Arc<OwnedTree>,
        cancellation: &ProcessCancellation,
        worker: Option<Arc<ActiveSessionWorker>>,
        fixed_deadline: FixedProcessDeadline,
    ) -> io::Result<Self> {
        let clock = ActiveSessionClock::default();
        let monitor_clock = clock.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let monitor_stop = stop.clone();
        let cancellation = cancellation.clone();
        // The monitor runs on a different thread and may first encounter a hold much later.
        let worker_cancellation = current_worker_cancellation();
        let thread = thread::Builder::new()
            .name("mars-active-session".into())
            .spawn(move || {
                let stopped =
                    || monitor_stop.load(Ordering::Acquire) || cancellation.is_cancelled();
                let deadline_expired = std::cell::Cell::new(false);
                let expired = || {
                    let expired =
                        deadline_expired.get() || fixed_deadline.expired_at(Instant::now());
                    deadline_expired.set(expired);
                    expired
                };
                let interrupted = || {
                    stopped()
                        || monitor_clock.cancel_hold(worker_cancellation.as_ref())
                        || expired()
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let context = MonitorContext {
                        owned: &owned,
                        clock: &monitor_clock,
                        interrupted: &interrupted,
                        worker_cancellation: worker_cancellation.as_ref(),
                        fixed_deadline,
                    };
                    match admission {
                        ActiveSessionAdmission::Supervised(coordinator) => {
                            let worker = worker.as_deref().ok_or_else(|| {
                                io::Error::other(
                                    "active-session worker was not registered before release",
                                )
                            })?;
                            monitor_supervised(worker, coordinator.poll_interval(), &context)
                        }
                        ActiveSessionAdmission::Standalone { gate, receipt } => {
                            monitor_standalone(&gate, &receipt, &context)
                        }
                    }
                }));
                let cancelled_in_hold = monitor_clock.cancelled();
                if cancelled_in_hold || (!stopped() && (expired() || !matches!(result, Ok(Ok(())))))
                {
                    if !cancelled_in_hold && !expired() {
                        monitor_clock.state().failed = true;
                        tracing::warn!(
                            "active-session tree control could not verify a required transition"
                        );
                    }
                    // A blocked interactive reader may still need the owned child to exit before
                    // the runner can collect its normal shutdown evidence.
                    let _ = owned.kill();
                }
                monitor_clock.finish_hold();
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
            clock,
        })
    }
}

impl Drop for ActiveSessionMonitor {
    fn drop(&mut self) {
        self.request_stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(target_os = "linux")]
impl ActiveSessionClock {
    fn cancel_hold(&self, cancellation: Option<&ProcessCancellation>) -> bool {
        if cancellation.is_some_and(|token| self.is_held() && token.is_cancelled()) {
            self.state().cancelled = true;
            true
        } else {
            false
        }
    }

    fn finish_resume(&self, cancellation: Option<&ProcessCancellation>) -> io::Result<()> {
        // Thaw verification may have completed after its last cancellation check.
        if self.cancel_hold(cancellation) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.finish_hold();
        Ok(())
    }

    fn finish_hold(&self) {
        let mut state = self.state();
        if let Some(at) = state.held_at.take() {
            state.held_total = state.held_total.saturating_add(at.elapsed());
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn active_session_resume_latches_cancellation_after_thaw_verification() {
    let clock = ActiveSessionClock::default();
    clock.state().held_at = Some(Instant::now());
    let cancellation = ProcessCancellation::new();

    assert!(!clock.cancel_hold(Some(&cancellation)));
    cancellation.cancel();

    let error = clock.finish_resume(Some(&cancellation)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(clock.cancelled());
    assert!(clock.is_held());
}

#[cfg(target_os = "linux")]
struct MonitorContext<'a> {
    owned: &'a OwnedTree,
    clock: &'a ActiveSessionClock,
    interrupted: &'a dyn Fn() -> bool,
    worker_cancellation: Option<&'a ProcessCancellation>,
    fixed_deadline: FixedProcessDeadline,
}

#[cfg(target_os = "linux")]
impl MonitorContext<'_> {
    fn wait(&self, interval: Duration) {
        let next_poll = Instant::now() + interval;
        while !(self.interrupted)() {
            let now = Instant::now();
            let mut wait = next_poll.saturating_duration_since(now);
            if let Some(remaining) = self.fixed_deadline.remaining_at(now) {
                wait = wait.min(remaining);
            }
            if self.fixed_deadline.unix_millis.is_some() || self.clock.is_held() {
                // Recheck the wall clock and held cancellation between detector polls.
                wait = wait.min(POLL_INTERVAL);
            }
            if wait.is_zero() {
                return;
            }
            thread::park_timeout(wait);
        }
    }

    fn live(&self) -> io::Result<bool> {
        Ok(!(self.interrupted)() && self.owned.monitor_live()?)
    }

    fn freeze(&self) -> io::Result<()> {
        self.clock.state().held_at.get_or_insert_with(Instant::now);
        self.owned.request_frozen(true, self.interrupted)?;
        self.owned.confirm_frozen(true, self.interrupted)?;
        self.owned.verify_held()
    }

    fn thaw(&self) -> io::Result<()> {
        self.owned.request_frozen(false, self.interrupted)?;
        self.owned.confirm_frozen(false, self.interrupted)
    }
}

#[cfg(target_os = "linux")]
fn monitor_supervised(
    worker: &ActiveSessionWorker,
    poll_interval: Duration,
    context: &MonitorContext<'_>,
) -> io::Result<()> {
    // The scheduler publishes observations, including during serial execution.
    // Poll obligations frequently so a brief hold still receives a verified stop.
    let poll = poll_interval.min(Duration::from_millis(100));
    while context.live()? {
        match worker.directive()? {
            WorkerDirective::Run => {}
            WorkerDirective::Stop => {
                context.freeze()?;
                worker.acknowledge_stopped()?;
            }
            WorkerDirective::Hold => context.owned.verify_held()?,
            WorkerDirective::Resume => {
                let interrupted = || {
                    (context.interrupted)()
                        || matches!(worker.directive(), Ok(WorkerDirective::Stop))
                };
                if worker.try_resume(
                    || context.owned.request_frozen(false, context.interrupted),
                    || context.owned.confirm_frozen(false, &interrupted),
                )? {
                    context.clock.finish_resume(context.worker_cancellation)?;
                } else if matches!(worker.directive()?, WorkerDirective::Stop) {
                    continue;
                }
            }
        }
        context.wait(poll);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn monitor_standalone(
    gate: &ActiveSessionGate,
    receipt: &Receipt,
    context: &MonitorContext<'_>,
) -> io::Result<()> {
    let mut held = false;
    loop {
        context.wait(gate.poll_interval());
        if !context.live()? {
            return Ok(());
        }
        let observation = gate.check_interruptible(context.interrupted)?;
        if !context.live()? {
            return Ok(());
        }
        receipt.observe(observation);
        match (held, observation.permitted) {
            (false, false) => {
                context.freeze()?;
                held = true;
                receipt.record("workers_paused", observation, 1);
            }
            (true, true) => {
                context.thaw()?;
                context.clock.finish_resume(context.worker_cancellation)?;
                held = false;
                receipt.record("workers_resumed", observation, 1);
            }
            (true, false) => context.owned.verify_held()?,
            (false, true) => {}
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::OwnedTree;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::agent_lifecycle::process_start_time;
    use std::{
        ffi::CStr,
        fs::{self, File, OpenOptions},
        io::{Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{
                fs::{MetadataExt, OpenOptionsExt},
                process::CommandExt,
            },
        },
        path::{Path, PathBuf},
        process::{Child, ChildStdin, Command, Stdio},
    };

    // EOF is the crash path. Only joined cleanup after cgroup collection disarms it.
    const OWNER_DEATH_SCRIPT: &str = r#"
if IFS= read -r token && [ "$token" = collected ]; then
    exit 0
fi
printf '%s\n' 1
"#;

    struct OwnerDeathGuardian {
        child: Child,
        liveness: Option<ChildStdin>,
    }

    impl OwnerDeathGuardian {
        fn spawn(shell: &Path, kill: File) -> io::Result<Self> {
            let mut command = Command::new(shell);
            command
                .args(["-c", OWNER_DEATH_SCRIPT])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::from(kill))
                .stderr(Stdio::null());
            // SAFETY: no allocations or locks in pre_exec. The fixed script has only builtins.
            unsafe {
                command.pre_exec(|| {
                    // The private session keeps group signals to the owner or target from
                    // stopping the guardian. Close inherited descriptors on exec.
                    if libc::setsid() < 0
                        || libc::syscall(
                            libc::SYS_close_range,
                            3_u32,
                            u32::MAX,
                            libc::CLOSE_RANGE_CLOEXEC,
                        ) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child = command.spawn()?;
            let liveness = child.stdin.take();
            Ok(Self { child, liveness })
        }

        fn verify_outside(&mut self, target: &Path) -> io::Result<()> {
            let pid = self.child.id();
            if self.child.try_wait()?.is_some() {
                return Err(refusal("active-session owner-death guardian exited"));
            }
            if self.liveness.is_none() {
                return Err(refusal("active-session owner-death guardian lost its pipe"));
            }
            let membership = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
            verify_guardian_membership(&membership, target)?;
            if self.child.try_wait()?.is_some() {
                return Err(refusal("active-session owner-death guardian exited"));
            }
            Ok(())
        }

        fn finish(&mut self) -> io::Result<()> {
            if let Some(mut liveness) = self.liveness.take() {
                liveness.write_all(b"collected\n")?;
            }
            match self.wait()? {
                Some(status) if status.success() => Ok(()),
                Some(_) => Err(refusal("active-session owner-death guardian failed")),
                None => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "active-session owner-death guardian did not exit after collection",
                )),
            }
        }

        fn wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
            super::super::wait_for_exit_until(
                &mut self.child,
                Instant::now() + super::super::SYSTEMD_OPERATION_GRACE,
            )
        }
    }

    impl Drop for OwnerDeathGuardian {
        fn drop(&mut self) {
            self.liveness.take();
            match self.wait() {
                Ok(Some(_)) => {}
                Ok(None) => {
                    // This is the exact unreaped shell we spawned, with no descendants.
                    let _ = self.child.kill();
                    if !matches!(self.wait(), Ok(Some(_))) {
                        super::super::fail_closed_stuck_owner(
                            "active-session owner-death guardian",
                        );
                    }
                }
                Err(error) => tracing::error!(
                    error_kind = ?error.kind(),
                    "active-session owner-death guardian wait failed"
                ),
            }
        }
    }

    fn verify_guardian_membership(membership: &str, target: &Path) -> io::Result<()> {
        let mut unified = membership
            .lines()
            .filter_map(|line| line.strip_prefix("0::"));
        if !target.is_absolute()
            || !unified.next().is_some_and(|path| {
                let path = Path::new(path);
                path.is_absolute() && !path.starts_with(target)
            })
            || unified.next().is_some()
        {
            return Err(refusal(
                "active-session owner-death guardian is not verified outside the frozen subtree",
            ));
        }
        Ok(())
    }

    pub(in crate::process_runner) struct OwnedTree {
        path: PathBuf,
        directory: File,
        pid: u32,
        start: String,
        watch: super::super::PrivateTargetExitWatch,
        membership: PathBuf,
        guardian: Mutex<Option<OwnerDeathGuardian>>,
    }

    struct Events {
        frozen: bool,
        populated: bool,
    }

    impl OwnedTree {
        pub(in crate::process_runner) fn capture(
            path: &Path,
            membership: &Path,
            pid: u32,
        ) -> io::Result<Self> {
            let directory = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(path)?;
            let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
            // SAFETY: fstatfs initializes the output on success and borrows the open directory.
            if unsafe { libc::fstatfs(directory.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the successful syscall initialized the statfs output.
            if i128::from(unsafe { filesystem.assume_init() }.f_type)
                != i128::from(libc::CGROUP2_SUPER_MAGIC)
            {
                return Err(refusal(
                    "active-session control requires the systemd cgroup v2 filesystem",
                ));
            }
            let start = process_start_time(pid)
                .map_err(|_| refusal("active-session target start time unavailable"))?;
            let watch = super::super::PrivateTargetExitWatch::capture(pid, &start, path)
                .ok_or_else(|| {
                    refusal("active-session target could not be pinned in its cgroup")
                })?;
            let owned = Self {
                path: path.to_path_buf(),
                directory,
                pid,
                start,
                watch,
                membership: membership.to_path_buf(),
                guardian: Mutex::new(None),
            };
            owned.verify_target()?;
            drop(owned.open(c"cgroup.freeze", libc::O_WRONLY)?);
            drop(owned.open(c"cgroup.kill", libc::O_WRONLY)?);
            if !owned
                .events()?
                .is_some_and(|events| events.populated && !events.frozen)
            {
                return Err(refusal(
                    "active-session cgroup did not start populated and thawed",
                ));
            }
            Ok(owned)
        }

        pub(in crate::process_runner) fn arm_owner_death(&self, shell: &Path) -> io::Result<()> {
            self.verify_target()?;
            let mut slot = self
                .guardian
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if slot.is_some() {
                return Err(refusal(
                    "active-session owner-death guardian is already armed",
                ));
            }
            let kill = self.open(c"cgroup.kill", libc::O_WRONLY)?;
            let guardian = slot.insert(OwnerDeathGuardian::spawn(shell, kill)?);
            guardian.verify_outside(&self.membership)
        }

        pub(in crate::process_runner) fn finish_owner_death(&self) -> io::Result<()> {
            let mut slot = self
                .guardian
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match slot.take() {
                Some(mut guardian) => guardian.finish(),
                None => Ok(()),
            }
        }

        fn verify_owner_death(&self) -> io::Result<()> {
            self.guardian
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .as_mut()
                .ok_or_else(|| refusal("active-session owner-death guardian is missing"))?
                .verify_outside(&self.membership)
        }

        fn open(&self, name: &CStr, access: libc::c_int) -> io::Result<File> {
            // SAFETY: all names are fixed NUL-terminated single components. The directory
            // descriptor is pinned, and no open uses O_CREAT or follows symlinks.
            let fd = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    access | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: openat returned a new owned descriptor.
            Ok(unsafe { File::from_raw_fd(fd) })
        }

        pub(in crate::process_runner) fn still_at_path(&self) -> io::Result<bool> {
            let pinned = self.directory.metadata()?;
            match fs::symlink_metadata(&self.path) {
                Ok(current) => Ok(current.is_dir()
                    && pinned.dev() == current.dev()
                    && pinned.ino() == current.ino()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(error),
            }
        }

        fn verify_target(&self) -> io::Result<()> {
            if !self.still_at_path()?
                || self.watch.observe() != super::super::PrivateTargetState::Alive
                || !process_start_time(self.pid).is_ok_and(|start| start == self.start)
            {
                return Err(refusal(
                    "active-session target identity or cgroup binding changed",
                ));
            }
            let mut processes = String::new();
            self.open(c"cgroup.procs", libc::O_RDONLY)?
                .take(1024 * 1024)
                .read_to_string(&mut processes)?;
            let pid = self.pid.to_string();
            if !processes.lines().any(|line| line == pid) {
                return Err(refusal("active-session target left its owned cgroup"));
            }
            Ok(())
        }

        pub(in crate::process_runner) fn verify_release(&self) -> io::Result<()> {
            self.verify_target()?;
            self.verify_owner_death()?;
            if !self
                .events()?
                .is_some_and(|events| events.populated && !events.frozen)
            {
                return Err(refusal(
                    "active-session cgroup is not populated and thawed at release",
                ));
            }
            Ok(())
        }

        fn events(&self) -> io::Result<Option<Events>> {
            let result: io::Result<Events> = (|| {
                let mut raw = String::new();
                self.open(c"cgroup.events", libc::O_RDONLY)?
                    .take(4096)
                    .read_to_string(&mut raw)?;
                let read_flag = |name: &str| -> io::Result<bool> {
                    match raw
                        .lines()
                        .find_map(|line| line.split_once(' ').filter(|(key, _)| *key == name))
                    {
                        Some((_, "0")) => Ok(false),
                        Some((_, "1")) => Ok(true),
                        _ => Err(refusal("active-session cgroup event flag was unavailable")),
                    }
                };
                Ok(Events {
                    populated: read_flag("populated")?,
                    frozen: read_flag("frozen")?,
                })
            })();
            match result {
                Ok(events) => Ok(Some(events)),
                Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENODEV)) => {
                    Ok(None)
                }
                Err(error) => Err(error),
            }
        }

        pub(in crate::process_runner) fn populated(&self) -> io::Result<Option<bool>> {
            Ok(self.events()?.map(|events| events.populated))
        }

        pub(super) fn monitor_live(&self) -> io::Result<bool> {
            if self.populated()? == Some(true) {
                self.verify_owner_death()?;
                Ok(true)
            } else {
                Ok(false)
            }
        }

        pub(super) fn verify_held(&self) -> io::Result<()> {
            self.verify_target()?;
            self.verify_owner_death()?;
            if !self
                .events()?
                .is_some_and(|events| events.populated && events.frozen)
            {
                return Err(refusal(
                    "active-session cgroup stopped reporting a verified hold",
                ));
            }
            Ok(())
        }

        pub(super) fn request_frozen(
            &self,
            freeze: bool,
            interrupted: &dyn Fn() -> bool,
        ) -> io::Result<()> {
            self.verify_target()?;
            self.verify_owner_death()?;
            if !self
                .events()?
                .is_some_and(|events| events.populated && (freeze || events.frozen))
            {
                return Err(refusal(
                    "active-session cgroup state changed before the transition",
                ));
            }
            let mut control = self.open(c"cgroup.freeze", libc::O_WRONLY)?;
            // Sample cancellation and both deadline clocks after containment revalidation.
            if interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            control.write_all(if freeze { b"1\n" } else { b"0\n" })
        }

        pub(super) fn confirm_frozen(
            &self,
            freeze: bool,
            interrupted: &dyn Fn() -> bool,
        ) -> io::Result<()> {
            let deadline = Instant::now() + super::super::SYSTEMD_OPERATION_GRACE;
            loop {
                if interrupted() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let events = self
                    .events()?
                    .filter(|events| events.populated)
                    .ok_or_else(|| {
                        refusal("active-session cgroup disappeared during the transition")
                    })?;
                if events.frozen == freeze {
                    self.verify_target()?;
                    return self.verify_owner_death();
                }
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(POLL_INTERVAL);
            }
        }

        pub(in crate::process_runner) fn kill(&self) -> io::Result<()> {
            // cgroup.kill sends SIGKILL to the pinned cgroup and its descendants even when
            // frozen. No numeric PID or path lookup is used to choose the recipients.
            if self.populated()?.is_some_and(|populated| populated) {
                match self
                    .open(c"cgroup.kill", libc::O_WRONLY)
                    .and_then(|mut kill| kill.write_all(b"1\n"))
                {
                    Err(error)
                        if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENODEV)) =>
                    {
                        Ok(())
                    }
                    result => result,
                }
            } else {
                Ok(())
            }
        }
    }

    fn refusal(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, message)
    }

    #[cfg(test)]
    #[test]
    fn active_session_owner_death_guardian_must_be_outside_the_frozen_subtree() {
        let target = Path::new("/user.slice/app.slice/fixture.service");
        assert!(verify_guardian_membership("0::/user.slice/parent.scope\n", target).is_ok());
        assert!(verify_guardian_membership("0::/user.slice/app.slice\n", target).is_ok());
        assert!(
            verify_guardian_membership("0::/user.slice/app.slice/fixture.service\n", target)
                .is_err()
        );
        assert!(verify_guardian_membership(
            "0::/user.slice/app.slice/fixture.service/descendant\n",
            target
        )
        .is_err());
        assert!(verify_guardian_membership("4:cpu:/parent.scope\n", target).is_err());
    }

    #[cfg(test)]
    #[test]
    fn active_session_owner_death_guardian_uses_pinned_output_on_eof() {
        use std::io::{Seek, SeekFrom};
        let (name, paths) = super::super::STRICT_CONTAINMENT_HELPERS[1];
        let shell = super::super::find_trusted_unix_executable(name, paths).unwrap();
        for owner_died in [true, false] {
            // A private anonymous file stands in for cgroup.kill. The same fixed script,
            // stdio binding and join are used with no live cgroup or worker signal.
            let mut sink = tempfile::tempfile().unwrap();
            let mut guardian =
                OwnerDeathGuardian::spawn(&shell, sink.try_clone().unwrap()).unwrap();
            if owner_died {
                drop(guardian.liveness.take());
                assert!(guardian.wait().unwrap().unwrap().success());
            } else {
                guardian.finish().unwrap();
            }
            sink.seek(SeekFrom::Start(0)).unwrap();
            let mut signal = String::new();
            sink.read_to_string(&mut signal).unwrap();
            assert_eq!(signal, if owner_died { "1\n" } else { "" });
        }
    }
}
