use super::{
    ensure_not_cancelled, ensure_setup_budget, process_ownership_error, ProcessCancellation,
    ProcessDeadlines, ProcessRunError, ProcessSpec, POLL_INTERVAL,
};
#[cfg(target_os = "linux")]
use crate::active_session_gate::coordinator::{ActiveSessionWorker, WorkerDirective};
use crate::active_session_gate::{
    coordinator::{current_worker_coordinator, ActiveSessionCoordinator},
    record_event, ActiveSessionGate, GateObservation,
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

pub(super) struct Receipt {
    run_dir: Option<PathBuf>,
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

    fn observe_hold(&self, observation: GateObservation, spawn: bool) {
        self.record("active_session_detected", observation, 0);
        if spawn {
            self.record("spawn_held", observation, 0);
        }
    }

    fn observe_clear(&self, observation: GateObservation) {
        self.record("active_session_cleared", observation, 0);
    }
}

impl ActiveSessionAdmission {
    pub(super) fn from_spec(spec: &ProcessSpec) -> io::Result<Option<Self>> {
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
    pub(super) fn release<T>(
        &self,
        worker: &ActiveSessionWorker,
        deadlines: &mut ProcessDeadlines,
        cancellation: &ProcessCancellation,
        label: &str,
        command: &str,
        mut release: impl FnMut(Option<Instant>) -> T,
    ) -> Result<T, ProcessRunError> {
        let phase = "active-session start gate";
        loop {
            let setup_deadline = deadlines.setup();
            let attempt = worker
                .try_release(|| {
                    ensure_not_cancelled(cancellation, label, command, phase)?;
                    ensure_setup_budget(setup_deadline, label, command, phase)?;
                    Ok(release(setup_deadline))
                })
                .map_err(|source| {
                    process_ownership_error(label.to_owned(), command.to_owned(), source)
                })?;
            if let Some(result) = attempt {
                return result;
            }
            self.wait(cancellation, label, command, deadlines)?;
        }
    }

    // Returns only the time excluded from the operation budget. A clear check
    // on the first observation consumes the ordinary setup budget.
    pub(super) fn wait(
        &self,
        cancellation: &ProcessCancellation,
        label: &str,
        command: &str,
        deadlines: &mut ProcessDeadlines,
    ) -> Result<(), ProcessRunError> {
        let phase = "active-session admission";
        let check_budget = |wall| {
            ensure_not_cancelled(cancellation, label, command, phase)?;
            ensure_setup_budget(wall, label, command, phase)
        };
        let mut held_at = None;
        loop {
            check_budget(deadlines.wall)?;
            let ready = match self {
                Self::Supervised(coordinator) => coordinator
                    .refresh(true)
                    .and_then(|_| coordinator.permits_dispatch())
                    .map_err(|source| {
                        process_ownership_error(label.to_owned(), command.to_owned(), source)
                    })?,
                Self::Standalone { gate, receipt } => {
                    let observation = gate.check();
                    check_budget(deadlines.wall)?;
                    if observation.permitted && held_at.is_some() {
                        receipt.observe_clear(observation);
                    } else if !observation.permitted && held_at.is_none() {
                        receipt.observe_hold(observation, true);
                    }
                    observation.permitted
                }
            };
            check_budget(deadlines.wall)?;
            if ready {
                return deadlines.extend_for_hold(
                    held_at.map_or(Duration::ZERO, |at: Instant| at.elapsed()),
                    label,
                    command,
                );
            }
            held_at.get_or_insert_with(Instant::now);
            let next_poll = Instant::now() + self.poll_interval();
            loop {
                check_budget(deadlines.wall)?;
                let remaining = next_poll.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                thread::sleep(remaining.min(POLL_INTERVAL));
            }
        }
    }
}

#[derive(Default)]
struct ClockState {
    held_at: Option<Instant>,
    held_total: Duration,
    failed: bool,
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
}

pub(super) struct ActiveSessionMonitor {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    pub(super) clock: ActiveSessionClock,
}

impl ActiveSessionMonitor {
    #[cfg(target_os = "linux")]
    pub(super) fn start(
        admission: ActiveSessionAdmission,
        owned: MonitorTree,
        cancellation: &ProcessCancellation,
        worker: Option<Arc<ActiveSessionWorker>>,
        wall_deadline: Option<Instant>,
    ) -> io::Result<Self> {
        let clock = ActiveSessionClock::default();
        let monitor_clock = clock.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let monitor_stop = stop.clone();
        let cancellation = cancellation.clone();
        let thread = thread::Builder::new()
            .name("mars-active-session".into())
            .spawn(move || {
                let stopped =
                    || monitor_stop.load(Ordering::Acquire) || cancellation.is_cancelled();
                let expired = || wall_deadline.is_some_and(|deadline| Instant::now() >= deadline);
                let interrupted = || stopped() || expired();
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let context = MonitorContext {
                        owned: &owned,
                        clock: &monitor_clock,
                        interrupted: &interrupted,
                        wall_deadline,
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
                if !stopped() && (expired() || !matches!(result, Ok(Ok(())))) {
                    if !expired() {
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
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

#[cfg(target_os = "linux")]
impl ActiveSessionClock {
    fn finish_hold(&self) {
        let mut state = self.state();
        if let Some(at) = state.held_at.take() {
            state.held_total = state.held_total.saturating_add(at.elapsed());
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) enum MonitorTree {
    Systemd(Arc<OwnedTree>),
    LinuxGroup(Arc<OwnedGroup>),
}

#[cfg(target_os = "linux")]
impl MonitorTree {
    fn live(&self) -> io::Result<bool> {
        match self {
            Self::Systemd(tree) => tree.monitor_live(),
            Self::LinuxGroup(group) => Ok(!group.leader_exited()?),
        }
    }

    fn verify_held(&self) -> io::Result<()> {
        match self {
            Self::Systemd(tree) => tree.verify_held(),
            Self::LinuxGroup(group) => group.verify_held(),
        }
    }

    fn set_frozen(&self, freeze: bool, stopped: &dyn Fn() -> bool) -> io::Result<()> {
        match self {
            Self::Systemd(tree) => tree.set_frozen(freeze, stopped),
            Self::LinuxGroup(group) => group.set_frozen(freeze, stopped),
        }
    }

    fn kill(&self) -> io::Result<()> {
        match self {
            Self::Systemd(tree) => tree.kill(),
            Self::LinuxGroup(group) => group.kill(),
        }
    }
}

#[cfg(target_os = "linux")]
struct MonitorContext<'a> {
    owned: &'a MonitorTree,
    clock: &'a ActiveSessionClock,
    interrupted: &'a dyn Fn() -> bool,
    wall_deadline: Option<Instant>,
}

#[cfg(target_os = "linux")]
impl MonitorContext<'_> {
    fn wait(&self, interval: Duration) {
        let wait = self.wall_deadline.map_or(interval, |deadline| {
            interval.min(deadline.saturating_duration_since(Instant::now()))
        });
        thread::park_timeout(wait);
    }

    fn live(&self) -> io::Result<bool> {
        Ok(!(self.interrupted)() && self.owned.live()?)
    }

    fn freeze(&self) -> io::Result<()> {
        self.clock.state().held_at = Some(Instant::now());
        self.owned.set_frozen(true, self.interrupted)?;
        self.owned.verify_held()
    }

    fn thaw(&self) -> io::Result<()> {
        self.owned.set_frozen(false, self.interrupted)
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
                if worker.try_resume(|| context.thaw())? {
                    context.clock.finish_hold();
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
        let observation = gate.check();
        if !context.live()? {
            return Ok(());
        }
        match (held, observation.permitted) {
            (false, false) => {
                receipt.observe_hold(observation, false);
                context.freeze()?;
                held = true;
                receipt.record("workers_paused", observation, 1);
            }
            (true, true) => {
                receipt.observe_clear(observation);
                context.thaw()?;
                context.clock.finish_hold();
                held = false;
                receipt.record("workers_resumed", observation, 1);
            }
            (true, false) => context.owned.verify_held()?,
            (false, true) => {}
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::install_owned_group_entry;
#[cfg(target_os = "linux")]
pub(super) use linux::{OwnedGroup, OwnedTree};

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

    #[cfg(all(
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(in crate::process_runner) fn install_owned_group_entry() -> io::Result<()> {
        // seccomp_data starts with the syscall number followed by the audit architecture.
        // Refuse compatibility ABIs so their differently numbered group syscalls cannot escape.
        #[cfg(target_arch = "x86_64")]
        const AUDIT_ARCH: u32 = 0xc000_003e;
        #[cfg(target_arch = "aarch64")]
        const AUDIT_ARCH: u32 = 0xc000_00b7;
        const LOAD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
        const EQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        const BIT_SET: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
        const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
        const X32_ABI_BIT: u32 = 0x4000_0000;
        let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut instructions = [
            instruction(LOAD, 0, 0, 4),
            instruction(EQ, 1, 0, AUDIT_ARCH),
            instruction(RETURN, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
            instruction(LOAD, 0, 0, 0),
            instruction(BIT_SET, 2, 0, X32_ABI_BIT),
            instruction(EQ, 1, 0, libc::SYS_setsid as u32),
            instruction(EQ, 0, 1, libc::SYS_setpgid as u32),
            instruction(RETURN, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
            instruction(RETURN, 0, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let filter = libc::sock_fprog {
            len: instructions.len() as u16,
            filter: instructions.as_mut_ptr(),
        };
        // SAFETY: this runs only in Command::pre_exec. These syscalls use initialized
        // arguments and never lock Rust state or allocate. All descendants inherit the filter.
        if unsafe {
            libc::setsid() < 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1_u64, 0_u64, 0_u64, 0_u64) != 0
                || libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &filter as *const libc::sock_fprog,
                ) != 0
        } {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(not(all(
        target_endian = "little",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    pub(in crate::process_runner) fn install_owned_group_entry() -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// The leader is our direct child and stays unreaped until the monitor
    /// joins and this group receives any final signal. Its private session
    /// prevents unrelated processes from joining the group.
    pub(in crate::process_runner) struct OwnedGroup {
        pid: libc::pid_t,
        start_ticks: u64,
        killed: AtomicBool,
    }

    impl OwnedGroup {
        pub(in crate::process_runner) fn capture(pid: u32) -> io::Result<Self> {
            let pid = libc::pid_t::try_from(pid).map_err(io::Error::other)?;
            let start_ticks = Self::identity(pid)?;
            let owned = Self {
                pid,
                start_ticks,
                killed: AtomicBool::new(false),
            };
            owned.leader_exited()?;
            Ok(owned)
        }

        fn identity(pid: libc::pid_t) -> io::Result<u64> {
            let stat = fs::read(format!("/proc/{pid}/stat"))?;
            Self::parse_identity(pid, &stat)
        }

        fn parse_identity(pid: libc::pid_t, stat: &[u8]) -> io::Result<u64> {
            let invalid = || refusal("active-session group leader identity is unavailable");
            let tail = stat
                .rsplit(|byte| *byte == b')')
                .next()
                .ok_or_else(invalid)?;
            let fields = tail
                .split(|byte| byte.is_ascii_whitespace())
                .filter(|field| !field.is_empty())
                .collect::<Vec<_>>();
            let number = |index: usize| -> io::Result<u64> {
                std::str::from_utf8(fields.get(index).ok_or_else(invalid)?)
                    .ok()
                    .and_then(|field| field.parse().ok())
                    .ok_or_else(invalid)
            };
            // Fields 5, 6 and 22 are the PGID, SID and start time. The tail begins at field 3.
            if pid <= 0 || number(2)? != pid as u64 || number(3)? != pid as u64 {
                return Err(invalid());
            }
            number(19)
        }

        fn verify(&self) -> io::Result<()> {
            Self::verify_incarnation(self.start_ticks, Self::identity(self.pid)?)
        }

        fn verify_incarnation(expected_ticks: u64, start_ticks: u64) -> io::Result<()> {
            if start_ticks != expected_ticks {
                return Err(refusal("active-session group leader start time changed"));
            }
            Ok(())
        }

        pub(in crate::process_runner) fn leader_exited(&self) -> io::Result<bool> {
            let mut status = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
            // SAFETY: valid output storage and our own child. WNOWAIT retains its PID.
            if unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.pid as libc::id_t,
                    status.as_mut_ptr(),
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: successful waitid initialized the status; zero means no exit is ready.
            Ok(unsafe { status.assume_init().si_pid() } == self.pid)
        }

        fn kill_verified_group(&self) -> io::Result<()> {
            self.leader_exited()?; // Refuse a leader that is no longer our unreaped child.
            self.verify()?;
            // SAFETY: verified the privately launched session/group and retained its leader PID.
            if unsafe { libc::kill(-self.pid, libc::SIGKILL) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        pub(super) fn verify_held(&self) -> io::Result<()> {
            // Process groups have no kernel-wide stopped state. Leader and ancestry samples
            // cannot account for an uninterruptible, reparented, or otherwise unseen member.
            // Decline suspension and let the monitor terminate the verified group.
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "active-session process group cannot verify a tree-wide hold",
            ))
        }

        pub(super) fn set_frozen(
            &self,
            _freeze: bool,
            _stopped: &dyn Fn() -> bool,
        ) -> io::Result<()> {
            self.verify_held()
        }

        pub(in crate::process_runner) fn kill(&self) -> io::Result<()> {
            if !self.killed.load(Ordering::Acquire) {
                match self.kill_verified_group() {
                    Ok(()) => {}
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(error) => return Err(error),
                }
                self.killed.store(true, Ordering::Release);
            }
            Ok(())
        }

        /// Called after the group was signalled with its leader still pinned, and
        /// the leader has been reaped. A reused PGID can only delay verification.
        pub(in crate::process_runner) fn verify_empty_until(
            &self,
            deadline: Instant,
        ) -> io::Result<()> {
            loop {
                // SAFETY: signal zero only checks for group existence. It changes no process.
                if unsafe { libc::kill(-self.pid, 0) } != 0 {
                    match io::Error::last_os_error().raw_os_error() {
                        Some(libc::ESRCH) => return Ok(()),
                        Some(libc::EPERM) => {}
                        _ => return Err(io::Error::last_os_error()),
                    }
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "active-session process group remained present after termination",
                    ));
                }
                thread::sleep(POLL_INTERVAL);
            }
        }
    }

    impl Drop for OwnedGroup {
        fn drop(&mut self) {
            if let Err(error) = self.kill() {
                tracing::error!(error_kind = ?error.kind(), "active-session group drop could not verify termination");
            }
        }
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

        pub(super) fn set_frozen(
            &self,
            freeze: bool,
            stopped: &dyn Fn() -> bool,
        ) -> io::Result<()> {
            self.verify_target()?;
            self.verify_owner_death()?;
            if !self
                .events()?
                .is_some_and(|events| events.populated && events.frozen != freeze)
            {
                return Err(refusal(
                    "active-session cgroup state changed before the transition",
                ));
            }
            let mut control = self.open(c"cgroup.freeze", libc::O_WRONLY)?;
            if stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            control.write_all(if freeze { b"1\n" } else { b"0\n" })?;
            let deadline = Instant::now() + super::super::SYSTEMD_OPERATION_GRACE;
            loop {
                if stopped() {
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
    fn active_session_gate_rejects_reused_or_moved_group_leader() {
        let fake_stat = |group, session, start| {
            format!("420 (fixture ) with spaces) T 5 {group} {session} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {start}")
        };
        let verify = |group_id, session_id, start| {
            OwnedGroup::parse_identity(420, fake_stat(group_id, session_id, start).as_bytes())
                .and_then(|identity| OwnedGroup::verify_incarnation(12345, identity))
        };
        assert!(verify(420, 420, 12345).is_ok());
        assert!(verify(420, 420, 12346).is_err());
        assert!(verify(421, 420, 12345).is_err());
        assert!(verify(420, 421, 12345).is_err());
    }

    #[cfg(test)]
    #[test]
    fn active_session_group_refuses_unverifiable_hold_and_resume() {
        // No child is launched or signalled by this fixture.
        let group = OwnedGroup {
            pid: 420,
            start_ticks: 12345,
            killed: AtomicBool::new(true),
        };
        for freeze in [true, false] {
            let error = group.set_frozen(freeze, &|| false).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        }
        assert!(group.verify_held().is_err());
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
