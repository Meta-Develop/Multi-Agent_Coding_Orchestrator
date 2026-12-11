use super::{
    ensure_not_cancelled, ProcessCancellation, ProcessRunError, ProcessSpec, POLL_INTERVAL,
};
use crate::{
    active_session_gate::{record_event, ActiveSessionGate, GateObservation},
    artifacts::{resolve_existing_run, RunArtifactFamily},
    orchestrator::RunId,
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

pub(super) struct ActiveSessionAdmission {
    gate: ActiveSessionGate,
    receipt: Receipt,
}

struct Receipt {
    run_dir: Option<PathBuf>,
    scheduler_owned: bool,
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
        if !self.scheduler_owned {
            self.record("active_session_detected", observation, 0);
            if spawn {
                self.record("spawn_held", observation, 0);
            }
        }
    }

    fn observe_clear(&self, observation: GateObservation) {
        if !self.scheduler_owned {
            self.record("active_session_cleared", observation, 0);
        }
    }
}

impl ActiveSessionAdmission {
    pub(super) fn from_spec(spec: &ProcessSpec) -> io::Result<Option<Self>> {
        let gate = match &spec.active_session_gate_config {
            Some(config) => ActiveSessionGate::new(config.clone())?,
            None => match ActiveSessionGate::from_env() {
                Some(gate) => gate,
                None => return Ok(None),
            },
        };
        let run = spec.agent_lifecycle.as_ref().and_then(|metadata| {
            let id = RunId::new(metadata.run_id()).ok()?;
            [
                RunArtifactFamily::Supervise,
                RunArtifactFamily::Autopilot,
                RunArtifactFamily::Consult,
            ]
            .into_iter()
            .find_map(|family| {
                let root = resolve_existing_run(&metadata.repo, family, &id).ok()??;
                Some((root.path().to_path_buf(), family))
            })
        });
        let scheduler_owned = run
            .as_ref()
            .is_some_and(|(_, family)| *family == RunArtifactFamily::Supervise);
        Ok(Some(Self {
            gate,
            receipt: Receipt {
                run_dir: spec
                    .active_session_gate_run_dir
                    .clone()
                    .or_else(|| run.map(|(path, _)| path)),
                scheduler_owned,
            },
        }))
    }

    // Returns only the time excluded from the operation budget. A clear check
    // on the first observation consumes the ordinary setup budget.
    pub(super) fn wait(
        &self,
        cancellation: &ProcessCancellation,
        label: &str,
        command: &str,
    ) -> Result<Duration, ProcessRunError> {
        let mut held_at = None;
        loop {
            ensure_not_cancelled(cancellation, label, command, "active-session admission")?;
            let observation = self.gate.check();
            ensure_not_cancelled(cancellation, label, command, "active-session admission")?;
            if observation.permitted {
                return Ok(held_at.map_or(Duration::ZERO, |at: Instant| {
                    self.receipt.observe_clear(observation);
                    at.elapsed()
                }));
            }
            if held_at.is_none() {
                held_at = Some(Instant::now());
                self.receipt.observe_hold(observation, true);
            }
            let next_poll = Instant::now() + self.gate.poll_interval();
            loop {
                ensure_not_cancelled(cancellation, label, command, "active-session admission")?;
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
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    monitor_tree(&admission, &owned, &monitor_clock, &stopped)
                }));
                if !stopped() && !matches!(result, Ok(Ok(()))) {
                    monitor_clock.state().failed = true;
                    tracing::warn!(
                        "active-session tree control could not verify a required transition"
                    );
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
            Self::Systemd(tree) => Ok(tree.populated()? == Some(true)),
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
fn monitor_tree(
    admission: &ActiveSessionAdmission,
    owned: &MonitorTree,
    clock: &ActiveSessionClock,
    stopped: &dyn Fn() -> bool,
) -> io::Result<()> {
    let mut held = false;
    loop {
        thread::park_timeout(admission.gate.poll_interval());
        if stopped() || !owned.live()? {
            return Ok(());
        }
        let observation = admission.gate.check();
        if stopped() || !owned.live()? {
            return Ok(());
        }
        match (held, observation.permitted) {
            (false, false) => {
                clock.state().held_at = Some(Instant::now());
                admission.receipt.observe_hold(observation, false);
                owned.set_frozen(true, stopped)?;
                held = true;
                admission.receipt.record("workers_paused", observation, 1);
            }
            (true, true) => {
                admission.receipt.observe_clear(observation);
                owned.set_frozen(false, stopped)?;
                clock.finish_hold();
                held = false;
                admission.receipt.record("workers_resumed", observation, 1);
            }
            (true, false) => owned.verify_held()?,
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
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
        path::{Path, PathBuf},
    };

    pub(in crate::process_runner) struct OwnedTree {
        path: PathBuf,
        directory: File,
        pid: u32,
        start: String,
        watch: super::super::PrivateTargetExitWatch,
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
            let (_, start_ticks) = Self::identity(pid)?;
            let owned = Self {
                pid,
                start_ticks,
                killed: AtomicBool::new(false),
            };
            owned.leader_exited()?;
            Ok(owned)
        }

        fn identity(pid: libc::pid_t) -> io::Result<(u8, u64)> {
            let stat = fs::read(format!("/proc/{pid}/stat"))?;
            Self::parse_identity(pid, &stat)
        }

        fn parse_identity(pid: libc::pid_t, stat: &[u8]) -> io::Result<(u8, u64)> {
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
            let state = fields
                .first()
                .and_then(|field| field.first())
                .copied()
                .ok_or_else(invalid)?;
            Ok((state, number(19)?))
        }

        fn verify(&self) -> io::Result<u8> {
            Self::verify_incarnation(self.start_ticks, Self::identity(self.pid)?)
        }

        fn verify_incarnation(
            expected_ticks: u64,
            (state, start_ticks): (u8, u64),
        ) -> io::Result<u8> {
            if start_ticks != expected_ticks {
                return Err(refusal("active-session group leader start time changed"));
            }
            Ok(state)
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

        fn signal(&self, signal: libc::c_int) -> io::Result<()> {
            self.leader_exited()?; // Refuse a leader that is no longer our unreaped child.
            self.verify()?;
            // SAFETY: verified the privately launched session/group and retained its leader PID.
            if unsafe { libc::kill(-self.pid, signal) } == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        pub(super) fn verify_held(&self) -> io::Result<()> {
            if self.verify()? != b'T' {
                return Err(refusal("active-session group leader is no longer stopped"));
            }
            Ok(())
        }

        pub(super) fn set_frozen(
            &self,
            freeze: bool,
            stopped: &dyn Fn() -> bool,
        ) -> io::Result<()> {
            if !freeze {
                self.verify_held()?;
            }
            if stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.signal(if freeze { libc::SIGSTOP } else { libc::SIGCONT })?;
            let deadline = Instant::now() + super::super::SYSTEMD_OPERATION_GRACE;
            while (self.verify()? == b'T') != freeze {
                if stopped() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                if self.leader_exited()? || Instant::now() >= deadline {
                    return Err(refusal(
                        "active-session group did not confirm the transition",
                    ));
                }
                thread::sleep(POLL_INTERVAL);
            }
            Ok(())
        }

        pub(in crate::process_runner) fn kill(&self) -> io::Result<()> {
            if !self.killed.load(Ordering::Acquire) {
                match self.signal(libc::SIGKILL) {
                    Ok(()) => {}
                    Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
                    Err(error) => return Err(error),
                }
                self.killed.store(true, Ordering::Release);
            }
            Ok(())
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
        pub(in crate::process_runner) fn capture(path: &Path, pid: u32) -> io::Result<Self> {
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

        pub(super) fn verify_held(&self) -> io::Result<()> {
            self.verify_target()?;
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
            if !self
                .events()?
                .is_some_and(|events| events.populated && events.frozen != freeze)
            {
                return Err(refusal(
                    "active-session cgroup state changed before the transition",
                ));
            }
            if stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.open(c"cgroup.freeze", libc::O_WRONLY)?
                .write_all(if freeze { b"1\n" } else { b"0\n" })?;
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
                    return self.verify_target();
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
        assert_eq!(verify(420, 420, 12345).unwrap(), b'T');
        assert!(verify(420, 420, 12346).is_err());
        assert!(verify(421, 420, 12345).is_err());
        assert!(verify(420, 421, 12345).is_err());
    }
}
