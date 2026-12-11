//! Opt-in observation of protected sessions before and during worker execution.
//!
//! `MARS_ACTIVE_SESSION_CHECK_CMD` accepts a JSON argv array such as
//! `["python","/path/to/scripts/gameplay-gate","--check"]`, or a single executable
//! path without arguments. No shell parses the value. Configure a trusted,
//! noninteractive hook that stays in its assigned process group or Job Object.
//! `MARS_ACTIVE_SESSION_PATTERNS` instead accepts comma-separated process
//! exact basenames. Matching is case-insensitive for ASCII and ignores `.exe`.
//! `MARS_ACTIVE_SESSION_POLL_MS` sets the polling interval (default 1000 ms).
//! `MARS_ACTIVE_SESSION_CHECK_TIMEOUT_MS` bounds each hook check (default 2000 ms).
//! With neither detector selected, the timing variables have no effect.
//! Windows hooks use an `.exe` directly. For registry scripts, use the Python
//! executable followed by the script path and its arguments.

use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsString,
    fmt,
    fs::OpenOptions,
    io::{self, Write},
    path::Path,
    sync::Mutex,
    time::{Duration, SystemTime},
};

pub(crate) mod coordinator;

pub(crate) const EVENT_PATH: &str = "active-session-gate.jsonl";

const DEFAULT_POLL: Duration = Duration::from_secs(1);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_POLL: Duration = Duration::from_secs(60);
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(any(unix, windows))]
const MAX_HOOK_OUTPUT: usize = 64 * 1024;
const HOOK_POLL: Duration = Duration::from_millis(5);
#[cfg(any(unix, windows))]
const CLEANUP_GRACE: Duration = Duration::from_millis(250);

/// A fresh admission decision and redacted count of protected matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateObservation {
    pub permitted: bool,
    pub match_count: usize,
}

impl GateObservation {
    const FAILED: Self = Self {
        permitted: false,
        match_count: 0,
    };
}

#[derive(Default)]
pub(crate) struct ObservationHistory {
    active: bool,
    detector_failed: bool,
}

impl ObservationHistory {
    pub(crate) fn transitions(
        &mut self,
        observation: GateObservation,
    ) -> impl Iterator<Item = &'static str> {
        let failed = !observation.permitted && observation.match_count == 0;
        let detector_event = match (self.detector_failed, failed) {
            (false, true) => Some("active_session_detector_failed"),
            (true, false) => Some("active_session_detector_recovered"),
            _ => None,
        };
        self.detector_failed = failed;
        let session_event = if failed {
            None
        } else {
            let active = observation.match_count > 0;
            let event = match (self.active, active) {
                (false, true) => Some("active_session_detected"),
                (true, false) => Some("active_session_cleared"),
                _ => None,
            };
            self.active = active;
            event
        };
        [detector_event, session_event].into_iter().flatten()
    }
}

/// Choose one observation source. The first hook argument is the executable.
#[derive(Clone, PartialEq, Eq)]
pub enum DetectorConfig {
    Hook { argv: Vec<OsString> },
    ProcessPatterns { basenames: Vec<String> },
}

/// Programmatic counterpart to the environment configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct ActiveSessionGateConfig {
    pub detector: DetectorConfig,
    pub poll_interval: Duration,
    pub hook_timeout: Duration,
}

impl fmt::Debug for ActiveSessionGateConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ActiveSessionGateConfig(<redacted>)")
    }
}

impl ActiveSessionGateConfig {
    pub fn new(detector: DetectorConfig) -> Self {
        Self {
            detector,
            poll_interval: DEFAULT_POLL,
            hook_timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// Return one process basename per observed process. An empty or failed
/// snapshot cannot establish that a protected session is absent.
pub trait ProcessTableProvider: Send + Sync {
    fn process_basenames(&self) -> io::Result<Vec<String>>;

    /// Report an error when an incomplete name could match a protected pattern.
    fn process_basenames_for_patterns(
        &self,
        _basenames: &[String],
        _interrupted: &dyn Fn() -> bool,
    ) -> io::Result<Vec<String>> {
        self.process_basenames()
    }
}

/// Read only process names. This does not read command lines, environments,
/// or session contents and never controls an observed process.
#[derive(Default)]
pub struct SystemProcessTable;

impl ProcessTableProvider for SystemProcessTable {
    fn process_basenames(&self) -> io::Result<Vec<String>> {
        system_process_basenames(&[], &|| false)
    }

    fn process_basenames_for_patterns(
        &self,
        basenames: &[String],
        interrupted: &dyn Fn() -> bool,
    ) -> io::Result<Vec<String>> {
        system_process_basenames(basenames, interrupted)
    }
}

pub struct ActiveSessionGate {
    config: Option<ActiveSessionGateConfig>,
    process_table: Box<dyn ProcessTableProvider>,
}

impl ActiveSessionGate {
    pub fn new(config: ActiveSessionGateConfig) -> io::Result<Self> {
        Self::with_process_table(config, SystemProcessTable)
    }

    pub fn with_process_table(
        mut config: ActiveSessionGateConfig,
        process_table: impl ProcessTableProvider + 'static,
    ) -> io::Result<Self> {
        if config.poll_interval.is_zero()
            || config.poll_interval > MAX_POLL
            || config.hook_timeout.is_zero()
            || config.hook_timeout > MAX_TIMEOUT
        {
            return Err(invalid_config());
        }
        match &mut config.detector {
            DetectorConfig::Hook { argv } => {
                if argv.first().is_none_or(|exe| exe.is_empty()) {
                    return Err(invalid_config());
                }
            }
            DetectorConfig::ProcessPatterns { basenames } => {
                if basenames.is_empty() {
                    return Err(invalid_config());
                }
                for name in basenames {
                    if name.contains(['/', '\\', '\0', '*', '?']) {
                        return Err(invalid_config());
                    }
                    *name = normalize_basename(name);
                    if name.is_empty() {
                        return Err(invalid_config());
                    }
                }
            }
        }
        Ok(Self {
            config: Some(config),
            process_table: Box::new(process_table),
        })
    }

    /// `None` means disabled. Invalid opt-in configuration closes admission.
    pub fn from_env() -> Option<Self> {
        let command = env::var_os("MARS_ACTIVE_SESSION_CHECK_CMD");
        let patterns = env::var_os("MARS_ACTIVE_SESSION_PATTERNS");
        if command.is_none() && patterns.is_none() {
            return None;
        }
        let config = parse_env_config(
            command,
            patterns,
            env::var_os("MARS_ACTIVE_SESSION_POLL_MS"),
            env::var_os("MARS_ACTIVE_SESSION_CHECK_TIMEOUT_MS"),
        );
        Some(config.and_then(Self::new).unwrap_or_else(|_| Self {
            config: None,
            process_table: Box::new(SystemProcessTable),
        }))
    }

    pub fn poll_interval(&self) -> Duration {
        self.config
            .as_ref()
            .map_or(DEFAULT_POLL, |c| c.poll_interval)
    }

    /// Observe the configured source anew. Any failure closes admission.
    pub fn check(&self) -> GateObservation {
        self.check_interruptible(&|| false)
            .unwrap_or(GateObservation::FAILED)
    }

    pub(crate) fn check_interruptible(
        &self,
        interrupted: &dyn Fn() -> bool,
    ) -> io::Result<GateObservation> {
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let Some(config) = &self.config else {
            return Ok(GateObservation::FAILED);
        };
        let observation = match &config.detector {
            DetectorConfig::Hook { argv } => check_hook(argv, config.hook_timeout, interrupted)
                .map(|(exit_code, output)| inspect_hook_output(exit_code, &output))
                .unwrap_or(GateObservation::FAILED),
            DetectorConfig::ProcessPatterns { basenames } => {
                let processes = self
                    .process_table
                    .process_basenames_for_patterns(basenames, interrupted)
                    .unwrap_or_default();
                let mut all_named = !processes.is_empty();
                let mut match_count = 0;
                for name in processes {
                    let name = normalize_basename(&name);
                    all_named &= !name.is_empty() && !name.contains(['/', '\\', '\0']);
                    match_count += usize::from(basenames.contains(&name));
                }
                GateObservation {
                    permitted: all_named && match_count == 0,
                    match_count,
                }
            }
        };
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(observation)
    }
}

fn normalize_basename(name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    match name.strip_suffix(".exe") {
        Some(stem) => stem.to_owned(),
        None => name,
    }
}

fn invalid_config() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid active-session gate configuration",
    )
}

fn parse_env_config(
    command: Option<OsString>,
    patterns: Option<OsString>,
    poll: Option<OsString>,
    timeout: Option<OsString>,
) -> io::Result<ActiveSessionGateConfig> {
    fn millis(value: Option<OsString>, default: Duration) -> io::Result<Duration> {
        let Some(value) = value else {
            return Ok(default);
        };
        value
            .to_str()
            .and_then(|text| text.parse().ok())
            .map(Duration::from_millis)
            .ok_or_else(invalid_config)
    }

    let detector = match (command, patterns) {
        (Some(command), None) => {
            let argv = match command.to_str().map(str::trim_start) {
                Some(json) if json.starts_with('[') => serde_json::from_str::<Vec<String>>(json)
                    .map_err(|_| invalid_config())?
                    .into_iter()
                    .map(OsString::from)
                    .collect(),
                _ => vec![command],
            };
            DetectorConfig::Hook { argv }
        }
        (None, Some(patterns)) => DetectorConfig::ProcessPatterns {
            basenames: patterns
                .to_str()
                .ok_or_else(invalid_config)?
                .split(',')
                .map(str::to_owned)
                .collect(),
        },
        _ => return Err(invalid_config()),
    };
    Ok(ActiveSessionGateConfig {
        detector,
        poll_interval: millis(poll, DEFAULT_POLL)?,
        hook_timeout: millis(timeout, DEFAULT_TIMEOUT)?,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum HookState {
    Idle,
    Active,
    DetectionError,
}

#[derive(Deserialize)]
struct HookOutput {
    schema_version: u32,
    state: HookState,
    matches: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    errors: Vec<serde::de::IgnoredAny>,
    #[serde(default, deserialize_with = "optional_field")]
    process_count: Option<usize>,
    #[serde(default, deserialize_with = "optional_field")]
    permitted: Option<bool>,
}

fn optional_field<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn inspect_hook_output(exit_code: i32, bytes: &[u8]) -> GateObservation {
    let Ok(output) = serde_json::from_slice::<HookOutput>(bytes) else {
        return GateObservation::FAILED;
    };
    if output.schema_version != 1 {
        return GateObservation::FAILED;
    }
    let match_count = output.matches.len();
    // An incomplete snapshot may authorize low-load work in the registry helper,
    // but it cannot establish clearance for this heavy launch or resume.
    let permitted = matches!(output.state, HookState::Idle)
        && match_count == 0
        && output.process_count != Some(0)
        && exit_code == 0
        && output.permitted != Some(false)
        && output.errors.is_empty();
    GateObservation {
        permitted,
        match_count,
    }
}

struct HookExecution {
    #[cfg(unix)]
    unverified_child: Option<std::process::Child>,
    #[cfg(windows)]
    unverified_job: Option<std::os::windows::io::OwnedHandle>,
}

impl HookExecution {
    const fn new() -> Self {
        Self {
            #[cfg(unix)]
            unverified_child: None,
            #[cfg(windows)]
            unverified_job: None,
        }
    }
}

fn check_hook(
    argv: &[OsString],
    timeout: Duration,
    interrupted: &dyn Fn() -> bool,
) -> io::Result<(i32, Vec<u8>)> {
    use std::{sync::TryLockError, thread, time::Instant};

    static HOOK_EXECUTION: Mutex<HookExecution> = Mutex::new(HookExecution::new());
    let deadline = Instant::now() + timeout;
    loop {
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match HOOK_EXECUTION.try_lock() {
            Ok(mut execution) => return run_hook(argv, remaining, interrupted, &mut execution),
            Err(TryLockError::WouldBlock) => thread::sleep(HOOK_POLL.min(remaining)),
            Err(TryLockError::Poisoned(_)) => {
                return Err(io::Error::other("active-session hook unavailable"))
            }
        }
    }
}

/// Append one timestamped event to a standalone diagnostic directory.
/// Artifact-managed runs must submit receipts through their coordinator.
pub fn record_event(
    run_dir: &Path,
    kind: &str,
    match_count: usize,
    worker_count: usize,
) -> io::Result<()> {
    if !matches!(
        kind,
        "active_session_detected"
            | "active_session_cleared"
            | "active_session_detector_failed"
            | "active_session_detector_recovered"
            | "spawn_held"
            | "workers_paused"
            | "workers_resumed"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown active-session event kind",
        ));
    }
    #[derive(Serialize)]
    struct Event<'a> {
        schema_version: u32,
        timestamp: String,
        kind: &'a str,
        match_count: usize,
        worker_count: usize,
    }

    let timestamp = crate::orchestration_event::format_rfc3339_utc(SystemTime::now())
        .map_err(io::Error::other)?;
    let mut line = serde_json::to_vec(&Event {
        schema_version: 1,
        timestamp,
        kind,
        match_count,
        worker_count,
    })?;
    line.push(b'\n');
    static APPEND: Mutex<()> = Mutex::new(());
    let _guard = APPEND
        .lock()
        .map_err(|_| io::Error::other("active-session event writer unavailable"))?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options.open(run_dir.join(EVENT_PATH))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "active-session event log is not a regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "active-session event log is a reparse point",
            ));
        }
    }
    file.write_all(&line)
}

#[cfg(target_os = "linux")]
fn system_process_basenames(
    basenames: &[String],
    interrupted: &dyn Fn() -> bool,
) -> io::Result<Vec<String>> {
    use std::fs;

    let mut names = Vec::new();
    for entry in fs::read_dir("/proc")? {
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let process = entry.path();
        let name = match fs::read(process.join("comm")) {
            Ok(name) => name,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        // The kernel's executable link can resolve both truncated and renamed comm values.
        let name = name.strip_suffix(b"\n").unwrap_or(&name);
        let image = fs::read_link(process.join("exe")).ok();
        let image = image
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str());
        names.push(linux_process_basename(name, image, basenames)?);
    }
    Ok(names)
}

#[cfg(target_os = "linux")]
fn linux_process_basename(
    comm: &[u8],
    image: Option<&str>,
    basenames: &[String],
) -> io::Result<String> {
    let decoded_comm = std::str::from_utf8(comm);
    if let Some(image) = image {
        if let Ok(comm) = decoded_comm {
            if basenames.contains(&normalize_basename(comm)) {
                return Ok(comm.to_owned());
            }
        }
        // /proc appends this marker when an executable was removed after launch.
        return Ok(image.strip_suffix(" (deleted)").unwrap_or(image).to_owned());
    }
    if comm.len() == 15 {
        let prefix = decoded_comm.unwrap_or_else(|error| {
            std::str::from_utf8(&comm[..error.valid_up_to()]).unwrap_or_default()
        });
        let prefix = normalize_basename(prefix);
        if basenames.iter().any(|name| name.starts_with(&prefix)) {
            return Err(io::Error::other(
                "protected process basename could not be verified",
            ));
        }
    }
    Ok(String::from_utf8_lossy(comm).into_owned())
}

#[cfg(windows)]
fn system_process_basenames(
    _basenames: &[String],
    interrupted: &dyn Fn() -> bool,
) -> io::Result<Vec<String>> {
    use std::{
        mem::size_of,
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
    };

    // SAFETY: the flags select a read-only, system-wide process-name snapshot.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful creation returned a new owned handle.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut names = Vec::new();
    // SAFETY: each enumeration call receives a live snapshot and writable entry.
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while more != 0 {
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if !matches!(entry.th32ProcessID, 0 | 4) {
            let end = entry
                .szExeFile
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(entry.szExeFile.len());
            names.push(
                String::from_utf16(&entry.szExeFile[..end])
                    .map_err(|_| io::ErrorKind::InvalidData)?,
            );
        }
        // SAFETY: the same live handle and entry are reused for this iteration.
        more = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
        return Err(error);
    }
    Ok(names)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn system_process_basenames(
    _basenames: &[String],
    _interrupted: &dyn Fn() -> bool,
) -> io::Result<Vec<String>> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(any(unix, windows))]
fn read_hook_chunk(
    reader: &mut impl io::Read,
    output: &mut Vec<u8>,
    available: usize,
) -> io::Result<bool> {
    let mut buffer = [0; 4096];
    let size = available.min(buffer.len());
    match reader.read(&mut buffer[..size]) {
        Ok(0) => Ok(true),
        Ok(n) if output.len() + n <= MAX_HOOK_OUTPUT => {
            output.extend_from_slice(&buffer[..n]);
            Ok(false)
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "active-session hook output exceeded limit",
        )),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn run_hook(
    argv: &[OsString],
    timeout: Duration,
    interrupted: &dyn Fn() -> bool,
    execution: &mut HookExecution,
) -> io::Result<(i32, Vec<u8>)> {
    use std::{
        mem::MaybeUninit,
        os::{fd::AsRawFd, unix::process::CommandExt},
        process::{Child, Command, Stdio},
        thread,
        time::Instant,
    };

    struct HookChild<'a> {
        child: Option<Child>,
        unverified_child: &'a mut Option<Child>,
    }

    impl HookChild<'_> {
        fn cleanup(&mut self) -> io::Result<()> {
            let Some(mut child) = self.child.take() else {
                return Ok(());
            };
            let result = Self::terminate_and_verify(&mut child);
            if result.is_err() {
                *self.unverified_child = Some(child);
            }
            result
        }

        fn terminate_and_verify(child: &mut Child) -> io::Result<()> {
            // Inspect without reaping. An absent child cannot anchor a group
            // identity and must never be signalled by numeric group ID.
            hook_exit(child)?;
            // SAFETY: the child was placed in a fresh process group and has
            // remained unreaped, reserving the group leader's PID.
            if unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) } != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
            let deadline = Instant::now() + CLEANUP_GRACE;
            while !hook_group_empty(child)? {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(HOOK_POLL);
            }
            Ok(())
        }
    }

    impl Drop for HookChild<'_> {
        fn drop(&mut self) {
            let _ = self.cleanup();
        }
    }

    fn hook_group_empty(child: &mut Child) -> io::Result<bool> {
        if child.try_wait()?.is_none() {
            return Ok(false);
        }
        // Signal zero is a presence check. A recycled group ID can only delay
        // acceptance and is never sent a terminating signal after leader reap.
        // SAFETY: signal zero changes no process state.
        if unsafe { libc::kill(-(child.id() as libc::pid_t), 0) } == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(true)
        } else {
            Err(error)
        }
    }

    fn hook_exit(child: &Child) -> io::Result<Option<i32>> {
        let mut status = MaybeUninit::<libc::siginfo_t>::zeroed();
        loop {
            // SAFETY: status is writable and the PID belongs to the exact child.
            if unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.id() as libc::id_t,
                    status.as_mut_ptr(),
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            } == 0
            {
                // SAFETY: waitid either filled the zeroed status or found no exit.
                let status = unsafe { status.assume_init() };
                // SAFETY: these accessors read the fields populated for waitid.
                return Ok(unsafe {
                    (status.si_pid() != 0).then(|| {
                        if status.si_code == libc::CLD_EXITED {
                            status.si_status()
                        } else {
                            -1
                        }
                    })
                });
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    if let Some(previous) = &mut execution.unverified_child {
        if !hook_group_empty(previous)? {
            return Err(io::Error::other(
                "previous active-session hook group has not exited",
            ));
        }
        execution.unverified_child = None;
    }
    let deadline = Instant::now() + timeout;
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe. The child starts in a new session
    // and process group before running the executable.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if interrupted() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let mut child = HookChild {
        child: Some(command.spawn()?),
        unverified_child: &mut execution.unverified_child,
    };
    let process = child
        .child
        .as_mut()
        .ok_or_else(|| io::Error::other("active-session hook child unavailable"))?;
    let mut stdout = process
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("active-session hook stdout unavailable"))?;
    let fd = stdout.as_raw_fd();
    // SAFETY: stdout owns the descriptor for the duration of both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut output = Vec::new();
    while Instant::now() < deadline {
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let length = output.len();
        let closed = read_hook_chunk(&mut stdout, &mut output, MAX_HOOK_OUTPUT)?;
        if let Some(code) = hook_exit(process)? {
            if code == -1 || closed {
                child.cleanup()?;
                return Ok((code, output));
            }
        }
        if output.len() == length {
            thread::sleep(HOOK_POLL.min(deadline.saturating_duration_since(Instant::now())));
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(not(any(unix, windows)))]
fn run_hook(
    _: &[OsString],
    _: Duration,
    _: &dyn Fn() -> bool,
    _: &mut HookExecution,
) -> io::Result<(i32, Vec<u8>)> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(windows)]
fn run_hook(
    argv: &[OsString],
    timeout: Duration,
    interrupted: &dyn Fn() -> bool,
    execution: &mut HookExecution,
) -> io::Result<(i32, Vec<u8>)> {
    windows_hook::run(argv, timeout, interrupted, &mut execution.unverified_job)
}

#[cfg(windows)]
mod windows_hook {
    use super::{read_hook_chunk, CLEANUP_GRACE, HOOK_POLL};
    use std::{
        ffi::{c_void, OsStr, OsString},
        fs::OpenOptions,
        io,
        mem::size_of,
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::PathBuf,
        ptr::{null, null_mut},
        thread,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{
            DuplicateHandle, DUPLICATE_SAME_ACCESS, ERROR_BROKEN_PIPE, HANDLE, WAIT_OBJECT_0,
            WAIT_TIMEOUT,
        },
        System::{
            JobObjects::{
                CreateJobObjectW, JobObjectBasicAccountingInformation,
                JobObjectExtendedLimitInformation, QueryInformationJobObject,
                SetInformationJobObject, TerminateJobObject,
                JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            },
            Threading::{
                CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
                GetExitCodeProcess, InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
                WaitForSingleObject, CREATE_NO_WINDOW, EXTENDED_STARTUPINFO_PRESENT,
                LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
                STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOEXW,
            },
        },
    };

    // The existing windows-sys feature set does not expose Win32_System_Pipes.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn PeekNamedPipe(
            pipe: HANDLE,
            buffer: *mut c_void,
            buffer_size: u32,
            read: *mut u32,
            available: *mut u32,
            left: *mut u32,
        ) -> i32;
    }

    struct AttributeList {
        raw: LPPROC_THREAD_ATTRIBUTE_LIST,
        _buffer: Vec<usize>,
    }

    impl AttributeList {
        fn new() -> io::Result<Self> {
            let mut bytes = 0;
            // SAFETY: a null list requests the required backing-store size.
            unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut bytes) };
            if bytes == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buffer = vec![0usize; bytes.div_ceil(size_of::<usize>())];
            let raw = buffer.as_mut_ptr().cast();
            // SAFETY: the list is aligned and backed by at least bytes bytes.
            if unsafe { InitializeProcThreadAttributeList(raw, 2, 0, &mut bytes) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                raw,
                _buffer: buffer,
            })
        }

        fn set_handles(&mut self, key: u32, handles: &mut [HANDLE]) -> io::Result<()> {
            // SAFETY: the caller keeps these handles and their backing array
            // live through CreateProcessW and the list's destruction.
            if unsafe {
                UpdateProcThreadAttribute(
                    self.raw,
                    0,
                    key as usize,
                    handles.as_mut_ptr().cast(),
                    std::mem::size_of_val(handles),
                    null_mut(),
                    null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for AttributeList {
        fn drop(&mut self) {
            // SAFETY: the initialized list and allocation are still valid.
            unsafe { DeleteProcThreadAttributeList(self.raw) };
        }
    }

    fn inheritable(handle: &impl AsRawHandle) -> io::Result<OwnedHandle> {
        let mut duplicate = null_mut();
        // SAFETY: both process arguments are the current-process pseudo-handle.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: the input is a live handle and the output points to storage.
        if unsafe {
            DuplicateHandle(
                process,
                handle.as_raw_handle(),
                process,
                &mut duplicate,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call returned a fresh owned handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
    }

    fn private_job() -> io::Result<OwnedHandle> {
        // SAFETY: null attributes and name create a private non-inheritable job.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the job handle is fresh and owned by this caller.
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: limits is the correctly sized initialized structure.
        if unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(job)
    }

    fn job_is_empty(job: &OwnedHandle) -> io::Result<bool> {
        let mut value = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: value is writable and sized for the information class.
        if unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                std::ptr::from_mut(&mut value).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(value.ActiveProcesses == 0)
    }

    fn terminate_and_drain(job: &OwnedHandle) -> io::Result<()> {
        // SAFETY: this is the private job created for the current hook only.
        if unsafe { TerminateJobObject(job.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let deadline = Instant::now() + CLEANUP_GRACE;
        loop {
            if job_is_empty(job)? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(HOOK_POLL);
        }
    }

    fn resolve_executable(value: &OsStr) -> io::Result<PathBuf> {
        let mut executable = PathBuf::from(value);
        match executable.extension() {
            None => {
                executable.set_extension("exe");
            }
            Some(ext) if ext.eq_ignore_ascii_case("exe") => {}
            Some(_) => return Err(io::ErrorKind::InvalidInput.into()),
        }
        if executable.components().count() == 1 {
            if let Some(search_path) = std::env::var_os("PATH") {
                for directory in std::env::split_paths(&search_path).filter(|dir| dir.is_absolute())
                {
                    let candidate = directory.join(&executable);
                    if candidate.is_file() {
                        return Ok(candidate);
                    }
                }
            }
            return Err(io::ErrorKind::NotFound.into());
        }
        std::path::absolute(executable)
    }

    fn quoted_arg(line: &mut Vec<u16>, arg: &OsStr) -> io::Result<()> {
        const SLASH: u16 = b'\\' as u16;
        const QUOTE: u16 = b'"' as u16;
        line.push(QUOTE);
        let mut slashes = 0;
        for unit in arg.encode_wide() {
            match unit {
                0 => return Err(io::ErrorKind::InvalidInput.into()),
                SLASH => slashes += 1,
                _ => {
                    let count = if unit == QUOTE {
                        2 * slashes + 1
                    } else {
                        slashes
                    };
                    line.extend(std::iter::repeat_n(SLASH, count));
                    line.push(unit);
                    slashes = 0;
                }
            }
        }
        line.extend(std::iter::repeat_n(SLASH, 2 * slashes));
        line.push(QUOTE);
        Ok(())
    }

    pub(super) fn run(
        argv: &[OsString],
        timeout: Duration,
        interrupted: &dyn Fn() -> bool,
        unverified_job: &mut Option<OwnedHandle>,
    ) -> io::Result<(i32, Vec<u8>)> {
        if let Some(previous) = unverified_job.as_ref() {
            if !job_is_empty(previous)? {
                return Err(io::Error::other(
                    "previous active-session hook job has not exited",
                ));
            }
            *unverified_job = None;
        }
        let deadline = Instant::now() + timeout;
        let executable = resolve_executable(&argv[0])?;
        let mut command = Vec::new();
        quoted_arg(&mut command, executable.as_os_str())?;
        for arg in &argv[1..] {
            command.push(b' ' as u16);
            quoted_arg(&mut command, arg)?;
        }
        command.push(0);
        let executable: Vec<u16> = executable.as_os_str().encode_wide().chain([0]).collect();

        let job = private_job()?;
        let (mut stdout, writer) = io::pipe()?;
        let inherited_out = inheritable(&writer)?;
        drop(writer);
        let null_file = OpenOptions::new().read(true).write(true).open(r"\\.\NUL")?;
        let inherited_null = inheritable(&null_file)?;
        let mut handles = [
            inherited_out.as_raw_handle(),
            inherited_null.as_raw_handle(),
        ];
        let mut jobs = [job.as_raw_handle()];
        let mut attributes = AttributeList::new()?;
        attributes.set_handles(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &mut handles)?;
        attributes.set_handles(PROC_THREAD_ATTRIBUTE_JOB_LIST, &mut jobs)?;
        let mut startup = STARTUPINFOEXW::default();
        startup.lpAttributeList = attributes.raw;
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        startup.StartupInfo.wShowWindow = 0; // SW_HIDE.
        startup.StartupInfo.hStdInput = inherited_null.as_raw_handle();
        startup.StartupInfo.hStdOutput = inherited_out.as_raw_handle();
        startup.StartupInfo.hStdError = inherited_null.as_raw_handle();
        let mut launch = PROCESS_INFORMATION::default();
        if interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        // SAFETY: all pointers and listed handles remain live through the call.
        // The job attribute attaches the child atomically before execution.
        let created = unsafe {
            CreateProcessW(
                executable.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                null(),
                null(),
                &startup.StartupInfo,
                &mut launch,
            )
        };
        if created == 0 {
            return Err(io::Error::last_os_error());
        }
        drop(attributes);
        drop(inherited_out);
        drop(inherited_null);
        // SAFETY: the successful launch returned two new owned handles.
        let process = unsafe { OwnedHandle::from_raw_handle(launch.hProcess) };
        drop(unsafe { OwnedHandle::from_raw_handle(launch.hThread) });
        let result = read_output(&process, &mut stdout, deadline, interrupted);
        // Keep the exact job handle until a later check verifies it is empty.
        if let Err(error) = terminate_and_drain(&job) {
            *unverified_job = Some(job);
            return Err(error);
        }
        result
    }

    fn read_output(
        process: &OwnedHandle,
        stdout: &mut io::PipeReader,
        deadline: Instant,
        interrupted: &dyn Fn() -> bool,
    ) -> io::Result<(i32, Vec<u8>)> {
        let mut output = Vec::new();
        while Instant::now() < deadline {
            if interrupted() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let mut available = 0;
            // SAFETY: stdout owns a pipe; the only output pointer is valid.
            let peeked = unsafe {
                PeekNamedPipe(
                    stdout.as_raw_handle(),
                    null_mut(),
                    0,
                    null_mut(),
                    &mut available,
                    null_mut(),
                )
            };
            let closed = if peeked == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_BROKEN_PIPE as i32) {
                    return Err(error);
                }
                true
            } else if available > 0 {
                read_hook_chunk(stdout, &mut output, available as usize)?
            } else {
                false
            };
            // SAFETY: this is a polling wait on the exact child's live handle.
            match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
                WAIT_OBJECT_0 if closed => {
                    let mut code = 0;
                    // SAFETY: the process has terminated and code is writable.
                    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    return Ok((i32::try_from(code).unwrap_or(-1), output));
                }
                WAIT_OBJECT_0 | WAIT_TIMEOUT => {}
                _ => return Err(io::Error::last_os_error()),
            }
            if available == 0 {
                thread::sleep(HOOK_POLL.min(deadline.saturating_duration_since(Instant::now())));
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    #[cfg(test)]
    #[test]
    fn windows_hook_quotes_each_argument() {
        use std::os::windows::ffi::OsStringExt;

        let mut line = Vec::new();
        quoted_arg(&mut line, OsStr::new(r#"with space \"and a quote\"\"#)).unwrap();
        assert_eq!(
            OsString::from_wide(&line),
            r#""with space \\\"and a quote\\\"\\""#
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn failed_observations_do_not_invent_or_clear_a_session() {
        let failed = GateObservation::FAILED;
        let active = GateObservation {
            permitted: false,
            match_count: 1,
        };
        let idle = GateObservation {
            permitted: true,
            match_count: 0,
        };
        let mut history = ObservationHistory::default();
        for (observation, expected) in [
            (failed, &["active_session_detector_failed"][..]),
            (failed, &[][..]),
            (idle, &["active_session_detector_recovered"][..]),
            (active, &["active_session_detected"][..]),
            (failed, &["active_session_detector_failed"][..]),
            (
                idle,
                &[
                    "active_session_detector_recovered",
                    "active_session_cleared",
                ][..],
            ),
        ] {
            assert_eq!(
                history.transitions(observation).collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn accepts_only_compatible_clear_hook_observations() {
        let decide = |code, value: serde_json::Value| {
            inspect_hook_output(code, &serde_json::to_vec(&value).unwrap())
        };
        let clear = GateObservation {
            permitted: true,
            match_count: 0,
        };
        let idle = serde_json::json!({"schema_version": 1, "state": "idle", "matches": [], "process_count": 8});
        assert_eq!(decide(0, idle.clone()), clear);
        for exit in [-1, 1, 10, 20, 30, 130] {
            assert_eq!(decide(exit, idle.clone()), GateObservation::FAILED);
        }

        let mut error =
            serde_json::json!({"schema_version": 1, "state": "detection-error", "matches": []});
        for diagnostics in [
            None,
            Some(serde_json::json!([])),
            Some(serde_json::json!([{"pid": 42, "reason": "process-metadata-unreadable"}])),
        ] {
            for permitted in [None, Some(false), Some(true)] {
                let mut observation = error.clone();
                if let Some(diagnostics) = &diagnostics {
                    observation["errors"] = diagnostics.clone();
                }
                if let Some(permitted) = permitted {
                    observation["permitted"] = permitted.into();
                }
                for exit in [-1, 0, 1, 10, 20, 30, 130] {
                    assert_eq!(decide(exit, observation.clone()), GateObservation::FAILED);
                }
            }
        }
        error["permitted"] = true.into();
        for reason in [
            "process-enumeration-failed",
            "empty-process-snapshot",
            "unknown",
        ] {
            error["errors"] = serde_json::json!([
                {"pid": 42, "reason": "process-metadata-unreadable"},
                {"reason": reason},
            ]);
            for exit in [0, 20] {
                assert_eq!(decide(exit, error.clone()), GateObservation::FAILED);
            }
        }
        error.as_object_mut().unwrap().remove("errors");
        error["process_count"] = 0.into();
        for exit in [0, 20] {
            assert_eq!(decide(exit, error.clone()), GateObservation::FAILED);
        }

        let mut active = serde_json::json!({"schema_version": 1, "state": "active", "matches": [], "permitted": true});
        for exit in [0, 10, 20] {
            assert_eq!(decide(exit, active.clone()), GateObservation::FAILED);
        }
        active["matches"] = serde_json::json!([{"pid": 27, "name": "fixture"}]);
        for state in ["active", "idle", "detection-error"] {
            active["state"] = state.into();
            for exit in [0, 20] {
                assert_eq!(
                    decide(exit, active.clone()),
                    GateObservation {
                        permitted: false,
                        match_count: 1,
                    }
                );
            }
        }
        let mut denied = idle;
        denied["permitted"] = false.into();
        assert_eq!(decide(0, denied), GateObservation::FAILED);
    }

    #[test]
    fn malformed_hook_outputs_close_admission() {
        for malformed in [
            "",
            "{}",
            r#"{"schema_version":1,"state":"idle"}"#,
            r#"{"schema_version":2,"state":"idle","matches":[]}"#,
            r#"{"schema_version":1,"state":"missing","matches":[]}"#,
            r#"{"schema_version":1,"state":"idle","matches":{}}"#,
            r#"{"schema_version":1,"state":"idle","matches":[],"permitted":"true"}"#,
            r#"{"schema_version":1,"state":"idle","matches":[],"permitted":null}"#,
            r#"{"schema_version":1,"state":"detection-error","matches":[],"errors":{}}"#,
            r#"{"schema_version":1,"state":"idle","matches":[]} {}"#,
        ] {
            assert_eq!(
                inspect_hook_output(0, malformed.as_bytes()),
                GateObservation::FAILED,
                "{malformed}"
            );
        }
    }

    #[test]
    fn structured_environment_configuration_keeps_argument_boundaries() {
        let argv = r#"["/path with spaces/hook", "--check", "literal $HOME; *"]"#;
        let config = parse_env_config(Some(argv.into()), None, Some("25".into()), None).unwrap();
        assert_eq!(config.poll_interval, Duration::from_millis(25));
        let DetectorConfig::Hook { argv } = config.detector else {
            panic!("expected hook")
        };
        assert_eq!(
            argv,
            ["/path with spaces/hook", "--check", "literal $HOME; *"].map(OsString::from)
        );
        assert!(parse_env_config(Some("[broken".into()), None, None, None).is_err());
        assert!(parse_env_config(Some("hook".into()), Some("game".into()), None, None).is_err());
        assert!(parse_env_config(None, Some("game".into()), Some("slow".into()), None).is_err());
        let mut config = ActiveSessionGateConfig::new(DetectorConfig::Hook { argv: vec![] });
        assert!(ActiveSessionGate::new(config.clone()).is_err());
        config.detector = DetectorConfig::ProcessPatterns {
            basenames: vec!["fixture".into()],
        };
        config.poll_interval = Duration::ZERO;
        assert!(ActiveSessionGate::new(config).is_err());
    }

    #[test]
    fn injected_process_table_is_fresh_and_fail_closed() {
        struct FixtureTable(Mutex<VecDeque<io::Result<Vec<String>>>>);
        impl ProcessTableProvider for FixtureTable {
            fn process_basenames(&self) -> io::Result<Vec<String>> {
                self.0.lock().unwrap().pop_front().unwrap()
            }
        }
        let names =
            |processes: &[&str]| Ok(processes.iter().map(|name| (*name).to_string()).collect());
        let fixture = FixtureTable(Mutex::new(VecDeque::from([
            names(&["gameworker", "vr-preview"]),
            names(&["GAME.EXE", "steam", "Vr"]),
            names(&["steam"]),
            names(&[]),
            names(&[""]),
            Err(io::ErrorKind::PermissionDenied.into()),
        ])));
        let gate = ActiveSessionGate::with_process_table(
            ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
                basenames: vec!["game".into(), "VR.exe".into()],
            }),
            fixture,
        )
        .unwrap();
        assert_eq!(
            gate.check(),
            GateObservation {
                permitted: true,
                match_count: 0
            }
        );
        assert_eq!(
            gate.check(),
            GateObservation {
                permitted: false,
                match_count: 2
            }
        );
        assert!(gate.check().permitted);
        for _ in 0..3 {
            assert_eq!(gate.check(), GateObservation::FAILED);
        }
    }

    #[cfg(unix)]
    #[test]
    fn contained_hook_bounds_timeout_crash_and_excess_output() {
        use std::time::Instant;

        let fixture = |script: &str, timeout| {
            run_hook(
                &["/bin/sh".into(), "-c".into(), script.into()],
                timeout,
                &|| false,
                &mut HookExecution::new(),
            )
        };
        let (code, data) = fixture(
            r#"printf '%s\n' '{"schema_version":1,"state":"idle","matches":[]}'"#,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(inspect_hook_output(code, &data).permitted);
        let (code, data) = fixture("printf 'bad json'", Duration::from_secs(2)).unwrap();
        assert_eq!(inspect_hook_output(code, &data), GateObservation::FAILED);
        let (code, _) = fixture("kill -KILL $$", Duration::from_secs(2)).unwrap();
        assert_eq!(code, -1);
        let started = Instant::now();
        let error = fixture("sleep 30 & exit 0", Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
        let error = fixture(
            "while :; do printf '%01024d' 0; done",
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unreadable_long_process_name_only_blocks_a_possible_match() {
        let patterns = ["protected-fixture".to_owned()];
        let prefix = b"protected-fixtu";
        assert!(linux_process_basename(prefix, None, &patterns).is_err());
        assert_eq!(
            linux_process_basename(prefix, Some("protected-fixture (deleted)"), &patterns).unwrap(),
            "protected-fixture"
        );
        assert_eq!(
            linux_process_basename(b"renamed", Some("protected-fixture"), &patterns).unwrap(),
            "protected-fixture"
        );
        assert_eq!(
            linux_process_basename(b"ordinary-fixtur", None, &patterns).unwrap(),
            "ordinary-fixtur"
        );
        assert_eq!(
            linux_process_basename(b"ordinary-fooba\xE2", Some("ordinary-fixture"), &patterns)
                .unwrap(),
            "ordinary-fixture"
        );
    }

    #[cfg(unix)]
    #[test]
    fn running_hook_can_be_interrupted() {
        let checks = std::cell::Cell::new(0);
        let interrupted = || {
            let previous = checks.get();
            checks.set(previous + 1);
            previous >= 2
        };
        let error = run_hook(
            &["/bin/sh".into(), "-c".into(), "exec sleep 30".into()],
            Duration::from_secs(30),
            &interrupted,
            &mut HookExecution::new(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn event_writer_appends_redacted_transition_records() {
        let run = tempfile::tempdir().unwrap();
        record_event(run.path(), "workers_paused", 2, 3).unwrap();
        record_event(run.path(), "workers_resumed", 0, 3).unwrap();
        assert!(record_event(run.path(), "some-command-argument", 0, 0).is_err());
        let log = std::fs::read_to_string(run.path().join("active-session-gate.jsonl")).unwrap();
        let rows: Vec<serde_json::Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].as_object().unwrap().len(), 5);
        assert_eq!(rows[0]["kind"], "workers_paused");
        assert_eq!(rows[0]["match_count"], 2);
        assert_eq!(rows[0]["worker_count"], 3);
        assert!(rows[0]["timestamp"].as_str().unwrap().ends_with('Z'));
        assert_eq!(rows[1]["kind"], "workers_resumed");
    }
}
