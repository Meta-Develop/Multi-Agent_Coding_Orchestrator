//! Per-invocation containment. No global PID targeting, desktop attachment, or IO workers.
use super::{error, invalid, Operation, Result, OUTPUT_LIMIT};
use std::{
    io::{self, Read},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(5);
const CLEANUP: Duration = Duration::from_secs(2);

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcessIdentity {
    pid: u32,
    sequence: u64,
}

#[cfg(any(windows, test))]
fn process_sequence_identity(
    pid: u32,
    status: i32,
    returned: u32,
    sequence: u64,
) -> io::Result<ProcessIdentity> {
    // STATUS_SUCCESS and a complete, nonzero ULONGLONG are mandatory. Native
    // failures (including unsupported information classes) have no fallback.
    if pid == 0 || status != 0 || returned != 8 || sequence == 0 {
        return Err(io::Error::other("unavailable process sequence identity"));
    }
    Ok(ProcessIdentity { pid, sequence })
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug)]
struct InterpreterIdentity {
    process: ProcessIdentity,
    parent_pid: u32,
}

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum InterpreterOwnership {
    Owned,
    Unrelated,
    Unresolved,
}

// Sequence numbers come from the kernel through retained process handles.
// Unlike UTC creation times, they establish creation order across clock rollback.
// The launcher handle pins its PID; an older orphan carrying that parent PID
// has a lower sequence. Unavailable or ambiguous evidence grants no authority.
#[cfg(any(windows, test))]
fn interpreter_ownership(
    launcher: ProcessIdentity,
    launcher_handle: Option<ProcessIdentity>,
    candidate_pid: u32,
    candidate_handle: Option<InterpreterIdentity>,
) -> InterpreterOwnership {
    let Some(candidate) = candidate_handle else {
        return InterpreterOwnership::Unresolved;
    };
    if launcher.pid == 0
        || launcher.sequence == 0
        || launcher_handle != Some(launcher)
        || candidate_pid == launcher.pid
        || candidate_pid == 0
        || candidate.process.pid != candidate_pid
        || candidate.process.sequence == 0
        || candidate.process.sequence == launcher.sequence
    {
        return InterpreterOwnership::Unresolved;
    }
    if candidate.parent_pid != launcher.pid || candidate.process.sequence < launcher.sequence {
        return InterpreterOwnership::Unrelated;
    }
    InterpreterOwnership::Owned
}

fn io_failure() -> super::WorkbenchError {
    error("cliFailed", "Unable to complete bounded Orca CLI IO.")
}
fn timeout() -> super::WorkbenchError {
    error(
        "timeout",
        "Orca did not finish. An open request may have taken effect; check Orca before retrying.",
    )
}

pub(super) fn run(executable: &Path, operation: &Operation) -> Result<Vec<u8>> {
    // Keep native execution bound to the canonical installed binary; never a
    // shell/PATH lookup or a webview-provided executable. Recheck on every call.
    let unavailable = || {
        error(
            "unavailable",
            "Unable to verify the installed native Orca CLI binary.",
        )
    };
    let canonical = executable.canonicalize().map_err(|_| unavailable())?;
    if canonical != executable || !canonical.is_file() || !canonical.is_absolute() {
        return Err(unavailable());
    }
    let mut command = Command::new(executable);
    command.args(operation.args()).env_clear();
    for key in [
        "SystemRoot",
        "WINDIR",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
        "TEMP",
        "TMP",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command.current_dir(executable.parent().ok_or_else(invalid)?);
    invoke(command, operation, Duration::from_secs(20))
}

// Only this private helper accepts fixture commands. Production has typed ops.
fn invoke(command: Command, operation: &Operation, budget: Duration) -> Result<Vec<u8>> {
    invoke_with_reader(command, operation, budget, read_ready)
}

fn invoke_with_reader(
    mut command: Command,
    operation: &Operation,
    budget: Duration,
    read: impl FnMut(&mut ChildStdout, &mut [u8]) -> io::Result<Option<usize>>,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + budget;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let owned = OwnedInvocation::spawn(&mut command, operation).map_err(|_| {
        error(
            "unavailable",
            "Unable to contain the installed native Orca CLI.",
        )
    })?;
    finish_invocation(owned, deadline, read)
}

fn finish_invocation(
    mut owned: OwnedInvocation,
    deadline: Instant,
    mut read: impl FnMut(&mut ChildStdout, &mut [u8]) -> io::Result<Option<usize>>,
) -> Result<Vec<u8>> {
    let outcome = (|| {
        let mut stdout = owned.child.stdout.take().ok_or_else(io_failure)?;
        configure_pipe(&stdout).map_err(|_| io_failure())?;
        let mut bytes = Vec::new();
        let mut eof = false;
        loop {
            if Instant::now() >= deadline {
                return Err(timeout());
            }
            // One bounded read per turn, so continuously writing children also
            // observe the deadline and the exit/size checks promptly.
            let mut progress = false;
            if !eof {
                let mut buffer = [0; 8192];
                match read(&mut stdout, &mut buffer) {
                    Ok(Some(0)) => eof = true,
                    Ok(Some(count)) => {
                        if count > OUTPUT_LIMIT.saturating_sub(bytes.len()) {
                            return Err(invalid());
                        }
                        progress = true;
                        bytes.extend_from_slice(&buffer[..count]);
                    }
                    Ok(None) => {}
                    Err(_) => return Err(io_failure()),
                }
            }
            match owned.exited().map_err(|_| io_failure())? {
                Some(false) => return Err(error(
                    "cliFailed",
                    "Orca could not complete the request. Check that Orca is running and refresh.",
                )),
                Some(true) if eof => return Ok(bytes),
                _ => {}
            }
            // No reader can outlive this scope, including inherited-pipe EOF
            // timeouts. Dropping stdout cancels IO without a join or pipe wait.
            if !progress {
                thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
            }
        }
    })();
    // Also clean descendants after a successful parent exit. Existing Orca
    // processes were never assigned to this job/group and cannot be targeted.
    owned.cleanup().map_err(|_| {
        error(
            "timeout",
            "Orca CLI cleanup could not be verified. Check Orca before retrying.",
        )
    })?;
    outcome
}

struct OwnedInvocation {
    child: Child,
    #[cfg(windows)]
    job: windows::Job,
    cleaned: bool,
    cleanup_unresolved: bool,
    cleanup_deadline: Option<Instant>,
}
impl OwnedInvocation {
    fn spawn(command: &mut Command, _operation: &Operation) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(windows)]
        let job = windows::Job::prepare(command, _operation == &Operation::OpenOrca)?;
        #[cfg(not(any(unix, windows)))]
        return Err(io::Error::other("unsupported containment host"));
        let child = command.spawn()?;
        #[allow(unused_mut)]
        let mut owned = Self {
            child,
            #[cfg(windows)]
            job,
            cleaned: false,
            cleanup_unresolved: false,
            cleanup_deadline: None,
        };
        #[cfg(windows)]
        owned.job.attach_and_resume(&owned.child)?;
        Ok(owned)
    }

    fn exited(&mut self) -> io::Result<Option<bool>> {
        #[cfg(unix)]
        {
            // Observe without reaping: pin the group leader's PID until group
            // cleanup, so a recycled PID can never address an unrelated group.
            let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.child.id() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((unsafe { info.si_pid() } != 0)
                .then(|| info.si_code == libc::CLD_EXITED && unsafe { info.si_status() } == 0))
        }
        #[cfg(not(unix))]
        Ok(self.child.try_wait()?.map(|status| status.success()))
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if self.cleaned {
            return if self.cleanup_unresolved {
                Err(io::Error::other("invocation cleanup remains unresolved"))
            } else {
                Ok(())
            };
        }
        let deadline = *self
            .cleanup_deadline
            .get_or_insert_with(|| Instant::now() + CLEANUP);
        // Also dispose of a pipe retained on Child when spawn/resume failed or
        // a caller entered cleanup before taking stdout. No IO worker owns it.
        drop(self.child.stdout.take());
        #[cfg(unix)]
        let termination = {
            // The leader is unreaped, even after EOF/failed exit. Only this
            // invocation's new process group receives a signal.
            if unsafe { libc::kill(-(self.child.id() as i32), libc::SIGKILL) } == 0 {
                Ok(())
            } else {
                let failure = io::Error::last_os_error();
                if failure.raw_os_error() == Some(libc::ESRCH) {
                    Ok(())
                } else {
                    Err(failure)
                }
            }
        };
        #[cfg(windows)]
        let termination = self.job.begin_cleanup();
        // Also covers Windows assignment/resume failure with a suspended root.
        let _ = self.child.kill();
        #[cfg(windows)]
        let mut collection = None;
        loop {
            if self.child.try_wait()?.is_some() {
                #[cfg(windows)]
                if collection.is_none() {
                    // Root is stopped before discovery: no launcher-child race.
                    collection = Some(self.job.collect_open_interpreter(&self.child, deadline));
                }
                #[cfg(windows)]
                if !self.job.empty()? {
                    if Instant::now() >= deadline {
                        return Err(io::Error::other("job cleanup deadline"));
                    }
                    thread::sleep(POLL);
                    continue;
                }
                #[cfg(windows)]
                let termination =
                    termination.and(collection.expect("collection attempted after root exit"));
                // Disposal prevents Drop from re-enumerating. Preserve failure
                // for any repeated caller; disposal alone is not verification.
                self.cleaned = true;
                self.cleanup_unresolved = termination.is_err();
                return termination;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("child reap deadline"));
            }
            thread::sleep(POLL);
        }
    }
}
impl Drop for OwnedInvocation {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = self.cleanup();
        }
    }
}

#[cfg(unix)]
fn configure_pipe(stdout: &ChildStdout) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = stdout.as_raw_fd();
    // As in process_runner::configure_cancellable_io, never block on a pipe
    // whose writer may have outlived the direct child.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(windows)]
fn configure_pipe(_: &ChildStdout) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn read_ready(stdout: &mut ChildStdout, buffer: &mut [u8]) -> io::Result<Option<usize>> {
    match stdout.read(buffer) {
        Err(failure)
            if matches!(
                failure.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(None)
        }
        result => result.map(Some),
    }
}
#[cfg(windows)]
fn read_ready(stdout: &mut ChildStdout, buffer: &mut [u8]) -> io::Result<Option<usize>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{Foundation::ERROR_BROKEN_PIPE, System::Pipes::PeekNamedPipe};
    let mut available = 0;
    // Single reader: reading at most the peeked byte count cannot wait for a
    // descendant to close its inherited handle. No synchronous reader thread.
    if unsafe {
        PeekNamedPipe(
            stdout.as_raw_handle().cast(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    } == 0
    {
        let failure = io::Error::last_os_error();
        return if failure.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
            Ok(Some(0))
        } else {
            Err(failure)
        };
    }
    if available == 0 {
        return Ok(None);
    }
    let length = buffer.len().min(available as usize);
    stdout.read(&mut buffer[..length]).map(Some)
}

#[cfg(windows)]
#[path = "workbench_windows.rs"]
mod windows;

#[cfg(test)]
#[path = "workbench_process_tests.rs"]
mod tests;
