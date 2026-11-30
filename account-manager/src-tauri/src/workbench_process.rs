//! Bounded CLI containment and an explicit, independently lived desktop handoff.
use super::{error, invalid, Operation, Result, OUTPUT_LIMIT};
use std::{
    io::{self, Read},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(windows)]
use std::fs::File as OutputPipe;
#[cfg(not(windows))]
use std::process::{Child, ChildStdout as OutputPipe};
#[cfg(windows)]
use windows::OwnedChild as Child;

const POLL: Duration = Duration::from_millis(5);
const CLEANUP: Duration = Duration::from_secs(2);

fn io_failure() -> super::WorkbenchError {
    error("cliFailed", "Unable to complete bounded Orca CLI IO.")
}
fn timeout() -> super::WorkbenchError {
    error(
        "timeout",
        "Orca did not finish. The action may have taken effect; check Orca before retrying.",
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
    if operation == &Operation::OpenOrca {
        #[cfg(windows)]
        {
            let deadline = Instant::now() + Duration::from_secs(20);
            let gui = installed_gui(executable).map_err(|_| unavailable())?;
            // Recheck the pin on explicit launch, including a long-lived
            // connection whose installation may have changed since Connect.
            let version = invoke(
                native_cli_command(executable, &Operation::Version)?,
                &Operation::Version,
                deadline.saturating_duration_since(Instant::now()),
            )?;
            if version != format!("{}\n", super::VERSION).as_bytes()
                && version != format!("{}\r\n", super::VERSION).as_bytes()
            {
                return Err(error(
                    "unsupportedVersion",
                    "This Workbench requires Orca 1.4.282.",
                ));
            }
            if Instant::now() >= deadline {
                return Err(timeout());
            }
            // This is an operator-owned desktop launch, outside invocation jobs.
            // Close our creation handle; never claim, discover or stop its tree.
            drop(windows::launch_desktop(&mut desktop_command(&gui)).map_err(|_| unavailable())?);
            return await_desktop(deadline, |remaining| {
                invoke(
                    native_cli_command(executable, &Operation::Status)?,
                    &Operation::Status,
                    remaining,
                )
            });
        }
        #[cfg(not(windows))]
        return Err(unavailable());
    }
    invoke(
        native_cli_command(executable, operation)?,
        operation,
        Duration::from_secs(20),
    )
}

fn native_cli_command(executable: &Path, operation: &Operation) -> Result<Command> {
    let mut command = native_command(executable);
    command.args(operation.args());
    command.current_dir(executable.parent().ok_or_else(invalid)?);
    Ok(command)
}

fn native_command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    command.env_clear();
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
    if let Some(parent) = executable.parent() {
        command.current_dir(parent);
    }
    command
}

// Ordinary desktop tools need the user's OS tool locations. Keep these out of
// CLI invocations, and still exclude Electron/Node/profile/launch overrides.
#[cfg(any(windows, test))]
fn desktop_command(executable: &Path) -> Command {
    let mut command = native_command(executable);
    for key in [
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "ALLUSERSPROFILE",
        "PUBLIC",
        "HOMEDRIVE",
        "HOMEPATH",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

// Validate installation pairing, never an image/path claim about a running PID.
#[cfg(any(windows, test))]
fn installed_gui(cli: &Path) -> io::Result<std::path::PathBuf> {
    let root = cli
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::other("unsupported installation layout"))?;
    let expected_cli = root.join("resources/bin/orca.exe");
    let expected_gui = root.join("Orca.exe");
    let gui = expected_gui.canonicalize()?;
    if cli.canonicalize()? != cli
        || expected_cli.canonicalize()? != cli
        || !cli.is_file()
        || gui.parent() != Some(root)
        || !gui.is_file()
    {
        return Err(io::Error::other("unsupported installation pairing"));
    }
    Ok(gui)
}

#[cfg(any(windows, test))]
fn await_desktop(
    deadline: Instant,
    mut probe: impl FnMut(Duration) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timeout());
        }
        match probe(remaining) {
            Ok(bytes) => {
                let status: super::NativeStatus = super::decode(&bytes)?;
                match super::DesktopStatus::from(status).window {
                    super::DesktopWindow::Available => return Ok(bytes),
                    super::DesktopWindow::Blocked => return Err(super::desktop_blocked()),
                    _ => {}
                }
            }
            // The local runtime can be unavailable while the GUI starts. A
            // cleanup/IO timeout is never hidden by retries or a later status.
            Err(failure) if failure.code == "cliFailed" => {}
            Err(failure) => return Err(failure),
        }
        thread::sleep(
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

// Only this private helper accepts fixture commands. Production has typed ops.
fn invoke(command: Command, operation: &Operation, budget: Duration) -> Result<Vec<u8>> {
    invoke_with_reader(command, operation, budget, read_ready)
}

fn invoke_with_reader(
    mut command: Command,
    operation: &Operation,
    budget: Duration,
    read: impl FnMut(&mut OutputPipe, &mut [u8]) -> io::Result<Option<usize>>,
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
    mut read: impl FnMut(&mut OutputPipe, &mut [u8]) -> io::Result<Option<usize>>,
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
        let job = windows::Job::new()?;
        #[cfg(not(any(unix, windows)))]
        return Err(io::Error::other("unsupported containment host"));
        #[cfg(windows)]
        let child = job.spawn(command)?;
        #[cfg(not(windows))]
        let child = command.spawn()?;
        let owned = Self {
            child,
            #[cfg(windows)]
            job,
            cleaned: false,
            cleanup_unresolved: false,
            cleanup_deadline: None,
        };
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
        let result = self.drain();
        self.cleaned = true;
        self.cleanup_unresolved = result.is_err();
        result
    }

    fn drain(&mut self) -> io::Result<()> {
        let deadline = *self
            .cleanup_deadline
            .get_or_insert_with(|| Instant::now() + CLEANUP);
        // Also dispose of a pipe retained on Child when a caller entered
        // cleanup before taking stdout. No IO worker owns it.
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
        let termination = self.job.terminate();
        // This direct handle was returned by our creation call.
        let _ = self.child.kill();
        loop {
            if self.child.try_wait()?.is_some() {
                #[cfg(windows)]
                if !self.job.empty()? {
                    if Instant::now() >= deadline {
                        return Err(io::Error::other("job cleanup deadline"));
                    }
                    thread::sleep(POLL);
                    continue;
                }
                #[cfg(target_os = "macos")]
                return verify_group_termination(termination, self.child.id());
                #[cfg(not(target_os = "macos"))]
                return termination;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("child reap deadline"));
            }
            thread::sleep(POLL);
        }
    }
}

#[cfg(target_os = "macos")]
fn verify_group_termination(termination: io::Result<()>, group: u32) -> io::Result<()> {
    // XNU's killpg1 filters out zombies, returning EPERM for a group containing
    // only our unreaped leader. After reaping that exact child, ESRCH on a
    // signal-zero probe establishes that the group disappeared. Never ignore
    // EPERM while a group remains, and never send another destructive signal
    // once the leader's PID is no longer pinned. A recycled group is a failure.
    if termination
        .as_ref()
        .is_err_and(|failure| failure.raw_os_error() == Some(libc::EPERM))
        && unsafe { libc::kill(-(group as i32), 0) } == -1
        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    {
        return Ok(());
    }
    termination
}
impl Drop for OwnedInvocation {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = self.cleanup();
        }
    }
}

#[cfg(unix)]
fn configure_pipe(stdout: &OutputPipe) -> io::Result<()> {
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
fn configure_pipe(_: &OutputPipe) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn read_ready(stdout: &mut OutputPipe, buffer: &mut [u8]) -> io::Result<Option<usize>> {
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
fn read_ready(stdout: &mut OutputPipe, buffer: &mut [u8]) -> io::Result<Option<usize>> {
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
