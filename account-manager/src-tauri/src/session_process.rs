//! Bounded duplex IO, with no pipe workers and custody of only the exact client.
//! Inherited pipes never require killing a guest, service, or descendant.
use super::{
    failure, invalid, Captured, SessionError, Slot, ACTIVE, MAX_INPUT, MAX_OUTPUT, MAX_STDERR,
};
use std::{
    io::{self, Read, Write},
    process::{Child, Command, Stdio},
    sync::atomic::Ordering,
    thread,
    time::{Duration, Instant},
};

#[cfg(unix)]
use std::os::fd::AsRawFd as PipeHandle;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle as PipeHandle;

const POLL: Duration = Duration::from_millis(5);

fn io_failure() -> SessionError {
    failure("transport_io", "Workbench IO failed or exceeded its limit. The operation may have been dispatched; reconnect with the same request.", true)
}

// Drop retains custody even if an OS error prevents timely exit observation.
// That exceptional reaper keeps the concurrency slot until this child is reaped.
struct OwnedClient {
    child: Option<Child>,
    slot: Option<Slot>,
    cleanup_deadline: Instant,
}
impl Drop for OwnedClient {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let deadline = self
                .cleanup_deadline
                .min(Instant::now() + Duration::from_secs(2));
            loop {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return;
                }
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
            }
            let custody =
                std::sync::Arc::new(std::sync::Mutex::new(Some((child, self.slot.take()))));
            let reaper = custody.clone();
            if thread::Builder::new()
                .name("session-child-reap".into())
                .spawn(move || {
                    let (mut child, _slot) = reaper
                        .lock()
                        .expect("private custody")
                        .take()
                        .expect("owned client");
                    loop {
                        if matches!(child.try_wait(), Ok(Some(_))) {
                            break;
                        }
                        let _ = child.kill();
                        thread::sleep(Duration::from_millis(100));
                    }
                })
                .is_err()
            {
                // Even thread exhaustion cannot release an unconfirmed slot.
                // Retain the exact handle and barrier until application exit.
                std::mem::forget(custody);
            }
        }
    }
}

pub(crate) fn capture(
    mut command: Command,
    bytes: Vec<u8>,
    timeout: Duration,
) -> Result<Captured, SessionError> {
    if bytes.len() > MAX_INPUT {
        return Err(invalid());
    }
    if ACTIVE
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < 4).then_some(n + 1)
        })
        .is_err()
    {
        return Err(failure(
            "busy",
            "Too many workbench requests. Wait for the current request to finish.",
            false,
        ));
    }
    let slot = Slot;
    let deadline = Instant::now() + timeout;
    // Reaping shares the operation budget; a deadline never starts a new,
    // unbounded cleanup wait. Exceptional custody keeps its slot afterward.
    let io_deadline = deadline - (timeout / 4).min(Duration::from_secs(2));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command.spawn().map_err(|_| {
        failure(
            "transport_unavailable",
            "Could not start the installed system transport. Check operator setup.",
            false,
        )
    })?;
    let mut owner = OwnedClient {
        child: Some(child),
        slot: Some(slot),
        cleanup_deadline: deadline,
    };
    let child = owner.child.as_mut().expect("owned child");
    let mut input = child.stdin.take();
    let mut output = child.stdout.take().expect("piped stdout");
    let mut diagnostic = child.stderr.take().expect("piped stderr");
    configure(input.as_ref().expect("piped stdin")).map_err(|_| io_failure())?;
    configure_read(&output).map_err(|_| io_failure())?;
    configure_read(&diagnostic).map_err(|_| io_failure())?;
    let mut sent = 0;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    loop {
        if Instant::now() >= io_deadline {
            return Err(failure("timeout", "Workbench transport timed out. The operation may have been dispatched; reconnect with the same request ID.", true));
        }
        if let Some(pipe) = input.as_mut() {
            if sent < bytes.len() {
                match pipe.write(&bytes[sent..]) {
                    Ok(n) => sent += n,
                    Err(e) if pending(&e) => {}
                    Err(_) => return Err(io_failure()),
                }
            }
            if sent == bytes.len() {
                input.take();
            }
        }
        // One capped read per pipe per turn: continuous output cannot starve
        // input, stderr, the size checks, or the absolute deadline.
        if !out_eof {
            out_eof = drain(&mut output, &mut stdout, MAX_OUTPUT).map_err(|_| io_failure())?;
        }
        if !err_eof {
            err_eof = drain(&mut diagnostic, &mut stderr, MAX_STDERR).map_err(|_| io_failure())?;
        }
        if let Some(status) = child.try_wait().map_err(|_| io_failure())? {
            if out_eof && err_eof && input.is_none() {
                return Ok(Captured {
                    stdout,
                    exit: status.code(),
                });
            }
        }
        thread::sleep(POLL.min(io_deadline.saturating_duration_since(Instant::now())));
    }
    // Local pipes drop before OwnedClient, which kills/reaps only its Child.
    // Descendants retaining any end cannot retain IO workers or a released slot.
}

fn pending(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) || cfg!(windows) && e.raw_os_error() == Some(232) // ERROR_NO_DATA / PIPE_NOWAIT
}
fn drain(
    pipe: &mut (impl Read + PipeHandle),
    bytes: &mut Vec<u8>,
    limit: usize,
) -> io::Result<bool> {
    let mut buffer = [0; 8192];
    match read_ready(pipe, &mut buffer) {
        Ok(0) => Ok(true),
        Ok(n) => {
            if n > limit.saturating_sub(bytes.len()) {
                return Err(io::Error::other("output limit"));
            }
            bytes.extend_from_slice(&buffer[..n]);
            Ok(false)
        }
        Err(e) if pending(&e) => Ok(false),
        #[cfg(windows)]
        Err(e) if e.raw_os_error() == Some(109) => Ok(true), // ERROR_BROKEN_PIPE
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn configure(pipe: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: a borrowed, owned pipe; preserve all unrelated status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(windows)]
fn configure(pipe: &impl std::os::windows::io::AsRawHandle) -> io::Result<()> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetNamedPipeHandleState(
            pipe: *mut c_void,
            mode: *const u32,
            count: *const u32,
            timeout: *const u32,
        ) -> i32;
    }
    // Anonymous byte pipes support PIPE_NOWAIT on both ends. No worker can
    // enter a synchronous IO wait; full writes retry on a later duplex turn.
    let mode = 1u32; // PIPE_NOWAIT, PIPE_READMODE_BYTE
    if unsafe {
        SetNamedPipeHandleState(
            pipe.as_raw_handle(),
            &mode,
            std::ptr::null(),
            std::ptr::null(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn configure_read(pipe: &impl PipeHandle) -> io::Result<()> {
    configure(pipe)
}
#[cfg(windows)]
fn configure_read(_: &impl PipeHandle) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn read_ready(pipe: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    pipe.read(buffer)
}
#[cfg(windows)]
fn read_ready(pipe: &mut (impl Read + PipeHandle), buffer: &mut [u8]) -> io::Result<usize> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn PeekNamedPipe(
            pipe: *mut c_void,
            buffer: *mut c_void,
            size: u32,
            read: *mut u32,
            available: *mut u32,
            remaining: *mut u32,
        ) -> i32;
    }
    let mut available = 0;
    // One reader owns this handle. Reading at most the peeked byte count
    // cannot wait for EOF or for a descendant retaining the writing end.
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut available,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if available == 0 {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    let length = buffer.len().min(available as usize);
    pipe.read(&mut buffer[..length])
}
