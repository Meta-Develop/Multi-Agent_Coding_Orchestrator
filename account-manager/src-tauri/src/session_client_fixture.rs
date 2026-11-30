//! Native local pipe fixtures: no interpreter, SSH, service, or model process.
use super::{capture, MAX_INPUT, MAX_STDERR};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::ffi::OsStrExt, unix::net::UnixStream, unix::process::CommandExt},
    path::Path,
    process::Command,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

// Size tests must reach their byte boundary even on a loaded hosted runner.
// Production deadlines are unchanged; a separate test checks deadline behavior.
// Also bound fixture control waits independently of capture's short deadlines.
pub(super) const IO_BUDGET: Duration = Duration::from_secs(10);

pub(super) fn lock_capture() -> MutexGuard<'static, ()> {
    // Parallel libtest fixtures share the production four-request barrier.
    // Serialize these tests before starting their clocks, without changing
    // production capacity or counting time waiting for another test as IO.
    static FIXTURES: Mutex<()> = Mutex::new(());
    FIXTURES.lock().unwrap_or_else(|error| error.into_inner())
}

pub(super) fn command(mode: &str, count: usize, directory: &Path) -> Command {
    match std::fs::remove_file(directory.join("pid")) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("remove previous fixture identity: {error}"),
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "session_client::subprocess_fixture::child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env("SESSION_PIPE_FIXTURE_MODE", mode)
        .env("SESSION_PIPE_FIXTURE_COUNT", count.to_string())
        .env("SESSION_PIPE_FIXTURE_DIRECTORY", directory);
    command
}

pub(super) fn exchange_command(directory: &Path, response: &[u8], exit: i32) -> Command {
    std::fs::write(directory.join("response"), response).unwrap();
    let mut command = command("exchange", 0, directory);
    // Reserve an owned descriptor before spawn, so it cannot collide with the
    // spawn error pipe. Keep libtest's preamble on captured stderr; the child
    // restores the original stdout before emitting the actual protocol bytes.
    let output = File::open("/dev/null").unwrap();
    let fd = output.as_raw_fd();
    command
        .env("SESSION_PIPE_FIXTURE_OUTPUT_FD", fd.to_string())
        .env("SESSION_PIPE_FIXTURE_EXIT", exit.to_string());
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(libc::STDOUT_FILENO, output.as_raw_fd()) == -1
                || libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
}

pub(super) struct Grandchild(UnixStream);

impl Grandchild {
    pub(super) fn send(&mut self, signal: u8) {
        self.0.write_all(&[signal]).unwrap();
    }

    pub(super) fn expect(&mut self, expected: &[u8]) {
        let deadline = Instant::now() + IO_BUDGET;
        for expected in expected {
            let mut byte = [0];
            self.ready(deadline);
            assert_eq!(self.0.read(&mut byte).unwrap(), 1, "grandchild exited");
            assert_eq!(byte[0], *expected, "exact grandchild marker");
        }
    }

    pub(super) fn expect_eof(&mut self) {
        self.ready(Instant::now() + IO_BUDGET);
        assert_eq!(self.0.read(&mut [0]).unwrap(), 0);
    }

    fn ready(&self, deadline: Instant) {
        let mut descriptor = libc::pollfd {
            fd: self.0.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "grandchild control deadline");
            let result =
                unsafe { libc::poll(&mut descriptor, 1, remaining.as_millis().max(1) as i32) };
            if result == -1
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            assert_eq!(result, 1, "grandchild control readiness");
            return;
        }
    }
}

pub(super) fn retained_command(directory: &Path) -> (Command, Grandchild) {
    let (controller, peer) = UnixStream::pair().unwrap();
    let mut command = command("retained", 0, directory);
    command.env(
        "SESSION_PIPE_FIXTURE_CONTROL_FD",
        peer.as_raw_fd().to_string(),
    );
    // Prepare execve data before fork. Only async-signal-safe syscalls run in
    // pre_exec. The grandchild execs the existing native helper with the real
    // capture pipes; exec also closes Command's private spawn-error descriptor.
    let program = CString::new(command.get_program().as_bytes()).unwrap();
    let args: Vec<_> = std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|arg| CString::new(arg.as_bytes()).unwrap())
        .collect();
    let env: Vec<_> = command
        .get_envs()
        .map(|(key, value)| {
            let mut bytes = key.as_bytes().to_vec();
            bytes.push(b'=');
            bytes.extend_from_slice(value.unwrap().as_bytes());
            CString::new(bytes).unwrap()
        })
        .collect();
    let controller_fd = controller.as_raw_fd();
    assert_eq!(args.len(), 5);
    assert_eq!(env.len(), 4);
    unsafe {
        command.pre_exec(move || {
            let mut argv = [std::ptr::null(); 6];
            for (pointer, arg) in argv.iter_mut().zip(&args) {
                *pointer = arg.as_ptr();
            }
            let mut envp = [std::ptr::null(); 5];
            for (pointer, entry) in envp.iter_mut().zip(&env) {
                *pointer = entry.as_ptr();
            }
            match libc::fork() {
                -1 => return Err(std::io::Error::last_os_error()),
                0 => {
                    libc::close(controller_fd);
                    if libc::fcntl(peer.as_raw_fd(), libc::F_SETFD, 0) != -1 {
                        libc::execve(program.as_ptr(), argv.as_ptr(), envp.as_ptr());
                    }
                    libc::_exit(121);
                }
                _ => {}
            }
            libc::close(peer.as_raw_fd());
            let mut marker = [0; 4];
            // Leave the exact marker for the test to consume. spawn cannot
            // finish until this direct child exits, after its grandchild is
            // live and holding stdin/stdout/stderr. No startup sleep races the
            // short IO deadline, and no descendant PID is ever targeted.
            let mut descriptor = libc::pollfd {
                fd: controller_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            if libc::poll(&mut descriptor, 1, IO_BUDGET.as_millis() as i32) != 1 {
                return Err(std::io::Error::from_raw_os_error(libc::ETIMEDOUT));
            }
            let received = libc::recv(
                controller_fd,
                marker.as_mut_ptr().cast(),
                marker.len(),
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            );
            if received != 4 || &marker != b"live" {
                return Err(std::io::Error::from_raw_os_error(libc::EPROTO));
            }
            libc::_exit(0);
        });
    }
    (command, Grandchild(controller))
}

pub(super) fn stdout_prefix(directory: &Path) -> Vec<u8> {
    // libtest writes a preamble before entering the fixture. Measure it using
    // identical argv, rather than hardcoding libtest's output or silently
    // letting its bytes push an exactly-at-limit payload over the cap.
    let captured = capture(command("empty", 0, directory), vec![], IO_BUDGET).unwrap();
    assert_eq!(captured.exit, Some(0));
    assert_reaped(directory);
    captured.stdout
}

pub(super) fn assert_reaped(directory: &Path) {
    let pid: libc::pid_t = std::fs::read_to_string(directory.join("pid"))
        .expect("native fixture must have started before the deadline")
        .parse()
        .unwrap();
    // No PID targeting or child discovery: this exact fixture published its
    // identity. ECHILD proves capture already waited, rather than just killed.
    let result = unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) };
    assert_eq!(result, -1, "fixture {pid} was not reaped by capture");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
}

#[test]
fn child() {
    let Ok(mode) = std::env::var("SESSION_PIPE_FIXTURE_MODE") else {
        return;
    };
    let directory = std::env::var_os("SESSION_PIPE_FIXTURE_DIRECTORY").unwrap();
    let directory = Path::new(&directory);
    std::fs::write(directory.join("pid"), std::process::id().to_string()).unwrap();
    if mode == "retained" {
        use std::os::fd::FromRawFd;
        // The direct native child remains in pre_exec until this exact live
        // marker is sent. Its PID, rather than the grandchild's, proves reap.
        std::fs::write(
            directory.join("pid"),
            unsafe { libc::getppid() }.to_string(),
        )
        .unwrap();
        let fd = std::env::var("SESSION_PIPE_FIXTURE_CONTROL_FD")
            .unwrap()
            .parse()
            .unwrap();
        let mut control = unsafe { UnixStream::from_raw_fd(fd) };
        control.write_all(b"live").unwrap();
        let mut signal = [0];
        while control.read_exact(&mut signal).is_ok() {
            match signal[0] {
                b'?' => control.write_all(b"live").unwrap(),
                b'!' => {
                    control.write_all(b"survived").unwrap();
                    std::process::exit(0);
                }
                _ => panic!("unexpected grandchild control signal"),
            }
        }
        // A failed assertion dropping the controller also releases the helper.
        std::process::exit(0);
    }
    if mode == "exchange" {
        let fd = std::env::var("SESSION_PIPE_FIXTURE_OUTPUT_FD")
            .unwrap()
            .parse()
            .unwrap();
        std::io::stdout().flush().unwrap();
        unsafe {
            assert_ne!(libc::dup2(fd, libc::STDOUT_FILENO), -1);
            libc::close(fd);
        }
        // read_to_end requires the real transport to close stdin. Keep both
        // the exact serialized bytes and the raw response on actual OS pipes.
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input).unwrap();
        std::fs::write(directory.join("input"), &input).unwrap();
        std::io::stdout()
            .write_all(&std::fs::read(directory.join("response")).unwrap())
            .unwrap();
        std::io::stdout().flush().unwrap();
        std::io::stderr()
            .write_all(b"private stderr diagnostics")
            .unwrap();
        std::io::stderr().flush().unwrap();
        std::process::exit(
            std::env::var("SESSION_PIPE_FIXTURE_EXIT")
                .unwrap()
                .parse()
                .unwrap(),
        );
    }
    if mode == "blocked" {
        // Keep stdin unread and both output ends open until capture kills us.
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(2);
    }
    let count = std::env::var("SESSION_PIPE_FIXTURE_COUNT")
        .unwrap()
        .parse()
        .unwrap();
    let bytes = vec![b'x'; count];
    if mode == "duplex" {
        std::io::stdout().write_all(&bytes).unwrap();
        std::io::stdout().flush().unwrap();
        std::io::stderr()
            .write_all(&vec![b'x'; MAX_STDERR])
            .unwrap();
        std::io::stderr().flush().unwrap();
    }
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    if mode == "duplex" {
        assert_eq!(input.len(), MAX_INPUT);
    }
    match mode.as_str() {
        "stdout" => {
            std::io::stdout().write_all(&bytes).unwrap();
            std::io::stdout().flush().unwrap();
        }
        "stderr" => {
            std::io::stderr().write_all(&bytes).unwrap();
            std::io::stderr().flush().unwrap();
        }
        "empty" | "duplex" => std::process::exit(0),
        _ => panic!("unknown native fixture mode"),
    }
    // An overflow must terminate a live child, not just reject output after
    // normal exit. No libtest epilogue adds bytes to either controlled stream.
    std::thread::sleep(Duration::from_secs(30));
    std::process::exit(2);
}
