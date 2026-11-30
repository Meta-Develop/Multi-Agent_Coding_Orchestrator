//! Native local pipe fixtures: no interpreter, SSH, service, or model process.
use super::{capture, MAX_INPUT, MAX_STDERR};
use std::{
    io::{Read, Write},
    path::Path,
    process::Command,
    sync::{Mutex, MutexGuard},
    time::Duration,
};

// Size tests must reach their byte boundary even on a loaded hosted runner.
// Production deadlines are unchanged; a separate test checks deadline behavior.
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
    std::fs::write(
        Path::new(&directory).join("pid"),
        std::process::id().to_string(),
    )
    .unwrap();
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
