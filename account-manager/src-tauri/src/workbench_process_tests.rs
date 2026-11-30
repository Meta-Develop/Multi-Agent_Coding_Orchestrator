use super::*;
use std::{fs, io::Write, path::PathBuf};

const FIXTURE_STARTUP: Duration = Duration::from_secs(15);
const FIXTURE_IO: Duration = Duration::from_secs(2);
const FIXTURE_TIMEOUT: Duration = Duration::from_millis(150);
const FIXTURE_BYTES: usize = 128 * 1024;

fn fixture_command(mode: &str, directory: &Path) -> Command {
    let mut command = native_command(&std::env::current_exe().unwrap().canonicalize().unwrap());
    command
        .args([
            "--exact",
            "workbench::process::tests::native_fixture",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("WORKBENCH_FIXTURE_MODE", mode)
        .env("WORKBENCH_FIXTURE_DIRECTORY", directory);
    command
}

fn spawn_fixture(mode: &str, directory: &Path, operation: &Operation) -> OwnedInvocation {
    let mut command = fixture_command(mode, directory);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    OwnedInvocation::spawn(&mut command, operation).unwrap()
}

fn wait_for_fixture(directory: &Path, names: &[&str]) {
    let deadline = Instant::now() + FIXTURE_STARTUP;
    while !names.iter().all(|name| directory.join(name).exists()) {
        assert!(
            Instant::now() < deadline,
            "fixture readiness deadline: {names:?}"
        );
        thread::sleep(POLL);
    }
}

fn publish(directory: &Path, name: &str, value: &str) {
    let pending = directory.join(format!("{name}.pending"));
    fs::write(&pending, value).unwrap();
    fs::rename(pending, directory.join(name)).unwrap();
}
fn fixture_pause(directory: &Path, respond: bool) {
    while directory.exists() && !directory.join("stop").exists() {
        if respond {
            if let Ok(request) = fs::read_to_string(directory.join("ping")) {
                if fs::read_to_string(directory.join("pong")).ok().as_ref() != Some(&request) {
                    publish(directory, "pong", &request);
                }
            }
        }
        thread::sleep(POLL);
    }
}
struct StopFixture(PathBuf);
impl StopFixture {
    fn new(directory: &Path) -> Self {
        Self(directory.to_path_buf())
    }
}
impl Drop for StopFixture {
    fn drop(&mut self) {
        // Only our fake processes observe this private fixture directory. This
        // also releases them after an assertion failure without PID targeting.
        let _ = fs::write(self.0.join("stop"), "stop");
    }
}

// This test executable is the only process launched by these regressions.
// No installed Orca, account, desktop, shell, or daemon participates.
#[test]
// Deliberately orphaned writers are the behavior this fixture must reproduce.
#[allow(clippy::zombie_processes)]
fn native_fixture() {
    let Ok(mode) = std::env::var("WORKBENCH_FIXTURE_MODE") else {
        return;
    };
    let directory = PathBuf::from(std::env::var_os("WORKBENCH_FIXTURE_DIRECTORY").unwrap());
    if let Some(child_mode) = mode.strip_prefix("launcher-") {
        let mut child = fixture_command(child_mode, &directory)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let status = child.wait().unwrap();
        std::process::exit(status.code().unwrap_or(1));
    }
    if mode == "unrelated" {
        publish(&directory, "sentinel-ready", "ready");
        // No fixed fixture lifetime; only this test's private IPC releases it.
        fixture_pause(&directory, true);
        return;
    }
    if mode == "desktop-start" {
        publish(&directory, "starting", "starting");
        wait_for_fixture(&directory, &["start"]);
    }
    if mode == "hold" {
        publish(&directory, "descendant", &std::process::id().to_string());
        fixture_pause(&directory, true);
        return;
    }
    if matches!(mode.as_str(), "empty" | "bytes") {
        publish(&directory, "ready", "ready");
        wait_for_fixture(&directory, &["observed"]);
        if mode == "bytes" {
            std::io::stdout()
                .write_all(&vec![b'x'; FIXTURE_BYTES])
                .unwrap();
            std::io::stdout().flush().unwrap();
        }
        // No libtest epilogue: the payload's last byte is the pipe's last byte.
        std::process::exit(0);
    }
    if mode == "eof-running" {
        std::io::stdout().flush().unwrap();
        #[cfg(unix)]
        assert_eq!(unsafe { libc::close(libc::STDOUT_FILENO) }, 0);
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            assert_ne!(
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(
                        std::io::stdout().as_raw_handle().cast(),
                    )
                },
                0
            );
        }
        publish(&directory, "ready", "ready");
        fixture_pause(&directory, false);
        std::process::exit(0);
    }
    let mut descendant = fixture_command("hold", &directory);
    descendant.stdin(Stdio::null()).stderr(Stdio::null());
    if mode.starts_with("gui") || mode == "desktop-start" {
        descendant.stdout(Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Match Orca's intentionally detached GUI, with no inherited pipe.
            unsafe {
                descendant.pre_exec(|| {
                    if libc::setsid() == -1 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(())
                    }
                });
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            descendant.creation_flags(0x08000208); // detached + new group, like libuv
        }
    } else if matches!(mode.as_str(), "success" | "hidden-writer") {
        descendant.stdout(Stdio::null());
    } else {
        descendant.stdout(Stdio::inherit());
    }
    #[cfg(windows)]
    if mode == "success" || mode.starts_with("gui") || mode == "desktop-start" {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
        // Rust's broad handle inheritance can copy the original stdout writer
        // even with Stdio::null. Only this inert child changes its own handle;
        // the inherited/hidden-writer cases deliberately keep the writer open.
        assert_ne!(
            unsafe {
                SetHandleInformation(
                    std::io::stdout().as_raw_handle().cast(),
                    HANDLE_FLAG_INHERIT,
                    0,
                )
            },
            0
        );
    }
    let mut child = descendant.spawn().unwrap();
    wait_for_fixture(&directory, &["descendant"]);
    publish(&directory, "ready", "ready");
    if mode != "desktop-start" {
        // Keep the fixture alive until its test retains a native handle.
        // Assertions after cleanup must not reopen a reusable fixture PID.
        wait_for_fixture(&directory, &["observed"]);
    }
    if mode == "overflow" {
        std::io::stdout()
            .write_all(&vec![b'x'; OUTPUT_LIMIT + 1])
            .unwrap();
        std::io::stdout().flush().unwrap();
    }
    if mode == "failed" {
        std::process::exit(7);
    }
    if matches!(
        mode.as_str(),
        "inherited" | "hidden-writer" | "success" | "gui-success"
    ) {
        return;
    }
    fixture_pause(&directory, false);
    // The independent desktop fixture releases and reaps its exact child via
    // private stop IPC. This never grants production ownership of a GUI tree.
    if mode == "desktop-start" {
        assert!(child.wait().unwrap().success());
    }
}

#[cfg(target_os = "linux")]
fn alive(pid: u32) -> bool {
    // Orphan zombies may await the host's PID 1 reaper; they cannot run or hold
    // a pipe. Never install a process-wide subreaper or reap unrelated children.
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        !stat
            .rsplit_once(')')
            .unwrap()
            .1
            .trim_start()
            .starts_with('Z')
    })
}
#[cfg(all(unix, not(target_os = "linux")))]
fn alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}
fn descendant(directory: &Path) -> u32 {
    fs::read_to_string(directory.join("descendant"))
        .expect("descendant ready")
        .parse()
        .unwrap()
}
#[cfg(unix)]
fn assert_gone(pid: u32) {
    let deadline = Instant::now() + CLEANUP;
    while alive(pid) && Instant::now() < deadline {
        thread::sleep(POLL);
    }
    assert!(!alive(pid), "owned descendant {pid} survived cleanup");
}

struct Sentinel {
    child: Child,
    directory: PathBuf,
}
impl Drop for Sentinel {
    fn drop(&mut self) {
        let _ = fs::write(self.directory.join("stop"), "stop");
        let polite = Instant::now() + Duration::from_millis(500);
        let deadline = Instant::now() + CLEANUP;
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < polite {
            thread::sleep(POLL);
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < deadline {
                thread::sleep(POLL);
            }
        }
    }
}

#[test]
fn timeout_inherited_pipe_overflow_failure_and_success_clean_owned_descendants() {
    // An independent invocation remains alive throughout every cleanup.
    let unrelated = tempfile::tempdir().unwrap();
    let mut command = fixture_command("unrelated", unrelated.path());
    // Keep parent-side fixture creation restricted too: a broad std::Command
    // spawn could retain another concurrently tested invocation's writer.
    #[cfg(windows)]
    let child = windows::launch_desktop(&mut command).unwrap();
    #[cfg(not(windows))]
    let child = command.stdout(Stdio::null()).spawn().unwrap();
    let mut external = Sentinel {
        child,
        directory: unrelated.path().to_path_buf(),
    };
    wait_for_fixture(unrelated.path(), &["sentinel-ready"]);
    for (mode, expected) in [
        ("timeout", Some("timeout")),
        ("inherited", Some("timeout")),
        #[cfg(windows)]
        ("hidden-writer", Some("timeout")),
        ("overflow", Some("invalidResponse")),
        ("failed", Some("cliFailed")),
        ("success", None),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let _stop = StopFixture::new(directory.path());
        let mut owned = spawn_fixture(mode, directory.path(), &Operation::Status);
        wait_for_fixture(directory.path(), &["ready"]);
        #[cfg(windows)]
        let helper = FixtureProcess::open(descendant(directory.path()));
        publish(directory.path(), "observed", "observed");
        if matches!(mode, "inherited" | "hidden-writer" | "success" | "failed") {
            // Exit is independent of EOF: inherited writers stay open for a
            // real positive IO budget after the root has already exited.
            wait_for_exit(&mut owned);
        }
        let start = Instant::now();
        let budget = if expected == Some("timeout") {
            FIXTURE_TIMEOUT
        } else {
            FIXTURE_IO
        };
        let result = finish_invocation(owned, start + budget, read_ready);
        assert_eq!(
            result.as_ref().err().map(|failure| failure.code),
            expected,
            "{mode}: {:?}",
            result.as_ref().err()
        );
        if expected == Some("timeout") {
            assert!(start.elapsed() >= budget, "positive IO deadline: {mode}");
        }
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "bounded invocation: {mode}"
        );
        #[cfg(not(windows))]
        assert_gone(descendant(directory.path()));
        #[cfg(windows)]
        helper.assert_stopped();
        assert!(
            external.child.try_wait().unwrap().is_none(),
            "unrelated process was targeted"
        );
    }
    drop(external);
}

#[test]
fn ready_child_output_reaches_eof_and_cleanup_reaps_a_zombie_only_group() {
    for mode in ["empty", "bytes"] {
        let directory = tempfile::tempdir().unwrap();
        let _stop = StopFixture::new(directory.path());
        let mut owned = spawn_fixture(mode, directory.path(), &Operation::Status);
        wait_for_fixture(directory.path(), &["ready"]);
        publish(directory.path(), "observed", "observed");
        if mode == "empty" {
            // On macOS this guarantees the old cleanup encounters a group
            // consisting solely of its unreaped leader (kill returns EPERM).
            wait_for_exit(&mut owned);
        }
        let mut eof = false;
        let start = Instant::now();
        let result = finish_invocation(owned, start + FIXTURE_IO, |stdout, buffer| {
            let result = read_ready(stdout, buffer)?;
            eof |= result == Some(0);
            Ok(result)
        });
        let bytes = result.unwrap_or_else(|failure| panic!("{mode}: {failure:?}"));
        assert!(eof, "success requires real EOF: {mode}");
        if mode == "bytes" {
            // More than a kernel pipe buffer: writes require concurrent reads,
            // and buffered tail bytes must survive successful parent exit.
            assert!(bytes.ends_with(&vec![b'x'; FIXTURE_BYTES]));
        }
        assert!(start.elapsed() < FIXTURE_IO + CLEANUP);
    }
}

#[test]
fn eof_while_the_owned_child_is_running_still_observes_the_execution_deadline() {
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    let mut owned = spawn_fixture("eof-running", directory.path(), &Operation::Status);
    wait_for_fixture(directory.path(), &["ready"]);
    assert!(owned.exited().unwrap().is_none());
    let mut eof = false;
    let start = Instant::now();
    let failure = finish_invocation(owned, start + FIXTURE_TIMEOUT, |stdout, buffer| {
        let result = read_ready(stdout, buffer)?;
        eof |= result == Some(0);
        Ok(result)
    })
    .unwrap_err();
    assert!(eof, "real EOF precedes exit in this fixture");
    assert_eq!(failure.code, "timeout");
    assert!(start.elapsed() >= FIXTURE_TIMEOUT);
    assert!(start.elapsed() < FIXTURE_TIMEOUT + CLEANUP);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_group_permission_failure_is_not_accepted_while_group_exists() {
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    let mut owned = spawn_fixture("hold", directory.path(), &Operation::Status);
    wait_for_fixture(directory.path(), &["descendant"]);
    let failure = verify_group_termination(
        Err(io::Error::from_raw_os_error(libc::EPERM)),
        owned.child.id(),
    )
    .unwrap_err();
    assert_eq!(failure.raw_os_error(), Some(libc::EPERM));
    assert!(owned.exited().unwrap().is_none());
    owned.cleanup().unwrap();
}

#[cfg(unix)]
#[test]
fn explicit_open_preserves_only_the_intentionally_detached_gui_lifecycle() {
    for (mode, expected) in [
        ("launcher-gui-success", None),
        ("launcher-gui-timeout", Some("timeout")),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let _stop = StopFixture::new(directory.path());
        let mut owned = spawn_fixture(mode, directory.path(), &Operation::OpenOrca);
        wait_for_fixture(directory.path(), &["ready"]);
        publish(directory.path(), "observed", "observed");
        if expected.is_none() {
            wait_for_exit(&mut owned);
        }
        let budget = if expected == Some("timeout") {
            FIXTURE_TIMEOUT
        } else {
            FIXTURE_IO
        };
        let result = finish_invocation(owned, Instant::now() + budget, read_ready);
        assert_eq!(
            result.as_ref().err().map(|failure| failure.code),
            expected,
            "{mode}: {result:?}"
        );
        let pid = descendant(directory.path());
        assert!(
            alive(pid),
            "explicitly launched GUI must survive CLI cleanup"
        );
        drop(_stop);
        assert_gone(pid);
    }
}

#[cfg(windows)]
struct FixtureProcess(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl FixtureProcess {
    fn open(pid: u32) -> Self {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
        // Only fixture-published PIDs. Retain the handle before the launcher
        // proceeds; future assertions never reopen a potentially reused PID.
        let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        assert!(
            !raw.is_null(),
            "open fixture handle: {}",
            io::Error::last_os_error()
        );
        Self(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw.cast()) })
    }

    fn running(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
            System::Threading::WaitForSingleObject,
        };
        match unsafe { WaitForSingleObject(self.0.as_raw_handle().cast(), 0) } {
            WAIT_OBJECT_0 => false,
            WAIT_TIMEOUT => true,
            _ => panic!("fixture handle wait failed: {}", io::Error::last_os_error()),
        }
    }

    fn assert_stopped(&self) {
        let deadline = Instant::now() + CLEANUP;
        while self.running() && Instant::now() < deadline {
            thread::sleep(POLL);
        }
        assert!(!self.running(), "fixture process survived cleanup");
    }
}

#[cfg(windows)]
#[test]
fn windows_desktop_does_not_inherit_an_unrelated_pipe_writer() {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::{
        Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT},
        System::Pipes::CreatePipe,
    };
    let mut reader = std::ptr::null_mut();
    let mut writer = std::ptr::null_mut();
    assert_ne!(
        unsafe { CreatePipe(&mut reader, &mut writer, std::ptr::null(), 0) },
        0
    );
    let mut reader = unsafe { fs::File::from_raw_handle(reader.cast()) };
    let writer = unsafe { fs::File::from_raw_handle(writer.cast()) };
    assert_ne!(
        unsafe {
            SetHandleInformation(
                writer.as_raw_handle().cast(),
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        },
        0
    );
    let directory = tempfile::tempdir().unwrap();
    let stop = StopFixture::new(directory.path());
    let created = windows::launch_desktop(&mut fixture_command("hold", directory.path())).unwrap();
    let desktop = FixtureProcess::open(created.id());
    drop(created);
    wait_for_fixture(directory.path(), &["descendant"]);
    drop(writer);
    // The old Stdio::null launch leaves this unrelated pipe writer open in the
    // live desktop. A real kernel EOF, rather than a mocked reader, proves it
    // is excluded by the production creation handle list.
    let deadline = Instant::now() + FIXTURE_IO;
    let mut buffer = [0; 1];
    loop {
        match read_ready(&mut reader, &mut buffer).unwrap() {
            Some(0) => break,
            None => {
                assert!(
                    Instant::now() < deadline,
                    "desktop inherited a foreign writer"
                );
                thread::sleep(POLL);
            }
            Some(_) => panic!("unexpected pipe output"),
        }
    }
    assert!(desktop.running());
    drop(stop);
    desktop.assert_stopped();
}

#[cfg(windows)]
#[test]
fn windows_operator_desktop_survives_initial_startup_and_all_cli_outcomes() {
    let desktop = tempfile::tempdir().unwrap();
    let stop = StopFixture::new(desktop.path());
    // Use the production OS launch function with only our private stand-in.
    let created =
        windows::launch_desktop(&mut fixture_command("desktop-start", desktop.path())).unwrap();
    let gui = FixtureProcess::open(created.id());
    drop(created); // Production closes its creation handle before GUI readiness.
    wait_for_fixture(desktop.path(), &["starting"]);
    assert!(
        gui.running(),
        "initial startup must outlive the creation handle"
    );
    publish(desktop.path(), "start", "start");
    wait_for_fixture(desktop.path(), &["ready"]);
    let desktop_child = FixtureProcess::open(descendant(desktop.path()));
    check_cli_outcomes(|mode| {
        assert!(
            gui.running() && desktop_child.running(),
            "desktop survived {mode}"
        );
        ping_fixture(desktop.path(), mode);
    });
    drop(stop);
    gui.assert_stopped();
    desktop_child.assert_stopped();
}

#[cfg(unix)]
#[test]
fn unix_independent_desktop_survives_initial_startup_and_all_cli_outcomes() {
    use std::os::unix::process::CommandExt;
    let directory = tempfile::tempdir().unwrap();
    let mut desktop = Sentinel {
        child: fixture_command("desktop-start", directory.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap(),
        directory: directory.path().to_path_buf(),
    };
    wait_for_fixture(directory.path(), &["starting"]);
    assert!(desktop.child.try_wait().unwrap().is_none());
    publish(directory.path(), "start", "start");
    wait_for_fixture(directory.path(), &["ready"]);
    let desktop_child = descendant(directory.path());
    check_cli_outcomes(|mode| {
        assert!(
            desktop.child.try_wait().unwrap().is_none(),
            "desktop survived {mode}"
        );
        assert!(alive(desktop_child), "desktop child survived {mode}");
        ping_fixture(directory.path(), mode);
    });
    publish(directory.path(), "stop", "stop");
    let deadline = Instant::now() + CLEANUP;
    loop {
        if let Some(status) = desktop.child.try_wait().unwrap() {
            assert!(status.success(), "desktop fixture reaped its exact child");
            break;
        }
        assert!(Instant::now() < deadline, "desktop fixture stop deadline");
        thread::sleep(POLL);
    }
    assert_gone(desktop_child);
}

fn check_cli_outcomes(mut desktop_survived: impl FnMut(&str)) {
    for (mode, expected) in [
        ("success", None),
        ("failed", Some("cliFailed")),
        ("timeout", Some("timeout")),
        ("inherited", Some("timeout")),
        ("overflow", Some("invalidResponse")),
        ("read-error", Some("cliFailed")),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let _stop = StopFixture::new(directory.path());
        let mut owned = spawn_fixture(
            if mode == "read-error" {
                "timeout"
            } else {
                mode
            },
            directory.path(),
            &Operation::Status,
        );
        wait_for_fixture(directory.path(), &["ready"]);
        #[cfg(windows)]
        let helper = FixtureProcess::open(descendant(directory.path()));
        publish(directory.path(), "observed", "observed");
        if matches!(mode, "inherited" | "success" | "failed") {
            wait_for_exit(&mut owned);
        }
        let start = Instant::now();
        let budget = if expected == Some("timeout") {
            FIXTURE_TIMEOUT
        } else {
            FIXTURE_IO
        };
        let result = finish_invocation(owned, start + budget, |stdout, buffer| {
            if mode == "read-error" {
                Err(io::Error::other("fixture read failure"))
            } else {
                read_ready(stdout, buffer)
            }
        });
        assert_eq!(
            result.as_ref().err().map(|e| e.code),
            expected,
            "{mode}: {:?}",
            result.as_ref().err()
        );
        if expected == Some("timeout") {
            assert!(start.elapsed() >= budget, "positive IO deadline: {mode}");
        }
        assert!(start.elapsed() < Duration::from_secs(6), "{mode}");
        #[cfg(windows)]
        helper.assert_stopped();
        #[cfg(unix)]
        assert_gone(descendant(directory.path()));
        desktop_survived(mode);
    }
}

fn ping_fixture(directory: &Path, value: &str) {
    // Continued activity after cleanup, beyond a process-liveness claim.
    publish(directory, "ping", value);
    let deadline = Instant::now() + FIXTURE_STARTUP;
    while fs::read_to_string(directory.join("pong")).ok().as_deref() != Some(value) {
        assert!(Instant::now() < deadline, "desktop responsiveness: {value}");
        thread::sleep(POLL);
    }
}

fn wait_for_exit(owned: &mut OwnedInvocation) {
    let deadline = Instant::now() + FIXTURE_STARTUP;
    while owned.exited().unwrap().is_none() {
        assert!(Instant::now() < deadline, "fixture parent exit deadline");
        thread::sleep(POLL);
    }
}

#[cfg(windows)]
#[test]
fn windows_cli_job_contains_even_detached_descendants_without_adoption() {
    for operation in [Operation::Status, Operation::OpenOrca] {
        let directory = tempfile::tempdir().unwrap();
        let _stop = StopFixture::new(directory.path());
        let owned = spawn_fixture("launcher-gui-timeout", directory.path(), &operation);
        wait_for_fixture(directory.path(), &["ready"]);
        let detached = FixtureProcess::open(descendant(directory.path()));
        publish(directory.path(), "observed", "observed");
        let start = Instant::now();
        let result = finish_invocation(owned, start + FIXTURE_TIMEOUT, read_ready);
        assert_eq!(result.unwrap_err().code, "timeout");
        assert!(start.elapsed() >= FIXTURE_TIMEOUT);
        detached.assert_stopped();
    }
}

#[test]
fn nonblocking_pipe_is_cancellable_without_waiting_for_writer() {
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    let mut command = fixture_command("hold", directory.path());
    command.stdout(Stdio::piped());
    let mut owned = OwnedInvocation::spawn(&mut command, &Operation::Status).unwrap();
    let mut stdout = owned.child.stdout.take().unwrap();
    // All reads are performed on this thread, never detached.
    configure_pipe(&stdout).unwrap();
    let mut buffer = [0; 1];
    assert!(matches!(
        read_ready(&mut stdout, &mut buffer),
        Ok(None) | Ok(Some(_))
    ));
    owned.cleanup().unwrap();
    drop(stdout);
    assert!(owned.child.try_wait().unwrap().is_some());
}

#[cfg(windows)]
#[test]
fn windows_unverified_job_drain_is_sticky_and_never_reported_as_success() {
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    let mut owned = spawn_fixture("hold", directory.path(), &Operation::Status);
    wait_for_fixture(directory.path(), &["descendant"]);
    owned.job.fail_verification = true;
    assert!(owned.cleanup().is_err());
    assert!(owned.child.stdout.is_none());
    assert!(owned.child.try_wait().unwrap().is_some());
    owned.job.fail_verification = false;
    assert!(owned.job.empty().unwrap());
    assert!(
        owned.cleanup().is_err(),
        "unverified cleanup remains unresolved"
    );

    let success = tempfile::tempdir().unwrap();
    let _stop_success = StopFixture::new(success.path());
    let mut owned = spawn_fixture("success", success.path(), &Operation::Status);
    wait_for_fixture(success.path(), &["ready"]);
    publish(success.path(), "observed", "observed");
    wait_for_exit(&mut owned);
    owned.job.fail_verification = true;
    let failure = finish_invocation(owned, Instant::now() + CLEANUP, read_ready).unwrap_err();
    assert_eq!(failure.code, "timeout");
    assert!(failure.message.contains("cleanup could not be verified"));
}

#[test]
fn cleanup_disposes_stdout_retained_on_child_without_a_reader() {
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    let mut command = fixture_command("hold", directory.path());
    command.stdout(Stdio::piped());
    let mut owned = OwnedInvocation::spawn(&mut command, &Operation::Status).unwrap();
    assert!(owned.child.stdout.is_some());
    owned.cleanup().unwrap();
    assert!(owned.child.stdout.is_none());
    assert!(owned.child.try_wait().unwrap().is_some());
}

#[test]
fn read_error_cleans_the_same_owned_tree_as_timeout() {
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    let owned = spawn_fixture("timeout", directory.path(), &Operation::Status);
    wait_for_fixture(directory.path(), &["ready"]);
    #[cfg(windows)]
    let helper = FixtureProcess::open(descendant(directory.path()));
    publish(directory.path(), "observed", "observed");
    let result = finish_invocation(owned, Instant::now() + Duration::from_secs(2), |_, _| {
        Err(io::Error::other("deterministic fixture IO failure"))
    });
    assert_eq!(result.unwrap_err().code, "cliFailed");
    #[cfg(not(windows))]
    assert_gone(descendant(directory.path()));
    #[cfg(windows)]
    helper.assert_stopped();
}

#[test]
fn native_execution_requires_a_canonical_absolute_file() {
    assert_eq!(
        run(Path::new("relative-orca.exe"), &Operation::Version)
            .unwrap_err()
            .code,
        "unavailable"
    );
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    assert_eq!(
        run(directory.path(), &Operation::Version).unwrap_err().code,
        "unavailable"
    );
    #[cfg(unix)]
    {
        let alias = directory.path().join("orca");
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), &alias).unwrap();
        assert_eq!(
            run(&alias, &Operation::Version).unwrap_err().code,
            "unavailable"
        );
    }
}

#[test]
fn desktop_status_probe_requires_real_available_status_and_preserves_cleanup_timeouts() {
    let payload = |running, reachable, window| {
        serde_json::to_vec(&serde_json::json!({
            "result": {"app": {"running": running, "desktopWindowStatus": window},
                       "runtime": {"reachable": reachable}}
        }))
        .unwrap()
    };
    let mut steps = std::collections::VecDeque::from([
        Err(error("cliFailed", "starting")),
        Ok(payload(false, false, "available")),
        Ok(payload(true, true, "initializing")),
        Ok(payload(true, true, "available")),
    ]);
    let result = await_desktop(Instant::now() + CLEANUP, |_| steps.pop_front().unwrap()).unwrap();
    assert_eq!(result, payload(true, true, "available"));
    assert!(steps.is_empty());
    for code in ["timeout", "invalidResponse", "unavailable"] {
        let failure =
            await_desktop(Instant::now() + CLEANUP, |_| Err(error(code, "preserve"))).unwrap_err();
        assert_eq!(failure, error(code, "preserve"));
    }
    assert_eq!(
        await_desktop(Instant::now(), |_| panic!("expired probe"))
            .unwrap_err()
            .code,
        "timeout"
    );
    assert_eq!(
        await_desktop(Instant::now() + CLEANUP, |_| Ok(payload(
            true, true, "blocked"
        )))
        .unwrap_err()
        .code,
        "desktopBlocked"
    );
}

#[test]
fn desktop_readiness_retries_share_one_positive_budget() {
    let budget = Duration::from_millis(250);
    let start = Instant::now();
    let mut previous = budget;
    let mut probes = 0;
    let failure = await_desktop(start + budget, |remaining| {
        assert!(!remaining.is_zero() && remaining <= previous);
        if probes > 0 {
            assert!(remaining < previous);
        }
        previous = remaining;
        probes += 1;
        Err(error("cliFailed", "inert fixture still initializing"))
    })
    .unwrap_err();
    assert_eq!(failure.code, "timeout");
    assert!(probes > 0);
    assert!(start.elapsed() >= budget);
    assert!(start.elapsed() < budget + CLEANUP);
}

#[test]
fn desktop_launch_requires_a_canonical_installation_paired_gui() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    fs::create_dir_all(root.join("resources/bin")).unwrap();
    let cli = root.join("resources/bin/orca.exe");
    fs::write(&cli, "fixture, never execute").unwrap();
    assert!(installed_gui(&cli).is_err());
    fs::write(root.join("Orca.exe"), "fixture, never execute").unwrap();
    assert_eq!(
        installed_gui(&cli).unwrap(),
        root.join("Orca.exe").canonicalize().unwrap()
    );
    fs::write(root.join("foreign.exe"), "fixture").unwrap();
    assert!(installed_gui(&root.join("foreign.exe")).is_err());
    #[cfg(unix)]
    {
        fs::remove_file(root.join("Orca.exe")).unwrap();
        let foreign = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(foreign.path(), root.join("Orca.exe")).unwrap();
        assert!(installed_gui(&cli).is_err());
    }
}

#[test]
fn production_windows_has_no_process_census_or_foreign_candidate_authority() {
    for source in [
        include_str!("workbench_windows.rs"),
        include_str!("workbench_process.rs"),
    ] {
        for forbidden in [
            "CreateToolhelp32Snapshot",
            "Process32First",
            "Process32Next",
            "EnumProcesses",
            "NtQuerySystemInformation",
            "NtQueryInformationProcess",
            "GetProcessTimes",
            "OpenProcess(",
            "OpenThread(",
            "GetWindowThreadProcessId",
            "NtResumeProcess",
            "JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK",
            "JOB_OBJECT_LIMIT_BREAKAWAY_OK",
            "AssignProcessToJobObject",
            "interpreter_ownership",
            "collect_candidates",
        ] {
            assert!(
                !source.contains(forbidden),
                "production ownership boundary contains {forbidden}"
            );
        }
    }
}

#[test]
fn operator_desktop_retains_os_tool_locations_without_cli_or_launch_overrides() {
    let cli = native_command(Path::new("fixture.exe"));
    let desktop = desktop_command(Path::new("fixture.exe"));
    assert_eq!(desktop.get_args().count(), 0);
    for key in [
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "ProgramFiles",
        "ProgramFiles(x86)",
    ] {
        assert!(!cli.get_envs().any(|(name, _)| name == key));
        if std::env::var_os(key).is_some() {
            assert!(desktop
                .get_envs()
                .any(|(name, value)| name == key && value.is_some()));
        }
    }
    for key in [
        "ORCA_OPEN_COMMAND",
        "ORCA_APP_EXECUTABLE",
        "ELECTRON_RUN_AS_NODE",
        "NODE_OPTIONS",
        "ORCA_USER_DATA_DIR",
    ] {
        assert!(!desktop.get_envs().any(|(name, _)| name == key));
    }
}
