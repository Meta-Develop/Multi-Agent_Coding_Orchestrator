use super::*;
use std::{fs, io::Write, path::PathBuf};

const FIXTURE_STARTUP: Duration = Duration::from_secs(15);

fn fixture_command(mode: &str, directory: &Path) -> Command {
    let mut command = native_command(&std::env::current_exe().unwrap().canonicalize().unwrap());
    command
        .args([
            "--exact",
            "workbench::process::tests::native_fixture",
            "--nocapture",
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
        // The runner's deadline, not a fixture lifetime, determines completion.
        loop {
            thread::park();
        }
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
    } else if mode == "success" {
        descendant.stdout(Stdio::null());
    } else {
        descendant.stdout(Stdio::inherit());
    }
    let _child = descendant.spawn().unwrap();
    wait_for_fixture(&directory, &["descendant"]);
    publish(&directory, "ready", "ready");
    #[cfg(windows)]
    if !mode.starts_with("gui") && mode != "desktop-start" {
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
    if matches!(mode.as_str(), "inherited" | "success" | "gui-success") {
        return;
    }
    fixture_pause(&directory, false);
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

struct Sentinel(std::process::Child);
impl Drop for Sentinel {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let deadline = Instant::now() + CLEANUP;
        while matches!(self.0.try_wait(), Ok(None)) && Instant::now() < deadline {
            thread::sleep(POLL);
        }
    }
}

#[test]
fn timeout_inherited_pipe_overflow_failure_and_success_clean_owned_descendants() {
    // An independent invocation remains alive throughout every cleanup.
    let unrelated = tempfile::tempdir().unwrap();
    let mut external = Sentinel(
        fixture_command("unrelated", unrelated.path())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for_fixture(unrelated.path(), &["sentinel-ready"]);
    for (mode, expected) in [
        ("timeout", Some("timeout")),
        ("inherited", Some("timeout")),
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
        #[cfg(windows)]
        publish(directory.path(), "observed", "observed");
        if mode == "inherited" {
            // Prove the direct child has exited while its descendant still
            // holds stdout, before deterministically expiring the IO deadline.
            let deadline = Instant::now() + FIXTURE_STARTUP;
            while owned.exited().unwrap().is_none() {
                assert!(Instant::now() < deadline, "fixture parent exit deadline");
                thread::sleep(POLL);
            }
        }
        let start = Instant::now();
        let budget = if expected == Some("timeout") {
            Duration::ZERO
        } else {
            Duration::from_secs(2)
        };
        let result = finish_invocation(owned, start + budget, read_ready);
        assert_eq!(
            result.as_ref().err().map(|failure| failure.code),
            expected,
            "{mode}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "bounded invocation: {mode}"
        );
        #[cfg(not(windows))]
        assert_gone(descendant(directory.path()));
        #[cfg(windows)]
        helper.assert_stopped();
        assert!(
            external.0.try_wait().unwrap().is_none(),
            "unrelated process was targeted"
        );
    }
    drop(external);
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
        let owned = spawn_fixture(mode, directory.path(), &Operation::OpenOrca);
        wait_for_fixture(directory.path(), &["ready"]);
        let budget = if expected == Some("timeout") {
            Duration::ZERO
        } else {
            Duration::from_secs(2)
        };
        let result = finish_invocation(owned, Instant::now() + budget, read_ready);
        assert_eq!(result.as_ref().err().map(|failure| failure.code), expected);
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
        let helper = FixtureProcess::open(descendant(directory.path()));
        publish(directory.path(), "observed", "observed");
        if mode == "inherited" {
            wait_for_exit(&mut owned);
        }
        let start = Instant::now();
        let budget = if expected == Some("timeout") {
            Duration::ZERO
        } else {
            CLEANUP
        };
        let result = finish_invocation(owned, start + budget, |stdout, buffer| {
            if mode == "read-error" {
                Err(io::Error::other("fixture read failure"))
            } else {
                read_ready(stdout, buffer)
            }
        });
        assert_eq!(result.as_ref().err().map(|e| e.code), expected, "{mode}");
        assert!(start.elapsed() < Duration::from_secs(6), "{mode}");
        helper.assert_stopped();
        assert!(
            gui.running() && desktop_child.running(),
            "desktop survived {mode}"
        );
        // Continued activity after cleanup, beyond a process-liveness claim.
        publish(desktop.path(), "ping", mode);
        let deadline = Instant::now() + FIXTURE_STARTUP;
        while fs::read_to_string(desktop.path().join("pong"))
            .ok()
            .as_deref()
            != Some(mode)
        {
            assert!(Instant::now() < deadline, "desktop responsiveness: {mode}");
            thread::sleep(POLL);
        }
    }
    drop(stop);
    gui.assert_stopped();
    desktop_child.assert_stopped();
}

#[cfg(windows)]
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
        let result = finish_invocation(owned, Instant::now(), read_ready);
        assert_eq!(result.unwrap_err().code, "timeout");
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
    #[cfg(windows)]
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
