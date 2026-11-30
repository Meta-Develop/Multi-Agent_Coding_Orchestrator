use super::*;
use std::{fs, io::Write, path::PathBuf};

fn identity(pid: u32, sequence: u64) -> ProcessIdentity {
    ProcessIdentity { pid, sequence }
}

fn interpreter(pid: u32, parent_pid: u32, sequence: u64) -> InterpreterIdentity {
    InterpreterIdentity {
        process: identity(pid, sequence),
        parent_pid,
    }
}

#[test]
fn process_sequence_query_requires_complete_success_without_fallback() {
    assert_eq!(
        process_sequence_identity(40, 0, 8, 200).unwrap(),
        identity(40, 200)
    );
    for (pid, status, returned, sequence) in [
        (0, 0, 8, 200),
        (40, -1, 8, 200), // unsupported class / denied / other NT failure
        (40, 1, 8, 200),  // unexpected informational status
        (40, 0, 0, 200),
        (40, 0, 4, 200),
        (40, 0, 16, 200),
        (40, 0, 8, 0),
    ] {
        assert!(process_sequence_identity(pid, status, returned, sequence).is_err());
    }
}

#[test]
fn interpreter_ownership_uses_kernel_order_across_wall_clock_rollback() {
    let launcher = identity(40, 200);
    // An older orphan can have a LATER UTC creation time after clock rollback.
    // A true new child can have an EARLIER (or equal) UTC creation time.
    // These wall-clock samples are deliberately excluded from authority.
    for (launcher_utc, candidate_utc, sequence, expected) in [
        (100, 300, 100, InterpreterOwnership::Unrelated),
        (300, 100, 201, InterpreterOwnership::Owned),
        (300, 300, 201, InterpreterOwnership::Owned),
        (100, 300, 200, InterpreterOwnership::Unresolved),
        (300, 100, 0, InterpreterOwnership::Unresolved),
    ] {
        assert_eq!(
            interpreter_ownership(
                launcher,
                Some(launcher),
                41,
                Some(interpreter(41, 40, sequence))
            ),
            expected,
            "UTC launcher={launcher_utc}, candidate={candidate_utc}, sequence={sequence}"
        );
    }
}

#[test]
fn interpreter_ownership_rejects_reusable_pids_and_handle_mismatches() {
    let launcher = identity(40, 200);
    let child = interpreter(41, 40, 300);
    for (launcher_handle, pid, candidate) in [
        (Some(identity(40, 100)), 41, Some(child)),
        (Some(identity(39, 200)), 41, Some(child)),
        (Some(launcher), 42, Some(child)),
        (Some(launcher), 40, Some(interpreter(40, 40, 300))),
        (None, 41, Some(child)),
        (Some(launcher), 41, None),
        (Some(launcher), 0, Some(interpreter(0, 40, 300))),
        (Some(launcher), 41, Some(interpreter(41, 40, 0))),
        (Some(launcher), 41, Some(interpreter(41, 39, 200))),
    ] {
        assert_eq!(
            interpreter_ownership(launcher, launcher_handle, pid, candidate),
            InterpreterOwnership::Unresolved,
        );
    }
    assert_eq!(
        interpreter_ownership(launcher, Some(launcher), 41, Some(interpreter(41, 39, 300))),
        InterpreterOwnership::Unrelated,
    );
}

#[test]
fn interpreter_ownership_fails_closed_when_launcher_identity_is_unavailable() {
    let child = interpreter(41, 40, 300);
    for unknown in [identity(40, 0), identity(0, 200)] {
        assert_eq!(
            interpreter_ownership(unknown, Some(unknown), 41, Some(child)),
            InterpreterOwnership::Unresolved,
        );
    }
}

fn fixture_command(mode: &str, directory: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap().canonicalize().unwrap());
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

fn publish(directory: &Path, name: &str, value: &str) {
    let pending = directory.join(format!("{name}.pending"));
    fs::write(&pending, value).unwrap();
    fs::rename(pending, directory.join(name)).unwrap();
}
fn fixture_pause(directory: &Path) {
    while directory.exists() && !directory.join("stop").exists() {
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
        // For Windows cleanup regressions the interpreter deliberately stays
        // alive even after a successful or failed launcher exit.
        let owned_mode = child_mode.strip_prefix("owned-");
        let mut child = fixture_command(
            if owned_mode.is_some() {
                "gui-timeout"
            } else {
                child_mode
            },
            &directory,
        )
        .stdin(Stdio::null())
        .stdout(if owned_mode.is_some() && owned_mode != Some("inherited") {
            Stdio::null()
        } else {
            Stdio::inherit()
        })
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
        publish(&directory, "interpreter", &child.id().to_string());
        if let Some(outcome) = owned_mode {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !directory.join("ready").exists() {
                assert!(Instant::now() < deadline, "interpreter readiness deadline");
                thread::sleep(POLL);
            }
            // Our parent test opens and retains the fixture handles before
            // allowing this launcher to exit. No PID-only liveness assertions.
            while !directory.join("observed").exists() {
                assert!(Instant::now() < deadline, "fixture handle capture deadline");
                thread::sleep(POLL);
            }
            match outcome {
                "success" | "inherited" => std::process::exit(0),
                "failed" => std::process::exit(7),
                "timeout" | "read-error" => {}
                _ => panic!("unknown owned fixture mode"),
            }
        }
        let status = child.wait().unwrap();
        std::process::exit(status.code().unwrap_or(1));
    }
    if mode == "unrelated" {
        // The runner's deadline, not a fixture lifetime, determines completion.
        loop {
            thread::park();
        }
    }
    if mode == "hold" {
        publish(&directory, "descendant", &std::process::id().to_string());
        fixture_pause(&directory);
        return;
    }
    let mut descendant = fixture_command("hold", &directory);
    descendant.stdin(Stdio::null()).stderr(Stdio::null());
    if mode.starts_with("gui") {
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
    let ready = Instant::now() + Duration::from_secs(5);
    while !directory.join("descendant").exists() {
        assert!(Instant::now() < ready, "fixture readiness deadline");
        thread::sleep(POLL);
    }
    publish(&directory, "ready", "ready");
    #[cfg(windows)]
    if !mode.starts_with("gui") {
        // Keep the fixture alive until its test retains a native handle.
        // Assertions after cleanup must not reopen a reusable fixture PID.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !directory.join("observed").exists() {
            assert!(Instant::now() < deadline, "fixture handle capture deadline");
            thread::sleep(POLL);
        }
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
    fixture_pause(&directory);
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

struct Sentinel(Child);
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
    for (mode, expected) in [
        ("timeout", Some("timeout")),
        ("inherited", Some("timeout")),
        ("overflow", Some("invalidResponse")),
        ("failed", Some("cliFailed")),
        ("success", None),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let _stop = StopFixture::new(directory.path());
        let start = Instant::now();
        #[cfg(not(windows))]
        let result = invoke(
            fixture_command(mode, directory.path()),
            &Operation::Status,
            Duration::from_secs(2),
        );
        #[cfg(windows)]
        let mut helper = None;
        #[cfg(windows)]
        let result = invoke_with_reader(
            fixture_command(mode, directory.path()),
            &Operation::Status,
            Duration::from_secs(2),
            |stdout, buffer| {
                if helper.is_none() && directory.path().join("ready").exists() {
                    helper = Some(FixtureProcess::open(descendant(directory.path())));
                    publish(directory.path(), "observed", "observed");
                }
                read_ready(stdout, buffer)
            },
        );
        assert!(
            directory.path().join("ready").exists(),
            "fixture must spawn before deadline: {mode}"
        );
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
        helper
            .expect("fixture handle captured before exit")
            .assert_stopped();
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
        let result = invoke(
            fixture_command(mode, directory.path()),
            &Operation::OpenOrca,
            Duration::from_secs(2),
        );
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
fn owned_open_fixture(mode: &str, directory: &Path) -> OwnedInvocation {
    let mut command = fixture_command(mode, directory);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut owned = OwnedInvocation::spawn(&mut command, &Operation::OpenOrca).unwrap();
    let directory = directory.to_path_buf();
    owned.job.candidate_source = Some(Box::new(move || {
        let pid = fs::read_to_string(directory.join("interpreter"))?
            .parse()
            .map_err(io::Error::other)?;
        // Supply the GUI as well: its native parent identity must reject it.
        let gui = fs::read_to_string(directory.join("descendant"))?
            .parse()
            .map_err(io::Error::other)?;
        Ok(vec![pid, gui])
    }));
    owned
}

#[cfg(windows)]
struct FixtureProcess(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl FixtureProcess {
    fn open(pid: u32) -> Self {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE,
        };
        // Only fixture-published PIDs. Retain the handle before the launcher
        // proceeds; future assertions never reopen a potentially reused PID.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, 0, pid) };
        assert!(
            !raw.is_null(),
            "open fixture handle: {}",
            io::Error::last_os_error()
        );
        Self(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw.cast()) })
    }

    fn identity(&self) -> ProcessIdentity {
        use std::os::windows::io::AsRawHandle;
        windows::process_identity(self.0.as_raw_handle().cast()).unwrap()
    }

    fn interpreter(&self) -> InterpreterIdentity {
        use std::os::windows::io::AsRawHandle;
        windows::interpreter_identity(self.0.as_raw_handle().cast()).unwrap()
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
fn windows_open_cleans_owned_interpreter_and_preserves_detached_gui() {
    use std::os::windows::io::AsRawHandle;
    for (mode, expected) in [
        ("launcher-owned-success", None),
        ("launcher-owned-inherited", Some("timeout")),
        ("launcher-owned-timeout", Some("timeout")),
        ("launcher-owned-failed", Some("cliFailed")),
        ("launcher-owned-read-error", Some("cliFailed")),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let stop = StopFixture::new(directory.path());
        let owned = owned_open_fixture(mode, directory.path());
        let launcher = windows::process_identity(owned.child.as_raw_handle().cast()).unwrap();
        let mut handles = None;
        let start = Instant::now();
        let result = finish_invocation(owned, start + Duration::from_secs(3), |stdout, buffer| {
            if handles.is_none()
                && directory.path().join("ready").exists()
                && directory.path().join("interpreter").exists()
            {
                let interpreter = fs::read_to_string(directory.path().join("interpreter"))
                    .unwrap()
                    .parse()
                    .unwrap();
                let helper = FixtureProcess::open(interpreter);
                let gui = FixtureProcess::open(descendant(directory.path()));
                assert!(helper.running() && gui.running());
                // Qualify native sequence ordering and parent evidence against
                // independent fixture IPC while all exact handles are live.
                let helper_identity = helper.interpreter();
                assert_eq!(helper_identity.parent_pid, launcher.pid);
                assert!(helper_identity.process.sequence > launcher.sequence);
                assert_eq!(gui.interpreter().parent_pid, helper_identity.process.pid);
                assert!(gui.identity().sequence > helper_identity.process.sequence);
                handles = Some((helper, gui, helper_identity.process));
                publish(directory.path(), "observed", "observed");
            }
            if handles.is_some() && mode.ends_with("read-error") {
                Err(io::Error::other("fixture read failure"))
            } else {
                read_ready(stdout, buffer)
            }
        });
        assert_eq!(
            result.as_ref().err().map(|failure| failure.code),
            expected,
            "{mode}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(7),
            "bounded Open: {mode}"
        );
        let (helper, gui, helper_identity) =
            handles.expect("fixture handles captured before launcher exit");
        helper.assert_stopped();
        assert_eq!(helper.identity(), helper_identity, "identity survives exit");
        assert!(gui.running(), "detached GUI surrogate must survive: {mode}");
        drop(stop); // Only private fixture IPC releases the GUI.
        gui.assert_stopped();
    }
}

#[cfg(windows)]
#[test]
fn windows_open_never_adopts_candidates_with_unproven_sequence_evidence() {
    use std::os::windows::io::AsRawHandle;
    for fault in [
        "missing",
        "equal",
        "wrong-handle",
        "older-orphan",
        "after-adoption",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let stop = StopFixture::new(directory.path());
        let mut owned = owned_open_fixture("launcher-owned-success", directory.path());
        let launcher = windows::process_identity(owned.child.as_raw_handle().cast()).unwrap();
        // Only private fixture handles are queried. Inject data faults after a
        // native query to exercise the actual adoption/termination boundary.
        owned.job.candidate_identity = Some(Box::new(move |handle| {
            let mut candidate = windows::interpreter_identity(handle)?;
            if fault == "after-adoption" && candidate.parent_pid != launcher.pid {
                return Err(io::Error::other("later candidate query unavailable"));
            }
            if candidate.parent_pid == launcher.pid {
                match fault {
                    "missing" => return Err(io::Error::other("sequence query unavailable")),
                    "equal" => candidate.process.sequence = launcher.sequence,
                    "wrong-handle" => candidate.process.pid = launcher.pid,
                    "older-orphan" => candidate.process.sequence = launcher.sequence - 1,
                    "after-adoption" => {}
                    _ => unreachable!(),
                }
            }
            Ok(candidate)
        }));
        let mut handles = None;
        let start = Instant::now();
        let result = finish_invocation(owned, start + Duration::from_secs(3), |stdout, buffer| {
            if handles.is_none()
                && directory.path().join("ready").exists()
                && directory.path().join("interpreter").exists()
            {
                let pid = fs::read_to_string(directory.path().join("interpreter"))
                    .unwrap()
                    .parse()
                    .unwrap();
                handles = Some((
                    FixtureProcess::open(pid),
                    FixtureProcess::open(descendant(directory.path())),
                ));
                publish(directory.path(), "observed", "observed");
            }
            read_ready(stdout, buffer)
        });
        if fault == "older-orphan" {
            assert!(result.is_ok(), "proven older process is unrelated");
        } else {
            let failure = result.unwrap_err();
            assert_eq!(failure.code, "timeout");
            assert!(failure.message.contains("cleanup could not be verified"));
        }
        assert!(start.elapsed() < Duration::from_secs(7));
        let (helper, gui) = handles.expect("fixture handles captured before launcher exit");
        if fault == "after-adoption" {
            helper.assert_stopped();
        } else {
            assert!(
                helper.running(),
                "unproven interpreter was targeted: {fault}"
            );
        }
        assert!(gui.running(), "GUI was targeted: {fault}");
        drop(stop);
        helper.assert_stopped();
        gui.assert_stopped();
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
fn windows_unresolved_cleanup_keeps_failure_without_repeating_discovery() {
    use std::{cell::Cell, rc::Rc};
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    let mut command = fixture_command("hold", directory.path());
    command.stdout(Stdio::piped());
    let mut owned = OwnedInvocation::spawn(&mut command, &Operation::OpenOrca).unwrap();
    let discoveries = Rc::new(Cell::new(0));
    let observed = Rc::clone(&discoveries);
    owned.job.candidate_source = Some(Box::new(move || {
        observed.set(observed.get() + 1);
        Err(io::Error::other("controlled fixture discovery failure"))
    }));
    assert!(owned.cleanup().is_err());
    assert!(owned.child.stdout.is_none());
    assert!(owned.child.try_wait().unwrap().is_some());
    assert!(owned.job.empty().unwrap());
    assert!(owned.cleanup().is_err(), "disposal is not verified cleanup");
    drop(owned);
    assert_eq!(discoveries.get(), 1, "no Drop or caller discovery retry");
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
    #[cfg(windows)]
    let mut helper = None;
    let result = invoke_with_reader(
        fixture_command("timeout", directory.path()),
        &Operation::Status,
        Duration::from_secs(2),
        |_, _| {
            if directory.path().join("ready").exists() {
                #[cfg(windows)]
                {
                    helper = Some(FixtureProcess::open(descendant(directory.path())));
                    publish(directory.path(), "observed", "observed");
                }
                Err(io::Error::other("deterministic fixture IO failure"))
            } else {
                Ok(None)
            }
        },
    );
    assert_eq!(result.unwrap_err().code, "cliFailed");
    #[cfg(not(windows))]
    assert_gone(descendant(directory.path()));
    #[cfg(windows)]
    helper
        .expect("fixture handle captured before exit")
        .assert_stopped();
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
