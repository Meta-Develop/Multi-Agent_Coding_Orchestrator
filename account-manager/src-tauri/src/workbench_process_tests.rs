use super::*;
use std::{fs, io::Write, path::PathBuf};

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
        let mut child = fixture_command(child_mode, &directory)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        publish(&directory, "interpreter", &child.id().to_string());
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
#[cfg(windows)]
fn alive(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return false;
    }
    let mut code = 0;
    let running = unsafe { GetExitCodeProcess(handle, &mut code) != 0 && code == 259 };
    unsafe {
        CloseHandle(handle);
    }
    running
}
fn descendant(directory: &Path) -> u32 {
    fs::read_to_string(directory.join("descendant"))
        .expect("descendant ready")
        .parse()
        .unwrap()
}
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
        let result = invoke(
            fixture_command(mode, directory.path()),
            &Operation::Status,
            Duration::from_secs(2),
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
        assert_gone(descendant(directory.path()));
        assert!(
            external.0.try_wait().unwrap().is_none(),
            "unrelated process was targeted"
        );
    }
    drop(external);
}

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

#[test]
fn read_error_cleans_the_same_owned_tree_as_timeout() {
    let directory = tempfile::tempdir().unwrap();
    let _stop = StopFixture::new(directory.path());
    let result = invoke_with_reader(
        fixture_command("timeout", directory.path()),
        &Operation::Status,
        Duration::from_secs(2),
        |_, _| {
            if directory.path().join("ready").exists() {
                Err(io::Error::other("deterministic fixture IO failure"))
            } else {
                Ok(None)
            }
        },
    );
    assert_eq!(result.unwrap_err().code, "cliFailed");
    assert_gone(descendant(directory.path()));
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
