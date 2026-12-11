#![cfg(target_os = "linux")]

use multi_agent_runtime_system::active_session_gate::{ActiveSessionGateConfig, DetectorConfig};
use multi_agent_runtime_system::process_runner::{
    run_process, ContainmentBackend, ContainmentPolicy, EnvironmentMode, ProcessRunError,
    ProcessSpec, ProcessTreeEvidence, SideEffectConfinementEvidence, SideEffectConfinementProfile,
    SideEffectConfinementProfileKind, StdinMode, StrictOfflineWorkspaceProfile,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const FIXTURE_TEST: &str = "active_session_gate_fixture_process";
const MODE: &str = "MARS_TEST_ACTIVE_SESSION_MODE";
const PARENT: &str = "MARS_TEST_ACTIVE_SESSION_PARENT";
const GROUP_HOOK: &str = "MARS_TEST_ACTIVE_SESSION_GROUP_HOOK";
const RUN_BUDGET: Duration = Duration::from_secs(8);
const WAIT_LIMIT: Duration = Duration::from_secs(15);
const CLEANUP_LIMIT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_millis(25);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

// Each hook has its own observation log but reads the same atomically replaced state file.
// The match and unreadable-process diagnostic are synthetic and refer to no real process.
const HOOK: &str = r#"#!/bin/sh
IFS= read -r state < "${0%/*}/state" || exit 71
printf '%s\n' "$state" >> "$0.observations" || exit 72
case "$state" in
  idle) printf '%s\n' '{"schema_version":1,"state":"idle","matches":[],"errors":[],"process_count":1,"permitted":true}'; exit 0 ;;
  active) printf '%s\n' '{"schema_version":1,"state":"active","matches":[{"pid":4242,"name":"synthetic-protected-session","reason":"fixture"}],"errors":[],"process_count":1,"permitted":false}'; exit 10 ;;
  detection-error) printf '%s\n' '{"schema_version":1,"state":"detection-error","matches":[],"errors":[{"pid":4242,"reason":"process-metadata-unreadable"}],"process_count":1,"permitted":false}'; exit 20 ;;
  *) exit 73 ;;
esac
"#;

#[derive(Clone, Copy)]
enum FixtureBackend {
    StrictCgroup,
    TrustedGroup { expect_refusal: bool },
}

#[test]
fn active_session_gate_holds_in_flight_tree_and_defers_new_launch() {
    if multi_agent_runtime_system::containment_probe::skip_if_unavailable(
        "active_session_gate_holds_in_flight_tree_and_defers_new_launch",
    )
    .unwrap()
    {
        return;
    }
    exercise_cgroup_hold();
}

#[cfg(all(
    target_endian = "little",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn active_session_gate_refuses_unverifiable_group_hold_and_defers_admission() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let first_dir = root.join("first");
    let deferred_dir = root.join("deferred");
    let first_hook = root.join("first-hook");
    let deferred_hook = root.join("deferred-hook");

    set_state(root, "idle");
    let mut first = FixtureRunner::start(
        &first_dir,
        &first_hook,
        FixtureBackend::TrustedGroup {
            expect_refusal: true,
        },
    );
    let running = capture_running_workers(&mut first, &first_dir);

    set_state(root, "active");
    let mut deferred = FixtureRunner::start(
        &deferred_dir,
        &deferred_hook,
        FixtureBackend::TrustedGroup {
            expect_refusal: false,
        },
    );
    let cleanup_deadline = Instant::now() + CLEANUP_LIMIT;
    first.wait_success_until(cleanup_deadline);
    wait_until_deadline(
        "trusted group's fixture workers to exit",
        cleanup_deadline,
        || running.iter().all(FixtureProcess::exited),
    );
    // An exact receipt list also excludes workers_paused and workers_resumed.
    assert_events(&first_dir, &[("active_session_detected", 1, 0)]);
    wait_until("programmatic group hook holds admission", || {
        deferred.assert_running();
        fs::read_to_string(deferred_hook.with_extension("observations"))
            .is_ok_and(|log| log.lines().filter(|&state| state == "active").count() >= 2)
            && has_event(&deferred_dir, "spawn_held")
    });
    assert!(!deferred_dir.join("worker-started").try_exists().unwrap());

    set_state(root, "idle");
    wait_until("programmatic group hook admits work after clear", || {
        deferred.assert_running();
        progress(&deferred_dir).iter().all(|count| *count >= 2)
    });
    fs::write(deferred_dir.join("finish"), b"").unwrap();
    deferred.wait_success();
    assert_events(
        &deferred_dir,
        &[
            ("active_session_detected", 1, 0),
            ("spawn_held", 1, 0),
            ("active_session_cleared", 0, 0),
        ],
    );
}

fn exercise_cgroup_hold() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let first_dir = root.join("first");
    let deferred_dir = root.join("deferred");
    let first_hook = root.join("first-hook");
    let deferred_hook = root.join("deferred-hook");

    set_state(root, "idle");
    let mut first = FixtureRunner::start(&first_dir, &first_hook, FixtureBackend::StrictCgroup);
    wait_until("running leader and descendant", || {
        first.assert_running();
        progress(&first_dir).iter().all(|count| *count >= 2)
    });

    set_state(root, "active");
    let mut deferred =
        FixtureRunner::start(&deferred_dir, &deferred_hook, FixtureBackend::StrictCgroup);
    wait_until("verified freeze and deferred admission", || {
        first.assert_running();
        deferred.assert_running();
        has_event(&first_dir, "workers_paused") && has_event(&deferred_dir, "spawn_held")
    });

    // Even after the normal run budget would have expired, both processes must still be frozen.
    let stopped_progress = progress(&first_dir);
    thread::sleep(RUN_BUDGET + TICK);
    first.assert_running();
    deferred.assert_running();
    assert_eq!(progress(&first_dir), stopped_progress, "paused tree ran");
    assert!(
        !deferred_dir.join("worker-started").try_exists().unwrap(),
        "deferred worker started"
    );

    set_state(root, "detection-error");
    wait_until(
        "zero-match detection-error resumes work and admits the deferred launch",
        || {
            first.assert_running();
            deferred.assert_running();
            let [leader, descendant] = progress(&first_dir);
            leader > stopped_progress[0]
                && descendant > stopped_progress[1]
                && progress(&deferred_dir).iter().all(|count| *count != 0)
        },
    );

    set_state(root, "idle");
    wait_until("both hooks verify idle again", || {
        latest_observation(&first_hook, "idle") && latest_observation(&deferred_hook, "idle")
    });
    fs::write(first_dir.join("finish"), b"").unwrap();
    fs::write(deferred_dir.join("finish"), b"").unwrap();
    first.wait_success();
    deferred.wait_success();
    assert_events(
        &first_dir,
        &[
            ("active_session_detected", 1, 0),
            ("workers_paused", 1, 1),
            ("active_session_cleared", 0, 0),
            ("workers_resumed", 0, 1),
        ],
    );
    assert_events(
        &deferred_dir,
        &[
            ("active_session_detected", 1, 0),
            ("spawn_held", 1, 0),
            ("active_session_cleared", 0, 0),
        ],
    );
}

#[test]
fn active_session_gate_owner_death_collects_frozen_cgroup() {
    if multi_agent_runtime_system::containment_probe::skip_if_unavailable(
        "active_session_gate_owner_death_collects_frozen_cgroup",
    )
    .unwrap()
    {
        return;
    }
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let worker_dir = root.join("worker");
    let outside_dir = root.join("outside");
    fs::create_dir(&outside_dir).unwrap();
    let mut outside = FixtureRunner::spawn(&outside_dir, fixture_command("descendant"));

    set_state(root, "idle");
    let mut runner = FixtureRunner::start(
        &worker_dir,
        &root.join("hook"),
        FixtureBackend::StrictCgroup,
    );
    let workers = capture_running_workers(&mut runner, &worker_dir);
    wait_until("outside fixture process makes progress", || {
        outside.assert_running();
        progress(&outside_dir)[1] >= 2
    });

    set_state(root, "active");
    wait_until("strict fixture confirms freeze", || {
        runner.assert_running();
        has_event(&worker_dir, "workers_paused")
    });
    let frozen_progress = progress(&worker_dir);
    let outside_progress = progress(&outside_dir)[1];
    wait_until("outside fixture runs while the cgroup is frozen", || {
        outside.assert_running();
        progress(&outside_dir)[1] > outside_progress
    });
    assert_eq!(progress(&worker_dir), frozen_progress);
    assert!(workers.iter().all(|worker| !worker.exited()));
    let outside_progress = progress(&outside_dir)[1];
    let cleanup_deadline = Instant::now() + CLEANUP_LIMIT;
    runner.child.kill().unwrap();
    wait_until_deadline(
        "fixture owner to be reaped after SIGKILL",
        cleanup_deadline,
        || {
            runner.child.try_wait().unwrap().is_some_and(|status| {
                assert_eq!(
                    status.signal(),
                    Some(libc::SIGKILL),
                    "{}",
                    runner.diagnostics()
                );
                true
            })
        },
    );
    wait_until_deadline(
        "frozen fixture workers to be reaped",
        cleanup_deadline,
        || workers.iter().all(FixtureProcess::reaped),
    );
    wait_until_deadline("outside fixture to continue", cleanup_deadline, || {
        outside.assert_running();
        progress(&outside_dir)[1] > outside_progress
    });
    assert_events(
        &worker_dir,
        &[("active_session_detected", 1, 0), ("workers_paused", 1, 1)],
    );
    fs::write(outside_dir.join("finish"), b"").unwrap();
    outside.wait_success();
}

#[test]
fn active_session_gate_fixture_process() {
    let Some(mode) = std::env::var_os(MODE) else {
        return;
    };
    match mode.to_str().unwrap() {
        "cgroup-runner" => run_fixture_worker(FixtureBackend::StrictCgroup),
        "group-runner" => run_fixture_worker(FixtureBackend::TrustedGroup {
            expect_refusal: false,
        }),
        "group-refusal-runner" => run_fixture_worker(FixtureBackend::TrustedGroup {
            expect_refusal: true,
        }),
        "leader" => {
            let mut command = fixture_command("descendant");
            if std::env::var_os(PARENT).is_some() {
                bind_to_fixture_parent();
                command.env(PARENT, process::id().to_string());
            }
            fs::write("worker-started", b"").unwrap();
            let mut descendant = command.spawn().unwrap();
            write_progress("leader-progress");
            assert!(descendant.wait().unwrap().success());
        }
        "descendant" => {
            if std::env::var_os(PARENT).is_some() {
                bind_to_fixture_parent();
            }
            write_progress("descendant-progress");
        }
        _ => panic!("unexpected fixture mode"),
    }
}

fn run_fixture_worker(backend: FixtureBackend) {
    bind_to_fixture_parent();
    let run_dir = std::env::current_dir().unwrap();
    let binary = std::env::current_exe().unwrap();
    let mut environment = BTreeMap::from([(MODE.to_owned(), "leader".to_owned())]);
    let spec = ProcessSpec::direct(
        "active-session fixture worker",
        &binary,
        fixture_args(),
        &run_dir,
        4096,
    )
    .with_active_session_gate_run_dir(&run_dir)
    .with_stdin(StdinMode::Null)
    .with_timeout(Some(RUN_BUDGET));
    let spec = match backend {
        FixtureBackend::StrictCgroup => {
            let profile = StrictOfflineWorkspaceProfile::read_write(&run_dir)
                .with_visible_read_only_file(&binary);
            spec.with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
                profile,
            ))
        }
        FixtureBackend::TrustedGroup { .. } => {
            environment.insert(PARENT.to_owned(), process::id().to_string());
            let mut config = ActiveSessionGateConfig::new(DetectorConfig::Hook {
                argv: vec!["/bin/sh".into(), std::env::var_os(GROUP_HOOK).unwrap()],
            });
            config.poll_interval = POLL_INTERVAL;
            spec.with_containment(ContainmentPolicy::TrustedBestEffort)
                .with_active_session_gate_config(config)
        }
    };
    let result = run_process(spec.with_environment(EnvironmentMode::ClearAndSet(environment)));
    if let FixtureBackend::TrustedGroup {
        expect_refusal: true,
    } = backend
    {
        let error = result.expect_err("trusted group must refuse a tree-wide hold");
        let ProcessRunError::Wait {
            source, evidence, ..
        } = error
        else {
            panic!("expected a wait error from the refused transition, got {error:?}");
        };
        assert_eq!(
            source.to_string(),
            "active-session control lost verified containment or suspension"
        );
        assert!(evidence.process_error.is_none(), "{evidence:?}");
        assert_trusted_group_evidence(evidence.process_tree, evidence.side_effects);
        return;
    }
    let output = result.expect("fixture runner succeeds");
    assert!(!output.timed_out, "{output:?}");
    assert!(output.process_error.is_none(), "{output:?}");
    assert!(
        output.status.is_some_and(|status| status.success()),
        "{output:?}"
    );
    match backend {
        FixtureBackend::StrictCgroup => {
            assert_eq!(
                output.process_tree,
                ProcessTreeEvidence::VerifiedEmpty(ContainmentBackend::SystemdUserService)
            );
            assert!(output.safety_evidence_verified(), "{output:?}");
        }
        FixtureBackend::TrustedGroup { .. } => {
            assert_trusted_group_evidence(output.process_tree, output.side_effects);
        }
    }
}

fn assert_trusted_group_evidence(
    process_tree: ProcessTreeEvidence,
    side_effects: SideEffectConfinementEvidence,
) {
    assert_eq!(
        process_tree,
        ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::UnixProcessGroup)
    );
    assert_eq!(
        side_effects,
        SideEffectConfinementEvidence::TrustedBestEffort(
            SideEffectConfinementProfileKind::TrustedCompatibility
        )
    );
}

fn bind_to_fixture_parent() {
    let parent: libc::pid_t = std::env::var(PARENT).unwrap().parse().unwrap();
    // SAFETY: This changes only the calling fixture process. Checking getppid after arming it
    // closes the startup race and prevents a stranded child if its owning fixture has exited.
    let armed = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
    assert_eq!(armed, 0, "{}", io::Error::last_os_error());
    // SAFETY: getppid takes no arguments and refers only to the caller's parent.
    assert_eq!(unsafe { libc::getppid() }, parent, "fixture parent exited");
}

fn write_progress(name: &str) {
    let pid = process::id();
    fs::write(
        format!("{name}.identity"),
        format!("{pid} {}", fixture_start_ticks(pid).unwrap()),
    )
    .unwrap();
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(name)
        .unwrap();
    let started = Instant::now();
    while !Path::new("finish").exists() {
        assert!(
            started.elapsed() < WAIT_LIMIT * 4,
            "fixture was never released"
        );
        file.write_all(b".").unwrap();
        thread::sleep(TICK);
    }
}

fn fixture_args() -> [OsString; 3] {
    ["--exact".into(), FIXTURE_TEST.into(), "--nocapture".into()]
}

fn fixture_command(mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(fixture_args())
        .env_clear()
        .env(MODE, mode)
        .stdin(Stdio::null());
    command
}

struct FixtureRunner {
    child: Child,
    output: PathBuf,
}

impl FixtureRunner {
    fn start(directory: &Path, hook: &Path, backend: FixtureBackend) -> Self {
        fs::create_dir(directory).unwrap();
        fs::write(hook, HOOK).unwrap();
        let command = match backend {
            FixtureBackend::StrictCgroup => {
                let mut command = fixture_command("cgroup-runner");
                let hook_command = serde_json::to_string(&("/bin/sh", hook)).unwrap();
                command
                    .env("MARS_ACTIVE_SESSION_CHECK_CMD", hook_command)
                    .env("MARS_ACTIVE_SESSION_POLL_MS", "50");
                command
            }
            FixtureBackend::TrustedGroup { expect_refusal } => {
                let mut command = fixture_command(if expect_refusal {
                    "group-refusal-runner"
                } else {
                    "group-runner"
                });
                command.env(GROUP_HOOK, hook);
                command
            }
        };
        Self::spawn(directory, command)
    }

    fn spawn(directory: &Path, mut command: Command) -> Self {
        let output = directory.join("runner-output");
        let log = File::create(&output).unwrap();
        let child = command
            .process_group(0)
            .current_dir(directory)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env(PARENT, process::id().to_string())
            .stderr(log.try_clone().unwrap())
            .stdout(log)
            .spawn()
            .unwrap();
        Self { child, output }
    }

    fn assert_running(&mut self) {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "{}",
            self.diagnostics()
        );
    }

    fn wait_success(&mut self) {
        self.wait_success_until(Instant::now() + WAIT_LIMIT);
    }

    fn wait_success_until(&mut self, deadline: Instant) {
        wait_until_deadline("runner cleanup", deadline, || {
            match self.child.try_wait().unwrap() {
                Some(status) => {
                    assert!(status.success(), "{}", self.diagnostics());
                    true
                }
                None => false,
            }
        });
    }

    fn diagnostics(&self) -> String {
        fs::read_to_string(&self.output).unwrap_or_default()
    }
}

impl Drop for FixtureRunner {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            // Only kill the exact fixture runner. The cgroup guardian owns strict cleanup.
            // Trusted workers bind to their fixture parents before recording any progress,
            // so SIGKILL propagates from the runner through the leader to the descendant.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn capture_running_workers(runner: &mut FixtureRunner, directory: &Path) -> [FixtureProcess; 2] {
    wait_until("running leader and descendant", || {
        runner.assert_running();
        progress(directory).iter().all(|count| *count >= 2)
    });
    ["leader-progress", "descendant-progress"]
        .map(|name| FixtureProcess::capture(&directory.join(format!("{name}.identity"))))
}

struct FixtureProcess {
    pid: libc::pid_t,
    start_ticks: u64,
    pidfd: OwnedFd,
}

impl FixtureProcess {
    fn capture(identity: &Path) -> Self {
        let identity = fs::read_to_string(identity).unwrap();
        let (pid, start_ticks) = identity.split_once(' ').unwrap();
        let pid = pid.parse::<libc::pid_t>().unwrap();
        let start_ticks = start_ticks.parse::<u64>().unwrap();
        assert!(pid > 0);
        // SAFETY: pidfd_open takes this positive PID and zero flags, with no pointer arguments.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        assert!(
            fd >= 0,
            "opening fixture pidfd: {}",
            io::Error::last_os_error()
        );
        // SAFETY: successful pidfd_open returned a new descriptor owned by the fixture.
        let pidfd = unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).unwrap()) };
        assert_eq!(
            fixture_start_ticks(u32::try_from(pid).unwrap()).unwrap(),
            start_ticks
        );
        let process = Self {
            pid,
            start_ticks,
            pidfd,
        };
        assert!(
            !process.exited(),
            "fixture worker exited before the test transition"
        );
        process
    }

    fn exited(&self) -> bool {
        let mut watched = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives one valid pollfd and returns immediately.
        let result = unsafe { libc::poll(&mut watched, 1, 0) };
        if result == -1 {
            let error = io::Error::last_os_error();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted, "{error}");
            return false;
        }
        assert_eq!(watched.revents & (libc::POLLERR | libc::POLLNVAL), 0);
        watched.revents & (libc::POLLIN | libc::POLLHUP) != 0
    }

    fn reaped(&self) -> bool {
        if !self.exited() {
            return false;
        }
        match fixture_start_ticks(u32::try_from(self.pid).unwrap()) {
            Ok(start_ticks) => start_ticks != self.start_ticks,
            Err(error) if error.kind() == io::ErrorKind::NotFound => true,
            Err(error) => panic!("checking fixture reap: {error}"),
        }
    }
}

impl Drop for FixtureProcess {
    fn drop(&mut self) {
        // Assertion-failure cleanup uses the same verified fixture instance, even if its
        // PID has since been recycled. Normal tests observe exit before reaching this guard.
        // SAFETY: the owned pidfd is bound to the fixture and a null siginfo requests SIGKILL.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            );
        }
    }
}

fn fixture_start_ticks(pid: u32) -> io::Result<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    stat.rsplit_once(") ")
        .and_then(|(_, fields)| fields.split_ascii_whitespace().nth(19))
        .and_then(|ticks| ticks.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing fixture start time"))
}

fn wait_until(description: &str, ready: impl FnMut() -> bool) {
    wait_until_deadline(description, Instant::now() + WAIT_LIMIT, ready);
}

fn wait_until_deadline(description: &str, deadline: Instant, mut ready: impl FnMut() -> bool) {
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        thread::sleep(TICK);
    }
}

fn progress(directory: &Path) -> [u64; 2] {
    ["leader-progress", "descendant-progress"].map(|name| {
        match fs::metadata(directory.join(name)) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
            Err(error) => panic!("reading fixture progress: {error}"),
        }
    })
}

fn set_state(root: &Path, state: &str) {
    let next = root.join("next-state");
    fs::write(&next, format!("{state}\n")).unwrap();
    fs::rename(next, root.join("state")).unwrap();
}

fn latest_observation(hook: &Path, expected: &str) -> bool {
    fs::read_to_string(hook.with_extension("observations"))
        .is_ok_and(|log| log.lines().last() == Some(expected))
}

fn receipts(directory: &Path) -> Vec<Value> {
    let raw = match fs::read_to_string(directory.join("active-session-gate.jsonl")) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => panic!("reading fixture receipts: {error}"),
    };
    raw.split_inclusive('\n')
        .take_while(|line| line.ends_with('\n'))
        .map(|line| serde_json::from_str(line).expect("active-session receipt JSON"))
        .collect()
}

fn has_event(directory: &Path, kind: &str) -> bool {
    receipts(directory)
        .iter()
        .any(|event| event["kind"] == kind)
}

fn assert_events(directory: &Path, expected: &[(&str, u64, u64)]) {
    let events = receipts(directory);
    assert_eq!(events.len(), expected.len(), "{events:#?}");
    for (event, &(kind, match_count, worker_count)) in events.iter().zip(expected) {
        assert_eq!(event.as_object().unwrap().len(), 5, "{event}");
        assert_eq!(event["schema_version"], 1);
        assert!(event["timestamp"].as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(event["kind"], kind);
        assert_eq!(event["match_count"], match_count);
        assert_eq!(event["worker_count"], worker_count);
    }
}
