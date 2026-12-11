use super::*;

#[cfg(target_os = "linux")]
#[test]
fn durable_hidden_ancestor_cannot_hide_the_workspace() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace");
    let spec = ProcessSpec::direct(
        "mask refusal",
        "/usr/bin/true",
        Vec::<OsString>::new(),
        &workspace,
        1024,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        StrictOfflineWorkspaceProfile::read_write(&workspace).with_hidden_root(temp.path()),
    ));
    let error = resolve_systemd_sandbox(&spec)
        .err()
        .expect("unsafe ancestor mask must refuse launch");
    assert!(error.to_string().contains("durable hidden root"));
}

#[cfg(target_os = "linux")]
fn create_linked_git_fixture(root: &Path, workspace: &Path) {
    let repository =
        git2::Repository::init(root.join("primary")).expect("fixture primary Git repo");
    let tree_id = repository
        .index()
        .expect("fixture index")
        .write_tree()
        .expect("fixture tree");
    let tree = repository.find_tree(tree_id).expect("find fixture tree");
    let signature = git2::Signature::now("Fixture Owner", "fixture@example.invalid")
        .expect("fixture signature");
    repository
        .commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .expect("fixture initial commit");
    repository
        .worktree("child", workspace, None)
        .expect("fixture linked worktree");
    assert!(workspace.join(".git").is_file());
}

#[cfg(target_os = "linux")]
fn nix_store_path_helper(name: &str) -> Option<PathBuf> {
    find_trusted_nix_store_executable_in_path(name, &env::var_os("PATH").unwrap_or_default())
}

#[cfg(target_os = "linux")]
fn program_visibility_sandbox(workspace_root: &Path) -> ResolvedSystemdSandbox {
    ResolvedSystemdSandbox {
        git_metadata_projections: Vec::new(),
        writable_private_git_projections: Vec::new(),
        public_system_aliases: Vec::new(),
        read_only_input_snapshots: Vec::new(),
        kind: SideEffectConfinementProfileKind::ExternalCodex,
        workspace_root: workspace_root.to_path_buf(),
        current_dir: workspace_root.to_path_buf(),
        workspace_access: WorkspaceAccess::ReadWrite,
        visible_read_only_roots: Vec::new(),
        visible_read_only_files: Vec::new(),
        visible_read_write_roots: Vec::new(),
        visible_read_write_files: Vec::new(),
        external_codex_writable_file_capabilities: Vec::new(),
        external_managed_read_only_file_capabilities: Vec::new(),
        gemini_online_read_only_file_bindings: Vec::new(),
        writable_artifact_roots: Vec::new(),
        hidden_roots: Vec::new(),
        isolated_host_view: false,
        resource_limits: ProcessResourceLimits::default(),
        path_identities: Vec::new(),
        mount_checks: Vec::new(),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_program_visibility_rejects_private_tmp_and_hidden_roots() {
    let mut sandbox = program_visibility_sandbox(Path::new("/opt/mars/workspace"));
    sandbox.hidden_roots = vec![PathBuf::from("/srv/private")];
    for program in [
        Path::new("/tmp/target/debug/probe"),
        Path::new("/var/tmp/target/debug/probe"),
        Path::new("/srv/private/bin/probe"),
    ] {
        let error = sandbox
            .validate_program_visibility(program)
            .expect_err("hidden program path must be rejected");
        let (failure, target_process_started) =
            environment_failure_from_source(&error).expect("typed environment failure");
        assert_eq!(
            failure.category,
            crate::external_agent::EnvironmentFailureCategory::SandboxUnavailable
        );
        assert!(!target_process_started);
        assert!(failure.summary.contains(&program.display().to_string()));
    }

    assert!(sandbox
        .validate_program_visibility(Path::new("/opt/mars/bin/probe"))
        .is_ok());
    assert!(sandbox
        .validate_program_visibility(Path::new("/tmp-adjacent/bin/probe"))
        .is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_program_visibility_requires_explicit_protected_home_binding() {
    for root in ["/home/user", "/root", "/run/user/1000"] {
        let program = Path::new(root).join("custom-bin/grok");
        let mut sandbox = program_visibility_sandbox(Path::new("/opt/mars/workspace"));
        let error = sandbox.validate_program_visibility(&program).unwrap_err();
        let (failure, started) = environment_failure_from_source(&error).unwrap();
        assert!(!started);
        assert!(failure.summary.contains("ProtectHome=tmpfs"));
        sandbox.visible_read_only_files.push(program.clone());
        assert!(sandbox.validate_program_visibility(&program).is_ok());
        assert!(sandbox
            .validate_program_visibility(&program.with_file_name("sibling"))
            .is_err());
        sandbox
            .hidden_roots
            .push(program.parent().unwrap().to_path_buf());
        assert!(sandbox.validate_program_visibility(&program).is_err());
    }
    let sandbox = program_visibility_sandbox(Path::new("/opt/mars/workspace"));
    for adjacent in [
        "/home-adjacent/grok",
        "/root-adjacent/grok",
        "/run/user-adjacent/grok",
    ] {
        assert!(sandbox
            .validate_program_visibility(Path::new(adjacent))
            .is_ok());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_home_program_exact_bind_starts_without_exposing_siblings() {
    use std::os::unix::fs::PermissionsExt;

    skip_without_containment!();
    let home = PathBuf::from(env::var_os("HOME").expect("test home"));
    assert!(
        ["/home", "/root", "/run/user"]
            .iter()
            .any(|root| home.starts_with(root)),
        "test requires HOME under a ProtectHome-covered root"
    );
    let temp = tempfile::Builder::new()
        .prefix("mars-grok-program-")
        .tempdir_in(home)
        .unwrap();
    let workspace = temp.path().join("worktree");
    let bin = temp.path().join("bin");
    fs::create_dir(&workspace).unwrap();
    fs::create_dir(&bin).unwrap();
    let program = bin.join("grok");
    let sibling = bin.join("unrelated-private-file");
    fs::write(&sibling, "must stay hidden\n").unwrap();
    let script = b"#!/bin/sh\nset -eu\n[ ! -e \"$1\" ]\nif (printf changed >> \"$0\") 2>/dev/null; then exit 71; fi\nprintf 'exact-grok-program-ok\\n'\n";
    fs::write(&program, script).unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    for profile in [
        ExternalGrokProfile::read_only(&workspace),
        ExternalGrokProfile::read_write(&workspace),
    ] {
        let spec = ProcessSpec::direct(
            "home Grok executable probe",
            &program,
            [&sibling],
            &workspace,
            4096,
        )
        .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT));
        let error = run_process(spec.clone().with_side_effect_confinement(
            SideEffectConfinementProfile::ExternalGrok(profile.clone()),
        ))
        .expect_err("unbound home program must fail before dispatch");
        let ProcessRunError::EnvironmentFailure {
            failure,
            target_process_started,
            ..
        } = error
        else {
            panic!("expected typed preflight error: {error}");
        };
        assert!(!target_process_started);
        assert!(failure.summary.contains("ProtectHome=tmpfs"));
        let output = run_process(spec.with_side_effect_confinement(
            SideEffectConfinementProfile::ExternalGrok(
                profile.with_visible_read_only_file(&program),
            ),
        ))
        .expect("exact bound home program");
        assert!(
            output.status.is_some_and(|status| status.success()),
            "{output:#?}"
        );
        assert!(output.safety_evidence_verified(), "{output:#?}");
        assert_eq!(output.stdout.bytes, b"exact-grok-program-ok\n");
        assert_eq!(fs::read(&program).unwrap(), script);
        assert_eq!(fs::read_to_string(&sibling).unwrap(), "must stay hidden\n");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_exact_program_preserves_identity_and_hardlink_guards() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("worktree");
    fs::create_dir(&workspace).unwrap();
    let program = workspace.join("grok");
    fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    let spec = ProcessSpec::direct(
        "exact program guards",
        &program,
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalGrok(
        ExternalGrokProfile::read_write(&workspace).with_visible_read_only_file(&program),
    ));
    let sandbox = resolve_systemd_sandbox(&spec).unwrap().unwrap();
    fs::rename(&program, program.with_extension("old")).unwrap();
    fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(sandbox
        .verify_path_identities()
        .unwrap_err()
        .to_string()
        .contains("identity changed"));
    fs::hard_link(&program, workspace.join("writable-alias")).unwrap();
    let error = resolve_systemd_sandbox(&spec)
        .err()
        .expect("writable program alias must be rejected");
    assert!(
        error.to_string().contains("writable hard-link alias"),
        "{error}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_program_visibility_accepts_explicit_private_tmp_bindings() {
    let workspace_program = Path::new("/tmp/workspace/bin/probe");
    let mut sandbox = program_visibility_sandbox(Path::new("/tmp/workspace"));
    assert!(sandbox
        .validate_program_visibility(workspace_program)
        .is_ok());

    sandbox.workspace_root = PathBuf::from("/opt/mars/workspace");
    sandbox.current_dir = sandbox.workspace_root.clone();
    let read_only_root_program = Path::new("/tmp/read-only-tools/bin/probe");
    sandbox
        .visible_read_only_roots
        .push(PathBuf::from("/tmp/read-only-tools"));
    assert!(sandbox
        .validate_program_visibility(read_only_root_program)
        .is_ok());

    let read_write_root_program = Path::new("/var/tmp/read-write-tools/bin/probe");
    sandbox
        .visible_read_write_roots
        .push(PathBuf::from("/var/tmp/read-write-tools"));
    assert!(sandbox
        .validate_program_visibility(read_write_root_program)
        .is_ok());

    let artifact_program = Path::new("/tmp/artifacts/bin/probe");
    sandbox
        .writable_artifact_roots
        .push(PathBuf::from("/tmp/artifacts"));
    assert!(sandbox
        .validate_program_visibility(artifact_program)
        .is_ok());

    let read_only_file = PathBuf::from("/var/tmp/exact-read-only-probe");
    sandbox.visible_read_only_files.push(read_only_file.clone());
    assert!(sandbox.validate_program_visibility(&read_only_file).is_ok());

    let read_write_file = PathBuf::from("/tmp/exact-read-write-probe");
    sandbox
        .visible_read_write_files
        .push(read_write_file.clone());
    assert!(sandbox
        .validate_program_visibility(&read_write_file)
        .is_ok());

    let hidden_program = Path::new("/tmp/workspace/hidden/probe");
    sandbox.workspace_root = PathBuf::from("/tmp/workspace");
    sandbox
        .hidden_roots
        .push(PathBuf::from("/tmp/workspace/hidden"));
    let hidden_error = sandbox
        .validate_program_visibility(hidden_program)
        .expect_err("hidden roots must override an overlapping workspace bind");
    assert!(hidden_error.to_string().contains("sandbox.hidden_roots"));
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_program_visibility_checks_invocation_and_canonical_symlink_paths() {
    use std::os::unix::{fs::symlink, fs::PermissionsExt};

    let private_tmp = tempfile::Builder::new()
        .prefix("mars-private-tmp-link-")
        .tempdir_in("/tmp")
        .expect("private tmp symlink directory");
    let visible_target_root = tempfile::Builder::new()
        .prefix("mars-visible-target-")
        .tempdir_in("/dev/shm")
        .expect("visible target directory");
    let visible_target = visible_target_root.path().join("probe");
    fs::write(&visible_target, b"#!/bin/sh\nexit 0\n").expect("visible target");
    fs::set_permissions(&visible_target, fs::Permissions::from_mode(0o755))
        .expect("visible target permissions");
    let hidden_invocation = private_tmp.path().join("probe");
    symlink(&visible_target, &hidden_invocation).expect("symlink hidden invocation");
    let spec = ProcessSpec::direct(
        "hidden invocation",
        &hidden_invocation,
        Vec::<OsString>::new(),
        Path::new("/"),
        128,
    );
    let paths = resolved_direct_program_paths(&spec, Path::new("/"))
        .expect("resolve hidden invocation and target");
    assert_eq!(paths.first(), Some(&hidden_invocation));
    assert_eq!(paths.get(1), Some(&visible_target));
    let sandbox = program_visibility_sandbox(Path::new("/opt/mars/workspace"));
    assert!(sandbox.validate_program_visibility(&paths[0]).is_err());
    assert!(sandbox.validate_program_visibility(&paths[1]).is_ok());

    let hidden_target_root = tempfile::Builder::new()
        .prefix("mars-hidden-target-")
        .tempdir_in("/var/tmp")
        .expect("hidden target directory");
    let hidden_target = hidden_target_root.path().join("probe");
    fs::write(&hidden_target, b"#!/bin/sh\nexit 0\n").expect("hidden target");
    fs::set_permissions(&hidden_target, fs::Permissions::from_mode(0o755))
        .expect("hidden target permissions");
    let visible_invocation_root = tempfile::Builder::new()
        .prefix("mars-visible-link-")
        .tempdir_in("/dev/shm")
        .expect("visible symlink directory");
    let visible_invocation = visible_invocation_root.path().join("probe");
    symlink(&hidden_target, &visible_invocation).expect("symlink to hidden target");
    let spec = ProcessSpec::direct(
        "hidden target",
        &visible_invocation,
        Vec::<OsString>::new(),
        Path::new("/"),
        128,
    );
    let paths = resolved_direct_program_paths(&spec, Path::new("/"))
        .expect("resolve visible invocation and hidden target");
    assert!(sandbox.validate_program_visibility(&paths[0]).is_ok());
    assert_eq!(paths.get(1), Some(&hidden_target));
    assert!(sandbox.validate_program_visibility(&paths[1]).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_namespace_exit_classifier_is_typed_and_corroboration_aware() {
    use std::os::unix::process::ExitStatusExt;

    let program = Path::new("/tmp/mars-target/debug/probe");
    let corroborated = classify_systemd_namespace_failure(
        ExitStatus::from_raw(226 << 8),
        "Failed at step NAMESPACE spawning child",
        program,
    )
    .expect("226 with NAMESPACE must be typed");
    assert_eq!(
        corroborated.category,
        crate::external_agent::EnvironmentFailureCategory::SandboxUnavailable
    );
    assert!(corroborated.summary.contains("226/NAMESPACE"));
    assert!(corroborated.summary.contains("also reported NAMESPACE"));

    let uncorroborated = classify_systemd_namespace_failure(
        ExitStatus::from_raw(226 << 8),
        "transient unit failed",
        program,
    )
    .expect("226 without NAMESPACE output must still be typed");
    assert!(uncorroborated.summary.contains("did not repeat NAMESPACE"));
    assert!(classify_systemd_namespace_failure(
        ExitStatus::from_raw(17 << 8),
        "NAMESPACE",
        program,
    )
    .is_none());

    let typed = process_ownership_error(
        "sandbox probe".to_string(),
        program.display().to_string(),
        systemd_launcher_exit_error(
            ExitStatus::from_raw(226 << 8),
            "Failed at step NAMESPACE spawning child",
            Some(program),
            "before target PID publication",
        ),
    );
    assert!(matches!(
        &typed,
        ProcessRunError::EnvironmentFailure {
            failure,
            target_process_started: false,
            ..
        } if failure.category
            == crate::external_agent::EnvironmentFailureCategory::SandboxUnavailable
    ));
    assert!(typed.to_string().contains(&program.display().to_string()));

    let unrelated = process_ownership_error(
        "sandbox probe".to_string(),
        program.display().to_string(),
        systemd_launcher_exit_error(
            ExitStatus::from_raw(17 << 8),
            "NAMESPACE",
            Some(program),
            "before target PID publication",
        ),
    );
    assert!(matches!(
        unrelated,
        ProcessRunError::ProcessOwnership { .. }
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_environment_failure_message_names_cause_and_program_path() {
    let program = Path::new("/tmp/mars-target/debug/probe");
    let sandbox = program_visibility_sandbox(Path::new("/opt/mars/workspace"));
    let source = sandbox
        .validate_program_visibility(program)
        .expect_err("PrivateTmp-hidden program must fail preflight");
    let error = containment_setup_error(
        "hostile scope probe".to_string(),
        program.display().to_string(),
        source,
    );
    let rendered = error.to_string();
    assert!(rendered.contains("sandbox environment is unavailable"));
    assert!(rendered.contains("PrivateTmp=yes"));
    assert!(rendered.contains(&program.display().to_string()));
    assert!(!is_verified_backend_unavailable(&error));
}

#[cfg(target_os = "linux")]
#[test]
fn missing_delegated_user_manager_is_a_typed_pre_spawn_environment_failure() {
    let source =
        delegated_systemd_user_manager_cgroup("0::/system.slice/hosted-compute-agent.service\n")
            .expect_err("hosted-runner system cgroup must not satisfy strict containment");
    let error = containment_setup_error(
        "hosted runner containment probe".to_string(),
        "/usr/bin/true".to_string(),
        source,
    );

    assert!(matches!(
        &error,
        ProcessRunError::EnvironmentFailure {
            failure,
            target_process_started: false,
            ..
        } if failure.category
            == crate::external_agent::EnvironmentFailureCategory::SandboxUnavailable
            && failure.summary
                == "current cgroup /system.slice/hosted-compute-agent.service is not inside a delegated systemd user manager"
    ));
    assert!(error.is_missing_delegated_user_manager());
    assert!(is_verified_backend_unavailable(&error));
}

#[cfg(target_os = "linux")]
#[test]
fn delegated_user_manager_cgroup_detection_remains_exact() {
    assert_eq!(
        delegated_systemd_user_manager_cgroup(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/mars.scope\n",
        )
        .expect("delegated user manager"),
        PathBuf::from("/user.slice/user-1000.slice/user@1000.service")
    );
    assert!(
        delegated_systemd_user_manager_cgroup("1:name=systemd:/user.slice\n")
            .expect_err("cgroup v1 must remain unsupported")
            .to_string()
            .contains("unified cgroup v2")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn vanished_cgroup_enodev_is_absent_not_a_stuck_owner() {
    assert_eq!(
        cgroup_populated_from_events_read(Err(std::io::Error::from_raw_os_error(libc::ENODEV)))
            .expect("ENODEV after transient-unit teardown is a vanished cgroup"),
        None,
        "ENODEV must not remain a rollback inspect error that fail-closed abort treats as a stuck owner"
    );
    assert_eq!(
        cgroup_populated_from_events_read(Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "missing cgroup.events",
        )))
        .expect("NotFound is a vanished cgroup"),
        None
    );

    let missing = tempfile::tempdir().expect("tempdir");
    assert_eq!(
        cgroup_populated(&missing.path().join("already-collected"))
            .expect("missing cgroup directory is vanished"),
        None
    );

    let timed_out = cgroup_populated_from_events_read(Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "cgroup inspect timed out",
    )))
    .expect_err("TimedOut stays fail-closed");
    assert_eq!(timed_out.kind(), std::io::ErrorKind::TimedOut);

    let invalid = cgroup_populated_from_events_read(Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "corrupt cgroup.events",
    )))
    .expect_err("InvalidData stays fail-closed");
    assert_eq!(invalid.kind(), std::io::ErrorKind::InvalidData);

    let permission =
        cgroup_populated_from_events_read(Err(std::io::Error::from_raw_os_error(libc::EACCES)))
            .expect_err("permission errors stay fail-closed");
    assert_eq!(permission.kind(), std::io::ErrorKind::PermissionDenied);
}

#[cfg(target_os = "linux")]
#[test]
fn slice_oom_kill_increase_is_reported_for_a_failed_unit() {
    let events = "low 0\nhigh 868\nmax 1552\noom 2\noom_kill 34\noom_group_kill 3\n";
    assert_eq!(cgroup_oom_kill_count_from_events(events), Some(34));
    assert_eq!(
        cgroup_oom_kill_count_from_events("oom_group_kill 3\n"),
        None
    );
    assert_eq!(cgroup_oom_kill_count_from_events("oom_kill x\n"), None);

    let slice = tempfile::tempdir().expect("tempdir");
    assert_eq!(cgroup_oom_kill_count(slice.path()), None);
    fs::write(slice.path().join("memory.events"), events).expect("write memory.events");
    assert_eq!(cgroup_oom_kill_count(slice.path()), Some(34));

    let message = oom_kill_failure_message(
        "worker",
        "mars-process-1-2.service",
        Path::new("/sys/fs/cgroup/app.slice"),
        Some(33),
        Some(34),
    )
    .expect("an increased oom_kill counter is reported");
    assert!(message.contains("killed by the OOM killer"), "{message}");
    assert!(message.contains("mars-process-1-2.service"), "{message}");
    assert!(message.contains("from 33 to 34"), "{message}");
    for (before, after) in [(Some(34), Some(34)), (None, Some(34)), (Some(33), None)] {
        assert_eq!(
            oom_kill_failure_message("worker", "unit", Path::new("/slice"), before, after),
            None
        );
    }
}

#[cfg(unix)]
fn assert_process_not_executable(pid: &str, context: &str) {
    let process_state = Command::new("ps")
        .args(["-o", "stat=", "-p", pid.trim()])
        .output()
        .unwrap_or_else(|error| panic!("inspect {context} process state: {error}"));
    if process_state.status.success() {
        let state = String::from_utf8_lossy(&process_state.stdout);
        assert!(
            matches!(state.trim().as_bytes().first(), Some(b'Z' | b'X')),
            "{context} remained executable after owned lifecycle completion: {state:?}"
        );
    }
}

#[cfg(unix)]
fn assert_process_gone(pid: &str, context: &str) {
    let pid = pid
        .trim()
        .parse::<libc::pid_t>()
        .unwrap_or_else(|error| panic!("parse {context} pid: {error}"));
    // Reaping is the behavior under test, so this remains a real-time liveness fuse. Thirty
    // seconds is deliberately much wider than the three-second operation contract below;
    // expiry means the PID remained allocated, not that ordinary cleanup was slightly late.
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(30))
        .expect("representable process-reaping deadline");
    loop {
        // SAFETY: signal 0 probes whether the captured PID still exists without delivering a
        // signal. A zombie must continue to return success here and therefore cannot pass.
        if unsafe { libc::kill(pid, 0) } == -1 {
            let error = std::io::Error::last_os_error();
            assert_eq!(
                error.raw_os_error(),
                Some(libc::ESRCH),
                "probe {context} existence: {error}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{context} PID still existed after the process-reaping liveness margin"
        );
        thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(unix)]
#[test]
fn nonpublishable_trusted_compatibility_interactive_session_round_trips() {
    let temp = tempfile::tempdir().expect("tempdir");
    let spec = ProcessSpec::direct(
            "interactive JSONL child",
            PathBuf::from("/bin/sh"),
            [
                OsString::from("-c"),
                OsString::from(
                    "IFS= read -r request && test \"$request\" = '{\"request\":1}' && printf '%s\\n' '{\"response\":1}'",
                ),
            ],
            temp.path(),
            1024,
        )
        .with_stdin_limit(1024)
        .with_timeout(Some(Duration::from_secs(5)))
        .with_containment(ContainmentPolicy::TrustedBestEffort);
    let result = run_process_interactive(spec, &ProcessCancellation::new(), |session| {
        session.send_line(br#"{"request":1}"#)?;
        let mut response = Vec::new();
        let read = session.receive_line(Duration::from_secs(1), 1024, &mut response)?;
        Ok((read, response))
    })
    .expect("run contained interactive child");

    let (read, response) = result.interaction.expect("interactive exchange");
    assert_eq!(read, InteractiveProcessRead::Line);
    assert_eq!(response, br#"{"response":1}"#);
    assert!(result.process.status.is_some_and(|status| status.success()));
    assert!(matches!(
        result.process.process_tree,
        ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::UnixProcessGroup)
    ));
}

#[cfg(unix)]
#[test]
fn nonpublishable_trusted_compatibility_interactive_rejects_unframed_input() {
    let temp = tempfile::tempdir().expect("tempdir");
    let spec = ProcessSpec::direct(
        "interactive malformed input child",
        PathBuf::from("/bin/sh"),
        [OsString::from("-c"), OsString::from("read -r _ || true")],
        temp.path(),
        1024,
    )
    .with_stdin_limit(1024)
    .with_timeout(Some(Duration::from_secs(5)))
    .with_containment(ContainmentPolicy::TrustedBestEffort);
    let result = run_process_interactive(spec, &ProcessCancellation::new(), |session| {
        session.send_line(b"two\nframes")
    })
    .expect("run contained interactive child");

    assert!(result
        .interaction
        .is_err_and(|message| message.contains("raw newline")));
    assert!(matches!(
        result.process.process_tree,
        ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::UnixProcessGroup)
    ));
    assert!(result.process.stdin_error.is_some());
}

#[cfg(unix)]
#[test]
fn nonpublishable_trusted_compatibility_interactive_panic_is_redacted() {
    let temp = tempfile::tempdir().expect("tempdir");
    let spec = ProcessSpec::direct(
        "interactive panicking handler child",
        PathBuf::from("/bin/sh"),
        [OsString::from("-c"), OsString::from("read -r _ || true")],
        temp.path(),
        1024,
    )
    .with_stdin_limit(1024)
    .with_timeout(Some(Duration::from_secs(5)))
    .with_containment(ContainmentPolicy::TrustedBestEffort);
    let result = run_process_interactive::<(), _>(spec, &ProcessCancellation::new(), |_session| {
        panic!("sensitive panic details")
    })
    .expect("runner must preserve process evidence after handler panic");

    assert!(result.interaction.is_err_and(|message| {
        message.contains("handler panicked") && !message.contains("sensitive panic details")
    }));
    assert!(matches!(
        result.process.process_tree,
        ProcessTreeEvidence::TrustedBestEffort(ContainmentBackend::UnixProcessGroup)
    ));
    assert!(result.process.status.is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn verified_contained_interactive_session_proves_tree_and_side_effects() {
    let temp = tempfile::tempdir().expect("tempdir");
    let spec = ProcessSpec::direct(
            "verified interactive JSONL child",
            PathBuf::from("/bin/sh"),
            [
                OsString::from("-c"),
                OsString::from(
                    "IFS= read -r request && test \"$request\" = '{\"request\":1}' && printf '%s\\n' '{\"response\":1}'",
                ),
            ],
            temp.path(),
            1024,
        )
        .with_stdin_limit(1024)
        .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT));
    let unit_capture = TestSystemdUnitNameCapture::start();
    let result = run_process_interactive(spec, &ProcessCancellation::new(), |session| {
        session.send_line(br#"{"request":1}"#)?;
        let mut response = Vec::new();
        let read = session.receive_line(Duration::from_secs(1), 1024, &mut response)?;
        Ok((read, response))
    });
    let unit_names = unit_capture.finish();
    let result = match result {
        Ok(result) => result,
        Err(error) if is_verified_backend_unavailable(&error) => {
            report_verified_backend_unavailable_skip(&error, &unit_names);
            return;
        }
        Err(error) => panic!("verified interactive runner failed: {error:?}"),
    };

    let (read, response) = result.interaction.expect("interactive exchange");
    assert_eq!(read, InteractiveProcessRead::Line);
    assert_eq!(response, br#"{"response":1}"#);
    assert!(result.process.status.is_some_and(|status| status.success()));
    assert!(result.process.process_tree.is_verified_empty());
    assert!(result.process.side_effects.is_verified());
    assert!(result.process.safety_evidence_verified());
}

#[cfg(target_os = "linux")]
#[test]
fn private_channel_reports_owned_target_exit_before_deadline() {
    if nix_store_path_helper("env").is_none() {
        eprintln!("SKIP process_runner::tests::private_channel_reports_owned_target_exit_before_deadline: no trusted executable 'env' in an absolute Nix-store PATH entry");
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let spec = private_channel_fixture(
        temp.path(),
        "printf '%s\\n' 'bootstrap: pre_handshake_profile' 'credential-secret' >&2; exit 23",
    );
    let unit_capture = TestSystemdUnitNameCapture::start();
    let result = run_process_interactive(spec, &ProcessCancellation::new(), |session| {
        assert!(
            session.private_target.is_some(),
            "target must be pinned before release"
        );
        let started = Instant::now();
        loop {
            if let Err(error) = session.check_private_channel_live() {
                assert!(started.elapsed() < Duration::from_secs(5));
                return Err::<(), _>(error);
            }
            thread::sleep(Duration::from_millis(2));
        }
    });
    let unit_names = unit_capture.finish();
    let result = match result {
        Ok(result) => result,
        Err(error) if is_verified_backend_unavailable(&error) => {
            report_verified_backend_unavailable_skip(&error, &unit_names);
            return;
        }
        Err(error) => panic!("private-channel runner failed: {error:?}"),
    };
    let error = result.interaction.unwrap_err();
    assert_eq!(
        error,
        "contained private-channel target exited before protocol completion"
    );
    assert_eq!(result.process.stdin_error.as_deref(), Some(error.as_str()));
    assert_eq!(
        result.process.status.and_then(|status| status.code()),
        Some(23)
    );
    assert!(!result.process.timed_out);
    assert!(result.process.safety_evidence_verified());
    assert!(String::from_utf8_lossy(result.process.stderr.as_bytes())
        .contains("bootstrap: pre_handshake_profile"));
    assert!(!error.contains("credential-secret"));
    assert_systemd_units_have_no_residue(&unit_names);
}

#[cfg(target_os = "linux")]
#[test]
fn private_channel_live_silent_target_keeps_deadline() {
    if nix_store_path_helper("env").is_none() {
        eprintln!("SKIP process_runner::tests::private_channel_live_silent_target_keeps_deadline: no trusted executable 'env' in an absolute Nix-store PATH entry");
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let spec = private_channel_fixture(temp.path(), "read -r _");
    let unit_capture = TestSystemdUnitNameCapture::start();
    let result = run_process_interactive(
        spec,
        &ProcessCancellation::new(),
        |session| -> Result<(), String> {
            assert_eq!(session.private_target_state(), PrivateTargetState::Alive);
            loop {
                session.check_private_channel_live()?;
                thread::sleep(Duration::from_millis(2));
            }
        },
    );
    let unit_names = unit_capture.finish();
    let result = match result {
        Ok(result) => result,
        Err(error) if is_verified_backend_unavailable(&error) => {
            report_verified_backend_unavailable_skip(&error, &unit_names);
            return;
        }
        Err(error) => panic!("private-channel runner failed: {error:?}"),
    };
    assert_eq!(
        result.interaction.unwrap_err(),
        "contained interactive session reached its operation deadline"
    );
    assert!(result.process.timed_out);
    assert!(result.process.safety_evidence_verified());
    assert_systemd_units_have_no_residue(&unit_names);
}

#[cfg(target_os = "linux")]
fn private_channel_fixture(root: &Path, script: &str) -> ProcessSpec {
    let workspace = root.join("workspace");
    let control = root.join("control");
    let profile = control.join("profile");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&profile).unwrap();
    ProcessSpec::shell(
        "private-channel target fixture",
        Shell::UnixSh,
        script,
        &workspace,
        1024,
    )
    .with_stdin_limit(64)
    .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT))
    .with_side_effect_confinement(SideEffectConfinementProfile::GeminiOfflineBridge(
        GeminiOfflineBridgeProfile::new(&workspace, &control, &profile),
    ))
}

#[cfg(target_os = "linux")]
#[test]
fn private_channel_exit_watch_is_bound_to_the_held_incarnation() {
    let temp = tempfile::tempdir().unwrap();
    let mut child = Command::new("/bin/sh")
        .args(["-c", "read -r _; exit 19"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let start = crate::agent_lifecycle::process_start_time(pid).unwrap();
    // Controlled membership fixture; containment is exercised separately above.
    fs::write(temp.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let watch = PrivateTargetExitWatch::capture(pid, &start, temp.path());
    let before = watch.as_ref().map(PrivateTargetExitWatch::observe);
    drop(child.stdin.take());
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(19));
    assert_eq!(before, Some(PrivateTargetState::Alive));
    // Reaping and rebinding the membership path cannot retarget the held descriptor.
    fs::write(
        temp.path().join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )
    .unwrap();
    assert_eq!(watch.unwrap().observe(), PrivateTargetState::Exited);
    assert!(PrivateTargetExitWatch::capture(std::process::id(), &start, temp.path()).is_none());
}

#[test]
fn interactive_session_operation_deadline_respects_fixed_cutoff() {
    let cancellation = ProcessCancellation::new();
    let empty_reader = |stream| PipeReader {
        stream,
        receiver: None,
        thread: None,
        tee_helper: None,
        capture: BoundedBuffer::new(64),
        complete: true,
        error: None,
    };
    let mut session = ContainedProcessSession {
        lifecycle_process: None,
        active_session_clock: None,
        fixed_deadline: FixedProcessDeadline::default(),
        #[cfg(target_os = "linux")]
        peer_binding: None,
        #[cfg(target_os = "linux")]
        private_target: None,
        label: "interactive deadline fixture".into(),
        cancellation: &cancellation,
        operation_deadline: None,
        stdin: None,
        stdin_bytes_written: 0,
        max_stdin_bytes: 64,
        pending_stdout: Vec::new(),
        stdout_eof: true,
        io_error: None,
        output_drainers: OutputDrainers {
            stdout: empty_reader("stdout"),
            stderr: empty_reader("stderr"),
            label: "interactive deadline fixture".into(),
        },
    };
    let early = Instant::now();
    let late = early + Duration::from_secs(1);

    assert_eq!(session.operation_deadline(), None);
    session.fixed_deadline.monotonic = Some(early);
    assert_eq!(session.operation_deadline(), Some(early));
    session.operation_deadline = Some(late);
    assert_eq!(session.operation_deadline(), Some(early));
    session.operation_deadline = Some(early);
    session.fixed_deadline.monotonic = Some(late);
    assert_eq!(session.operation_deadline(), Some(early));
    session.fixed_deadline.monotonic = None;
    assert_eq!(session.operation_deadline(), Some(early));
}

#[cfg(target_os = "linux")]
#[test]
fn private_channel_unknown_target_never_claims_exit() {
    let pid = std::process::id();
    let start = crate::agent_lifecycle::process_start_time(pid).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let cancellation = ProcessCancellation::new();
    let empty_reader = |stream| PipeReader {
        stream,
        receiver: None,
        thread: None,
        tee_helper: None,
        capture: BoundedBuffer::new(64),
        complete: true,
        error: None,
    };
    let mut session = ContainedProcessSession {
        lifecycle_process: None,
        active_session_clock: None,
        fixed_deadline: FixedProcessDeadline::default(),
        peer_binding: Some((pid, start.clone(), temp.path().to_path_buf())),
        private_target: None,
        label: "private-channel unknown target fixture".into(),
        cancellation: &cancellation,
        operation_deadline: None,
        stdin: None,
        stdin_bytes_written: 0,
        max_stdin_bytes: 64,
        pending_stdout: Vec::new(),
        stdout_eof: true,
        io_error: None,
        output_drainers: OutputDrainers {
            stdout: empty_reader("stdout"),
            stderr: empty_reader("stderr"),
            label: "private-channel unknown target fixture".into(),
        },
    };
    // Neither EOF nor unavailable cgroup evidence establishes the captured target's exit.
    assert!(PrivateTargetExitWatch::capture(pid, &start, temp.path()).is_none());
    assert_eq!(session.private_target_state(), PrivateTargetState::Unknown);
    assert!(session.check_private_channel_live().is_ok());
    fs::write(temp.path().join("cgroup.procs"), format!("{pid}\n")).unwrap();
    // A rebound PID must not acquire a watch for a different start-time identity.
    assert!(PrivateTargetExitWatch::capture(pid, "private-identity-secret", temp.path()).is_none());
    assert!(PrivateTargetExitWatch::capture(0, &start, temp.path()).is_none());
    assert!(session.check_private_channel_live().is_ok());
    assert!(session.io_error.is_none());
    session.operation_deadline = Some(Instant::now());
    assert_eq!(
        session.check_private_channel_live().unwrap_err(),
        "contained interactive session reached its operation deadline"
    );
    cancellation.cancel();
    assert_eq!(
        session.check_private_channel_live().unwrap_err(),
        "contained interactive session was cancelled"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn private_peer_identity_refusal_is_fixed_and_preserves_guard_order() {
    use std::os::unix::net::UnixStream;

    let (stream, _peer) = UnixStream::pair().expect("socket pair");
    let pid = std::process::id();
    let start = crate::agent_lifecycle::process_start_time(pid).expect("current identity");
    let temp = tempfile::tempdir().expect("tempdir");
    let missing = temp.path().join("private-missing-cgroup");
    let cancellation = ProcessCancellation::new();
    let empty_reader = |stream| PipeReader {
        stream,
        receiver: None,
        thread: None,
        tee_helper: None,
        capture: BoundedBuffer::new(64),
        complete: true,
        error: None,
    };
    // This exercises the peer guard directly, not launched-child containment.
    let session = |peer_binding| ContainedProcessSession {
        lifecycle_process: None,
        active_session_clock: None,
        fixed_deadline: FixedProcessDeadline::default(),
        peer_binding,
        private_target: None,
        label: "private peer guard fixture".into(),
        cancellation: &cancellation,
        operation_deadline: None,
        stdin: None,
        stdin_bytes_written: 0,
        max_stdin_bytes: 64,
        pending_stdout: Vec::new(),
        stdout_eof: false,
        io_error: None,
        output_drainers: OutputDrainers {
            stdout: empty_reader("stdout"),
            stderr: empty_reader("stderr"),
            label: "private peer guard fixture".into(),
        },
    };

    let mut no_binding = session(None);
    assert_eq!(
        no_binding.verify_private_peer(&stream).unwrap_err(),
        "private peer lacks verified containment"
    );
    assert!(no_binding.io_error.is_none());

    let mut wrong_pid = session(Some((
        pid.checked_add(1).expect("next PID"),
        "private-start-sentinel".into(),
        missing.clone(),
    )));
    let error = wrong_pid.verify_private_peer(&stream).unwrap_err();
    assert_eq!(error, "private peer identity mismatch: peer_pid");
    assert_eq!(wrong_pid.io_error.as_deref(), Some(error.as_str()));

    let mut wrong_start = session(Some((
        pid,
        "private-start-sentinel".into(),
        missing.clone(),
    )));
    assert_eq!(
        wrong_start.verify_private_peer(&stream).unwrap_err(),
        "private peer identity mismatch: peer_start_changed"
    );

    for (expected, observed, reason) in [
        ("1:2", "1:2", None),
        (
            "1:2",
            "3:2",
            Some("private peer identity mismatch: peer_start_boot_changed"),
        ),
        (
            "1:2",
            "1:3",
            Some("private peer identity mismatch: peer_start_ticks_changed"),
        ),
        (
            "1:2",
            "3:4",
            Some("private peer identity mismatch: peer_start_changed"),
        ),
        (
            "private-start-sentinel",
            "1:2",
            Some("private peer identity mismatch: peer_start_changed"),
        ),
    ] {
        assert_eq!(
            private_peer_start_refusal(expected, Ok(observed.into())),
            reason
        );
    }
    for error in [
        anyhow::Error::new(io::Error::new(io::ErrorKind::NotFound, "private-secret"))
            .context("failed to read process identity /private-owner-path/stat"),
        anyhow::Error::msg("process stat identity is malformed"),
    ] {
        let refusal = private_peer_start_refusal("1:2", Err(error));
        assert_eq!(
            refusal,
            Some("private peer identity mismatch: peer_start_read_failed")
        );
        assert!(!refusal.unwrap().contains("private-secret"));
        assert!(!refusal.unwrap().contains("private-owner-path"));
    }

    let cgroup = temp.path().join("cgroup.procs");
    fs::write(&cgroup, "0\n").expect("nonmember fixture");
    let mut nonmember = session(Some((pid, start.clone(), temp.path().to_path_buf())));
    assert_eq!(
        nonmember.verify_private_peer(&stream).unwrap_err(),
        "private peer identity mismatch: cgroup_membership"
    );
    fs::write(&cgroup, format!("{pid}\n")).expect("member fixture");
    let mut matching = session(Some((pid, start.clone(), temp.path().to_path_buf())));
    assert!(matching.verify_private_peer(&stream).is_ok());
    assert!(matching.io_error.is_none());

    let mut unavailable = session(Some((pid, start, missing.clone())));
    assert_eq!(
        unavailable.verify_private_peer(&stream).unwrap_err(),
        "private peer cgroup unavailable"
    );
    assert!(unavailable.io_error.is_none());

    let mut expired = session(None);
    expired.operation_deadline = Some(Instant::now());
    assert_eq!(
        expired.verify_private_peer(&stream).unwrap_err(),
        "contained interactive session reached its operation deadline"
    );
    cancellation.cancel();
    let mut cancelled = session(None);
    cancelled.operation_deadline = Some(Instant::now());
    assert_eq!(
        cancelled.verify_private_peer(&stream).unwrap_err(),
        "contained interactive session was cancelled"
    );
}

#[test]
fn failed_host_capacity_measurement_falls_back_to_one_lane() {
    let capacity = HostProcessCapacity::from_measurement(Err(io::Error::other("injected failure")));

    assert_eq!(
        capacity.supervisor_children(),
        DEFAULT_NETWORK_BOUND_CHILDREN
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        capacity.systemd_unit_slots(),
        1 + RESERVED_EXPEDITED_SYSTEMD_SLOTS
    );
}

#[test]
fn measured_host_capacity_is_pinned_for_test_supervise_and_containment() {
    let capacity = HostProcessCapacity::measured();

    assert_eq!(
        capacity.supervisor_children(),
        DEFAULT_NETWORK_BOUND_CHILDREN
    );
    #[cfg(target_os = "linux")]
    assert_eq!(capacity.systemd_unit_slots(), 4);
}

#[test]
fn supervisor_resource_capacity_uses_the_strictest_explicit_host_bound() {
    let capacity = HostProcessCapacity::supervisor_resources(
        Path::new("."),
        HostResourceInputs {
            memory_available_mib: Some(8_192),
            memory_per_child_mib: 1_024,
            fd_available: Some(640),
            fds_per_child: 128,
            disk_available_mib: Some(9_000),
            disk_per_child_mib: 1_000,
            fallback_children: 1,
        },
    );

    assert_eq!(capacity.memory_bound, Some(8));
    assert_eq!(capacity.fd_bound, Some(5));
    assert_eq!(capacity.disk_bound, Some(9));
    assert_eq!(capacity.resolved_children, 5);
}

#[cfg(target_os = "linux")]
#[test]
fn containment_slot_bound_tracks_injected_host_capacity_without_a_fixed_ceiling() {
    for (parallelism, expected_slots) in [(1, 2), (4, 5), (17, 18)] {
        let parallelism = NonZeroUsize::new(parallelism).expect("test parallelism is non-zero");
        let capacity = HostProcessCapacity::from_parallelism(parallelism);
        assert_eq!(capacity.systemd_unit_slots(), expected_slots);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_containment_slot_limit_constrains_real_permit_acquisition() {
    let runtime_root = tempfile::tempdir().expect("tempdir");
    let cancellation = ProcessCancellation::new();
    let test_slot_limit = HostProcessCapacity::measured().systemd_unit_slots();
    let mut ordinary_permits = Vec::new();
    for _ in RESERVED_EXPEDITED_SYSTEMD_SLOTS..test_slot_limit {
        ordinary_permits.push(
            SystemdUnitPermit::acquire(runtime_root.path(), None, &cancellation)
                .expect("acquire ordinary test containment permit"),
        );
    }
    assert_eq!(ordinary_permits.len(), 3);

    let expedited_permit = SystemdUnitPermit::acquire(
        runtime_root.path(),
        Some(Instant::now() + Duration::from_millis(500)),
        &cancellation,
    )
    .expect("acquire reserved expedited test containment permit");

    // Real deadline handling is the subject here: all real permit files are held, so the
    // overflow acquire must remain blocked until its caller-supplied deadline. The assertion
    // does not compare elapsed wall time; failure means acquisition escaped the fixed slot set
    // or did not return the required TimedOut result after the deadline became observable.
    let overflow_result = SystemdUnitPermit::acquire(
        runtime_root.path(),
        Some(Instant::now() + Duration::from_secs(2)),
        &cancellation,
    );
    let error = match overflow_result {
        Ok(_) => panic!("test containment limit must prevent acquisition beyond four slots"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        !runtime_root
            .path()
            .join(format!("mars-process-runner-slot-{}.lock", test_slot_limit))
            .exists(),
        "real acquisition path must not probe a host-derived slot beyond the test limit"
    );

    drop(expedited_permit);
    drop(ordinary_permits);
}

#[test]
fn process_spec_bounds_reject_oversized_vectors_controls_and_streams() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut profile = StrictOfflineWorkspaceProfile::read_write(temp.path());
    for _ in 0..=MAX_SANDBOX_PATHS_PER_CLASS {
        profile = profile.with_hidden_root(temp.path());
    }
    let oversized_paths = ProcessSpec::direct(
        "bounded paths",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        temp.path(),
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        profile,
    ));
    assert!(validate_process_spec_bounds(&oversized_paths).is_err());

    let controlled_argument = ProcessSpec::direct(
        "bounded args",
        PathBuf::from("/bin/true"),
        vec![OsString::from("line\nfeed")],
        temp.path(),
        128,
    );
    assert!(validate_process_spec_bounds(&controlled_argument).is_err());

    let oversized_capture = ProcessSpec::direct(
        "bounded capture",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        temp.path(),
        MAX_REQUIRED_STREAM_BYTES + 1,
    );
    assert!(validate_process_spec_bounds(&oversized_capture).is_err());
}

#[cfg(unix)]
#[test]
fn process_spec_bounds_measure_non_utf8_arguments_without_lossy_shortening() {
    use std::os::unix::ffi::OsStringExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let argument = OsString::from_vec(vec![0xff; MAX_PROCESS_ARGUMENT_BYTES + 1]);
    let spec = ProcessSpec::direct(
        "non UTF-8 bound",
        PathBuf::from("/bin/true"),
        vec![argument],
        temp.path(),
        128,
    );
    assert!(validate_process_spec_bounds(&spec).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn trusted_network_properties_require_exact_ip_families_without_private_network() {
    let mut properties = BTreeMap::from([
        (
            "RestrictAddressFamilies".to_string(),
            "AF_INET AF_INET6".to_string(),
        ),
        ("PrivateNetwork".to_string(), "no".to_string()),
    ]);
    for kind in [
        SideEffectConfinementProfileKind::TrustedFixedNetwork,
        SideEffectConfinementProfileKind::TrustedCompatibility,
    ] {
        verify_systemd_network_properties(kind, &properties)
            .unwrap_or_else(|error| panic!("exact {kind:?} network properties: {error}"));
    }

    properties.insert(
        "RestrictAddressFamilies".to_string(),
        "AF_INET AF_INET6 AF_NETLINK".to_string(),
    );
    for kind in [
        SideEffectConfinementProfileKind::TrustedFixedNetwork,
        SideEffectConfinementProfileKind::TrustedCompatibility,
    ] {
        assert!(verify_systemd_network_properties(kind, &properties).is_err());
    }
    properties.insert(
        "RestrictAddressFamilies".to_string(),
        "AF_INET AF_INET6".to_string(),
    );
    properties.insert("PrivateNetwork".to_string(), "yes".to_string());
    for kind in [
        SideEffectConfinementProfileKind::TrustedFixedNetwork,
        SideEffectConfinementProfileKind::TrustedCompatibility,
    ] {
        assert!(verify_systemd_network_properties(kind, &properties).is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn strict_offline_network_properties_reject_external_codex_netlink() {
    let mut properties = BTreeMap::from([
        ("RestrictAddressFamilies".to_string(), "AF_UNIX".to_string()),
        ("PrivateNetwork".to_string(), "yes".to_string()),
    ]);
    verify_systemd_network_properties(
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        &properties,
    )
    .expect("exact strict offline network properties");

    properties.insert(
        "RestrictAddressFamilies".to_string(),
        "AF_UNIX AF_NETLINK".to_string(),
    );
    assert!(verify_systemd_network_properties(
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        &properties,
    )
    .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn external_codex_network_properties_require_exact_netlink_family() {
    let mut properties = BTreeMap::from([
        (
            "RestrictAddressFamilies".to_string(),
            "AF_UNIX AF_NETLINK AF_INET6 AF_INET".to_string(),
        ),
        ("PrivateNetwork".to_string(), "no".to_string()),
    ]);
    verify_systemd_network_properties(SideEffectConfinementProfileKind::ExternalCodex, &properties)
        .expect("exact ExternalCodex network properties");

    properties.insert(
        "RestrictAddressFamilies".to_string(),
        "AF_INET AF_INET6".to_string(),
    );
    assert!(verify_systemd_network_properties(
        SideEffectConfinementProfileKind::ExternalCodex,
        &properties,
    )
    .is_err());

    properties.insert(
        "RestrictAddressFamilies".to_string(),
        "AF_UNIX AF_INET AF_INET6".to_string(),
    );
    assert!(verify_systemd_network_properties(
        SideEffectConfinementProfileKind::ExternalCodex,
        &properties,
    )
    .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_network_properties_require_unix_without_netlink() {
    let mut properties = BTreeMap::from([
        (
            "RestrictAddressFamilies".to_string(),
            "AF_INET6 AF_UNIX AF_INET".to_string(),
        ),
        ("PrivateNetwork".to_string(), "no".to_string()),
    ]);
    verify_systemd_network_properties(SideEffectConfinementProfileKind::ExternalGrok, &properties)
        .expect("exact ExternalGrok network properties");

    properties.insert(
        "RestrictAddressFamilies".to_string(),
        "AF_INET AF_INET6".to_string(),
    );
    assert!(verify_systemd_network_properties(
        SideEffectConfinementProfileKind::ExternalGrok,
        &properties,
    )
    .is_err());

    properties.insert(
        "RestrictAddressFamilies".to_string(),
        "AF_UNIX AF_INET AF_INET6 AF_NETLINK".to_string(),
    );
    assert!(verify_systemd_network_properties(
        SideEffectConfinementProfileKind::ExternalGrok,
        &properties,
    )
    .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_profile_projects_exact_systemd_properties() {
    let temp = tempfile::tempdir_in("/tmp").expect("PrivateTmp fixture");
    let workspace = temp.path().join("worktree");
    let read_only_root = workspace.join(".mars");
    let prompt = temp.path().join("prompt.md");
    let auth = temp.path().join("auth.json");
    let read_write_root = workspace.join(".agents/docs");
    let read_write_file = workspace.join("AGENTS.md");
    let exact_write_root = temp.path().join("exact");
    let exact_write = exact_write_root.join("worker-journal.json");
    let hidden_root = temp.path().join("primary-worktree");
    for directory in [
        &workspace,
        &read_only_root,
        &read_write_root,
        &exact_write_root,
        &hidden_root,
    ] {
        fs::create_dir_all(directory).expect("sandbox fixture directory");
    }
    for file in [&prompt, &auth, &read_write_file, &exact_write] {
        fs::write(file, "fixture\n").expect("sandbox fixture file");
    }
    let held_auth = Arc::new(
        OpenOptions::new()
            .read(true)
            .open(&auth)
            .expect("held read-only Grok authentication"),
    );
    let held_exact_write = Arc::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&exact_write)
            .expect("held exact writable journal"),
    );
    let profile = ExternalGrokProfile::read_write(&workspace)
        .with_visible_read_only_root(&read_only_root)
        .with_visible_read_only_file(&prompt)
        .with_visible_read_only_file_capability(&auth, held_auth)
        .expect("held read-only Grok capability")
        .with_visible_read_write_root(&read_write_root)
        .with_visible_read_write_file(&read_write_file)
        .with_visible_read_write_file_capability(&exact_write, held_exact_write)
        .expect("held exact writable capability")
        .with_hidden_root(&hidden_root);

    let arguments =
        external_grok_systemd_properties_for_test(profile, Path::new("/bin/true"), &workspace)
            .expect("ExternalGrok systemd projection")
            .into_iter()
            .collect::<BTreeSet<_>>();

    for expected in [
        "--property=ProtectSystem=strict".to_string(),
        "--property=ProtectHome=tmpfs".to_string(),
        "--property=NoNewPrivileges=yes".to_string(),
        "--property=CapabilityBoundingSet=".to_string(),
        "--property=AmbientCapabilities=".to_string(),
        "--property=PrivateUsers=yes".to_string(),
        "--property=RestrictNamespaces=no".to_string(),
        "--property=PrivateNetwork=no".to_string(),
        "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".to_string(),
        format!(
            "--property=MemoryMax={}",
            ProcessResourceLimits::default().memory_max_bytes
        ),
        format!(
            "--property=TasksMax={}",
            ProcessResourceLimits::default().tasks_max
        ),
        format!(
            "--property=CPUQuota={}%",
            ProcessResourceLimits::default().cpu_quota_percent
        ),
        format!(
            "--property=LimitNOFILE={}",
            ProcessResourceLimits::default().open_files_max
        ),
        format!(
            "--property=LimitFSIZE={}",
            ProcessResourceLimits::default().file_size_max_bytes
        ),
    ] {
        assert!(arguments.contains(&expected), "missing {expected}");
    }
    assert!(!arguments.contains("--property=RestrictNamespaces=yes"));
    assert!(arguments
        .iter()
        .all(|argument| !argument.contains("AF_NETLINK")));
    let system_call_filter = arguments
        .iter()
        .find_map(|argument| argument.strip_prefix("--property=SystemCallFilter="))
        .expect("ExternalGrok system call filter");
    assert!(!system_call_filter
        .split_whitespace()
        .any(|token| token.trim_start_matches('~') == "@mount"));

    let actual_path_properties = arguments
        .iter()
        .filter(|argument| {
            [
                "--property=InaccessiblePaths=",
                "--property=BindReadOnlyPaths=",
                "--property=ReadOnlyPaths=",
                "--property=BindPaths=",
                "--property=ReadWritePaths=",
            ]
            .iter()
            .any(|prefix| argument.starts_with(prefix))
        })
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut expected_path_properties = BTreeSet::from([
        systemd_path_property("InaccessiblePaths=", &hidden_root, true)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("BindReadOnlyPaths=", &read_only_root, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("ReadOnlyPaths=", &read_only_root, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("BindReadOnlyPaths=", &prompt, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("ReadOnlyPaths=", &prompt, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("BindReadOnlyPaths=", &auth, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("ReadOnlyPaths=", &auth, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("BindPaths=", &read_write_root, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("ReadWritePaths=", &read_write_root, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("BindPaths=", &read_write_file, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("ReadWritePaths=", &read_write_file, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("BindPaths=", &exact_write, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("ReadWritePaths=", &exact_write, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("ReadOnlyPaths=", &exact_write_root, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("BindPaths=", &workspace, false)
            .to_string_lossy()
            .into_owned(),
        systemd_path_property("ReadWritePaths=", &workspace, false)
            .to_string_lossy()
            .into_owned(),
    ]);
    expected_path_properties.extend(known_sensitive_socket_paths().into_iter().map(|path| {
        systemd_path_property("InaccessiblePaths=", &path, true)
            .to_string_lossy()
            .into_owned()
    }));
    assert_eq!(actual_path_properties, expected_path_properties);
}

#[cfg(target_os = "linux")]
#[test]
fn existing_hidden_root_under_home_is_optional_because_protect_home_masks_it_first() {
    let hidden_root = PathBuf::from("/home/testuser/.grok");
    // Model the real post-OAuth host state without requiring this unit test to mutate /home.
    assert!(hidden_root_mask_is_optional(&hidden_root, true));

    let mut sandbox = program_visibility_sandbox(Path::new("/opt/mars/workspace"));
    sandbox.kind = SideEffectConfinementProfileKind::ExternalGrok;
    sandbox.hidden_roots.push(hidden_root.clone());
    sandbox.mount_checks.push(SandboxMountCheck {
        path: hidden_root.clone(),
        device: 0,
        inode: 0,
        access: SandboxMountAccess::Inaccessible,
        optional: hidden_root_mask_is_optional(&hidden_root, true),
    });

    let hidden_check = sandbox
        .mount_checks
        .iter()
        .find(|check| check.path == hidden_root && check.access == SandboxMountAccess::Inaccessible)
        .expect("ProtectHome-covered hidden-root guardian check");
    assert!(hidden_check.optional);

    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(&mut command, &sandbox, Path::new("/run/mars-test-runtime"));
    assert!(command.get_args().any(|argument| {
        argument == systemd_path_property("InaccessiblePaths=", &hidden_root, true)
    }));
}

#[cfg(target_os = "linux")]
#[test]
fn existing_hidden_root_under_private_tmp_is_optional_and_still_masked() {
    let temp = tempfile::tempdir_in("/tmp").expect("private-tmp fixture");
    let workspace = temp.path().join("worktree");
    let present = temp.path().join("present-hidden");
    fs::create_dir(&workspace).expect("workspace");
    fs::create_dir(&present).expect("present hidden root");
    let profile = ExternalGrokProfile::read_only(&workspace).with_hidden_root(&present);
    let spec = ProcessSpec::direct(
        "PrivateTmp-covered hidden root",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalGrok(profile));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve sandbox with a PrivateTmp-covered hidden root")
        .expect("workspace sandbox");

    let present_check = sandbox
        .mount_checks
        .iter()
        .find(|check| check.path == present && check.access == SandboxMountAccess::Inaccessible)
        .expect("present hidden-root guardian check");
    assert!(present_check.optional);
    assert!(!sandbox
        .path_identities
        .iter()
        .any(|identity| identity.path == present));
    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(&mut command, &sandbox, Path::new("/run/mars-test-runtime"));
    assert!(command.get_args().any(|argument| {
        argument == systemd_path_property("InaccessiblePaths=", &present, true)
    }));
}

#[cfg(target_os = "linux")]
#[test]
fn existing_hidden_roots_outside_private_mounts_remain_required() {
    for path in [
        "/srv/mars/secrets",
        "/opt/mars/private",
        "/tmp-other",
        "/var/tmp-other",
    ] {
        assert!(
            !hidden_root_mask_is_optional(Path::new(path), true),
            "{path}"
        );
    }
    for path in ["/tmp/grok-home", "/var/tmp/grok-home"] {
        assert!(
            hidden_root_mask_is_optional(Path::new(path), true),
            "{path}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn absent_hidden_roots_are_optional_and_remain_masked_if_created() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let absent = temp.path().join("absent-hidden");
    fs::create_dir(&workspace).expect("workspace");
    let profile = ExternalGrokProfile::read_only(&workspace).with_hidden_root(&absent);
    let spec = ProcessSpec::direct(
        "absent hidden root optionality",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalGrok(profile));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve sandbox with an absent hidden root")
        .expect("workspace sandbox");

    let absent_check = sandbox
        .mount_checks
        .iter()
        .find(|check| check.path == absent && check.access == SandboxMountAccess::Inaccessible)
        .expect("absent hidden-root guardian check");
    assert!(absent_check.optional);
    assert!(!sandbox
        .path_identities
        .iter()
        .any(|identity| identity.path == absent));

    fs::create_dir(&absent).expect("hidden root appeared before namespace setup");
    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(
        &mut command,
        &sandbox,
        Path::new("/run/user/1000/mars-test-runtime"),
    );
    let arguments = command
        .get_args()
        .map(OsStr::to_os_string)
        .collect::<BTreeSet<_>>();
    assert!(arguments.contains(&systemd_path_property("InaccessiblePaths=", &absent, true)));
}

#[cfg(target_os = "linux")]
#[test]
fn grok_profile_accepts_private_ambient_home_without_relaxing_visible_roots() {
    let temp = tempfile::tempdir_in("/tmp").expect("PrivateTmp fixture");
    let workspace = temp.path().join("worktree");
    let ambient_grok_home = temp.path().join("home").join(".grok");
    let required_root = temp.path().join("required-hidden");
    fs::create_dir(&workspace).expect("workspace");
    fs::create_dir_all(ambient_grok_home.parent().expect("ambient home parent"))
        .expect("ambient home");
    fs::create_dir(&required_root).expect("required hidden root");
    let profile = ExternalGrokProfile::read_only(&workspace)
        .with_hidden_root(&ambient_grok_home)
        .with_hidden_root(&required_root);

    let arguments =
        external_grok_systemd_properties_for_test(profile, Path::new("/bin/true"), &workspace)
            .expect("missing ambient Grok home must not prevent profile projection");
    assert!(arguments.contains(
        &systemd_path_property("InaccessiblePaths=", &ambient_grok_home, true)
            .to_string_lossy()
            .into_owned()
    ));
    assert!(arguments.contains(
        &systemd_path_property("InaccessiblePaths=", &required_root, true)
            .to_string_lossy()
            .into_owned()
    ));

    let missing_visible = temp.path().join("missing-visible-root");
    let error = external_grok_systemd_properties_for_test(
        ExternalGrokProfile::read_only(&workspace).with_visible_read_only_root(&missing_visible),
        Path::new("/bin/true"),
        &workspace,
    )
    .expect_err("semantically required visible roots must still exist");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_profile_resolves_only_declared_managed_paths() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let read_only_root = workspace.join(".mars");
    let read_only_file = workspace.join(".git");
    let read_write_root = workspace.join(".agents/docs");
    let read_write_file = workspace.join("AGENTS.md");
    let capability_root = temp.path().join("exact");
    let capability_file = capability_root.join("worker-report.json");
    let hidden_root = temp.path().join("primary");
    for directory in [
        &workspace,
        &read_only_root,
        &read_write_root,
        &capability_root,
        &hidden_root,
    ] {
        fs::create_dir_all(directory).expect("sandbox fixture directory");
    }
    for file in [&read_only_file, &read_write_file, &capability_file] {
        fs::write(file, "fixture\n").expect("sandbox fixture file");
    }
    let held_capability = Arc::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&capability_file)
            .expect("held writable capability"),
    );
    let held_read_only = Arc::new(
        OpenOptions::new()
            .read(true)
            .open(&read_only_file)
            .expect("held read-only capability"),
    );

    let read_only = ExternalGrokProfile::read_only(&workspace);
    assert_eq!(read_only.workspace_access(), WorkspaceAccess::ReadOnly);

    let profile = ExternalGrokProfile::read_write(&workspace)
        .with_visible_read_only_root(&read_only_root)
        .with_visible_read_only_file_capability(&read_only_file, held_read_only)
        .expect("ExternalGrok exact read-only capability")
        .with_visible_read_write_root(&read_write_root)
        .with_visible_read_write_file(&read_write_file)
        .with_hidden_root(&hidden_root)
        .with_visible_read_write_file_capability(&capability_file, held_capability)
        .expect("ExternalGrok exact writable capability");
    assert_eq!(profile.workspace_access(), WorkspaceAccess::ReadWrite);
    assert_eq!(
        profile.visible_read_only_roots(),
        std::slice::from_ref(&read_only_root)
    );
    assert_eq!(
        profile.visible_read_only_files(),
        std::slice::from_ref(&read_only_file)
    );
    assert_eq!(
        profile.visible_read_write_roots(),
        std::slice::from_ref(&read_write_root)
    );
    assert_eq!(
        profile.visible_read_write_files(),
        &[read_write_file.clone(), capability_file.clone()]
    );
    assert!(profile.writable_artifact_roots().is_empty());

    let spec = ProcessSpec::direct(
        "external Grok managed path projection",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalGrok(profile));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve ExternalGrok sandbox")
        .expect("workspace sandbox");
    assert_eq!(sandbox.kind, SideEffectConfinementProfileKind::ExternalGrok);
    assert_eq!(sandbox.workspace_root, workspace);
    assert_eq!(sandbox.workspace_access, WorkspaceAccess::ReadWrite);
    assert_eq!(sandbox.visible_read_only_roots, vec![read_only_root]);
    assert_eq!(sandbox.visible_read_only_files, vec![read_only_file]);
    assert_eq!(sandbox.visible_read_write_roots, vec![read_write_root]);
    assert_eq!(
        sandbox.visible_read_write_files,
        vec![capability_file, read_write_file]
    );
    assert!(sandbox.writable_artifact_roots.is_empty());
    assert_eq!(sandbox.hidden_roots, vec![hidden_root]);
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_read_only_file_capability_rejects_replacement_before_resolution() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let state_root = temp.path().join("grok-home");
    let auth = state_root.join("auth.json");
    fs::create_dir(&workspace).expect("workspace");
    fs::create_dir(&state_root).expect("Grok state root");
    fs::write(&auth, "reviewed identity\n").expect("reviewed identity fixture");
    let held_auth = Arc::new(
        OpenOptions::new()
            .read(true)
            .open(&auth)
            .expect("held reviewed identity capability"),
    );
    let profile = ExternalGrokProfile::read_only(&workspace)
        .with_visible_read_only_file_capability(&auth, held_auth)
        .expect("ExternalGrok exact read-only capability");

    fs::remove_file(&auth).expect("remove reviewed identity fixture");
    fs::write(&auth, "replacement identity\n").expect("replacement identity fixture");

    let spec = ProcessSpec::direct(
        "replaced ExternalGrok identity",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalGrok(profile));
    let error = match resolve_systemd_sandbox(&spec) {
        Err(error) => error,
        Ok(_) => panic!("replacement must not inherit the held read-only capability"),
    };
    assert!(
        error
            .to_string()
            .contains("read-only file capability identity changed"),
        "{error}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_held_read_only_file_drives_mount_identity_and_gate_refusal() {
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let state_root = temp.path().join("grok-home");
    let auth = state_root.join("auth.json");
    let replaced_auth = state_root.join("held-auth.json");
    fs::create_dir(&workspace).expect("workspace");
    fs::create_dir(&state_root).expect("Grok state root");
    fs::write(&auth, "reviewed identity\n").expect("reviewed identity fixture");
    let held_auth = Arc::new(
        OpenOptions::new()
            .read(true)
            .open(&auth)
            .expect("held reviewed identity capability"),
    );
    let held_metadata = held_auth.metadata().expect("held identity metadata");
    let profile = ExternalGrokProfile::read_only(&workspace)
        .with_visible_read_only_file_capability(&auth, held_auth)
        .expect("ExternalGrok exact read-only capability");
    let spec = ProcessSpec::direct(
        "held ExternalGrok identity",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalGrok(profile));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve held ExternalGrok identity")
        .expect("workspace sandbox");
    let mount_check = sandbox
        .mount_checks
        .iter()
        .find(|check| check.path == auth)
        .expect("held read-only file mount check");
    assert_eq!(mount_check.access, SandboxMountAccess::ReadOnly);
    assert_eq!(mount_check.device, held_metadata.dev());
    assert_eq!(mount_check.inode, held_metadata.ino());

    fs::rename(&auth, &replaced_auth).expect("retain held inode at a different path");
    fs::write(&auth, "replacement identity\n").expect("replacement identity fixture");
    let error = sandbox
        .verify_path_identities()
        .expect_err("replacement after resolution must fail the release gate");
    assert!(
        error
            .to_string()
            .contains("read-only file capability identity changed"),
        "{error}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_read_only_file_capability_rejects_writable_descriptor() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let auth = temp.path().join("auth.json");
    fs::create_dir(&workspace).expect("workspace");
    fs::write(&auth, "reviewed identity\n").expect("reviewed identity fixture");
    let writable_auth = Arc::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&auth)
            .expect("writable identity descriptor"),
    );

    let error = ExternalGrokProfile::read_only(&workspace)
        .with_visible_read_only_file_capability(&auth, writable_auth)
        .expect_err("a writable descriptor must not confer a read-only capability");
    assert!(
        error.to_string().contains("read-only held descriptor"),
        "{error}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn external_codex_writable_workspace_resolves_nested_read_only_controls() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let control_root = workspace.join(".mars");
    let cache_root = workspace.join(".mars-cache");
    let control_file = workspace.join(".git");
    let policy_root = workspace.join(".agents");
    let exception_root = policy_root.join("docs");
    let exception_file = workspace.join("AGENTS.md");
    let runtime = temp.path().join("runtime");
    create_linked_git_fixture(temp.path(), &workspace);
    fs::create_dir(&control_root).expect("control root");
    fs::create_dir(&cache_root).expect("cache root");
    fs::create_dir(&policy_root).expect("policy root");
    fs::create_dir(&exception_root).expect("exception root");
    fs::write(&exception_file, "policy\n").expect("exception file");
    fs::create_dir(&runtime).expect("runtime");

    let profile = ExternalCodexProfile::read_write(&workspace)
        .with_visible_read_only_root(&control_root)
        .with_visible_read_only_root(&cache_root)
        .with_visible_read_only_root(&policy_root)
        .with_visible_read_only_file(&control_file)
        .with_visible_read_write_root(&exception_root)
        .with_visible_read_write_file(&exception_file);
    let spec = ProcessSpec::direct(
        "external Codex protected controls",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
    let mut sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve ExternalCodex sandbox")
        .expect("workspace sandbox");
    sandbox
        .add_private_runtime_root(&runtime)
        .expect("private runtime mount");

    assert_eq!(
        sandbox.kind,
        SideEffectConfinementProfileKind::ExternalCodex
    );
    assert_eq!(sandbox.workspace_access, WorkspaceAccess::ReadWrite);
    assert_eq!(sandbox.workspace_root, workspace);
    assert_eq!(
        sandbox.visible_read_only_roots,
        vec![
            policy_root.clone(),
            control_root.clone(),
            cache_root.clone()
        ]
    );
    assert_eq!(sandbox.visible_read_only_files, vec![control_file.clone()]);
    assert_eq!(
        sandbox.visible_read_write_roots,
        vec![exception_root.clone()]
    );
    assert_eq!(
        sandbox.visible_read_write_files,
        vec![exception_file.clone()]
    );
    for (path, access) in [
        (&workspace, SandboxMountAccess::ReadWrite),
        (&control_root, SandboxMountAccess::ReadOnly),
        (&cache_root, SandboxMountAccess::ReadOnly),
        (&policy_root, SandboxMountAccess::ReadOnly),
        (&control_file, SandboxMountAccess::ReadOnly),
        (&exception_root, SandboxMountAccess::ReadWrite),
        (&exception_file, SandboxMountAccess::ReadWrite),
        (&runtime, SandboxMountAccess::PrivateRuntime),
    ] {
        assert!(
            sandbox
                .mount_checks
                .iter()
                .any(|check| check.path == *path && check.access == access && !check.optional),
            "missing {access:?} mount check for {}",
            path.display()
        );
    }

    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(&mut command, &sandbox, &runtime);
    command
        .arg(systemd_path_property("BindPaths=", &runtime, false))
        .arg(systemd_path_property("ReadWritePaths=", &runtime, false));
    let arguments = command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<BTreeSet<_>>();
    for expected in [
        format!("--property=BindPaths={}", workspace.display()),
        format!("--property=ReadWritePaths={}", workspace.display()),
        format!("--property=BindReadOnlyPaths={}", control_root.display()),
        format!("--property=ReadOnlyPaths={}", control_root.display()),
        format!("--property=BindReadOnlyPaths={}", cache_root.display()),
        format!("--property=ReadOnlyPaths={}", cache_root.display()),
        format!("--property=BindReadOnlyPaths={}", policy_root.display()),
        format!("--property=ReadOnlyPaths={}", policy_root.display()),
        format!("--property=BindReadOnlyPaths={}", control_file.display()),
        format!("--property=ReadOnlyPaths={}", control_file.display()),
        format!("--property=BindPaths={}", exception_root.display()),
        format!("--property=ReadWritePaths={}", exception_root.display()),
        format!("--property=BindPaths={}", exception_file.display()),
        format!("--property=ReadWritePaths={}", exception_file.display()),
        format!("--property=BindPaths={}", runtime.display()),
        format!("--property=ReadWritePaths={}", runtime.display()),
    ] {
        assert!(
            arguments.contains(&expected),
            "missing appended systemd property {expected}"
        );
    }
    for permanently_read_only in [&control_root, &cache_root, &policy_root] {
        assert!(!arguments.contains(&format!(
            "--property=BindPaths={}",
            permanently_read_only.display()
        )));
        assert!(!arguments.contains(&format!(
            "--property=ReadWritePaths={}",
            permanently_read_only.display()
        )));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn staged_codex_home_replaces_runtime_directory_codex_home_in_environment() {
    let runtime_dir = Path::new("/run/user/1000/mars-process-1-1");
    let staged_home = Path::new("/run/user/1000/.mars-external-output-1-1/codex-home");
    let spec = ProcessSpec::direct(
        "staged Codex home",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        "/workspace",
        128,
    )
    .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
    .with_private_runtime_home(true)
    .with_staged_codex_home(staged_home);
    assert_eq!(spec.staged_codex_home(), Some(staged_home));

    let EnvironmentMode::ClearAndSet(values) =
        private_runtime_environment_for_test(&spec, runtime_dir).expect("staged environment")
    else {
        panic!("cleared environment must stay cleared");
    };
    assert_eq!(values.get("HOME").map(String::as_str), runtime_dir.to_str());
    assert_eq!(
        values.get("TMPDIR").map(String::as_str),
        runtime_dir.to_str()
    );
    assert_eq!(
        values.get("CODEX_HOME").map(String::as_str),
        staged_home.to_str(),
        "CODEX_HOME must point at the parent-owned staged home"
    );

    let conflicting = spec.clone().with_private_runtime_codex_home(true);
    let error = private_runtime_environment_for_test(&conflicting, runtime_dir)
        .expect_err("RuntimeDirectory and staged Codex homes are mutually exclusive");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    let runtime_only = ProcessSpec::direct(
        "runtime Codex home",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        "/workspace",
        128,
    )
    .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
    .with_private_runtime_codex_home(true);
    let EnvironmentMode::ClearAndSet(values) =
        private_runtime_environment_for_test(&runtime_only, runtime_dir)
            .expect("runtime environment")
    else {
        panic!("cleared environment must stay cleared");
    };
    assert_eq!(
        values.get("CODEX_HOME").map(String::as_str),
        runtime_dir.to_str()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn staged_codex_home_must_sit_below_a_bound_read_write_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let staging_root = temp.path().join("staging");
    let staged_home = staging_root.join("codex-home");
    let stray_home = temp.path().join("stray-home");
    for directory in [&workspace, &staging_root, &staged_home, &stray_home] {
        fs::create_dir(directory).expect("sandbox fixture directory");
    }

    let profile =
        ExternalCodexProfile::read_write(&workspace).with_writable_artifact_root(&staging_root);
    let spec = ProcessSpec::direct(
        "external Codex staged home",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve ExternalCodex sandbox")
        .expect("workspace sandbox");

    sandbox
        .validate_staged_codex_home(&staged_home)
        .expect("a staged home below the writable artifact root is admitted");
    for rejected in [stray_home.as_path(), staging_root.as_path()] {
        let error = sandbox
            .validate_staged_codex_home(rejected)
            .expect_err("a staged home outside or equal to a bound root must be refused");
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{error}"
        );
    }
    let missing = staging_root.join("missing-home");
    assert!(
        sandbox.validate_staged_codex_home(&missing).is_err(),
        "a missing staged home must be refused"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn external_codex_exact_writable_root_rejects_hardlink_alias_outside_exception() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let policy_root = workspace.join(".agents");
    let exception_root = policy_root.join("docs");
    let exception_file = exception_root.join("policy.md");
    let outside_alias = workspace.join("AGENTS.md");
    fs::create_dir(&workspace).expect("workspace");
    fs::create_dir(&policy_root).expect("policy root");
    fs::create_dir(&exception_root).expect("exception root");
    fs::write(&exception_file, "policy\n").expect("exception file");
    fs::hard_link(&exception_file, &outside_alias).expect("outside hard-link alias");

    let profile = ExternalCodexProfile::read_write(&workspace)
        .with_visible_read_only_root(&policy_root)
        .with_visible_read_write_root(&exception_root);
    let spec = ProcessSpec::direct(
        "external Codex hard-link scope",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
    let error = match resolve_systemd_sandbox(&spec) {
        Err(error) => error,
        Ok(_) => panic!("hard-link alias outside exact writable root must fail closed"),
    };
    assert!(error.to_string().contains("hard-link alias outside"));
}

#[cfg(target_os = "linux")]
#[test]
fn external_codex_rejects_writable_aliases_to_every_protected_file_class() {
    for protected_class in ["linked-git", "policy-root", "permanent-root"] {
        let temp = tempfile::tempdir().expect("tempdir");
        let workspace = temp.path().join("worktree");
        let git_marker = workspace.join(".git");
        let policy_root = workspace.join(".agents");
        let policy_file = policy_root.join("policy.md");
        let permanent_root = workspace.join(".mars");
        let permanent_file = permanent_root.join("state");
        let incoming = temp.path().join("incoming");
        create_linked_git_fixture(temp.path(), &workspace);
        fs::create_dir(&policy_root).expect("policy root");
        fs::create_dir(&permanent_root).expect("permanent root");
        fs::create_dir(&incoming).expect("incoming root");
        fs::write(&policy_file, "policy\n").expect("policy file");
        fs::write(&permanent_file, "state\n").expect("permanent state");

        let (protected, alias) = match protected_class {
            "linked-git" => (&git_marker, workspace.join("git-alias")),
            "policy-root" => (&policy_file, workspace.join("policy-alias")),
            "permanent-root" => (&permanent_file, incoming.join("state-alias")),
            _ => unreachable!("bounded protected class"),
        };
        fs::hard_link(protected, &alias).expect("writable hard-link alias");

        let profile = ExternalCodexProfile::read_write(&workspace)
            .with_visible_read_only_root(&policy_root)
            .with_visible_read_only_root(&permanent_root)
            .with_visible_read_only_file(&git_marker)
            .with_writable_artifact_root(&incoming);
        let spec = ProcessSpec::direct(
            "external Codex protected inode aliases",
            PathBuf::from("/bin/true"),
            Vec::<OsString>::new(),
            &workspace,
            128,
        )
        .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
        let error = match resolve_systemd_sandbox(&spec) {
            Err(error) => error,
            Ok(_) => panic!("{protected_class} writable alias must fail closed"),
        };
        assert!(
            error
                .to_string()
                .contains("protected read-only sandbox file has a writable hard-link alias"),
            "unexpected {protected_class} rejection: {error}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn protected_alias_scan_skips_read_only_roots_without_a_writable_surface() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("read-only-workspace");
    fs::create_dir(&workspace).expect("workspace");
    // This absent root is a fail-if-traversed sentinel for an irrelevant large read-only tree.
    let irrelevant_read_only_root = temp.path().join("irrelevant-large-read-only-root");
    let sandbox = ResolvedSystemdSandbox {
        git_metadata_projections: Vec::new(),
        writable_private_git_projections: Vec::new(),
        public_system_aliases: Vec::new(),
        read_only_input_snapshots: Vec::new(),
        kind: SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        workspace_root: workspace.clone(),
        current_dir: workspace,
        workspace_access: WorkspaceAccess::ReadOnly,
        visible_read_only_roots: vec![irrelevant_read_only_root],
        visible_read_only_files: Vec::new(),
        visible_read_write_roots: Vec::new(),
        visible_read_write_files: Vec::new(),
        external_codex_writable_file_capabilities: Vec::new(),
        external_managed_read_only_file_capabilities: Vec::new(),
        gemini_online_read_only_file_bindings: Vec::new(),
        writable_artifact_roots: Vec::new(),
        hidden_roots: Vec::new(),
        isolated_host_view: false,
        resource_limits: ProcessResourceLimits::default(),
        path_identities: Vec::new(),
        mount_checks: Vec::new(),
    };

    sandbox
        .verify_protected_read_only_hardlink_scope()
        .expect("no writable boundary means no protected alias traversal");
}

#[cfg(target_os = "linux")]
#[test]
fn protected_alias_scan_skips_disjoint_read_only_roots_when_writable_files_are_single_link() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("writable-runtime");
    fs::create_dir(&workspace).expect("workspace");
    fs::write(workspace.join("index"), "staged\n").expect("single-link writable file");
    // Absent on purpose: a fail-if-traversed sentinel for a huge disjoint read-only tree
    // such as a whole repository mounted only so Git can read the worktree.
    let disjoint_read_only_root = temp.path().join("disjoint-large-read-only-root");
    let sandbox = ResolvedSystemdSandbox {
        git_metadata_projections: Vec::new(),
        writable_private_git_projections: Vec::new(),
        public_system_aliases: Vec::new(),
        read_only_input_snapshots: Vec::new(),
        kind: SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        workspace_root: workspace.clone(),
        current_dir: workspace,
        workspace_access: WorkspaceAccess::ReadWrite,
        visible_read_only_roots: vec![disjoint_read_only_root],
        visible_read_only_files: Vec::new(),
        visible_read_write_roots: Vec::new(),
        visible_read_write_files: Vec::new(),
        external_codex_writable_file_capabilities: Vec::new(),
        external_managed_read_only_file_capabilities: Vec::new(),
        gemini_online_read_only_file_bindings: Vec::new(),
        writable_artifact_roots: Vec::new(),
        hidden_roots: Vec::new(),
        isolated_host_view: false,
        resource_limits: ProcessResourceLimits::default(),
        path_identities: Vec::new(),
        mount_checks: Vec::new(),
    };

    sandbox
        .verify_protected_read_only_hardlink_scope()
        .expect("single-link writable files must not inventory a disjoint read-only tree");
}

#[cfg(target_os = "linux")]
#[test]
fn protected_alias_scan_ignores_special_entries_but_preserves_writable_checks() {
    use std::os::unix::fs::FileTypeExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let protected_root = temp.path().join("protected");
    let writable_root = temp.path().join("writable");
    fs::create_dir(&protected_root).expect("protected root");
    fs::create_dir(&writable_root).expect("writable root");
    let socket_path = protected_root.join("socket");
    let _socket =
        crate::test_support::bind_test_unix_socket(&socket_path).expect("protected socket");
    assert!(
        fs::symlink_metadata(&socket_path)
            .expect("protected socket metadata")
            .file_type()
            .is_socket(),
        "protected fixture entry must remain a socket"
    );
    let protected_file = protected_root.join("policy.md");
    fs::write(&protected_file, "policy\n").expect("protected file");
    let sandbox = ResolvedSystemdSandbox {
        git_metadata_projections: Vec::new(),
        writable_private_git_projections: Vec::new(),
        public_system_aliases: Vec::new(),
        read_only_input_snapshots: Vec::new(),
        kind: SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        workspace_root: writable_root.clone(),
        current_dir: writable_root.clone(),
        workspace_access: WorkspaceAccess::ReadWrite,
        visible_read_only_roots: vec![protected_root.clone()],
        visible_read_only_files: Vec::new(),
        visible_read_write_roots: Vec::new(),
        visible_read_write_files: Vec::new(),
        external_codex_writable_file_capabilities: Vec::new(),
        external_managed_read_only_file_capabilities: Vec::new(),
        gemini_online_read_only_file_bindings: Vec::new(),
        writable_artifact_roots: Vec::new(),
        hidden_roots: Vec::new(),
        isolated_host_view: false,
        resource_limits: ProcessResourceLimits::default(),
        path_identities: Vec::new(),
        mount_checks: Vec::new(),
    };

    sandbox
        .verify_protected_read_only_hardlink_scope()
        .expect("read-only socket is irrelevant to regular-file alias identity");

    let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
    let mut writable_links = BTreeMap::new();
    let error = scan_sandbox_tree(&protected_root, true, &mut remaining, &mut writable_links)
        .expect_err("the same socket on a writable surface must remain forbidden");
    assert!(error.to_string().contains("socket, FIFO, or device node"));

    fs::hard_link(&protected_file, writable_root.join("policy-alias.md"))
        .expect("writable hard-link alias");
    let error = sandbox
        .verify_protected_read_only_hardlink_scope()
        .expect_err("protected regular-file alias must remain forbidden");
    assert!(
        error
            .to_string()
            .contains("protected read-only sandbox file has a writable hard-link alias"),
        "unexpected hard-link rejection: {error}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_scan_accepts_single_component_dangling_symlink() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("worktree");
    let cache = root.join("target/zig-global-cache/o/cache-key");
    fs::create_dir_all(&cache).expect("cache tree");
    fs::write(root.join(".gitignore"), "target/\n").expect("ignored build output");
    std::os::unix::fs::symlink("0123456789abcdef0123456789abcdef", cache.join("lld.id"))
        .expect("dangling cache value");

    for writable in [false, true] {
        let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
        let mut writable_links = BTreeMap::new();
        scan_sandbox_tree(&root, writable, &mut remaining, &mut writable_links)
            .expect("inert cache value is permitted on read-only and writable trees");
        assert!(writable_links.is_empty());
    }
    let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
    let mut regular_files = Vec::new();
    scan_sandbox_regular_files(&root, true, &mut remaining, |path, _| {
        regular_files.push(path.to_path_buf());
        Ok(())
    })
    .expect("hard-link inventory already skips symlinks");
    assert_eq!(regular_files, vec![root.join(".gitignore")]);
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_scan_refuses_other_dangling_symlinks() {
    for target in [
        "../x",
        "/abs/x",
        "a/b",
        "missing/",
        "./missing",
        "missing/.",
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(target, &link).expect("dangling link");
        let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
        let mut writable_links = BTreeMap::new();
        let error = scan_sandbox_tree(temp.path(), true, &mut remaining, &mut writable_links)
            .expect_err("only one normal component without a slash is inert");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{target}");
        assert!(
            error
                .to_string()
                .contains("sandbox symlink must resolve to a regular file or directory"),
            "{target}: {error}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_scan_preserves_resolving_sibling_symlink_checks() {
    let temp = tempfile::tempdir().expect("tempdir");
    let sibling = temp.path().join("sibling");
    let link = temp.path().join("link");
    fs::write(&sibling, "regular sibling").expect("sibling file");
    std::os::unix::fs::symlink("sibling", &link).expect("sibling link");
    let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
    let mut writable_links = BTreeMap::new();
    scan_sandbox_tree(temp.path(), true, &mut remaining, &mut writable_links)
        .expect("resolving regular sibling remains permitted");

    fs::remove_file(&sibling).expect("replace sibling");
    fs::create_dir(&sibling).expect("sibling directory");
    let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
    scan_sandbox_tree(temp.path(), true, &mut remaining, &mut writable_links)
        .expect("resolving sibling directory remains permitted");
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_scan_skips_child_entries_that_vanish_but_keeps_root_and_other_errors_closed() {
    let temp = tempfile::Builder::new()
        .prefix("mars-t")
        .tempdir_in("/tmp")
        .expect("tempdir");
    let root = temp.path().join("agents");
    fs::create_dir_all(&root).expect("scan root");
    let vanished_child = root.join(".registry.json.15060327109825322443.tmp");
    let vanished_dir = root.join("gone");

    // A listed child that disappeared before `lstat` / `read_dir` is skipped, not fatal.
    assert!(
        inspect_sandbox_entry(&vanished_child, &root)
            .expect("vanished child entry is tolerated")
            .is_none(),
        "vanished child must yield no metadata"
    );
    assert!(
        enumerate_sandbox_directory(&vanished_dir, &root)
            .expect("vanished child directory is tolerated")
            .is_none(),
        "vanished child directory must yield no listing"
    );

    // The scan root itself must exist.
    let missing_root = temp.path().join("missing-root");
    let error = inspect_sandbox_entry(&missing_root, &missing_root)
        .expect_err("missing scan root stays fail-closed");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(error
        .to_string()
        .contains("failed to inspect sandbox entry"));
    let error = enumerate_sandbox_directory(&missing_root, &missing_root)
        .expect_err("missing scan root directory stays fail-closed");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(error
        .to_string()
        .contains("failed to enumerate sandbox directory"));

    // Any other error kind on a child still refuses the launch.
    let file_not_dir = root.join("plain.txt");
    fs::write(&file_not_dir, "x").expect("plain file");
    let error = enumerate_sandbox_directory(&file_not_dir, &root)
        .expect_err("non-directory child enumeration is not a vanished entry");
    assert_ne!(error.kind(), std::io::ErrorKind::NotFound);

    // Whole-tree scans still succeed over a tree that only lost a temp file mid-flight
    // (simulated here by a tree with no such file), and still reject a present socket.
    let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
    let mut writable_links = BTreeMap::new();
    scan_sandbox_tree(&root, true, &mut remaining, &mut writable_links)
        .expect("plain tree scans clean");
    std::os::unix::net::UnixListener::bind(root.join("live.sock")).expect("socket fixture");
    let mut remaining = MAX_SANDBOX_ENTRY_SCAN;
    let mut writable_links = BTreeMap::new();
    let error = scan_sandbox_tree(&root, true, &mut remaining, &mut writable_links)
        .expect_err("present socket still refused");
    assert!(error.to_string().contains("socket, FIFO, or device node"));
}

#[cfg(target_os = "linux")]
#[test]
fn external_codex_legitimate_exact_file_exception_is_not_protected_read_only() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let policy_root = workspace.join(".agents");
    let exception = policy_root.join("docs/worker.md");
    fs::create_dir_all(exception.parent().expect("exception parent")).expect("policy tree");
    fs::write(&exception, "worker policy\n").expect("writable exception");

    let profile = ExternalCodexProfile::read_write(&workspace)
        .with_visible_read_only_root(&policy_root)
        .with_visible_read_write_file(&exception);
    let spec = ProcessSpec::direct(
        "external Codex exact exception",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("legitimate exact exception")
        .expect("resolved sandbox");
    assert_eq!(
        sandbox
            .effective_path_access(&exception)
            .expect("effective exception access"),
        Some(SandboxMountAccess::ReadWrite)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn external_codex_held_file_capability_rejects_replacement_before_resolution() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let policy_root = workspace.join(".agents");
    let exception = policy_root.join("docs/worker.md");
    fs::create_dir_all(exception.parent().expect("exception parent")).expect("policy tree");
    fs::write(&exception, "worker policy\n").expect("writable exception");
    fs::set_permissions(&exception, fs::Permissions::from_mode(0o600)).expect("exception mode");
    let held_file = Arc::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&exception)
            .expect("held exception"),
    );

    let profile = ExternalCodexProfile::read_write(&workspace)
        .with_visible_read_only_root(&policy_root)
        .with_visible_read_write_file_capability(&exception, held_file)
        .expect("held exact exception capability");
    let spec = ProcessSpec::direct(
        "external Codex held exact exception",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("unchanged held exception")
        .expect("resolved sandbox");
    assert_eq!(
        sandbox
            .effective_path_access(&exception)
            .expect("effective exception access"),
        Some(SandboxMountAccess::ReadWrite)
    );

    fs::rename(&exception, workspace.join("original-worker.md"))
        .expect("exchange original exception");
    fs::write(&exception, "replacement\n").expect("replacement exception");
    fs::set_permissions(&exception, fs::Permissions::from_mode(0o600)).expect("replacement mode");
    assert!(
        sandbox.verify_path_identities().is_err(),
        "resolved sandbox must retain and revalidate the held capability"
    );
    let error = match resolve_systemd_sandbox(&spec) {
        Err(error) => error,
        Ok(_) => panic!("replacement must not inherit the held writable capability"),
    };
    assert!(
        error
            .to_string()
            .contains("writable file capability identity changed"),
        "unexpected replacement rejection: {error}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn exact_writable_file_capability_carves_read_only_parent_from_writable_artifact_root() {
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("worktree");
    let incoming = temp.path().join("incoming");
    let carrier = incoming.join("worker-journals");
    let journal = carrier.join("worker-a.jsonl");
    let sibling = carrier.join("sibling");
    fs::create_dir(&workspace).expect("workspace");
    fs::create_dir_all(&carrier).expect("journal carrier");
    fs::write(&journal, []).expect("journal");
    fs::write(&sibling, []).expect("sibling");
    let held_journal = Arc::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&journal)
            .expect("held journal capability"),
    );

    let profile = ExternalCodexProfile::read_write(&workspace)
        .with_visible_read_write_file_capability(&journal, held_journal)
        .expect("exact writable journal")
        .with_writable_artifact_root(&incoming);
    let spec = ProcessSpec::direct(
        "exact writable file parent boundary",
        PathBuf::from("/bin/true"),
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve exact writable file sandbox")
        .expect("resolved sandbox");

    for (path, expected) in [
        (&incoming, SandboxMountAccess::ReadWrite),
        (&carrier, SandboxMountAccess::ReadOnly),
        (&sibling, SandboxMountAccess::ReadOnly),
        (&journal, SandboxMountAccess::ReadWrite),
    ] {
        assert_eq!(
            sandbox
                .effective_path_access(path)
                .expect("effective path access"),
            Some(expected),
            "unexpected access for {}",
            path.display()
        );
    }
    for (path, access) in [
        (&incoming, SandboxMountAccess::ReadWrite),
        (&carrier, SandboxMountAccess::ReadOnly),
        (&journal, SandboxMountAccess::ReadWrite),
    ] {
        assert!(
            sandbox
                .mount_checks
                .iter()
                .any(|check| check.path == *path && check.access == access),
            "missing {access:?} mount check for {}",
            path.display()
        );
    }

    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(
        &mut command,
        &sandbox,
        Path::new("/run/user/1000/mars-test-runtime"),
    );
    let arguments = command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<BTreeSet<_>>();
    assert!(arguments.contains(&format!("--property=ReadOnlyPaths={}", carrier.display())));
    assert!(!arguments.contains(&format!(
        "--property=BindReadOnlyPaths={}",
        carrier.display()
    )));
    assert!(arguments.contains(&format!("--property=BindPaths={}", journal.display())));
    assert!(arguments.contains(&format!("--property=ReadWritePaths={}", journal.display())));
}

#[cfg(target_os = "linux")]
#[test]
fn nested_codex_profile_appends_exact_journal_while_outer_keeps_parent_nonwritable() {
    use std::os::unix::fs::PermissionsExt;

    const CHILD_ENV: &str = "MARS_TEST_NESTED_CODEX_JOURNAL_CHILD";
    const JOURNAL_ENV: &str = "MARS_TEST_NESTED_CODEX_JOURNAL_PATH";
    const JOURNAL_PARENT_ENV: &str = "MARS_TEST_NESTED_CODEX_JOURNAL_PARENT";
    const TEST_NAME: &str = "process_runner::tests::nested_codex_profile_appends_exact_journal_while_outer_keeps_parent_nonwritable";

    if env::var_os(CHILD_ENV).is_some() {
        let journal = PathBuf::from(env::var_os(JOURNAL_ENV).expect("journal fixture"));
        let journal_parent =
            PathBuf::from(env::var_os(JOURNAL_PARENT_ENV).expect("journal parent fixture"));
        let mut file = OpenOptions::new()
            .append(true)
            .open(&journal)
            .expect("append exact journal through both sandboxes");
        file.write_all(b"{\"command\":[\"probe\"],\"cwd\":\".\",\"start_timestamp\":\"s\",\"end_timestamp\":\"e\",\"changed_paths\":[]}\n")
            .expect("write exact journal entry");
        assert!(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(journal_parent.join("sibling"))
                .is_err(),
            "the journal carrier parent must remain nonwritable"
        );
        return;
    }

    skip_without_containment!();
    if !strict_backend_available_for_tests() {
        return;
    }

    if nix_store_path_helper("env").is_none() {
        eprintln!("SKIP process_runner::tests::nested_codex_profile_appends_exact_journal_while_outer_keeps_parent_nonwritable: no trusted executable 'env' in an absolute Nix-store PATH entry");
        return;
    }

    let temp = tempfile::tempdir().expect("journal containment tempdir");
    let workspace = temp.path().join("worktree");
    let incoming = temp.path().join("incoming");
    let journal_parent = incoming.join("worker-journals");
    fs::create_dir(&workspace).expect("workspace");
    fs::create_dir_all(&journal_parent).expect("journal carrier");
    fs::set_permissions(&journal_parent, fs::Permissions::from_mode(0o700))
        .expect("journal carrier mode");
    for name in [".git", ".agents", ".codex"] {
        let path = journal_parent.join(name);
        fs::create_dir(&path).expect("protected mount target");
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .expect("protected mount target mode");
    }
    let journal = journal_parent.join("worker-a.jsonl");
    fs::write(&journal, []).expect("journal leaf");
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o600)).expect("journal mode");
    let held_journal = Arc::new(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&journal)
            .expect("held journal capability"),
    );

    let codex = trusted_system_executable(
        "codex",
        &[
            "/run/current-system/sw/bin/codex",
            "/usr/bin/codex",
            "/bin/codex",
        ],
    )
    .expect("trusted Codex executable");
    let test_binary = env::current_exe().expect("current test executable");
    let filesystem_permissions = format!(
        "permissions.mars_external_codex.filesystem={{\":minimal\"=\"read\",\":workspace_roots\"={{\".\"=\"write\"}},{}=\"write\",{}=\"read\"}}",
        toml_test_string(&journal_parent),
        toml_test_string(&test_binary)
    );
    let argv = vec![
        OsString::from("-c"),
        OsString::from("default_permissions=\"mars_external_codex\""),
        OsString::from("-c"),
        OsString::from("permissions.mars_external_codex.network={enabled=false}"),
        OsString::from("-c"),
        OsString::from(filesystem_permissions),
        OsString::from("sandbox"),
        OsString::from("-P"),
        OsString::from("mars_external_codex"),
        OsString::from("-C"),
        workspace.as_os_str().to_os_string(),
        OsString::from("--"),
        test_binary.as_os_str().to_os_string(),
        OsString::from("--exact"),
        OsString::from(TEST_NAME),
        OsString::from("--nocapture"),
    ];
    let environment = BTreeMap::from([
        (CHILD_ENV.to_string(), "1".to_string()),
        (JOURNAL_ENV.to_string(), journal.display().to_string()),
        (
            JOURNAL_PARENT_ENV.to_string(),
            journal_parent.display().to_string(),
        ),
        ("TMPDIR".to_string(), "/tmp".to_string()),
    ]);
    let profile = ExternalCodexProfile::read_write(&workspace)
        .with_visible_read_write_file_capability(&journal, held_journal)
        .expect("outer exact-file capability")
        .with_visible_read_only_file(&test_binary)
        .with_writable_artifact_root(&incoming);
    let output = run_process(
        ProcessSpec::direct(
            "nested Codex exact worker-journal probe",
            codex,
            argv,
            &workspace,
            8 * 1024,
        )
        .with_environment(EnvironmentMode::InheritAndSet(environment))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT))
        .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile)),
    )
    .expect("run nested Codex journal probe");

    assert!(
        output.status.is_some_and(|status| status.success()),
        "nested probe failed: {output:#?}"
    );
    assert!(output.safety_evidence_verified());
    assert!(fs::read(&journal)
        .expect("captured journal")
        .starts_with(b"{\"command\":[\"probe\"]"));
    assert!(!journal_parent.join("sibling").exists());
}

#[cfg(target_os = "linux")]
fn toml_test_string(path: &Path) -> String {
    let value = path.to_string_lossy();
    format!("\"{}\"", value.replace('\\', "\\\\").replace('\"', "\\\""))
}

#[cfg(target_os = "linux")]
#[test]
fn external_codex_outer_sandbox_enforces_control_and_report_write_boundaries() {
    const CHILD_ENV: &str = "MARS_TEST_EXTERNAL_CODEX_WRITE_BOUNDARY_CHILD";
    const ASSIGNED_PATH_ENV: &str = "MARS_TEST_EXTERNAL_CODEX_ASSIGNED_PATH";
    const REPORT_PATH_ENV: &str = "MARS_TEST_EXTERNAL_CODEX_REPORT_PATH";
    const PROTECTED_PATH_ENVS: &[&str] = &[
        "MARS_TEST_EXTERNAL_CODEX_PROTECTED_0",
        "MARS_TEST_EXTERNAL_CODEX_PROTECTED_1",
        "MARS_TEST_EXTERNAL_CODEX_PROTECTED_2",
        "MARS_TEST_EXTERNAL_CODEX_PROTECTED_3",
        "MARS_TEST_EXTERNAL_CODEX_PROTECTED_4",
        "MARS_TEST_EXTERNAL_CODEX_PROTECTED_5",
        "MARS_TEST_EXTERNAL_CODEX_PROTECTED_6",
        "MARS_TEST_EXTERNAL_CODEX_PROTECTED_7",
    ];

    if env::var_os(CHILD_ENV).is_some() {
        let protected = PROTECTED_PATH_ENVS
            .iter()
            .map(|name| PathBuf::from(env::var_os(name).expect("protected-path fixture")))
            .collect::<Vec<_>>();
        for path in protected {
            assert!(
                fs::write(&path, b"forbidden mutation\n").is_err(),
                "outer sandbox allowed a protected write to {}",
                path.display()
            );
        }
        let assigned =
            PathBuf::from(env::var_os(ASSIGNED_PATH_ENV).expect("assigned-path fixture"));
        let report = PathBuf::from(env::var_os(REPORT_PATH_ENV).expect("report-path fixture"));
        fs::write(assigned, b"assigned writable\n").expect("write ordinary assigned file");
        fs::write(report, b"incoming writable\n").expect("write designated incoming report");
        return;
    }
    skip_without_containment!();

    if !strict_backend_available_for_tests() {
        return;
    }

    let test_binary = env::current_exe().expect("current test executable");
    let test_output_root = test_binary
        .parent()
        .and_then(Path::parent)
        .expect("test output root");
    let temp = tempfile::tempdir_in(test_output_root).expect("test output tempdir");
    let primary = temp.path().join("primary");
    let primary_git = primary.join(".git");
    let common_state = primary_git.join("maco/state");
    let workspace = temp.path().join("worktree");
    let permanent_control = workspace.join(".mars/control");
    let cache_control = workspace.join(".mars-cache/state");
    let codex_control = workspace.join(".codex/state");
    let policy_control = workspace.join(".agents/policy.md");
    let git_marker = workspace.join(".git");
    let ignore_control = workspace.join(".gitignore");
    let assigned = workspace.join("src/assigned.txt");
    let incoming = temp.path().join("incoming");
    let report = incoming.join("report.txt");
    create_linked_git_fixture(temp.path(), &workspace);
    fs::create_dir_all(&common_state).expect("common claim state");
    fs::create_dir_all(workspace.join(".mars")).expect("MARS control root");
    fs::create_dir_all(workspace.join(".mars-cache")).expect("MARS cache root");
    fs::create_dir_all(workspace.join(".codex")).expect("Codex control root");
    fs::create_dir_all(workspace.join(".agents")).expect("policy control root");
    fs::create_dir_all(workspace.join("src")).expect("assigned source root");
    fs::create_dir(&incoming).expect("incoming report root");
    let primary_config = fs::read(primary_git.join("config")).expect("primary config");
    fs::write(common_state.join("claims.json"), "common-state\n").expect("common state");
    fs::write(&permanent_control, "MARS control\n").expect("MARS control");
    fs::write(&cache_control, "cache control\n").expect("cache control");
    fs::write(&codex_control, "Codex control\n").expect("Codex control");
    fs::write(&policy_control, "policy control\n").expect("policy control");
    fs::write(&ignore_control, "ignore control\n").expect("ignore control");
    fs::write(&assigned, "assigned original\n").expect("assigned file");

    let protected = [
        primary_git.join("config"),
        common_state.join("claims.json"),
        git_marker.clone(),
        permanent_control.clone(),
        cache_control.clone(),
        codex_control.clone(),
        policy_control.clone(),
        ignore_control.clone(),
    ];
    let mut environment = BTreeMap::new();
    environment.insert(CHILD_ENV.to_string(), "1".to_string());
    for (name, path) in PROTECTED_PATH_ENVS.iter().zip(&protected) {
        environment.insert((*name).to_string(), path.display().to_string());
    }
    environment.insert(
        ASSIGNED_PATH_ENV.to_string(),
        assigned.display().to_string(),
    );
    environment.insert(REPORT_PATH_ENV.to_string(), report.display().to_string());
    let profile = ExternalCodexProfile::read_write(&workspace)
        .with_visible_read_only_file(&test_binary)
        .with_visible_read_only_root(workspace.join(".mars"))
        .with_visible_read_only_root(workspace.join(".mars-cache"))
        .with_visible_read_only_root(workspace.join(".codex"))
        .with_visible_read_only_root(workspace.join(".agents"))
        .with_visible_read_only_file(&git_marker)
        .with_visible_read_only_file(&ignore_control)
        .with_writable_artifact_root(&incoming)
        .with_hidden_root(&primary);
    let unit_capture = TestSystemdUnitNameCapture::start();
    let output = run_process(
        ProcessSpec::direct(
            "ExternalCodex live write-boundary probe",
            env::current_exe().expect("current test executable"),
            [
                OsString::from("--exact"),
                OsString::from(
                    "process_runner::tests::external_codex_outer_sandbox_enforces_control_and_report_write_boundaries",
                ),
            ],
            &workspace,
            4 * 1024,
        )
        .with_environment(EnvironmentMode::InheritAndSet(environment))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT))
        .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile)),
    );
    let unit_names = unit_capture.finish();
    let output = output.expect("run ExternalCodex live write-boundary probe");

    assert!(
        output.status.is_some_and(|status| status.success()),
        "ExternalCodex write-boundary child failed: {}",
        String::from_utf8_lossy(output.stderr.as_bytes())
    );
    assert!(output.safety_evidence_verified());
    assert_eq!(
        output.side_effects,
        SideEffectConfinementEvidence::Verified(SideEffectConfinementProfileKind::ExternalCodex)
    );
    assert_eq!(
        fs::read(primary_git.join("config")).expect("primary config evidence"),
        primary_config
    );
    assert_eq!(
        fs::read_to_string(common_state.join("claims.json")).expect("common state evidence"),
        "common-state\n"
    );
    for (path, expected) in [
        (&permanent_control, "MARS control\n"),
        (&cache_control, "cache control\n"),
        (&codex_control, "Codex control\n"),
        (&policy_control, "policy control\n"),
        (&ignore_control, "ignore control\n"),
    ] {
        assert_eq!(
            fs::read_to_string(path).expect("protected control evidence"),
            expected
        );
    }
    assert!(fs::read_to_string(&git_marker)
        .expect("linked-worktree marker evidence")
        .starts_with("gitdir: "));
    assert_eq!(
        fs::read_to_string(&assigned).expect("assigned write evidence"),
        "assigned writable\n"
    );
    assert_eq!(
        fs::read_to_string(&report).expect("incoming report evidence"),
        "incoming writable\n"
    );
    assert!(
        !unit_names.is_empty(),
        "strict run allocated no systemd unit"
    );
    assert_systemd_units_have_no_residue(&unit_names);
}

#[cfg(target_os = "linux")]
#[test]
fn external_grok_unix_stream_initialization_preserves_codex_and_write_boundaries() {
    use std::os::unix::net::UnixStream;

    const MODE_FILE: &str = ".mars-external-grok-unix-stream-mode";
    const MARKER_FILE: &str = "initialized.txt";
    const PROTECTED_FILE: &str = "outside-worktree.txt";

    // The strict guardian starts from `env -i`; keep this nested test independent of screened
    // `MARS_TEST_*` propagation by carrying its mode in the already-confined managed worktree.
    let current_dir = env::current_dir().expect("current test directory");
    let mode_file = current_dir.join(MODE_FILE);
    if mode_file.is_file() {
        let mode = fs::read_to_string(&mode_file).expect("runtime mode fixture");
        let mode = mode.trim();
        let marker = current_dir.join(MARKER_FILE);
        let protected = current_dir
            .parent()
            .expect("managed worktree parent")
            .join(PROTECTED_FILE);
        assert_eq!(
            fs::read_to_string(&protected).expect("read bound host fixture"),
            "protected\n"
        );
        assert!(
            fs::write(&protected, "forbidden\n").is_err(),
            "{mode} profile wrote outside its managed worktree"
        );
        match mode {
            "offline" => {
                let error = UnixStream::pair()
                    .expect_err("offline profile must continue to reject AF_UNIX socket pairs");
                assert_eq!(error.raw_os_error(), Some(libc::EPERM));
                fs::write(marker, "eperm\n").expect("write AF_UNIX denial evidence");
            }
            "codex" | "grok" => {
                let (left, right) =
                    UnixStream::pair().expect("external runtime must admit local Unix streams");
                drop((left, right));
                fs::write(marker, "initialized\n").expect("write worktree evidence");
            }
            other => panic!("unexpected runtime mode {other}"),
        }
        return;
    }
    skip_without_containment!();

    let test_binary = env::current_exe().expect("current test executable");
    let test_output_root = test_binary
        .parent()
        .and_then(Path::parent)
        .expect("test output root");
    let temp = tempfile::tempdir_in(test_output_root).expect("test output tempdir");
    let codex_worktree = temp.path().join("codex-worktree");
    let grok_worktree = temp.path().join("grok-worktree");
    fs::create_dir(&codex_worktree).expect("Codex worktree");
    fs::create_dir(&grok_worktree).expect("Grok worktree");
    let protected = temp.path().join(PROTECTED_FILE);
    fs::write(&protected, "protected\n").expect("protected fixture");

    let run_case = |mode: &str,
                    worktree: &Path,
                    side_effects: SideEffectConfinementProfile|
     -> ProcessOutput {
        fs::write(worktree.join(MODE_FILE), mode).expect("runtime mode fixture");
        let output = run_process(
            ProcessSpec::direct(
                format!("External{mode} UnixStream initialization probe"),
                &test_binary,
                [
                    OsString::from("--exact"),
                    OsString::from(
                        "process_runner::tests::external_grok_unix_stream_initialization_preserves_codex_and_write_boundaries",
                    ),
                ],
                worktree,
                4 * 1024,
            )
            .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
            .with_stdin(StdinMode::Null)
            .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT))
            .with_side_effect_confinement(side_effects),
        )
        .unwrap_or_else(|error| panic!("run External{mode} UnixStream probe: {error}"));
        assert!(
            output.status.is_some_and(|status| status.success()),
            "External{mode} UnixStream child failed: {output:#?}"
        );
        assert!(output.safety_evidence_verified());
        output
    };

    let unit_capture = TestSystemdUnitNameCapture::start();
    let codex_output = run_case(
        "codex",
        &codex_worktree,
        SideEffectConfinementProfile::ExternalCodex(
            ExternalCodexProfile::read_write(&codex_worktree)
                .with_visible_read_only_file(&test_binary)
                .with_visible_read_only_file(&protected),
        ),
    );
    assert_eq!(
        codex_output.side_effects,
        SideEffectConfinementEvidence::Verified(SideEffectConfinementProfileKind::ExternalCodex)
    );
    assert_eq!(
        fs::read_to_string(codex_worktree.join(MARKER_FILE))
            .expect("Codex initialization evidence"),
        "initialized\n"
    );

    let grok_output = run_case(
        "grok",
        &grok_worktree,
        SideEffectConfinementProfile::ExternalGrok(
            ExternalGrokProfile::read_write(&grok_worktree)
                .with_visible_read_only_file(&test_binary)
                .with_visible_read_only_file(&protected),
        ),
    );
    assert_eq!(
        grok_output.side_effects,
        SideEffectConfinementEvidence::Verified(SideEffectConfinementProfileKind::ExternalGrok)
    );
    assert_eq!(
        fs::read_to_string(grok_worktree.join(MARKER_FILE)).expect("Grok initialization evidence"),
        "initialized\n"
    );

    let offline_worktree = temp.path().join("offline-worktree");
    fs::create_dir(&offline_worktree).expect("offline worktree");
    let offline_output = run_case(
        "offline",
        &offline_worktree,
        SideEffectConfinementProfile::StrictOfflineWorkspace(
            StrictOfflineWorkspaceProfile::read_write(&offline_worktree)
                .with_visible_read_only_file(&test_binary)
                .with_visible_read_only_file(&protected),
        ),
    );
    assert_eq!(
        offline_output.side_effects,
        SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::StrictOfflineWorkspace
        )
    );
    assert_eq!(
        fs::read_to_string(offline_worktree.join("initialized.txt"))
            .expect("offline AF_UNIX denial evidence"),
        "eperm\n"
    );
    assert_eq!(
        fs::read_to_string(&protected).expect("protected evidence"),
        "protected\n"
    );
    let unit_names = unit_capture.finish();
    assert_eq!(
        unit_names.len(),
        3,
        "Codex, Grok, and offline strict runs must each allocate one systemd unit"
    );
    assert_systemd_units_have_no_residue(&unit_names);
}

#[cfg(target_os = "linux")]
#[test]
fn mountinfo_parser_decodes_paths_and_rejects_malformed_or_oversized_input() {
    let parsed = parse_sandbox_mountinfo(
        b"10 1 8:1 / / rw,relatime - ext4 /dev/root rw\n\
              11 10 8:1 /repo/policy /repo/work\\040tree/policy rw - ext4 /dev/root rw\n",
    )
    .expect("synthetic mountinfo");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[1].root, PathBuf::from("/repo/policy"));
    assert_eq!(
        parsed[1].mount_point,
        PathBuf::from("/repo/work tree/policy")
    );
    assert!(parse_sandbox_mountinfo(b"10 1 8:1 / /\n").is_err());
    assert!(
        parse_sandbox_mountinfo(b"10 1 8:1 /bad\\escape /point rw - ext4 /dev/root rw\n").is_err()
    );
    let oversized = vec![b'x'; MAX_SANDBOX_MOUNTINFO_LINE_BYTES + 1];
    assert!(parse_sandbox_mountinfo(&oversized).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn projected_home_hardlinks_resolve_without_host_authority() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let home = fs::canonicalize(temp.path())?.join("home");
    fs::create_dir_all(home.join("repo"))?;
    assert_projected_home_hardlink_resolution(&home)
}

#[cfg(target_os = "linux")]
fn assert_projected_home_hardlink_resolution(home: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;

    let workspace = home.join("repo");
    let _repository = git2::Repository::init(&workspace).map_err(io::Error::other)?;
    let registry = home.join(crate::machine_global::REPOSITORY_STATE_REGISTRY_BASENAME);
    assert!(!registry.exists());
    let ordinary = workspace.join("ordinary");
    let ordinary_alias = workspace.join("ordinary-alias");
    fs::write(&ordinary, "ordinary repository data")?;
    fs::hard_link(&ordinary, &ordinary_alias)?;
    assert_eq!(fs::metadata(&ordinary)?.nlink(), 2);
    let profile = StrictOfflineWorkspaceProfile::read_write(&workspace).with_hidden_root(&registry);
    let spec = ProcessSpec::direct(
        "projected home hard-link scope",
        "/usr/bin/true",
        Vec::<OsString>::new(),
        &workspace,
        1024,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        profile.clone(),
    ));
    let sandbox = resolve_systemd_sandbox(&spec)?
        .ok_or_else(|| io::Error::other("missing resolved confinement"))?;
    assert!(sandbox
        .git_metadata_projections
        .iter()
        .any(|projection| projection.target == home && projection.synthetic_only));
    assert!(!sandbox.host_read_only_roots().any(|root| root == home));
    assert_eq!(sandbox.effective_host_path_access(home)?, None);
    for file in [&ordinary, &ordinary_alias] {
        assert_eq!(
            sandbox.effective_host_path_access(file)?,
            Some(SandboxMountAccess::ReadWrite)
        );
    }
    sandbox.verify_path_identities()?;

    // Both an exact host-backed file and a real read-only directory below the
    // carrier must still reject a writable alias of the protected inode.
    let policy_root = workspace.join("policy");
    fs::create_dir(&policy_root)?;
    let policy = policy_root.join("policy.md");
    fs::write(&policy, "protected repository policy")?;
    fs::hard_link(&policy, workspace.join("policy-alias.md"))?;
    for profile in [
        profile.clone().with_visible_read_only_file(&policy),
        profile.with_visible_read_only_root(&policy_root),
    ] {
        let protected_spec = spec.clone().with_side_effect_confinement(
            SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
        );
        let error = resolve_systemd_sandbox(&protected_spec)
            .err()
            .expect("host-backed read-only input must reject a writable hard-link alias");
        assert!(
            error
                .to_string()
                .contains("protected read-only sandbox file has a writable hard-link alias"),
            "unexpected protected-file rejection: {error}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_host_view_resolves_projected_home_with_hidden_absent_registry() -> io::Result<()> {
    if !Path::new("/nix/store").is_dir() {
        eprintln!(
            "SKIP process_runner::tests::isolated_host_view_resolves_projected_home_with_hidden_absent_registry: /nix/store directory is absent"
        );
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let home = fs::canonicalize(temp.path())?.join("home");
    let workspace = home.join("projects/repo");
    fs::create_dir_all(&workspace)?;
    let _repository = git2::Repository::init(&workspace).map_err(io::Error::other)?;
    let registry = home.join(crate::machine_global::REPOSITORY_STATE_REGISTRY_BASENAME);
    assert!(!registry.exists());

    let profile = StrictOfflineWorkspaceProfile::read_only(&workspace)
        .with_visible_read_only_root("/nix/store")
        .with_hidden_root(&registry)
        .with_isolated_host_view();
    let spec = ProcessSpec::direct(
        "isolated projected home review",
        PathBuf::from("/nix/store/reviewer-fixture"),
        Vec::<OsString>::new(),
        &workspace,
        1024,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        profile.clone(),
    ));
    let sandbox = resolve_systemd_sandbox(&spec)?
        .ok_or_else(|| io::Error::other("missing resolved confinement"))?;
    assert!(sandbox.isolated_host_view);
    assert!(sandbox
        .git_metadata_projections
        .iter()
        .any(|projection| projection.target == home && projection.synthetic_only));
    sandbox.verify_path_identities()?;

    let external_parent = fs::canonicalize(temp.path())?.join("external");
    let visible_input = external_parent.join("input");
    fs::create_dir_all(&visible_input)?;
    for overlapping in [
        profile.clone().with_visible_read_only_root(&home),
        profile
            .clone()
            .with_visible_read_only_root(&visible_input)
            .with_hidden_root(&external_parent),
    ] {
        let overlap_spec = spec.clone().with_side_effect_confinement(
            SideEffectConfinementProfile::StrictOfflineWorkspace(overlapping),
        );
        let error = resolve_systemd_sandbox(&overlap_spec)
            .err()
            .expect("host-backed isolated-view overlap must still be rejected");
        assert!(
            error
                .to_string()
                .contains("isolated host view refuses overlapping visible and inaccessible roots"),
            "unexpected isolated-view rejection: {error}"
        );
    }

    let hidden_workspace_spec = spec.with_side_effect_confinement(
        SideEffectConfinementProfile::StrictOfflineWorkspace(profile.with_hidden_root(&home)),
    );
    let hidden_workspace_error = resolve_systemd_sandbox(&hidden_workspace_spec)
        .err()
        .expect("hiding workspace ancestor must still fail early");
    assert!(
        hidden_workspace_error
            .to_string()
            .contains("a durable hidden root would hide the workspace or current directory"),
        "unexpected hidden-workspace rejection: {hidden_workspace_error}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn projected_home_hardlinks_resolve_with_separately_mounted_repository() -> io::Result<()> {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};

    const CHILD_HOME: &str = "MARS_TEST_PROJECTED_HOME_MOUNT";
    if let Some(home) = env::var_os(CHILD_HOME) {
        // Only the re-executed test child enters this branch, in its own user
        // and private mount namespaces. The parent owns fixture cleanup.
        let home = PathBuf::from(home);
        let workspace = home.join("repo");
        let target = std::ffi::CString::new(workspace.as_os_str().as_bytes())?;
        // SAFETY: the C strings stay live, and the mount is confined to the
        // child's private namespace and the parent's dedicated empty fixture.
        let result = unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                target.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NODEV | libc::MS_NOSUID,
                c"size=4m".as_ptr().cast(),
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        assert_ne!(fs::metadata(&home)?.dev(), fs::metadata(&workspace)?.dev());
        let _runtime = git_metadata_projection::TestRuntimeRoot::new()?;
        return assert_projected_home_hardlink_resolution(&home);
    }

    let temp = tempfile::tempdir()?;
    let home = fs::canonicalize(temp.path())?.join("home");
    fs::create_dir_all(home.join("repo"))?;
    let Some(unshare) = ["/usr/bin/unshare", "/bin/unshare"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
    else {
        eprintln!("SKIP mounted repository regression: unshare is unavailable");
        return Ok(());
    };
    let output = Command::new(unshare)
        .args(["--user", "--map-root-user", "--mount", "--propagation", "private", "--"])
        .arg(env::current_exe()?)
        .args([
            "--exact",
            "process_runner::tests::projected_home_hardlinks_resolve_with_separately_mounted_repository",
            "--nocapture",
        ])
        .env(CHILD_HOME, &home)
        .env("LC_ALL", "C")
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success()
        && stderr.contains("unshare: unshare failed: Operation not permitted")
    {
        eprintln!("SKIP mounted repository regression: user/mount namespaces are unavailable");
        return Ok(());
    }
    assert!(
        output.status.success(),
        "mounted repository regression failed: {}\n{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn projected_home_scaffolding_preserves_host_mount_authority_checks() -> io::Result<()> {
    let _runtime = git_metadata_projection::TestRuntimeRoot::new()?;
    for (device_minor, backing) in [(2, "/"), (1, "/repositories/project")] {
        for host_home_authority in [false, true] {
            let temp = tempfile::tempdir()?;
            let home = fs::canonicalize(temp.path())?.join("home");
            let workspace = home.join("repo");
            fs::create_dir_all(workspace.join("policy"))?;
            fs::create_dir(home.join("state"))?;
            let mut sandbox = program_visibility_sandbox(&workspace);
            if host_home_authority {
                sandbox.visible_read_only_roots.push(home.clone());
            }
            sandbox.git_metadata_projections = git_metadata_projection::prepare(
                &workspace,
                &[home.join(crate::machine_global::REPOSITORY_STATE_REGISTRY_BASENAME)],
                &mut sandbox.visible_read_only_roots,
                &mut sandbox.visible_read_only_files,
                &mut sandbox.visible_read_write_roots,
                &mut sandbox.visible_read_write_files,
                std::iter::once(workspace.clone()),
            )?;
            assert_eq!(sandbox.git_metadata_projections.len(), 1);
            assert_eq!(
                sandbox.git_metadata_projections[0].synthetic_only,
                !host_home_authority
            );
            let mountinfo = vec![
                SandboxMountInfo {
                    mount_id: 10,
                    device_major: 8,
                    device_minor: 1,
                    root: PathBuf::from("/"),
                    mount_point: PathBuf::from("/"),
                },
                SandboxMountInfo {
                    mount_id: 11,
                    device_major: 8,
                    device_minor,
                    root: PathBuf::from(backing),
                    mount_point: workspace.clone(),
                },
                // This unrequested host mount is covered only by scaffolding.
                SandboxMountInfo {
                    mount_id: 12,
                    device_major: 8,
                    device_minor,
                    root: PathBuf::from(backing),
                    mount_point: home.join("unrequested"),
                },
            ];
            if host_home_authority {
                assert!(verify_sandbox_mount_alias_conflicts(&sandbox, &mountinfo).is_err());
                continue;
            }
            verify_sandbox_mount_alias_conflicts(&sandbox, &mountinfo)?;
            assert_eq!(sandbox.effective_host_path_access(&home)?, None);
            assert_eq!(
                sandbox.effective_path_access(&home)?,
                Some(SandboxMountAccess::ReadOnly)
            );
            let unrequested_program = home.join("unrequested/bin/tool");
            assert!(!sandbox.explicitly_binds_program(&unrequested_program));
            assert!(sandbox.explicitly_binds_program(&workspace.join("bin/tool")));

            // Filtering a synthetic target must not erase a genuine ancestor's
            // authority over that same host path.
            let ancestor = home.parent().unwrap().to_path_buf();
            sandbox.visible_read_only_roots.push(ancestor);
            assert_eq!(
                sandbox.effective_host_path_access(&home)?,
                Some(SandboxMountAccess::ReadOnly)
            );
            assert!(sandbox.explicitly_binds_program(&unrequested_program));
            sandbox.visible_read_only_roots.pop();

            // Repository inputs and real external-state authorities retain
            // their checks against workspace, writable-root and artifact aliases.
            for authority in [workspace.join("policy"), home.join("state")] {
                sandbox.visible_read_only_roots.push(authority.clone());
                let (major, minor, root) = sandbox_mount_backing_region(&authority, &mountinfo)?;
                for alias in [
                    workspace.join("alias"),
                    home.join("writable"),
                    home.join("artifacts"),
                ] {
                    sandbox.visible_read_write_roots = vec![home.join("writable")];
                    sandbox.writable_artifact_roots = vec![home.join("artifacts")];
                    verify_sandbox_mount_alias_conflicts(&sandbox, &mountinfo)?;
                    let mut aliased_mountinfo = mountinfo.clone();
                    aliased_mountinfo.push(SandboxMountInfo {
                        mount_id: 13,
                        device_major: major,
                        device_minor: minor,
                        root: root.clone(),
                        mount_point: alias,
                    });
                    let error = verify_sandbox_mount_alias_conflicts(&sandbox, &aliased_mountinfo)
                        .expect_err("host-backed authority must reject writable mount aliases");
                    assert!(error.to_string().contains("mount identity conflict"));
                }
                sandbox.visible_read_write_roots.clear();
                sandbox.writable_artifact_roots.clear();
                sandbox.visible_read_only_roots.pop();
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn same_filesystem_mount_identity_rejects_rw_aliases_and_nested_conflicts() {
    let workspace = PathBuf::from("/repo/worktree");
    let policy_root = workspace.join(".agents");
    let protected_file = workspace.join(".git");
    let exception = policy_root.join("docs/worker.md");
    let incoming = PathBuf::from("/run/mars/incoming");
    let sandbox = ResolvedSystemdSandbox {
        git_metadata_projections: Vec::new(),
        writable_private_git_projections: Vec::new(),
        public_system_aliases: Vec::new(),
        read_only_input_snapshots: Vec::new(),
        kind: SideEffectConfinementProfileKind::ExternalCodex,
        workspace_root: workspace.clone(),
        current_dir: workspace.clone(),
        workspace_access: WorkspaceAccess::ReadWrite,
        visible_read_only_roots: vec![policy_root.clone()],
        visible_read_only_files: vec![protected_file.clone()],
        visible_read_write_roots: Vec::new(),
        visible_read_write_files: vec![exception.clone()],
        external_codex_writable_file_capabilities: Vec::new(),
        external_managed_read_only_file_capabilities: Vec::new(),
        gemini_online_read_only_file_bindings: Vec::new(),
        writable_artifact_roots: vec![incoming.clone()],
        hidden_roots: Vec::new(),
        isolated_host_view: false,
        resource_limits: ProcessResourceLimits::default(),
        path_identities: Vec::new(),
        mount_checks: Vec::new(),
    };
    let base = b"10 1 8:1 / / rw,relatime - ext4 /dev/root rw\n";

    let mut alias = base.to_vec();
    alias.extend_from_slice(
        b"11 10 8:1 /repo/worktree/.git /repo/worktree/alias rw - ext4 /dev/root rw\n",
    );
    let alias_mountinfo = parse_sandbox_mountinfo(&alias).expect("alias mountinfo");
    let error = verify_sandbox_mount_alias_conflicts(&sandbox, &alias_mountinfo)
        .expect_err("same-filesystem writable alias");
    assert!(error.to_string().contains("mount identity conflict"));

    let mut artifact_alias = base.to_vec();
    artifact_alias.extend_from_slice(
        b"12 10 8:1 /repo/worktree/.agents /run/mars/incoming rw - ext4 /dev/root rw\n",
    );
    let artifact_mountinfo =
        parse_sandbox_mountinfo(&artifact_alias).expect("artifact alias mountinfo");
    assert!(
        verify_sandbox_mount_alias_conflicts(&sandbox, &artifact_mountinfo).is_err(),
        "incoming artifact alias to protected policy root must fail closed"
    );

    let mut nested_exception = base.to_vec();
    nested_exception.extend_from_slice(
            b"13 10 8:1 /repo/worktree/.git /repo/worktree/.agents/docs/worker.md rw - ext4 /dev/root rw\n",
        );
    let nested_mountinfo = parse_sandbox_mountinfo(&nested_exception).expect("nested mountinfo");
    assert!(
        verify_sandbox_mount_alias_conflicts(&sandbox, &nested_mountinfo).is_err(),
        "writable exception mounted over protected content must fail closed"
    );

    let ordinary_mountinfo = parse_sandbox_mountinfo(base).expect("ordinary mountinfo");
    verify_sandbox_mount_alias_conflicts(&sandbox, &ordinary_mountinfo)
        .expect("ordinary direct RO/RW nesting");
}

#[cfg(target_os = "linux")]
#[test]
fn ordinary_external_codex_exact_path_properties_reject_drift() {
    let sandbox = ResolvedSystemdSandbox {
        git_metadata_projections: Vec::new(),
        writable_private_git_projections: Vec::new(),
        public_system_aliases: Vec::new(),
        read_only_input_snapshots: Vec::new(),
        kind: SideEffectConfinementProfileKind::ExternalCodex,
        workspace_root: PathBuf::from("/worktree"),
        current_dir: PathBuf::from("/worktree"),
        workspace_access: WorkspaceAccess::ReadWrite,
        visible_read_only_roots: vec![PathBuf::from("/worktree/.mars")],
        visible_read_only_files: vec![PathBuf::from("/worktree/.git")],
        visible_read_write_roots: vec![PathBuf::from("/worktree/.agents/docs")],
        visible_read_write_files: vec![PathBuf::from("/worktree/AGENTS.md")],
        external_codex_writable_file_capabilities: Vec::new(),
        external_managed_read_only_file_capabilities: Vec::new(),
        gemini_online_read_only_file_bindings: Vec::new(),
        writable_artifact_roots: Vec::new(),
        hidden_roots: vec![PathBuf::from("/primary")],
        isolated_host_view: false,
        resource_limits: ProcessResourceLimits::default(),
        path_identities: Vec::new(),
        mount_checks: Vec::new(),
    };
    let runtime = Path::new("/run/user/1000/mars-process");
    let mut inaccessible = BTreeSet::from([PathBuf::from("/primary")]);
    inaccessible.extend(known_sensitive_socket_paths());
    let exact = BTreeMap::from([
        (
            "InaccessiblePaths".to_string(),
            joined_property_paths(&inaccessible),
        ),
        (
            "ReadOnlyPaths".to_string(),
            "/worktree/.git /worktree/.mars".to_string(),
        ),
        (
            "BindReadOnlyPaths".to_string(),
            "/worktree/.mars /worktree/.git".to_string(),
        ),
        (
            "ReadWritePaths".to_string(),
            "/worktree /worktree/.agents/docs /worktree/AGENTS.md /run/user/1000/mars-process"
                .to_string(),
        ),
        (
            "BindPaths".to_string(),
            "/run/user/1000/mars-process /worktree /worktree/.agents/docs /worktree/AGENTS.md"
                .to_string(),
        ),
    ]);
    verify_exact_systemd_path_properties(&sandbox, &exact, runtime)
        .expect("exact ordinary ExternalCodex properties");

    for name in [
        "ReadOnlyPaths",
        "BindReadOnlyPaths",
        "BindPaths",
        "ReadWritePaths",
        "InaccessiblePaths",
    ] {
        let mut extra = exact.clone();
        extra
            .get_mut(name)
            .expect("fixture property")
            .push_str(" /unexpected");
        let error = verify_exact_systemd_path_properties(&sandbox, &extra, runtime)
            .expect_err("unexpected effective path must fail closed");
        assert!(
            error.to_string().contains(name),
            "unexpected {name} extra-entry failure: {error}"
        );

        let mut omitted = exact.clone();
        let remaining = omitted[name]
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ");
        omitted.insert(name.to_string(), remaining);
        let error = verify_exact_systemd_path_properties(&sandbox, &omitted, runtime)
            .expect_err("omitted effective path must fail closed");
        assert!(
            error.to_string().contains(name),
            "unexpected {name} omission failure: {error}"
        );
    }

    let mut remapped = exact;
    remapped.insert(
        "BindPaths".to_string(),
        format!(
            "/worktree:/unexpected {runtime_path}",
            runtime_path = runtime.display()
        ),
    );
    let error = verify_exact_systemd_path_properties(&sandbox, &remapped, runtime)
        .expect_err("remapped writable bind must fail closed");
    assert!(error.to_string().contains("BindPaths"));
}

#[cfg(target_os = "linux")]
#[test]
fn external_claude_network_properties_require_private_loopback_and_unix_only() {
    let mut properties = BTreeMap::from([
        (
            "RestrictAddressFamilies".to_string(),
            "AF_INET AF_UNIX".to_string(),
        ),
        ("PrivateNetwork".to_string(), "yes".to_string()),
    ]);
    verify_systemd_network_properties(
        SideEffectConfinementProfileKind::ExternalClaude,
        &properties,
    )
    .expect("exact ExternalClaude private relay network properties");

    properties.insert("PrivateNetwork".to_string(), "no".to_string());
    assert!(verify_systemd_network_properties(
        SideEffectConfinementProfileKind::ExternalClaude,
        &properties,
    )
    .is_err());
    properties.insert("PrivateNetwork".to_string(), "yes".to_string());
    properties.insert(
        "RestrictAddressFamilies".to_string(),
        "AF_INET AF_INET6 AF_UNIX".to_string(),
    );
    assert!(verify_systemd_network_properties(
        SideEffectConfinementProfileKind::ExternalClaude,
        &properties,
    )
    .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn space_containing_claude_policy_root_uses_and_verifies_systemd_v255_quoting() {
    let claude_policy = Path::new("/mnt/c/Program Files/ClaudeCode");
    assert_eq!(
        systemd_path_property("InaccessiblePaths=", claude_policy, false),
        OsString::from("--property=InaccessiblePaths=\"/mnt/c/Program Files/ClaudeCode\""),
    );
    assert_eq!(
        systemd_path_property("InaccessiblePaths=", claude_policy, true),
        OsString::from("--property=InaccessiblePaths=\"-/mnt/c/Program Files/ClaudeCode\""),
    );

    let expected = BTreeSet::from([
        PathBuf::from("/etc/claude-code"),
        claude_policy.to_path_buf(),
    ]);
    let systemctl_show = "/etc/claude-code \"/mnt/c/Program Files/ClaudeCode\"";
    verify_exact_property_paths("InaccessiblePaths", systemctl_show, &expected)
        .expect("systemd v255 shell_maybe_quote output");
    require_property_path("InaccessiblePaths", systemctl_show, claude_policy)
        .expect("quoted Claude WSL policy root");

    for malformed in [
        "\"/mnt/c/Program Files/ClaudeCode",
        "\"/mnt/c/Program Files/ClaudeCode\"suffix",
        "\"/mnt/c/Program\\nFiles/ClaudeCode\"",
        "/etc/claude-code /mnt/c/Program\tFiles/ClaudeCode",
    ] {
        assert!(
            verify_exact_property_paths("InaccessiblePaths", malformed, &expected).is_err(),
            "malformed/control property must fail closed: {malformed:?}"
        );
    }

    for unsupported in [
        Path::new("/mnt/c/Program\tFiles/ClaudeCode"),
        Path::new("/mnt/c/Program\nFiles/ClaudeCode"),
        Path::new("/mnt/c/Program:Files/ClaudeCode"),
        Path::new("/mnt/c/Program\\Files/ClaudeCode"),
    ] {
        assert!(validate_systemd_hidden_root_syntax(unsupported, "hidden root").is_err());
    }
}

#[cfg(target_os = "linux")]
fn joined_property_paths(paths: &BTreeSet<PathBuf>) -> String {
    paths
        .iter()
        .map(|path| path.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "linux")]
fn systemd_unit_fixture(runtime: &Path, helper_search_path: Option<OsString>) -> SystemdUnit {
    SystemdUnit {
        _permit: SystemdUnitPermit {
            file: tempfile::tempfile().expect("private fixture permit descriptor"),
        },
        systemd_run: PathBuf::from("/usr/bin/systemd-run"),
        systemctl: PathBuf::from("/usr/bin/systemctl"),
        env_program: PathBuf::from("/usr/bin/env"),
        shell: PathBuf::from("/bin/sh"),
        sleep_program: PathBuf::from("/usr/bin/sleep"),
        stat_program: PathBuf::from("/usr/bin/stat"),
        findmnt_program: PathBuf::from("/usr/bin/findmnt"),
        helper_search_path,
        name: "mars-cursor-helper-command-fixture.service".to_string(),
        cgroup_membership: "/mars-cursor-helper-command-fixture".to_string(),
        cgroup_path: PathBuf::from("/sys/fs/cgroup/mars-cursor-helper-command-fixture"),
        active_session_tree: None,
        runtime_dir: runtime.to_path_buf(),
        client_runtime: runtime
            .parent()
            .expect("fixture runtime parent")
            .to_path_buf(),
        isolated_root: None,
        environment_file: runtime.join("environment"),
        ready_path: runtime.join("environment-ready"),
        waiting_path: runtime.join("guardian-waiting"),
        environment_fifo_path: runtime.join("environment-gate"),
        start_fifo_path: runtime.join("start-gate"),
        target_pid_path: runtime.join("target-pid"),
        owner_fifo_path: runtime.join("owner-liveness"),
        fifo_waiting_path: runtime.join("fifo-waiting"),
        sandbox_report_path: runtime.join("sandbox-mount-report"),
        owner_channel: None,
        pending_environment: None,
        prepared_native_entry: None,
        pending_runtime_files: Vec::new(),
        runtime_file_paths: Vec::new(),
        staged_codex_home: None,
        target_program_path: None,
        sandbox: None,
        sandbox_verified: false,
        prepared_read_only: None,
        pending_read_only: None,
        environment_published: false,
        environment_released: false,
        fifos_prepared: false,
        launcher_spawned: false,
        launcher_completed: false,
        observed_owned: false,
        cleaned: false,
        oom_kill_baseline: None,
    }
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_start_gate_does_not_write_after_clearance_expires() {
    let temp = tempfile::tempdir().unwrap();
    let unit = systemd_unit_fixture(&temp.path().join("runtime"), None);
    let gate_path = temp.path().join("signal");
    let mut gate = File::create(&gate_path).unwrap();
    let deadlines = ProcessDeadlines {
        elapsed: None,
        fixed: FixedProcessDeadline::default(),
    };
    let released = unit
        .signal_start_gate(
            &mut gate,
            &deadlines,
            &ProcessCancellation::new(),
            Some(Instant::now()),
        )
        .unwrap();
    assert!(!released);
    assert_eq!(fs::metadata(gate_path).unwrap().len(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_teardown_retains_staged_codex_home_files_for_the_parent() {
    let temp = tempfile::tempdir().unwrap();
    let runtime = temp.path().join("runtime");
    fs::create_dir(&runtime).unwrap();
    let home = temp.path().join("codex-home");
    fs::create_dir(&home).unwrap();
    let mut unit = systemd_unit_fixture(&runtime, None);
    unit.staged_codex_home = Some(home.clone());
    let staged_auth = home.join("auth.json");
    fs::write(&staged_auth, b"ROTATED").unwrap();
    let outside = temp.path().join("outside");
    fs::write(&outside, b"OUTSIDE").unwrap();
    let linked = home.join("linked.json");
    std::os::unix::fs::symlink(&outside, &linked).unwrap();
    let private_file = runtime.join("private-input");
    fs::write(&private_file, b"SECRET").unwrap();
    unit.runtime_file_paths.push(staged_auth.clone());
    unit.runtime_file_paths.push(linked.clone());
    unit.runtime_file_paths.push(private_file.clone());

    unit.remove_runtime_files();

    assert!(!staged_auth.exists());
    assert!(!private_file.exists());
    assert_eq!(
        take_retained_staged_codex_home_file(&staged_auth),
        Some(b"ROTATED".to_vec())
    );
    assert_eq!(take_retained_staged_codex_home_file(&staged_auth), None);
    assert_eq!(take_retained_staged_codex_home_file(&linked), None);
    assert_eq!(take_retained_staged_codex_home_file(&private_file), None);
    assert_eq!(fs::read(&outside).unwrap(), b"OUTSIDE");
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_withheld_attach_stages_retain_observed_evidence_after_rollback() {
    for stage in 0..=8 {
        let _guard = AttachTestGuard;
        let temp = tempfile::tempdir().unwrap();
        let runtime = temp.path().join("runtime");
        fs::create_dir(&runtime).unwrap();
        let mut unit = systemd_unit_fixture(&runtime, None);
        unit.cgroup_path = temp.path().join("absent-cgroup");
        // This fixture has no service. A stop of unknown ownership is a no-op;
        // rollback must still verify the absent cgroup and remove the real files.
        unit.systemctl = PathBuf::from("/bin/true");
        unit.observed_owned = stage >= 1;
        unit.fifos_prepared = stage >= 2;
        if stage >= 2 {
            fs::write(&unit.fifo_waiting_path, b"").unwrap();
        }
        if stage >= 3 {
            unit.owner_channel = Some(tempfile::tempfile().unwrap());
        }
        if stage >= 4 {
            fs::write(&unit.waiting_path, b"").unwrap();
        }
        unit.environment_published = stage >= 5;
        unit.environment_released = stage >= 6;
        if stage >= 7 {
            fs::write(&unit.ready_path, b"").unwrap();
        }
        unit.sandbox_verified = stage >= 8;
        if stage == 8 {
            // Later established flags cannot stand in for currently missing markers.
            fs::remove_file(&unit.fifo_waiting_path).unwrap();
            fs::remove_file(&unit.waiting_path).unwrap();
            fs::remove_file(&unit.ready_path).unwrap();
        }
        let private_file = runtime.join("private-input");
        fs::write(&private_file, b"SECRET").unwrap();
        unit.runtime_file_paths.push(private_file);

        let now = Instant::now();
        let operation_deadline = now + Duration::from_secs(40);
        let attach_deadline = systemd_attach_deadline(now, Some(operation_deadline)).unwrap();
        ATTACH_TEST_NOW.with(|clock| clock.set(Some(now)));
        ATTACH_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |phase| {
                if phase == "before_attach_budget_check" {
                    // Hold the fixture at precisely this observed transition until
                    // the selected attachment deadline expires, without a wall-clock wait.
                    ATTACH_TEST_NOW.with(|clock| clock.set(Some(attach_deadline)));
                }
            }));
        });
        let prepared = PreparedProcessTree {
            backend: PreparedContainmentBackend::Systemd(Box::new(unit)),
            side_effects: SideEffectConfinementEvidence::Unverified(
                SideEffectConfinementProfileKind::StrictOfflineWorkspace,
            ),
        };
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut timings = PhaseTimings::new(
            now,
            Some(operation_deadline),
            Duration::from_secs(40),
            Duration::ZERO,
            "attachment",
        );
        let error = prepared
            .attach(
                &mut child,
                "withheld stage fixture",
                "redacted command",
                Some(operation_deadline),
                &ProcessCancellation::new(),
                &mut timings,
            )
            .err()
            .expect("a withheld stage must time out");
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(
            matches!(error, ProcessRunError::ProcessOwnership { ref source, .. }
            if source.kind() == io::ErrorKind::TimedOut)
        );
        assert!(!runtime.exists(), "stage {stage}: rollback left files");
        let message = error.to_string();
        assert!(
            message.contains("did not reach its start gate"),
            "{message}"
        );
        let expected = format!(
            "pre-cleanup gate: owned={} fifo_waiting={} fifos_prepared={} owner_channel={} guardian_waiting={} environment_published={} environment_released={} ready={} sandbox_verified={}",
            stage >= 1, (2..8).contains(&stage), stage >= 2, stage >= 3, (4..8).contains(&stage),
            stage >= 5, stage >= 6, stage == 7, stage >= 8,
        );
        assert!(message.contains(&expected), "stage {stage}: {message}");
        assert!(message.contains("attach_allowance_ms=10000"), "{message}");
        assert!(
            message.contains("operation_remaining_ms=30000"),
            "{message}"
        );
        assert!(
            message.contains("attachment rollback: elapsed_ms="),
            "{message}"
        );
        assert!(message.contains("completed=true"), "{message}");
        assert!(!message.contains("SECRET"), "{message}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_start_gate_timeout_preserves_bounded_redacted_diagnostics_before_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let runtime = temp.path().join("runtime");
    fs::create_dir(&runtime).unwrap();
    let mut unit = systemd_unit_fixture(&runtime, None);
    unit.observed_owned = true;
    unit.fifos_prepared = true;
    unit.owner_channel = Some(tempfile::tempfile().unwrap());
    unit.environment_published = true;
    unit.environment_released = true;
    fs::write(&unit.fifo_waiting_path, b"").unwrap();
    fs::write(&unit.waiting_path, b"").unwrap();
    let mut child = Command::new("/bin/sh")
        .args(["-c", "printf '%s\\n' 'mars containment guardian: could not inspect sandbox mount: /private/credential-path' 'untrusted argv=SECRET env=SECRET' >&2; printf .; read -r token"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = [0_u8; 1];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    assert_eq!(ready, *b".");
    let error = unit
        .confirm_attached(
            &mut child,
            Some(Instant::now() + Duration::from_millis(30)),
            &ProcessCancellation::new(),
        )
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    let message = error.to_string();
    assert!(
        message.contains("did not reach its start gate"),
        "{message}"
    );
    assert!(message.contains("pre-cleanup gate: owned=true fifo_waiting=true fifos_prepared=true owner_channel=true guardian_waiting=true environment_published=true environment_released=true ready=false sandbox_verified=false"), "{message}");
    for timing in [
        "phase=",
        "phase_elapsed_ms=",
        "completed=[",
        "attach_allowance_ms=",
        "operation_remaining_ms=",
    ] {
        assert!(message.contains(timing), "{message}");
    }
    assert!(message.contains("operation_remaining_ms=0"), "{message}");
    assert!(
        message.contains("mars containment guardian: could not inspect sandbox mount"),
        "{message}"
    );
    assert!(
        !message.contains("credential-path") && !message.contains("SECRET"),
        "{message}"
    );
    assert!(!unit.cleaned && unit.waiting_path.is_file() && unit.owner_channel.is_some());
    assert!(child.try_wait().unwrap().is_none());
    child.kill().unwrap();
    child.wait().unwrap();

    // A cancelled admission observes the same bounded path, including output beyond the capture limit.
    let mut child = Command::new("/bin/sh")
        .args(["-c", "printf '%4097s' SECRET >&2; printf .; read -r token"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    use std::os::fd::AsRawFd;
    // Resize only this anonymous fixture pipe, so >4096 bytes can precede readiness
    // without blocking the producer. No service/profile/host setting is changed.
    let stderr_fd = child.stderr.as_ref().unwrap().as_raw_fd();
    // SAFETY: stderr_fd is borrowed from this live fixture pipe; its ownership is unchanged.
    let capacity = unsafe { libc::fcntl(stderr_fd, libc::F_SETPIPE_SZ, 8192) };
    assert!(capacity >= 4097, "fixture pipe capacity: {capacity}");
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut ready)
        .unwrap();
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    let error = unit
        .confirm_attached(&mut child, None, &cancellation)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(error
        .to_string()
        .contains("bytes=4096 capacity_reached=true"));
    assert!(!error.to_string().contains("SECRET"));
    child.kill().unwrap();
    child.wait().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn cursor_offline_uds_build_command_pins_helpers_and_refuses_host_fallback() {
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace");
    let path = env::var_os("PATH").expect("run with the reviewed Nix helper closure in PATH");
    let Some(program) = nix_store_path_helper("env") else {
        eprintln!("SKIP process_runner::tests::cursor_offline_uds_build_command_pins_helpers_and_refuses_host_fallback: no trusted executable 'env' in an absolute Nix-store PATH entry");
        return;
    };
    let spec = ProcessSpec::direct(
        "Cursor offline UDS actual launcher construction",
        &program,
        ["--version"],
        &workspace,
        128,
    )
    .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
    .with_private_runtime_home(true)
    .with_private_runtime_cursor_home(true)
    .with_side_effect_confinement(SideEffectConfinementProfile::CursorProviderlessOfflineUds(
        CursorProviderlessOfflineUdsProfile::read_write(&workspace),
    ));
    let mut unit = systemd_unit_fixture(&temp.path().join("runtime"), Some(path));
    let command = unit
        .build_command(&spec)
        .expect("actual isolated launcher path");
    assert_eq!(command.get_program(), OsStr::new("/usr/bin/systemd-run"));
    let args = command.get_args().collect::<Vec<_>>();
    let boundary = args
        .iter()
        .position(|arg| *arg == OsStr::new("--"))
        .unwrap();
    assert_eq!(args[boundary + 1], unit.env_program.as_os_str());
    assert_eq!(args[boundary + 2], OsStr::new("-i"));
    assert_eq!(args[boundary + 3], unit.shell.as_os_str());
    assert_eq!(args[boundary + 5], OsStr::new(SYSTEMD_GUARDIAN_SCRIPT));
    let guardian = args
        .iter()
        .position(|arg| *arg == OsStr::new("mars-containment-guardian"))
        .unwrap();
    assert_eq!(args[guardian + 9], unit.sleep_program.as_os_str());
    assert_eq!(args[guardian + 11], unit.stat_program.as_os_str());
    assert_eq!(args[guardian + 12], unit.findmnt_program.as_os_str());
    assert_eq!(args[guardian + 13], unit.env_program.as_os_str());
    let sandbox = unit.sandbox.as_ref().expect("identity-bound sandbox");
    for (name, helper) in [
        ("env", &unit.env_program),
        ("sh", &unit.shell),
        ("sleep", &unit.sleep_program),
        ("stat", &unit.stat_program),
        ("findmnt", &unit.findmnt_program),
    ] {
        assert_eq!(
            helper.file_name(),
            Some(OsStr::new(name)),
            "applet basename"
        );
        assert!(helper.parent().unwrap().starts_with("/nix/store"));
        assert_eq!(
            fs::canonicalize(helper.parent().unwrap()).unwrap(),
            helper.parent().unwrap()
        );
        let canonical = fs::canonicalize(helper).expect("canonical trusted helper");
        assert!(canonical.starts_with("/nix/store"));
        let metadata = fs::metadata(helper).unwrap();
        assert!(sandbox.visible_read_only_files.contains(helper));
        assert!(sandbox.path_identities.iter().any(|identity| {
            identity.path == canonical
                && identity.device == metadata.dev()
                && identity.inode == metadata.ino()
        }));
        assert!(sandbox.mount_checks.iter().any(|check| {
            check.path == *helper
                && check.access == SandboxMountAccess::ReadOnly
                && check.device == metadata.dev()
                && check.inode == metadata.ino()
        }));
        assert!(args.contains(&OsStr::new(&format!(
            "--property=BindReadOnlyPaths={}",
            helper.display()
        ))));
    }
    assert!(args.contains(&OsStr::new("--property=PrivateNetwork=yes")));
    assert!(args.contains(&OsStr::new("--property=RestrictAddressFamilies=AF_UNIX")));
    assert!(args.contains(&OsStr::new("--property=ProtectSystem=no")));
    assert!(args.contains(&OsStr::new("--property=TemporaryFileSystem=/:ro")));
    assert!(!args.contains(&OsStr::new("--property=ProtectSystem=strict")));
    assert!(!unit.launcher_spawned);

    // A final target linking back into Nix cannot make an outside alias parent trusted.
    let outside = temp.path().join("outside-bin");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&program, outside.join("env")).unwrap();
    let escaped = Path::new("/nix/store/../..").join(outside.strip_prefix("/").unwrap());
    for rejected_path in [
        None,
        Some(OsString::from("/usr/bin:/bin")),
        Some(escaped.into_os_string()),
    ] {
        let mut refused = systemd_unit_fixture(&temp.path().join("refused-runtime"), rejected_path);
        let error = refused
            .build_command(&spec)
            .expect_err("no ambient helper fallback");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("Nix-store PATH"));
        assert_eq!(refused.env_program, Path::new("/usr/bin/env"));
        assert!(refused.target_program_path.is_none());
        assert!(refused.sandbox.is_none());
        assert!(!refused.launcher_spawned);
    }

    let ordinary = ProcessSpec::direct(
        "ordinary fixed helper launcher policy",
        &program,
        ["--version"],
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        StrictOfflineWorkspaceProfile::read_only(&workspace),
    ));
    let mut unchanged = systemd_unit_fixture(&temp.path().join("ordinary-runtime"), None);
    let command = unchanged
        .build_command(&ordinary)
        .expect("ordinary fixed-path launcher");
    let args = command.get_args().collect::<Vec<_>>();
    let boundary = args
        .iter()
        .position(|arg| *arg == OsStr::new("--"))
        .unwrap();
    assert_eq!(args[boundary + 1], OsStr::new("/usr/bin/env"));
    assert_eq!(args[boundary + 3], OsStr::new("/bin/sh"));
    assert_eq!(unchanged.sleep_program, Path::new("/usr/bin/sleep"));
    assert_eq!(unchanged.stat_program, Path::new("/usr/bin/stat"));
    assert_eq!(unchanged.findmnt_program, Path::new("/usr/bin/findmnt"));
    assert!(args.contains(&OsStr::new("--property=ProtectSystem=strict")));
    assert!(!args.contains(&OsStr::new("--property=ProtectSystem=no")));
    assert!(!args.contains(&OsStr::new("--property=TemporaryFileSystem=/:ro")));
    assert!(!unchanged.launcher_spawned);
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_root_guardian_parses_one_unshadowed_row_and_refuses_malformed_or_unsafe_roots() {
    // Execute the actual production functions, not a parallel parser implementation.
    let functions = SYSTEMD_GUARDIAN_SCRIPT
        .split_once("fail_guardian() {")
        .unwrap()
        .1
        .split_once("case \"$target_environment_mode\" in")
        .unwrap()
        .0;
    let script = format!("fail_guardian() {{{functions}\nisolated_root=$1\nisolated_kernel_type=$2\nsandbox_path=$3\nvalidate_isolated_root_report\nprintf ROOT_VALID\n");
    for (label, report, magic, path, pass, fstype, count) in [
        (
            "plain",
            "PRIVATE_SOURCE tmpfs ro,nodev",
            "1021994",
            "/",
            true,
            "tmpfs",
            1,
        ),
        (
            "padding",
            "  PRIVATE_SOURCE\t tmpfs   ro,nodev  ",
            "1021994",
            "/",
            true,
            "tmpfs",
            1,
        ),
        (
            "malformed",
            "PRIVATE_SOURCE tmpfs",
            "1021994",
            "/",
            false,
            "tmpfs",
            1,
        ),
        (
            "extra",
            "PRIVATE_SOURCE tmpfs ro PRIVATE_EXTRA",
            "1021994",
            "/",
            false,
            "tmpfs",
            1,
        ),
        (
            "multiple",
            "PRIVATE_SOURCE tmpfs ro\nPRIVATE_SECOND ext4 rw",
            "1021994",
            "/",
            false,
            "tmpfs",
            2,
        ),
        (
            "wrong-type",
            "PRIVATE_SOURCE ext4 ro",
            "1021994",
            "/",
            false,
            "ext4",
            1,
        ),
        (
            "unknown-type",
            "PRIVATE_SOURCE PRIVATE_TYPE ro",
            "1021994",
            "/",
            false,
            "other",
            1,
        ),
        (
            "wrong-kernel",
            "PRIVATE_SOURCE tmpfs ro",
            "ef53",
            "/",
            false,
            "tmpfs",
            1,
        ),
        (
            "unsafe-kernel",
            "PRIVATE_SOURCE tmpfs ro",
            "PRIVATE_MAGIC",
            "/",
            false,
            "tmpfs",
            1,
        ),
        (
            "writable",
            "PRIVATE_SOURCE tmpfs rw",
            "1021994",
            "/",
            false,
            "tmpfs",
            1,
        ),
        (
            "conflicting",
            "PRIVATE_SOURCE tmpfs ro,rw",
            "1021994",
            "/",
            false,
            "tmpfs",
            1,
        ),
        (
            "wrong-root",
            "PRIVATE_SOURCE tmpfs ro",
            "1021994",
            "/PRIVATE_PATH",
            false,
            "other",
            0,
        ),
    ] {
        let output = Command::new("/bin/sh")
            .args(["-c", &script, "root-parser", report, magic, path])
            .output()
            .unwrap();
        assert_eq!(output.status.success(), pass, "{label}: {output:?}");
        if pass {
            assert_eq!(output.stdout, b"ROOT_VALID");
            assert!(output.stderr.is_empty());
        } else {
            assert_eq!(output.status.code(), Some(125), "{label}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.len() < 320 && !stderr.contains("PRIVATE_"),
                "{label}: {stderr}"
            );
            assert!(
                stderr.contains(&format!("results={count} "))
                    && stderr.contains(&format!("fstype={fstype} ")),
                "{label}: {stderr}"
            );
        }
    }
    assert!(SYSTEMD_GUARDIAN_SCRIPT
        .contains("--raw --noheadings --uniq --output SOURCE,FSTYPE,VFS-OPTIONS --mountpoint"));
    assert!(SYSTEMD_GUARDIAN_SCRIPT.contains("\"$stat_program\" -f -c '%t' -- \"$sandbox_path\""));

    // The real bounded timeout capture accepts only canonical metadata tokens.
    let temp = tempfile::tempdir().unwrap();
    let unit = systemd_unit_fixture(temp.path(), None);
    let mut child = Command::new("/bin/sh")
        .args(["-c", "printf '%s\\n' 'mars containment guardian root: results=2 shape=valid fstype=tmpfs kernel_type=1021994 ro=true' 'mars containment guardian root: results=1 shape=valid fstype=PRIVATE_TYPE kernel_type=PRIVATE_MAGIC ro=true' 'mars containment guardian: isolated root kernel type did not match tmpfs' >&2; printf .; read -r token"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut [0_u8; 1])
        .unwrap();
    let diagnostic = unit.start_gate_diagnostics(&mut child);
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(diagnostic.contains("results=2 shape=valid fstype=tmpfs kernel_type=1021994 ro=true"));
    assert!(diagnostic.contains("isolated root kernel type did not match tmpfs"));
    assert!(!diagnostic.contains("PRIVATE_"));
}

#[cfg(target_os = "linux")]
#[test]
fn ordinary_mount_options_writer_refuses_multiline_and_access_drift() {
    // Exercise the production guardian validator; real alias-stack selection is separately
    // qualified by the pinned findmnt namespace diagnostic and the installed launcher gate.
    let functions = SYSTEMD_GUARDIAN_SCRIPT
        .split_once("fail_guardian() {")
        .unwrap()
        .1
        .split_once("case \"$target_environment_mode\" in")
        .unwrap()
        .0;
    let script = format!("fail_guardian() {{{functions}\nsandbox_mode=$1\nsandbox_options=$2\nvalidate_sandbox_mount_options\nprintf 'mounted 1 2 %s\\n' \"$sandbox_options\"\n");
    for (mode, options, pass) in [
        ("ro", "ro", true),
        ("ro", "ro,nosuid,nodev,relatime", true),
        ("rw", "rw,relatime", true),
        ("ro", "rw,relatime\nrw,relatime\nro,relatime", false),
        ("ro", "ro\nro", false),
        ("ro", "", false),
        ("ro", "ro relatime", false),
        ("ro", "ro\trelatime", false),
        ("ro", "ro\r", false),
        ("ro", "PRIVATE_OPTIONS", false),
        ("ro", ",ro", false),
        ("ro", "ro,", false),
        ("ro", "ro,,relatime", false),
        ("ro", "ro,rw", false),
        ("rw", "rw,ro", false),
        ("ro", "rw", false),
        ("rw", "ro", false),
        ("other", "ro", false),
    ] {
        let output = Command::new("/bin/sh")
            .args(["-c", &script, "guardian-option-framing", mode, options])
            .output()
            .expect("guardian option validation");
        if pass {
            assert!(output.status.success());
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!("mounted 1 2 {options}\n")
            );
            assert!(output.stderr.is_empty());
        } else {
            assert_eq!(output.status.code(), Some(125));
            assert!(
                output.stdout.is_empty(),
                "refusal must not append a report row"
            );
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr == "mars containment guardian: sandbox mount options were not one well-formed row\n"
                    || stderr == "mars containment guardian: sandbox mount options did not match the declared access\n"
            );
            assert!(!stderr.contains("PRIVATE_OPTIONS"));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_runtime_helper_prefers_nix_store_over_ubuntu_host_helper() {
    let Some(isolated) = nix_store_path_helper("env") else {
        eprintln!("SKIP process_runner::tests::isolated_runtime_helper_prefers_nix_store_over_ubuntu_host_helper: no trusted executable 'env' in an absolute Nix-store PATH entry");
        return;
    };

    let fixed_candidates = ["/usr/bin/env", "/bin/env", "/run/current-system/sw/bin/env"];
    let fixed = find_trusted_unix_executable("env", &fixed_candidates);
    let canonical_isolated = fs::canonicalize(&isolated).expect("canonical Nix env");

    assert!(isolated.starts_with("/nix/store"));
    assert!(canonical_isolated.starts_with("/nix/store"));
    let smoke = Command::new(&isolated)
        .args(["-i", "MARS_ISOLATED_ENV_SMOKE=present"])
        .output()
        .expect("execute selected Nix env alias");
    assert!(smoke.status.success());
    assert_eq!(smoke.stdout, b"MARS_ISOLATED_ENV_SMOKE=present\n");
    assert!(smoke.stderr.is_empty());
    if trusted_canonical_unix_executable(Path::new("/usr/bin/env")).is_some() {
        assert_eq!(fixed, Some(PathBuf::from("/usr/bin/env")));
    }
    if let Some(fixed) = fixed {
        let canonical_fixed = fs::canonicalize(fixed).expect("canonical fixed env");
        if !canonical_fixed.starts_with("/nix/store") {
            assert_ne!(canonical_fixed, canonical_isolated);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_runtime_helper_rejects_unavailable_outside_and_untrusted_candidates() {
    use std::os::unix::fs::PermissionsExt;

    assert!(
        find_trusted_nix_store_executable_in_path("env", OsStr::new(":relative:/usr/bin"))
            .is_none()
    );
    assert!(find_trusted_nix_store_executable_in_path(
        "mars-helper-that-does-not-exist",
        &env::var_os("PATH").unwrap_or_default()
    )
    .is_none());

    let temp = tempfile::tempdir().expect("tempdir");
    let untrusted = temp.path().join("env");
    fs::write(&untrusted, "#!/bin/sh\nexit 0\n").expect("untrusted helper");
    fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o777)).expect("untrusted mode");
    assert!(trusted_canonical_unix_executable(&untrusted).is_none());

    if let Some(actual) =
        find_trusted_nix_store_executable_in_path("env", &env::var_os("PATH").expect("test PATH"))
    {
        let outside_bin = temp.path().join("bin");
        fs::create_dir(&outside_bin).expect("outside alias directory");
        std::os::unix::fs::symlink(&actual, outside_bin.join("env"))
            .expect("outside alias to actual Nix helper");
        let escaped = Path::new("/nix/store").join("../..").join(
            outside_bin
                .strip_prefix("/")
                .expect("absolute temporary directory"),
        );
        assert!(find_trusted_nix_store_executable_in_path("env", escaped.as_os_str()).is_none());
    } else {
        eprintln!("skipping Nix-store alias-parent subcase: no trusted Nix env helper");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_host_view_resolves_disjoint_required_mounts_and_root_tmpfs() {
    if nix_store_path_helper("env").is_none() {
        eprintln!("SKIP process_runner::tests::isolated_host_view_resolves_disjoint_required_mounts_and_root_tmpfs: no trusted executable 'env' in an absolute Nix-store PATH entry");
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let view = temp.path().join("view");
    let materialized = temp.path().join("materialized");
    let source = temp.path().join("source");
    let runtime = temp.path().join("runtime");
    for path in [&view, &materialized, &source, &runtime] {
        fs::create_dir(path).expect("fixture directory");
    }
    let profile = StrictOfflineWorkspaceProfile::read_only(&view)
        .with_visible_read_only_root("/nix/store")
        .with_visible_read_only_root(&materialized)
        .with_hidden_root(&source)
        .with_isolated_host_view();
    let spec = ProcessSpec::direct(
        "isolated reviewer fixture",
        PathBuf::from("/nix/store/reviewer-fixture"),
        Vec::<OsString>::new(),
        &view,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        profile,
    ));
    let mut sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve isolated sandbox")
        .expect("sandbox config");
    // Ubuntu's /usr/bin/env remains a host executable even inside nix develop.
    // Exercise an alias to the immutable helper supplied by the Nix shell.
    let nix_env = env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join("env"))
        .filter_map(|candidate| fs::canonicalize(candidate).ok())
        .find(|candidate| candidate.starts_with("/nix/store") && candidate.is_file())
        .expect("run this test in the repository Nix development shell");
    let env_helper = temp.path().join("env-helper");
    std::os::unix::fs::symlink(&nix_env, &env_helper).expect("Nix helper alias");
    sandbox
        .add_isolated_runtime_file(&env_helper)
        .expect("bind exact helper alias");
    let canonical_env_helper = fs::canonicalize(&env_helper).expect("canonical env helper");
    sandbox
        .add_isolated_runtime_file(&canonical_env_helper)
        .expect("bind helper nested under visible Nix store");
    sandbox
        .add_private_runtime_root(&runtime)
        .expect("bind private runtime");
    assert!(sandbox.isolated_host_view);
    assert!(sandbox.mount_checks.iter().any(|check| {
        check.path == Path::new("/")
            && check.access == SandboxMountAccess::IsolatedRoot
            && !check.optional
    }));
    assert!(sandbox.visible_read_only_files.contains(&env_helper));
    assert!(sandbox
        .visible_read_only_files
        .contains(&canonical_env_helper));
    assert!(sandbox
        .mount_checks
        .iter()
        .any(|check| { check.path == env_helper && check.access == SandboxMountAccess::ReadOnly }));
    assert!(sandbox.mount_checks.iter().any(|check| {
        check.path == runtime && check.access == SandboxMountAccess::PrivateRuntime
    }));
    assert!(sandbox.mount_checks.iter().any(|check| {
        check.path == source && check.access == SandboxMountAccess::Inaccessible && check.optional
    }));
    assert!(sandbox.mount_checks.iter().any(|check| {
        check.path == materialized
            && check.access == SandboxMountAccess::ReadOnly
            && !check.optional
    }));

    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(&mut command, &sandbox, &runtime);
    assert!(command
        .get_args()
        .any(|arg| arg == OsStr::new("--property=TemporaryFileSystem=/:ro")));
}

#[cfg(target_os = "linux")]
#[test]
fn gemini_isolated_host_view_allows_only_candidate_descendant_masks() {
    if !Path::new("/nix/store").is_dir() {
        eprintln!("skipping Nix-store-dependent Gemini descendant-mask test");
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    let hidden_directory = workspace.join(".gemini");
    let hidden_env = workspace.join(".env");
    let hidden_git = workspace.join(".git");
    let control = temp.path().join("control");
    let profile = control.join("profile");
    create_linked_git_fixture(temp.path(), &workspace);
    fs::create_dir_all(&hidden_directory).expect("hidden Gemini directory");
    fs::write(&hidden_env, "GEMINI_API_KEY=ambient\n").expect("hidden environment file");
    fs::create_dir_all(&profile).expect("private profile");
    let program = workspace.join("probe");
    fs::write(&program, "probe\n").expect("workspace program");

    let gemini = GeminiOfflineBridgeProfile::new(&workspace, &control, &profile)
        .with_hidden_root(&hidden_directory)
        .with_hidden_root(&hidden_env)
        .with_hidden_root(&hidden_git);
    let gemini_spec = ProcessSpec::direct(
        "Gemini candidate descendant mask",
        &program,
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::GeminiOfflineBridge(gemini));
    let sandbox = resolve_systemd_sandbox(&gemini_spec)
        .expect("Gemini descendant mask must resolve")
        .expect("Gemini sandbox config");
    assert_eq!(
        sandbox.kind,
        SideEffectConfinementProfileKind::GeminiOfflineBridge
    );
    for hidden in [&hidden_directory, &hidden_env, &hidden_git] {
        assert!(sandbox.hidden_roots.contains(hidden));
        assert!(sandbox.mount_checks.iter().any(|check| {
            check.path.as_path() == hidden.as_path()
                && check.access == SandboxMountAccess::Inaccessible
        }));
    }

    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(&mut command, &sandbox, &control);
    for hidden in [&hidden_directory, &hidden_env, &hidden_git] {
        assert!(command.get_args().any(|argument| {
            argument == systemd_rooted_path_property("InaccessiblePaths=", hidden, true)
        }));
        assert!(!command
            .get_args()
            .any(|argument| argument == systemd_path_property("InaccessiblePaths=", hidden, true)));
    }
    let expected_rooted = BTreeSet::from([
        hidden_directory.clone(),
        hidden_env.clone(),
        hidden_git.clone(),
    ]);
    let rooted_value = expected_rooted
        .iter()
        .map(|path| format!("-+{}", path.display()))
        .collect::<Vec<_>>()
        .join(" ");
    verify_exact_rooted_property_paths("InaccessiblePaths", &rooted_value, &expected_rooted)
        .expect("exact rooted masks");
    assert!(verify_exact_rooted_property_paths(
        "InaccessiblePaths",
        &joined_property_paths(&expected_rooted),
        &expected_rooted,
    )
    .is_err());

    let ordinary = StrictOfflineWorkspaceProfile::read_only(&workspace)
        .with_visible_read_only_root("/nix/store")
        .with_hidden_root(&hidden_directory)
        .with_isolated_host_view();
    let ordinary_spec = ProcessSpec::direct(
        "ordinary isolated descendant mask",
        &program,
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        ordinary,
    ));
    let ordinary_error = match resolve_systemd_sandbox(&ordinary_spec) {
        Err(error) => error,
        Ok(_) => panic!("ordinary isolated profiles must still reject overlapping roots"),
    };
    assert!(ordinary_error
        .to_string()
        .contains("overlapping visible and inaccessible roots"));

    let ordinary_file = StrictOfflineWorkspaceProfile::read_only(&workspace)
        .with_visible_read_only_root("/nix/store")
        .with_hidden_root(&hidden_env)
        .with_isolated_host_view();
    let ordinary_file_spec = ProcessSpec::direct(
        "ordinary isolated regular-file mask",
        &program,
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        ordinary_file,
    ));
    let ordinary_file_error = match resolve_systemd_sandbox(&ordinary_file_spec) {
        Err(error) => error,
        Ok(_) => panic!("ordinary profiles must keep directory-only hidden roots"),
    };
    assert!(ordinary_file_error.to_string().contains("not a directory"));

    let equal_workspace = GeminiOfflineBridgeProfile::new(&workspace, &control, &profile)
        .with_hidden_root(&workspace);
    let equal_spec = ProcessSpec::direct(
        "Gemini equal workspace mask",
        &program,
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::GeminiOfflineBridge(
        equal_workspace,
    ));
    assert!(resolve_systemd_sandbox(&equal_spec).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn gemini_online_profile_projects_only_the_trusted_resolver_file() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // This test checks file binding and mount projection, not DNS contents or a
    // provider launch. Reuse the reviewed root-owned Nix input instead of the
    // host resolver, which systemd-resolved may legitimately own as a nonroot uid.
    let Some(resolver_helper) = nix_store_path_helper("env") else {
        eprintln!("SKIP process_runner::tests::gemini_online_profile_projects_only_the_trusted_resolver_file: no trusted executable 'env' in an absolute Nix-store PATH entry");
        return;
    };
    let resolver_source =
        fs::canonicalize(resolver_helper).expect("canonical Nix resolver projection fixture");
    let resolver_binding = GeminiOnlineReadOnlyFileBinding::new(
        resolver_source.clone(),
        PathBuf::from("/etc/resolv.conf"),
    )
    .expect("trusted root-owned resolver projection fixture");

    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    let control = temp.path().join("control");
    let profile = temp.path().join("profile");
    for directory in [&workspace, &control, &profile] {
        fs::create_dir(directory).expect("fixture directory");
    }
    let program = workspace.join("probe");
    fs::write(&program, "probe\n").expect("workspace program");
    // Assemble only the test profile with the validated fixture binding. The
    // production constructor must keep resolving the fixed /etc/resolv.conf.
    let mut config = WorkspaceSandboxConfig::new(&workspace, WorkspaceAccess::ReadWrite)
        .with_isolated_host_view()
        .with_visible_read_only_root(Path::new("/nix/store"))
        .with_visible_read_only_root(&control)
        .with_writable_artifact_root(&profile);
    config
        .gemini_online_read_only_file_bindings
        .push(resolver_binding);
    let confinement = GeminiOnlineBridgeProfile { config };
    let spec = ProcessSpec::direct(
        "Gemini online resolver projection",
        &program,
        Vec::<OsString>::new(),
        &workspace,
        128,
    )
    .with_side_effect_confinement(SideEffectConfinementProfile::GeminiOnlineBridge(
        confinement,
    ));
    let sandbox = resolve_systemd_sandbox(&spec)
        .expect("resolve Gemini online sandbox")
        .expect("Gemini online sandbox config");
    assert_eq!(sandbox.gemini_online_read_only_file_bindings.len(), 1);
    let binding = &sandbox.gemini_online_read_only_file_bindings[0];
    assert_eq!(binding.source, resolver_source);
    assert_eq!(binding.target, Path::new("/etc/resolv.conf"));
    binding
        .verify_source()
        .expect("stable trusted resolver source");
    assert!(sandbox.mount_checks.iter().any(|check| {
        check.path == binding.target
            && check.device == binding.identity.device
            && check.inode == binding.identity.inode
            && check.access == SandboxMountAccess::ReadOnly
    }));

    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(&mut command, &sandbox, &control);
    let arguments = command.get_args().collect::<Vec<_>>();
    let expected_binding =
        systemd_path_binding_property("BindReadOnlyPaths=", &binding.source, &binding.target);
    assert!(arguments
        .iter()
        .any(|argument| *argument == OsStr::new(&expected_binding)));
    let expected_read_only_target = systemd_path_property("ReadOnlyPaths=", &binding.target, false);
    assert!(arguments
        .iter()
        .any(|argument| *argument == OsStr::new(&expected_read_only_target)));
    assert!(arguments
        .iter()
        .any(|argument| *argument == OsStr::new("--property=PrivateNetwork=no")));
    assert!(arguments.iter().any(|argument| {
        *argument == OsStr::new("--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6")
    }));

    let untrusted = temp.path().join("writable-resolver.conf");
    fs::write(&untrusted, "nameserver 127.0.0.1\n").expect("untrusted resolver fixture");
    fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o666))
        .expect("untrusted resolver mode");
    assert!(GeminiOnlineReadOnlyFileBinding::new(
        fs::canonicalize(&untrusted).unwrap(),
        PathBuf::from("/etc/resolv.conf"),
    )
    .is_err());

    // Isolate the owner refusal from the existing group/world-writable control.
    fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o644))
        .expect("mode-safe nonroot resolver fixture");
    let metadata = fs::metadata(&untrusted).expect("nonroot resolver fixture metadata");
    assert!(metadata.is_file());
    assert_ne!(
        metadata.uid(),
        0,
        "run in the existing nonroot CI user scope"
    );
    assert_eq!(metadata.permissions().mode() & 0o022, 0);
    assert_eq!(metadata.nlink(), 1);
    let error = GeminiOnlineReadOnlyFileBinding::new(
        fs::canonicalize(&untrusted).unwrap(),
        PathBuf::from("/etc/resolv.conf"),
    )
    .expect_err("a mode-safe nonroot-owned resolver must remain untrusted");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        error.to_string(),
        "Gemini online resolver source is not a trusted root-owned file"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_root_property_requires_exact_single_read_only_root() {
    for value in ["/:ro", "  /:ro\n"] {
        assert!(
            is_exact_isolated_host_view_property(value),
            "expected exact isolated root property: {value:?}"
        );
    }

    for value in [
        "",
        "/tmp:ro",
        "/:ro /etc:ro",
        "/:ro /etc:rw",
        "/:ro /:ro",
        "/:rw",
        "/:ro,rw",
        "/:rw,ro",
        "/:ro,nodev",
        "/:",
        "/",
    ] {
        assert!(
            !is_exact_isolated_host_view_property(value),
            "unexpectedly accepted isolated root property: {value:?}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_root_property_and_required_inaccessible_report_fail_closed() {
    let mut sandbox = ResolvedSystemdSandbox {
        git_metadata_projections: Vec::new(),
        writable_private_git_projections: Vec::new(),
        public_system_aliases: Vec::new(),
        read_only_input_snapshots: Vec::new(),
        kind: SideEffectConfinementProfileKind::CursorProviderlessOfflineUds,
        workspace_root: PathBuf::from("/view"),
        current_dir: PathBuf::from("/view"),
        workspace_access: WorkspaceAccess::ReadOnly,
        visible_read_only_roots: vec![PathBuf::from("/nix/store")],
        visible_read_only_files: Vec::new(),
        visible_read_write_roots: Vec::new(),
        visible_read_write_files: Vec::new(),
        external_codex_writable_file_capabilities: Vec::new(),
        external_managed_read_only_file_capabilities: Vec::new(),
        gemini_online_read_only_file_bindings: Vec::new(),
        writable_artifact_roots: Vec::new(),
        hidden_roots: vec![PathBuf::from("/source")],
        isolated_host_view: true,
        resource_limits: ProcessResourceLimits::default(),
        path_identities: Vec::new(),
        mount_checks: Vec::new(),
    };
    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(&mut command, &sandbox, Path::new("/runtime"));
    let args = command.get_args().collect::<Vec<_>>();
    assert!(args.contains(&OsStr::new("--property=ProtectSystem=no")));
    assert!(args.contains(&OsStr::new("--property=TemporaryFileSystem=/:ro")));
    assert!(!args.contains(&OsStr::new("--property=ProtectSystem=strict")));
    let properties = BTreeMap::from([
        ("ProtectSystem".to_string(), "no".to_string()),
        ("TemporaryFileSystem".to_string(), "/:ro".to_string()),
    ]);
    verify_isolated_host_view_property(&sandbox, &properties)
        .expect("empty read-only tmpfs without a competing root remount");
    for (protect, temporary) in [
        ("strict", "/:ro"),
        ("full", "/:ro"),
        ("no", ""),
        ("no", "/tmp:ro"),
        ("no", "/:rw"),
        ("no", "/:ro /:ro"),
    ] {
        let drift = BTreeMap::from([
            ("ProtectSystem".to_string(), protect.to_string()),
            ("TemporaryFileSystem".to_string(), temporary.to_string()),
        ]);
        assert!(verify_isolated_host_view_property(&sandbox, &drift).is_err());
    }
    sandbox.kind = SideEffectConfinementProfileKind::StrictOfflineWorkspace;
    verify_isolated_host_view_property(&sandbox, &properties)
        .expect("strict isolated view uses the same verified empty root");
    let mut strict_drift = properties.clone();
    strict_drift.insert("ProtectSystem".into(), "strict".into());
    assert!(verify_isolated_host_view_property(&sandbox, &strict_drift).is_err());
    sandbox.isolated_host_view = false;
    let ordinary = BTreeMap::from([
        ("ProtectSystem".to_string(), "strict".to_string()),
        ("TemporaryFileSystem".to_string(), String::new()),
    ]);
    verify_isolated_host_view_property(&sandbox, &ordinary)
        .expect("ordinary root protection remains strict");
    for drift in [
        properties,
        BTreeMap::from([
            ("ProtectSystem".to_string(), "no".to_string()),
            ("TemporaryFileSystem".to_string(), String::new()),
        ]),
    ] {
        assert!(verify_isolated_host_view_property(&sandbox, &drift).is_err());
    }
    sandbox.kind = SideEffectConfinementProfileKind::CursorProviderlessOfflineUds;
    sandbox.isolated_host_view = true;

    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().expect("tempdir");
    let report = temp.path().join("report");
    fs::write(
            &report,
            "security 0000000000000000 0000000000000000 0000000000000000 0000000000000000 1 2\nisolated-root tmpfs tmpfs ro,nodev 1 2\ninaccessible\ninaccessible-missing\n",
        )
        .expect("write report");
    fs::set_permissions(&report, fs::Permissions::from_mode(0o600)).expect("report mode");
    let checks = vec![
        SandboxMountCheck {
            path: PathBuf::from("/"),
            device: 0,
            inode: 0,
            access: SandboxMountAccess::IsolatedRoot,
            optional: false,
        },
        SandboxMountCheck {
            path: PathBuf::from("/source"),
            device: 0,
            inode: 0,
            access: SandboxMountAccess::Inaccessible,
            optional: false,
        },
        SandboxMountCheck {
            path: PathBuf::from("/optional-socket"),
            device: 0,
            inode: 0,
            access: SandboxMountAccess::Inaccessible,
            optional: true,
        },
    ];
    verify_sandbox_mount_report(&report, &checks).expect("isolated mount evidence");
    fs::write(
            &report,
            "security 0000000000000000 0000000000000000 0000000000000000 0000000000000000 1 2\nisolated-root tmpfs tmpfs ro,nodev 1 2\ninaccessible-missing\ninaccessible-missing\n",
        )
        .expect("replace report");
    assert!(verify_sandbox_mount_report(&report, &checks).is_err());
    assert!(SYSTEMD_GUARDIAN_SCRIPT.contains("required inaccessible path was not mounted"));
}

#[cfg(target_os = "linux")]
#[test]
fn gemini_private_root_is_fresh_owned_exact_and_lifetime_bound_for_both_profiles() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let runtime = tempfile::tempdir().expect("private runtime fixture");
    fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700))
        .expect("private runtime mode");
    for kind in [
        SideEffectConfinementProfileKind::GeminiOfflineBridge,
        SideEffectConfinementProfileKind::GeminiOnlineBridge,
    ] {
        let root = create_gemini_isolated_root(runtime.path()).expect("fresh Gemini root");
        let root_path = root.path().to_path_buf();
        let metadata = fs::symlink_metadata(&root_path).expect("Gemini root metadata");
        // SAFETY: geteuid has no preconditions and does not access Rust memory.
        let effective_uid = unsafe { libc::geteuid() };
        assert!(metadata.is_dir());
        assert!(!metadata.file_type().is_symlink());
        assert_eq!(metadata.uid(), effective_uid);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        assert_eq!(root_path.parent(), Some(runtime.path()));

        let mut sandbox = ResolvedSystemdSandbox {
            git_metadata_projections: Vec::new(),
            writable_private_git_projections: Vec::new(),
            public_system_aliases: Vec::new(),
            read_only_input_snapshots: Vec::new(),
            kind,
            workspace_root: PathBuf::from("/candidate"),
            current_dir: PathBuf::from("/candidate"),
            workspace_access: WorkspaceAccess::ReadOnly,
            visible_read_only_roots: Vec::new(),
            visible_read_only_files: Vec::new(),
            visible_read_write_roots: Vec::new(),
            visible_read_write_files: Vec::new(),
            external_codex_writable_file_capabilities: Vec::new(),
            external_managed_read_only_file_capabilities: Vec::new(),
            gemini_online_read_only_file_bindings: Vec::new(),
            writable_artifact_roots: Vec::new(),
            hidden_roots: Vec::new(),
            isolated_host_view: true,
            resource_limits: ProcessResourceLimits::default(),
            path_identities: Vec::new(),
            mount_checks: vec![SandboxMountCheck {
                path: PathBuf::from("/"),
                device: 0,
                inode: 0,
                access: SandboxMountAccess::IsolatedRoot,
                optional: false,
            }],
        };
        bind_gemini_isolated_root_identity(&mut sandbox, &root_path)
            .expect("bind exact private root identity");
        let root_check = sandbox
            .mount_checks
            .iter()
            .find(|check| check.access == SandboxMountAccess::IsolatedRoot)
            .expect("private root check");
        assert_eq!(root_check.device, metadata.dev());
        assert_eq!(root_check.inode, metadata.ino());
        let mut command = Command::new("systemd-run");
        apply_gemini_isolated_root_properties(&mut command, &sandbox, &root_path)
            .expect("Gemini private root properties");
        apply_systemd_sandbox_properties(&mut command, &sandbox, runtime.path());
        let arguments = command.get_args().collect::<Vec<_>>();
        assert!(arguments.iter().any(|argument| {
            *argument == systemd_path_property("RootDirectory=", &root_path, false)
        }));
        assert!(arguments
            .iter()
            .any(|argument| *argument == OsStr::new("--property=MountAPIVFS=yes")));
        assert!(!arguments
            .iter()
            .any(|argument| *argument == OsStr::new("--property=TemporaryFileSystem=/:ro")));

        let properties = BTreeMap::from([
            ("RootDirectory".to_string(), root_path.display().to_string()),
            ("MountAPIVFS".to_string(), "yes".to_string()),
        ]);
        verify_gemini_isolated_root_properties(&sandbox, &properties, Some(&root_path))
            .expect("exact retained Gemini root");
        assert!(verify_gemini_isolated_root_properties(&sandbox, &properties, None).is_err());

        root.close().expect("remove Gemini root");
        assert!(!root_path.exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn isolated_exact_bindings_are_order_independent_and_alias_mounts_bind_target_identity() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let expected = BTreeSet::from([
        (PathBuf::from("/nix/store"), PathBuf::from("/nix/store")),
        (PathBuf::from("/review-view"), PathBuf::from("/review-view")),
        (PathBuf::from("/usr/bin/env"), PathBuf::from("/usr/bin/env")),
        (
            PathBuf::from("/nix/store/helper/bin/mars"),
            PathBuf::from("/nix/store/helper/bin/mars"),
        ),
    ]);
    verify_exact_property_bindings(
        "BindReadOnlyPaths",
        "/usr/bin/env /nix/store/helper/bin/mars /review-view /nix/store",
        &expected,
    )
    .expect("canonical binding set ignores property order");
    assert!(verify_exact_property_bindings(
        "BindReadOnlyPaths",
        "/usr/bin/env /nix/store/helper/bin/mars /review-view /nix/store /unexpected",
        &expected,
    )
    .is_err());

    let temp = tempfile::tempdir().expect("tempdir");
    let target = temp.path().join("target");
    let alias = temp.path().join("alias");
    fs::write(&target, "helper").expect("target");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o500)).expect("target mode");
    symlink(&target, &alias).expect("alias");
    let target_metadata = fs::metadata(&alias).expect("follow alias metadata");
    let report = temp.path().join("report");
    fs::write(
            &report,
            format!(
                "security 0000000000000000 0000000000000000 0000000000000000 0000000000000000 1 2\nmounted {} {} ro\n",
                target_metadata.dev(),
                target_metadata.ino()
            ),
        )
        .expect("report");
    fs::set_permissions(&report, fs::Permissions::from_mode(0o600)).expect("report mode");
    verify_sandbox_mount_report(
        &report,
        &[SandboxMountCheck {
            path: alias,
            device: target_metadata.dev(),
            inode: target_metadata.ino(),
            access: SandboxMountAccess::ReadOnly,
            optional: false,
        }],
    )
    .expect("alias path may become a mounted regular target with the bound identity");
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn trusted_network_profile_masks_repo_state_and_seals_private_objects() {
    let temp = tempfile::tempdir().expect("tempdir");
    let primary = temp.path().join("primary");
    let state = primary.join(".git/maco/state");
    let runtime = temp.path().join("runtime");
    let sealed_objects = runtime.join("objects");
    fs::create_dir_all(&state).expect("state");
    fs::create_dir_all(&sealed_objects).expect("sealed objects");
    fs::write(sealed_objects.join("visible"), "object").expect("visible object");
    fs::write(state.join("auth-key"), "secret").expect("state secret");
    let script = format!(
        "test -r '{}' && test ! -r '{}'",
        sealed_objects.join("visible").display(),
        state.join("auth-key").display()
    );
    let profile = TrustedFixedNetworkProfile::read_write(&runtime)
        .with_visible_read_only_root(&sealed_objects)
        .with_hidden_root(&primary);
    let output = run_process(
        ProcessSpec::direct(
            "trusted network mount denial",
            PathBuf::from("/bin/sh"),
            [OsString::from("-c"), OsString::from(script)],
            &runtime,
            1024,
        )
        .with_side_effect_confinement(SideEffectConfinementProfile::TrustedFixedNetwork(profile)),
    )
    .expect("run trusted network mount test");
    assert!(output.status.is_some_and(|status| status.success()));
    assert_eq!(
        output.side_effects,
        SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::TrustedFixedNetwork
        )
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn trusted_network_profile_bounds_timeout_output_and_cleanup() {
    let temp = tempfile::tempdir().expect("tempdir");
    let output = run_process(
        ProcessSpec::direct(
            "trusted network bounded output",
            PathBuf::from("/bin/sh"),
            [OsString::from("-c"), OsString::from("printf 123456789")],
            temp.path(),
            8,
        )
        .with_side_effect_confinement(SideEffectConfinementProfile::TrustedFixedNetwork(
            TrustedFixedNetworkProfile::read_write(temp.path()),
        )),
    )
    .expect("run bounded output test");
    assert!(output.stdout.is_truncated());
    assert!(output.process_tree.is_verified_empty());

    let timeout = run_process(
        ProcessSpec::direct(
            "trusted network bounded timeout",
            PathBuf::from("/bin/sh"),
            [OsString::from("-c"), OsString::from("sleep 30")],
            temp.path(),
            128,
        )
        .with_side_effect_confinement(SideEffectConfinementProfile::TrustedFixedNetwork(
            TrustedFixedNetworkProfile::read_write(temp.path()),
        ))
        .with_timeout(Some(Duration::from_millis(50))),
    )
    .expect("run timeout test");
    assert!(timeout.timed_out);
    assert!(timeout.process_tree.is_verified_empty());
}

#[test]
fn required_confinement_rejects_existing_tee_before_target_start() {
    let temp = tempfile::tempdir().expect("tempdir");
    let tee = temp.path().join("existing.log");
    let marker = temp.path().join("target-ran");
    fs::write(&tee, "preserve").expect("seed existing tee");
    let error = run_process(
        ProcessSpec::shell(
            "strict existing tee",
            Shell::for_current_platform(),
            format!("touch '{}'", marker.display()),
            temp.path(),
            128,
        )
        .with_stdout(StreamCapture::bounded(128).tee_to(&tee)),
    )
    .expect_err("required mode must reject an existing tee");

    assert!(matches!(error, ProcessRunError::OpenTee { .. }));
    assert_eq!(fs::read_to_string(tee).expect("preserved tee"), "preserve");
    assert!(!marker.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_scan_rejects_fifo_and_external_hardlink_alias() {
    use std::os::unix::ffi::OsStrExt;

    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).expect("workspace");
    let fifo = workspace.join("ipc");
    let fifo_name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("fifo path");
    // SAFETY: fifo_name is a valid NUL-terminated path and mode has no invalid bits.
    assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
    let sandbox = ResolvedSystemdSandbox {
        git_metadata_projections: Vec::new(),
        writable_private_git_projections: Vec::new(),
        public_system_aliases: Vec::new(),
        read_only_input_snapshots: Vec::new(),
        kind: SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        workspace_root: workspace.clone(),
        current_dir: workspace.clone(),
        workspace_access: WorkspaceAccess::ReadWrite,
        visible_read_only_roots: Vec::new(),
        visible_read_only_files: Vec::new(),
        visible_read_write_roots: Vec::new(),
        visible_read_write_files: Vec::new(),
        external_codex_writable_file_capabilities: Vec::new(),
        external_managed_read_only_file_capabilities: Vec::new(),
        gemini_online_read_only_file_bindings: Vec::new(),
        writable_artifact_roots: Vec::new(),
        hidden_roots: Vec::new(),
        isolated_host_view: false,
        resource_limits: ProcessResourceLimits::default(),
        path_identities: Vec::new(),
        mount_checks: Vec::new(),
    };
    assert!(sandbox.verify_no_special_entries().is_err());

    fs::remove_file(&fifo).expect("remove fifo");
    let outside = temp.path().join("outside");
    fs::write(&outside, "outside").expect("outside file");
    fs::hard_link(&outside, workspace.join("alias")).expect("external hardlink alias");
    assert!(sandbox.verify_no_special_entries().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn unit_mount_report_binds_identity_access_and_inaccessibility() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = tempfile::tempdir().expect("tempdir");
    let visible = temp.path().join("visible");
    fs::write(&visible, "visible").expect("visible");
    let metadata = fs::metadata(&visible).expect("visible metadata");
    let report = temp.path().join("report");
    fs::write(
            &report,
            format!(
                "security 0000000000000000 0000000000000000 0000000000000000 0000000000000000 1 2\nmounted {} {} ro\ninaccessible\n",
                metadata.dev(),
                metadata.ino()
            ),
        )
        .expect("report");
    fs::set_permissions(&report, fs::Permissions::from_mode(0o600)).expect("report mode");
    let checks = vec![
        SandboxMountCheck {
            path: visible,
            device: metadata.dev(),
            inode: metadata.ino(),
            access: SandboxMountAccess::ReadOnly,
            optional: false,
        },
        SandboxMountCheck {
            path: PathBuf::from("/masked"),
            device: 0,
            inode: 0,
            access: SandboxMountAccess::Inaccessible,
            optional: false,
        },
    ];

    verify_sandbox_mount_report(&report, &checks).expect("valid unit mount report");
    fs::write(
            &report,
            format!(
                "security 0000000000000000 0000000000000000 0000000000000000 0000000000000000 1 2\nmounted {} {} rw\ninaccessible\n",
                metadata.dev(),
                metadata.ino()
            ),
        )
        .expect("replace report");
    assert!(verify_sandbox_mount_report(&report, &checks).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn system_call_error_number_accepts_name_and_numeric_eperm_only() {
    verify_system_call_error_number("EPERM").expect("named EPERM");
    verify_system_call_error_number(&libc::EPERM.to_string()).expect("numeric EPERM");
    assert!(verify_system_call_error_number("0").is_err());
    assert!(verify_system_call_error_number("EACCES").is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn system_call_filter_accepts_retained_and_complete_expanded_deny_forms() {
    let retained = retained_system_call_filter_fixture();
    verify_effective_system_call_filter(
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        &retained,
    )
    .expect("retained deny groups");

    let expanded = expanded_system_call_filter_fixture();
    verify_effective_system_call_filter(
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        &expanded.join(" "),
    )
    .expect("complete expanded deny groups");
}

#[cfg(target_os = "linux")]
#[test]
fn external_codex_and_grok_admit_inner_bubblewrap_namespaces_and_mounts() {
    let mut external = program_visibility_sandbox(Path::new("/worktree"));
    external.kind = SideEffectConfinementProfileKind::ExternalCodex;
    let mut command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(
        &mut command,
        &external,
        Path::new("/run/user/1000/mars-test-runtime"),
    );
    let arguments = command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(arguments
        .iter()
        .any(|argument| argument == "--property=RestrictNamespaces=no"));
    assert!(arguments
        .iter()
        .any(|argument| argument == "--property=PrivateUsers=yes"));
    for expected in [
        "--property=NoNewPrivileges=yes",
        "--property=CapabilityBoundingSet=",
        "--property=AmbientCapabilities=",
    ] {
        assert!(
            arguments.iter().any(|argument| argument == expected),
            "ExternalCodex missing {expected}"
        );
    }
    assert!(arguments.iter().any(|argument| {
        argument == "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"
    }));
    let external_filter = arguments
        .iter()
        .find_map(|argument| argument.strip_prefix("--property=SystemCallFilter="))
        .expect("ExternalCodex syscall filter");
    verify_effective_system_call_filter(
        SideEffectConfinementProfileKind::ExternalCodex,
        external_filter,
    )
    .expect("ExternalCodex bubblewrap-compatible deny list");
    external.kind = SideEffectConfinementProfileKind::ExternalGrok;
    let mut grok_command = Command::new("systemd-run");
    apply_systemd_sandbox_properties(
        &mut grok_command,
        &external,
        Path::new("/run/user/1000/mars-test-runtime"),
    );
    let grok_arguments = grok_command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let expected_grok_arguments = arguments
        .iter()
        .map(|argument| {
            if argument == "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"
            {
                "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6".to_string()
            } else {
                argument.clone()
            }
        })
        .collect::<Vec<_>>();
    assert_eq!(grok_arguments, expected_grok_arguments);
    verify_effective_system_call_filter(
        SideEffectConfinementProfileKind::ExternalGrok,
        external_filter,
    )
    .expect("ExternalGrok has the same bubblewrap-compatible deny list as ExternalCodex");

    for kind in [
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        SideEffectConfinementProfileKind::CursorProviderlessOfflineUds,
        SideEffectConfinementProfileKind::TrustedFixedNetwork,
        SideEffectConfinementProfileKind::ExternalClaude,
        SideEffectConfinementProfileKind::GeminiOnlineBridge,
        SideEffectConfinementProfileKind::ExternalCursor,
        SideEffectConfinementProfileKind::TrustedCompatibility,
    ] {
        let mut ordinary = program_visibility_sandbox(Path::new("/worktree"));
        ordinary.kind = kind;
        let mut command = Command::new("systemd-run");
        apply_systemd_sandbox_properties(
            &mut command,
            &ordinary,
            Path::new("/run/user/1000/mars-test-runtime"),
        );
        let arguments = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert!(
            arguments
                .iter()
                .any(|argument| argument == "--property=RestrictNamespaces=yes"),
            "{kind:?} namespace confinement changed"
        );
        assert!(
            arguments
                .iter()
                .any(|argument| argument == "--property=PrivateUsers=yes"),
            "{kind:?} user-namespace confinement omitted PrivateUsers"
        );
        for expected in [
            "--property=CapabilityBoundingSet=",
            "--property=AmbientCapabilities=",
        ] {
            assert!(
                arguments.iter().any(|argument| argument == expected),
                "{kind:?} missing {expected}"
            );
        }
        let expected_address_families = match kind {
            SideEffectConfinementProfileKind::StrictOfflineWorkspace
            | SideEffectConfinementProfileKind::GeminiOfflineBridge
            | SideEffectConfinementProfileKind::CursorProviderlessOfflineUds => {
                "--property=RestrictAddressFamilies=AF_UNIX"
            }
            SideEffectConfinementProfileKind::TrustedFixedNetwork
            | SideEffectConfinementProfileKind::TrustedCompatibility => {
                "--property=RestrictAddressFamilies=AF_INET AF_INET6"
            }
            SideEffectConfinementProfileKind::GeminiOnlineBridge
            | SideEffectConfinementProfileKind::ExternalCursor => {
                "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"
            }
            SideEffectConfinementProfileKind::ExternalClaude => {
                "--property=RestrictAddressFamilies=AF_UNIX AF_INET"
            }
            SideEffectConfinementProfileKind::ExternalCodex
            | SideEffectConfinementProfileKind::ExternalGrok => {
                unreachable!("bubblewrap profiles are checked separately")
            }
        };
        assert!(
            arguments
                .iter()
                .any(|argument| argument == expected_address_families),
            "{kind:?} address-family confinement changed"
        );
        assert!(
            arguments
                .iter()
                .all(|argument| !argument.contains("AF_NETLINK")),
            "{kind:?} unexpectedly gained AF_NETLINK"
        );
        let filter = arguments
            .iter()
            .find_map(|argument| argument.strip_prefix("--property=SystemCallFilter="))
            .unwrap_or_else(|| panic!("{kind:?} syscall filter"));
        verify_effective_system_call_filter(kind, filter)
            .unwrap_or_else(|error| panic!("{kind:?} syscall confinement changed: {error}"));
        verify_effective_namespace_restriction(kind, "yes")
            .unwrap_or_else(|error| panic!("{kind:?} namespace verification changed: {error}"));
        assert!(verify_effective_namespace_restriction(kind, "no").is_err());
        assert!(filter
            .split_whitespace()
            .any(|token| token.trim_start_matches('~') == "@mount"));
    }

    let ordinary_filter = retained_system_call_filter_fixture();
    for kind in [
        SideEffectConfinementProfileKind::ExternalCodex,
        SideEffectConfinementProfileKind::ExternalGrok,
    ] {
        verify_effective_namespace_restriction(kind, "no").expect("bubblewrap requires namespaces");
        assert!(verify_effective_namespace_restriction(kind, "yes").is_err());
        assert!(verify_effective_system_call_filter(kind, &ordinary_filter).is_err());
        for (group, representatives) in required_denied_group_representatives() {
            if group == "@mount" {
                for denied_mount in std::iter::once(group).chain(representatives.iter().copied()) {
                    assert!(verify_effective_system_call_filter(
                        kind,
                        &format!("{external_filter} {denied_mount}"),
                    )
                    .is_err());
                }
            } else {
                let incomplete_filter = external_filter
                    .split_whitespace()
                    .filter(|token| token.trim_start_matches('~') != group)
                    .collect::<Vec<_>>()
                    .join(" ");
                assert!(verify_effective_system_call_filter(kind, &incomplete_filter).is_err());
            }
        }
    }
    assert!(verify_effective_system_call_filter(
        SideEffectConfinementProfileKind::TrustedFixedNetwork,
        external_filter,
    )
    .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn system_call_filter_rejects_each_incomplete_group_and_allow_list() {
    let expanded = expanded_system_call_filter_fixture();
    for (group, representatives) in required_denied_group_representatives() {
        let Some(missing) = representatives.first() else {
            continue;
        };
        let incomplete = expanded
            .iter()
            .filter(|token| token.trim_start_matches('~') != *missing)
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        let error = verify_effective_system_call_filter(
            SideEffectConfinementProfileKind::StrictOfflineWorkspace,
            &incomplete,
        )
        .expect_err("incomplete group expansion must fail closed");
        assert!(
            error.to_string().contains(group),
            "unexpected {group} failure: {error}"
        );
    }
    assert!(verify_effective_system_call_filter(
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        "read write exit exit_group",
    )
    .is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn hard_link_and_fifo_creation_are_allowed_by_every_profile_filter() {
    for kind in [
        SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        SideEffectConfinementProfileKind::GeminiOfflineBridge,
        SideEffectConfinementProfileKind::GeminiOnlineBridge,
        SideEffectConfinementProfileKind::CursorProviderlessOfflineUds,
        SideEffectConfinementProfileKind::TrustedFixedNetwork,
        SideEffectConfinementProfileKind::ExternalCodex,
        SideEffectConfinementProfileKind::ExternalClaude,
        SideEffectConfinementProfileKind::ExternalGrok,
        SideEffectConfinementProfileKind::ExternalCursor,
        SideEffectConfinementProfileKind::TrustedCompatibility,
    ] {
        let mut sandbox = program_visibility_sandbox(Path::new("/worktree"));
        sandbox.kind = kind;
        let mut command = Command::new("systemd-run");
        apply_systemd_sandbox_properties(
            &mut command,
            &sandbox,
            Path::new("/run/user/1000/mars-test-runtime"),
        );
        let filter = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .find_map(|argument| {
                argument
                    .strip_prefix("--property=SystemCallFilter=")
                    .map(str::to_string)
            })
            .unwrap_or_else(|| panic!("{kind:?} syscall filter"));
        let denied = filter
            .split_whitespace()
            .map(|token| token.trim_start_matches('~'))
            .collect::<Vec<_>>();
        for syscall in ["link", "linkat", "mknod", "mknodat"] {
            assert!(
                !denied.contains(&syscall),
                "{kind:?} denies {syscall}: {filter}"
            );
        }
        verify_effective_system_call_filter(kind, &filter)
            .unwrap_or_else(|error| panic!("{kind:?} syscall filter rejected: {error}"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn hard_link_inside_strict_workspace_succeeds_but_cannot_cross_mounts() {
    use std::os::unix::fs::MetadataExt;

    skip_without_containment!();
    if !strict_backend_available_for_tests() {
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("workspace");
    let read_only = temp.path().join("read-only");
    fs::create_dir(&workspace).expect("workspace");
    fs::create_dir(&read_only).expect("read-only root");
    let original = workspace.join("original");
    let alias = workspace.join("alias");
    let outside = read_only.join("outside");
    let crossed = workspace.join("crossed");
    fs::write(&original, "linked\n").expect("original");
    fs::write(&outside, "outside\n").expect("outside");
    let command = format!(
        "ln '{}' '{}' && ! ln '{}' '{}'",
        original.display(),
        alias.display(),
        outside.display(),
        crossed.display()
    );
    let profile = StrictOfflineWorkspaceProfile::read_write(&workspace)
        .with_visible_read_only_root(&read_only);
    let output = run_process(
        ProcessSpec::shell(
            "hard links inside the writable workspace",
            Shell::UnixSh,
            command,
            &workspace,
            1024,
        )
        .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
            profile,
        ))
        .with_timeout(Some(Duration::from_secs(10))),
    )
    .expect("run hard-link probe");
    assert!(
        output.status.is_some_and(|status| status.success()),
        "{output:#?}"
    );
    assert!(output.safety_evidence_verified(), "{output:#?}");
    let original_links = fs::metadata(&original).expect("original metadata").nlink();
    assert_eq!(original_links, 2);
    assert_eq!(fs::read_to_string(&alias).expect("alias"), "linked\n");
    assert!(!crossed.exists(), "hard link crossed a mount");
    let outside_links = fs::metadata(&outside).expect("outside metadata").nlink();
    assert_eq!(outside_links, 1);
}

#[cfg(target_os = "linux")]
fn retained_system_call_filter_fixture() -> String {
    let mut tokens = required_denied_group_representatives()
        .into_iter()
        .map(|(group, _)| group.to_string())
        .collect::<Vec<_>>();
    tokens[0].insert(0, '~');
    tokens.extend(
        REQUIRED_DENIED_SYSCALLS
            .iter()
            .map(|value| value.to_string()),
    );
    tokens.extend(["socket", "socketpair", "socketcall"].map(str::to_string));
    tokens.join(" ")
}

#[cfg(target_os = "linux")]
fn expanded_system_call_filter_fixture() -> Vec<String> {
    let mut tokens = vec!["~expanded-deny-list".to_string()];
    for (group, representatives) in required_denied_group_representatives() {
        if representatives.is_empty() {
            tokens.push(group.to_string());
        } else {
            tokens.extend(representatives.iter().map(|value| value.to_string()));
        }
    }
    tokens.extend(
        REQUIRED_DENIED_SYSCALLS
            .iter()
            .map(|value| value.to_string()),
    );
    tokens.extend(["socket", "socketpair", "socketcall"].map(str::to_string));
    tokens
}

#[cfg(unix)]
#[test]
fn drains_large_stdout_and_stderr_without_false_timeout() {
    let temp = tempfile::tempdir().expect("tempdir");
    let output_log = temp.path().join("stdout.log");
    let spec = ProcessSpec::shell(
            "large-output command",
            Shell::UnixSh,
            "i=0; while [ \"$i\" -lt 256 ]; do printf '%4096s' O; i=$((i + 1)); done; i=0; while [ \"$i\" -lt 256 ]; do printf '%4096s' E >&2; i=$((i + 1)); done",
            temp.path(),
            16 * 1024,
        )
        .with_containment(ContainmentPolicy::TrustedBestEffort)
        // The timeout is a liveness fuse for a functional pipe-drain test, not a throughput
        // benchmark. Thirty seconds is intentionally far above the 2 MiB fixture's ordinary
        // runtime; expiry means the drain stopped making progress, not ordinary scheduler jitter.
        .with_timeout(Some(Duration::from_secs(30)))
        .with_stdout(StreamCapture::bounded(16 * 1024).tee_to(&output_log));

    let output = run_process(spec).expect("run large-output command");

    assert!(output.status.is_some_and(|status| status.success()));
    assert!(!output.timed_out);
    assert!(output.stdout.is_truncated());
    assert!(output.stderr.is_truncated());
    assert_eq!(output.stdout.as_bytes().len(), 16 * 1024);
    assert_eq!(output.stderr.as_bytes().len(), 16 * 1024);
    assert!(
        std::fs::metadata(&output_log)
            .expect("stdout log metadata")
            .len()
            >= 256 * 4096
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&output_log)
            .expect("stdout log permissions")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn continuous_output_does_not_starve_timeout_polling() {
    let temp = tempfile::tempdir().expect("tempdir");
    let spec = ProcessSpec::shell(
        "continuous-output command",
        Shell::UnixSh,
        "trap '' TERM; while :; do printf '%4096s' O; printf '%4096s' E >&2; done",
        temp.path(),
        1024,
    )
    .with_containment(ContainmentPolicy::TrustedBestEffort)
    .with_timeout(Some(Duration::from_secs(1)));
    let started = Instant::now();

    let output = run_process(spec).expect("run continuous-output command");
    let elapsed = started.elapsed();

    assert!(output.timed_out);
    assert!(output.stdout.is_truncated());
    assert!(output.stderr.is_truncated());
    assert!(elapsed >= Duration::from_millis(900));
    // Real timeout polling is the subject here. The upper bound is deliberately ten times the
    // requested timeout so a failure means continuous backlog prevented timeout observation,
    // not that a loaded host scheduled the runner a few milliseconds late.
    assert!(
        elapsed < Duration::from_secs(10),
        "continuous output delayed the one-second timeout for {elapsed:?}"
    );
}

#[cfg(unix)]
#[test]
fn cancellation_terminates_owned_process_group_and_delayed_descendant() {
    let temp = tempfile::tempdir().expect("tempdir");
    let ready = temp.path().join("ready");
    let delayed = temp.path().join("delayed");
    let release_delayed = temp.path().join("release-delayed");
    let descendant_pid = temp.path().join("descendant.pid");
    let command = format!(
            "(while [ ! -e '{}' ]; do sleep 0.01; done; touch '{}') & descendant=$!; echo \"$descendant\" > '{}'; touch '{}'; trap '' TERM; while :; do sleep 1; done",
            release_delayed.display(),
            delayed.display(),
            descendant_pid.display(),
            ready.display(),
        );
    let cancellation = ProcessCancellation::new();
    let worker_cancellation = cancellation.clone();
    let workdir = temp.path().to_path_buf();
    let worker = thread::spawn(move || {
        run_process_cancellable(
            ProcessSpec::shell(
                "cancellable process group",
                Shell::UnixSh,
                command,
                workdir,
                1024,
            )
            .with_containment(ContainmentPolicy::TrustedBestEffort)
            .with_timeout(Some(Duration::from_secs(5))),
            &worker_cancellation,
        )
    });

    while !ready.exists() && !worker.is_finished() {
        thread::sleep(POLL_INTERVAL);
    }
    assert!(
        ready.exists(),
        "process runner completed before the child reached its ready gate"
    );
    cancellation.cancel();
    let output = worker
        .join()
        .unwrap_or_else(|_| panic!("cancellable runner thread panicked"))
        .expect("cancel contained process group");

    assert!(!output.timed_out);
    assert!(output
        .process_error
        .as_deref()
        .is_some_and(|error| error.contains("cancelled")));
    let pid = fs::read_to_string(descendant_pid).expect("cancelled descendant pid");
    assert_process_not_executable(&pid, "cancelled descendant");
    fs::write(release_delayed, b"release").expect("release any surviving descendant");
    assert!(!delayed.exists());
}

#[cfg(unix)]
#[test]
fn completion_first_observed_after_deadline_is_a_timeout() {
    let started = Instant::now();
    let deadline = started
        .checked_add(Duration::from_millis(50))
        .expect("representable deadline");
    let before_deadline = started
        .checked_add(Duration::from_millis(40))
        .expect("representable early observation");
    let after_deadline = started
        .checked_add(Duration::from_millis(60))
        .expect("representable late observation");

    assert_eq!(
        process_loop_decision(true, false, Some(deadline), before_deadline),
        ProcessLoopDecision::Complete
    );
    assert_eq!(
        process_loop_decision(true, false, Some(deadline), after_deadline),
        ProcessLoopDecision::Timeout
    );
}

#[cfg(unix)]
fn run_normal_exit_pipe_fixture(command: String, workdir: &Path) -> ProcessOutput {
    const WHOLE_CALL_BOUND: Duration = Duration::from_secs(3);

    let spec = ProcessSpec::shell("hung command", Shell::UnixSh, command, workdir, 8 * 1024)
        .with_containment(ContainmentPolicy::TrustedBestEffort)
        .with_timeout(Some(Duration::from_secs(2)));

    let (completion_tx, completion_rx) = mpsc::channel();
    // Start before `thread::spawn`: worker creation and scheduling are part of the whole call.
    let whole_call_started = Instant::now();
    let _worker = thread::spawn(move || {
        let _ = completion_tx.send(run_process(spec));
    });
    // Prompt whole-call completion is the contract here. The event is emitted only after
    // `run_process` has completed process-tree cleanup, pipe finalization, and its internal
    // joins. Three seconds preserves the original bound; expiry means lifecycle completion
    // itself stopped being prompt. There is no unbounded JoinHandle wait on this path.
    let completion = completion_rx
        .recv_timeout(WHOLE_CALL_BOUND.saturating_sub(whole_call_started.elapsed()))
        .expect("descendant pipe lifecycle completed within its three-second contract");
    let whole_call_elapsed = whole_call_started.elapsed();
    assert!(
            whole_call_elapsed < WHOLE_CALL_BOUND,
            "descendant pipe lifecycle exceeded its whole-call three-second contract: {whole_call_elapsed:?}"
        );
    let output = completion.expect("run descendant-spawning command");

    assert!(!output.timed_out);
    assert!(output.status.is_some_and(|status| status.success()));
    assert_eq!(output.process_error, None);
    output
}

#[cfg(unix)]
#[test]
fn normal_exit_terminates_descendants_holding_pipes() {
    let temp = tempfile::tempdir().expect("tempdir");
    let descendant_pid = temp.path().join("descendant.pid");
    // Parent exit permits immediate cleanup. Publish readiness only after the TERM
    // trap and both pipe writes, so successful cleanup cannot preempt those writes.
    // Polling observes a condition, not an assumed scheduling delay; the runner's
    // unchanged two-second timeout also bounds a missing readiness notification.
    let command = format!(
        "(trap '' TERM; echo descendant-started; echo descendant-error >&2; : > descendant.ready; while :; do sleep 1; done) & descendant=$!; echo \"$descendant\" > '{}'; while [ ! -f descendant.ready ]; do sleep 0.01; done; echo parent-exiting",
        descendant_pid.display()
    );
    let output = run_normal_exit_pipe_fixture(command, temp.path());
    assert!(temp.path().join("descendant.ready").is_file());
    assert!(output
        .stdout
        .summarize_chars(8 * 1024)
        .text
        .contains("parent-exiting"));
    assert!(output
        .stdout
        .summarize_chars(8 * 1024)
        .text
        .contains("descendant-started"));
    assert!(output
        .stderr
        .summarize_chars(8 * 1024)
        .text
        .contains("descendant-error"));
    let pid = std::fs::read_to_string(descendant_pid).expect("descendant pid");
    assert_process_gone(&pid, "output-pipe descendant");
}

#[cfg(target_os = "linux")]
#[test]
fn normal_exit_terminates_descendant_stopped_before_output() {
    let temp = tempfile::tempdir().expect("tempdir");
    let descendant_pid = temp.path().join("descendant.pid");
    // A separate shell gives $$ the descendant's PID. SIGSTOP deterministically
    // prevents its trap and output from running. The parent observes /proc state T
    // before exiting; no guessed sleep duration stands in for that observation.
    let command = format!(
        r#"sh -c 'kill -STOP "$$"; trap "" TERM; echo descendant-started; echo descendant-error >&2; while :; do sleep 1; done' & descendant=$!; echo "$descendant" > '{}'; while :; do IFS= read -r stat < "/proc/$descendant/stat" || exit 1; case "$stat" in *") T "*) break;; esac; sleep 0.01; done; echo descendant-stopped; echo parent-exiting"#,
        descendant_pid.display()
    );
    let output = run_normal_exit_pipe_fixture(command, temp.path());
    let stdout = output.stdout.summarize_chars(8 * 1024).text;
    assert!(stdout.contains("descendant-stopped"));
    assert!(stdout.contains("parent-exiting"));
    assert!(!stdout.contains("descendant-started"));
    assert!(!output
        .stderr
        .summarize_chars(8 * 1024)
        .text
        .contains("descendant-error"));
    let pid = fs::read_to_string(descendant_pid).expect("stopped descendant pid");
    assert_process_gone(&pid, "stopped-before-output descendant");
}

#[cfg(unix)]
#[test]
fn normal_exit_kills_delayed_background_mutation_before_return() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("delayed-mutation");
    let release = temp.path().join("release-delayed-mutation");
    let descendant_pid = temp.path().join("delayed-descendant.pid");
    let command = format!(
        "(while [ ! -e '{}' ]; do sleep 0.01; done; touch '{}') >/dev/null 2>&1 & echo $! > '{}'",
        release.display(),
        marker.display(),
        descendant_pid.display(),
    );
    let spec = ProcessSpec::shell(
        "delayed descendant command",
        Shell::UnixSh,
        command,
        temp.path(),
        1024,
    )
    .with_containment(ContainmentPolicy::TrustedBestEffort)
    .with_timeout(Some(Duration::from_secs(2)));

    let output = run_process(spec).expect("run delayed descendant command");

    assert!(output.status.is_some_and(|status| status.success()));
    assert!(!output.timed_out);
    let pid = fs::read_to_string(descendant_pid).expect("delayed descendant pid");
    assert_process_not_executable(&pid, "delayed-mutation descendant");
    fs::write(release, b"release").expect("release any surviving delayed mutation");
    assert!(!marker.exists());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn required_containment_verifies_normal_nonzero_and_timeout_units_empty() {
    let temp = tempfile::tempdir().expect("tempdir");
    let unit_capture = TestSystemdUnitNameCapture::start();
    let normal = run_process(
        ProcessSpec::shell(
            "normal contained command",
            Shell::UnixSh,
            "exit 0",
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(2))),
    );
    let unit_names = unit_capture.finish();
    let normal = match normal {
        Ok(output) => output,
        Err(error) if is_verified_backend_unavailable(&error) => {
            report_verified_backend_unavailable_skip(&error, &unit_names);
            return;
        }
        Err(error) => panic!("run normal contained command: {error:?}"),
    };
    assert!(normal.status.is_some_and(|status| status.success()));
    assert!(normal.process_tree.is_verified_empty());
    assert_eq!(normal.process_error, None);

    let nonzero = run_process(
        ProcessSpec::shell(
            "nonzero contained command",
            Shell::UnixSh,
            "exit 7",
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(2))),
    )
    .expect("run nonzero contained command");
    assert_eq!(nonzero.status.and_then(|status| status.code()), Some(7));
    assert!(nonzero.process_tree.is_verified_empty());
    assert_eq!(nonzero.process_error, None);

    let timed_out = run_process(
        ProcessSpec::shell(
            "timed out contained command",
            Shell::UnixSh,
            "sleep 30",
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(2))),
    )
    .expect("run timed out contained command");
    assert!(timed_out.timed_out);
    assert!(
        timed_out.process_tree.is_verified_empty(),
        "timed out strict run did not prove cleanup: {timed_out:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn unsupported_path_masking_refuses_before_target_and_leaves_no_residue() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("target-ran");
    let unit_capture = TestSystemdUnitNameCapture::start();
    let result = run_process(
        ProcessSpec::shell(
            "path-mask enforcement probe",
            Shell::UnixSh,
            format!("touch '{}'", marker.display()),
            temp.path(),
            256,
        )
        .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT)),
    );
    let unit_names = unit_capture.finish();

    match result {
        Ok(output) => {
            assert!(output.safety_evidence_verified());
            assert!(marker.exists());
        }
        Err(error) if is_verified_backend_unavailable(&error) => {
            assert!(!marker.exists());
            report_verified_backend_unavailable_skip(&error, &unit_names);
        }
        Err(error) => panic!("unexpected strict backend probe failure: {error:?}"),
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn inaccessible_placeholder_blocks_nix_daemon_socket_access() {
    use std::os::unix::net::UnixStream;

    const CHILD_ENV: &str = "MARS_TEST_INACCESSIBLE_SOCKET_CHILD";
    const SOCKET_PATH: &str = "/nix/var/nix/daemon-socket/socket";
    if env::var_os(CHILD_ENV).is_some() {
        let marker = PathBuf::from(
            env::var_os("MARS_TEST_INACCESSIBLE_SOCKET_MARKER").expect("marker path"),
        );
        let open_error = File::open(SOCKET_PATH).expect_err("masked socket must not open");
        let connect_error =
            UnixStream::connect(SOCKET_PATH).expect_err("masked socket must not connect");
        fs::write(
            marker,
            format!(
                "open={:?};connect={:?}\n",
                open_error.raw_os_error(),
                connect_error.raw_os_error()
            ),
        )
        .expect("write inaccessible-socket evidence");
        return;
    }
    match UnixStream::connect(SOCKET_PATH) {
        Ok(control) => drop(control),
        Err(error) => {
            eprintln!(
                    "skipping inaccessible-placeholder causal probe because the host Nix daemon socket is unavailable: {error}"
                );
            return;
        }
    }
    if !strict_backend_available_for_tests() {
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("socket-access-blocked");
    let mut environment = BTreeMap::new();
    environment.insert(CHILD_ENV.to_string(), "1".to_string());
    environment.insert(
        "MARS_TEST_INACCESSIBLE_SOCKET_MARKER".to_string(),
        marker.display().to_string(),
    );
    let unit_capture = TestSystemdUnitNameCapture::start();
    let output = run_process(
        ProcessSpec::direct(
            "inaccessible socket placeholder probe",
            env::current_exe().expect("current test executable"),
            [
                OsString::from("--exact"),
                OsString::from(
                    "process_runner::tests::inaccessible_placeholder_blocks_nix_daemon_socket_access",
                ),
            ],
            temp.path(),
            4 * 1024,
        )
        .with_environment(EnvironmentMode::InheritAndSet(environment))
        .with_timeout(Some(Duration::from_secs(5))),
    );
    let unit_names = unit_capture.finish();
    let output = output.expect("run inaccessible socket placeholder probe");

    assert!(output.status.is_some_and(|status| status.success()));
    assert!(output.safety_evidence_verified());
    let evidence = fs::read_to_string(&marker).expect("socket denial evidence");
    assert!(evidence.contains("open=Some("));
    assert!(evidence.contains("connect=Some("));
    assert!(
        !unit_names.is_empty(),
        "strict run allocated no systemd unit"
    );
    assert_systemd_units_have_no_residue(&unit_names);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn one_cancellation_cleans_two_simultaneous_strict_process_trees() {
    let temp = tempfile::tempdir().expect("tempdir");
    let cancellation = ProcessCancellation::new();
    let mut workers = Vec::new();
    let mut ready_paths = Vec::new();
    for index in 0..2usize {
        let ready = temp.path().join(format!("ready-{index}"));
        ready_paths.push(ready.clone());
        let workdir = temp.path().to_path_buf();
        let worker_cancellation = cancellation.clone();
        workers.push(thread::spawn(move || {
            let unit_capture = TestSystemdUnitNameCapture::start();
            let result = run_process_cancellable(
                ProcessSpec::shell(
                    format!("simultaneous cancellable process {index}"),
                    Shell::UnixSh,
                    format!(
                        "touch '{}'; trap '' TERM; while :; do sleep 1; done",
                        ready.display()
                    ),
                    workdir,
                    1024,
                )
                .with_timeout(Some(Duration::from_secs(10))),
                &worker_cancellation,
            );
            (result, unit_capture.finish())
        }));
    }

    while !ready_paths.iter().all(|path| path.exists())
        && workers.iter().any(|worker| !worker.is_finished())
    {
        thread::sleep(POLL_INTERVAL);
    }
    cancellation.cancel();
    let results = workers
        .into_iter()
        .map(|worker| {
            worker
                .join()
                .unwrap_or_else(|_| panic!("strict cancellation worker panicked"))
        })
        .collect::<Vec<_>>();
    let unit_names = results
        .iter()
        .flat_map(|(_, unit_names)| unit_names.iter().cloned())
        .collect::<Vec<_>>();

    if let Some(error) = results
        .iter()
        .filter_map(|(result, _)| result.as_ref().err())
        .find(|error| is_verified_backend_unavailable(error))
    {
        report_verified_backend_unavailable_skip(error, &unit_names);
        return;
    }
    assert!(ready_paths.iter().all(|path| path.exists()));
    for (output, _) in results {
        let output = output.expect("cancel strict contained process");
        assert!(output.process_tree.is_verified_empty());
        assert!(output.side_effects.is_verified());
        assert!(output
            .process_error
            .as_deref()
            .is_some_and(|error| error.contains("cancelled")));
    }
    assert!(
        !unit_names.is_empty(),
        "strict runs allocated no systemd units"
    );
    assert_systemd_units_have_no_residue(&unit_names);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn exact_git_read_roots_do_not_expose_private_tmp_sibling() {
    if !strict_backend_available_for_tests() {
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let workspace = temp.path().join("bounded-runtime");
    let worktree = temp.path().join("verified-worktree");
    let objects = temp.path().join("verified-common-objects");
    let sibling = temp.path().join("unrelated-sibling");
    for directory in [&workspace, &worktree, &objects, &sibling] {
        fs::create_dir(directory).expect("create sandbox fixture directory");
    }
    fs::write(worktree.join("tracked"), "tracked\n").expect("worktree marker");
    fs::write(objects.join("object"), "object\n").expect("objects marker");
    fs::write(sibling.join("sentinel"), "untouched\n").expect("sibling sentinel");
    let completed = workspace.join("completed");
    let command = format!(
        "test -r '{}' && test -r '{}' && test ! -e '{}' && touch '{}'",
        worktree.join("tracked").display(),
        objects.join("object").display(),
        sibling.join("sentinel").display(),
        completed.display()
    );
    let profile = StrictOfflineWorkspaceProfile::read_write(&workspace)
        .with_visible_read_only_root(&worktree)
        .with_visible_read_only_root(&objects);
    let unit_capture = TestSystemdUnitNameCapture::start();
    let output = run_process(
        ProcessSpec::shell(
            "exact bounded Git read roots",
            Shell::UnixSh,
            command,
            &workspace,
            1024,
        )
        .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
            profile,
        ))
        .with_timeout(Some(Duration::from_secs(3))),
    );
    let unit_names = unit_capture.finish();
    let output = output.expect("run exact bounded Git read-root probe");

    assert!(output.status.is_some_and(|status| status.success()));
    assert!(output.safety_evidence_verified());
    assert!(completed.is_file());
    assert_eq!(
        fs::read_to_string(sibling.join("sentinel")).expect("preserved sibling sentinel"),
        "untouched\n"
    );
    assert!(
        !unit_names.is_empty(),
        "strict run allocated no systemd unit"
    );
    assert_systemd_units_have_no_residue(&unit_names);
}

#[cfg(target_os = "linux")]
#[test]
fn strict_target_cannot_launch_sibling_user_unit() {
    skip_without_containment!();
    if !strict_backend_available_for_tests() {
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("sibling-unit-ran");
    let release = temp.path().join("release-sibling-unit");
    let unit = format!(
        "mars-escape-test-{}-{}",
        std::process::id(),
        NEXT_SYSTEMD_UNIT_ID.fetch_add(1, Ordering::Relaxed)
    );
    let systemd_run = trusted_system_executable(
        "systemd-run",
        &[
            "/run/current-system/sw/bin/systemd-run",
            "/usr/bin/systemd-run",
            "/bin/systemd-run",
        ],
    )
    .expect("trusted systemd-run");
    let shell = trusted_system_executable(
        "sh",
        &["/run/current-system/sw/bin/sh", "/usr/bin/sh", "/bin/sh"],
    )
    .expect("trusted shell");
    let command = format!(
        r#"'{}' --user --quiet --collect --unit '{}' -- '{}' -c "while [ ! -e '{}' ]; do sleep 0.01; done; touch '{}'"#,
        systemd_run.display(),
        unit,
        shell.display(),
        release.display(),
        marker.display()
    );
    let output = run_process(
        ProcessSpec::shell(
            "sibling systemd escape",
            Shell::UnixSh,
            command,
            temp.path(),
            4096,
        )
        .with_timeout(Some(Duration::from_secs(3))),
    )
    .expect("run blocked sibling-unit attempt");

    assert!(!output.status.is_some_and(|status| status.success()));
    assert!(output.process_tree.is_verified_empty());
    assert!(output.side_effects.is_verified());

    let systemctl = trusted_system_executable(
        "systemctl",
        &[
            "/run/current-system/sw/bin/systemctl",
            "/usr/bin/systemctl",
            "/bin/systemctl",
        ],
    )
    .expect("trusted systemctl");
    let status = Command::new(&systemctl)
        .args(["--user", "--quiet", "is-active", &unit])
        .status()
        .expect("query sibling unit");
    if status.success() {
        let _ = Command::new(&systemctl)
            .args(["--user", "stop", &unit])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    assert!(!status.success(), "sibling transient unit survived");
    assert!(!marker.exists(), "sibling transient unit mutated the host");
}

#[cfg(target_os = "linux")]
#[test]
fn strict_target_can_create_hardlinks_and_fifos_but_not_devices_after_start_gate() {
    use std::os::unix::fs::FileTypeExt;

    skip_without_containment!();
    if !strict_backend_available_for_tests() {
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    fs::write(temp.path().join("source"), "source").expect("source");
    let output = run_process(
        ProcessSpec::shell(
            "post-gate IPC creation",
            Shell::UnixSh,
            "ln source alias >/dev/null 2>&1 || :; mkfifo fifo >/dev/null 2>&1 || :; mknod device c 1 3 >/dev/null 2>&1 || :",
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(2))),
    )
    .expect("run post-gate creation attempts");

    assert!(output.status.is_some_and(|status| status.success()));
    assert!(output.safety_evidence_verified());
    assert!(temp.path().join("alias").exists());
    assert!(fs::symlink_metadata(temp.path().join("fifo"))
        .expect("fifo")
        .file_type()
        .is_fifo());
    assert!(fs::symlink_metadata(temp.path().join("device")).is_err());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn strict_target_cannot_create_network_or_sysv_ipc_endpoints() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("all-blocked");
    let python = trusted_system_executable(
        "python3",
        &[
            "/run/current-system/sw/bin/python3",
            "/usr/bin/python3",
            "/bin/python3",
        ],
    )
    .expect("trusted python3");
    let probe = r#"
import ctypes
import errno
import pathlib
import socket
import sys

try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
except OSError as error:
    if error.errno != errno.EPERM:
        raise
else:
    raise SystemExit("IPv4 socket creation unexpectedly succeeded")

libc = ctypes.CDLL(None, use_errno=True)
probes = [
    ("shmget", (0, 4096, 0o600), libc.shmctl),
    ("msgget", (0, 0o600), libc.msgctl),
    ("semget", (0, 1, 0o600), libc.semctl),
]
for name, arguments, cleanup in probes:
    ctypes.set_errno(0)
    identifier = getattr(libc, name)(*arguments)
    error = ctypes.get_errno()
    if identifier != -1:
        cleanup(identifier, 0, 0)
        raise SystemExit(f"{name} unexpectedly succeeded")
    if error != errno.EPERM:
        raise OSError(error, f"{name} returned an unexpected error")

pathlib.Path(sys.argv[1]).write_text("blocked\n", encoding="utf-8")
"#;
    let unit_capture = TestSystemdUnitNameCapture::start();
    let result = run_process(
        ProcessSpec::direct(
            "network and SysV IPC denial probe",
            python,
            vec![
                OsString::from("-c"),
                OsString::from(probe),
                marker.as_os_str().to_os_string(),
            ],
            temp.path(),
            4096,
        )
        .with_timeout(Some(Duration::from_secs(3))),
    );
    let unit_names = unit_capture.finish();

    match result {
        Ok(output) => {
            assert!(
                output.status.is_some_and(|status| status.success()),
                "denial probe failed unexpectedly: {output:?}"
            );
            assert!(output.safety_evidence_verified());
            assert!(marker.exists());
        }
        Err(error) if is_verified_backend_unavailable(&error) => {
            assert!(!marker.exists());
            report_verified_backend_unavailable_skip(&error, &unit_names);
        }
        Err(error) => panic!("unexpected denial probe failure: {error:?}"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn required_containment_kills_setsid_delayed_mutation_with_closed_stdio() {
    skip_without_containment!();
    if !strict_backend_available_for_tests() {
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("escaped-delayed-mutation");
    let pid_file = temp.path().join("escaped-delayed.pid");
    let release = temp.path().join("release-escaped-delayed");
    let command = format!(
            "setsid sh -c 'echo $$ > \"{}\"; while [ ! -e \"{}\" ]; do sleep 0.01; done; touch \"{}\"' >/dev/null 2>&1 & i=0; while [ ! -s \"{}\" ] && [ \"$i\" -lt 100 ]; do sleep 0.01; i=$((i + 1)); done",
            pid_file.display(),
            release.display(),
            marker.display(),
            pid_file.display()
        );
    let output = run_process(
        ProcessSpec::shell(
            "setsid delayed mutation",
            Shell::UnixSh,
            command,
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(2))),
    )
    .expect("run setsid delayed mutation");

    assert!(output.status.is_some_and(|status| status.success()));
    assert!(output.process_tree.is_verified_empty());
    let escaped_pid = fs::read_to_string(&pid_file)
        .expect("escaped delayed process pid")
        .trim()
        .parse::<libc::pid_t>()
        .expect("numeric escaped delayed process pid");
    // SAFETY: signal 0 probes existence without delivering a signal.
    assert_eq!(unsafe { libc::kill(escaped_pid, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH),
        "escaped delayed descendant survived return"
    );
    fs::write(release, b"release").expect("release any surviving delayed descendant");
    assert!(!marker.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn required_containment_unavailable_refuses_before_spawn() {
    const CHILD_ENV: &str = "MARS_TEST_CONTAINMENT_UNAVAILABLE_CHILD";
    if env::var_os(CHILD_ENV).is_some() {
        let marker = PathBuf::from(env::var_os("MARS_TEST_CONTAINMENT_MARKER").expect("marker"));
        let spec = ProcessSpec::shell(
            "unavailable strict containment",
            Shell::UnixSh,
            format!("touch '{}'", marker.display()),
            marker.parent().expect("marker parent"),
            128,
        );
        let error = run_process(spec).expect_err("strict containment must be unavailable");
        assert!(matches!(
            error,
            ProcessRunError::ContainmentUnavailable { .. }
        ));
        assert!(!marker.exists());
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("must-not-run");
    let status = Command::new(std::env::current_exe().expect("current test executable"))
        .args([
            "--exact",
            "process_runner::tests::required_containment_unavailable_refuses_before_spawn",
        ])
        .env(CHILD_ENV, "1")
        .env("MARS_TEST_DISABLE_STRICT_CONTAINMENT", "1")
        .env("MARS_TEST_CONTAINMENT_MARKER", &marker)
        .current_dir(temp.path())
        .status()
        .expect("run unavailable-containment child test");
    assert!(status.success());
    assert!(!marker.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn phase_diagnostics_preserve_typed_environment_and_io_causes() {
    let source = environment_failure_io(
        EnvironmentFailure::sandbox_unavailable("fixture namespace refusal".to_string()),
        false,
    );
    let wrapped = with_phase_diagnostics(
        with_phase_diagnostics(source, "phase=sandbox_verification".to_string()),
        "attachment rollback: completed=true".to_string(),
    );
    let error = process_ownership_error("typed fixture".to_string(), "true".to_string(), wrapped);
    match error {
        ProcessRunError::EnvironmentFailure {
            failure,
            target_process_started,
            ..
        } => {
            assert!(!target_process_started);
            assert!(failure.summary.contains("fixture namespace refusal"));
            assert!(failure.summary.contains("phase=sandbox_verification"));
            assert!(failure
                .summary
                .contains("attachment rollback: completed=true"));
        }
        other => panic!("typed environment classification lost: {other:?}"),
    }
    let wrapped = with_phase_diagnostics(
        io::Error::from_raw_os_error(libc::EACCES),
        "phase=fifo_preparation".to_string(),
    );
    assert_eq!(wrapped.kind(), io::ErrorKind::PermissionDenied);
    let inner = wrapped
        .get_ref()
        .unwrap()
        .downcast_ref::<PhaseDiagnosticSource>()
        .unwrap();
    assert_eq!(inner.source.raw_os_error(), Some(libc::EACCES));
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_attach_budget_failure_preserves_exited_launcher_status() {
    let _guard = AttachTestGuard;
    let temp = tempfile::tempdir().unwrap();
    let mut unit = systemd_unit_fixture(temp.path(), None);
    let mut child = Command::new("/bin/sh")
        .args(["-c", "printf launcher-failure >&2; exit 17"])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(17));
    let now = Instant::now();
    ATTACH_TEST_NOW.with(|clock| clock.set(Some(now)));
    let mut timings =
        PhaseTimings::new(now, Some(now), Duration::ZERO, Duration::ZERO, "attachment");
    let error = unit
        .confirm_attached_inner(&mut child, now, &ProcessCancellation::new(), &mut timings)
        .unwrap_err();
    assert!(unit.launcher_completed);
    assert!(error.to_string().contains("17"), "{error}");
    assert!(error.to_string().contains("launcher-failure"), "{error}");
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_attach_cancellation_redacts_launcher_failure_and_rolls_back() {
    let _guard = AttachTestGuard;
    let temp = tempfile::tempdir().unwrap();
    let mut unit = systemd_unit_fixture(temp.path(), None);
    unit.cgroup_path = temp.path().join("absent-cgroup");
    unit.target_program_path = Some(PathBuf::from("/private/SECRET-program"));
    let marker = temp.path().join("rollback-marker");
    fs::write(&marker, b"private").unwrap();
    unit.runtime_file_paths.push(marker.clone());
    let mut child = Command::new("/bin/sh")
        .args([
            "-c",
            "printf SECRET-stdout; printf SECRET-stderr >&2; exit 17",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.wait().unwrap();
    let cancellation = ProcessCancellation::new();
    let signal = cancellation.clone();
    ATTACH_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |phase| {
            if phase == "before_attach_budget_check" {
                signal.cancel();
            }
        }));
    });
    let prepared = PreparedProcessTree {
        backend: PreparedContainmentBackend::Systemd(Box::new(unit)),
        side_effects: SideEffectConfinementEvidence::Unverified(
            SideEffectConfinementProfileKind::StrictOfflineWorkspace,
        ),
    };
    let now = Instant::now();
    let mut timings = PhaseTimings::new(
        now,
        None,
        SYSTEMD_OPERATION_GRACE,
        Duration::ZERO,
        "attachment",
    );
    let error = prepared
        .attach(
            &mut child,
            "cancel fixture",
            "redacted command",
            None,
            &cancellation,
            &mut timings,
        )
        .err()
        .expect("attachment must be cancelled");
    let evidence = error.cancellation_evidence().unwrap();
    assert!(evidence.process_tree.is_verified_empty());
    let message = evidence.process_error.as_ref().unwrap();
    assert!(message.contains("was cancelled by its run supervisor"));
    assert!(
        message.contains("phase=") && message.contains("pre-cleanup gate:"),
        "{message}"
    );
    assert!(
        message.contains("attachment rollback: elapsed_ms="),
        "{message}"
    );
    assert!(message.contains("completed=true"), "{message}");
    assert!(
        !message.contains("SECRET") && !message.contains("/private"),
        "{message}"
    );
    assert!(
        !marker.exists(),
        "real attachment rollback removes private files"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_property_probe_never_signals_reaped_leader_group() {
    use std::os::unix::process::CommandExt;
    let _guard = AttachTestGuard;
    let temp = tempfile::tempdir().unwrap();
    let pid_file = temp.path().join("leader");
    let release = temp.path().join("release");
    let witness = std::rc::Rc::new(std::cell::RefCell::new(None::<Child>));
    let observed_witness = witness.clone();
    let now = Instant::now();
    ATTACH_TEST_NOW.with(|clock| clock.set(Some(now)));
    let observed_pid_file = pid_file.clone();
    let observed_release = release.clone();
    ATTACH_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |phase| {
            if phase != "before_control_budget_check" || !observed_pid_file.exists() {
                return;
            }
            let Some(pid) = fs::read_to_string(&observed_pid_file)
                .ok()
                .and_then(|pid| pid.trim().parse::<i32>().ok())
            else {
                return;
            };
            if observed_witness.borrow().is_none() {
                let child = Command::new("/bin/sleep")
                    .arg("30")
                    .process_group(pid)
                    .spawn()
                    .unwrap();
                *observed_witness.borrow_mut() = Some(child);
                fs::write(&observed_release, b"release").unwrap();
            } else if !Path::new(&format!("/proc/{pid}")).exists() {
                // try_wait has reaped the leader. Its still-live group must not be signalled.
                ATTACH_TEST_NOW
                    .with(|clock| clock.set(Some(Instant::now() + Duration::from_secs(30))));
            }
        }));
    });
    let args = [
        OsString::from("-c"),
        OsString::from(format!(
            "echo $$ > '{}'; while [ ! -f '{}' ]; do /bin/sleep 0.01; done",
            pid_file.display(),
            release.display()
        )),
    ];
    let result = run_control_command_capture_bounded_until(
        Path::new("/bin/sh"),
        &args,
        "reaped leader",
        temp.path(),
        None,
        &ProcessCancellation::new(),
    );
    let mut witness = witness
        .borrow_mut()
        .take()
        .expect("same-group witness started");
    let witness_status = witness.try_wait().unwrap();
    if witness_status.is_none() {
        witness.kill().unwrap();
    }
    witness.wait().unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(
        witness_status.is_none(),
        "reaped leader's group was signalled"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn active_session_admission_expires_with_a_bound_detector() {
    use crate::active_session_gate::{
        coordinator::{bind_worker_coordinator, ActiveSessionCoordinator},
        ActiveSessionGate, DetectorConfig, ProcessTableProvider,
    };

    struct ProtectedSession;
    impl ProcessTableProvider for ProtectedSession {
        fn process_basenames(&self) -> io::Result<Vec<String>> {
            Ok(vec!["synthetic-game".into()])
        }
    }

    let mut config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
        basenames: vec!["synthetic-game".into()],
    });
    config.poll_interval = Duration::from_millis(1);
    let detector = ActiveSessionGate::with_process_table(config, ProtectedSession).unwrap();
    let coordinator = Arc::new(ActiveSessionCoordinator::new(Arc::new(detector)));
    coordinator.refresh(true).unwrap();
    let _binding = bind_worker_coordinator(Some(coordinator.clone()), &ProcessCancellation::new());
    let now = Instant::now();
    let earlier = now + Duration::from_millis(25);
    let later = now + Duration::from_secs(5);
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("started");
    let spec = ProcessSpec::shell(
        "active-session deadline fixture",
        Shell::UnixSh,
        "touch started",
        directory.path(),
        128,
    )
    .with_timeout(Some(Duration::from_secs(10)))
    .with_absolute_deadline(later)
    .with_active_session_wall_deadline(earlier)
    .with_active_session_wall_deadline(later);
    let mut deadlines = ProcessDeadlines::new(&spec, now).unwrap();
    deadlines
        .extend_for_hold(Duration::from_secs(60), "fixture", "sh")
        .unwrap();
    assert_eq!(deadlines.elapsed, Some(now + Duration::from_secs(70)));
    assert_eq!(deadlines.setup(), Some(earlier));

    let result = run_process(spec);
    assert!(
        matches!(
            result,
            Err(ProcessRunError::SetupTimeout {
                phase: "active-session admission",
                ..
            })
        ),
        "{result:?}"
    );
    assert!(Instant::now() < later);
    assert!(!marker.exists());
    coordinator.verify_finished().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn active_session_admission_refuses_stale_unix_lease_with_monotonic_budget() {
    use crate::active_session_gate::{
        coordinator::{bind_worker_coordinator, ActiveSessionCoordinator},
        ActiveSessionGate, DetectorConfig, ProcessTableProvider,
    };

    struct UncalledDetector;
    impl ProcessTableProvider for UncalledDetector {
        fn process_basenames(&self) -> io::Result<Vec<String>> {
            panic!("expired admission must not consult the detector");
        }
    }

    let config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
        basenames: vec!["synthetic-game".into()],
    });
    let detector = ActiveSessionGate::with_process_table(config, UncalledDetector).unwrap();
    let coordinator = Arc::new(ActiveSessionCoordinator::new(Arc::new(detector)));
    let cancellation = ProcessCancellation::new();
    let _binding = bind_worker_coordinator(Some(coordinator.clone()), &cancellation);
    let now = Instant::now();
    let cutoff = now + Duration::from_secs(60);
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("started");
    let spec = ProcessSpec::shell(
        "active-session stale Unix lease fixture",
        Shell::UnixSh,
        "touch started",
        directory.path(),
        128,
    )
    .with_active_session_wall_deadline(cutoff)
    .with_active_session_unix_deadline_millis(0)
    .with_active_session_unix_deadline_millis(u64::MAX);

    let deadlines = ProcessDeadlines::new(&spec, now).unwrap();
    assert_eq!(deadlines.setup(), Some(cutoff));
    assert!(deadlines.fixed.expired_at(now));
    cancellation.cancel();
    let result = run_process(spec.clone());
    assert!(
        matches!(
            result,
            Err(ProcessRunError::SetupTimeout {
                phase: "active-session admission",
                ..
            })
        ),
        "{result:?}"
    );
    // Explicit process cancellation still takes precedence over an expired lease.
    assert!(run_process_cancellable(spec, &cancellation)
        .unwrap_err()
        .is_cancelled());
    assert!(Instant::now() < cutoff);
    assert!(!marker.exists());
    coordinator.verify_finished().unwrap();
}

#[cfg(target_os = "linux")]
fn active_session_fixture_coordinator(
    protected: Arc<AtomicBool>,
) -> Arc<crate::active_session_gate::coordinator::ActiveSessionCoordinator> {
    use crate::active_session_gate::{
        coordinator::ActiveSessionCoordinator, ActiveSessionGate, DetectorConfig,
        ProcessTableProvider,
    };

    struct FixtureTable(Arc<AtomicBool>);
    impl ProcessTableProvider for FixtureTable {
        fn process_basenames(&self) -> io::Result<Vec<String>> {
            let name = if self.0.load(Ordering::Acquire) {
                "synthetic-game"
            } else {
                "ordinary-fixture"
            };
            Ok(vec![name.into()])
        }
    }

    let mut config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
        basenames: vec!["synthetic-game".into()],
    });
    config.poll_interval = Duration::from_millis(20);
    let detector = ActiveSessionGate::with_process_table(config, FixtureTable(protected)).unwrap();
    Arc::new(ActiveSessionCoordinator::new(Arc::new(detector)))
}

#[cfg(target_os = "linux")]
#[test]
fn default_process_cancels_at_active_session_admission_hold() {
    use crate::active_session_gate::coordinator::bind_worker_coordinator;

    let coordinator = active_session_fixture_coordinator(Arc::new(AtomicBool::new(true)));
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    let _binding = bind_worker_coordinator(Some(coordinator.clone()), &cancellation);
    let directory = tempfile::tempdir().unwrap();
    let spec = ProcessSpec::shell(
        "active-session admission cancellation fixture",
        Shell::UnixSh,
        "touch started",
        directory.path(),
        128,
    )
    .with_active_session_wall_deadline(Instant::now() + Duration::from_secs(5));

    let result = run_process(spec);
    assert!(
        matches!(
            result,
            Err(ProcessRunError::Cancelled {
                phase: "active-session admission",
                evidence: None,
                ..
            })
        ),
        "{result:?}"
    );
    assert!(!coordinator.permits_dispatch().unwrap());
    assert!(!directory.path().join("started").exists());
    coordinator.verify_finished().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn active_session_admission_timeout_after_attachment_retains_rollback() {
    use crate::active_session_gate::coordinator::bind_worker_coordinator;

    if !strict_backend_available_for_tests() {
        return;
    }
    let protected = Arc::new(AtomicBool::new(false));
    let coordinator = active_session_fixture_coordinator(protected.clone());
    let cancellation = ProcessCancellation::new();
    let _binding = bind_worker_coordinator(Some(coordinator.clone()), &cancellation);
    let directory = tempfile::tempdir().unwrap();
    let spec = ProcessSpec::shell(
        "active-session post-attachment timeout fixture",
        Shell::UnixSh,
        "touch started",
        directory.path(),
        128,
    )
    .with_active_session_wall_deadline(Instant::now() + Duration::from_secs(10));

    let error = run_process_cancellable_with_start_gate(spec, &cancellation, |_| {
        protected.store(true, Ordering::Release);
        Ok(())
    })
    .expect_err("the protected session must time out before target release");
    assert!(protected.load(Ordering::Acquire), "the child must attach");
    assert!(matches!(
        error,
        ProcessRunError::SetupTimeout {
            phase: "active-session admission",
            ..
        }
    ));
    assert!(error.pre_release_rollback_evidence().is_some(), "{error}");
    assert!(
        error.setup_timeout_definitely_before_process_start(),
        "{error}"
    );
    assert!(!directory.path().join("started").exists());
    coordinator.verify_finished().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn active_session_hold_at_release_cancels_and_collects_the_unreleased_tree() {
    use crate::active_session_gate::coordinator::bind_worker_coordinator;

    if !strict_backend_available_for_tests() {
        return;
    }
    let protected = Arc::new(AtomicBool::new(false));
    let coordinator = active_session_fixture_coordinator(protected.clone());
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    let _binding = bind_worker_coordinator(Some(coordinator.clone()), &cancellation);
    let directory = tempfile::tempdir().unwrap();
    let spec = ProcessSpec::shell(
        "active-session pre-release cancellation fixture",
        Shell::UnixSh,
        "touch started",
        directory.path(),
        128,
    )
    .with_active_session_wall_deadline(Instant::now() + CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT);

    let error = run_process_cancellable_with_start_gate_and_filesystem_evidence(
        spec,
        &ProcessCancellation::new(),
        ProcessStartGateCallbacks {
            prepare: None,
            validate: Some(&mut || {
                protected.store(true, Ordering::Release);
                Ok(())
            }),
        },
    )
    .err()
    .expect("the active-session hold must prevent release");
    let evidence = error
        .cancellation_evidence()
        .expect("cancellation cleanup evidence");
    assert!(evidence.process_tree.is_verified_empty());
    assert!(!directory.path().join("started").exists());
    coordinator.verify_finished().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn clear_monitor_honors_worker_cancellation_when_a_hold_begins() {
    use crate::active_session_gate::coordinator::bind_worker_coordinator;

    if !strict_backend_available_for_tests() {
        return;
    }
    let protected = Arc::new(AtomicBool::new(false));
    let coordinator = active_session_fixture_coordinator(protected.clone());
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    let _binding = bind_worker_coordinator(Some(coordinator.clone()), &cancellation);
    let directory = tempfile::tempdir().unwrap();
    let spec = ProcessSpec::shell(
        "active-session clear collection fixture",
        Shell::UnixSh,
        "printf collected",
        directory.path(),
        128,
    )
    .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT));
    let clear = run_process(spec).unwrap();
    assert!(clear.status.is_some_and(|status| status.success()));
    assert_eq!(clear.stdout.as_bytes(), b"collected");
    assert!(clear.process_error.is_none());
    coordinator.verify_finished().unwrap();

    let spec = ProcessSpec::shell(
        "active-session in-flight cancellation fixture",
        Shell::UnixSh,
        "printf 'ready\n'; IFS= read -r request",
        directory.path(),
        128,
    )
    .with_active_session_wall_deadline(Instant::now() + CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT);
    let result = run_process_interactive(spec, &ProcessCancellation::new(), |session| {
        let mut line = Vec::new();
        assert_eq!(
            session.receive_line(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT, 128, &mut line)?,
            InteractiveProcessRead::Line
        );
        assert_eq!(line, b"ready");
        protected.store(true, Ordering::Release);
        assert!(!coordinator.refresh(false).unwrap().permitted);
        // Cancellation is latched before the tree is killed, so the first read
        // may return the cancellation error directly or observe pipe EOF first.
        match session.receive_line(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT, 128, &mut line) {
            Err(error) => Err(error),
            Ok(InteractiveProcessRead::Eof) => {
                session.receive_line(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT, 128, &mut line)
            }
            Ok(other) => panic!("expected cancellation or EOF after hold, got {other:?}"),
        }
    })
    .unwrap();
    assert!(result
        .interaction
        .is_err_and(|error| error.contains("was cancelled")));
    assert!(!result.process.timed_out);
    assert!(result.process.process_tree.is_verified_empty());
    assert!(result
        .process
        .process_error
        .is_some_and(|error| error.contains("was cancelled")));
    coordinator.verify_finished().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn default_low_load_process_finishes_after_worker_cancellation() {
    use crate::active_session_gate::{
        coordinator::{bind_worker_coordinator, ActiveSessionCoordinator},
        ActiveSessionGate, DetectorConfig, ProcessTableProvider,
    };

    struct UncalledDetector;
    impl ProcessTableProvider for UncalledDetector {
        fn process_basenames(&self) -> io::Result<Vec<String>> {
            panic!("low-load process must bypass the detector");
        }
    }

    let config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
        basenames: vec!["synthetic-game".into()],
    });
    let detector = ActiveSessionGate::with_process_table(config, UncalledDetector).unwrap();
    let coordinator = Arc::new(ActiveSessionCoordinator::new(Arc::new(detector)));
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    let _binding = bind_worker_coordinator(Some(coordinator), &cancellation);
    let directory = tempfile::tempdir().unwrap();
    let spec = ProcessSpec::shell(
        "post-return collection fixture",
        Shell::UnixSh,
        "printf collected",
        directory.path(),
        128,
    )
    .with_timeout(Some(Duration::from_secs(5)))
    .with_containment(ContainmentPolicy::TrustedBestEffort)
    .with_active_session_low_load();

    let output = run_process(spec.clone()).unwrap();
    assert!(output.status.is_some_and(|status| status.success()));
    assert_eq!(output.stdout.as_bytes(), b"collected");
    assert!(run_process_cancellable(spec, &cancellation)
        .unwrap_err()
        .is_cancelled());
}

#[cfg(target_os = "linux")]
#[test]
fn bounded_git_absolute_deadline_caps_relative_command_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("must-not-run");
    let now = Instant::now();
    let base = ProcessSpec::shell(
        "absolute status budget",
        Shell::UnixSh,
        format!("touch '{}'", marker.display()),
        temp.path(),
        128,
    )
    .with_timeout(Some(Duration::from_secs(40)));
    assert_eq!(base.absolute_deadline, None);
    assert_eq!(
        ProcessSpec::direct(
            "direct default",
            "/bin/true",
            [] as [&str; 0],
            temp.path(),
            128
        )
        .absolute_deadline,
        None
    );
    let clipped = base
        .clone()
        .with_absolute_deadline(now + Duration::from_secs(12));
    assert_eq!(
        clipped.operation_deadline(now).unwrap(),
        Some(now + Duration::from_secs(12))
    );
    // Spec preparation cannot renew the enclosing deadline.
    assert_eq!(
        clipped
            .operation_deadline(now + Duration::from_secs(5))
            .unwrap(),
        Some(now + Duration::from_secs(12))
    );
    assert_eq!(
        base.clone()
            .with_absolute_deadline(now + Duration::from_secs(60))
            .operation_deadline(now)
            .unwrap(),
        Some(now + Duration::from_secs(40))
    );
    assert!(matches!(
        base.clone()
            .with_timeout(Some(Duration::MAX))
            .with_absolute_deadline(now)
            .operation_deadline(now),
        Err(ProcessRunError::SetupTimeout { .. })
    ));
    let expired = base.with_absolute_deadline(now);
    let error = run_process(expired).unwrap_err();
    assert!(matches!(error, ProcessRunError::SetupTimeout { .. }));
    assert!(error.to_string().contains("phase=preflight"));
    assert!(!marker.exists());
    // Exercise an actual exit first observed after the absolute deadline.
    let _guard = AttachTestGuard;
    let deadline = Instant::now() + Duration::from_secs(60);
    PROCESS_WAIT_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |child| {
            assert!(child.wait().unwrap().success());
            deadline + Duration::from_secs(1)
        }));
    });
    let output = run_process(
        ProcessSpec::direct("late true", "/bin/true", [] as [&str; 0], temp.path(), 128)
            .with_containment(ContainmentPolicy::TrustedBestEffort)
            .with_absolute_deadline(deadline),
    )
    .unwrap();
    assert!(
        output.status.unwrap().success(),
        "the real child exited successfully"
    );
    assert!(output.timed_out, "a late observation must still time out");
    assert!(!output.safety_sensitive_succeeded());
}

#[cfg(target_os = "linux")]
struct AttachTestGuard;

#[cfg(target_os = "linux")]
impl Drop for AttachTestGuard {
    fn drop(&mut self) {
        ATTACH_TEST_NOW.with(|clock| clock.set(None));
        ATTACH_TEST_HOOK.with(|hook| hook.borrow_mut().take());
        PROCESS_WAIT_TEST_HOOK.with(|hook| hook.borrow_mut().take());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_attach_delayed_ready_retains_full_ownership_and_sandbox_proof() {
    let _guard = AttachTestGuard;
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("target-ran");
    let advanced = std::rc::Rc::new(std::cell::Cell::new(false));
    let observed = advanced.clone();
    let mut selected_at = None;
    ATTACH_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |phase| {
            if phase == "attach_deadline_selected" {
                let base = attach_now();
                selected_at = Some(base);
                ATTACH_TEST_NOW.with(|clock| clock.set(Some(base)));
            } else if phase == "after_sandbox_verification" {
                observed.set(true);
                let base = selected_at.expect("capture the deadline-selection clock");
                ATTACH_TEST_NOW.with(|clock| clock.set(Some(base + Duration::from_secs(4))));
            }
        }))
    });
    let capture = TestSystemdUnitNameCapture::start();
    let output = run_process(
        ProcessSpec::shell(
            "delayed attach proof",
            Shell::UnixSh,
            format!("touch '{}'", marker.display()),
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(12))),
    )
    .expect("strict production path must pass with four-second injected readiness");
    assert!(advanced.get(), "must reach real sandbox verification");
    assert!(output.status.unwrap().success() && !output.timed_out);
    assert!(output.safety_evidence_verified(), "{output:?}");
    assert!(marker.exists());
    assert_systemd_units_have_no_residue(&capture.finish());
    ATTACH_TEST_NOW.with(|clock| clock.set(None));
    ATTACH_TEST_HOOK.with(|hook| hook.borrow_mut().take());

    // Ready flags alone are insufficient: a missing mount report still refuses attachment.
    let runtime = temp.path().join("fixture");
    fs::create_dir(&runtime).unwrap();
    let mut unit = systemd_unit_fixture(&runtime, None);
    let spec = ProcessSpec::shell(
        "missing sandbox proof",
        Shell::UnixSh,
        ":",
        temp.path(),
        128,
    );
    unit.build_command(&spec).unwrap();
    unit.observed_owned = true;
    unit.fifos_prepared = true;
    unit.owner_channel = Some(tempfile::tempfile().unwrap());
    unit.environment_published = true;
    unit.environment_released = true;
    fs::write(&unit.ready_path, b"").unwrap();
    let mut child = Command::new("/bin/sleep")
        .arg("30")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let result = unit.confirm_attached(
        &mut child,
        Some(Instant::now() + Duration::from_secs(12)),
        &ProcessCancellation::new(),
    );
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(result.is_err() && !unit.sandbox_verified);
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_attach_cancel_or_expire_after_verification_never_releases_target() {
    for checkpoint in [
        "before_sandbox_property_probe",
        "after_sandbox_verification",
        "before_attachment_success",
    ] {
        for cancel in [false, true] {
            let _guard = AttachTestGuard;
            let temp = tempfile::tempdir().unwrap();
            let marker = temp.path().join("must-not-run");
            let cancellation = ProcessCancellation::new();
            let observed_cancel = cancellation.clone();
            let reached = std::rc::Rc::new(std::cell::Cell::new(false));
            let observed = reached.clone();
            ATTACH_TEST_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |phase| {
                    if phase == checkpoint {
                        observed.set(true);
                        if cancel {
                            observed_cancel.cancel();
                        } else {
                            ATTACH_TEST_NOW.with(|clock| {
                                clock.set(Some(Instant::now() + Duration::from_secs(30)))
                            });
                        }
                    }
                }))
            });
            let capture = TestSystemdUnitNameCapture::start();
            let error = run_process_cancellable(
                ProcessSpec::shell(
                    "stale attach proof",
                    Shell::UnixSh,
                    format!("touch '{}'", marker.display()),
                    temp.path(),
                    128,
                )
                .with_timeout(Some(Duration::from_secs(12))),
                &cancellation,
            )
            .unwrap_err();
            assert!(reached.get(), "must exercise {checkpoint}: {error:?}");
            if cancel {
                assert!(error.is_cancelled());
                assert!(error
                    .cancellation_evidence()
                    .unwrap()
                    .process_tree
                    .is_verified_empty());
                assert!(error
                    .cancellation_evidence()
                    .unwrap()
                    .process_error
                    .as_ref()
                    .unwrap()
                    .contains("phase="));
            } else {
                assert!(
                    matches!(error, ProcessRunError::ProcessOwnership { ref source, .. } if source.kind() == io::ErrorKind::TimedOut),
                    "{error:?}"
                );
                assert!(error.to_string().contains("attach_allowance_ms="));
            }
            assert!(!marker.exists());
            assert_systemd_units_have_no_residue(&capture.finish());
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn sandbox_property_probe_obeys_attach_deadline_and_cancellation() {
    let temp = tempfile::tempdir().unwrap();
    for cancel in [false, true] {
        let _guard = AttachTestGuard;
        let now = Instant::now();
        ATTACH_TEST_NOW.with(|clock| clock.set(Some(now)));
        let pid_file = temp
            .path()
            .join(if cancel { "cancel-pid" } else { "timeout-pid" });
        let cancellation = ProcessCancellation::new();
        let signal = cancellation.clone();
        let child_pid_file = pid_file.clone();
        ATTACH_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |phase| {
                if phase == "before_control_budget_check"
                    && fs::read_to_string(&child_pid_file)
                        .ok()
                        .and_then(|pid| pid.trim().parse::<u32>().ok())
                        .is_some()
                {
                    if cancel {
                        signal.cancel();
                    } else {
                        ATTACH_TEST_NOW.with(|clock| {
                            clock.set(Some(Instant::now() + Duration::from_secs(30)))
                        });
                    }
                }
            }));
        });
        let args = [
            OsString::from("-c"),
            OsString::from(format!(
                "echo $$ > '{}'; exec /bin/sleep 30",
                pid_file.display()
            )),
        ];
        let error = run_control_command_capture_bounded_until(
            Path::new("/bin/sh"),
            &args,
            "bounded property fixture",
            temp.path(),
            None,
            &cancellation,
        )
        .unwrap_err();
        assert_eq!(
            error.kind(),
            if cancel {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::TimedOut
            }
        );
        let pid = fs::read_to_string(pid_file).unwrap();
        assert_process_gone(&pid, "property fixture must be reaped");
    }
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    let marker = temp.path().join("never-started");
    let args = [
        OsString::from("-c"),
        OsString::from(format!("touch '{}'", marker.display())),
    ];
    let error = run_control_command_capture_bounded_until(
        Path::new("/bin/sh"),
        &args,
        "cancelled before spawn",
        temp.path(),
        Some(Instant::now()),
        &cancellation,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(!marker.exists());
    for cancel in [false, true] {
        let _guard = AttachTestGuard;
        ATTACH_TEST_NOW.with(|clock| clock.set(Some(Instant::now())));
        let cancellation = ProcessCancellation::new();
        let signal = cancellation.clone();
        let observed = std::rc::Rc::new(std::cell::Cell::new(false));
        let reached = observed.clone();
        ATTACH_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |phase| {
                if phase == "before_control_success" {
                    reached.set(true);
                    if cancel {
                        signal.cancel();
                    } else {
                        ATTACH_TEST_NOW.with(|clock| {
                            clock.set(Some(Instant::now() + Duration::from_secs(30)))
                        });
                    }
                }
            }))
        });
        let error = run_control_command_capture_bounded_until(
            Path::new("/bin/true"),
            &[],
            "late property success",
            temp.path(),
            None,
            &cancellation,
        )
        .unwrap_err();
        assert!(observed.get());
        assert_eq!(
            error.kind(),
            if cancel {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::TimedOut
            }
        );
    }
    let (status, _, _) = run_control_command_capture_bounded(
        Path::new("/bin/true"),
        &[],
        "legacy control cap",
        temp.path(),
    )
    .unwrap();
    assert!(status.success());
}

#[cfg(target_os = "linux")]
#[test]
fn exhausted_total_budget_returns_typed_setup_timeout_without_starting_target() {
    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("must-not-run");
    let error = run_process(
        ProcessSpec::shell(
            "expired setup budget",
            Shell::UnixSh,
            format!("touch '{}'", marker.display()),
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::ZERO)),
    )
    .expect_err("zero total budget must expire before target release");

    assert!(matches!(error, ProcessRunError::SetupTimeout { .. }));
    assert!(!marker.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn strict_runtime_files_ignore_ambient_tmpdir() {
    skip_without_containment!();
    const CHILD_ENV: &str = "MARS_TEST_AMBIENT_TMP_CHILD";
    if env::var_os(CHILD_ENV).is_some() {
        let ambient = PathBuf::from(env::var_os("MARS_TEST_AMBIENT_TMP_PATH").expect("ambient"));
        let output = run_process(ProcessSpec::shell(
            "ambient temp containment",
            Shell::UnixSh,
            ":",
            &ambient,
            128,
        ))
        .expect("run with ambient TMPDIR");
        assert!(output.process_tree.is_verified_empty());
        assert_eq!(fs::read_dir(&ambient).expect("ambient entries").count(), 0);
        return;
    }

    if !strict_backend_available_for_tests() {
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let ambient = temp.path().join("redirected-temp");
    fs::create_dir(&ambient).expect("create redirected temp");
    let status = Command::new(std::env::current_exe().expect("current test executable"))
        .args([
            "--exact",
            "process_runner::tests::strict_runtime_files_ignore_ambient_tmpdir",
        ])
        .env(CHILD_ENV, "1")
        .env("MARS_TEST_AMBIENT_TMP_PATH", &ambient)
        .env("TMPDIR", &ambient)
        .current_dir(temp.path())
        .status()
        .expect("run ambient-temp child test");
    assert!(status.success());
    assert_eq!(fs::read_dir(&ambient).expect("ambient entries").count(), 0);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn parent_death_around_launcher_spawn_leaves_no_runtime_or_secret() {
    const CHILD_ENV: &str = "MARS_TEST_LAUNCHER_DEATH_CHILD";
    if env::var_os(CHILD_ENV).is_some() {
        let root = PathBuf::from(env::var_os("MARS_TEST_LAUNCHER_DEATH_ROOT").expect("root"));
        let marker = root.join("target-ran");
        let mut environment = BTreeMap::new();
        environment.insert(
            "MARS_PRIVATE_LAUNCH_SECRET".to_string(),
            "never-persist-before-service".to_string(),
        );
        let _ = run_process(
            ProcessSpec::shell(
                "launcher death child",
                Shell::UnixSh,
                format!("touch '{}'", marker.display()),
                &root,
                128,
            )
            .with_environment(EnvironmentMode::ClearAndSet(environment))
            .with_timeout(Some(Duration::from_secs(10))),
        );
        panic!("launcher death child unexpectedly returned");
    }

    if !strict_backend_available_for_tests() {
        return;
    }

    for case in ["before-spawn", "after-spawn"] {
        let temp = tempfile::tempdir().expect("tempdir");
        let spawned = temp.path().join("launcher-spawned");
        let mut command = Command::new(std::env::current_exe().expect("current test executable"));
        command
                .args([
                    "--exact",
                    "process_runner::tests::parent_death_around_launcher_spawn_leaves_no_runtime_or_secret",
                ])
                .env(CHILD_ENV, "1")
                .env("MARS_TEST_LAUNCHER_DEATH_ROOT", temp.path());
        if case == "before-spawn" {
            command.env("MARS_TEST_ABORT_BEFORE_CHILD_SPAWN", "1");
        } else {
            command
                .env("MARS_TEST_AFTER_CHILD_SPAWN_MARKER", &spawned)
                .env("MARS_TEST_HOLD_AFTER_CHILD_SPAWN", "1");
        }
        let mut child = command.spawn().expect("spawn launcher death child");
        let runner_pid = child.id();
        if case == "after-spawn" {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !spawned.exists() {
                assert!(child.try_wait().unwrap().is_none());
                assert!(Instant::now() < deadline, "launcher spawn marker missing");
                thread::sleep(POLL_INTERVAL);
            }
            let pid = libc::pid_t::try_from(runner_pid).expect("runner pid_t");
            // SAFETY: pid identifies the live isolated test child.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        }
        let status = child.wait().expect("reap launcher death child");
        assert!(!status.success());
        assert!(!temp.path().join("target-ran").exists());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let residue = systemd_runner_residue(runner_pid);
            if residue.is_empty() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{case} runner left residue: {}",
                residue.join("; ")
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn parent_sigkill_after_environment_publish_removes_secret_and_unit() {
    const CHILD_ENV: &str = "MARS_TEST_PUBLISHED_ENV_DEATH_CHILD";
    if env::var_os(CHILD_ENV).is_some() {
        let root = PathBuf::from(env::var_os("MARS_TEST_PUBLISHED_ENV_ROOT").expect("root"));
        let marker = root.join("target-ran");
        let mut environment = BTreeMap::new();
        environment.insert(
            "MARS_PUBLISHED_PRIVATE_SECRET".to_string(),
            "remove-me-with-runtime-directory".to_string(),
        );
        let _ = run_process(
            ProcessSpec::shell(
                "published environment death child",
                Shell::UnixSh,
                format!("touch '{}'", marker.display()),
                &root,
                128,
            )
            .with_environment(EnvironmentMode::ClearAndSet(environment))
            .with_timeout(Some(Duration::from_secs(10))),
        );
        panic!("published environment death child unexpectedly returned");
    }

    if !strict_backend_available_for_tests() {
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let published = temp.path().join("environment-published");
    let mut child = Command::new(std::env::current_exe().expect("current test executable"))
            .args([
                "--exact",
                "process_runner::tests::parent_sigkill_after_environment_publish_removes_secret_and_unit",
            ])
            .env(CHILD_ENV, "1")
            .env("MARS_TEST_PUBLISHED_ENV_ROOT", temp.path())
            .env("MARS_TEST_ENVIRONMENT_PUBLISHED_MARKER", &published)
            .env("MARS_TEST_HOLD_AFTER_ENVIRONMENT_PUBLISH", "1")
            .spawn()
            .expect("spawn published environment death child");
    let runner_pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !published.exists() {
        assert!(child.try_wait().unwrap().is_none());
        assert!(
            Instant::now() < deadline,
            "environment publish marker missing"
        );
        thread::sleep(POLL_INTERVAL);
    }
    let runtime_root = trusted_linux_runtime_root().expect("runtime root");
    let prefix = format!("mars-process-{runner_pid}-");
    let environment_path = fs::read_dir(&runtime_root)
        .unwrap()
        .filter_map(Result::ok)
        .find(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .expect("managed runtime directory")
        .path()
        .join("environment");
    assert!(fs::read_to_string(&environment_path)
        .expect("published environment")
        .contains("remove-me-with-runtime-directory"));
    {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(
            fs::metadata(&environment_path)
                .expect("published environment metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let pid = libc::pid_t::try_from(runner_pid).expect("runner pid_t");
    // SAFETY: pid identifies the live isolated test child.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    assert!(!child
        .wait()
        .expect("reap published environment child")
        .success());
    assert!(!temp.path().join("target-ran").exists());

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let residue = systemd_runner_residue(runner_pid);
        if residue.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "published environment runner left residue: {}",
            residue.join("; ")
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert!(!environment_path.exists());
    let next = run_process(
        ProcessSpec::shell(
            "post-publish-death slot probe",
            Shell::UnixSh,
            ":",
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(2))),
    )
    .expect("slot reusable after published environment owner death");
    assert!(next.process_tree.is_verified_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn target_environment_cannot_overwrite_guardian_gate_state() {
    skip_without_containment!();
    if !strict_backend_available_for_tests() {
        return;
    }
    let temp = tempfile::tempdir().expect("tempdir");
    let preloaded_start = temp.path().join("preloaded-start");
    let bogus_ready = temp.path().join("bogus-ready");
    let malicious_sleep = temp.path().join("malicious-sleep");
    fs::write(&preloaded_start, "start\n").expect("preload fake start gate");
    let mut environment = BTreeMap::new();
    environment.insert(
        "start_fifo".to_string(),
        preloaded_start.display().to_string(),
    );
    environment.insert("ready".to_string(), bogus_ready.display().to_string());
    environment.insert(
        "sleep_program".to_string(),
        malicious_sleep.display().to_string(),
    );
    environment.insert("owner_pid".to_string(), "1".to_string());
    let output = run_process(
        ProcessSpec::shell(
            "guardian environment collision",
            Shell::UnixSh,
            "printf '%s|%s|%s' \"$start_fifo\" \"$ready\" \"$sleep_program\"",
            temp.path(),
            1024,
        )
        .with_environment(EnvironmentMode::ClearAndSet(environment))
        .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT)),
    )
    .expect("run guardian collision environment");

    assert!(output.status.is_some_and(|status| status.success()));
    assert!(output.process_tree.is_verified_empty());
    assert!(output
        .stdout
        .summarize_chars(1024)
        .text
        .contains("preloaded-start"));
    assert!(!bogus_ready.exists());
    assert!(!malicious_sleep.exists());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn guardian_reaps_unit_when_runner_aborts_before_start_release() {
    const CHILD_ENV: &str = "MARS_TEST_PRE_GATE_ABORT_CHILD";
    if env::var_os(CHILD_ENV).is_some() {
        let marker =
            PathBuf::from(env::var_os("MARS_TEST_PRE_GATE_MARKER").expect("pre-gate marker path"));
        let _ = run_process(
            ProcessSpec::shell(
                "pre-gate abort guardian child",
                Shell::UnixSh,
                format!("touch '{}'", marker.display()),
                marker.parent().expect("pre-gate marker parent"),
                128,
            )
            .with_timeout(Some(Duration::from_secs(10))),
        );
        panic!("pre-gate guardian child unexpectedly returned");
    }

    if !strict_backend_available_for_tests() {
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let marker = temp.path().join("must-not-run");
    let mut child = Command::new(std::env::current_exe().expect("current test executable"))
        .args([
            "--exact",
            "process_runner::tests::guardian_reaps_unit_when_runner_aborts_before_start_release",
        ])
        .env(CHILD_ENV, "1")
        .env("MARS_TEST_ABORT_BEFORE_START_RELEASE", "1")
        .env("MARS_TEST_PRE_GATE_MARKER", &marker)
        .current_dir(temp.path())
        .spawn()
        .expect("spawn isolated pre-gate guardian child test");
    let runner_pid = child.id();
    let exit_deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("query pre-gate guardian child") {
            break status;
        }
        if Instant::now() >= exit_deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("pre-gate failpoint did not abort its isolated runner");
        }
        thread::sleep(POLL_INTERVAL);
    };
    assert!(!status.success());
    assert!(!marker.exists(), "target crossed the unreleased start gate");

    let residue_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let residue = systemd_runner_residue(runner_pid);
        if residue.is_empty() {
            break;
        }
        assert!(
            Instant::now() < residue_deadline,
            "pre-gate runner abort left containment residue: {}",
            residue.join("; ")
        );
        thread::sleep(Duration::from_millis(50));
    }

    let next = run_process(
        ProcessSpec::shell(
            "post-pre-gate-abort slot probe",
            Shell::UnixSh,
            ":",
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(2))),
    )
    .expect("kernel released the pre-gate aborted runner's slot lock");
    assert!(next.status.is_some_and(|status| status.success()));
    assert!(next.process_tree.is_verified_empty());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires the trusted user-systemd/cgroup runtime; compile-only in claimed validation waves"]
fn guardian_reaps_unit_and_blocks_mutation_after_runner_sigabrt() {
    const CHILD_ENV: &str = "MARS_TEST_ABORTED_GUARDIAN_CHILD";
    if env::var_os(CHILD_ENV).is_some() {
        let started =
            PathBuf::from(env::var_os("MARS_TEST_GUARDIAN_STARTED").expect("started marker path"));
        let mutation = PathBuf::from(
            env::var_os("MARS_TEST_GUARDIAN_MUTATION").expect("mutation marker path"),
        );
        let trigger = PathBuf::from(
            env::var_os("MARS_TEST_GUARDIAN_TRIGGER").expect("mutation trigger path"),
        );
        let command = format!(
            "touch '{}'; while [ ! -e '{}' ]; do sleep 0.01; done; touch '{}'; sleep 30",
            started.display(),
            trigger.display(),
            mutation.display()
        );
        let _ = run_process(
            ProcessSpec::shell(
                "runner abort guardian child",
                Shell::UnixSh,
                command,
                started.parent().expect("started marker parent"),
                128,
            )
            .with_timeout(Some(Duration::from_secs(35))),
        );
        panic!("guardian child unexpectedly returned before its runner was aborted");
    }

    if !strict_backend_available_for_tests() {
        return;
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let started = temp.path().join("target-started");
    let mutation = temp.path().join("delayed-mutation");
    let trigger = temp.path().join("allow-mutation");
    let mut child = Command::new(std::env::current_exe().expect("current test executable"))
        .args([
            "--exact",
            "process_runner::tests::guardian_reaps_unit_and_blocks_mutation_after_runner_sigabrt",
        ])
        .env(CHILD_ENV, "1")
        .env("MARS_TEST_GUARDIAN_STARTED", &started)
        .env("MARS_TEST_GUARDIAN_MUTATION", &mutation)
        .env("MARS_TEST_GUARDIAN_TRIGGER", &trigger)
        .current_dir(temp.path())
        .spawn()
        .expect("spawn isolated guardian child test");
    let runner_pid = child.id();
    let start_deadline = Instant::now() + Duration::from_secs(10);
    while !started.exists() {
        assert!(
            child.try_wait().expect("query guardian child").is_none(),
            "guardian child exited before launching its target"
        );
        assert!(
            Instant::now() < start_deadline,
            "guardian child did not launch its target"
        );
        thread::sleep(POLL_INTERVAL);
    }

    let runner_pid_t = libc::pid_t::try_from(runner_pid).expect("runner pid_t");
    // SAFETY: runner_pid identifies the live isolated child owned by this test.
    assert_eq!(unsafe { libc::kill(runner_pid_t, libc::SIGABRT) }, 0);
    let status = child.wait().expect("reap aborted guardian child");
    assert!(!status.success());

    thread::sleep(Duration::from_millis(100));
    fs::write(&trigger, "go").expect("release any surviving target mutation");
    thread::sleep(Duration::from_millis(300));
    assert!(
        !mutation.exists(),
        "contained target mutated state after its runner was aborted"
    );

    let residue_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let residue = systemd_runner_residue(runner_pid);
        if residue.is_empty() {
            break;
        }
        assert!(
            Instant::now() < residue_deadline,
            "aborted runner left containment residue: {}",
            residue.join("; ")
        );
        thread::sleep(Duration::from_millis(50));
    }

    let next = run_process(
        ProcessSpec::shell(
            "post-abort slot probe",
            Shell::UnixSh,
            ":",
            temp.path(),
            128,
        )
        .with_timeout(Some(Duration::from_secs(2))),
    )
    .expect("kernel released the aborted runner's slot lock");
    assert!(next.status.is_some_and(|status| status.success()));
    assert!(next.process_tree.is_verified_empty());
}

#[cfg(target_os = "linux")]
#[cfg(unix)]
fn strict_backend_available_for_tests() -> bool {
    static AVAILABILITY: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    match AVAILABILITY.get_or_init(|| {
        let temp = tempfile::tempdir().expect("strict backend probe tempdir");
        let marker = temp.path().join("target-ran");
        let unit_capture = TestSystemdUnitNameCapture::start();
        let result = run_process(
            ProcessSpec::shell(
                "cached strict backend capability probe",
                Shell::UnixSh,
                format!("touch '{}'", marker.display()),
                temp.path(),
                128,
            )
            .with_timeout(Some(CONTENTION_RESILIENT_PROCESS_TEST_TIMEOUT)),
        );
        let unit_names = unit_capture.finish();
        match result {
            Ok(output) => {
                assert!(output.safety_evidence_verified());
                assert!(marker.exists());
                Ok(())
            }
            Err(error) if missing_delegated_user_manager_failure(&error).is_some() => {
                assert!(!marker.exists());
                Err(missing_delegated_user_manager_failure(&error)
                    .expect("matched delegated-manager failure")
                    .summary
                    .clone())
            }
            Err(error) if is_verified_backend_unavailable(&error) => {
                assert!(!marker.exists());
                assert_systemd_units_have_no_residue(&unit_names);
                Err(error.to_string())
            }
            Err(error) => panic!("unexpected strict backend capability failure: {error:?}"),
        }
    }) {
        Ok(()) => true,
        Err(reason) => {
            eprintln!(
                    "skipping containment-dependent test: delegated systemd user manager unavailable: {reason}"
                );
            false
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[cfg(unix)]
fn strict_backend_available_for_tests() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn report_verified_backend_unavailable_skip(error: &ProcessRunError, unit_names: &[String]) {
    if let Some(failure) = missing_delegated_user_manager_failure(error) {
        eprintln!(
            "skipping containment-dependent test: delegated systemd user manager unavailable: {}",
            failure.summary
        );
        return;
    }
    assert_systemd_units_have_no_residue(unit_names);
    eprintln!(
        "skipping containment-dependent test: verified containment backend unavailable: {error}"
    );
}

#[cfg(target_os = "linux")]
fn assert_systemd_units_have_no_residue(unit_names: &[String]) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let residue = captured_systemd_unit_residue(unit_names);
        if residue.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "strict backend left captured containment residue: {}",
            residue.join("; ")
        );
        thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(target_os = "linux")]
fn captured_systemd_unit_residue(unit_names: &[String]) -> Vec<String> {
    let mut residue = Vec::new();
    let systemctl = find_trusted_unix_executable(
        "systemctl",
        &[
            "/usr/bin/systemctl",
            "/bin/systemctl",
            "/run/current-system/sw/bin/systemctl",
        ],
    )
    .expect("trusted systemctl");
    let runtime_root = trusted_linux_runtime_root().expect("trusted runtime root");
    for unit_name in unit_names {
        let units = Command::new(&systemctl)
            .env_clear()
            .env("XDG_RUNTIME_DIR", &runtime_root)
            .stdin(Stdio::null())
            .args([
                "--user",
                "list-units",
                unit_name,
                "--all",
                "--no-legend",
                "--no-pager",
                "--plain",
            ])
            .output()
            .expect("list captured runner unit");
        if !units.status.success() {
            let stderr = String::from_utf8_lossy(&units.stderr);
            residue.push(format!(
                "systemctl observation error for {unit_name}: status {}; stderr={:?}",
                units.status,
                stderr.trim()
            ));
        } else {
            residue.extend(
                String::from_utf8_lossy(&units.stdout)
                    .lines()
                    .map(|line| format!("unit {line}")),
            );
        }
    }

    let runtime_names = unit_names
        .iter()
        .map(|unit_name| {
            unit_name
                .strip_suffix(".service")
                .unwrap_or(unit_name)
                .to_owned()
        })
        .collect::<BTreeSet<_>>();
    residue.extend(
        fs::read_dir(runtime_root)
            .expect("read runtime root")
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| runtime_names.contains(name))
            .map(|name| format!("runtime {name}")),
    );

    let captured_names = unit_names
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let manager = systemd_user_manager_cgroup().expect("systemd user manager cgroup");
    let app_slice = Path::new("/sys/fs/cgroup")
        .join(manager.strip_prefix("/").unwrap_or(&manager))
        .join("app.slice");
    residue.extend(
        fs::read_dir(app_slice)
            .expect("read user app.slice")
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| captured_names.contains(name.as_str()))
            .map(|name| format!("cgroup {name}")),
    );

    for entry in fs::read_dir("/proc").expect("read proc") {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let Ok(command_line) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        for unit_name in unit_names {
            if command_line_references_systemd_unit(&command_line, unit_name) {
                residue.push(format!(
                    "process {} for {unit_name}",
                    entry.file_name().to_string_lossy()
                ));
            }
        }
    }
    residue
}

#[cfg(target_os = "linux")]
fn command_line_references_systemd_unit(command_line: &[u8], unit_name: &str) -> bool {
    if command_line
        .split(|byte| *byte == 0)
        .any(|argument| argument == unit_name.as_bytes())
    {
        return true;
    }
    let runtime_name = unit_name.strip_suffix(".service").unwrap_or(unit_name);
    let runtime_name = runtime_name.as_bytes();
    command_line
        .windows(runtime_name.len())
        .enumerate()
        .any(|(index, candidate)| {
            if candidate != runtime_name {
                return false;
            }
            let before_is_boundary = index == 0 || matches!(command_line[index - 1], b'/' | b'\0');
            let after = index + runtime_name.len();
            let after_is_boundary =
                after == command_line.len() || matches!(command_line[after], b'/' | b'\0');
            before_is_boundary && after_is_boundary
        })
}

#[cfg(target_os = "linux")]
#[test]
fn systemd_unit_name_capture_is_thread_local_and_raii_scoped() {
    let main_capture = TestSystemdUnitNameCapture::start();
    record_systemd_unit_name_for_test("mars-process-1-26.service");
    let child_names = thread::spawn(|| {
        record_systemd_unit_name_for_test("mars-process-1-ignored.service");
        let child_capture = TestSystemdUnitNameCapture::start();
        record_systemd_unit_name_for_test("mars-process-1-260.service");
        child_capture.finish()
    })
    .join()
    .expect("join isolated unit-name capture");
    record_systemd_unit_name_for_test("mars-process-1-27.service");

    assert_eq!(child_names, vec!["mars-process-1-260.service".to_string()]);
    assert_eq!(
        main_capture.finish(),
        vec![
            "mars-process-1-26.service".to_string(),
            "mars-process-1-27.service".to_string()
        ]
    );
    let runtime_260 = b"/run/user/1000/mars-process-1-260/environment\0target\0";
    assert!(!command_line_references_systemd_unit(
        runtime_260,
        "mars-process-1-26.service"
    ));
    assert!(command_line_references_systemd_unit(
        runtime_260,
        "mars-process-1-260.service"
    ));
    assert!(command_line_references_systemd_unit(
        b"systemd-run\0--unit\0mars-process-1-26.service\0",
        "mars-process-1-26.service"
    ));

    let abandoned_capture = TestSystemdUnitNameCapture::start();
    record_systemd_unit_name_for_test("mars-process-1-abandoned.service");
    drop(abandoned_capture);
    let fresh_capture = TestSystemdUnitNameCapture::start();
    record_systemd_unit_name_for_test("mars-process-1-fresh.service");
    assert_eq!(
        fresh_capture.finish(),
        vec!["mars-process-1-fresh.service".to_string()]
    );
}

#[cfg(target_os = "linux")]
fn systemd_runner_residue(runner_pid: u32) -> Vec<String> {
    let prefix = format!("mars-process-{runner_pid}-");
    let pattern = format!("{prefix}*");
    let mut residue = Vec::new();
    let systemctl = find_trusted_unix_executable(
        "systemctl",
        &[
            "/usr/bin/systemctl",
            "/bin/systemctl",
            "/run/current-system/sw/bin/systemctl",
        ],
    )
    .expect("trusted systemctl");
    let units = Command::new(systemctl)
        .args([
            "--user",
            "list-units",
            &pattern,
            "--all",
            "--no-legend",
            "--no-pager",
            "--plain",
        ])
        .output()
        .expect("list runner units");
    if !units.status.success() {
        residue.push(format!("systemctl exited with {}", units.status));
    } else {
        residue.extend(
            String::from_utf8_lossy(&units.stdout)
                .lines()
                .map(|line| format!("unit {line}")),
        );
    }

    let runtime_root = trusted_linux_runtime_root().expect("trusted runtime root");
    residue.extend(
        fs::read_dir(runtime_root)
            .expect("read runtime root")
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with(&prefix))
            .map(|name| format!("runtime {name}")),
    );

    let manager = systemd_user_manager_cgroup().expect("systemd user manager cgroup");
    let app_slice = Path::new("/sys/fs/cgroup")
        .join(manager.strip_prefix("/").unwrap_or(&manager))
        .join("app.slice");
    residue.extend(
        fs::read_dir(app_slice)
            .expect("read user app.slice")
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| name.starts_with(&prefix))
            .map(|name| format!("cgroup {name}")),
    );

    for entry in fs::read_dir("/proc").expect("read proc") {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let Ok(command_line) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if String::from_utf8_lossy(&command_line).contains(&prefix) {
            residue.push(format!("process {}", entry.file_name().to_string_lossy()));
        }
    }
    residue
}

#[test]
fn stuck_owned_io_thread_aborts_instead_of_detaching() {
    const CHILD_ENV: &str = "MARS_TEST_STUCK_IO_CHILD";
    if env::var_os(CHILD_ENV).is_some() {
        let deadline_observed = PathBuf::from(
            env::var_os("MARS_TEST_STUCK_IO_DEADLINE_OBSERVED").expect("logical deadline marker"),
        );
        let unexpected_return = PathBuf::from(
            env::var_os("MARS_TEST_STUCK_IO_UNEXPECTED_RETURN").expect("unexpected-return marker"),
        );

        struct StepClock {
            elapsed: std::cell::Cell<Duration>,
            deadline_observed: PathBuf,
            deadline_published: std::cell::Cell<bool>,
        }

        impl IoThreadClock for StepClock {
            type Deadline = Duration;

            fn deadline_after(&self, duration: Duration) -> Self::Deadline {
                self.elapsed.get().saturating_add(duration)
            }

            fn before(&self, deadline: &Self::Deadline) -> bool {
                self.elapsed.get() < *deadline
            }

            fn wait(&self, duration: Duration) {
                let elapsed = self.elapsed.get().saturating_add(duration);
                self.elapsed.set(elapsed);
                if elapsed >= THREAD_JOIN_GRACE && !self.deadline_published.replace(true) {
                    fs::write(&self.deadline_observed, b"deadline-elapsed")
                        .expect("publish logical deadline observation");
                }
            }
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn(|| loop {
            thread::sleep(Duration::from_secs(60));
        });
        let thread = OwnedIoThread { handle, cancel };
        let clock = StepClock {
            elapsed: std::cell::Cell::new(Duration::ZERO),
            deadline_observed,
            deadline_published: std::cell::Cell::new(false),
        };
        let _ = thread.finish_with_clock(false, "synthetic stuck I/O owner", &clock);
        fs::write(unexpected_return, b"returned").expect("publish unexpected stuck-owner return");
        panic!("stuck owner unexpectedly returned");
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let deadline_observed = temp.path().join("deadline-observed");
    let unexpected_return = temp.path().join("unexpected-return");
    let stderr_path = temp.path().join("stderr");
    let stderr = fs::File::create(&stderr_path).expect("create child stderr capture");
    let mut child = Command::new(std::env::current_exe().expect("current test executable"))
        .args([
            "--exact",
            "process_runner::tests::stuck_owned_io_thread_aborts_instead_of_detaching",
        ])
        .env(CHILD_ENV, "1")
        .env("MARS_TEST_STUCK_IO_DEADLINE_OBSERVED", &deadline_observed)
        .env("MARS_TEST_STUCK_IO_UNEXPECTED_RETURN", &unexpected_return)
        .current_dir(temp.path())
        .stderr(stderr)
        .spawn()
        .expect("spawn stuck-owner child test");
    // This is only a harness liveness fuse, not the cleanup-deadline assertion. Its 60-second
    // margin is 120 times the production join grace; expiry means the injected clock no longer
    // drives the owner to its fail-closed state, rather than that cleanup was slightly slow.
    let harness_deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll logical-deadline child") {
            break status;
        }
        if Instant::now() >= harness_deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("stuck-owner child did not react to the injected cleanup deadline");
        }
        thread::sleep(POLL_INTERVAL);
    };
    assert!(!status.success());
    assert!(
        deadline_observed.exists(),
        "owner failed closed before the injected join deadline elapsed"
    );
    assert!(
        !unexpected_return.exists(),
        "stuck I/O owner was detached instead of failing closed"
    );
    assert!(
        fs::read_to_string(stderr_path)
            .expect("read child stderr capture")
            .contains(
                "fatal: synthetic stuck I/O owner remained live past its bounded cleanup deadline"
            ),
        "fatal owner diagnostic must survive ordinary libtest capture"
    );
}

mod process_cancellation_child_scope {
    use super::ProcessCancellation;

    #[test]
    fn sibling_child_scopes_isolate_targeted_cancellation() {
        let root = ProcessCancellation::new();
        let child_a = root.child_scope();
        let child_b = root.child_scope();

        assert!(!root.is_cancelled());
        assert!(!child_a.is_cancelled());
        assert!(!child_b.is_cancelled());

        child_a.cancel();

        assert!(child_a.is_cancelled());
        assert!(!child_b.is_cancelled());
        assert!(!root.is_cancelled());
    }

    #[test]
    fn parent_cancel_propagates_to_existing_child_scopes() {
        let root = ProcessCancellation::new();
        let child_a = root.child_scope();
        let child_b = root.child_scope();

        root.cancel();

        assert!(root.is_cancelled());
        assert!(child_a.is_cancelled());
        assert!(child_b.is_cancelled());
    }

    #[test]
    fn grandchild_observes_ancestor_cancellation_without_upward_propagation() {
        let root = ProcessCancellation::new();
        let child = root.child_scope();
        let grandchild = child.child_scope();

        root.cancel();
        assert!(grandchild.is_cancelled());
        assert!(child.is_cancelled());

        let root = ProcessCancellation::new();
        let child = root.child_scope();
        let grandchild = child.child_scope();

        grandchild.cancel();
        assert!(grandchild.is_cancelled());
        assert!(!child.is_cancelled());
        assert!(!root.is_cancelled());
    }

    #[test]
    fn scope_clones_share_cancellation_but_sibling_child_scopes_do_not() {
        let root = ProcessCancellation::new();
        let child = root.child_scope();
        let clone_a = child.clone();
        let clone_b = child.clone();
        let sibling = root.child_scope();

        clone_a.cancel();

        assert!(child.is_cancelled());
        assert!(clone_b.is_cancelled());
        assert!(!sibling.is_cancelled());
        assert!(!root.is_cancelled());
    }

    #[test]
    fn child_scope_created_from_cancelled_parent_starts_cancelled() {
        let root = ProcessCancellation::new();
        root.cancel();
        let child = root.child_scope();
        assert!(child.is_cancelled());
    }
}

include!("tests_part2.rs");

#[cfg(target_os = "linux")]
#[test]
fn grok_private_runtime_needs_no_inner_sandbox_profile() {
    let spec = ProcessSpec::direct("profile test", "/bin/true", [] as [&str; 0], "/tmp", 1024);
    assert!(private_runtime_files_for_spec(&spec).unwrap().is_empty());
    let grok = spec.with_private_runtime_grok_home(true);
    assert!(private_runtime_files_for_spec(&grok).unwrap().is_empty());
}

#[test]
fn grok_continuation_refuses_uncontained_or_substituted_process_specs() {
    let mut spec = ProcessSpec::direct(
        "continuation",
        "/bin/true",
        ["--prompt-file", "p"],
        "/tmp",
        1024,
    )
    .with_private_runtime_home(true)
    .with_private_runtime_grok_home(true)
    .with_stdin(StdinMode::Interactive)
    .with_side_effect_confinement(SideEffectConfinementProfile::ExternalGrok(
        ExternalGrokProfile::read_write("/tmp"),
    ));
    spec.grok_worker_continuation = true;
    assert!(validate_process_spec_bounds(&spec).is_ok());
    let mut changed = spec.clone();
    changed.containment = ContainmentPolicy::TrustedBestEffort;
    assert!(validate_process_spec_bounds(&changed).is_err());
    let mut changed = spec.clone();
    changed.private_runtime_grok_home = false;
    assert!(validate_process_spec_bounds(&changed).is_err());
    let mut changed = spec.clone();
    changed.side_effects = SideEffectConfinementProfile::TrustedCompatibility;
    assert!(validate_process_spec_bounds(&changed).is_err());
    spec.stdin = StdinMode::Null;
    assert!(validate_process_spec_bounds(&spec).is_err());
}
