//! Temporary admission for one explicitly authorized qualification Worker.
//! No static capability, serialized receipt, or operator flag grants this route.
use super::*;
use crate::runtime_adapter::{deepseek, RuntimeCapabilities, WorkspaceWritability};

const REFUSAL: &str = "writable_deepseek_qualification_boundary_refused";

fn identity(spec: &ExternalAgentCommand) -> Result<&ExternalAgentLifecycleIdentity> {
    let identity = spec.agent_lifecycle.as_ref().context(REFUSAL)?;
    if identity.role != "worker"
        || identity.task_id.is_empty()
        || spec.invocation != ExternalAgentInvocation::DeepSeek
        || spec.workspace_access != WorkspaceAccess::ReadWrite
        || spec.writable_launch_target != WritableLaunchTarget::ManagedChildWorktree
        || !spec.cwd.is_absolute()
        || spec.timeout.is_zero()
        || spec.timeout > Duration::from_secs(1200)
        || spec.model_provider.is_some()
        || spec.output_schema.is_some()
        || spec.assignment_messaging_launch.is_some()
        || spec.cam_authority_socket_pin.is_some()
        || spec
            .assignment_process_launch_attempt
            .is_some_and(|attempt| attempt != 1)
        || spec
            .assignment_process_launch_kind
            .is_some_and(|kind| kind != AssignmentProcessLaunchKind::AssignmentChild)
        || !crate::supervise::deepseek_qualification::writable_candidate_matches(
            &identity.registry_repo,
            &identity.run_id,
            &identity.task_id,
            spec.model.as_deref(),
            spec.reasoning_effort.as_deref(),
        )
    {
        bail!("{REFUSAL}: requires live archived qualification authority for this managed terminal Worker");
    }
    Ok(identity)
}

fn program_digest(spec: &ExternalAgentCommand) -> Result<String> {
    let program = deepseek::resolve_configured_executable(Some(spec.program.as_os_str()))?;
    let bytes = read_bounded_regular_file_nofollow(&program, 64 * 1024 * 1024)?;
    Ok(sha256_hex(&bytes))
}

fn contract(spec: &ExternalAgentCommand) -> Result<()> {
    identity(spec)?;
    let config = spec.runtime_adapter.as_ref().context(REFUSAL)?;
    if config.binary_path() != spec.program {
        bail!("{REFUSAL}: executable differs from the selected adapter");
    }
    // Keep the public/default adapter immutable and read-only. Candidate argv and
    // overlay are rendered separately only after this supervisor admission.
    deepseek::prove_read_only_launch(
        config,
        &LaunchContext {
            prompt: &spec.prompt,
            model: spec.model.as_deref(),
            effort: spec.reasoning_effort.as_deref(),
            cwd: &spec.cwd,
            output: &spec.output_last_message,
        },
        None,
    )?;
    Ok(())
}

/// The inner workspace-write sandbox also needs the journal carrier. The outer
/// profile keeps that carrier read-only and projects only the exact held file
/// writable; this directory argument never grants an additional outer write root.
pub(super) fn journal_directory(spec: &ExternalAgentCommand) -> Result<PathBuf> {
    let lifecycle = identity(spec)?;
    let declared = spec.worker_journal_artifacts.first().context(REFUSAL)?;
    let incoming = normalized_absolute_path(&declared.incoming_root, "DeepSeek incoming root")?;
    let expected = incoming.join("worker-journals");
    if spec.worker_journal_artifacts.len() != 1
        || declared.worker_id != lifecycle.task_id
        || declared.path != expected.join(format!("{}.jsonl", lifecycle.task_id))
        || fs::canonicalize(&incoming)? != incoming
        || fs::canonicalize(&expected)? != expected
        || !expected.is_dir()
    {
        bail!("{REFUSAL}: journal must retain its exact physical incoming carrier");
    }
    Ok(expected)
}

pub(super) fn select(
    mut spec: ExternalAgentCommand,
    assignment_id: String,
    non_delegating: bool,
) -> Result<ExternalAgentCommand> {
    let lifecycle = identity(&spec)?;
    if !non_delegating || lifecycle.task_id != assignment_id {
        bail!("{REFUSAL}: selection requires the exact non-delegating terminal Worker");
    }
    contract(&spec)?;
    let mut selection =
        WritableRuntimeSelectionEvidence::from_command(assignment_id, RuntimeId::DeepSeek, &spec)?;
    selection.program_sha256 = Some(program_digest(&spec)?);
    spec.writable_runtime_selection = Some(selection);
    spec.worktree_writable_confinement = None;
    Ok(spec)
}

pub(super) fn selected_capabilities(
    spec: &ExternalAgentCommand,
    expected_assignment: Option<&str>,
) -> Result<RuntimeCapabilities> {
    let lifecycle = identity(spec)?;
    let selected = spec.writable_runtime_selection.as_ref().context(REFUSAL)?;
    if !selected.matches_command(spec, RuntimeId::DeepSeek)
        || selected.assignment_id != lifecycle.task_id
        || expected_assignment.is_some_and(|id| id != selected.assignment_id)
        || selected.program_sha256.as_deref() != Some(program_digest(spec)?.as_str())
    {
        bail!("{REFUSAL}: selected executable, model, effort, workspace or assignment drifted");
    }
    contract(spec)?;
    Ok(RuntimeCapabilities {
        writable_workspace: WorkspaceWritability::Partial,
        ..RuntimeCapabilities::DEEPSEEK_HEADLESS_READ_ONLY
    })
}

pub(super) fn verified_capabilities(spec: &ExternalAgentCommand) -> Result<RuntimeCapabilities> {
    let capabilities = selected_capabilities(spec, None)?;
    let selected = spec.writable_runtime_selection.as_ref().context(REFUSAL)?;
    let proof = spec
        .worktree_writable_confinement
        .as_ref()
        .context(REFUSAL)?;
    let WorktreeWritableConfinementAuthority::Direct(admission) = &proof.authority else {
        bail!("{REFUSAL}: nested authority cannot admit a qualification Worker");
    };
    let journal = spec.worker_journal_artifacts.first().context(REFUSAL)?;
    if proof.selected_launch.as_ref() != Some(selected)
        || !proof.command.matches_command(spec, false)
        || admission.version != WORKTREE_WRITABLE_ADMISSION_SCHEMA_VERSION
        || admission.assignment_id != selected.assignment_id
        || admission.attempt != 1
        || admission.target != WritableLaunchTarget::ManagedChildWorktree
        || admission.worktree.kind != ManagedWorktreeAdmissionKind::ManagedDisposable
        || admission.worktree.worktree_id != selected.assignment_id
        || admission.claims.state != HeldPathClaimsAdmissionState::Held
        || admission.claims.token == 0
        || admission.claims.paths.is_empty()
        || admission.claims.paths.iter().any(|path| {
            path.as_os_str().is_empty()
                || path.is_absolute()
                || path
                    .components()
                    .any(|part| !matches!(part, std::path::Component::Normal(_)))
        })
        || admission.native_sandbox.runtime != RuntimeId::DeepSeek
        || admission.native_sandbox.workspace_access != WorkspaceAccess::ReadWrite
        || admission.native_sandbox.side_effect_confinement != SideEffectConfinement::Verified
        || spec.assignment_process_launch_kind != Some(AssignmentProcessLaunchKind::AssignmentChild)
        || spec.worker_journal_artifacts.len() != 1
        || journal.worker_id != selected.assignment_id
    {
        bail!(
            "{REFUSAL}: missing or stale managed-worktree confinement, launch or journal evidence"
        );
    }
    spec.verify_assignment_child_admission_identity()?;
    journal_directory(spec)?;
    Ok(capabilities)
}

/// Selection is useful for collecting a qualification candidate, but target release
/// additionally needs the audited composed profile/dependency closure and invocation-wide
/// usage coverage. Known disable rows and the main-session stream cannot prove these.
/// Never infer them from a flag, intent archive, prompt, OS confinement or offline stream.
pub(super) fn verify_release(spec: &ExternalAgentCommand) -> Result<()> {
    verified_capabilities(spec)?;
    deepseek::require_writable_qualification_contract()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::artifacts::{ArtifactRunWriter, RunArtifactFamily};
    use crate::orchestrator::RunId;
    use crate::supervise::deepseek_qualification;
    #[cfg(unix)]
    use crate::supervise::{SupervisorRunOptions, SupervisorRuntime};

    fn fixture() -> Result<(
        tempfile::TempDir,
        deepseek_qualification::OperatorRunGuard,
        ExternalAgentCommand,
    )> {
        fixture_with_workspace(None)
    }

    fn fixture_with_workspace(
        workspace: Option<&Path>,
    ) -> Result<(
        tempfile::TempDir,
        deepseek_qualification::OperatorRunGuard,
        ExternalAgentCommand,
    )> {
        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let root = temp.path().canonicalize()?;
        let run_id = RunId::new("boundary-qualification")?;
        #[cfg(unix)]
        let guard = {
            let mut plan: serde_json::Value = serde_json::from_str(include_str!(
                "../../examples/supervise/qualification-grok47-acp.json"
            ))?;
            plan["assignments"][0]["id"] = serde_json::json!("worker");
            plan["assignments"][0]["runtime"] = serde_json::json!("deepseek");
            plan["role_models"]["worker"]["model"] = serde_json::json!("deepseek-synthetic");
            plan["role_models"]["worker"]["reasoning_effort"] = serde_json::json!("high");
            let budget = serde_json::from_value(plan["run_budget"].clone())?;
            let plan = serde_json::from_value(plan)?;
            let options = SupervisorRunOptions {
                repo: root.clone(),
                plan_file: "unused.json".into(),
                run_id: run_id.clone(),
                parent_node: None,
                codex_bin: "codex".into(),
                runtime: SupervisorRuntime::Codex,
                allow_dirty_primary: false,
                allow_live_run_collision: false,
                development_codex_network: false,
                admission_overrides: Default::default(),
                budget_overrides: Default::default(),
                budget_max_duration_seconds: None,
                machine_global_retention: None,
            };
            let guard = deepseek_qualification::bind_operator_run(&root, options.run_id.as_str())?;
            let mut writer = ArtifactRunWriter::reserve(
                &root,
                RunArtifactFamily::Supervise,
                options.run_id.clone(),
                "boundary-test",
            )?;
            deepseek_qualification::archive_and_admit(
                &mut writer,
                &root,
                &options,
                &plan,
                &budget,
            )?;
            guard
        };
        // These portable tests exercise command/proof drift, not private archive
        // custody. Unsupported hosts have a separate real archive-refusal test;
        // this existing test-only admission seam never exists in production.
        #[cfg(not(unix))]
        let guard = deepseek_qualification::admit_for_test(
            &root,
            run_id.as_str(),
            "worker",
            "deepseek-synthetic",
            "high",
        );
        let workspace = workspace.map_or_else(|| root.join("workspace"), Path::to_path_buf);
        fs::create_dir(&workspace)?;
        let program = root.join("dsh");
        fs::write(&program, b"synthetic pinned executable")?;
        let prompt = root.join("worker.prompt.md");
        fs::write(&prompt, b"bounded qualification")?;
        let incoming = root.join("incoming");
        fs::create_dir_all(incoming.join("worker-journals"))?;
        let journal = incoming.join("worker-journals/worker.jsonl");
        fs::write(&journal, b"")?;
        let mut config = RuntimeAdapterConfig::defaults(RuntimeId::DeepSeek);
        config.binary = Some(program.clone());
        let grant = crate::mutation_taxonomy::admit_assignment_child_process_intent(
            run_id.as_str(),
            "worker",
            1,
            // Match trusted supervisor issuance. The selected runtime's
            // canonical executable is sealed separately at target release.
            Path::new("codex"),
            Some("deepseek-synthetic"),
            "worker-duty",
        )?;
        let spec = ExternalAgentCommand::codex(
            &program,
            workspace,
            prompt,
            root.join("events.jsonl"),
            incoming.join("report.json"),
            Duration::from_secs(10),
        )
        .with_runtime_adapter(RuntimeId::DeepSeek, config)
        .with_model_selection(Some("deepseek-synthetic".into()), Some("high".into()))
        .with_workspace_access(WorkspaceAccess::ReadWrite)
        .with_agent_lifecycle(&root, "worker", run_id.as_str(), "worker")
        .with_worker_journal_artifact("worker", incoming, journal)
        .with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant)
        .with_writable_runtime_selection("worker", RuntimeId::DeepSeek, true)?
        .with_worktree_writable_confinement(WorktreeWritableAdmission {
            version: WORKTREE_WRITABLE_ADMISSION_SCHEMA_VERSION,
            assignment_id: "worker".into(),
            attempt: 1,
            target: WritableLaunchTarget::ManagedChildWorktree,
            worktree: ManagedWorktreeAdmission {
                kind: ManagedWorktreeAdmissionKind::ManagedDisposable,
                worktree_id: "worker".into(),
            },
            claims: HeldPathClaimsAdmission {
                state: HeldPathClaimsAdmissionState::Held,
                token: 1,
                paths: vec!["README.md".into()],
            },
            native_sandbox: NativeSandboxAdmission {
                runtime: RuntimeId::DeepSeek,
                workspace_access: WorkspaceAccess::ReadWrite,
                side_effect_confinement: SideEffectConfinement::Verified,
            },
        });
        Ok((temp, guard, spec))
    }

    #[test]
    fn candidate_profile_confines_writes_to_workspace_and_exact_journal() -> Result<()> {
        // Keep the profile fixture outside the archive repository: this tests
        // the actual builder with the existing private admission seam, without
        // claiming managed Git materialization or unsupported archive custody.
        let workspace_temp = tempfile::tempdir()?;
        let workspace = workspace_temp.path().canonicalize()?.join("workspace");
        let (_temp, _guard, mut spec) = fixture_with_workspace(Some(&workspace))?;
        assert!(external_control_state_binding(&spec.cwd)?.is_none());
        let WorktreeWritableConfinementAuthority::Direct(admission) = &spec
            .worktree_writable_confinement
            .as_ref()
            .context("candidate confinement proof missing")?
            .authority
        else {
            bail!("candidate must have direct Worker admission");
        };
        let admission = admission.clone();
        let patch = deepseek::launch_patch_path(&spec.prompt);
        fs::write(&patch, b"synthetic launch patch")?;
        spec = spec
            .clone()
            .with_read_only_input_file(spec.prompt.clone())
            .with_writable_runtime_selection("worker", RuntimeId::DeepSeek, true)?
            .with_worktree_writable_confinement(admission);
        assert!(verified_capabilities(&spec)?.admits_worktree_writable());

        let declared = &spec.worker_journal_artifacts[0];
        let carrier = journal_directory(&spec)?;
        assert!(!declared.incoming_root.starts_with(&spec.cwd));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&carrier, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&declared.path, fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(target_os = "linux")]
        for name in CODEX_WRITABLE_ROOT_PROTECTED_MOUNT_TARGETS {
            use std::os::unix::fs::PermissionsExt;
            let path = carrier.join(name);
            fs::create_dir(&path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        // Exercise profile construction independently of managed Git custody.
        // Validate the real input/journal files, including held descriptors on
        // Linux, rather than constructing synthetic filesystem capabilities.
        let mut controls = ProtectedWorktreeControls {
            control_hidden_roots: crate::repository_state::unbound_control_masks()?,
            ..ProtectedWorktreeControls::default()
        };
        controls.exact_read_only_input_files =
            validate_exact_read_only_input_files(&spec, &controls)?;
        controls.exact_writable_artifact_files =
            validate_exact_writable_artifact_files(&spec, &controls)?;
        controls.writable_artifact_root =
            Some(validate_artifact_parent_disjoint(&spec, &controls)?);
        let SideEffectConfinementProfile::ExternalCodex(actual) = external_side_effect_profile(
            &spec,
            &spec.program,
            ExternalProgramTrust::ExplicitCustom,
            &controls,
        )?
        else {
            bail!("DeepSeek candidate must use the external Codex profile");
        };
        assert_eq!(actual.workspace_access(), WorkspaceAccess::ReadWrite);
        // This assertion fails on the shared-directory grant before the repair.
        assert!(actual.writable_artifact_roots().is_empty());
        assert!(actual.visible_read_write_roots().is_empty());
        assert_eq!(
            actual.visible_read_write_files(),
            std::slice::from_ref(&declared.path)
        );
        assert!(!actual.visible_read_write_files().contains(&carrier));

        // Whole-profile equality also checks exact read-only launch assets on
        // Windows, whose profile has no read-only-file inspection accessor.
        let mut expected = ExternalCodexProfile::read_write(&spec.cwd)
            .with_visible_read_only_file(&spec.program)
            .with_visible_read_only_file(&patch)
            .with_visible_read_only_file(&spec.prompt);
        #[cfg(target_os = "linux")]
        {
            expected = expected
                .with_visible_read_only_root(&carrier)
                .with_visible_read_write_file_capability(
                    &declared.path,
                    std::sync::Arc::clone(&controls.exact_writable_artifact_files[0].held_file),
                )?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            expected = expected.with_visible_read_write_file(&declared.path);
        }
        for root in &controls.control_hidden_roots {
            expected = expected.with_hidden_root(root);
        }
        assert_eq!(actual, expected);
        assert!(verify_release(&spec)
            .unwrap_err()
            .to_string()
            .contains("profile_and_usage_unqualified"));

        // Codex still publishes its final-message file in the shared staging
        // directory; excluding DeepSeek must preserve that existing behavior.
        let codex = ExternalAgentCommand::codex(
            &spec.program,
            &spec.cwd,
            &spec.prompt,
            &spec.json_log,
            &spec.output_last_message,
            spec.timeout,
        )
        .with_workspace_access(WorkspaceAccess::ReadWrite)
        .with_worker_journal_artifact("worker", &declared.incoming_root, &declared.path);
        let SideEffectConfinementProfile::ExternalCodex(codex_profile) =
            external_side_effect_profile(
                &codex,
                &spec.program,
                ExternalProgramTrust::TrustedSystemCodex,
                &controls,
            )?
        else {
            bail!("Codex profile missing");
        };
        assert_eq!(
            codex_profile.writable_artifact_roots(),
            std::slice::from_ref(&declared.incoming_root)
        );
        assert_eq!(codex_profile.workspace_access(), WorkspaceAccess::ReadWrite);
        assert!(codex_profile.visible_read_write_roots().is_empty());
        assert_eq!(
            codex_profile.visible_read_write_files(),
            std::slice::from_ref(&declared.path)
        );
        Ok(())
    }

    fn report(spec: &ExternalAgentCommand, missing_usage: bool) -> Result<ExternalAgentRun> {
        let mut events: Vec<serde_json::Value> =
            include_str!("../runtime_adapter/fixtures/deepseek/completed.ndjson")
                .lines()
                .filter(|line| !line.starts_with('#'))
                .map(serde_json::from_str)
                .collect::<std::result::Result<_, _>>()?;
        events[0]["cwd"] = serde_json::json!(spec.cwd);
        events[0]["model"] = serde_json::json!(spec.model);
        for event in &mut events {
            if event["type"] == "tool_call" {
                event["input"]["file_path"] = serde_json::json!(spec.cwd.join("README.md"));
            }
            if missing_usage && event["phase"] == "step_end" {
                event.as_object_mut().unwrap().remove("usage");
            }
        }
        let mut bytes = Vec::new();
        for event in events {
            serde_json::to_writer(&mut bytes, &event)?;
            bytes.push(b'\n');
        }
        let mut report = failed_external_run(spec, Instant::now(), vec![], false, "fixture".into());
        report.stdout = summarize_redacted_output(
            &CapturedBytes::from_bytes_for_test(bytes),
            &CredentialRedactor::default(),
        );
        report.stdout.target_launch_attempted = true;
        report.error = None;
        report.exit_code = Some(0);
        report.publishable = true;
        report.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
            ContainmentBackend::SystemdUserService,
        ));
        report.side_effects = Some(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex,
        ));
        report.output_last_message = Some(b"inspection complete".to_vec());
        deepseek_capture::bind_launch(spec, &mut report)?;
        let declared = &spec.worker_journal_artifacts[0];
        let entry = serde_json::json!({
            "command": ["true"], "cwd": spec.cwd,
            "start_timestamp": "2026-12-05T00:00:00Z", "end_timestamp": "2026-12-05T00:00:01Z", "changed_paths": []
        });
        report.replace_worker_journal_artifacts(vec![WorkerJournalArtifactCapture {
            worker_id: declared.worker_id.clone(),
            path: declared.path.clone(),
            command_binding: Some(WorkerJournalCommandBinding {
                executable: normalized_absolute_path(
                    &env::current_exe()?,
                    "current MACO journal appender",
                )?,
                journal: declared.path.clone(),
                device: 1,
                inode: 2,
                cwd: spec.cwd.clone(),
            }),
            status: WorkerJournalArtifactCaptureStatus::Loaded(serde_json::to_vec(&entry)?),
        }]);
        Ok(report)
    }

    #[test]
    fn bounded_candidate_binds_identity_and_proof_without_promoting_production() -> Result<()> {
        let (_temp, guard, spec) = fixture()?;
        assert!(verified_capabilities(&spec)?.admits_worktree_writable());
        assert!(!RuntimeCapabilities::DEEPSEEK.admits_worktree_writable());
        assert!(!deepseek_qualification::production_qualified());
        assert!(spec
            .clone()
            .with_writable_runtime_selection("worker", RuntimeId::DeepSeek, false)
            .is_err());
        assert!(spec
            .clone()
            .with_writable_runtime_selection("other-worker", RuntimeId::DeepSeek, true)
            .is_err());
        let argv = runtime_adapter_argv(&spec)?;
        assert!(argv
            .windows(2)
            .any(|pair| pair[0] == "--permission-mode" && pair[1] == "workspace-write"));
        let journal_root = journal_directory(&spec)?;
        assert_eq!(argv.iter().filter(|arg| *arg == "--add-dir").count(), 1);
        assert!(argv
            .windows(2)
            .any(|pair| pair[0] == "--add-dir" && pair[1] == journal_root.as_os_str()));
        assert!(verify_release(&spec)
            .unwrap_err()
            .to_string()
            .contains("profile_and_usage_unqualified"));
        drop(guard);
        assert!(verified_capabilities(&spec).is_err());
        let identity = spec.agent_lifecycle.as_ref().unwrap();
        let _flag_only =
            deepseek_qualification::bind_operator_run(&identity.registry_repo, &identity.run_id)?;
        assert!(selected_capabilities(&spec, None).is_err());
        Ok(())
    }

    #[test]
    fn candidate_refuses_command_authority_journal_and_confinement_drift() -> Result<()> {
        let (_temp, _guard, spec) = fixture()?;
        for case in [
            "model",
            "effort",
            "cwd",
            "role",
            "run",
            "primary",
            "selection",
            "proof",
            "unverified",
            "journal",
            "journal-root",
            "grant",
            "argv",
            "environment",
            "timeout",
            "process-attempt",
            "authority-socket",
            "schema",
        ] {
            let mut changed = spec.clone();
            match case {
                "model" => changed.model = Some("other".into()),
                "effort" => changed.reasoning_effort = Some("low".into()),
                "cwd" => changed.cwd = changed.cwd.join("other"),
                "role" => changed.agent_lifecycle.as_mut().unwrap().role = "researcher".into(),
                "run" => changed.agent_lifecycle.as_mut().unwrap().run_id = "other".into(),
                "primary" => changed.writable_launch_target = WritableLaunchTarget::PrimaryWorktree,
                "selection" => changed.writable_runtime_selection = None,
                "proof" => changed.worktree_writable_confinement = None,
                "unverified" => {
                    if let WorktreeWritableConfinementAuthority::Direct(admission) = &mut changed
                        .worktree_writable_confinement
                        .as_mut()
                        .unwrap()
                        .authority
                    {
                        admission.native_sandbox.side_effect_confinement =
                            SideEffectConfinement::Unverified;
                    }
                }
                "journal" => changed.worker_journal_artifacts.clear(),
                "journal-root" => {
                    changed.worker_journal_artifacts[0].path = changed.worker_journal_artifacts[0]
                        .incoming_root
                        .join("other.jsonl")
                }
                "grant" => changed.assignment_process_launch_grant = None,
                "timeout" => changed.timeout = Duration::from_secs(1201),
                "process-attempt" => changed.assignment_process_launch_attempt = Some(2),
                "authority-socket" => changed.cam_authority_socket_pin = Some("authority".into()),
                "schema" => changed.output_schema = Some(changed.cwd.join("untrusted-schema.json")),
                "argv" => changed
                    .runtime_adapter
                    .as_mut()
                    .unwrap()
                    .argument_template
                    .push("--add-dir".into()),
                "environment" => changed
                    .runtime_adapter
                    .as_mut()
                    .unwrap()
                    .env_passthrough
                    .push("DSH_HOME".into()),
                _ => unreachable!(),
            }
            assert!(verified_capabilities(&changed).is_err(), "{case}");
        }
        fs::write(&spec.program, b"replaced executable")?;
        assert!(selected_capabilities(&spec, None).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_journal_binding_preserves_deepseek_argv_and_exact_helper_projection() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let (_temp, _guard, spec) = fixture()?;
        let declared = &spec.worker_journal_artifacts[0];
        fs::set_permissions(&declared.path, fs::Permissions::from_mode(0o600))?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&declared.path)?;
        let controls = ProtectedWorktreeControls {
            exact_writable_artifact_files: vec![ExactWritableArtifactFile {
                worker_id: declared.worker_id.clone(),
                path: declared.path.clone(),
                identity: exact_writable_artifact_identity(&file.metadata()?)?,
                held_file: std::sync::Arc::new(file),
            }],
            writable_artifact_root: Some(declared.incoming_root.clone()),
            ..ProtectedWorktreeControls::default()
        };
        let mut profile = Some(SideEffectConfinementProfile::ExternalCodex(
            ExternalCodexProfile::read_write(&spec.cwd),
        ));
        let mut prompt = fs::read(&spec.prompt)?;
        let original = runtime_adapter_argv(&spec)?;
        let mut argv = original.clone();
        let binding = bind_worker_journal_append_operation(
            &spec,
            &controls,
            ExternalExecutionRuntime::Verified,
            ExternalProgramTrust::ExplicitCustom,
            &mut prompt,
            &mut profile,
            &mut argv,
        )?
        .context("DeepSeek journal binding missing")?;
        assert_eq!(argv, original);
        let Some(SideEffectConfinementProfile::ExternalCodex(projected)) = &profile else {
            bail!("DeepSeek journal changed its confinement profile");
        };
        assert_eq!(
            projected.visible_read_only_files(),
            std::slice::from_ref(&binding.helper_path)
        );
        assert!(projected.visible_read_only_roots().is_empty());
        assert!(String::from_utf8(prompt.clone())?
            .contains("Parent-bound Worker journal append operation"));
        let mut changed_argv = original.clone();
        changed_argv.push("--add-dir".into());
        let held_prompt = prompt.clone();
        let held_profile = profile.clone();
        assert!(bind_worker_journal_append_operation(
            &spec,
            &controls,
            ExternalExecutionRuntime::Verified,
            ExternalProgramTrust::ExplicitCustom,
            &mut prompt,
            &mut profile,
            &mut changed_argv,
        )
        .is_err());
        assert_eq!(prompt, held_prompt);
        assert_eq!(profile, held_profile);
        Ok(())
    }

    #[test]
    fn candidate_requires_exact_managed_worktree_and_held_claims() -> Result<()> {
        let (_temp, _guard, spec) = fixture()?;
        for case in [
            "version",
            "attempt",
            "assignment",
            "worktree",
            "claim-token",
            "empty-claims",
            "absolute-claim",
            "parent-claim",
            "sandbox-runtime",
            "sandbox-access",
        ] {
            let mut changed = spec.clone();
            let WorktreeWritableConfinementAuthority::Direct(admission) = &mut changed
                .worktree_writable_confinement
                .as_mut()
                .unwrap()
                .authority
            else {
                unreachable!()
            };
            match case {
                "version" => admission.version += 1,
                "attempt" => admission.attempt = 2,
                "assignment" => admission.assignment_id = "other".into(),
                "worktree" => admission.worktree.worktree_id = "other".into(),
                "claim-token" => admission.claims.token = 0,
                "empty-claims" => admission.claims.paths.clear(),
                "absolute-claim" => admission.claims.paths = vec![changed.cwd.clone()],
                "parent-claim" => admission.claims.paths = vec!["../outside".into()],
                "sandbox-runtime" => admission.native_sandbox.runtime = RuntimeId::Codex,
                "sandbox-access" => {
                    admission.native_sandbox.workspace_access = WorkspaceAccess::ReadOnly
                }
                _ => unreachable!(),
            }
            assert!(verified_capabilities(&changed).is_err(), "{case}");
        }
        Ok(())
    }

    #[test]
    fn journal_directory_refuses_unbound_or_ambiguous_native_write_roots() -> Result<()> {
        let (_temp, _guard, spec) = fixture()?;
        for case in [
            "missing",
            "duplicate",
            "worker",
            "path",
            "relative",
            "absent",
        ] {
            let mut changed = spec.clone();
            match case {
                "missing" => changed.worker_journal_artifacts.clear(),
                "duplicate" => changed
                    .worker_journal_artifacts
                    .push(changed.worker_journal_artifacts[0].clone()),
                "worker" => changed.worker_journal_artifacts[0].worker_id = "other".into(),
                "path" => {
                    changed.worker_journal_artifacts[0].path = changed.cwd.join("other.jsonl")
                }
                "relative" => changed.worker_journal_artifacts[0].incoming_root = "incoming".into(),
                "absent" => {
                    let declared = &mut changed.worker_journal_artifacts[0];
                    declared.incoming_root = changed.cwd.join("absent");
                    declared.path = declared.incoming_root.join("worker-journals/worker.jsonl");
                }
                _ => unreachable!(),
            }
            assert!(journal_directory(&changed).is_err(), "{case}");
        }
        Ok(())
    }

    #[test]
    fn held_candidate_evidence_requires_usage_journal_quiescence_and_cannot_restore() -> Result<()>
    {
        let (_temp, _guard, spec) = fixture()?;
        let run = report(&spec, false)?;
        assert!(run.deepseek_writable_qualification_usage(&spec).is_err());
        let evidence = run.deepseek_writable_qualification_evidence(&spec)?;
        // The documented fixture reports 11+3 input and 7+2 output tokens,
        // including disjoint cache reads and reasoning usage.
        assert_eq!(
            (
                evidence.input_tokens,
                evidence.output_tokens,
                evidence.total_tokens
            ),
            (14, 9, 23)
        );
        assert!(!evidence.invocation_wide_usage_qualified);
        let restored: ExternalAgentRun = serde_json::from_value(serde_json::to_value(&run)?)?;
        assert!(restored
            .deepseek_writable_qualification_evidence(&spec)
            .is_err());
        for case in [
            "journal",
            "journal-binding",
            "journal-cwd",
            "journal-helper",
            "journal-inode",
            "journal-outside-claim",
            "journal-empty",
            "missing-patch",
            "not-launched",
            "containment",
            "quiescence",
            "truncated",
            "output",
        ] {
            let mut changed = run.clone();
            match case {
                "journal" => changed.replace_worker_journal_artifacts(vec![]),
                "journal-binding" => {
                    changed.stdout.run_metadata.worker_journal_artifacts[0].command_binding = None
                }
                "journal-cwd" => {
                    changed.stdout.run_metadata.worker_journal_artifacts[0]
                        .command_binding
                        .as_mut()
                        .unwrap()
                        .cwd = spec.cwd.join("other")
                }
                "containment" => changed.side_effects = None,
                "journal-helper" => {
                    changed.stdout.run_metadata.worker_journal_artifacts[0]
                        .command_binding
                        .as_mut()
                        .unwrap()
                        .executable = spec.program.clone()
                }
                "journal-inode" => {
                    changed.stdout.run_metadata.worker_journal_artifacts[0]
                        .command_binding
                        .as_mut()
                        .unwrap()
                        .inode = 0
                }
                "journal-outside-claim" => {
                    let WorkerJournalArtifactCaptureStatus::Loaded(bytes) =
                        &mut changed.stdout.run_metadata.worker_journal_artifacts[0].status
                    else {
                        unreachable!()
                    };
                    let mut entry: serde_json::Value = serde_json::from_slice(bytes)?;
                    entry["changed_paths"] = serde_json::json!(["outside.txt"]);
                    *bytes = serde_json::to_vec(&entry)?;
                }
                "journal-empty" => {
                    changed.stdout.run_metadata.worker_journal_artifacts[0].status =
                        WorkerJournalArtifactCaptureStatus::Loaded(Vec::new())
                }
                "missing-patch" => changed.stdout.run_metadata.deepseek_launch_patch = None,
                "not-launched" => changed.stdout.target_launch_attempted = false,
                "quiescence" => changed.process_tree = None,
                "truncated" => changed.stdout.raw_truncated = Some(true),
                "output" => changed.output_last_message = Some(b"unbound".to_vec()),
                _ => unreachable!(),
            }
            assert!(
                changed
                    .deepseek_writable_qualification_evidence(&spec)
                    .is_err(),
                "{case}"
            );
        }
        let (_temp2, _guard2, spec2) = fixture()?;
        let missing = report(&spec2, true)?;
        assert!(missing
            .deepseek_writable_qualification_evidence(&spec2)
            .is_err());
        assert!(missing
            .deepseek_writable_qualification_usage(&spec2)
            .is_err());
        Ok(())
    }
}
