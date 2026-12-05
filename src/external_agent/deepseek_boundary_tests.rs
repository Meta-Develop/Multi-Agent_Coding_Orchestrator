//! Providerless boundary tests; no executable, service or provider is launched.
use super::*;

fn fixture() -> Result<(tempfile::TempDir, ExternalAgentCommand)> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let workspace = root.join("workspace");
    fs::create_dir(&workspace)?;
    let program = root.join("dsh");
    fs::write(&program, b"synthetic executable")?;
    let prompt = root.join("research.prompt.md");
    fs::write(&prompt, b"inspect README.md")?;
    let command = ExternalAgentCommand::codex(
        program,
        workspace,
        prompt,
        root.join("events.jsonl"),
        root.join("report.json"),
        Duration::from_secs(5),
    )
    .with_runtime_adapter(
        RuntimeId::DeepSeek,
        RuntimeAdapterConfig::defaults(RuntimeId::DeepSeek),
    )
    .with_workspace_access(WorkspaceAccess::ReadOnly)
    .with_model_selection(Some("deepseek-synthetic".into()), Some("high".into()));
    Ok((temp, command))
}

fn captured_report(spec: &ExternalAgentCommand) -> Result<ExternalAgentRun> {
    let mut bytes = Vec::new();
    for line in include_str!("../runtime_adapter/fixtures/deepseek/completed.ndjson")
        .lines()
        .filter(|line| !line.starts_with('#'))
    {
        let mut event: serde_json::Value = serde_json::from_str(line)?;
        if event["type"] == "session" {
            event["cwd"] = serde_json::json!(spec.cwd);
            event["model"] = serde_json::json!(spec.model);
        }
        if event["type"] == "tool_call" {
            event["input"]["file_path"] = serde_json::json!(spec.cwd.join("README.md"));
        }
        serde_json::to_writer(&mut bytes, &event)?;
        bytes.push(b'\n');
    }
    let mut run = failed_external_run(spec, Instant::now(), vec![], false, "fixture".into());
    deepseek_capture::bind_launch(spec, &mut run)?;
    replace_report_stdout(
        &mut run,
        summarize_redacted_output(
            &CapturedBytes::from_bytes_for_test(bytes),
            &CredentialRedactor::default(),
        ),
    );
    run.stdout.target_launch_attempted = true;
    run.output_last_message = Some(b"inspection complete".to_vec());
    run.error = None;
    run.exit_code = Some(0);
    run.publishable = true;
    run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
        ContainmentBackend::SystemdUserService,
    ));
    run.side_effects = Some(SideEffectConfinementEvidence::Verified(
        SideEffectConfinementProfileKind::ExternalCodex,
    ));
    Ok(run)
}

#[test]
fn researcher_patch_binds_the_full_command_without_granting_worker_authority() -> Result<()> {
    let (_temp, spec) = fixture()?;
    let run = captured_report(&spec)?;
    assert_eq!(
        run.deepseek_research_paths(&spec)?,
        [spec.cwd.join("README.md")]
    );
    for case in [
        "program",
        "cwd",
        "log",
        "output",
        "timeout",
        "hidden-root",
        "argv",
        "environment",
        "stdin",
        "writable",
        "invocation",
    ] {
        let mut changed = spec.clone();
        match case {
            "program" => changed.program = changed.program.with_extension("other"),
            "cwd" => changed.cwd = changed.cwd.join("other"),
            "log" => changed.json_log = changed.json_log.with_extension("other"),
            "output" => {
                changed.output_last_message = changed.output_last_message.with_extension("other")
            }
            "timeout" => changed.timeout += Duration::from_secs(1),
            "hidden-root" => changed.hidden_roots.push(changed.cwd.join("private")),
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
            "stdin" => {
                changed
                    .runtime_adapter
                    .as_mut()
                    .unwrap()
                    .feed_prompt_on_stdin = false
            }
            "writable" => changed.workspace_access = WorkspaceAccess::ReadWrite,
            "invocation" => changed.invocation = ExternalAgentInvocation::Grok,
            _ => unreachable!(),
        }
        assert!(run.deepseek_research_paths(&changed).is_err(), "{case}");
    }
    assert!(spec
        .clone()
        .with_workspace_access(WorkspaceAccess::ReadWrite)
        .with_writable_runtime_selection("worker", RuntimeId::DeepSeek, true)
        .is_err());
    Ok(())
}

#[test]
fn researcher_capture_requires_live_containment_and_unmodified_terminal_evidence() -> Result<()> {
    let (_temp, spec) = fixture()?;
    let run = captured_report(&spec)?;
    for case in [
        "not-launched",
        "quiescence",
        "confinement",
        "truncated",
        "output",
        "patch",
        "model",
    ] {
        let mut changed = run.clone();
        match case {
            "not-launched" => changed.stdout.target_launch_attempted = false,
            "quiescence" => changed.process_tree = None,
            "confinement" => changed.side_effects = None,
            "truncated" => changed.stdout.raw_truncated = Some(true),
            "output" => changed.output_last_message = Some(b"different".to_vec()),
            "patch" => changed.stdout.run_metadata.deepseek_launch_patch = None,
            "model" => {
                let raw = String::from_utf8(changed.stdout_bytes().to_vec())?
                    .replace("deepseek-synthetic", "other-model");
                replace_report_stdout(
                    &mut changed,
                    summarize_redacted_output(
                        &CapturedBytes::from_bytes_for_test(raw.into_bytes()),
                        &CredentialRedactor::default(),
                    ),
                );
                changed.stdout.target_launch_attempted = true;
            }
            _ => unreachable!(),
        }
        assert!(changed.deepseek_research_paths(&spec).is_err(), "{case}");
    }
    let restored: ExternalAgentRun = serde_json::from_value(serde_json::to_value(&run)?)?;
    assert!(restored.deepseek_research_paths(&spec).is_err());
    Ok(())
}

#[test]
fn patch_binding_refuses_mutable_adapter_before_creating_a_patch() -> Result<()> {
    for case in [
        "binary",
        "argv",
        "environment",
        "stdin",
        "working-dir",
        "capture",
    ] {
        let (_temp, mut spec) = fixture()?;
        let config = spec.runtime_adapter.as_mut().unwrap();
        match case {
            "binary" => config.binary = Some(spec.program.with_extension("other")),
            "argv" => config
                .argument_template
                .push("--permission-mode=workspace-write".into()),
            "environment" => config.env_passthrough.push("DSH_HOME".into()),
            "stdin" => config.feed_prompt_on_stdin = false,
            "working-dir" => config.working_dir_flag = Some("--cwd".into()),
            "capture" => {
                config.output_capture = crate::runtime_adapter::OutputCaptureMode::OutputFile
            }
            _ => unreachable!(),
        }
        let mut run = failed_external_run(&spec, Instant::now(), vec![], false, "fixture".into());
        assert!(
            deepseek_capture::bind_launch(&spec, &mut run).is_err(),
            "{case}"
        );
        assert!(!crate::runtime_adapter::deepseek::launch_patch_path(&spec.prompt).exists());
    }
    Ok(())
}

#[test]
fn credential_bearing_deepseek_journal_is_withheld_instead_of_rewritten() -> Result<()> {
    let secret = r#"synthetic-deepseek-"quoted"-\-0123456789"#;
    let redactor = CredentialRedactor::from_runtime(
        &BTreeMap::from([("DEEPSEEK_API_KEY".into(), secret.into())]),
        None,
        None,
    )?;
    let bytes = serde_json::to_vec(&serde_json::json!({"command": ["echo", secret]}))?;
    let mut captures = vec![WorkerJournalArtifactCapture {
        worker_id: "worker".into(),
        path: "journal.jsonl".into(),
        command_binding: None,
        status: WorkerJournalArtifactCaptureStatus::Loaded(bytes),
    }];
    vibe::withhold_credential_journals(&mut captures, &redactor);
    assert!(matches!(
        &captures[0].status,
        WorkerJournalArtifactCaptureStatus::Invalid(_)
    ));
    let safe = b"{\"command\":[\"true\"]}".to_vec();
    captures[0].status = WorkerJournalArtifactCaptureStatus::Loaded(safe.clone());
    vibe::withhold_credential_journals(&mut captures, &redactor);
    assert_eq!(
        captures[0].status,
        WorkerJournalArtifactCaptureStatus::Loaded(safe)
    );
    Ok(())
}

#[test]
fn deepseek_network_preflight_never_claims_the_outer_networked_profile_is_offline() -> Result<()> {
    let (_temp, spec) = fixture()?;
    let profile =
        SideEffectConfinementProfile::ExternalCodex(ExternalCodexProfile::read_only(&spec.cwd));
    for (access, verified, expected) in [
        (
            EnvironmentNetworkAccess::Enabled,
            Some(SideEffectConfinementProfileKind::ExternalCodex),
            EnvironmentPreflightStatus::Satisfied,
        ),
        (
            EnvironmentNetworkAccess::Disabled,
            Some(SideEffectConfinementProfileKind::ExternalCodex),
            EnvironmentPreflightStatus::Blocked,
        ),
        (
            EnvironmentNetworkAccess::Enabled,
            None,
            EnvironmentPreflightStatus::Blocked,
        ),
    ] {
        let mut evidence = EnvironmentPreflightProcessEvidence::default();
        let (result, failure, timed_out) = evaluate_environment_requirement(
            &EnvironmentRequirement::network(access),
            ExternalAgentInvocation::DeepSeek,
            false,
            &spec.cwd,
            spec.timeout,
            &ProcessCancellation::new(),
            &BTreeMap::new(),
            &profile,
            None,
            None,
            None,
            verified,
            None,
            None,
            &mut evidence,
        );
        assert_eq!(result.status, expected);
        assert_eq!(
            failure.is_none(),
            expected == EnvironmentPreflightStatus::Satisfied
        );
        assert!(!timed_out);
        assert!(!evidence.started);
    }
    Ok(())
}
