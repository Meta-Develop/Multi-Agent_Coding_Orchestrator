use super::*;
use crate::process_runner::{
    CapturedBytes, ContainmentBackend, ProcessTreeEvidence, SideEffectConfinementEvidence,
    SideEffectConfinementProfileKind,
};
use crate::runtime_adapter::claude::{
    ClaudeBrokerBinding, ClaudeBrokerTerminalSeal, ClaudeBrokerUpstreamResponse,
    ClaudeParentBroker, ClaudeTransportCredentialGrant, CLAUDE_MANAGED_PRIMARY_MODEL,
};
use std::os::unix::{fs::PermissionsExt, process::ExitStatusExt};
use std::process::ExitStatus;

/// Providerless complete-witness fixture through the real completion-recording boundary.
pub(crate) fn record_claude_completion_for_test(
    root: &Path,
    access: WorkspaceAccess,
) -> Result<(ExternalAgentCommand, ExternalAgentRun)> {
    let stream = exact_claude_native_stream();
    record_claude_completion_with_stream(root, access, stream.clone(), stream, true)
}

fn record_claude_completion_with_stream(
    root: &Path,
    access: WorkspaceAccess,
    stream: Vec<u8>,
    upstream_stream: Vec<u8>,
    attach_witness: bool,
) -> Result<(ExternalAgentCommand, ExternalAgentRun)> {
    create_mandatory_control_roots(root)?;
    let incoming = root.join("incoming");
    fs::create_dir(&incoming)?;
    fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
    let prompt = root.join("prompt.md");
    fs::write(&prompt, "bounded fixture\n")?;
    let command = ExternalAgentCommand::codex(
        "claude",
        root,
        &prompt,
        incoming.join("events.jsonl"),
        incoming.join("report.json"),
        Duration::from_secs(5),
    )
    .with_runtime_adapter(
        RuntimeId::ClaudeCode,
        RuntimeAdapterConfig::defaults(RuntimeId::ClaudeCode),
    )
    .with_workspace_access(access)
    .with_model_selection(
        Some(CLAUDE_MANAGED_PRIMARY_MODEL.to_string()),
        Some("high".to_string()),
    )
    .with_agent_lifecycle(
        root,
        if access == WorkspaceAccess::ReadOnly {
            AgentRole::Auditor.as_str()
        } else {
            AgentRole::Worker.as_str()
        },
        "claude-identity-fixture",
        "terminal",
    );
    let binding = ClaudeBrokerBinding::new(
        "fixture-nonce".to_string(),
        "fixture-digest".to_string(),
        "fixture-account".to_string(),
        1,
        9_999_999,
        ClaudeTransportAuthMode::BareApiKey,
    )
    .map_err(anyhow::Error::msg)?;
    let grant = ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec())
        .map_err(anyhow::Error::msg)?;
    let mut broker = ClaudeParentBroker::new(grant);
    broker
        .handle_http(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n", |_| {
            unreachable!("HEAD is terminated by the broker")
        })
        .map_err(anyhow::Error::msg)?;
    let events = std::str::from_utf8(&upstream_stream)?
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let sse = events
        .iter()
        .filter_map(|event| event.get("event"))
        .map(|event| format!("data: {event}\n\n"))
        .collect::<String>();
    let body = serde_json::to_vec(&serde_json::json!({
        "model":CLAUDE_MANAGED_PRIMARY_MODEL,"max_tokens":256,"stream":true,
        "messages":[{"role":"user","content":"synthetic"}],"tools":[]
    }))?;
    let mut request = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\nx-api-key: fake-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    broker
        .handle_http(&request, |_| {
            Ok(ClaudeBrokerUpstreamResponse {
                status: 200,
                content_type: "text/event-stream".to_string(),
                body: sse.into_bytes(),
                truncated: false,
            })
        })
        .map_err(anyhow::Error::msg)?;
    let witness = broker.seal(ClaudeBrokerTerminalSeal {
        child_exit_observed: true,
        listener_closed: true,
        upstream_quiescent: true,
        interrupted: false,
    });
    let mut staged = reserve_external_output(&incoming.join("staged.raw"))?;
    let mut output = reserve_external_output(&command.output_last_message)?;
    let mut log = reserve_external_output(&command.json_log)?;
    let identity_path = root.join("identity.txt");
    fs::write(&identity_path, "fixture")?;
    let identity = external_program_identity(&identity_path)?;
    let mut run = failed_external_run(
        &command,
        Instant::now(),
        vec!["claude".to_string()],
        false,
        "fixture".to_string(),
    );
    run.error = None;
    run.program_trust = ExternalProgramTrust::ExplicitCustom;
    let controls = protected_worktree_controls(&command)?;
    record_completed_target(
        &mut run,
        ProcessOutput {
            status: Some(ExitStatus::from_raw(0)),
            duration: Duration::from_millis(1),
            timed_out: false,
            process_tree: ProcessTreeEvidence::VerifiedEmpty(
                ContainmentBackend::SystemdUserService,
            ),
            side_effects: SideEffectConfinementEvidence::Verified(
                SideEffectConfinementProfileKind::ExternalClaude,
            ),
            stdout: CapturedBytes::from_bytes_for_test(stream),
            stderr: CapturedBytes::default(),
            process_error: None,
            stdin_error: None,
        },
        CompletedTargetStaging {
            output: &mut staged,
            codex_home: None,
            vibe_export: None,
        },
        &mut output,
        &mut log,
        &CredentialRedactor::default(),
        CompletedTargetContext {
            runtime: ExternalExecutionRuntime::Verified,
            codex_version: None,
            spec: &command,
            original_spec: &command,
            protected_controls: &controls,
            argv_digest: "fixture-digest",
            program_identity: &identity,
            grok_acp_parent_evidence: None,
            grok_acp_launch_schema_identity: None,
            grok_headless_schema: None,
            claude_broker_witness: attach_witness.then_some((&witness, &binding)),
        },
    );
    Ok((command, run))
}

#[test]
fn completion_refuses_missing_witness_malformed_tail_and_subagent_attribution() -> Result<()> {
    for case in ["missing-witness", "malformed-tail", "subagent"] {
        let root = tempfile::tempdir()?;
        let wire = exact_claude_native_stream();
        let mut stream = wire.clone();
        if case == "malformed-tail" {
            stream.extend_from_slice(b"\n{\"type\":");
        } else if case == "subagent" {
            let mut events = fixture_events(&stream)?;
            events[4]["parent_tool_use_id"] = serde_json::json!("forbidden-child");
            stream = encode_fixture(&events);
        }
        let (_, run) = record_claude_completion_with_stream(
            root.path(),
            WorkspaceAccess::ReadWrite,
            stream,
            wire,
            case != "missing-witness",
        )?;
        assert!(!run.publishable, "{case}");
        assert!(run.error.is_some(), "{case}");
        assert!(!run.authenticated_claude_usage_complete(), "{case}");
        assert!(run.authenticated_claude_usage().is_none(), "{case}");
        assert_eq!(
            run.authenticated_claude_usage_lower_bound()
                .unwrap()
                .total_tokens,
            25,
            "{case}"
        );
        assert_eq!(run.authenticated_claude_effort(), None);
    }
    Ok(())
}

#[test]
fn completion_refuses_provider_model_mismatch_without_dropping_private_usage() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mismatch = String::from_utf8(exact_claude_native_stream())?
        .replace(CLAUDE_MANAGED_PRIMARY_MODEL, "claude-other")
        .into_bytes();
    let (command, run) = record_claude_completion_with_stream(
        root.path(),
        WorkspaceAccess::ReadWrite,
        mismatch.clone(),
        mismatch,
        true,
    )?;
    assert_eq!(command.model.as_deref(), Some(CLAUDE_MANAGED_PRIMARY_MODEL));
    assert!(!run.publishable);
    assert!(run.authenticated_claude_model().is_none());
    assert!(!run.authenticated_claude_usage_complete());
    assert_eq!(
        run.authenticated_claude_usage_lower_bound()
            .unwrap()
            .total_tokens,
        25
    );
    Ok(())
}

#[test]
fn completion_with_no_reported_native_counters_keeps_usage_unknown() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut events = fixture_events(&exact_claude_native_stream())?;
    events[1]["event"]["message"]["usage"] = serde_json::json!({});
    events[2]["event"]["usage"] = serde_json::json!({});
    let stream = encode_fixture(&events);
    let (_, run) = record_claude_completion_with_stream(
        root.path(),
        WorkspaceAccess::ReadWrite,
        stream.clone(),
        stream,
        true,
    )?;
    assert!(!run.publishable);
    assert!(!run.authenticated_claude_usage_complete());
    assert!(run.authenticated_claude_usage().is_none());
    assert!(run.authenticated_claude_usage_lower_bound().is_none());
    Ok(())
}

#[test]
fn selected_claude_worktree_rejects_parent_sibling_and_extra_directory_grants() -> Result<()> {
    let root = tempfile::tempdir()?;
    let _identity = inject_admitted_claude_identity_for_test();
    let admitted = selected_writable_claude_command(root.path())?
        .with_worktree_writable_confinement(writable_claude_confinement());
    assert!(admitted
        .verified_writable_capabilities(RuntimeId::ClaudeCode)?
        .admits_worktree_writable());
    for widened in [
        root.path().to_path_buf(),
        root.path().join("sibling"),
        admitted.cwd.join(".."),
    ] {
        let mut drifted = admitted.clone();
        drifted.cwd = widened;
        assert!(drifted
            .verified_writable_capabilities(RuntimeId::ClaudeCode)
            .is_err());
    }
    for arguments in [
        vec!["--add-dir", ".."],
        vec!["--agents", "{}"],
        vec!["--tools", "Read,Glob,Grep,Edit,Write,Agent"],
    ] {
        let mut drifted = admitted.clone();
        drifted
            .runtime_adapter
            .as_mut()
            .unwrap()
            .argument_template
            .extend(arguments.into_iter().map(str::to_string));
        assert!(drifted
            .verified_writable_capabilities(RuntimeId::ClaudeCode)
            .is_err());
    }
    Ok(())
}

fn fixture_events(stream: &[u8]) -> Result<Vec<serde_json::Value>> {
    std::str::from_utf8(stream)?
        .lines()
        .map(|line| serde_json::from_str(line).map_err(anyhow::Error::from))
        .collect()
}

fn encode_fixture(events: &[serde_json::Value]) -> Vec<u8> {
    events
        .iter()
        .map(serde_json::Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes()
}
