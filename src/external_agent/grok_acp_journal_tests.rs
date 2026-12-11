use super::grok_worker_journal_binding_tests::{fixture_for_protocol, profile, seal_profile};
use super::*;
use crate::runtime_adapter::{grok::GROK_ACP_RUNTIME_DESCRIPTOR, GrokInteractionProtocol};
use std::os::unix::fs::PermissionsExt;

const ACP_PEER: &str = r#"#!/bin/sh
set -eu
IFS= read -r request
printf '%s\n' '{"id":1,"result":{"protocolVersion":1}}'
IFS= read -r request
printf '%s\n' '{"id":2,"result":{"sessionId":"worker-session"}}'
IFS= read -r request
printf '%s\n' '{"method":"_x.ai/session_notification","params":{"sessionId":"worker-session","update":{"sessionUpdate":"model_changed","model_id":"grok-4.7","reasoning_effort":"xhigh"}}}'
printf '%s\n' '{"id":3,"result":{"_meta":{"model":"grok-4.7"}}}'
IFS= read -r request
printf '%s\n' "$request" > acp-request.json
printf '%s\n' '{"id":4,"result":{"stopReason":"end_turn","_meta":{"structuredOutput":{"accepted":true},"modelId":"grok-4.7"}}}'
"#;

#[test]
fn grok47_acp_runner_sends_the_bound_worker_journal_prompt_once() -> Result<()> {
    let (temp, spec, controls, mut staging) =
        fixture_for_protocol(GrokInteractionProtocol::AcpStdio)?;
    git2::Repository::init(temp.path())?;
    fs::write(&spec.program, ACP_PEER)?;
    fs::set_permissions(&spec.program, fs::Permissions::from_mode(0o700))?;
    let identity = spec.agent_lifecycle.as_ref().unwrap();
    let original_prompt = fs::read(&spec.prompt)?;
    let mut prompt = original_prompt.clone();
    let mut target = spec.clone();
    let mut mounted = profile(&spec, &controls)?;
    let mut argv = runtime_adapter_argv(&spec)?;
    let original_argv = argv.clone();
    let digest = argv_digest(&argv)?;

    let refusal = prepare_grok_worker_journal_launch(
        &spec,
        &mut target,
        &controls,
        &mut prompt,
        &mut mounted,
        &mut argv,
        &mut staging,
    )
    .err()
    .expect("ACP 4.7 Worker must require qualification authority");
    assert!(refusal.is::<crate::supervise::grok_acp_qualification::QualificationRequired>());
    assert_eq!(prompt, original_prompt);

    let _qualification = crate::supervise::grok_acp_qualification::admit_for_test(
        &identity.registry_repo,
        &identity.run_id,
        &identity.task_id,
    );
    target.output_last_message = staging.path()?.to_path_buf();
    let mut binding = prepare_grok_worker_journal_launch(
        &spec,
        &mut target,
        &controls,
        &mut prompt,
        &mut mounted,
        &mut argv,
        &mut staging,
    )?
    .expect("qualified ACP Worker journal");
    assert_eq!(argv, original_argv);
    assert_eq!(argv, runtime_adapter_argv(&target)?);
    assert_eq!(binding.argv_sha256, digest);
    assert!(!argv.iter().any(|arg| arg == "--prompt-file"));
    let _credentials = seal_profile(temp.path(), &mut binding, &mut mounted)?;
    let profile = mounted.as_ref().unwrap();
    let SideEffectConfinementProfile::ExternalGrok(grok) = profile else {
        bail!("expected the sealed Grok profile");
    };
    assert!(!grok.visible_read_only_files().contains(&target.prompt));
    assert!(grok
        .visible_read_only_files()
        .contains(&binding.append.helper_path));

    let launch_prompt = grok_acp_launch_prompt(&prompt, Some(&binding))?;
    assert!(launch_prompt.as_bytes().starts_with(&original_prompt));
    assert_eq!(
        launch_prompt
            .matches("Parent-bound Worker journal append operation:")
            .count(),
        1
    );
    assert!(launch_prompt.contains(&serde_json::to_string(&binding.append.command_prefix()?)?));
    assert!(grok_acp_launch_prompt(&original_prompt, Some(&binding)).is_err());
    assert!(grok_acp_launch_prompt(b"candidate replacement", Some(&binding)).is_err());
    binding.revalidate(&spec, &target, &argv, profile)?;

    // The synthetic peer captures the actual session/prompt frame. This process
    // tests the wire payload only, using a cleared environment and no provider.
    let timeout = Duration::from_secs(5);
    let process = ProcessSpec::direct(
        "ACP journal fixture",
        &spec.program,
        argv.clone(),
        &spec.cwd,
        8192,
    )
    .with_environment(EnvironmentMode::ClearAndSet(
        GROK_ACP_RUNTIME_DESCRIPTOR.required_environment(),
    ))
    .with_stdin(StdinMode::Interactive)
    .with_timeout(Some(timeout))
    .with_containment(crate::process_runner::ContainmentPolicy::TrustedBestEffort);
    let outcome = run_grok_acp_external_process(
        process,
        &ProcessCancellation::new(),
        &target,
        launch_prompt.clone(),
        timeout,
        &ProtectedWorktreeControls::default(),
        None,
    )?;
    let evidence = outcome.interaction.map_err(anyhow::Error::msg)?.evidence;
    assert_eq!(evidence.stop_reason.as_deref(), Some("end_turn"));
    let request: serde_json::Value =
        serde_json::from_slice(&fs::read(spec.cwd.join("acp-request.json"))?)?;
    assert_eq!(request["method"], "session/prompt");
    assert_eq!(
        request["params"]["prompt"],
        serde_json::json!([{"type": "text", "text": launch_prompt}])
    );

    fs::write(&target.prompt, b"substituted effective prompt")?;
    assert!(binding.revalidate(&spec, &target, &argv, profile).is_err());
    assert!(grok_acp_launch_prompt(&fs::read(&target.prompt)?, Some(&binding)).is_err());
    Ok(())
}
