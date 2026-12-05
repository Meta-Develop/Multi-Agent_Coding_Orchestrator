//! Offline common-boundary regressions. No vendor executable or provider is run.

use super::*;
use crate::runtime_adapter::{RuntimeCapabilities, UsageReporting};

fn cursor_command(root: &Path) -> ExternalAgentCommand {
    let mut command = ExternalAgentCommand::codex(
        root.join("cursor-agent"),
        root.join("workspace"),
        root.join("prompt"),
        root.join("events"),
        root.join("result"),
        Duration::from_secs(1),
    )
    .with_runtime_adapter(
        RuntimeId::Cursor,
        RuntimeAdapterConfig::defaults(RuntimeId::Cursor),
    )
    .with_workspace_access(WorkspaceAccess::ReadWrite)
    .with_model_selection(Some("selected-model".into()), Some("high".into()));
    // A synthetic frozen selection permits exercising the common boundary;
    // it cannot acquire a real account or release a provider request.
    command.cursor_run_account_binding = Some(FrozenCursorSelectedBinding {
        authority_socket: None,
        authority_id: Some("offline-authority".into()),
        provider_id: "cursor".into(),
        account_id: "offline-account".into(),
        account_incarnation: "offline-incarnation".into(),
        selection_revision: 1,
    });
    command
}

fn select(command: ExternalAgentCommand) -> Result<ExternalAgentCommand> {
    command.with_writable_runtime_selection("worker", RuntimeId::Cursor, true)
}

#[test]
fn cursor_common_boundary_requires_selection_even_without_expected_assignment() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let command = cursor_command(temp.path());
    assert!(command
        .selected_writable_capabilities(RuntimeId::Cursor, None)
        .is_err());
    let command = select(command)?;
    let capabilities = command.selected_writable_capabilities(RuntimeId::Cursor, None)?;
    assert_eq!(capabilities, RuntimeCapabilities::CURSOR_MANAGED);
    assert_eq!(capabilities.usage_reporting, UsageReporting::None);
    assert!(!capabilities.admits_writable_release());
    assert!(command
        .selected_writable_capabilities(RuntimeId::Cursor, Some("other-worker"))
        .is_err());
    // Passing the pre-confinement selection boundary is not OS confinement.
    assert!(command
        .verified_writable_capabilities(RuntimeId::Cursor)
        .is_err());
    Ok(())
}

#[test]
fn cursor_common_boundary_refuses_selection_drift_without_expected_assignment() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let command = select(cursor_command(temp.path()))?;
    let mut changed = Vec::new();
    let mut model = command.clone();
    model.model = Some("different-model".into());
    changed.push(model);
    let mut effort = command.clone();
    effort.reasoning_effort = Some("max".into());
    changed.push(effort);
    let mut program = command.clone();
    program.program = temp.path().join("editor-launcher");
    changed.push(program);
    let mut cwd = command.clone();
    cwd.cwd = temp.path().join("other-workspace");
    changed.push(cwd);
    let mut schema = command.clone();
    schema.output_schema = Some(temp.path().join("schema.json"));
    changed.push(schema);
    let mut config = command.clone();
    config
        .runtime_adapter
        .as_mut()
        .unwrap()
        .feed_prompt_on_stdin = false;
    changed.push(config);
    for changed in changed {
        assert!(changed
            .selected_writable_capabilities(RuntimeId::Cursor, None)
            .is_err());
    }
    Ok(())
}

#[test]
fn cursor_common_boundary_rechecks_overrides_present_before_selection() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let command = cursor_command(temp.path());
    let mut changed = Vec::new();
    let mut argv = command.clone();
    argv.runtime_adapter
        .as_mut()
        .unwrap()
        .argument_template
        .push("--resume".into());
    changed.push(argv);
    let mut environment = command.clone();
    environment
        .runtime_adapter
        .as_mut()
        .unwrap()
        .env_passthrough
        .push("UNTRUSTED_CONFIG".into());
    changed.push(environment);
    let mut executable = command.clone();
    executable.runtime_adapter.as_mut().unwrap().binary =
        Some(temp.path().join("different-cursor-agent"));
    changed.push(executable);
    let mut relative_cwd = command;
    relative_cwd.cwd = PathBuf::from("relative-workspace");
    changed.push(relative_cwd);
    for changed in changed {
        let selected = select(changed)?;
        assert!(selected
            .selected_writable_capabilities(RuntimeId::Cursor, Some("worker"))
            .is_err());
    }
    Ok(())
}

#[test]
fn managed_selection_never_authorizes_native_delegation_or_primary_cursor_writes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    for runtime in [
        RuntimeId::Cursor,
        RuntimeId::ClaudeCode,
        RuntimeId::GeminiCli,
    ] {
        let command = ExternalAgentCommand::codex(
            temp.path().join("unused-runtime"),
            temp.path(),
            "prompt",
            "events",
            "result",
            Duration::from_secs(1),
        )
        .with_runtime_adapter(runtime, RuntimeAdapterConfig::defaults(runtime));
        assert!(command
            .with_writable_runtime_selection("worker", runtime, false)
            .is_err());
        let capabilities = runtime.capabilities();
        assert_eq!(capabilities.usage_reporting, UsageReporting::None);
        assert_eq!(
            capabilities.side_effect_confinement,
            SideEffectConfinement::Unverified
        );
        assert!(!capabilities.admits_worktree_writable());
    }
    let primary = cursor_command(temp.path())
        .with_writable_launch_target(WritableLaunchTarget::PrimaryWorktree);
    assert!(select(primary)?
        .selected_writable_capabilities(RuntimeId::Cursor, None)
        .is_err());
    Ok(())
}
