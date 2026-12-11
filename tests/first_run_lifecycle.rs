use anyhow::{ensure, Context, Result};
use git2::Repository;
use multi_agent_runtime_system::first_run::{
    FirstRunCheckpoint, FirstRunError, HostPlatform, ManagedPath, ManagedPathKind,
    PreservedUserAsset, SetupStep, StepStatus, UninstallPlan, UserActionKind, UserAssetKind,
};
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn completed(summary: &str) -> StepStatus {
    StepStatus::Completed {
        summary: summary.into(),
    }
}

fn reopen(path: &Path, checkpoint: FirstRunCheckpoint) -> Result<FirstRunCheckpoint> {
    fs::write(path, checkpoint.to_json()?)?;
    drop(checkpoint);
    Ok(FirstRunCheckpoint::from_json(&fs::read_to_string(path)?)?)
}

#[test]
fn first_run_recovers_a_missing_prerequisite_and_an_interrupted_user_action() -> Result<()> {
    use SetupStep::*;

    let fixture = tempfile::tempdir()?;
    let checkpoint_path = fixture.path().join("setup.json");
    for (platform, missing, action_step, action, instructions) in [
        (
            HostPlatform::WindowsWsl2,
            "No compatible WSL2 distribution selected.",
            PrepareExecutionBackend,
            UserActionKind::SystemRestart,
            "Restart Windows, then verify the selected WSL2 backend.",
        ),
        (
            HostPlatform::Linux,
            "The systemd user manager has no delegated cgroup v2 scope.",
            ConnectProvider,
            UserActionKind::ProviderSignIn,
            "Finish provider sign-in, then verify the CLI identity.",
        ),
        (
            HostPlatform::MacOsInterim,
            "The selected Linux coordinator is unavailable.",
            ConnectProvider,
            UserActionKind::ProviderSignIn,
            "Finish sign-in in the Linux coordinator, then verify the CLI identity.",
        ),
    ] {
        let mut setup = FirstRunCheckpoint::new(platform);
        setup.record_step_outcome(
            DetectPrerequisites,
            StepStatus::Blocked {
                reason: missing.into(),
            },
        )?;
        let mut setup = reopen(&checkpoint_path, setup)?;
        assert_eq!(setup.platform, platform);
        assert!(matches!(
            setup.record_step_outcome(DetectPrerequisites, completed("Verified")),
            Err(FirstRunError::Blocked(reason)) if reason == missing
        ));
        assert!(matches!(
            setup.record_step_outcome(SelectRepository, completed("Skipped setup")),
            Err(FirstRunError::NotCurrentStep)
        ));
        setup.clear_blocked_step(DetectPrerequisites)?;
        setup.record_step_outcome(DetectPrerequisites, completed("Prerequisites rechecked"))?;
        if action_step == ConnectProvider {
            setup.record_step_outcome(PrepareExecutionBackend, completed("Backend verified"))?;
        }

        let pause = StepStatus::NeedsUserAction {
            action_kind: action,
            instructions: instructions.into(),
        };
        setup.record_step_outcome(action_step, pause.clone())?;
        let mut resumed = reopen(&checkpoint_path, setup)?;
        let active = resumed.next_resumable_step().context("paused setup step")?;
        assert_eq!(active.step, action_step);
        assert_eq!(active.outcome, pause);
        let paused = resumed.clone();
        assert!(matches!(
            resumed.complete_user_action(
                action_step,
                UserActionKind::RepositorySelection,
                "Wrong action".into()
            ),
            Err(FirstRunError::InvalidUserAction)
        ));
        assert_eq!(resumed, paused);
        resumed.complete_user_action(action_step, action, "Action observed and verified".into())?;
        let next = resumed.next_resumable_step().context("next setup step")?;
        assert_eq!(
            next.step,
            if action_step == ConnectProvider {
                SelectRepository
            } else {
                ConnectProvider
            }
        );
    }
    Ok(())
}

#[test]
fn first_run_resumes_a_v1_checkpoint_across_an_upgrade() -> Result<()> {
    let previous = include_str!("fixtures/first_run/v1-after-repository-selection.json");
    let mut resumed = FirstRunCheckpoint::from_json(previous)?;
    let prefix = resumed.steps[..4].to_vec();
    let repository = resumed.selected_repository.clone();
    assert_eq!(repository.as_deref(), Some("/mnt/c/Projects/Existing repo"));
    assert!(matches!(
        resumed.record_step_outcome(SetupStep::FirstReviewedTask, completed("Out of order")),
        Err(FirstRunError::NotCurrentStep)
    ));
    assert!(matches!(
        resumed.record_step_outcome(SetupStep::RunDoctorCheck, completed("Verified")),
        Err(FirstRunError::Blocked(_))
    ));

    resumed.clear_blocked_step(SetupStep::RunDoctorCheck)?;
    resumed.record_step_outcome(SetupStep::RunDoctorCheck, completed("Doctor fixture ready"))?;
    let mut resumed = FirstRunCheckpoint::from_json(&resumed.to_json()?)?;
    let next = resumed.next_resumable_step().context("first task step")?;
    assert_eq!(next.step, SetupStep::FirstReviewedTask);
    assert_eq!(next.outcome, StepStatus::Pending);
    resumed.record_step_outcome(
        SetupStep::FirstReviewedTask,
        completed("Fixture task validated with a separate fixture review result"),
    )?;
    let finished = FirstRunCheckpoint::from_json(&resumed.to_json()?)?;
    assert!(finished.next_resumable_step().is_none());
    assert_eq!(finished.steps[..4], prefix);
    assert_eq!(finished.selected_repository, repository);

    let mut newer: Value = serde_json::from_str(previous)?;
    newer["schema_version"] = Value::from(u32::MAX);
    assert!(matches!(
        FirstRunCheckpoint::from_json(&newer.to_string()),
        Err(FirstRunError::UnknownSchema(u32::MAX))
    ));
    Ok(())
}

#[test]
fn first_run_uninstall_refuses_repository_and_unrelated_environment_removal() -> Result<()> {
    use UserAssetKind::*;

    for (owned_runtime, preserved, unsafe_roots) in [
        (
            "/run/user/1000/mars/runtime",
            [
                (Repository, "C:/Projects/Existing repo"),
                (Repository, "/mnt/c/Projects/Existing repo"),
                (WslDistribution, "D:/WSL/Other distribution"),
                (SystemConfiguration, "/etc/wsl.conf"),
            ],
            [
                "c:\\projects\\EXISTING REPO\\.git",
                "/mnt/c/Projects",
                "D:/WSL",
                "/etc",
            ],
        ),
        (
            "/home/operator/.cache/mars/runtime",
            [
                (Repository, "/home/operator/src/existing"),
                (HomeConfiguration, "/home/operator/.config/other-tool"),
                (SystemConfiguration, "/etc/systemd/user"),
                (HomeConfiguration, "/home/operator/.local/state/mars"),
            ],
            [
                "/home/operator/src/existing/.git",
                "/home/operator/.config",
                "/etc/systemd",
                "/home/operator/.local/state",
            ],
        ),
        (
            "/Users/operator/Library/Caches/MARS",
            [
                (Repository, "/Users/operator/src/existing"),
                (HomeConfiguration, "/Users/operator/VMs/Linux.utm"),
                (SystemConfiguration, "/Library/Preferences"),
                (
                    HomeConfiguration,
                    "/Users/operator/Library/Application Support/MARS",
                ),
            ],
            [
                "/users/operator/src/EXISTING/.git",
                "/Users/operator/VMs",
                "/Library",
                "/Users/operator/Library/Application Support",
            ],
        ),
    ] {
        let mut plan = UninstallPlan {
            managed_paths: vec![ManagedPath {
                kind: ManagedPathKind::Runtime,
                path: owned_runtime.into(),
            }],
            preserved_user_assets: preserved
                .into_iter()
                .map(|(kind, path)| PreservedUserAsset {
                    kind,
                    path: path.into(),
                })
                .collect(),
        };
        plan.validate()?;
        for path in unsafe_roots {
            plan.managed_paths.push(ManagedPath {
                kind: ManagedPathKind::Cache,
                path: path.into(),
            });
            assert!(
                matches!(plan.validate(), Err(FirstRunError::UnsafeRemoval)),
                "accepted {path}"
            );
            plan.managed_paths.pop();
        }
    }
    Ok(())
}

#[test]
fn first_run_cli_checks_an_explicit_existing_repository_without_initializing_it() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let missing = fixture.path().join("missing repo");
    let existing = fixture.path().join("existing repo");
    let repo = Repository::init(&existing)?;
    let readme = existing.join("README.md");
    let contents = b"# Existing repository\n";
    fs::write(&readme, contents)?;
    let config = fs::read(repo.path().join("config"))?;

    let map = |repository: &Path| {
        Command::new(env!("CARGO_BIN_EXE_mars"))
            .current_dir(fixture.path())
            .args(["repo", "map", "--json", "--repo"])
            .arg(repository)
            .output()
    };
    let refused = map(&missing)?;
    assert!(!refused.status.success());
    assert!(!missing.exists());
    let mapped = map(&existing)?;
    let stderr = String::from_utf8_lossy(&mapped.stderr);
    if cfg!(target_os = "linux") {
        ensure!(mapped.status.success(), "{stderr}");
        let report: Value = serde_json::from_slice(&mapped.stdout)?;
        let entries = report["entries"]
            .as_array()
            .context("repository map entries")?;
        assert!(entries.iter().any(|entry| entry["path"] == "README.md"));
    } else {
        assert!(!mapped.status.success());
        assert!(
            stderr.contains(
                "bounded worktree status requires the verified Linux containment boundary"
            ),
            "{stderr}"
        );
    }
    assert_eq!(fs::read(readme)?, contents);
    assert_eq!(fs::read(repo.path().join("config"))?, config);
    assert!(!existing.join(".mars").exists());
    Ok(())
}
