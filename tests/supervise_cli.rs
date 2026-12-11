//! Representative coverage for the public run and lifecycle commands.
//!
//! The former executable fake-Codex fixture cases were migrated to private injected unit tests so
//! production `--runtime fake` never becomes a shell-execution backdoor:
//! - worker/auditor omissions, delegation, path scope, validation contradictions, and schema
//!   evidence -> `supervise::tests::injected_report_validation_preserves_worker_and_auditor_failure_coverage`
//! - structural retry, corrective feedback, and parent-auditor lineage ->
//!   `supervise::tests::injected_runner_retries_structural_report_once_then_runs_parent_auditor`
//! - no retry after a path violation plus tracked, untracked, index, and HEAD integrity changes ->
//!   `supervise::tests::injected_runner_path_violation_blocks_retry_and_primary_mutations_fail_integrity_gate`
//! - mutation during the parent auditor ->
//!   `supervise::tests::injected_parent_auditor_primary_mutation_is_rejected`
//! - unverified containment stopping retries/auditors ->
//!   `supervise::tests::unverified_child_attempt_launches_neither_retry_nor_parent_auditor`
//! - setsid descendants, parent death, timeout, and delayed mutation mechanics -> the focused
//!   `process_runner::tests::required_containment_*` and guardian parent-death tests
//! - non-UTF-8 evidence serialization ->
//!   `supervise::tests::finding_serialization_escapes_non_utf8_paths_reversibly` and
//!   `supervisor_required_optional_and_vector_paths_share_reversible_serialization`

mod support;

use anyhow::{Context, Result};
use git2::{Oid, Repository, Signature};
use multi_agent_runtime_system::supervise::FieldGuideEntrySuggestion;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mars");

#[cfg(target_os = "linux")]
fn off_volume_tempdir(reference: &Path) -> Result<Option<TempDir>> {
    use std::os::unix::fs::MetadataExt;

    let reference_device = fs::metadata(reference)?.dev();
    let candidates = [
        Some(PathBuf::from("/var/tmp")),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        Some(PathBuf::from("/tmp")),
    ];
    for candidate in candidates.into_iter().flatten() {
        let Ok(candidate) = candidate.canonicalize() else {
            continue;
        };
        if candidate.starts_with("/dev") {
            continue;
        }
        let Ok(metadata) = fs::metadata(&candidate) else {
            continue;
        };
        if !metadata.is_dir() || metadata.dev() == reference_device {
            continue;
        }
        if let Ok(temp) = TempDir::new_in(&candidate) {
            return Ok(Some(temp));
        }
    }
    Ok(None)
}

#[cfg(target_os = "linux")]
#[test]
fn configured_worktree_root_plan_preflights_default_and_explicit_config() -> Result<()> {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    let temp = TempDir::new()?;
    let repo = create_committed_repo(temp.path())?;
    let plan = temp.path().join("placement-plan.json");
    write_simple_plan(&plan, "placed-child")?;
    let Some(fast) = off_volume_tempdir(&repo)? else {
        eprintln!(
            "skipping configured_worktree_root_plan_preflights_default_and_explicit_config: \
             no non-/dev off-volume temp root available"
        );
        return Ok(());
    };
    assert_ne!(fs::metadata(&repo)?.dev(), fs::metadata(fast.path())?.dev());
    let xdg = temp.path().join("config");
    fs::create_dir_all(xdg.join("mars"))?;
    let config_path = xdg.join("mars/machine-global.json");
    let base_config: Value =
        serde_json::from_slice(&fs::read(write_test_machine_global_config(&repo)?)?)?;
    let plan_command = || {
        let mut command = Command::new(BIN);
        command
            .args(["plan", "--json", "--repo"])
            .arg(&repo)
            .arg(&plan)
            .env("XDG_CONFIG_HOME", &xdg)
            .env_remove("MARS_MACHINE_GLOBAL_CONFIG")
            .env_remove("MARS_SUPERVISE_WORKTREE_ROOT");
        command
    };
    let legacy = plan_command().output()?;
    assert!(legacy.status.success(), "{:?}", legacy);
    let mut config = base_config;
    config["supervisor_worktree_root"] = serde_json::json!(fast.path());
    fs::write(&config_path, serde_json::to_vec(&config)?)?;
    for explicit in [false, true] {
        let mut command = plan_command();
        if explicit {
            command.arg("--machine-global-config").arg(&config_path);
        }
        let output = command.output()?;
        assert!(output.status.success(), "{:?}", output);
        assert_eq!(output.stdout, legacy.stdout);
    }
    assert_eq!(fs::read_dir(fast.path())?.count(), 0);
    assert!(!repo.join(".mars/worktrees").exists());
    let output = plan_command()
        .env("MARS_SUPERVISE_WORKTREE_ROOT", fast.path())
        .output()?;
    assert_eq!(output.stdout, legacy.stdout);
    assert!(output.status.success(), "{:?}", output);
    let output = plan_command()
        .env("MARS_SUPERVISE_WORKTREE_ROOT", "")
        .output()?;
    assert!(!output.status.success(), "{:?}", output);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("invalid MARS_SUPERVISE_WORKTREE_ROOT")
    );
    let output = plan_command()
        .arg("--worktree-root")
        .arg(fast.path())
        .env("MARS_SUPERVISE_WORKTREE_ROOT", "")
        .output()?;
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(output.stdout, legacy.stdout);

    let missing = temp.path().join("missing");
    let alias = temp.path().join("worktree-alias");
    symlink(fast.path(), &alias)?;
    let writable = temp.path().join("world-writable");
    fs::create_dir(&writable)?;
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o777))?;
    for root in [
        missing.clone(),
        alias,
        writable,
        fast.path().join("."),
        repo.clone(),
    ] {
        config["supervisor_worktree_root"] = serde_json::json!(root);
        fs::write(&config_path, serde_json::to_vec(&config)?)?;
        let output = plan_command().output()?;
        assert!(!output.status.success(), "{:?}", output);
        assert!(String::from_utf8_lossy(&output.stderr).contains("supervisor_worktree_root"));
        let output = Command::new(BIN)
            .args(["run", "--repo"])
            .arg(&repo)
            .arg(&plan)
            .args(["--run-id", "bad-placement", "--runtime", "fake"])
            .arg("--machine-global-config")
            .arg(&config_path)
            .args(["--machine-global-runtime-root-id", "runtime"])
            .env_remove("MARS_SUPERVISE_WORKTREE_ROOT")
            .output()?;
        assert!(!output.status.success(), "{:?}", output);
        assert!(String::from_utf8_lossy(&output.stderr).contains("supervisor_worktree_root"));
    }
    assert!(!missing.exists());
    assert!(!repo.join(".mars/o2/runs/bad-placement").exists());
    let config_alias = temp.path().join("config-alias.json");
    symlink(&config_path, &config_alias)?;
    for invalid_config in [config_alias, temp.path().join("absent-config.json")] {
        let output = plan_command()
            .arg("--machine-global-config")
            .arg(invalid_config)
            .output()?;
        assert!(!output.status.success(), "{:?}", output);
        assert!(String::from_utf8_lossy(&output.stderr).contains("machine-global config path"));
    }
    fs::write(&config_path, b"{")?;
    let output = plan_command().output()?;
    assert!(!output.status.success(), "{:?}", output);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn configured_off_volume_worktree_root_supervise_run_and_remove() -> Result<()> {
    support::require_containment!("configured_off_volume_worktree_root_supervise_run_and_remove");
    use std::os::unix::fs::MetadataExt;

    let temp = TempDir::new()?;
    let repo = create_committed_repo(temp.path())?;
    let Some(fast) = off_volume_tempdir(&repo)? else {
        eprintln!(
            "skipping configured_off_volume_worktree_root_supervise_run_and_remove: \
             no non-/dev off-volume temp root available"
        );
        return Ok(());
    };
    assert_ne!(fs::metadata(&repo)?.dev(), fs::metadata(fast.path())?.dev());
    let plan = temp.path().join("placement-plan.json");
    write_simple_plan(&plan, "placed-child")?;
    let config_path = write_test_machine_global_config(&repo)?;
    let mut config: Value = serde_json::from_slice(&fs::read(&config_path)?)?;
    config["supervisor_worktree_root"] = serde_json::json!(fast.path());
    fs::write(&config_path, serde_json::to_vec(&config)?)?;
    let output = Command::new(BIN)
        .args(["run", "--repo"])
        .arg(&repo)
        .arg(&plan)
        .args(["--run-id", "external-placement", "--runtime", "fake"])
        .arg("--machine-global-config")
        .arg(config_path)
        .args(["--machine-global-runtime-root-id", "runtime"])
        .env_remove("MARS_SUPERVISE_WORKTREE_ROOT")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "stdout={stdout} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("Merged worktree reap: considered=1 removed=1"),
        "{stdout}"
    );
    assert!(
        fast.path().join(".cargo/config.toml").is_file(),
        "expected lane build configuration in the configured root: {stdout}"
    );
    assert!(!fast.path().join("placed-child").exists());
    assert!(!repo.join(".mars/worktrees").exists());
    assert!(Repository::open(&repo)?.worktrees()?.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn explicit_mixed_runtime_binding_errors_never_reserve_or_launch() -> Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = TempDir::new()?;
    let repo = create_committed_repo(temp.path())?;
    let plan = temp.path().join("mixed-plan.json");
    fs::write(
        &plan,
        include_str!("../examples/supervise/mixed-codex-grok-plan.json"),
    )?;
    let primary = temp.path().join("codex-fixture");
    let grok = temp.path().join("grok-fixture");
    for path in [&primary, &grok] {
        fs::write(path, "#!/bin/sh\nexit 97\n")?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let alias = temp.path().join("grok-alias");
    symlink(&grok, &alias)?;
    let binding = format!("grok={}", grok.display());
    let duplicate_primary = format!("codex={}", grok.display());
    let fake = format!("fake={}", grok.display());
    let missing = format!("grok={}/missing", temp.path().display());
    let noncanonical = format!("grok={}/./grok-fixture", temp.path().display());
    let symlinked = format!("grok={}", alias.display());
    for (runtime, supplied_primary, additional, expected) in [
        (
            "codex",
            Some(primary.as_path()),
            vec![binding.as_str(), binding.as_str()],
            "is duplicated",
        ),
        (
            "codex",
            Some(primary.as_path()),
            vec![duplicate_primary.as_str()],
            "duplicates the primary",
        ),
        (
            "codex",
            None,
            vec![binding.as_str()],
            "requires an explicit --runtime-bin",
        ),
        (
            "codex",
            Some(primary.as_path()),
            vec![fake.as_str()],
            "refuses Fake",
        ),
        (
            "fake",
            Some(primary.as_path()),
            vec![binding.as_str()],
            "refuse Fake",
        ),
        (
            "codex",
            Some(primary.as_path()),
            vec![missing.as_str()],
            "is missing",
        ),
        (
            "codex",
            Some(primary.as_path()),
            vec!["grok=grok"],
            "absolute path",
        ),
        (
            "codex",
            Some(primary.as_path()),
            vec![noncanonical.as_str()],
            "canonical path",
        ),
        (
            "codex",
            Some(primary.as_path()),
            vec![symlinked.as_str()],
            "canonical path",
        ),
    ] {
        let mut args = vec![
            "run",
            path_str(&plan)?,
            "--repo",
            path_str(&repo)?,
            "--run-id",
            "invalid-mixed-bindings",
            "--runtime",
            runtime,
        ];
        if let Some(path) = supplied_primary {
            args.extend(["--runtime-bin", path_str(path)?]);
        }
        for entry in additional {
            args.extend(["--additional-runtime-bin", entry]);
        }
        let stderr = run_failure_stderr(&args)?;
        assert!(stderr.contains(expected), "expected {expected}: {stderr}");
        assert!(!repo.join(".mars/o2/runs/invalid-mixed-bindings").exists());
    }
    Ok(())
}

#[test]
fn selection_only_reports_all_override_failures_without_dispatch() -> Result<()> {
    let temp = TempDir::new()?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("selection-only.json");
    fs::write(
        &plan_path,
        serde_json::to_vec(&serde_json::json!({
            "version": 1, "task": "inspect bounded source",
        "assignments": [{"id": "inspect", "phase": "execution", "role": "researcher", "role_category": "read_only_researcher",
                "assigned_paths": ["README.md"], "worker_assignments": []}],
            "role_models": {
                "researcher": {"model": "gpt-6.1-sol", "reasoning_effort": "high"},
                "auditor": {"model": "gpt-6.1-sol", "reasoning_effort": "high"}
            },
            "review_lenses": [{"id": "custom", "information_scope": "full_child_transcript",
                "backend": {"kind": "model", "backend_id": "codex", "model": "gpt-6.1-sol", "reasoning_effort": "high"}}]
        }))?,
    )?;
    let repo = Repository::open(&repo_path)?;
    let index_before = fs::read(repo.path().join("index"))?;
    let head_before = repo.head()?.target();
    let output = Command::new(BIN)
        .current_dir(&repo_path)
        .args([
            "supervise",
            "selection-preflight",
            path_str(&plan_path)?,
            "--runtime",
            "codex",
            "--json",
        ])
        .output()?;
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout)
        .with_context(|| String::from_utf8_lossy(&output.stderr).into_owned())?;
    assert_eq!(report["compatible"], false);
    let diagnostics = report["diagnostics"].as_array().context("diagnostics")?;
    for role in ["researcher", "auditor"] {
        assert!(diagnostics
            .iter()
            .any(|entry| entry["role"] == role && entry["lens_id"].is_null()));
    }
    assert!(diagnostics.iter().any(|entry| entry["lens_id"] == "custom"));
    assert!(diagnostics
        .iter()
        .all(|entry| entry["status"] == "unknown" && entry["eligible_efforts"].is_null()));
    // Supply the exact frozen capability/quality inputs without any live probe.
    let priors = multi_agent_runtime_system::selection::built_in_prior_dataset()?;
    let objective = multi_agent_runtime_system::objective_profile::ResolvedObjectiveProfile {
        profile: multi_agent_runtime_system::objective_profile::default_objective_profile()
            .binding()?,
        source: multi_agent_runtime_system::objective_profile::ObjectiveProfileSource::BuiltIn,
    };
    let mut inputs = report["frozen_inputs"].clone();
    for (role, authority) in [
        ("researcher", "terminal_leaf"),
        ("auditor", "review_auditor"),
    ] {
        inputs["roles"][role] = serde_json::json!({
            "routing_policy": null, "switch_cost_evidence": [],
            "input": {
                "task": {"task_class": "review_gate", "risk": "critical", "boundedness": "bounded",
                    "context": "medium", "horizon": "short", "authority_role": authority},
                "catalogs": [{"runtime": "codex", "revision": "frozen-cli-fixture", "advertised_at": "2026-10-29",
                    "models": [{"model": "gpt-6.1-sol", "available": true, "supported_efforts": ["xhigh"],
                        "capabilities": {"task_classes": ["review_gate"], "authority_roles": [authority],
                            "boundedness": ["bounded"], "maximum_risk": "critical", "maximum_context": "long",
                            "maximum_horizon": "long", "long_context": true}}]}],
                "pools": [{"runtime": "codex", "admission_open": true, "entitlement_capacity_units": 100,
                    "entitlement_remaining_units": 100, "pool_pressure_basis_points": 0, "observed_consumption_units": 0,
                    "marginal_cost_microunits": 0, "observation_revision": "frozen-cli-fixture",
                    "admission_provenance": "frozen fixture", "failover_provenance": null}],
                "constraints": {"allowed_runtimes": ["codex"], "allowed_models": [], "forbidden_runtimes": [],
                    "forbidden_models": [], "forbidden_candidates": [], "allow_debug_override": true},
                "priors": priors, "objective_profile": {"name": priors.objective_profiles[0].name,
                    "version": priors.objective_profiles[0].version, "expected_digest": null},
                "resolved_objective_profile": objective, "outcomes": [],
                "signals": {"retry_count": 0, "budget_signal": "continue", "previous_choice": null,
                    "previous_catalog_digest": null, "environment_rejections": []}, "debug_override": null
            }
        });
    }
    let inputs_path = temp.path().join("frozen-inputs.json");
    fs::write(&inputs_path, serde_json::to_vec(&inputs)?)?;
    let output = Command::new(BIN)
        .current_dir(&repo_path)
        .args([
            "supervise",
            "selection-preflight",
            path_str(&plan_path)?,
            "--runtime",
            "codex",
            "--frozen-inputs",
            path_str(&inputs_path)?,
            "--json",
        ])
        .output()?;
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout)
        .with_context(|| String::from_utf8_lossy(&output.stderr).into_owned())?;
    let diagnostics = report["diagnostics"]
        .as_array()
        .context("frozen diagnostics")?;
    for (role, lens) in [
        ("researcher", None),
        ("auditor", None),
        ("auditor", Some("custom")),
    ] {
        let entry = diagnostics
            .iter()
            .find(|entry| entry["role"] == role && entry["lens_id"].as_str() == lens)
            .context("rejected triple")?;
        assert_eq!(entry["status"], "rejected");
        assert_eq!(entry["rejection"], "effort_incompatible");
        assert_eq!(entry["eligible_efforts"], serde_json::json!(["xhigh"]));
        assert!(entry["decision"]["input_digests"]["priors"]["value"].is_string());
    }
    assert!(
        !repo_path.join(".mars").exists(),
        "selection-only must not create checkpoints, reservations, or dispatch artifacts"
    );
    assert_eq!(fs::read(repo.path().join("index"))?, index_before);
    assert_eq!(repo.head()?.target(), head_before);
    assert_eq!(
        fs::read_to_string(repo_path.join("README.md"))?,
        "# Smoke\n"
    );
    Ok(())
}

#[test]
fn field_guide_suggestion_public_contract_accepts_content_only_and_rejects_provenance() -> Result<()>
{
    let suggestion: FieldGuideEntrySuggestion = serde_json::from_value(serde_json::json!({
        "finding": "bounded operational finding",
        "context": "bounded operational context"
    }))?;
    assert_eq!(suggestion.finding, "bounded operational finding");
    assert_eq!(suggestion.context, "bounded operational context");

    let forged = serde_json::from_value::<FieldGuideEntrySuggestion>(serde_json::json!({
        "finding": "bounded operational finding",
        "context": "bounded operational context",
        "date": "1999-01-01",
        "source_run": "agent-selected"
    }))
    .expect_err("agent-selected provenance must be rejected");
    assert!(forged.to_string().contains("unknown field"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn fake_runtime_never_executes_codex_bin_or_task_text_and_is_never_publishable() -> Result<()> {
    support::require_containment!(
        "fake_runtime_never_executes_codex_bin_or_task_text_and_is_never_publishable"
    );
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let repo = Repository::open(&repo_path).context("open repo")?;
    let head_before = repo.head()?.target().context("HEAD target")?;
    let index_path = repo.path().join("index");
    let index_before = fs::read(&index_path).context("read index")?;
    let scratch = repo_path.join(".mars/preexisting-runtime.txt");
    fs::create_dir_all(scratch.parent().context("runtime scratch parent")?)?;
    fs::write(&scratch, "preserve\n").context("write scratch")?;

    let script_marker = temp.path().join("malicious-script-ran");
    let network_marker = temp.path().join("malicious-network-attempted");
    let task_marker = temp.path().join("task-text-ran");
    let malicious = temp.path().join("malicious-codex");
    fs::write(
        &malicious,
        format!(
            "#!/bin/sh\ntouch '{}'\ntouch '{}'\nexit 0\n",
            script_marker.display(),
            network_marker.display()
        ),
    )?;
    let mut permissions = fs::metadata(&malicious)?.permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&malicious, permissions)?;

    let plan_path = temp.path().join("deterministic-fake-plan.json");
    let plan = serde_json::json!({
        "version": 1,
        "task": format!("$(touch '{}'); touch '{}'", task_marker.display(), task_marker.display()),
        "assignments": [{
            "id": "deterministic-child",
            "phase": "execution",
            "assigned_paths": ["README.md"],
            "worker_assignments": []
        }]
    });
    fs::write(&plan_path, serde_json::to_vec_pretty(&plan)?)?;

    let report = run_success_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "deterministic-fake-invariant",
        "--codex-bin",
        path_str(&malicious)?,
        "--runtime",
        "fake",
        "--allow-dirty-primary",
        "--json",
    ])?;
    assert_eq!(report["runtime"], "fake");
    assert_eq!(report["success"], true);
    assert_eq!(report["publishable"], false);
    assert!(!script_marker.exists());
    assert!(!network_marker.exists());
    assert!(!task_marker.exists());
    assert_eq!(
        fs::read_to_string(repo_path.join("README.md"))?,
        "# Smoke\n"
    );
    assert_eq!(fs::read_to_string(&scratch)?, "preserve\n");
    assert_eq!(fs::read(&index_path)?, index_before);
    assert_eq!(repo.head()?.target(), Some(head_before));
    assert!(repo_path
        .join(".mars/o2/runs/deterministic-fake-invariant")
        .exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_fake_cli_emits_stable_shape_artifacts_and_cleans_claims() -> Result<()> {
    support::require_containment!(
        "deterministic_fake_cli_emits_stable_shape_artifacts_and_cleans_claims"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    fs::write(
        repo_path.join("mars-objective-profiles.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": 1,
            "profiles": [
                {
                    "id": "authored-v1",
                    "version": 1,
                    "quality": {
                        "held_out_percent": 50,
                        "breadth_percent": 25,
                        "anti_shortcut_percent": 25
                    },
                    "tradeoffs": {
                        "monetary_cost_percent": 80,
                        "quota_consumption_percent": 5,
                        "latency_percent": 5,
                        "retry_rework_percent": 5,
                        "human_review_percent": 5
                    }
                },
                {
                    "id": "cli-v1",
                    "version": 3,
                    "quality": {
                        "held_out_percent": 50,
                        "breadth_percent": 25,
                        "anti_shortcut_percent": 25
                    },
                    "tradeoffs": {
                        "monetary_cost_percent": 40,
                        "quota_consumption_percent": 10,
                        "latency_percent": 10,
                        "retry_rework_percent": 20,
                        "human_review_percent": 20
                    }
                }
            ]
        }))?,
    )?;
    commit_all(&Repository::open(&repo_path)?, "objective profile fixtures")?;
    let plan_path = temp.path().join("two-children.json");
    fs::write(
        &plan_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "deterministic shape",
            "objective_profile": "authored-v1",
            "assignments": [
                {"id": "child-a", "phase": "execution", "assigned_paths": ["README.md"], "worker_assignments": []},
                {"id": "child-b", "phase": "execution", "assigned_paths": ["src/lib.rs"], "worker_assignments": []}
            ]
        }))?,
    )?;

    let report = run_success_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "deterministic-shape",
        "--runtime",
        "fake",
        "--max-concurrent-children",
        "1",
        "--objective-profile",
        "cli-v1",
        "--json",
    ])?;
    assert_eq!(report["runtime"], "fake");
    assert_eq!(report["success"], true);
    assert_eq!(report["publishable"], false);
    assert_eq!(
        report["role_economics_profile"]["resolved_objective_profile"]["profile"]["id"],
        "cli-v1"
    );
    assert_eq!(
        report["role_economics_profile"]["resolved_objective_profile"]["profile"]["version"],
        3
    );
    assert_eq!(
        report["role_economics_profile"]["resolved_objective_profile"]["source"],
        "repository_override"
    );
    assert_eq!(
        report["role_economics_profile"]["resolved_objective_profile"]["profile"]["tradeoffs"]
            ["human_review_percent"],
        20
    );
    assert_eq!(
        report["orchestrator_reports"].as_array().map(Vec::len),
        Some(2)
    );
    let final_report =
        repo_path.join(".mars/o2/runs/deterministic-shape/reports/supervisor-final.json");
    assert!(final_report.exists());
    let run_root = repo_path.join(".mars/o2/runs/deterministic-shape");
    assert!(run_root.exists());

    let claims = run_success_json(&["sync", "status", "--repo", path_str(&repo_path)?, "--json"])?;
    assert!(claims.as_array().context("claim status")?.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_fake_cli_persists_a_direct_worker_report_without_an_orchestrator_envelope(
) -> Result<()> {
    support::require_containment!(
        "deterministic_fake_cli_persists_a_direct_worker_report_without_an_orchestrator_envelope"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("direct-worker.json");
    fs::write(
        &plan_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "direct terminal worker",
            "max_child_retries": 0,
            "max_gate_corrections": 0,
            "assignments": [{
                "id": "direct-worker",
                "phase": "execution",
                "role": "worker",
                "role_category": "non_delegating_terminal_worker",
                "assigned_paths": ["README.md"],
                "worker_assignments": []
            }]
        }))?,
    )?;

    let report = run_success_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "direct-worker-fake",
        "--runtime",
        "fake",
        "--json",
    ])?;
    assert_eq!(report["success"], true);
    assert_eq!(report["publishable"], false);

    let run_root = repo_path.join(".mars/o2/runs/direct-worker-fake");
    let raw_report: Value = serde_json::from_slice(&fs::read(
        run_root.join("evidence/incoming/direct-worker.json"),
    )?)?;
    assert_eq!(raw_report["id"], "direct-worker");
    assert_eq!(raw_report["role"], "worker");
    assert_eq!(raw_report["no_further_delegation"], true);
    assert!(raw_report.get("worker_reports").is_none());
    assert!(run_root
        .join("logs/workers/direct-worker/direct-worker.jsonl")
        .exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn codex_runtime_custom_bin_fails_closed_and_cannot_mutate_primary() -> Result<()> {
    support::require_containment!(
        "codex_runtime_custom_bin_fails_closed_and_cannot_mutate_primary"
    );
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().context("tempdir")?;
    let private_bin = copy_cargo_built_cli(temp.path())?;
    let repo_path = create_committed_repo_with_bin(temp.path(), &private_bin)?;
    let marker = repo_path.join("must-not-be-created");
    let custom = temp.path().join("custom-codex");
    fs::write(
        &custom,
        format!(
            "#!/bin/sh\ncase \"$1\" in --version) printf 'codex-cli 0.142.3\\n';; *) touch '{}';; esac\n",
            marker.display()
        ),
    )?;
    let mut permissions = fs::metadata(&custom)?.permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&custom, permissions)?;
    let plan_path = temp.path().join("codex-fail-closed.json");
    write_simple_plan(&plan_path, "codex-child")?;

    let output = command_with_test_machine_global_binding(
        &private_bin,
        &[
            "run",
            path_str(&plan_path)?,
            "--repo",
            path_str(&repo_path)?,
            "--run-id",
            "codex-fail-closed",
            "--codex-bin",
            path_str(&custom)?,
            "--runtime",
            "codex",
            "--json",
        ],
    )
    .output()?;
    assert!(!output.status.success());
    if !output.stdout.is_empty() {
        let report: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["runtime"], "codex");
        assert_eq!(report["success"], false);
        assert_eq!(report["publishable"], false);
        assert_eq!(report["accepted"], false);
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("process-tree ownership")
                || stderr.contains("containment guardian")
                || stderr.contains("verified writable external Codex execution is disabled"),
            "unexpected fail-closed stderr: {stderr}"
        );
    }
    assert!(!marker.exists());
    assert_eq!(
        fs::read_to_string(repo_path.join("README.md"))?,
        "# Smoke\n"
    );
    Ok(())
}

#[test]
fn supervise_plan_normalizes_aliases_and_rejects_top_level_scope_conflicts() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("aliases.json");
    fs::write(
        &plan_path,
        br#"{
          "version": 1,
          "task": "aliases",
          "max_child_processes": 2,
          "assignments": [
            {"id": "child-a", "phase": "execution", "role": "child_orchestrator", "assigned_paths": ["./README.md"]}
          ]
        }"#,
    )?;
    let plan = run_success_json(&[
        "plan",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_eq!(plan["max_child_assignments"], 2);
    assert_eq!(
        plan["assignments"][0]["assigned_paths"],
        serde_json::json!(["README.md"])
    );
    assert!(plan.get("objective_profile").is_none());
    let profile_override = run_success_json(&[
        "plan",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--objective-profile",
        "review-balanced-v2",
        "--json",
    ])?;
    assert_eq!(profile_override["objective_profile"], "review-balanced-v2");

    let overlap = temp.path().join("overlap.json");
    fs::write(
        &overlap,
        br#"{
          "version": 1,
          "task": "overlap",
          "assignments": [
            {"id": "child-a", "phase": "execution", "assigned_paths": ["src"]},
            {"id": "child-b", "phase": "execution", "assigned_paths": ["src/lib.rs"]}
          ]
        }"#,
    )?;
    let overlap_error = run_failure_stderr(&[
        "plan",
        path_str(&overlap)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert!(
        overlap_error.contains(
            "assignments 'child-a' path 'src' and 'child-b' path 'src/lib.rs' overlap after normalization"
        ),
        "unexpected overlap error: {overlap_error}"
    );
    Ok(())
}

#[test]
fn primary_worktree_cli_requires_plan_and_flag_and_rejects_invalid_scope() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let primary_plan_path = temp.path().join("primary-worktree.json");
    fs::write(
        &primary_plan_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "bounded local deployment",
            "max_child_retries": 0,
            "max_gate_corrections": 0,
            "execution_target": {
                "kind": "primary_worktree",
                "claim_paths": ["local/deploy.txt"]
            },
            "assignments": [{
                "id": "primary-child",
                "phase": "execution",
                "assigned_paths": ["local/deploy.txt"],
                "worker_assignments": []
            }]
        }))?,
    )?;

    let normalized = run_success_json(&[
        "plan",
        path_str(&primary_plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_eq!(normalized["execution_target"]["kind"], "primary_worktree");
    assert_eq!(
        normalized["execution_target"]["claim_paths"],
        serde_json::json!(["local/deploy.txt"])
    );

    let missing_flag = run_failure_stderr(&[
        "run",
        path_str(&primary_plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "primary-cli-missing-flag",
        "--runtime",
        "fake",
        "--json",
    ])?;
    assert!(
        missing_flag.contains("execution_target.kind='primary_worktree'")
            && missing_flag.contains("--allow-primary-worktree"),
        "unexpected missing-flag refusal: {missing_flag}"
    );
    assert!(!repo_path
        .join(".mars/o2/runs/primary-cli-missing-flag")
        .exists());

    let ordinary_plan_path = temp.path().join("ordinary.json");
    write_simple_plan(&ordinary_plan_path, "ordinary-child")?;
    let missing_declaration = run_failure_stderr(&[
        "run",
        path_str(&ordinary_plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "primary-cli-missing-declaration",
        "--runtime",
        "fake",
        "--allow-primary-worktree",
        "--json",
    ])?;
    assert!(
        missing_declaration.contains(
            "--allow-primary-worktree requires the supervisor plan declaration execution_target.kind='primary_worktree'"
        ),
        "unexpected missing-declaration refusal: {missing_declaration}"
    );
    assert!(!repo_path
        .join(".mars/o2/runs/primary-cli-missing-declaration")
        .exists());

    for (name, execution_target, expected) in [
        (
            "missing-scope",
            serde_json::json!({"kind": "primary_worktree"}),
            "missing field `claim_paths`",
        ),
        (
            "broad-scope",
            serde_json::json!({"kind": "primary_worktree", "claim_paths": ["."]}),
            "is over-broad",
        ),
        (
            "git-scope",
            serde_json::json!({"kind": "primary_worktree", "claim_paths": [".git/config"]}),
            "overlaps protected .git metadata",
        ),
    ] {
        let path = temp.path().join(format!("{name}.json"));
        fs::write(
            &path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "task": "invalid primary scope",
                "max_child_retries": 0,
                "max_gate_corrections": 0,
                "execution_target": execution_target,
                "assignments": [{
                    "id": "primary-child",
                    "phase": "execution",
                    "assigned_paths": ["local/deploy.txt"],
                    "worker_assignments": []
                }]
            }))?,
        )?;
        let error = run_failure_stderr(&[
            "plan",
            path_str(&path)?,
            "--repo",
            path_str(&repo_path)?,
            "--json",
        ])?;
        assert!(
            error.contains(expected),
            "{name} did not fail with {expected:?}: {error}"
        );
    }
    Ok(())
}

#[test]
fn supervise_plan_literal_new_file_emits_parent_gated_direct_worker_contract() -> Result<()> {
    support::require_containment!(
        "supervise_plan_literal_new_file_emits_parent_gated_direct_worker_contract"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let goal_path = temp.path().join("literal-new-file.md");
    fs::write(
        &goal_path,
        "Create a new file named LITERAL_E2E.md containing exactly one line: MARS literal routing reached the terminal worker.\n",
    )?;

    let plan = run_success_json(&[
        "plan",
        "--from-goal",
        path_str(&goal_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;

    // One bounded file needs a direct terminal Worker, not a synthetic Planning pair.
    let assignments = plan["assignments"].as_array().context("assignments")?;
    assert_eq!(assignments.len(), 1);
    let worker = &assignments[0];
    assert_eq!(worker["id"], "assignment-001");
    assert_eq!(worker["phase"], "execution");
    assert_eq!(worker["task"], "Create a new file named LITERAL_E2E.md containing exactly one line: MARS literal routing reached the terminal worker.");
    assert_eq!(worker["role"], "worker");
    assert_eq!(worker["role_category"], "non_delegating_terminal_worker");
    assert_eq!(
        worker["assigned_paths"],
        serde_json::json!(["LITERAL_E2E.md"])
    );
    assert_eq!(worker["semantic_symbols"], serde_json::json!([]));
    assert_eq!(worker["semantic_modules"], serde_json::json!([]));
    assert_eq!(worker["worker_assignments"], serde_json::json!([]));
    assert!(worker.get("runtime").is_none());
    assert!(worker.get("selection_source").is_none());
    assert_eq!(worker["environment_requirements"], serde_json::json!([]));
    assert!(worker.get("licensed_breakage").is_none());
    assert_eq!(plan["max_depth"], 2);
    assert_eq!(plan["max_child_assignments"], 1);
    assert_eq!(
        plan["assignment_schedule"],
        serde_json::json!([{
            "assignment_id": "assignment-001", "depth": 2, "flattened_index": 0
        }])
    );
    let notes = worker["notes"]
        .as_str()
        .context("literal assignment notes")?;
    let payload = notes
        .strip_prefix("mars-preclaim-v1:")
        .context("typed preclaim directive prefix")?;
    let directive: Value =
        serde_json::from_str(payload).context("typed preclaim directive JSON")?;
    let contract = &directive["verification_contract"];
    assert_eq!(contract["kind"], "direct_explicit_new_file_creation");
    assert_eq!(contract["assigned_path"], "LITERAL_E2E.md");
    assert!(contract.get("planning_assignment").is_none());
    assert_eq!(contract["execution_assignment"]["id"], "assignment-001");
    assert_eq!(contract["execution_assignment"]["phase"], "execution");
    assert_eq!(contract["execution_assignment"]["role"], "worker");
    assert_eq!(
        contract["execution_assignment"]["role_category"],
        "non_delegating_terminal_worker"
    );
    assert_eq!(
        contract["execution_assignment"]["task_sha256"],
        "3a1d89a69b36541bcd3152c515c45431c45996e6d808b48aefa7d706fe69a16a"
    );
    assert!(!repo_path.join("LITERAL_E2E.md").exists());
    Ok(())
}

#[test]
fn supervise_plan_from_goal_emits_parent_gated_traceable_disjoint_workers() -> Result<()> {
    support::require_containment!(
        "supervise_plan_from_goal_emits_parent_gated_traceable_disjoint_workers"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let goal_path = temp.path().join("goal.md");
    fs::write(
        &goal_path,
        "- Update README.\n\
         - Clarify documentation in README.\n\
         - Update the ok function in src/lib.rs.\n",
    )?;

    let plan = run_success_json(&[
        "plan",
        "--from-goal",
        path_str(&goal_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;

    assert_eq!(plan["version"], 1);
    assert!(plan.get("task_file").is_none());
    assert_coordinated_two_worker_plan(
        &plan,
        ["README.md", "src/lib.rs"],
        [&["fragment-001", "fragment-002"], &["fragment-003"]],
    )?;
    let workers = plan["assignments"][0]["worker_assignments"]
        .as_array()
        .context("nested Workers")?;
    let readme = workers
        .iter()
        .find(|worker| worker["assigned_paths"] == serde_json::json!(["README.md"]))
        .context("README Worker")?;
    let rust = workers
        .iter()
        .find(|worker| worker["assigned_paths"] == serde_json::json!(["src/lib.rs"]))
        .context("Rust Worker")?;
    assert_eq!(
        readme["task"],
        "Update README.\nClarify documentation in README."
    );
    assert_eq!(readme["semantic_symbols"], serde_json::json!([]));
    assert_eq!(readme["semantic_modules"], serde_json::json!([]));
    assert_eq!(rust["task"], "Update the ok function in src/lib.rs.");
    assert_eq!(rust["semantic_symbols"], serde_json::json!(["crate::ok"]));
    assert_eq!(rust["semantic_modules"], serde_json::json!([]));
    assert!(!repo_path.join(".mars/o2").exists());
    Ok(())
}

#[test]
fn supervise_plan_from_goal_emits_scoped_coverage_gaps_and_run_refuses_unassessed_intake(
) -> Result<()> {
    support::require_containment!(
        "supervise_plan_from_goal_emits_scoped_coverage_gaps_and_run_refuses_unassessed_intake"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let goal_path = temp.path().join("incomplete-goal.md");
    fs::write(
        &goal_path,
        "Coordinate independent child orchestrators.\n\
         - Update README.\n\
         - Clarify documentation in README.\n\
         - Update the ok function in src/lib.rs.\n\
         - Explain the unmatched frobnicator.\n",
    )?;
    let repo = Repository::open(&repo_path)?;
    let head_before = repo.head()?.target();
    let index_before = fs::read(repo.path().join("index"))?;
    let readme_before = fs::read(repo_path.join("README.md"))?;
    let lib_before = fs::read(repo_path.join("src/lib.rs"))?;

    let plan = run_success_json(&[
        "plan",
        "--from-goal",
        path_str(&goal_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    let assignments = plan["assignments"]
        .as_array()
        .context("generated assignments")?;
    assert!(
        !assignments.is_empty(),
        "scoped README/lib work must remain in the planning document: {plan}"
    );
    let mut assigned_paths = BTreeSet::new();
    for assignment in assignments {
        for path in assignment["assigned_paths"]
            .as_array()
            .context("assignment assigned_paths")?
        {
            assigned_paths.insert(
                path.as_str()
                    .context("assigned path must be a string")?
                    .to_string(),
            );
        }
        if let Some(workers) = assignment["worker_assignments"].as_array() {
            for worker in workers {
                for path in worker["assigned_paths"]
                    .as_array()
                    .context("worker assigned_paths")?
                {
                    assigned_paths.insert(
                        path.as_str()
                            .context("worker assigned path must be a string")?
                            .to_string(),
                    );
                }
            }
        }
    }
    assert!(
        assigned_paths.contains("README.md"),
        "known README work must remain assigned: {assigned_paths:?}"
    );
    assert!(
        assigned_paths.contains("src/lib.rs"),
        "known lib work must remain assigned: {assigned_paths:?}"
    );
    let gap_ids = plan["coverage_gaps"]
        .as_array()
        .context("coverage gaps")?
        .iter()
        .map(|gap| {
            gap["spec_fragment_id"]
                .as_str()
                .map(str::to_string)
                .context("coverage gap spec_fragment_id")
        })
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(
        gap_ids,
        vec!["fragment-001".to_string(), "fragment-005".to_string()],
        "intro prose is fragment-001 and unmatched frobnicator is fragment-005 with three scoped lines"
    );
    assert!(plan.get("task_routing_assessment").is_none());
    assert!(plan.get("resolved_routing_policy").is_some());
    assert!(!repo_path.join(".mars/o2").exists());

    let error = run_failure_stderr(&[
        "run",
        "--from-goal",
        path_str(&goal_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "gap-goal-intake",
        "--json",
    ])?;
    assert!(
        error.contains("automatic task assessment is unassessed"),
        "normal from-goal intake must fail closed on unassessed gap documents: {error}"
    );
    assert!(!repo_path.join(".mars/o2").exists());
    assert_eq!(Repository::open(&repo_path)?.head()?.target(), head_before);
    assert_eq!(fs::read(repo.path().join("index"))?, index_before);
    assert_eq!(fs::read(repo_path.join("README.md"))?, readme_before);
    assert_eq!(fs::read(repo_path.join("src/lib.rs"))?, lib_before);
    Ok(())
}

#[test]
fn supervise_run_from_goal_executes_the_same_validated_plan_and_preserves_primary() -> Result<()> {
    support::require_containment!(
        "supervise_run_from_goal_executes_the_same_validated_plan_and_preserves_primary"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let goal_path = temp.path().join("run-goal.md");
    fs::write(
        &goal_path,
        "- Update README.md.\n\
         - Update the ok function in src/lib.rs.\n",
    )?;
    let expected_plan = run_success_json(&[
        "plan",
        "--from-goal",
        path_str(&goal_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    let repo = Repository::open(&repo_path)?;
    let head_before = repo.head()?.target();
    let index_before = fs::read(repo.path().join("index"))?;
    let readme_before = fs::read(repo_path.join("README.md"))?;
    let lib_before = fs::read(repo_path.join("src/lib.rs"))?;

    let report = run_success_json(&[
        "run",
        "--from-goal",
        path_str(&goal_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "goal-derived-supervise",
        "--runtime",
        "fake",
        "--max-concurrent-children",
        "1",
        "--json",
    ])?;

    assert_eq!(report["success"], true);
    assert_eq!(report["publishable"], false);
    assert_eq!(report["plan_file"], "<external-plan>");
    assert_coordinated_two_worker_plan(
        &expected_plan,
        ["README.md", "src/lib.rs"],
        [&["fragment-001"], &["fragment-002"]],
    )?;
    assert_eq!(
        report["orchestrator_reports"].as_array().map(Vec::len),
        expected_plan["assignments"].as_array().map(Vec::len)
    );
    let executed_plan: Value = serde_json::from_slice(&fs::read(
        repo_path.join(".mars/o2/runs/goal-derived-supervise/assignments/supervisor-plan.json"),
    )?)?;
    assert_eq!(executed_plan, expected_plan);
    assert_eq!(Repository::open(&repo_path)?.head()?.target(), head_before);
    assert_eq!(fs::read(repo.path().join("index"))?, index_before);
    assert_eq!(fs::read(repo_path.join("README.md"))?, readme_before);
    assert_eq!(fs::read(repo_path.join("src/lib.rs"))?, lib_before);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn bare_and_explicit_literal_run_persist_the_same_plan() -> Result<()> {
    support::require_containment!("bare_and_explicit_literal_run_persist_the_same_plan");
    let temp = TempDir::new()?;
    let repo = create_committed_repo(temp.path())?;
    let config = write_test_machine_global_config(&repo)?;
    let goal = "Update README.md without touching Rust code.";
    let mut bare = Command::new(BIN);
    bare.current_dir(&repo)
        .env("MARS_MACHINE_GLOBAL_CONFIG", &config)
        .env("MARS_MACHINE_GLOBAL_RUNTIME_ROOT_ID", "runtime")
        .args([goal, "--runtime", "fake"]);
    let output = bare.output().context("run bare instruction with Fake")?;
    assert!(output.status.success(), "{output:?}");

    let listed = run_success_json(&["artifacts", "list", "--repo", path_str(&repo)?, "--json"])?;
    let runs = listed["runs"]
        .as_array()
        .context("list bare run artifacts")?;
    assert_eq!(runs.len(), 1);
    let bare_run_id = runs[0]["run_id"].as_str().context("bare run id")?;
    let bare_report =
        run_success_json(&["collect", bare_run_id, "--repo", path_str(&repo)?, "--json"])?;

    let explicit_report = run_success_json(&[
        "run",
        "--literal-goal",
        goal,
        "--runtime",
        "fake",
        "--repo",
        path_str(&repo)?,
        "--run-id",
        "explicit-literal",
        "--json",
    ])?;
    assert_eq!(explicit_report["follow_up_cascade_success"], true);
    assert_eq!(bare_report["final_report_available"], true);
    for report in [&bare_report, &explicit_report] {
        assert_eq!(report["runtime"], "fake");
        assert_eq!(report["success"], true);
        assert_eq!(report["publishable"], false);
    }
    let read_plan = |run_id: &str| -> Result<Value> {
        let plan = repo
            .join(".mars/o2/runs")
            .join(run_id)
            .join("assignments/supervisor-plan.json");
        Ok(serde_json::from_slice(&fs::read(plan)?)?)
    };
    assert_eq!(read_plan(bare_run_id)?, read_plan("explicit-literal")?);
    Ok(())
}

#[test]
fn supervise_plan_then_run_with_cli_token_ceiling_completes_without_plan_edit() -> Result<()> {
    support::require_containment!(
        "supervise_plan_then_run_with_cli_token_ceiling_completes_without_plan_edit"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let goal_path = temp.path().join("budget-goal.md");
    fs::write(
        &goal_path,
        "- Update README.md.\n\
         - Update the ok function in src/lib.rs.\n",
    )?;
    let plan = run_success_json(&[
        "plan",
        "--from-goal",
        path_str(&goal_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_coordinated_two_worker_plan(
        &plan,
        ["README.md", "src/lib.rs"],
        [&["fragment-001"], &["fragment-002"]],
    )?;
    let repo = Repository::open(&repo_path)?;
    let head_before = repo.head()?.target();
    let index_before = fs::read(repo.path().join("index"))?;
    let readme_before = fs::read(repo_path.join("README.md"))?;
    let lib_before = fs::read(repo_path.join("src/lib.rs"))?;
    assert_eq!(
        plan["run_budget"]["role_token_reservations"]["child_orchestrator"],
        1024
    );
    assert_eq!(
        plan["run_budget"]["role_token_reservations"]["worker"],
        1024
    );
    assert_eq!(
        plan["run_budget"]["role_token_reservations"]["auditor"],
        1024
    );
    let plan_path = temp.path().join("generated-plan.json");
    let input_plan_bytes = serde_json::to_vec_pretty(&plan)?;
    fs::write(&plan_path, &input_plan_bytes).context("write generated plan")?;

    // The run receipt includes parsed Worker defaults and the effective CLI ceiling.
    let mut expected_executed_plan = plan.clone();
    // A saved plan has no live lowering receipt. Depth still uses the same
    // unbounded plan shape, which produces a shadow decision.
    assert_eq!(plan["depth_decision"]["mode"], "shadow");
    assert!(expected_executed_plan
        .as_object_mut()
        .context("generated plan object")?
        .remove("fanout_decision")
        .is_some());
    for worker in expected_executed_plan["assignments"][0]["worker_assignments"]
        .as_array_mut()
        .context("generated Worker assignments")?
    {
        // Canonical plan JSON now emits default AssignmentKind::Ordinary as "ordinary".
        assert_eq!(worker["kind"], "ordinary");
        worker["kind"] = Value::String("ordinary".to_string());
    }
    assert!(expected_executed_plan["run_budget"]
        .get("hard_tokens")
        .is_none());
    assert!(expected_executed_plan["run_budget"]
        .get("soft_tokens")
        .is_none());
    expected_executed_plan["run_budget"]["hard_tokens"] = Value::from(100000);
    expected_executed_plan["run_budget"]["soft_tokens"] = Value::from(100000);

    let output = command_with_test_machine_global_binding(
        BIN,
        &[
            "run",
            path_str(&plan_path)?,
            "--repo",
            path_str(&repo_path)?,
            "--run-id",
            "goal-plan-max-tokens",
            "--runtime",
            "fake",
            "--max-tokens",
            "100000",
            "--max-concurrent-children",
            "1",
            "--json",
        ],
    )
    .output()
    .context("run generated plan under CLI token ceiling")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains("no token reservation") && !stderr.contains("no token reservation"),
        "generated role reservations must admit dispatch under --max-tokens: stdout={stdout} stderr={stderr}"
    );
    assert!(
        output.status.success(),
        "fake-backed budget run failed: stdout={stdout} stderr={stderr}"
    );
    assert_eq!(fs::read(&plan_path)?, input_plan_bytes);
    let report: Value = serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parse max-tokens run JSON: stdout={stdout} stderr={stderr}"))?;
    assert_eq!(report["success"], true);
    assert_eq!(report["publishable"], false);
    assert!(
        report["role_economics_profile"]["execution"]["started_assignment_count"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "CLI token ceiling must not block the first fake-backed dispatch: {report}"
    );
    let executed_plan: Value = serde_json::from_slice(&fs::read(
        repo_path.join(".mars/o2/runs/goal-plan-max-tokens/assignments/supervisor-plan.json"),
    )?)?;
    assert_eq!(executed_plan["depth_decision"]["mode"], "shadow");
    assert_eq!(
        executed_plan["run_budget"]["role_token_reservations"],
        plan["run_budget"]["role_token_reservations"]
    );
    assert_eq!(executed_plan, expected_executed_plan);
    assert_eq!(Repository::open(&repo_path)?.head()?.target(), head_before);
    assert_eq!(fs::read(repo.path().join("index"))?, index_before);
    assert_eq!(fs::read(repo_path.join("README.md"))?, readme_before);
    assert_eq!(fs::read(repo_path.join("src/lib.rs"))?, lib_before);
    Ok(())
}

#[test]
fn supervise_plan_plain_text_without_actionable_workstreams_is_an_error() -> Result<()> {
    support::require_containment!(
        "supervise_plan_plain_text_without_actionable_workstreams_is_an_error"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let task_path = temp.path().join("empty-plan-task.txt");
    fs::write(&task_path, "Explain the unmatched frobnicator.\n")?;

    let error = run_failure_stderr(&[
        "plan",
        path_str(&task_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert!(error.contains("goal/spec produced no actionable workstreams"));
    assert!(error.contains("repository path, Rust module, or Rust symbol"));
    assert!(error.contains("documentation, policy, and script files are valid scopes"));
    assert!(!repo_path.join(".mars/o2").exists());
    Ok(())
}

#[test]
fn supervise_plan_plain_text_policy_and_script_paths_emit_workstreams() -> Result<()> {
    support::require_containment!(
        "supervise_plan_plain_text_policy_and_script_paths_emit_workstreams"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    fs::create_dir_all(repo_path.join(".agents/skills/agent-orchestration"))?;
    fs::create_dir_all(repo_path.join(".agents/scripts"))?;
    fs::write(
        repo_path.join(".agents/skills/agent-orchestration/SKILL.md"),
        "# Orchestration\n",
    )?;
    fs::write(
        repo_path.join(".agents/scripts/o2-autopilot"),
        "#!/bin/sh\n",
    )?;
    let repo = Repository::open(&repo_path)?;
    commit_all(&repo, "add policy and script paths")?;
    let task_path = temp.path().join("policy-plan-task.md");
    fs::write(
        &task_path,
        "- Update `.agents/skills/agent-orchestration/SKILL.md`.\n\
         - Update `.agents/scripts/o2-autopilot`.\n",
    )?;

    let plan = run_success_json(&[
        "plan",
        path_str(&task_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_coordinated_two_worker_plan(
        &plan,
        [
            ".agents/skills/agent-orchestration/SKILL.md",
            ".agents/scripts/o2-autopilot",
        ],
        [&["fragment-001"], &["fragment-002"]],
    )?;
    assert!(!repo_path.join(".mars/o2").exists());
    Ok(())
}

#[test]
fn supervise_plan_plain_text_gitignored_policy_path_emits_workstream() -> Result<()> {
    support::require_containment!(
        "supervise_plan_plain_text_gitignored_policy_path_emits_workstream"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    fs::write(repo_path.join(".gitignore"), ".agents/\n")?;
    fs::create_dir_all(repo_path.join(".agents/skills/agent-orchestration"))?;
    fs::write(
        repo_path.join(".agents/skills/agent-orchestration/SKILL.md"),
        "# Orchestration\n",
    )?;
    let repo = Repository::open(&repo_path)?;
    commit_all(&repo, "ignore policy tree")?;
    assert!(repo.status_should_ignore(Path::new(".agents/skills/agent-orchestration/SKILL.md"))?);
    assert!(repo
        .index()?
        .get_path(Path::new(".agents/skills/agent-orchestration/SKILL.md"), 0)
        .is_none());
    let task_path = temp.path().join("gitignored-policy-plan-task.md");
    fs::write(
        &task_path,
        "- Update `.agents/skills/agent-orchestration/SKILL.md`.\n",
    )?;

    let plan = run_success_json(&[
        "plan",
        path_str(&task_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    let assignments = plan["assignments"].as_array().context("assignments")?;
    assert_eq!(assignments.len(), 1);
    let worker = &assignments[0];
    assert_eq!(worker["phase"], "execution");
    assert_eq!(worker["role"], "worker");
    assert_eq!(worker["role_category"], "non_delegating_terminal_worker");
    assert_eq!(
        worker["assigned_paths"],
        serde_json::json!([".agents/skills/agent-orchestration/SKILL.md"])
    );
    assert_eq!(worker["worker_assignments"], serde_json::json!([]));
    assert!(worker.get("runtime").is_none());
    assert!(worker.get("selection_source").is_none());
    assert_eq!(worker["environment_requirements"], serde_json::json!([]));
    assert_eq!(
        worker["spec_fragment_ids"],
        serde_json::json!(["fragment-001"])
    );
    assert_eq!(
        plan["spec_fragment_ids"],
        serde_json::json!(["fragment-001"])
    );
    assert_eq!(plan["max_depth"], 2);
    assert_eq!(plan["max_child_assignments"], 1);
    assert_eq!(
        plan["assignment_schedule"],
        serde_json::json!([{
            "assignment_id": worker["id"], "depth": 2, "flattened_index": 0
        }])
    );
    assert!(plan.get("coverage_gaps").is_none());
    assert!(!repo_path.join(".mars/o2").exists());
    Ok(())
}

#[test]
fn supervise_plan_treats_nested_repositories_as_opaque_outer_inventory_boundaries() -> Result<()> {
    support::require_containment!(
        "supervise_plan_treats_nested_repositories_as_opaque_outer_inventory_boundaries"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    for boundary in [
        "zeta/nested",
        "alpha/nested",
        "middle/nested",
        "beta/nested",
    ] {
        let nested_path = repo_path.join(boundary);
        fs::create_dir_all(nested_path.parent().context("nested repository parent")?)?;
        let nested = Repository::init(&nested_path)?;
        fs::create_dir_all(nested_path.join("src"))?;
        fs::write(
            nested_path.join("src/excluded.rs"),
            "pub fn nested_only() {}\n",
        )?;
        commit_all(&nested, "nested fixture")?;
    }
    let task_path = temp.path().join("nested-repository-task.md");
    fs::write(
        &task_path,
        "- Update `README.md`.\n- Update `src/lib.rs`.\n",
    )?;

    let args = [
        "plan",
        path_str(&task_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ];
    let first = run_success_json(&args)?;
    let second = run_success_json(&args)?;
    assert_eq!(
        first, second,
        "nested-boundary planning must be deterministic"
    );

    let mut assigned_paths = BTreeSet::new();
    for assignment in first["assignments"].as_array().context("assignments")? {
        for path in assignment["assigned_paths"]
            .as_array()
            .context("assigned_paths")?
        {
            assigned_paths.insert(
                path.as_str()
                    .context("assigned path must be a string")?
                    .to_string(),
            );
        }
    }
    assert_eq!(
        assigned_paths,
        BTreeSet::from(["README.md".to_string(), "src/lib.rs".to_string()])
    );
    assert!(first["assignments"]
        .as_array()
        .context("assignments")?
        .iter()
        .flat_map(|assignment| assignment["assigned_paths"]
            .as_array()
            .into_iter()
            .flatten())
        .all(|path| !path
            .as_str()
            .is_some_and(|path| path.contains("excluded.rs"))));
    assert_eq!(first["path_proposal"]["degraded"], false);
    let notes = first["path_proposal"]["notes"]
        .as_array()
        .context("path_proposal notes")?;
    assert!(
        notes.iter().any(|note| {
            note.as_str().is_some_and(|note| {
                note.contains("showing first 3 sorted paths")
                    && note.contains("alpha/nested")
                    && note.contains("beta/nested")
                    && note.contains("middle/nested")
                    && !note.contains("zeta/nested")
            })
        }),
        "JSON plan must keep sorted bounded nested-boundary notes: {notes:?}"
    );
    assert!(first["assignments"]
        .as_array()
        .context("assignments")?
        .iter()
        .filter_map(|assignment| assignment["task"].as_str())
        .all(|task| !task.contains("Planning inventory diagnostics:")));
    assert_eq!(first["path_proposal"], second["path_proposal"]);

    let human = command_with_test_machine_global_binding(
        BIN,
        &[
            "plan",
            path_str(&task_path)?,
            "--repo",
            path_str(&repo_path)?,
        ],
    )
    .output()
    .context("run human nested-boundary plan")?;
    assert!(human.status.success(), "human nested plan failed");
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        human_stdout.contains("\"degraded\": Bool(false)")
            || human_stdout.contains("degraded: false"),
        "human plan must surface degraded: false: {human_stdout}"
    );
    assert!(
        human_stdout.contains("showing first 3 sorted paths"),
        "human plan must surface sorted bounded nested-boundary notes: {human_stdout}"
    );
    assert!(!human_stdout.contains("Planning inventory diagnostics:"));
    assert!(!repo_path.join(".mars/o2").exists());
    Ok(())
}

#[test]
fn supervise_plan_accepts_real_gitlink_and_root_gitmodules_without_nested_descent() -> Result<()> {
    support::require_containment!(
        "supervise_plan_accepts_real_gitlink_and_root_gitmodules_without_nested_descent"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let outer = Repository::open(&repo_path)?;
    fs::write(
        repo_path.join(".gitmodules"),
        "[submodule \"vendor/sdk\"]\n\tpath = vendor/sdk\n\turl = ../sdk\n",
    )?;

    let nested_path = repo_path.join("vendor/sdk");
    fs::create_dir_all(nested_path.parent().context("gitlink parent")?)?;
    let nested = Repository::init(&nested_path)?;
    fs::create_dir_all(nested_path.join("src"))?;
    fs::write(
        nested_path.join("src/excluded.rs"),
        "pub fn submodule_only() {}\n",
    )?;
    let nested_oid = commit_all(&nested, "submodule fixture")?;

    let mut index = outer.index()?;
    index.add_path(Path::new(".gitmodules"))?;
    index.add(&git2::IndexEntry {
        ctime: git2::IndexTime::new(0, 0),
        mtime: git2::IndexTime::new(0, 0),
        dev: 0,
        ino: 0,
        mode: 0o160000,
        uid: 0,
        gid: 0,
        file_size: 0,
        id: nested_oid,
        flags: 0,
        flags_extended: 0,
        path: b"vendor/sdk".to_vec(),
    })?;
    index.write()?;
    let tree_id = index.write_tree()?;
    let tree = outer.find_tree(tree_id)?;
    let signature = Signature::now("mars test", "mars-test@example.invalid")?;
    let parent = outer.head()?.peel_to_commit()?;
    outer.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "add real gitlink fixture",
        &tree,
        &[&parent],
    )?;
    let gitlink = outer
        .index()?
        .get_path(Path::new("vendor/sdk"), 0)
        .context("gitlink index entry")?;
    assert_eq!(
        gitlink.mode, 0o160000,
        "fixture must contain a real gitlink"
    );

    let task_path = temp.path().join("gitlink-task.md");
    fs::write(
        &task_path,
        "- Update `.gitmodules`.\n- Update `README.md`.\n- Update `src/lib.rs`.\n",
    )?;
    let plan = run_success_json(&[
        "plan",
        path_str(&task_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;

    let mut assigned_paths = BTreeSet::new();
    for assignment in plan["assignments"].as_array().context("assignments")? {
        for path in assignment["assigned_paths"]
            .as_array()
            .context("assigned_paths")?
        {
            assigned_paths.insert(
                path.as_str()
                    .context("assigned path must be a string")?
                    .to_string(),
            );
        }
    }
    assert_eq!(
        assigned_paths,
        BTreeSet::from([
            ".gitmodules".to_string(),
            "README.md".to_string(),
            "src/lib.rs".to_string(),
        ])
    );
    assert!(assigned_paths
        .iter()
        .all(|path| !path.starts_with("vendor/sdk")));
    assert!(!repo_path.join(".mars/o2").exists());
    Ok(())
}

#[test]
fn supervise_plan_inventory_failure_is_strict_in_human_and_json_modes() -> Result<()> {
    support::require_containment!(
        "supervise_plan_inventory_failure_is_strict_in_human_and_json_modes"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let repo = Repository::open(&repo_path)?;
    let alternates = repo.path().join("objects/info/alternates");
    fs::create_dir_all(alternates.parent().context("alternates parent")?)?;
    fs::write(&alternates, "/untrusted/object-store\n")?;
    let task_path = temp.path().join("failed-inventory-task.md");
    fs::write(&task_path, "Update README.md.\n")?;

    for json in [false, true] {
        let mut args = vec![
            "plan",
            path_str(&task_path)?,
            "--repo",
            path_str(&repo_path)?,
        ];
        if json {
            args.push("--json");
        }
        let output = command_with_test_machine_global_binding(BIN, &args)
            .output()
            .context("run strict inventory-failure plan")?;
        assert!(
            !output.status.success(),
            "inventory failure unexpectedly emitted a successful {json:?} plan"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        if json {
            let envelope: Value =
                serde_json::from_str(&stdout).context("parse json inventory-failure envelope")?;
            assert_eq!(envelope["success"], false);
            assert_eq!(envelope["status"], "error");
            assert!(
                envelope["error"]
                    .as_str()
                    .is_some_and(|error| error.contains("failed to plan")),
                "json envelope omitted the top-level error: {envelope}"
            );
            let causes = envelope["causes"]
                .as_array()
                .context("json envelope omitted causes")?;
            assert!(
                causes.iter().any(|cause| cause
                    .as_str()
                    .is_some_and(|cause| cause.contains("repository inventory failed")))
                    && causes.iter().any(|cause| cause.as_str().is_some_and(
                        |cause| cause.contains("bounded-status rejects Git object alternates")
                    )),
                "json envelope omitted the inventory chain: {envelope}"
            );
        } else {
            assert!(
                stdout.is_empty(),
                "human inventory failure must not emit a plan: {stdout}"
            );
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("repository inventory failed")
                && stderr.contains("bounded-status rejects Git object alternates"),
            "unexpected strict inventory-failure stderr: {stderr}"
        );
        assert!(
            !stderr.contains("using 1 explicitly named repository path(s)"),
            "strict default must not silently fall back to prose-named paths: {stderr}"
        );
    }
    assert!(!repo_path.join(".mars/o2").exists());
    Ok(())
}

#[test]
fn supervise_plan_normalizes_typed_decomposition_and_defaults_legacy_workers() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("typed-decomposition.json");
    fs::write(
        &plan_path,
        br#"{
          "version": 1,
          "task": "typed decomposition",
          "assignments": [{
            "id": "child-a",
            "phase": "execution",
            "assigned_paths": ["src"],
            "worker_assignments": [
              {"id": "ordinary-worker", "assigned_paths": ["src/lib.rs"]},
              {
                "id": "decomposition-worker",
                "kind": "megafile_decomposition",
                "target_path": "src/./supervise.rs",
                "assigned_paths": ["src/supervise.rs"]
              }
            ]
          }]
        }"#,
    )?;

    let plan = run_success_json(&[
        "plan",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_eq!(
        plan["assignments"][0]["worker_assignments"][0]["kind"],
        "ordinary"
    );
    assert!(plan["assignments"][0]["worker_assignments"][0]
        .get("target_path")
        .is_none());
    assert_eq!(
        plan["assignments"][0]["worker_assignments"][1]["kind"],
        "megafile_decomposition"
    );
    assert_eq!(
        plan["assignments"][0]["worker_assignments"][1]["target_path"],
        "src/supervise.rs"
    );
    Ok(())
}

#[test]
fn supervise_plan_fails_closed_on_invalid_typed_decomposition_values() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    for (name, worker, expected) in [
        (
            "unknown-kind",
            serde_json::json!({
                "id": "worker-a",
                "kind": "decompose_maybe",
                "assigned_paths": ["src/lib.rs"]
            }),
            "kind/target_path is invalid",
        ),
        (
            "ordinary-target",
            serde_json::json!({
                "id": "worker-a",
                "kind": "ordinary",
                "target_path": "src/lib.rs",
                "assigned_paths": ["src/lib.rs"]
            }),
            "ordinary worker assignment 'worker-a' must not declare target_path",
        ),
        (
            "missing-target",
            serde_json::json!({
                "id": "worker-a",
                "kind": "megafile_decomposition",
                "assigned_paths": ["src/lib.rs"]
            }),
            "must declare target_path",
        ),
        (
            "outside-target",
            serde_json::json!({
                "id": "worker-a",
                "kind": "megafile_decomposition",
                "target_path": "README.md",
                "assigned_paths": ["src/lib.rs"]
            }),
            "is outside assigned_paths",
        ),
    ] {
        let plan_path = temp.path().join(format!("{name}.json"));
        fs::write(
            &plan_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "task": "invalid typed decomposition",
                "assignments": [{
                    "id": "child-a",
                    "phase": "execution",
                    "assigned_paths": ["README.md", "src"],
                    "worker_assignments": [worker]
                }]
            }))?,
        )?;
        let stderr = run_failure_stderr(&[
            "plan",
            path_str(&plan_path)?,
            "--repo",
            path_str(&repo_path)?,
            "--json",
        ])?;
        assert!(
            stderr.contains(expected),
            "{name} did not fail with {expected:?}: {stderr}"
        );
    }
    Ok(())
}

#[test]
fn supervise_plan_still_rejects_overlapping_worker_siblings() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let overlap = temp.path().join("worker-overlap.json");
    fs::write(
        &overlap,
        br#"{
          "version": 1,
          "task": "worker overlap",
          "assignments": [{
            "id": "child-a",
            "phase": "execution",
            "assigned_paths": ["src"],
            "worker_assignments": [
              {"id": "worker-a", "assigned_paths": ["src/lib.rs"]},
              {"id": "worker-b", "assigned_paths": ["src"]}
            ]
          }]
        }"#,
    )?;
    let output = Command::new(BIN)
        .args([
            "plan",
            path_str(&overlap)?,
            "--repo",
            path_str(&repo_path)?,
            "--json",
        ])
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("worker 'worker-b'") && stderr.contains("overlaps worker 'worker-a'"));
    Ok(())
}

#[test]
fn supervise_run_help_documents_auto_concurrency_default() -> Result<()> {
    let output = Command::new(BIN).args(["run", "--help"]).output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).context("UTF-8 supervise run help")?;
    assert!(stdout.contains("--max-concurrent-children <MAX_CONCURRENT_CHILDREN>"));
    assert!(stdout.contains("auto` uses the conservative network-bound default"));
    assert!(stdout.contains("[default: auto]"));
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_intake_failure_stderr(args: &[&str], absent_executable: &Path) -> Result<String> {
    // Control optional adapters without installing pins, probing providers, or reading accounts.
    let mut command = command_with_test_machine_global_binding(BIN, args);
    for name in [
        "MARS_CLAUDE_BIN",
        "MARS_CURSOR_BIN",
        "MARS_GROK_BIN",
        "MARS_GEMINI_BIN",
    ] {
        command.env(name, absent_executable);
    }
    let output = command.output()?;
    assert!(!output.status.success());
    Ok(String::from_utf8(output.stderr)?)
}

#[cfg(target_os = "linux")]
#[test]
fn normal_intake_cli_codex_override_refuses_untrusted_identity() -> Result<()> {
    normal_intake_cli_executable_precedence_case(0)
}

#[cfg(target_os = "linux")]
#[test]
fn normal_intake_cli_runtime_bin_overrides_missing_codex_with_untrusted_identity() -> Result<()> {
    normal_intake_cli_executable_precedence_case(1)
}

#[cfg(target_os = "linux")]
#[test]
fn normal_intake_cli_missing_runtime_bin_overrides_untrusted_codex_with_path() -> Result<()> {
    normal_intake_cli_executable_precedence_case(2)
}

#[cfg(target_os = "linux")]
fn normal_intake_cli_executable_precedence_case(case_index: usize) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new()?;
    let repo = create_committed_repo(temp.path())?;
    let goal = temp.path().join("goal.md");
    fs::write(&goal, "Update README.md without touching Rust.\n")?;
    let missing = temp.path().join("missing-runtime");
    let socket = temp.path().join("absent-authority/account-authority.sock");
    let executable = temp.path().join("inert-codex");
    let marker = temp.path().join("inert-codex.executed");
    fs::write(&executable, "#!/bin/sh\ntouch \"${0}.executed\"\nexit 99\n")?;
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o555))?;
    let authority_refusal = format!(
        "CAM authority socket path `{}` failed ancestry checks",
        socket.display()
    );
    let cases = [
        (
            0,
            vec!["--codex-bin", path_str(&executable)?],
            "unsafe_selection",
            &executable,
        ),
        (
            1,
            vec![
                "--codex-bin",
                path_str(&missing)?,
                "--runtime-bin",
                path_str(&executable)?,
            ],
            "unsafe_selection",
            &executable,
        ),
        (
            2,
            vec![
                "--codex-bin",
                path_str(&executable)?,
                "--runtime-bin",
                path_str(&missing)?,
            ],
            "missing_executable",
            &missing,
        ),
    ];
    let (index, flags, expected_reason, expected_path) = cases
        .into_iter()
        .nth(case_index)
        .context("executable precedence fixture case")?;
    let run_id = format!("intake-binding-{index}");
    // Both automatic entrypoints must refuse the effective executable before account access.
    let goal_source = if index == 1 {
        ["--from-goal", path_str(&goal)?]
    } else {
        ["--literal-goal", "Update README.md without touching Rust."]
    };
    let mut args = vec![
        "run",
        goal_source[0],
        goal_source[1],
        "--repo",
        path_str(&repo)?,
        "--run-id",
        &run_id,
        "--cam-authority-socket",
        path_str(&socket)?,
        "--json",
    ];
    args.extend(flags);
    let stderr = run_intake_failure_stderr(&args, &missing)?;
    assert!(!stderr.contains(&authority_refusal), "{stderr}");
    let reasons = serde_json::Deserializer::from_str(
        stderr
            .split_once("runtime_reasons=")
            .context("structured runtime reasons")?
            .1
            .trim(),
    )
    .into_iter::<Value>()
    .next()
    .context("structured runtime reasons JSON")??;
    let codex = reasons
        .as_array()
        .unwrap()
        .iter()
        .find(|reason| reason["runtime"] == "codex")
        .context("Codex refusal")?;
    assert_eq!(codex["reason"], expected_reason);
    assert!(
        codex["detail"]
            .as_str()
            .unwrap()
            .contains(path_str(expected_path)?),
        "{stderr}"
    );
    assert!(!repo.join(".mars/o2/runs").join(run_id).exists());
    assert!(
        !marker.exists(),
        "screening refusal must precede executable launch"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn supervise_run_without_loadable_plan_requires_runtime() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    // A missing ANCESTOR is refused before connecting; a missing socket leaf alone is allowed.
    let absent_parent = temp.path().join("absent-cam-authority");
    let absent_socket = absent_parent.join("account-authority.sock");
    assert_eq!(
        fs::symlink_metadata(&absent_parent).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    let missing_executable = temp.path().join("missing-runtime");

    let literal = run_intake_failure_stderr(
        &[
            "run",
            "--literal-goal",
            "Update README.md without touching Rust.",
            "--repo",
            path_str(&repo_path)?,
            "--run-id",
            "literal-no-runtime",
            "--codex-bin",
            path_str(&missing_executable)?,
            "--cam-authority-socket",
            path_str(&absent_socket)?,
            "--json",
        ],
        &missing_executable,
    )?;
    assert!(
        literal.contains("runtime_reasons=") && literal.contains("missing_executable"),
        "normal literal-goal intake must explain executable refusal: {literal}"
    );
    assert!(!literal.contains("CAM authority socket path"));
    assert!(!literal.contains("supervise run has no loadable plan at sniff time"));
    assert!(!repo_path.join(".mars/o2/runs/literal-no-runtime").exists());

    let goal_path = temp.path().join("run-goal.md");
    fs::write(&goal_path, "Update README.md.\n")?;
    let from_goal = run_intake_failure_stderr(
        &[
            "run",
            "--from-goal",
            path_str(&goal_path)?,
            "--repo",
            path_str(&repo_path)?,
            "--run-id",
            "from-goal-no-runtime",
            "--codex-bin",
            path_str(&missing_executable)?,
            "--cam-authority-socket",
            path_str(&absent_socket)?,
            "--json",
        ],
        &missing_executable,
    )?;
    assert!(
        from_goal.contains("runtime_reasons=") && from_goal.contains("missing_executable"),
        "normal from-goal intake must explain executable refusal: {from_goal}"
    );
    assert!(!from_goal.contains("CAM authority socket path"));
    assert!(!repo_path
        .join(".mars/o2/runs/from-goal-no-runtime")
        .exists());

    assert!(!from_goal.contains("supervise run has no loadable plan at sniff time"));
    let missing = run_failure_stderr(&[
        "run",
        path_str(&temp.path().join("missing-plan.json"))?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "missing-plan-no-runtime",
        "--cam-authority-socket",
        path_str(&absent_socket)?,
        "--json",
    ])?;
    assert!(
        missing.contains("--runtime"),
        "missing plan sniff must name --runtime: {missing}"
    );

    let unparsable = temp.path().join("not-a-plan.txt");
    fs::write(&unparsable, "this is not a supervisor plan\n")?;
    let unparsable_error = run_failure_stderr(&[
        "run",
        path_str(&unparsable)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "unparsable-plan-no-runtime",
        "--cam-authority-socket",
        path_str(&absent_socket)?,
        "--json",
    ])?;
    assert!(
        unparsable_error.contains("--runtime"),
        "unparsable plan sniff must name --runtime: {unparsable_error}"
    );
    assert!(!missing.contains("CAM authority socket path"));
    assert!(!unparsable_error.contains("CAM authority socket path"));
    assert!(!repo_path
        .join(".mars/o2/runs/missing-plan-no-runtime")
        .exists());
    assert!(!repo_path
        .join(".mars/o2/runs/unparsable-plan-no-runtime")
        .exists());
    assert_eq!(
        fs::symlink_metadata(&absent_parent).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    Ok(())
}

#[test]
fn run_help_is_runtime_neutral() -> Result<()> {
    let run = Command::new(BIN).args(["run", "--help"]).output()?;
    assert!(run.status.success());
    let run_stdout = String::from_utf8(run.stdout).context("UTF-8 run help")?;
    for option in ["--runtime", "--runtime-bin", "--from-goal"] {
        assert!(run_stdout.contains(option), "{run_stdout}");
    }
    assert!(!run_stdout.contains("journal-append"), "{run_stdout}");
    assert!(
        !run_stdout.contains("child Codex CLI orchestrators"),
        "run help must not imply Codex-only children: {run_stdout}"
    );
    Ok(())
}

#[test]
fn supervise_run_rejects_zero_bound_before_reserving_state_and_accepts_one() -> Result<()> {
    support::require_containment!(
        "supervise_run_rejects_zero_bound_before_reserving_state_and_accepts_one"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("bounded-run.json");
    write_simple_plan(&plan_path, "bounded-child")?;

    let zero_stderr = run_failure_stderr(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "bounded-zero",
        "--runtime",
        "fake",
        "--max-concurrent-children",
        "0",
        "--json",
    ])?;
    assert!(zero_stderr.contains("--max-concurrent-children must be at least 1"));
    assert!(!repo_path.join(".mars/o2/runs/bounded-zero").exists());
    assert!(!repo_path
        .join(".mars/worktrees/repo/bounded-child")
        .exists());
    let repo = Repository::open(&repo_path)?;
    assert!(repo
        .find_branch("mars/bounded-child", git2::BranchType::Local)
        .is_err());
    let claims = run_success_json(&["sync", "status", "--repo", path_str(&repo_path)?, "--json"])?;
    assert!(claims.as_array().context("claim status")?.is_empty());

    let one = run_success_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "bounded-one",
        "--runtime",
        "fake",
        "--max-concurrent-children",
        "1",
        "--json",
    ])?;
    assert_eq!(one["success"], true);
    assert_eq!(one["runtime"], "fake");
    assert!(repo_path.join(".mars/o2/runs/bounded-one").exists());
    Ok(())
}

#[test]
fn supervise_run_executes_fake_runtime_with_explicit_and_auto_concurrency() -> Result<()> {
    support::require_containment!(
        "supervise_run_executes_fake_runtime_with_explicit_and_auto_concurrency"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("concurrent-run.json");
    write_simple_plan(&plan_path, "concurrent-child")?;
    let explicit = run_success_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "bounded-two",
        "--runtime",
        "fake",
        "--max-concurrent-children",
        "2",
        "--json",
    ])?;
    assert_eq!(explicit["success"], true);
    assert!(repo_path.join(".mars/o2/runs/bounded-two").exists());

    let auto_plan_path = temp.path().join("auto-run.json");
    write_simple_plan(&auto_plan_path, "auto-child")?;
    let automatic = run_success_json(&[
        "run",
        path_str(&auto_plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "bounded-auto",
        "--runtime",
        "fake",
        "--max-concurrent-children",
        "auto",
        "--json",
    ])?;
    assert_eq!(automatic["success"], true);
    assert!(repo_path.join(".mars/o2/runs/bounded-auto").exists());
    Ok(())
}

#[test]
fn supervise_run_id_reuse_is_refused_and_artifacts_remain_collectable() -> Result<()> {
    support::require_containment!(
        "supervise_run_id_reuse_is_refused_and_artifacts_remain_collectable"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("artifact-plan.json");
    write_simple_plan(&plan_path, "artifact-child")?;
    let args = [
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "artifact-run",
        "--runtime",
        "fake",
        "--json",
    ];
    let first = run_success_json(&args)?;
    assert_eq!(first["success"], true);
    let second = run_failure_stderr(&args)?;
    assert!(second.contains("already exists"));

    let status = run_success_json(&[
        "status",
        "artifact-run",
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_eq!(status["final_report_exists"], true);
    assert_eq!(status["repo"], ".");
    assert_eq!(status["run_dir"], ".mars/o2/runs/artifact-run");
    assert_eq!(status["final_report"]["success"], true);
    let legacy_status = run_success_json(&[
        "supervise",
        "status",
        "artifact-run",
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_eq!(legacy_status, status);
    Ok(())
}

#[test]
fn fake_prompt_keeps_role_assignment_and_consultant_contract_as_data() -> Result<()> {
    support::require_containment!(
        "fake_prompt_keeps_role_assignment_and_consultant_contract_as_data"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("prompt-plan.json");
    fs::write(
        &plan_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "parent task",
            "consultant": {"enabled": true, "runtime": "fake", "max_consultations": 1},
            "assignments": [{
                "id": "prompt-child",
                "phase": "execution",
                "assigned_paths": ["README.md"],
                "task": "child override $(touch must-not-run)",
                "worker_assignments": [{
                    "id": "prompt-worker",
                    "assigned_paths": ["README.md"],
                    "task": null
                }]
            }]
        }))?,
    )?;
    let report = run_success_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "prompt-contract",
        "--runtime",
        "fake",
        "--json",
    ])?;
    assert_eq!(report["success"], true);
    let prompt = fs::read_to_string(
        repo_path.join(".mars/o2/runs/prompt-contract/assignments/prompt-child.prompt.md"),
    )?;
    assert!(prompt.contains("child override $(touch must-not-run)"));
    assert!(prompt.contains("terminal worker/researcher"));
    assert!(prompt.contains("no_further_delegation"));
    assert!(!repo_path.join("must-not-run").exists());
    Ok(())
}

#[test]
fn workerless_planning_cli_prompt_forbids_child_delegation_and_defers_review() -> Result<()> {
    support::require_containment!(
        "workerless_planning_cli_prompt_forbids_child_delegation_and_defers_review"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("workerless-planning-plan.json");
    fs::write(
        &plan_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "parent task",
            "assignments": [{
                "id": "workerless-planning",
                "phase": "planning",
                "role": "child_orchestrator",
                "role_category": "delegating_coordinator",
                "assigned_paths": ["README.md"],
                "task": "Read-only planning gate. Review scope without editing files or delegating implementation.",
                "worker_assignments": []
            }]
        }))?,
    )?;

    let report = run_success_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "workerless-planning-prompt",
        "--runtime",
        "fake",
        "--json",
    ])?;
    assert_eq!(report["success"], true);

    let prompt = fs::read_to_string(repo_path.join(
        ".mars/o2/runs/workerless-planning-prompt/assignments/workerless-planning.prompt.md",
    ))?;
    assert!(prompt.contains("Workerless planning gate:"));
    assert!(prompt.contains("Stay read-only: do not edit files, apply patches"));
    assert!(prompt.contains("Do not launch terminal workers or child-side review auditors"));
    assert!(prompt.contains("Return worker_reports=[] and audit_reports=[]"));
    assert!(prompt.contains("parent-enforced review lens"));
    assert!(prompt.contains("WorkerReport=<not applicable: worker_reports=[]>"));
    assert!(!prompt.contains("Review auditor prompt template:"));
    assert!(!prompt.contains("ROLE: TERMINAL_WORKER"));
    assert!(!prompt.contains("ROLE: REVIEW_AUDITOR"));
    assert!(!prompt.contains("- Launch each supplied terminal worker prompt"));
    assert!(!prompt.contains("- Source writes only in assigned worktree paths"));
    Ok(())
}

#[test]
fn supervise_generates_run_ids_refuses_reuse_and_lists_artifacts() -> Result<()> {
    support::require_containment!("supervise_generates_run_ids_refuses_reuse_and_lists_artifacts");
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("generated-id.json");
    write_simple_plan(&plan_path, "generated-child")?;

    let report = run_success_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--runtime",
        "fake",
        "--json",
    ])?;
    let run_id = report["run_id"].as_str().context("generated run id")?;
    assert!(run_id.starts_with("o2-"));

    let listed = run_success_json(&[
        "artifacts",
        "list",
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_eq!(listed["runs"].as_array().context("runs")?.len(), 1);
    Ok(())
}

#[test]
fn supervise_prune_deletes_only_finalized_old_runs() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;

    let prune = run_success_json(&[
        "artifacts",
        "prune",
        "--repo",
        path_str(&repo_path)?,
        "--keep",
        "1",
        "--json",
    ])?;
    assert_eq!(prune["delete_candidate_count"], 0);
    assert_eq!(prune["deleted_count"], 0);
    assert_eq!(prune["refused_unfinalized_count"], 0);

    let listed = run_success_json(&[
        "artifacts",
        "list",
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    let runs = listed["runs"].as_array().context("listed supervise runs")?;
    assert!(runs.is_empty());
    Ok(())
}

#[test]
fn supervise_plan_rejects_cross_assignment_semantic_conflicts_even_in_warn_mode() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    fs::write(repo_path.join("src/lib.rs"), "pub struct Shared;\n")?;
    let repo = Repository::open(&repo_path)?;
    commit_all(&repo, "semantic symbol")?;
    let plan_path = temp.path().join("semantic-warn.json");
    fs::write(
        &plan_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "coordinate semantic overlap",
            "max_depth": 2,
            "max_child_assignments": 2,
            "semantic_coordination": "warn",
            "assignments": [
                {
                    "id": "child-a",
                    "phase": "execution",
                    "assigned_paths": ["README.md"],
                    "semantic_symbols": ["Shared"],
                    "worker_assignments": []
                },
                {
                    "id": "child-b",
                    "phase": "execution",
                    "assigned_paths": ["src/lib.rs"],
                    "semantic_symbols": ["Shared"],
                    "worker_assignments": []
                }
            ]
        }))?,
    )?;

    let error = run_failure_stderr(&[
        "plan",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert!(
        error.contains(
            "assignment 'child-a' and assignment 'child-b' overlap semantic symbol 'Shared' after normalization"
        ),
        "unexpected semantic conflict error: {error}"
    );
    Ok(())
}

#[test]
fn supervise_run_reports_sync_claim_conflict_owner_and_paths() -> Result<()> {
    support::require_containment!("supervise_run_reports_sync_claim_conflict_owner_and_paths");
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("claim-conflict.json");
    write_simple_plan(&plan_path, "child-claim-conflict")?;
    let claim = run_success_json(&[
        "sync",
        "claim",
        "stale-agent",
        "README.md",
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_eq!(claim["agent_id"], "stale-agent");

    let report = run_failure_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "claim-conflict",
        "--runtime",
        "fake",
        "--json",
    ])?;
    assert_eq!(report["success"], false);
    assert_eq!(
        report["gate_denials"][0]["reason"]["family"],
        "claim_conflict"
    );
    assert_eq!(
        report["gate_denials"][0]["context"]["paths"],
        serde_json::json!(["README.md"])
    );
    let claims = run_success_json(&["sync", "status", "--repo", path_str(&repo_path)?, "--json"])?;
    assert!(claims
        .as_array()
        .context("claims")?
        .iter()
        .any(|claim| claim["agent_id"] == "stale-agent"));
    Ok(())
}

#[test]
fn supervise_run_refuses_clean_stale_reused_child_worktree_before_execution() -> Result<()> {
    support::require_containment!(
        "supervise_run_refuses_clean_stale_reused_child_worktree_before_execution"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let plan_path = temp.path().join("stale-worktree.json");
    write_simple_plan(&plan_path, "child-clean")?;
    let child = run_success_json(&[
        "worktree",
        "create",
        "child-clean",
        "--repo",
        path_str(&repo_path)?,
        "--json",
    ])?;
    assert_eq!(child["name"], "child-clean");
    let child_path = PathBuf::from(
        child["path"]
            .as_str()
            .context("managed child worktree path")?,
    );
    assert_eq!(
        child_path,
        repo_path.join(".mars/worktrees/repo/child-clean")
    );
    assert!(child_path.is_dir());
    fs::write(repo_path.join("README.md"), "# advanced\n")?;
    let repo = Repository::open(&repo_path)?;
    commit_all(&repo, "advance primary")?;

    let report = run_failure_json(&[
        "run",
        path_str(&plan_path)?,
        "--repo",
        path_str(&repo_path)?,
        "--run-id",
        "clean-stale",
        "--runtime",
        "fake",
        "--json",
    ])?;
    assert!(serde_json::to_string(&report)?.contains("stale-base"));
    assert!(!repo_path
        .join(".mars/o2/runs/clean-stale/evidence/incoming/child-clean.json")
        .exists());
    Ok(())
}

#[test]
fn supervise_plan_enforces_depth_assignment_and_retry_bounds() -> Result<()> {
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let cases = [
        (
            "bad-depth",
            serde_json::json!({
                "version": 1,
                "task": "bad depth",
                "max_depth": 33,
                "max_child_assignments": 1,
                "assignments": [{"id": "child-a", "phase": "execution", "assigned_paths": ["README.md"]}]
            }),
            "max_depth",
        ),
        (
            "bad-budget",
            serde_json::json!({
                "version": 1,
                "task": "bad budget",
                "max_depth": 2,
                "max_child_assignments": 1,
                "assignments": [
                    {"id": "child-a", "phase": "execution", "assigned_paths": ["README.md"]},
                    {"id": "child-b", "phase": "execution", "assigned_paths": ["src/lib.rs"]}
                ]
            }),
            "max_child_assignments",
        ),
        (
            "bad-retries",
            serde_json::json!({
                "version": 1,
                "task": "bad retries",
                "max_depth": 2,
                "max_child_assignments": 1,
                "max_child_retries": 3,
                "assignments": [{"id": "child-a", "phase": "execution", "assigned_paths": ["README.md"]}]
            }),
            "max_child_retries",
        ),
    ];
    for (run_id, plan, expected) in cases {
        let plan_path = temp.path().join(format!("{run_id}.json"));
        fs::write(&plan_path, serde_json::to_vec_pretty(&plan)?)?;
        let output = Command::new(BIN)
            .args([
                "plan",
                path_str(&plan_path)?,
                "--repo",
                path_str(&repo_path)?,
                "--json",
            ])
            .output()?;
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(expected),
            "missing {expected} in {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn supervise_primary_git_snapshots_ignore_ambient_repository_redirects() -> Result<()> {
    support::require_containment!(
        "supervise_primary_git_snapshots_ignore_ambient_repository_redirects"
    );
    let temp = TempDir::new().context("tempdir")?;
    let repo_path = create_committed_repo(temp.path())?;
    let decoy_path = temp.path().join("decoy");
    Repository::init(&decoy_path)?;
    let plan_path = temp.path().join("ambient-git.json");
    write_simple_plan(&plan_path, "ambient-child")?;
    let trace = temp.path().join("git-trace.log");
    let trace2 = temp.path().join("git-trace2.json");
    let redirected = temp.path().join("git-stderr.log");
    let mut command = command_with_test_machine_global_binding(
        BIN,
        &[
            "run",
            path_str(&plan_path)?,
            "--repo",
            path_str(&repo_path)?,
            "--run-id",
            "ambient-git",
            "--runtime",
            "fake",
            "--json",
        ],
    );
    let output = command
        .env("GIT_DIR", decoy_path.join(".git"))
        .env("GIT_WORK_TREE", &decoy_path)
        .env("GIT_INDEX_FILE", temp.path().join("ambient-index"))
        .env("GIT_COMMON_DIR", decoy_path.join(".git"))
        .env("GIT_TRACE", &trace)
        .env("GIT_TRACE2_EVENT", &trace2)
        .env("GIT_REDIRECT_STDERR", &redirected)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_0", "unsafe-fsmonitor")
        .output()?;
    assert!(
        output.status.success(),
        "fake supervise run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!trace.exists());
    assert!(!trace2.exists());
    assert!(!redirected.exists());
    Ok(())
}

#[test]
fn security_document_describes_deterministic_fake_and_verified_codex_boundary() -> Result<()> {
    let security = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("SECURITY.md"))?;
    assert!(security.contains("Fake supervisor runtime is deterministic"));
    assert!(security.contains("does not execute `--codex-bin`"));
    assert!(security.contains("can never produce publishable acceptance"));
    assert!(security.contains("mars_external_codex"));
    assert!(security.contains("strict-offline `--version` diagnostic"));
    assert!(security.contains("sibling `trusted/` and `incoming/` roots"));
    assert!(security.contains("Version 1 and version 2 checkpoints are unauthenticated"));
    assert!(security.contains("legacy formats and are refused for resume"));
    assert!(security.contains("fixed known-hosts set is a later integration boundary")
        || security.contains("Destination allowlisting against a fixed known-hosts set is a later integration boundary"));
    Ok(())
}

// Expected scopes/fragments come from each authored fixture, not from planner output.
fn assert_coordinated_two_worker_plan(
    plan: &Value,
    expected_paths: [&str; 2],
    expected_fragments: [&[&str]; 2],
) -> Result<()> {
    let strings = |value: &Value, field: &str| -> Result<Vec<String>> {
        value[field]
            .as_array()
            .with_context(|| format!("{field} must be an array"))?
            .iter()
            .map(|entry| {
                entry
                    .as_str()
                    .map(str::to_string)
                    .with_context(|| format!("{field} entry must be a string"))
            })
            .collect()
    };
    let assignments = plan["assignments"].as_array().context("assignments")?;
    assert_eq!(
        assignments.len(),
        1,
        "only the Execution parent is a top-level assignment"
    );
    let parent = &assignments[0];
    let parent_id = parent["id"].as_str().context("parent id")?;
    assert!(!parent_id.is_empty());
    assert_eq!(parent["phase"], "execution");
    assert_eq!(parent["role"], "child_orchestrator");
    assert_eq!(parent["role_category"], "delegating_coordinator");
    assert!(parent.get("runtime").is_none());
    assert!(parent.get("selection_source").is_none());
    assert_eq!(parent["environment_requirements"], serde_json::json!([]));
    assert!(parent.get("licensed_breakage").is_none());
    assert_eq!(
        plan["max_depth"], 3,
        "nested terminal Workers fit below the depth-2 parent"
    );
    assert_eq!(
        plan["max_child_assignments"], 3,
        "capacity includes the parent and both nested Workers"
    );
    assert_eq!(
        plan["assignment_schedule"],
        serde_json::json!([{
            "assignment_id": parent_id, "depth": 2, "flattened_index": 0
        }]),
        "nested Workers must not also be flattened/scheduled as independent roots"
    );
    let workers = parent["worker_assignments"]
        .as_array()
        .context("nested Workers")?;
    assert_eq!(workers.len(), 2);
    let mut ids = BTreeSet::from([parent_id]);
    let mut paths = BTreeSet::new();
    let mut fragments = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    let mut modules = BTreeSet::new();
    let mut expected_union = expected_paths
        .iter()
        .map(|path| path.to_string())
        .collect::<Vec<_>>();
    expected_union.sort_unstable();
    assert_eq!(strings(parent, "assigned_paths")?, expected_union);
    for (path, expected_fragment_ids) in expected_paths.into_iter().zip(expected_fragments) {
        let matching = workers
            .iter()
            .filter(|worker| worker["assigned_paths"] == serde_json::json!([path]))
            .collect::<Vec<_>>();
        assert_eq!(
            matching.len(),
            1,
            "exactly one nested Worker must own {path}"
        );
        let worker = matching[0];
        let id = worker["id"].as_str().context("Worker id")?;
        assert!(!id.is_empty());
        assert!(ids.insert(id), "parent and Worker ids must be unique");
        assert_eq!(worker["role"], "worker");
        assert_eq!(worker["role_category"], "non_delegating_terminal_worker");
        assert!(worker.get("selection_source").is_none());
        assert!(
            worker.get("worker_assignments").is_none(),
            "terminal Worker schema has no delegation slot"
        );
        assert_eq!(worker["environment_requirements"], serde_json::json!([]));
        assert!(worker["task"]
            .as_str()
            .is_some_and(|task| !task.trim().is_empty()));
        assert_eq!(
            strings(worker, "spec_fragment_ids")?,
            expected_fragment_ids
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>()
        );
        for path in strings(worker, "assigned_paths")? {
            assert!(
                paths.insert(path),
                "nested Worker path ownership must be disjoint"
            );
        }
        for fragment in strings(worker, "spec_fragment_ids")? {
            assert!(
                fragments.insert(fragment),
                "each fragment must have exactly one Worker owner"
            );
        }
        for symbol in strings(worker, "semantic_symbols")? {
            assert!(
                symbols.insert(symbol),
                "nested Worker semantic ownership must be disjoint"
            );
        }
        for module in strings(worker, "semantic_modules")? {
            assert!(
                modules.insert(module),
                "nested Worker module ownership must be disjoint"
            );
        }
    }
    assert_eq!(
        strings(parent, "assigned_paths")?
            .into_iter()
            .collect::<BTreeSet<_>>(),
        paths
    );
    assert_eq!(
        strings(parent, "semantic_symbols")?,
        symbols.into_iter().collect::<Vec<_>>()
    );
    assert_eq!(
        strings(parent, "semantic_modules")?,
        modules.into_iter().collect::<Vec<_>>()
    );
    let expected_all = expected_fragments
        .into_iter()
        .flatten()
        .map(|id| id.to_string())
        .collect::<Vec<_>>();
    assert_eq!(strings(plan, "spec_fragment_ids")?, expected_all);
    assert_eq!(strings(parent, "spec_fragment_ids")?, expected_all);
    assert_eq!(fragments, expected_all.into_iter().collect::<BTreeSet<_>>());
    assert!(
        plan.get("coverage_gaps").is_none(),
        "a positive complete plan cannot hide uncovered fragments"
    );
    Ok(())
}

fn write_simple_plan(path: &Path, id: &str) -> Result<()> {
    fs::write(
        path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "simple deterministic plan",
            "assignments": [{
                "id": id,
                "phase": "execution",
                "assigned_paths": ["README.md"],
                "worker_assignments": []
            }]
        }))?,
    )?;
    Ok(())
}

#[cfg(unix)]
fn copy_cargo_built_cli(root: &Path) -> Result<std::path::PathBuf> {
    let mut source = fs::File::open(BIN).context("open Cargo-built mars executable")?;
    let source_metadata = source
        .metadata()
        .context("inspect Cargo-built mars executable")?;
    let private_bin = root.join("mars-private-bin");
    let mut destination = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&private_bin)
        .context("create private mars test executable")?;
    std::io::copy(&mut source, &mut destination).context("copy private mars test executable")?;
    destination
        .sync_all()
        .context("sync private mars test executable")?;
    fs::set_permissions(&private_bin, source_metadata.permissions())
        .context("preserve private mars test executable permissions")?;
    Ok(private_bin)
}

fn run_success_json(args: &[&str]) -> Result<Value> {
    let output = command_with_test_machine_global_binding(BIN, args)
        .output()
        .context("run mars")?;
    if !output.status.success() {
        anyhow::bail!(
            "mars command failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    serde_json::from_slice(&output.stdout).context("parse success JSON")
}

fn run_failure_stderr(args: &[&str]) -> Result<String> {
    let output = command_with_test_machine_global_binding(BIN, args)
        .output()
        .context("run mars")?;
    if output.status.success() {
        anyhow::bail!("mars command unexpectedly succeeded");
    }
    Ok(String::from_utf8_lossy(&output.stderr).into_owned())
}

fn run_failure_json(args: &[&str]) -> Result<Value> {
    let output = command_with_test_machine_global_binding(BIN, args)
        .output()
        .context("run mars")?;
    if output.status.success() {
        anyhow::bail!("mars command unexpectedly succeeded");
    }
    serde_json::from_slice(&output.stdout).with_context(|| {
        format!(
            "parse failed-run JSON: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn command_with_test_machine_global_binding(bin: impl AsRef<Path>, args: &[&str]) -> Command {
    let mut command = Command::new(bin.as_ref());
    command.args(args);
    if args.first() == Some(&"run") {
        let repo = args
            .windows(2)
            .find_map(|pair| (pair[0] == "--repo").then_some(Path::new(pair[1])))
            .expect("supervise run test command must name --repo");
        let config = write_test_machine_global_config(repo)
            .expect("write supervise CLI machine-global config");
        command
            .arg("--machine-global-config")
            .arg(config)
            .args(["--machine-global-runtime-root-id", "runtime"]);
    }
    command
}

#[cfg(target_os = "linux")]
fn write_test_machine_global_config(repo: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let fixture_root = repo.parent().context("test repository parent")?;
    let state_root = fixture_root.join("supervise-machine-global-state");
    fs::create_dir_all(&state_root)?;
    fs::set_permissions(&state_root, fs::Permissions::from_mode(0o700))?;
    let uid = fs::metadata("/proc/self")?.uid();
    let runtime_root = PathBuf::from(format!("/run/user/{uid}"));
    let config = fixture_root.join("supervise-machine-global.json");
    fs::write(
        &config,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "state_root": state_root,
            "roots": [{
                "id": "runtime",
                "path": runtime_root,
                "protected_paths": [],
                "quarantine_grace_seconds": 60
            }]
        }))?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    Ok(config)
}

#[cfg(not(target_os = "linux"))]
fn write_test_machine_global_config(repo: &Path) -> Result<PathBuf> {
    Ok(repo.join("unsupported-machine-global-config"))
}

fn create_committed_repo(root: &Path) -> Result<std::path::PathBuf> {
    create_committed_repo_with_bin(root, Path::new(BIN))
}

fn create_committed_repo_with_bin(root: &Path, bin: &Path) -> Result<std::path::PathBuf> {
    let repo_path = root.join("repo");
    let output = Command::new(bin)
        .args(["init", "--repo", path_str(&repo_path)?, "--json"])
        .output()?;
    if !output.status.success() {
        anyhow::bail!("init failed: {}", String::from_utf8_lossy(&output.stderr));
    }
    fs::create_dir_all(repo_path.join("src"))?;
    fs::write(repo_path.join(".gitignore"), ".mars/\n")?;
    fs::write(repo_path.join("README.md"), "# Smoke\n")?;
    fs::write(
        repo_path.join("src/lib.rs"),
        "pub fn ok() -> bool { true }\n",
    )?;
    let repo = Repository::open(&repo_path)?;
    commit_all(&repo, "initial")?;
    Ok(repo_path)
}

fn commit_all(repo: &Repository, message: &str) -> Result<Oid> {
    // Writable child fixtures need the same local author as their baseline commit.
    let mut local = git2::Config::open(&repo.commondir().join("config"))?;
    local.set_str("user.name", "mars test")?;
    local.set_str("user.email", "mars-test@example.invalid")?;
    let mut index = repo.index()?;
    index.add_all(["*"], git2::IndexAddOption::DEFAULT, None)?;
    index.write()?;
    let tree_id = index.write_tree()?;
    let tree = repo.find_tree(tree_id)?;
    let signature = Signature::now("mars test", "mars-test@example.invalid")?;
    let parent = repo.head().ok().and_then(|head| head.peel_to_commit().ok());
    let parents = parent.iter().collect::<Vec<_>>();
    repo.commit(
        Some("HEAD"),
        &signature,
        &signature,
        message,
        &tree,
        &parents,
    )
    .context("commit")
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .with_context(|| format!("path is not UTF-8: {}", path.display()))
}
