use std::{
    ffi::OsString,
    fs,
    sync::{Mutex, MutexGuard},
};

use git2::Signature;

use super::*;

static MERGE_LOCAL_GIT_TIMEOUT_ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn doctor_parses_default_arguments() {
    let cli = Cli::try_parse_from(["mars", "doctor"]).unwrap();
    let Command::Doctor(args) = cli.command else {
        panic!("expected doctor command");
    };
    assert_eq!(args.repo, PathBuf::from("."));
    assert!(!args.json);
}

#[test]
fn doctor_parses_repo_and_json() {
    let cli = Cli::try_parse_from(["mars", "doctor", "--repo", "X", "--json"]).unwrap();
    let Command::Doctor(args) = cli.command else {
        panic!("expected doctor command");
    };
    assert_eq!(args.repo, PathBuf::from("X"));
    assert!(args.json);
}

#[test]
fn doctor_rejects_unknown_flag() {
    assert!(Cli::try_parse_from(["mars", "doctor", "--unknown"]).is_err());
}

#[cfg(unix)]
#[test]
fn documented_grok_diagnostic_preserves_confinement_and_reports_observed_startup_stages() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let output = std::process::Command::new("python3")
        .arg(root.join("tests/fixtures/runtime_adapter/r38_diagnostic.py"))
        .arg(root.join("scripts/diagnose-grok-launch.sh"))
        .output()
        .expect("Python diagnostic regression harness");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn documented_mixed_script_checks_binary_compatibility_before_launch_and_preserves_status() {
    use std::os::unix::fs::PermissionsExt;

    let owner = tempfile::Builder::new()
        .prefix("mixed script regression ")
        .tempdir()
        .unwrap();
    let root = owner.path();
    for directory in ["bin", "base", "repo", "scripts", "examples/supervise"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    fs::write(root.join("base/machine-global.json"), "{}").unwrap();
    fs::write(
        root.join("scripts/run-mixed-codex-grok.sh"),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/run-mixed-codex-grok.sh"
        )),
    )
    .unwrap();
    let plan = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/examples/supervise/mixed-codex-grok-plan.json"
    ));
    fs::write(
        root.join("examples/supervise/mixed-codex-grok-plan.json"),
        plan,
    )
    .unwrap();
    // Generated ids may differ; compatibility must follow the bound contract.
    let mut generated: serde_json::Value = serde_json::from_str(plan).unwrap();
    let worker = &mut generated["assignments"][0];
    worker["id"] = serde_json::json!("generated-worker");
    worker["notes"] = serde_json::json!(worker["notes"]
        .as_str()
        .unwrap()
        .replace("readme-worker", "generated-worker"));
    generated["task_routing_assessment"]["declaration"]["assignments"][0]["id"] =
        serde_json::json!("generated-worker");
    fs::write(
        root.join("generated.json"),
        serde_json::to_vec(&generated).unwrap(),
    )
    .unwrap();
    // Captured R39v1b goal lowering is incompatible: two coordinators, one
    // nested worker, no typed verification contract or replayable assessment.
    // Finding that nested worker must not make the wrapper launch it.
    fs::write(
        root.join("paired-generated.json"),
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/mixed_plan/r39v1b-paired-generated-plan.json"
        )),
    )
    .unwrap();
    for (name, script) in [
        (
            "mars",
            r#"#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ['CALLS'], 'a') as calls:
    calls.write(json.dumps(args) + '\n')
mode = os.environ['MODE']
if args == ['--help']:
    print('Multi-Agent Runtime System\n\nUsage: mars <COMMAND>\n\nCommands:')
    print('  doctor          Report read-only host prerequisites')
    print('  machine-global  Manage machine-global claims')
    if mode == 'old-binary':
        print('  supervise       Run opt-in supervisor-of-orchestrators plans')
    else:
        print('  plan            Validate or generate an execution plan')
        if mode != 'missing-run':
            print('  run             Execute an instruction, plan, or goal')
    print('\nOptions:\n  -h, --help      Print help')
    if mode == 'missing-run':
        print('\n  run             An example outside the command list')
    sys.exit(8 if mode == 'failed-help' else 0)
def change_routing(plan, mismatch):
    policy = plan['resolved_routing_policy']
    assessment = plan['task_routing_assessment']
    if mismatch == 'policy':
        policy['sha256'] = assessment['policy_sha256'] = '0' * 64
    elif mismatch == 'policy-binding':
        assessment['policy_sha256'] = '0' * 64
    elif mismatch == 'source':
        policy['source'] = 'different-policy-source'
    elif mismatch == 'provenance':
        assessment['provenance'] = 'different-provenance'
    elif mismatch.startswith('feature-'):
        field = mismatch.removeprefix('feature-')
        assessment['features'][field] += 1
if args[:2] == ['machine-global', 'status']:
    sys.exit(9 if mode == 'bad-config' else 0)
if args == ['--version']:
    print('source_revision=fixture')
    sys.exit(0)
if mode == 'old-binary' and args[0] in ('plan', 'run'):
    sys.exit('unexpected legacy literal execution')
assert args[0] == 'plan', args
if args[1] == '--from-goal':
    if mode == 'bad-goal': sys.exit(10)
    plan = json.loads(pathlib.Path(os.environ['GENERATED']).read_text())
    if mode == 'old-plan-shape':
        plan.pop('task_routing_assessment')
        plan['assignments'][0]['notes'] = 'old paired goal lowering'
    if mode == 'bad-binding':
        plan['assignments'][0]['task'] = 'unbound task'
    if mode == 'captured-paired':
        plan = json.loads(pathlib.Path(os.environ['PAIRED_GENERATED']).read_text())
    if mode == 'override':
        worker = plan['assignments'][0]
        directive = json.loads(worker['notes'].removeprefix('mars-preclaim-v1:'))
        directive['operator_override'] = {'reason': 'must not bypass the contract'}
        worker['notes'] = 'mars-preclaim-v1:' + json.dumps(directive)
    if mode == 'extra-worker':
        plan['assignments'].append(plan['assignments'][0].copy())
    if mode.startswith('generated-'):
        change_routing(plan, mode.removeprefix('generated-'))
    print(json.dumps(plan))
else:
    if mode == 'bad-plan': sys.exit(11)
    plan = json.loads(pathlib.Path(args[1]).read_text())
    if mode == 'lossy-check': plan.pop('task_routing_assessment')
    if mode.startswith('checked-'):
        change_routing(plan, mode.removeprefix('checked-'))
    print(json.dumps(plan))
"#,
        ),
        (
            "systemd-run",
            r#"#!/usr/bin/env python3
import json, os, pathlib, sys
pathlib.Path(os.environ['LAUNCH']).write_text(json.dumps(sys.argv[1:]))
sys.exit(7)
"#,
        ),
    ] {
        let path = root.join("bin").join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = std::env::join_paths(
        std::iter::once(root.join("bin"))
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    for (mode, code, launches) in [
        ("compatible", 7, true),
        ("old-binary", 1, false),
        ("missing-run", 1, false),
        ("failed-help", 1, false),
        ("old-plan-shape", 1, false),
        ("bad-binding", 1, false),
        ("captured-paired", 1, false),
        ("override", 1, false),
        ("extra-worker", 1, false),
        ("lossy-check", 1, false),
        ("generated-policy", 1, false),
        ("generated-policy-binding", 1, false),
        ("generated-source", 1, false),
        ("generated-provenance", 1, false),
        ("generated-feature-risk", 1, false),
        ("generated-feature-complexity", 1, false),
        ("generated-feature-horizon", 1, false),
        ("generated-feature-context_tokens", 1, false),
        ("checked-policy", 1, false),
        ("checked-policy-binding", 1, false),
        ("checked-source", 1, false),
        ("checked-provenance", 1, false),
        ("checked-feature-risk", 1, false),
        ("checked-feature-complexity", 1, false),
        ("checked-feature-horizon", 1, false),
        ("checked-feature-context_tokens", 1, false),
        ("bad-config", 1, false),
        ("bad-plan", 11, false),
        ("bad-goal", 10, false),
    ] {
        let out = root.join(mode);
        let launch = out.join("launch.json");
        let calls = root.join(format!("{mode}-calls.jsonl"));
        let output = std::process::Command::new("bash")
            .arg(root.join("scripts/run-mixed-codex-grok.sh"))
            .env("PATH", &path)
            .env("MODE", mode)
            .env("CALLS", &calls)
            .env("GENERATED", root.join("generated.json"))
            .env("PAIRED_GENERATED", root.join("paired-generated.json"))
            .env("LAUNCH", &launch)
            .env("mars", root.join("bin/mars"))
            .env("repo", root.join("repo"))
            .env("base", root.join("base"))
            .env("run_id", "mixed-regression")
            .env("OUT", &out)
            .env("XDG_RUNTIME_DIR", root)
            .env("DBUS_SESSION_BUS_ADDRESS", "fixture")
            .env("MARS_GROK_BIN", "/fixture/grok")
            .env("codex_executable", "/fixture/codex")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(launch.exists(), launches, "{mode}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        if matches!(mode, "old-binary" | "missing-run" | "failed-help") {
            assert!(stderr.contains("Root --help must advertise"), "{stderr}");
            assert_eq!(
                fs::read_to_string(&calls).unwrap(),
                "[\"--help\"]\n",
                "{mode}"
            );
        }
        assert!(
            !stderr.contains("too many values to unpack"),
            "{mode}: {stderr}"
        );
        if mode == "captured-paired" || mode == "extra-worker" {
            assert!(
                stderr.contains("expected exactly one direct execution worker; got 2 assignments"),
                "{stderr}"
            );
        }
        if mode == "override" {
            assert!(
                stderr.contains("verification contract without overrides"),
                "{stderr}"
            );
        }
        if mode == "lossy-check" {
            assert!(stderr.contains("checked plan:"), "{stderr}");
        }
        if mode.starts_with("checked-") || mode.starts_with("generated-") {
            let label = if mode.starts_with("checked-") {
                "checked plan:"
            } else {
                "goal lowering:"
            };
            assert!(stderr.contains(label), "{mode}: {stderr}");
            assert!(stderr.contains("routing"), "{mode}: {stderr}");
        }
        if launches {
            let args: Vec<String> = serde_json::from_slice(&fs::read(&launch).unwrap()).unwrap();
            assert!(args.contains(&"--scope".to_string()));
            let executable = args.iter().position(|arg| arg == "--").unwrap() + 1;
            assert_eq!(args[executable], root.join("bin/mars").to_str().unwrap());
            assert_eq!(args[executable + 1], "run");
            assert_eq!(fs::read_to_string(&args[executable + 2]).unwrap(), plan);
            assert!(args.windows(2).any(|pair| pair == ["--runtime", "codex"]));
            assert!(args
                .windows(2)
                .any(|pair| pair == ["--runtime-bin", "/fixture/codex"]));
            assert!(args
                .windows(2)
                .any(|pair| pair == ["--additional-runtime-bin", "grok=/fixture/grok"]));
            assert!(args
                .windows(2)
                .any(|pair| pair == ["--run-id", "mixed-regression"]));
        }
    }
}

struct CamAuthoritySocketEnvironmentGuard {
    _inner: crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard,
}

impl CamAuthoritySocketEnvironmentGuard {
    fn install_unset() -> Self {
        Self {
            _inner:
                crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
                    None,
                ),
        }
    }
}

fn inbox_intake_args(argv: &[&str]) -> IntakeInboxArgs {
    let parsed = Cli::try_parse_from(argv).expect("inbox intake arguments should parse");
    let Command::Inbox(InboxCommand {
        command: InboxSubcommand::Intake(args),
    }) = parsed.command
    else {
        panic!("expected inbox intake command");
    };
    args
}

fn pr_intake_producer_report(success: bool) -> crate::pr_intake::PrIntakeProducerReport {
    crate::pr_intake::PrIntakeProducerReport {
        version: 1,
        repository: Some("github.com/acme/repo".to_string()),
        number: Some(17),
        delivery_id: Some("delivery".to_string()),
        logical_id: Some("logical".to_string()),
        effect_id: Some("effect".to_string()),
        disposition: if success {
            crate::pr_intake::PrIntakeProducerDisposition::Launched
        } else {
            crate::pr_intake::PrIntakeProducerDisposition::Refused
        },
        success,
        intake_report: None,
        refusal: (!success).then(|| {
            crate::pr_intake::PrIntakeProducerRefusalCause::CatalogUnavailable {
                detail: "catalog unavailable".to_string(),
            }
        }),
        grants_merge_permission: false,
        auto_merge_performed: false,
    }
}

#[test]
fn inbox_intake_parses_exact_operator_inputs_and_positive_u64_max() {
    let maximum = u64::MAX.to_string();
    let args = inbox_intake_args(&[
        "mars",
        "inbox",
        "intake",
        "--pr",
        &maximum,
        "--repo",
        "repo",
        "--codex-bin",
        "review-codex",
        "--json",
    ]);

    assert_eq!(args.pr, u64::MAX);
    assert_eq!(args.repo, PathBuf::from("repo"));
    assert_eq!(args.codex_bin, Some(PathBuf::from("review-codex")));
    assert!(args.json);

    let defaults = inbox_intake_args(&["mars", "inbox", "intake", "--pr", "1"]);
    assert_eq!(defaults.repo, PathBuf::from("."));
    assert_eq!(defaults.codex_bin, None);
    assert!(!defaults.json);
}

#[test]
fn inbox_intake_rejects_missing_or_non_positive_u64_values() {
    assert!(Cli::try_parse_from(["mars", "inbox", "intake"]).is_err());
    assert!(Cli::try_parse_from(["mars", "inbox", "intake", "--pr"]).is_err());
    for invalid in ["0", "-1", "not-a-number", "18446744073709551616"] {
        assert!(
            Cli::try_parse_from(["mars", "inbox", "intake", "--pr", invalid]).is_err(),
            "invalid PR number {invalid:?} must be rejected"
        );
    }
}

#[test]
fn inbox_intake_rejects_caller_controlled_trust_fields() {
    for flag in [
        "--github",
        "--permission",
        "--run-id",
        "--max-items",
        "--dry-run",
        "--envelope",
        "--model",
        "--actor",
        "--head",
        "--base",
        "--repository",
        "--provider",
        "--delivery-id",
        "--effect-id",
    ] {
        let argv = ["mars", "inbox", "intake", "--pr", "17", flag, "attacker"];
        assert!(
            Cli::try_parse_from(argv).is_err(),
            "trust-field injection {flag} must be rejected"
        );
    }
}

#[test]
fn inbox_intake_maps_only_fixed_production_options() {
    let args = inbox_intake_args(&[
        "mars",
        "inbox",
        "intake",
        "--pr",
        "17",
        "--repo",
        "repo",
        "--codex-bin",
        "review-codex",
    ]);
    let options = inbox_intake_options(&args).expect("fixed intake options");

    assert_eq!(options.repo, PathBuf::from("repo"));
    assert_eq!(options.run_id.as_str(), PR_INTAKE_PLACEHOLDER_RUN_ID);
    assert!(options.github);
    assert_eq!(
        options.permission_mode,
        Some(InboxPermissionMode::GithubFull)
    );
    assert!(!options.dry_run);
    assert_eq!(options.max_items, None);
    assert_eq!(options.codex_bin, Some(PathBuf::from("review-codex")));
    assert!(options.machine_global.is_none());
}

#[test]
fn inbox_intake_dispatch_seam_delivers_typed_report_before_failure() {
    let args = inbox_intake_args(&["mars", "inbox", "intake", "--pr", "17", "--json"]);
    let expected = pr_intake_producer_report(false);
    let produced = expected.clone();
    let mut observed_options = None;
    let mut delivered = None;

    let error = run_inbox_intake_controller(
        args,
        |options, number| {
            observed_options = Some((options, number));
            produced
        },
        |report, json| {
            delivered = Some((report.clone(), json));
            Ok(())
        },
    )
    .expect_err("unsuccessful producer report must return an error");

    let (options, number) = observed_options.expect("producer invocation");
    assert_eq!(number, 17);
    assert!(options.github);
    assert_eq!(
        options.permission_mode,
        Some(InboxPermissionMode::GithubFull)
    );
    assert_eq!(delivered, Some((expected, true)));
    assert_eq!(error.to_string(), "authenticated PR intake failed");
}

#[test]
fn inbox_intake_dispatch_seam_returns_success_after_typed_delivery() {
    let args = inbox_intake_args(&["mars", "inbox", "intake", "--pr", "17"]);
    let expected = pr_intake_producer_report(true);
    let first_json = serde_json::to_string_pretty(&expected).expect("serialize typed report");
    let second_json = serde_json::to_string_pretty(&expected).expect("repeat serialization");
    assert_eq!(first_json, second_json);
    assert_eq!(
        serde_json::from_str::<crate::pr_intake::PrIntakeProducerReport>(&first_json)
            .expect("round-trip typed report"),
        expected
    );
    let produced = expected.clone();
    let mut delivered = None;

    run_inbox_intake_controller(
        args,
        |_, _| produced,
        |report, json| {
            delivered = Some((report.clone(), json));
            Ok(())
        },
    )
    .expect("successful producer report");

    assert_eq!(delivered, Some((expected, false)));
}

struct MergeLocalGitTimeoutEnvironmentGuard {
    _lock: MutexGuard<'static, ()>,
    previous: Option<OsString>,
}

impl MergeLocalGitTimeoutEnvironmentGuard {
    fn install_unset() -> Self {
        let lock = MERGE_LOCAL_GIT_TIMEOUT_ENVIRONMENT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::env::var_os(merge::LOCAL_GIT_PROCESS_TIMEOUT_ENV);
        // SAFETY: this guard serializes every merge CLI parser test that can observe this
        // process-global variable and restores the exact prior value before releasing the lock.
        unsafe { std::env::remove_var(merge::LOCAL_GIT_PROCESS_TIMEOUT_ENV) };
        Self {
            _lock: lock,
            previous,
        }
    }

    fn set(&self, value: &str) {
        // SAFETY: the guard holds the environment lock for its entire lifetime.
        unsafe { std::env::set_var(merge::LOCAL_GIT_PROCESS_TIMEOUT_ENV, value) };
    }
}

impl Drop for MergeLocalGitTimeoutEnvironmentGuard {
    fn drop(&mut self) {
        // SAFETY: restoration occurs while the guard still holds the environment lock.
        unsafe {
            match &self.previous {
                Some(previous) => std::env::set_var(merge::LOCAL_GIT_PROCESS_TIMEOUT_ENV, previous),
                None => std::env::remove_var(merge::LOCAL_GIT_PROCESS_TIMEOUT_ENV),
            }
        }
    }
}

#[test]
fn artifact_prune_parses_family_age_size_and_unfinalized_grace() {
    let parsed = Cli::try_parse_from([
        "mars",
        "artifacts",
        "prune",
        "--family",
        "program",
        "--repo",
        "repo",
        "--keep",
        "3",
        "--max-age-seconds",
        "86400",
        "--max-total-bytes",
        "1048576",
        "--unfinalized-grace-seconds",
        "3600",
        "--reclaim-unverifiable",
        "--acknowledge-external-writers-stopped",
        "--dry-run",
        "--json",
    ])
    .expect("artifact retention flags should parse");
    let Command::Artifacts(RepositoryArtifactsCommand {
        command: RepositoryArtifactsSubcommand::Prune(args),
    }) = parsed.command
    else {
        panic!("expected repository artifact prune command");
    };
    assert_eq!(args.family, Some(ArtifactRetentionFamilyArg::Program));
    assert_eq!(args.policy.repo, PathBuf::from("repo"));
    assert_eq!(args.policy.keep, 3);
    assert_eq!(args.policy.max_age_seconds, Some(86_400));
    assert_eq!(args.policy.max_total_bytes, Some(1_048_576));
    assert_eq!(args.policy.unfinalized_grace_seconds, 3_600);
    assert!(args.policy.reclaim_unverifiable);
    assert!(args.policy.acknowledge_external_writers_stopped);
    assert!(args.policy.dry_run);
    assert!(args.policy.json);

    for family in [
        "autopilot",
        "consult",
        "inbox",
        "supervise",
        "o2-autopilot",
        "inbox-workspace",
        "program",
    ] {
        Cli::try_parse_from(["mars", "artifacts", "prune", "--family", family])
            .unwrap_or_else(|error| panic!("retention family {family} must parse: {error}"));
    }
}

#[test]
fn artifact_prune_parses_without_a_family_override() {
    let parsed = Cli::try_parse_from(["mars", "artifacts", "prune"])
        .expect("artifact prune should accept its default family");
    let Command::Artifacts(RepositoryArtifactsCommand {
        command: RepositoryArtifactsSubcommand::Prune(args),
    }) = parsed.command
    else {
        panic!("expected artifact prune command");
    };
    assert!(args.family.is_none());
}

#[test]
fn worktree_sweep_defaults_to_dry_run_and_requires_workspace() {
    let parsed =
        Cli::try_parse_from(["mars", "worktree", "sweep", "--workspace", "/srv/workspace"])
            .expect("workspace sweep should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Sweep(args),
    }) = parsed.command
    else {
        panic!("expected worktree sweep command");
    };
    assert_eq!(args.workspace, PathBuf::from("/srv/workspace"));
    assert!(!args.apply, "workspace sweep must default to dry-run");
    assert!(!args.keep_targets);
    assert!(!args.targets_only);
    assert_eq!(args.max_age_seconds, None);
    assert_eq!(args.max_count, None);
    assert_eq!(args.max_total_bytes, None);
    assert!(!args.json);

    let error = Cli::try_parse_from(["mars", "worktree", "sweep"])
        .expect_err("workspace sweep must require --workspace");
    assert!(error.to_string().contains("--workspace"));
}

#[test]
fn worktree_sweep_zero_root_formatter_emits_prominent_warning() {
    let warning = worktree_sweep_discovery_warning(WorktreeSweepDiscoveryStatus::NoRootsDiscovered)
        .expect("zero-root sweep warning");
    assert!(warning.starts_with("WARNING:"));
    assert!(warning.contains("not a clean-sweep result"));
    assert_eq!(
        worktree_sweep_discovery_warning(WorktreeSweepDiscoveryStatus::RootsDiscovered),
        None
    );
}

#[test]
fn worktree_sweep_parses_apply_retention_target_and_json_flags() {
    let parsed = Cli::try_parse_from([
        "mars",
        "worktree",
        "sweep",
        "--workspace",
        "workspace",
        "--apply",
        "--max-age-seconds",
        "86400",
        "--max-count",
        "12",
        "--max-total-bytes",
        "10737418240",
        "--keep-targets",
        "--allow-untracked-path",
        "TASK.md",
        "--allow-untracked-path",
        "notes/output.txt",
        "--json",
    ])
    .expect("fully configured workspace sweep should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Sweep(args),
    }) = parsed.command
    else {
        panic!("expected worktree sweep command");
    };
    assert_eq!(args.workspace, PathBuf::from("workspace"));
    assert!(args.apply);
    assert_eq!(args.max_age_seconds, Some(86_400));
    assert_eq!(args.max_count, Some(12));
    assert_eq!(args.max_total_bytes, Some(10_737_418_240));
    assert!(args.keep_targets);
    assert!(!args.targets_only);
    assert_eq!(
        args.allow_untracked_paths,
        vec![PathBuf::from("TASK.md"), PathBuf::from("notes/output.txt")]
    );
    assert!(args.json);
}

#[test]
fn worktree_lifecycle_defaults_all_automation_off_and_dry_run() {
    let parsed = Cli::try_parse_from(["mars", "worktree", "lifecycle"])
        .expect("default lifecycle pass should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Lifecycle(args),
    }) = parsed.command
    else {
        panic!("expected worktree lifecycle command");
    };
    assert_eq!(args.repo, PathBuf::from("."));
    assert!(!args.apply, "lifecycle must default to dry-run");
    assert!(!args.auto_reap_merged);
    assert_eq!(args.trunk_ref, None);
    assert_eq!(args.retry_successor, None);
    assert!(!args.startup_reconciliation);
    assert!(!args.destructive_reconciliation);
    assert!(!args.o2_launch_retention);
    assert_eq!(args.worktree_root, None);
    assert_eq!(args.max_age_seconds, None);
    assert_eq!(args.max_count, None);
    assert_eq!(args.max_total_bytes, None);
    assert!(!args.keep_targets);
    assert!(args.allow_untracked_paths.is_empty());
    assert_eq!(args.artifact_keep, None);
    assert_eq!(args.artifact_max_age_seconds, None);
    assert_eq!(args.artifact_max_total_bytes, None);
    assert_eq!(args.artifact_unfinalized_grace_seconds, None);
    assert!(!args.reclaim_unverifiable);
    assert!(!args.acknowledge_external_writers_stopped);
    assert_eq!(args.machine_global_config, None);
    assert_eq!(args.machine_global_worktree_root_id, None);
    assert_eq!(args.machine_global_correlation, None);
    assert!(!args.json);
}

#[test]
fn worktree_create_retry_supersession_is_explicit_and_apply_is_separate() {
    let parsed = Cli::try_parse_from(["mars", "worktree", "create", "task-r2"])
        .expect("ordinary create should parse unchanged");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Create(args),
    }) = parsed.command
    else {
        panic!("expected worktree create command");
    };
    assert!(!args.supersede_retry_predecessor);
    assert!(!args.apply_retry_supersession);
    assert!(!args.o2_launch_retention_defaults);

    assert!(Cli::try_parse_from([
        "mars",
        "worktree",
        "create",
        "task-r2",
        "--apply-retry-supersession",
    ])
    .is_err());
    let parsed = Cli::try_parse_from([
        "mars",
        "worktree",
        "create",
        "task-r2",
        "--supersede-retry-predecessor",
        "--apply-retry-supersession",
        "--o2-launch-retention-defaults",
    ])
    .expect("explicit retry supersession should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Create(args),
    }) = parsed.command
    else {
        panic!("expected worktree create command");
    };
    assert!(args.supersede_retry_predecessor);
    assert!(args.apply_retry_supersession);
    assert!(args.o2_launch_retention_defaults);
}

#[test]
fn worktree_lifecycle_parses_explicit_automation_and_safety_inputs() {
    let parsed = Cli::try_parse_from([
        "mars",
        "worktree",
        "lifecycle",
        "--repo",
        "repo",
        "--apply",
        "--auto-reap-merged",
        "--trunk-ref",
        "refs/heads/main",
        "--retry-successor",
        "agent-task-r2",
        "--startup-reconciliation",
        "--destructive-reconciliation",
        "--o2-launch-retention",
        "--worktree-root",
        "lanes",
        "--max-age-seconds",
        "86400",
        "--max-count",
        "8",
        "--max-total-bytes",
        "1073741824",
        "--keep-targets",
        "--allow-untracked-path",
        "TASK.md",
        "--artifact-keep",
        "6",
        "--artifact-max-age-seconds",
        "172800",
        "--artifact-max-total-bytes",
        "536870912",
        "--artifact-unfinalized-grace-seconds",
        "604800",
        "--reclaim-unverifiable",
        "--acknowledge-external-writers-stopped",
        "--machine-global-config",
        "machine-global.json",
        "--machine-global-worktree-root-id",
        "worktrees",
        "--machine-global-correlation",
        "startup-65",
        "--json",
    ])
    .expect("explicit lifecycle automation should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Lifecycle(args),
    }) = parsed.command
    else {
        panic!("expected worktree lifecycle command");
    };
    assert_eq!(args.repo, PathBuf::from("repo"));
    assert!(args.apply);
    assert!(args.auto_reap_merged);
    assert_eq!(args.trunk_ref.as_deref(), Some("refs/heads/main"));
    assert_eq!(args.retry_successor.as_deref(), Some("agent-task-r2"));
    assert!(args.startup_reconciliation);
    assert!(args.destructive_reconciliation);
    assert!(args.o2_launch_retention);
    assert_eq!(args.worktree_root, Some(PathBuf::from("lanes")));
    assert_eq!(args.max_age_seconds, Some(86_400));
    assert_eq!(args.max_count, Some(8));
    assert_eq!(args.max_total_bytes, Some(1_073_741_824));
    assert!(args.keep_targets);
    assert_eq!(args.allow_untracked_paths, vec![PathBuf::from("TASK.md")]);
    assert_eq!(args.artifact_keep, Some(6));
    assert_eq!(args.artifact_max_age_seconds, Some(172_800));
    assert_eq!(args.artifact_max_total_bytes, Some(536_870_912));
    assert_eq!(args.artifact_unfinalized_grace_seconds, Some(604_800));
    assert!(args.reclaim_unverifiable);
    assert!(args.acknowledge_external_writers_stopped);
    assert_eq!(
        args.machine_global_config,
        Some(PathBuf::from("machine-global.json"))
    );
    assert_eq!(
        args.machine_global_worktree_root_id.as_deref(),
        Some("worktrees")
    );
    assert_eq!(
        args.machine_global_correlation.as_deref(),
        Some("startup-65")
    );
    assert!(args.json);
}

#[test]
fn worktree_lifecycle_rejects_unscoped_destructive_and_artifact_flags() {
    for args in [
        vec![
            "mars",
            "worktree",
            "lifecycle",
            "--destructive-reconciliation",
        ],
        vec![
            "mars",
            "worktree",
            "lifecycle",
            "--startup-reconciliation",
            "--destructive-reconciliation",
        ],
        vec!["mars", "worktree", "lifecycle", "--artifact-keep", "3"],
        vec!["mars", "worktree", "lifecycle", "--reclaim-unverifiable"],
        vec![
            "mars",
            "worktree",
            "lifecycle",
            "--acknowledge-external-writers-stopped",
        ],
    ] {
        assert!(
            Cli::try_parse_from(args).is_err(),
            "dependent safety flag must fail closed"
        );
    }
}

#[test]
fn existing_worktree_gc_keeps_apply_by_default_contract() {
    let parsed = Cli::try_parse_from(["mars", "worktree", "gc", "--repo", "repo"])
        .expect("existing worktree gc command should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Gc(args),
    }) = parsed.command
    else {
        panic!("expected worktree gc command");
    };
    assert_eq!(args.repo, PathBuf::from("repo"));
    assert!(!args.dry_run, "worktree gc must remain apply-by-default");
    assert!(!args.targets_only);
    assert_eq!(args.max_total_bytes, None);
    assert!(args.allow_untracked_paths.is_empty());
}

#[test]
fn worktree_gc_parses_apparent_byte_retention() {
    let parsed = Cli::try_parse_from(["mars", "worktree", "gc", "--max-total-bytes", "2147483648"])
        .expect("size retention should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Gc(args),
    }) = parsed.command
    else {
        panic!("expected worktree gc command");
    };
    assert_eq!(args.max_total_bytes, Some(2_147_483_648));
}

#[test]
fn worktree_gc_parses_repeatable_exact_untracked_allowlist() {
    let parsed = Cli::try_parse_from([
        "mars",
        "worktree",
        "gc",
        "--allow-untracked-path",
        "TASK.md",
        "--allow-untracked-path",
        "worker/output.json",
    ])
    .expect("repeatable untracked allowlist should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Gc(args),
    }) = parsed.command
    else {
        panic!("expected worktree gc command");
    };
    assert_eq!(
        args.allow_untracked_paths,
        vec![
            PathBuf::from("TASK.md"),
            PathBuf::from("worker/output.json")
        ]
    );
}

#[test]
fn worktree_gc_and_sweep_parse_targets_only_mode() {
    let gc = Cli::try_parse_from(["mars", "worktree", "gc", "--targets-only"])
        .expect("target-only GC should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Gc(gc),
    }) = gc.command
    else {
        panic!("expected worktree gc command");
    };
    assert!(gc.targets_only);

    let sweep = Cli::try_parse_from([
        "mars",
        "worktree",
        "sweep",
        "--workspace",
        "workspace",
        "--targets-only",
    ])
    .expect("target-only sweep should parse");
    let Command::Worktree(WorktreeCommand {
        command: WorktreeSubcommand::Sweep(sweep),
    }) = sweep.command
    else {
        panic!("expected worktree sweep command");
    };
    assert!(sweep.targets_only);
    assert!(!sweep.apply);
}

#[test]
fn worktree_sweep_dry_run_target_summary_counts_would_remove_entries() {
    let dry_run = WorktreeGcReport {
        dry_run: true,
        remove_targets: true,
        targets_only: false,
        max_age_seconds: None,
        max_count: Some(1),
        max_total_bytes: None,
        allowed_untracked_paths: Vec::new(),
        considered_count: 1,
        removed_count: 0,
        protected_count: 0,
        retained_count: 1,
        target_removed_count: 0,
        orphan_removed_count: 0,
        apparent_considered_bytes: 0,
        estimated_reclaimable_bytes: 0,
        estimated_reclaimed_bytes: 0,
        entries: vec![crate::worktree::WorktreeGcEntry {
            name: "retained-lane".to_string(),
            branch: Some("mars/retained-lane".to_string()),
            path: PathBuf::from("/workspace/.mars/worktrees/repo/retained-lane"),
            status: WorktreeGcStatus::Retained,
            reason: WorktreeGcReason::TargetWouldRemove,
            target_path: Some(PathBuf::from(
                "/workspace/.mars/worktrees/repo/retained-lane/target",
            )),
            target_liveness: None,
            apparent_worktree_bytes: None,
            apparent_target_bytes: None,
            untracked_paths: Vec::new(),
            gate_denial: None,
            retention_operation_id: None,
        }],
    };
    assert_eq!(worktree_gc_target_action_count(&dry_run), 1);

    let mut applied = dry_run.clone();
    applied.dry_run = false;
    applied.target_removed_count = 2;
    assert_eq!(worktree_gc_target_action_count(&applied), 2);
}

#[test]
fn worktree_target_liveness_evidence_has_actionable_human_rendering() {
    let evidence = WorktreeTargetLivenessEvidence {
        pid: Some(1234),
        source: WorktreeTargetLivenessSource::DefaultCargoTarget,
        cause: WorktreeTargetLivenessCause::CargoLikeProcessInLane,
    };
    assert_eq!(
        worktree_target_liveness_suffix(Some(&evidence)),
        " target-liveness-pid=1234 target-liveness-source=default-cargo-target \
             target-liveness-cause=cargo-like-process-in-lane"
    );
    assert_eq!(worktree_target_liveness_suffix(None), "");
}

#[test]
fn supervise_development_codex_network_requires_an_explicit_flag() {
    for enabled in [false, true] {
        let mut argv = vec![
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--machine-global-config",
            "/tmp/mars-machine-global.json",
            "--machine-global-runtime-root-id",
            "runtime",
        ];
        if enabled {
            argv.push("--development-codex-network");
        }
        let parsed = Cli::try_parse_from(argv).expect("development network flag parses");
        let supervise = expect_supervise_command(parsed.command);
        let SuperviseSubcommand::Run(args) = supervise.command else {
            panic!("expected supervise run command");
        };
        assert_eq!(args.development_codex_network, enabled);
    }
}

#[test]
fn supervise_run_requires_complete_machine_global_binding() {
    let complete = Cli::try_parse_from([
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ])
    .expect("complete supervise machine-global binding should parse");
    let supervise = expect_supervise_command(complete.command);
    let SuperviseSubcommand::Run(complete) = supervise.command else {
        panic!("expected supervise run command");
    };
    assert_eq!(
        complete.machine_global_config,
        Some(PathBuf::from("/tmp/mars-machine-global.json"))
    );
    assert_eq!(
        complete.machine_global_runtime_root_id.as_deref(),
        Some("runtime")
    );

    for incomplete in [
        vec!["mars", "supervise", "run", "plan.json"],
        vec![
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--machine-global-config",
            "/tmp/mars-machine-global.json",
        ],
        vec![
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--machine-global-runtime-root-id",
            "runtime",
        ],
    ] {
        let error = Cli::try_parse_from(incomplete)
            .expect_err("missing or partial supervise binding must fail closed");
        let rendered = error.to_string();
        assert!(
            rendered.contains("--machine-global-config")
                || rendered.contains("--machine-global-runtime-root-id"),
            "binding refusal must name the missing obligation: {rendered}"
        );
    }
}

#[test]
fn merge_arbitration_is_an_explicit_typed_opt_in() {
    let agent_primary = Cli::try_parse_from([
        "mars",
        "merge",
        "arbitrate",
        "agent-a",
        "primary",
        "--arbiter-id",
        "neutral-review",
        "--run-id",
        "collision-1",
        "--first-claim",
        "src/lib.rs",
        "--validation-command",
        "cargo test",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
        "--approve",
    ])
    .expect("agent-primary arbitration should parse");
    let Command::Merge(MergeCommand {
        command: MergeSubcommand::Arbitrate(agent_primary),
    }) = agent_primary.command
    else {
        panic!("expected merge arbitrate command");
    };
    assert_eq!(agent_primary.first_side, "agent-a");
    assert_eq!(agent_primary.second_side, "primary");
    assert_eq!(agent_primary.first_claim, vec![PathBuf::from("src/lib.rs")]);
    assert!(agent_primary.second_claim.is_empty());
    assert_eq!(agent_primary.arbiter_id, "neutral-review");
    assert_eq!(agent_primary.validation_command, vec!["cargo test"]);
    assert_eq!(
        agent_primary.machine_global_runtime_root_id,
        "runtime".to_string()
    );
    assert!(agent_primary.approve);
    assert!(agent_primary.decision_ref.is_empty());
    assert_eq!(agent_primary.source_run_id, None);

    let with_refs = Cli::try_parse_from([
        "mars",
        "merge",
        "arbitrate",
        "agent-a",
        "primary",
        "--arbiter-id",
        "neutral-review",
        "--run-id",
        "collision-refs",
        "--first-claim",
        "src/lib.rs",
        "--validation-command",
        "cargo test",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
        "--decision-ref",
        "api.transport",
        "--decision-ref",
        "api.transport=Use HTTP",
        "--source-run-id",
        "source-supervise",
    ])
    .expect("repeatable --decision-ref should parse");
    let Command::Merge(MergeCommand {
        command: MergeSubcommand::Arbitrate(with_refs),
    }) = with_refs.command
    else {
        panic!("expected merge arbitrate command");
    };
    assert_eq!(with_refs.decision_ref.len(), 2);
    assert_eq!(with_refs.source_run_id.as_deref(), Some("source-supervise"));
    assert_eq!(with_refs.decision_ref[0].question_key(), "api.transport");
    assert_eq!(with_refs.decision_ref[0].expected_resolution(), None);
    assert_eq!(with_refs.decision_ref[1].question_key(), "api.transport");
    assert_eq!(
        with_refs.decision_ref[1].expected_resolution(),
        Some("Use HTTP")
    );

    let invalid_ref = Cli::try_parse_from([
        "mars",
        "merge",
        "arbitrate",
        "agent-a",
        "primary",
        "--arbiter-id",
        "neutral-review",
        "--run-id",
        "collision-invalid-ref",
        "--first-claim",
        "src",
        "--validation-command",
        "cargo check",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
        "--decision-ref",
        "api transport",
    ])
    .expect_err("invalid decision_ref keys must fail closed at parse");
    assert!(
        invalid_ref.to_string().contains("question")
            || invalid_ref.to_string().contains("Invalid")
            || invalid_ref.to_string().contains("invalid"),
        "invalid --decision-ref refusal must name the citation defect: {invalid_ref}"
    );

    let agent_agent = Cli::try_parse_from([
        "mars",
        "merge",
        "arbitrate",
        "agent-a",
        "agent-b",
        "--arbiter-id",
        "neutral-review",
        "--run-id",
        "collision-2",
        "--first-claim",
        "src",
        "--second-claim",
        "src/lib.rs",
        "--validation-command",
        "cargo check",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ])
    .expect("agent-agent arbitration should parse");
    let Command::Merge(MergeCommand {
        command: MergeSubcommand::Arbitrate(agent_agent),
    }) = agent_agent.command
    else {
        panic!("expected merge arbitrate command");
    };
    assert_eq!(agent_agent.first_side, "agent-a");
    assert_eq!(agent_agent.second_side, "agent-b");
    assert_eq!(agent_agent.second_claim, vec![PathBuf::from("src/lib.rs")]);
    assert!(!agent_agent.approve);

    let missing_config = Cli::try_parse_from([
        "mars",
        "merge",
        "arbitrate",
        "agent-a",
        "primary",
        "--arbiter-id",
        "neutral-review",
        "--run-id",
        "collision-missing-config",
        "--first-claim",
        "src",
        "--validation-command",
        "cargo check",
        "--machine-global-runtime-root-id",
        "runtime",
    ])
    .expect_err("merge arbitration must declare a machine-global config");
    assert!(
        missing_config
            .to_string()
            .contains("--machine-global-config"),
        "missing-config refusal must identify the launch obligation"
    );

    let missing_root_id = Cli::try_parse_from([
        "mars",
        "merge",
        "arbitrate",
        "agent-a",
        "primary",
        "--arbiter-id",
        "neutral-review",
        "--run-id",
        "collision-missing-root",
        "--first-claim",
        "src",
        "--validation-command",
        "cargo check",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
    ])
    .expect_err("merge arbitration must declare a machine-global runtime root id");
    assert!(
        missing_root_id
            .to_string()
            .contains("--machine-global-runtime-root-id"),
        "missing-root refusal must identify the launch obligation"
    );

    assert!(Cli::try_parse_from(["mars", "merge", "arbitrate"]).is_err());
    assert!(Cli::try_parse_from([
        "mars",
        "merge",
        "arbitrate",
        "agent-a",
        "primary",
        "--arbiter-id",
        "neutral-review",
        "--run-id",
        "collision-3",
    ])
    .is_err());
}

#[test]
fn existing_merge_preview_and_apply_parsing_remains_separate_from_arbitration() {
    let _environment = MergeLocalGitTimeoutEnvironmentGuard::install_unset();
    let preview = Cli::try_parse_from([
        "mars",
        "merge",
        "preview",
        "agent-a",
        "--claim",
        "src/lib.rs",
        "--require-validation",
        "--json",
    ])
    .expect("existing preview command should still parse");
    assert!(matches!(
        preview.command,
        Command::Merge(MergeCommand {
            command: MergeSubcommand::Preview(_)
        })
    ));

    let apply = Cli::try_parse_from([
        "mars",
        "merge",
        "apply",
        "agent-a",
        "--claim",
        "src/lib.rs",
        "--validation-command",
        "cargo test",
        "--json",
    ])
    .expect("existing apply command should still parse");
    assert!(matches!(
        apply.command,
        Command::Merge(MergeCommand {
            command: MergeSubcommand::Apply(_)
        })
    ));
}

fn parse_merge_local_git_timeout(
    subcommand: &str,
    trailing_args: &[&str],
) -> std::result::Result<u64, clap::Error> {
    let mut args = vec!["mars", "merge", subcommand, "agent-a"];
    args.extend_from_slice(trailing_args);
    let parsed = Cli::try_parse_from(args)?;
    match parsed.command {
        Command::Merge(MergeCommand {
            command: MergeSubcommand::Preview(args),
        }) => Ok(args.local_git.local_git_timeout_seconds),
        Command::Merge(MergeCommand {
            command: MergeSubcommand::Apply(args),
        }) => Ok(args.local_git.local_git_timeout_seconds),
        _ => panic!("expected merge preview or apply command"),
    }
}

#[test]
fn merge_local_git_timeout_flag_and_clap_env_wire_preview_and_apply_with_typed_bounds() {
    let environment = MergeLocalGitTimeoutEnvironmentGuard::install_unset();
    assert_eq!(
        MergeLocalGitTimeoutArgs::default().local_git_timeout_seconds,
        120
    );
    let command = Cli::command();
    let merge = command.find_subcommand("merge").expect("merge subcommand");
    for subcommand in ["preview", "apply"] {
        let timeout = merge
            .find_subcommand(subcommand)
            .expect("merge timeout subcommand")
            .get_arguments()
            .find(|argument| argument.get_id().as_str() == "local_git_timeout_seconds")
            .expect("merge local Git timeout argument");
        assert_eq!(
            timeout.get_env(),
            Some(std::ffi::OsStr::new("MARS_MERGE_LOCAL_GIT_TIMEOUT_SECONDS"))
        );
    }

    let preview = Cli::try_parse_from([
        "mars",
        "merge",
        "preview",
        "agent-a",
        "--local-git-timeout-seconds",
        "900",
    ])
    .expect("merge preview local Git timeout should parse");
    let Command::Merge(MergeCommand {
        command: MergeSubcommand::Preview(preview),
    }) = preview.command
    else {
        panic!("expected merge preview command");
    };
    assert_eq!(preview.local_git.local_git_timeout_seconds, 900);

    let apply = Cli::try_parse_from([
        "mars",
        "merge",
        "apply",
        "agent-a",
        "--local-git-timeout-seconds",
        "900",
    ])
    .expect("merge apply local Git timeout should parse");
    let Command::Merge(MergeCommand {
        command: MergeSubcommand::Apply(apply),
    }) = apply.command
    else {
        panic!("expected merge apply command");
    };
    assert_eq!(apply.local_git.local_git_timeout_seconds, 900);

    for subcommand in ["preview", "apply"] {
        for (invalid, expected) in [
            ("0", "between 1 and 86400 seconds"),
            ("86401", "between 1 and 86400 seconds"),
            ("not-a-number", "integer number of seconds"),
        ] {
            let error = Cli::try_parse_from([
                "mars",
                "merge",
                subcommand,
                "agent-a",
                "--local-git-timeout-seconds",
                invalid,
            ])
            .expect_err("invalid local Git timeout must be rejected");
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(error.to_string().contains(expected));
        }
    }

    environment.set("37");
    for subcommand in ["preview", "apply"] {
        assert_eq!(
            parse_merge_local_git_timeout(subcommand, &[])
                .expect("environment local Git timeout should parse"),
            37
        );
    }

    environment.set("not-a-number");
    for subcommand in ["preview", "apply"] {
        assert_eq!(
            parse_merge_local_git_timeout(subcommand, &["--local-git-timeout-seconds", "901"],)
                .expect("CLI local Git timeout should override the environment"),
            901
        );
    }

    for subcommand in ["preview", "apply"] {
        for (invalid, expected) in [
            ("0", "between 1 and 86400 seconds"),
            ("86401", "between 1 and 86400 seconds"),
            ("not-a-number", "integer number of seconds"),
        ] {
            environment.set(invalid);
            let error = parse_merge_local_git_timeout(subcommand, &[])
                .expect_err("invalid environment local Git timeout must be rejected");
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(error.to_string().contains(expected));
        }
    }
}

#[test]
fn merge_auto_reap_is_default_off_and_apply_requires_classification() {
    let _environment = MergeLocalGitTimeoutEnvironmentGuard::install_unset();
    let parsed = Cli::try_parse_from(["mars", "merge", "apply", "agent-a"])
        .expect("default merge apply should parse");
    let Command::Merge(MergeCommand {
        command: MergeSubcommand::Apply(args),
    }) = parsed.command
    else {
        panic!("expected merge apply command");
    };
    assert!(!args.auto_reap_merged);
    assert!(!args.apply_auto_reap);
    assert_eq!(args.trunk_ref, None);

    assert!(
        Cli::try_parse_from(["mars", "merge", "apply", "agent-a", "--apply-auto-reap",]).is_err()
    );

    let parsed = Cli::try_parse_from([
        "mars",
        "merge",
        "apply",
        "agent-a",
        "--auto-reap-merged",
        "--trunk-ref",
        "refs/heads/main",
        "--apply-auto-reap",
    ])
    .expect("explicit merge lifecycle apply should parse");
    let Command::Merge(MergeCommand {
        command: MergeSubcommand::Apply(args),
    }) = parsed.command
    else {
        panic!("expected merge apply command");
    };
    assert!(args.auto_reap_merged);
    assert!(args.apply_auto_reap);
    assert_eq!(args.trunk_ref.as_deref(), Some("refs/heads/main"));
}

#[test]
fn merge_apply_json_delivers_unclaimed_edits_denial_to_integration_controller() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let repo_path = temp.path().join("repo");
    WorktreeManager::init_repository(&repo_path, "main").expect("init repository");
    fs::create_dir_all(repo_path.join("src")).expect("create src");
    fs::write(repo_path.join("README.md"), "# Smoke\n").expect("write README");
    fs::write(
        repo_path.join("src/lib.rs"),
        "pub fn ok() -> bool { true }\n",
    )
    .expect("write lib");
    let repo = crate::git_repository::open(&repo_path).expect("open repository");
    let mut index = repo.index().expect("open index");
    index
        .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
        .expect("stage fixture");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let signature = Signature::now("mars test", "mars-test@example.invalid").expect("signature");
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .expect("commit fixture");
    drop(tree);
    drop(repo);

    let worktree = WorktreeManager::new(&repo_path)
        .create_for_test(WorktreeCreateOptions {
            agent_id: "agent-a".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create test worktree");
    fs::write(
        worktree.path.join("README.md"),
        "# Smoke\n\nclaimed change\n",
    )
    .expect("edit claimed path");
    fs::write(
        worktree.path.join("src/lib.rs"),
        "pub fn ok() -> bool { false }\n",
    )
    .expect("edit unclaimed path");

    let reviewed_watermark = write_reviewed_merge_preview(
        &repo_path,
        "agent-a",
        vec![PathBuf::from("README.md")],
        MergeForceOptions::default(),
        merge::MergeApplyReviewIntent {
            auto_reap_merged: true,
            trunk_ref: Some("refs/heads/main".to_string()),
            ..Default::default()
        },
    );

    let args = MergeApplyArgs {
        agent_id: "agent-a".to_string(),
        repo: repo_path.clone(),
        claim: vec![PathBuf::from("README.md")],
        validation_report: Vec::new(),
        require_validation: false,
        validation_command: Vec::new(),
        block_megafiles: false,
        decomposition_target: None,
        decomposition_run_id: None,
        megafile_thresholds: MegafileThresholdArgs::default(),
        reviewed_watermark: Some(reviewed_watermark),
        local_git: MergeLocalGitTimeoutArgs::default(),
        forces: MergeForceArgs {
            force_dirty_primary: false,
            force_stale_base: false,
            force_unclaimed_edits: false,
            force_validation_failures: false,
            force_apply_conflicts: false,
        },
        auto_reap_merged: true,
        trunk_ref: Some("refs/heads/main".to_string()),
        apply_auto_reap: false,
        json: true,
    };
    let mut delivered = None;
    let error = run_merge_apply_controller(
        args,
        |report, json| {
            assert!(json);
            delivered = Some(report.clone());
            Ok(())
        },
        |_refusal, _json| panic!("exact reviewed blocked preview must not be refused"),
    )
    .expect_err("unclaimed merge edit must remain blocked");

    assert!(error.to_string().contains("unclaimed_edits"));
    let report = delivered.expect("integration controller must receive the blocked report");
    assert_eq!(report.status, merge::MergeApplyReportStatus::Blocked);
    assert!(!report.applied);
    assert!(
        report.lifecycle.is_none(),
        "blocked merge must not run its lifecycle hook"
    );
    let denial = report
        .gate_denials
        .iter()
        .find(|denial| {
            matches!(
                denial.reason,
                crate::gate_denial::GateDenialReason::MergeRemediation {
                    blocker: merge::ApplyBlocker::UnclaimedEdits
                }
            )
        })
        .expect("delivered unclaimed-edits merge denial");
    assert_eq!(
        denial.route,
        crate::gate_denial::GateDenialRoute::IntegrationController
    );
    assert_eq!(denial.context.owner, "agent-a");
    assert_eq!(
        denial.context.source,
        crate::gate_denial::GateCheckSource::MergeScope
    );
    assert_eq!(denial.context.paths, vec![PathBuf::from("src/lib.rs")]);
    assert_eq!(
        denial.next_safe_operation,
        crate::gate_denial::NextSafeOperation::RemediateUnclaimedMergeEdits
    );
    let correlation_id = denial.correction_correlation_id.as_str();
    assert!(!correlation_id.is_empty());
    assert!(correlation_id.len() <= 128);
    assert!(correlation_id.chars().all(|character| {
        character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
    }));
}

#[test]
fn merge_apply_auto_reap_waits_for_trunk_then_reaps_on_finalization_rerun() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let repo_path = temp.path().join("repo");
    WorktreeManager::init_repository(&repo_path, "main").expect("init repository");
    fs::write(repo_path.join("README.md"), "# Before\n").expect("write README");
    let repo = crate::git_repository::open(&repo_path).expect("open repository");
    let mut index = repo.index().expect("open index");
    index
        .add_path(Path::new("README.md"))
        .expect("stage README");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let signature = Signature::now("mars test", "mars-test@example.invalid").expect("signature");
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .expect("commit fixture");
    drop(tree);
    drop(repo);

    let worktree = WorktreeManager::new(&repo_path)
        .create_for_test(WorktreeCreateOptions {
            agent_id: "agent-merge-hook".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create test worktree");
    fs::write(worktree.path.join("README.md"), "# After\n").expect("edit agent README");
    let agent_repo = crate::git_repository::open(&worktree.path).expect("open agent repository");
    let mut index = agent_repo.index().expect("open agent index");
    index
        .add_path(Path::new("README.md"))
        .expect("stage agent README");
    index.write().expect("write agent index");
    let tree_id = index.write_tree().expect("write agent tree");
    let tree = agent_repo.find_tree(tree_id).expect("find agent tree");
    let parent = agent_repo
        .head()
        .expect("agent HEAD")
        .peel_to_commit()
        .expect("agent parent commit");
    agent_repo
        .commit(
            Some("HEAD"),
            &signature,
            &signature,
            "agent change",
            &tree,
            &[&parent],
        )
        .expect("commit agent change");
    drop(parent);
    drop(tree);
    drop(agent_repo);

    let reviewed_watermark = write_reviewed_merge_preview(
        &repo_path,
        "agent-merge-hook",
        vec![PathBuf::from("README.md")],
        MergeForceOptions::default(),
        merge::MergeApplyReviewIntent {
            auto_reap_merged: true,
            trunk_ref: Some("refs/heads/main".to_string()),
            ..Default::default()
        },
    );

    let args = MergeApplyArgs {
        agent_id: "agent-merge-hook".to_string(),
        repo: repo_path.clone(),
        claim: vec![PathBuf::from("README.md")],
        validation_report: Vec::new(),
        require_validation: false,
        validation_command: Vec::new(),
        block_megafiles: false,
        decomposition_target: None,
        decomposition_run_id: None,
        megafile_thresholds: MegafileThresholdArgs::default(),
        reviewed_watermark: Some(reviewed_watermark),
        local_git: MergeLocalGitTimeoutArgs::default(),
        forces: MergeForceArgs {
            force_dirty_primary: false,
            force_stale_base: false,
            force_unclaimed_edits: false,
            force_validation_failures: false,
            force_apply_conflicts: false,
        },
        auto_reap_merged: true,
        trunk_ref: Some("refs/heads/main".to_string()),
        apply_auto_reap: false,
        json: true,
    };
    let mut delivered = None;
    run_merge_apply_controller(
        args,
        |report, json| {
            assert!(json);
            delivered = Some(report.clone());
            Ok(())
        },
        |_refusal, _json| panic!("exact reviewed apply must not be refused"),
    )
    .expect("merge and lifecycle classification should succeed");

    let report = delivered.expect("merge report");
    assert_eq!(report.status, merge::MergeApplyReportStatus::Applied);
    assert!(report.applied);
    let lifecycle = report.lifecycle.expect("opt-in lifecycle report");
    assert!(lifecycle.enabled);
    assert!(lifecycle.dry_run);
    let gc = lifecycle
        .worktree_gc
        .expect("targeted worktree classification");
    assert_eq!(gc.considered_count, 1);
    assert_eq!(gc.removed_count, 0);
    assert_eq!(gc.entries.len(), 1);
    assert_eq!(gc.entries[0].reason, WorktreeGcReason::UnmergedBranch);
    assert!(worktree.path.exists(), "unmerged lane must remain present");

    let primary = crate::git_repository::open(&repo_path).expect("reopen primary");
    let lane_oid = primary
        .find_branch("mars/agent-merge-hook", git2::BranchType::Local)
        .expect("lane branch")
        .get()
        .target()
        .expect("lane branch target");
    primary
        .reference("refs/heads/main", lane_oid, true, "test merge finalization")
        .expect("advance trunk to lane commit");
    let lane_commit = primary.find_commit(lane_oid).expect("lane commit");
    primary
        .reset(lane_commit.as_object(), git2::ResetType::Hard, None)
        .expect("refresh primary worktree and index");
    drop(lane_commit);
    drop(primary);

    let reviewed_watermark = write_reviewed_merge_preview(
        &repo_path,
        "agent-merge-hook",
        vec![PathBuf::from("README.md")],
        MergeForceOptions {
            allow_stale_base: true,
            ..MergeForceOptions::default()
        },
        merge::MergeApplyReviewIntent {
            auto_reap_merged: true,
            trunk_ref: Some("refs/heads/main".to_string()),
            apply_auto_reap: true,
            ..Default::default()
        },
    );

    let args = MergeApplyArgs {
        agent_id: "agent-merge-hook".to_string(),
        repo: repo_path,
        claim: vec![PathBuf::from("README.md")],
        validation_report: Vec::new(),
        require_validation: false,
        validation_command: Vec::new(),
        block_megafiles: false,
        decomposition_target: None,
        decomposition_run_id: None,
        megafile_thresholds: MegafileThresholdArgs::default(),
        reviewed_watermark: Some(reviewed_watermark),
        local_git: MergeLocalGitTimeoutArgs::default(),
        forces: MergeForceArgs {
            force_dirty_primary: false,
            force_stale_base: true,
            force_unclaimed_edits: false,
            force_validation_failures: false,
            force_apply_conflicts: false,
        },
        auto_reap_merged: true,
        trunk_ref: Some("refs/heads/main".to_string()),
        apply_auto_reap: true,
        json: true,
    };
    let mut finalized = None;
    run_merge_apply_controller(
        args,
        |report, json| {
            assert!(json);
            finalized = Some(report.clone());
            Ok(())
        },
        |_refusal, _json| panic!("exact reviewed finalization must not be refused"),
    )
    .expect("fully merged finalization rerun should reap the lane");
    let finalized = finalized.expect("finalized report");
    let lifecycle = finalized.lifecycle.expect("final lifecycle report");
    let gc = lifecycle.worktree_gc.expect("final GC report");
    assert_eq!(gc.removed_count, 1, "{gc:#?}");
    assert_eq!(gc.entries[0].status, WorktreeGcStatus::Removed);
    assert_eq!(gc.entries[0].reason, WorktreeGcReason::FinishedBranch);
    assert!(!worktree.path.exists());
}

fn write_reviewed_merge_preview(
    repo_path: &Path,
    agent_id: &str,
    claims: Vec<PathBuf>,
    forces: MergeForceOptions,
    review_intent: merge::MergeApplyReviewIntent,
) -> PathBuf {
    let require_validation = review_intent.require_validation_after_candidate;
    let preview = preview_merge_from_args(
        repo_path.to_path_buf(),
        agent_id.to_string(),
        claims,
        Vec::new(),
        forces,
        require_validation,
        review_intent,
        MegafileMergePolicy::default(),
        merge::MergeLocalGitOptions::default(),
    )
    .expect("capture reviewed merge preview");
    let watermark = merge::MergePreviewFreshnessWatermark::capture_from_preview(&preview)
        .expect("capture reviewed merge watermark");
    let mut value = serde_json::to_value(preview).expect("serialize reviewed merge preview");
    value.as_object_mut().expect("preview object").insert(
        "freshness_watermark".to_string(),
        serde_json::to_value(watermark).expect("serialize reviewed watermark"),
    );
    let path = repo_path
        .join(".git")
        .join(format!("reviewed-preview-{agent_id}.json"));
    fs::write(
        &path,
        serde_json::to_vec_pretty(&value).expect("encode reviewed preview"),
    )
    .expect("write reviewed preview");
    path
}

fn init_committed_repo(repo_path: &Path) -> git2::Signature<'static> {
    WorktreeManager::init_repository(repo_path, "main").expect("init repository");
    fs::write(repo_path.join("README.md"), "# Before\n").expect("write README");
    let repo = crate::git_repository::open(repo_path).expect("open repository");
    let mut index = repo.index().expect("open index");
    index
        .add_path(Path::new("README.md"))
        .expect("stage README");
    index.write().expect("write index");
    let tree_id = index.write_tree().expect("write tree");
    let tree = repo.find_tree(tree_id).expect("find tree");
    let signature = Signature::now("mars test", "mars-test@example.invalid").expect("signature");
    repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
        .expect("commit fixture");
    signature
}

fn commit_worktree_file(
    worktree: &Path,
    relative: &str,
    contents: &str,
    message: &str,
    signature: &Signature<'_>,
) {
    fs::write(worktree.join(relative), contents).expect("write worktree file");
    let repo = crate::git_repository::open(worktree).expect("open worktree");
    let mut index = repo.index().expect("open worktree index");
    index
        .add_path(Path::new(relative))
        .expect("stage worktree file");
    index.write().expect("write worktree index");
    let tree_id = index.write_tree().expect("write worktree tree");
    let tree = repo.find_tree(tree_id).expect("find worktree tree");
    let parent = repo
        .head()
        .expect("worktree HEAD")
        .peel_to_commit()
        .expect("worktree parent");
    repo.commit(
        Some("HEAD"),
        signature,
        signature,
        message,
        &tree,
        &[&parent],
    )
    .expect("commit worktree file");
}

fn create_test_lane(repo_path: &Path, agent_id: &str) -> WorktreeRecord {
    WorktreeManager::new(repo_path)
        .create_for_test(WorktreeCreateOptions {
            agent_id: agent_id.to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create test worktree")
}

#[test]
fn completion_reap_skips_when_no_managed_worktrees_exist() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo_path = temp.path().join("repo");
    init_committed_repo(&repo_path);
    assert!(reap_merged_managed_worktrees(&repo_path)
        .expect("reap should succeed")
        .is_none());
    assert!(
        !repo_path.join(".git/maco").exists(),
        "completion reap must not create MARS state in a repository that never used managed worktrees"
    );
}

#[test]
fn completion_reap_removes_merged_and_preserves_unmerged_and_dirty_worktrees() {
    skip_without_containment!();
    let temp = tempfile::tempdir().expect("tempdir");
    let repo_path = temp.path().join("repo");
    let signature = init_committed_repo(&repo_path);
    let merged = create_test_lane(&repo_path, "agent-merged");
    let unmerged = create_test_lane(&repo_path, "agent-unmerged");
    let dirty = create_test_lane(&repo_path, "agent-dirty");

    commit_worktree_file(
        &merged.path,
        "merged.txt",
        "merged\n",
        "merged work",
        &signature,
    );
    commit_worktree_file(
        &unmerged.path,
        "unmerged.txt",
        "unmerged\n",
        "unmerged work",
        &signature,
    );
    fs::write(dirty.path.join("README.md"), "# dirty local work\n").expect("dirty worktree");

    let primary = crate::git_repository::open(&repo_path).expect("reopen primary");
    let lane_oid = primary
        .find_branch("mars/agent-merged", git2::BranchType::Local)
        .expect("merged lane branch")
        .get()
        .target()
        .expect("merged lane target");
    primary
        .reference("refs/heads/main", lane_oid, true, "absorb merged lane")
        .expect("advance trunk to merged lane");
    let lane_commit = primary.find_commit(lane_oid).expect("merged lane commit");
    primary
        .reset(lane_commit.as_object(), git2::ResetType::Hard, None)
        .expect("refresh primary after absorbing merged lane");
    drop(lane_commit);
    drop(primary);

    let report = reap_merged_managed_worktrees(&repo_path)
        .expect("reap leak scenarios")
        .expect("managed lanes should enable lifecycle");
    let gc = report
        .worktree_gc
        .as_ref()
        .expect("merged auto-reap should run GC");
    assert_eq!(gc.considered_count, 3, "{gc:#?}");
    assert_eq!(gc.removed_count, 1, "{gc:#?}");
    assert_eq!(gc.protected_count, 1, "{gc:#?}");
    assert_eq!(gc.retained_count, 1, "{gc:#?}");

    let merged_entry = gc
        .entries
        .iter()
        .find(|entry| entry.name == "agent-merged")
        .expect("merged entry");
    assert_eq!(merged_entry.status, WorktreeGcStatus::Removed);
    assert_eq!(merged_entry.reason, WorktreeGcReason::FinishedBranch);
    assert!(!merged.path.exists(), "merged worktree must be reclaimed");

    let unmerged_entry = gc
        .entries
        .iter()
        .find(|entry| entry.name == "agent-unmerged")
        .expect("unmerged entry");
    assert_eq!(unmerged_entry.status, WorktreeGcStatus::Retained);
    assert_eq!(unmerged_entry.reason, WorktreeGcReason::UnmergedBranch);
    assert!(
        unmerged.path.exists(),
        "unmerged work must not be destroyed without opt-in"
    );

    let dirty_entry = gc
        .entries
        .iter()
        .find(|entry| entry.name == "agent-dirty")
        .expect("dirty entry");
    assert_eq!(dirty_entry.status, WorktreeGcStatus::Protected);
    assert_eq!(dirty_entry.reason, WorktreeGcReason::Dirty);
    assert!(
        dirty.path.exists(),
        "dirty worktree must remain until cleaned or explicitly forced"
    );

    let primary = crate::git_repository::open(&repo_path).expect("reopen after reap");
    assert!(
        primary
            .find_branch("mars/agent-merged", git2::BranchType::Local)
            .is_ok(),
        "GC retains merged branch refs; unpinning the worktree is what makes later deletion possible"
    );
    assert!(primary
        .find_branch("mars/agent-unmerged", git2::BranchType::Local)
        .is_ok());
    assert!(primary
        .find_branch("mars/agent-dirty", git2::BranchType::Local)
        .is_ok());
}

#[test]
fn primary_arbitration_side_rejects_agent_claims_before_execution() {
    let error = arbitration_side_from_cli(
        "primary".to_string(),
        vec![PathBuf::from("src/lib.rs")],
        "second",
    )
    .expect_err("primary side must not accept an agent claim");
    assert!(error
        .to_string()
        .contains("--second-claim is not applicable"));
}

#[test]
fn supervise_plan_requires_exactly_one_positional_or_goal_source() {
    let positional =
        Cli::try_parse_from(["mars", "supervise", "plan", "task.txt", "--repo", "repo"])
            .expect("positional task source should parse");
    let supervise = expect_supervise_command(positional.command);
    let SuperviseSubcommand::Plan(positional) = supervise.command else {
        panic!("expected supervise plan command");
    };
    assert_eq!(positional.task_file, Some(PathBuf::from("task.txt")));
    assert_eq!(positional.from_goal, None);
    assert_eq!(positional.repo, PathBuf::from("repo"));

    let from_goal = Cli::try_parse_from(["mars", "supervise", "plan", "--from-goal", "goal.md"])
        .expect("--from-goal source should parse");
    let supervise = expect_supervise_command(from_goal.command);
    let SuperviseSubcommand::Plan(from_goal) = supervise.command else {
        panic!("expected supervise plan command");
    };
    assert_eq!(from_goal.task_file, None);
    assert_eq!(from_goal.from_goal, Some(PathBuf::from("goal.md")));

    assert!(Cli::try_parse_from(["mars", "supervise", "plan"]).is_err());
    assert!(Cli::try_parse_from([
        "mars",
        "supervise",
        "plan",
        "task.txt",
        "--from-goal",
        "goal.md",
    ])
    .is_err());
}

#[test]
fn supervise_only_runtime_requires_matching_explicit_executable_and_rejects_mixed_bindings() {
    let base = [
        "mars",
        "supervise",
        "run",
        "--from-goal",
        "goal.md",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ];
    let flags = [
        "--only-runtime",
        "codex",
        "--runtime",
        "codex",
        "--runtime-bin",
        "/tmp/codex",
    ];
    let parsed = Cli::try_parse_from(base.into_iter().chain(flags)).unwrap();
    let SuperviseSubcommand::Run(args) = expect_supervise_command(parsed.command).command else {
        panic!("expected supervise run");
    };
    validate_supervise_only_runtime(args.runtime, args.only_runtime).unwrap();
    assert_eq!(args.only_runtime, Some(supervise::SupervisorRuntime::Codex));
    assert_eq!(args.from_goal, Some(PathBuf::from("goal.md")));
    for invalid in [
        vec!["--only-runtime", "codex"],
        vec!["--only-runtime", "codex", "--runtime", "codex"],
        vec!["--only-runtime", "codex", "--runtime-bin", "/tmp/codex"],
        flags
            .into_iter()
            .chain(["--additional-runtime-bin", "grok=/tmp/grok"])
            .collect(),
    ] {
        assert!(Cli::try_parse_from(base.into_iter().chain(invalid)).is_err());
    }
    assert!(validate_supervise_only_runtime(
        Some(supervise::SupervisorRuntime::Grok),
        Some(supervise::SupervisorRuntime::Codex),
    )
    .is_err());
    assert!(validate_supervise_only_runtime(
        Some(supervise::SupervisorRuntime::Fake),
        Some(supervise::SupervisorRuntime::Fake),
    )
    .is_err());
}

#[test]
fn supervise_run_requires_exactly_one_plan_or_goal_source() {
    let retention = [
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ];
    let mut positional = vec!["mars", "supervise", "run", "plan.json"];
    positional.extend(retention);
    let positional = Cli::try_parse_from(positional).expect("positional source must parse");
    let supervise = expect_supervise_command(positional.command);
    let SuperviseSubcommand::Run(args) = supervise.command else {
        panic!("expected supervise run command");
    };
    assert_eq!(args.supervisor_plan, Some(PathBuf::from("plan.json")));
    assert_eq!(args.from_goal, None);
    assert_eq!(
        args.prior_data, None,
        "a plan does not require --prior-data"
    );

    let mut with_prior = vec![
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--prior-data",
        "evidence/prior.json",
    ];
    with_prior.extend(retention);
    let parsed = Cli::try_parse_from(with_prior).expect("optional prior snapshot should parse");
    let SuperviseSubcommand::Run(args) = expect_supervise_command(parsed.command).command else {
        panic!("expected supervise run command");
    };
    assert_eq!(args.prior_data, Some(PathBuf::from("evidence/prior.json")));

    let mut named_plan = vec!["mars", "supervise", "run", "--supervisor-plan", "plan.json"];
    named_plan.extend(retention);
    assert!(Cli::try_parse_from(named_plan).is_err());

    let mut from_goal = vec!["mars", "supervise", "run", "--from-goal", "goal.md"];
    from_goal.extend(retention);
    let from_goal = Cli::try_parse_from(from_goal).expect("goal source must parse");
    let supervise = expect_supervise_command(from_goal.command);
    let SuperviseSubcommand::Run(args) = supervise.command else {
        panic!("expected supervise run command");
    };
    assert_eq!(args.supervisor_plan, None);
    assert_eq!(args.from_goal, Some(PathBuf::from("goal.md")));

    let mut missing = vec!["mars", "supervise", "run"];
    missing.extend(retention);
    assert!(Cli::try_parse_from(missing).is_err());
    let mut conflicting = vec![
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--from-goal",
        "goal.md",
    ];
    conflicting.extend(retention);
    assert!(Cli::try_parse_from(conflicting).is_err());
}

#[test]
fn supervise_admission_flags_parse_and_reject_zero() {
    let parsed = Cli::try_parse_from([
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--max-concurrent-children",
        "12",
        "--provider-inflight-limit",
        "9",
        "--host-memory-available-mib",
        "8192",
        "--host-memory-per-child-mib",
        "1024",
        "--host-fd-available",
        "640",
        "--host-fds-per-child",
        "128",
        "--host-disk-available-mib",
        "9000",
        "--host-disk-per-child-mib",
        "1000",
        "--host-fallback-children",
        "2",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ])
    .expect("positive admission flags parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Run(args) = supervise.command else {
        panic!("expected supervise run command");
    };
    assert_eq!(args.max_concurrent_children.configured_limit(), Some(12));
    assert_eq!(args.provider_inflight_limit, Some(9));
    assert_eq!(args.host_memory_available_mib, Some(8_192));
    assert_eq!(args.host_fd_available, Some(640));
    assert_eq!(args.host_disk_available_mib, Some(9_000));

    for flag in [
        "--provider-inflight-limit",
        "--host-memory-available-mib",
        "--host-memory-per-child-mib",
        "--host-fd-available",
        "--host-fds-per-child",
        "--host-disk-available-mib",
        "--host-disk-per-child-mib",
        "--host-fallback-children",
    ] {
        assert!(Cli::try_parse_from([
            "mars",
            "supervise",
            "run",
            "plan.json",
            flag,
            "0",
            "--machine-global-config",
            "/tmp/mars-machine-global.json",
            "--machine-global-runtime-root-id",
            "runtime",
        ])
        .is_err());
    }
}

#[test]
fn supervise_parses_repository_local_quota_config() {
    let mut argv = vec![
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--quota-config",
        "config/operator-quota.json",
    ];
    argv.extend([
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ]);
    let parsed = Cli::try_parse_from(argv).expect("quota config must parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Run(args) = supervise.command else {
        panic!("expected supervise run command");
    };
    assert_eq!(
        args.quota_config,
        Some(PathBuf::from("config/operator-quota.json"))
    );
}

#[test]
fn retired_autopilot_plan_and_run_capture_legacy_argv_and_fail_before_side_effects() {
    let temp = tempfile::tempdir().expect("tempdir");
    let missing_input = temp.path().join("missing-input.json");
    let untouched_repo = temp.path().join("untouched-repo");
    let missing_runtime = temp.path().join("missing-codex");

    for subcommand in ["plan", "run"] {
        let legacy_args = vec![
            missing_input.as_os_str().to_owned(),
            OsString::from("--from-goal"),
            OsString::from("missing-goal.md"),
            OsString::from("--run-id"),
            OsString::from("../invalid-run-id"),
            OsString::from("--codex-bin"),
            missing_runtime.as_os_str().to_owned(),
            OsString::from("--repo"),
            untouched_repo.as_os_str().to_owned(),
        ];
        let mut argv = vec![
            OsString::from("mars"),
            OsString::from("autopilot"),
            OsString::from(subcommand),
        ];
        argv.extend(legacy_args.clone());

        let parsed = Cli::try_parse_from(argv).expect("legacy autopilot argv must parse opaquely");
        let Command::Autopilot(command) = parsed.command else {
            panic!("expected retired autopilot command");
        };
        let captured = match &command.command {
            AutopilotSubcommand::Plan(args) | AutopilotSubcommand::Run(args) => &args._legacy_args,
            _ => panic!("expected retired autopilot plan/run command"),
        };
        assert_eq!(captured, &legacy_args);

        let error = command
            .run()
            .expect_err("retired autopilot execution must fail");
        assert_eq!(error.to_string(), RETIRED_AUTOPILOT_EXECUTION_MESSAGE);
        assert!(
            !untouched_repo.exists(),
            "retired autopilot must fail before writing artifacts"
        );
    }
}

#[test]
fn supervise_budget_flags_parse_validate_and_bind_hard_limits() {
    let retention = [
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ];
    let mut argv = vec![
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--max-tokens",
        "12000",
        "--max-cost-usd",
        "1.25",
        "--max-duration-seconds",
        "900",
    ];
    argv.extend(retention);
    let parsed = Cli::try_parse_from(argv).expect("budget flags must parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Run(args) = supervise.command else {
        panic!("expected supervise run command");
    };
    let budget = args.budget;
    assert_eq!(budget.limits().hard_tokens, Some(12_000));
    assert_eq!(budget.limits().hard_cost_usd, Some(1.25));
    assert_eq!(budget.max_duration_seconds(), Some(900));
    assert!(budget.rolling_quota().is_none());

    for (flag, value) in [
        ("--max-tokens", "0"),
        ("--max-cost-usd", "0"),
        ("--max-cost-usd", "NaN"),
        ("--max-cost-usd", "inf"),
        ("--max-duration-seconds", "0"),
    ] {
        let mut invalid = vec!["mars", "supervise", "run", "plan.json", flag, value];
        invalid.extend(retention);
        assert!(
            Cli::try_parse_from(invalid).is_err(),
            "supervise accepted nonsense {flag}={value}"
        );
    }

    let mut aliases = vec![
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--max-total-tokens",
        "2",
        "--max-total-cost-usd",
        "0.5",
        "--max-total-duration-seconds",
        "3",
    ];
    aliases.extend(retention);
    assert!(Cli::try_parse_from(aliases).is_ok());

    let mut argv = vec![
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--max-rolling-tokens",
        "50000",
        "--max-rolling-cost-usd",
        "12.5",
        "--rolling-window-seconds",
        "3600",
    ];
    argv.extend(retention);
    let parsed = Cli::try_parse_from(argv).expect("rolling budget flags must parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Run(args) = supervise.command else {
        panic!("expected supervise run command");
    };
    let rolling = args
        .budget
        .rolling_quota()
        .expect("rolling quota must bind from CLI flags");
    assert_eq!(rolling.max_tokens, Some(50_000));
    assert_eq!(rolling.max_cost_usd, Some(12.5));
    assert_eq!(rolling.window_seconds, 3_600);

    for (flag, value) in [
        ("--max-rolling-tokens", "0"),
        ("--max-rolling-cost-usd", "0"),
        ("--max-rolling-cost-usd", "NaN"),
        ("--rolling-window-seconds", "0"),
    ] {
        let mut invalid = vec!["mars", "supervise", "run", "plan.json", flag, value];
        invalid.extend(retention);
        assert!(
            Cli::try_parse_from(invalid).is_err(),
            "supervise accepted nonsense {flag}={value}"
        );
    }
}

#[test]
fn supervise_run_accepts_only_canonical_parent_nodes() {
    let retention = [
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ];
    let mut valid = vec![
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--parent-node",
        "driver-root",
    ];
    valid.extend(retention);
    let parsed = Cli::try_parse_from(valid).expect("parent node must parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Run(args) = supervise.command else {
        panic!("expected supervise run command");
    };
    assert_eq!(args.parent_node.as_deref(), Some("driver-root"));

    let mut invalid = vec![
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--parent-node",
        "invalid/parent",
    ];
    invalid.extend(retention);
    assert!(Cli::try_parse_from(invalid).is_err());
}

#[test]
fn supervise_resume_accepts_run_identity_and_query_output_options() {
    let parsed = Cli::try_parse_from([
        "mars",
        "supervise",
        "resume",
        "interrupted-run",
        "--repo",
        "repo",
        "--json",
    ])
    .expect("supervise resume should parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Resume(resume) = supervise.command else {
        panic!("expected supervise resume command");
    };
    assert_eq!(resume.run_id, "interrupted-run");
    assert_eq!(resume.repo, PathBuf::from("repo"));
    assert!(resume.json);
    assert_eq!(resume.cam_authority_socket, None);
}

#[test]
fn supervise_run_cam_authority_socket_flag_sets_option() {
    let _guard = CamAuthoritySocketEnvironmentGuard::install_unset();
    let parsed = Cli::try_parse_from([
        "mars",
        "supervise",
        "run",
        "plan.json",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
        "--cam-authority-socket",
        "/tmp/mars-authority.sock",
    ])
    .expect("supervise run with cam authority socket should parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Run(args) = supervise.command else {
        panic!("expected supervise run command");
    };
    assert_eq!(
        args.cam_authority_socket.as_deref(),
        Some("/tmp/mars-authority.sock")
    );
}

#[test]
fn supervise_resume_cam_authority_socket_flag_sets_option() {
    let _guard = CamAuthoritySocketEnvironmentGuard::install_unset();
    let parsed = Cli::try_parse_from([
        "mars",
        "supervise",
        "resume",
        "interrupted-run",
        "--cam-authority-socket",
        "/tmp/mars-authority.sock",
    ])
    .expect("supervise resume with cam authority socket should parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Resume(args) = supervise.command else {
        panic!("expected supervise resume command");
    };
    assert_eq!(
        args.cam_authority_socket.as_deref(),
        Some("/tmp/mars-authority.sock")
    );
}

const CAM_SOCKET_PARSE_CHILD_ENV: &str = "MARS_CAM_SOCKET_PARSE_CHILD";
const CAM_AUTHORITY_SOCKET_ENV_NAME: &str = "MARS_CAM_AUTHORITY_SOCKET";
const CAM_SOCKET_ENV_ALIAS_PARSE_RECEIPT: &str = "MARS_CAM_SOCKET_ENV_ALIAS_PARSE_OK";
const CAM_SOCKET_ENV_MISSING_PARSE_RECEIPT: &str = "MARS_CAM_SOCKET_ENV_MISSING_PARSE_OK";

fn cam_socket_parse_child_selected(test_name: &str) -> bool {
    std::env::var(CAM_SOCKET_PARSE_CHILD_ENV).ok().as_deref() == Some(test_name)
}

fn assert_isolated_cam_socket_parser_child(
    test_name: &str,
    label: &str,
    socket_env: Option<&str>,
    receipt: &str,
) {
    use std::collections::BTreeMap;

    let mut environment = BTreeMap::new();
    environment.insert(
        CAM_SOCKET_PARSE_CHILD_ENV.to_string(),
        test_name.to_string(),
    );
    if let Some(socket_env) = socket_env {
        environment.insert(
            CAM_AUTHORITY_SOCKET_ENV_NAME.to_string(),
            socket_env.to_string(),
        );
    }
    let exact_filter = format!("cli::tests::{test_name}");
    let launched = crate::process_runner::run_process(
        crate::process_runner::ProcessSpec::direct(
            label,
            std::env::current_exe().expect("current test executable"),
            ["--exact", exact_filter.as_str(), "--nocapture"],
            std::env::current_dir().expect("current directory"),
            64 * 1024,
        )
        .with_environment(crate::process_runner::EnvironmentMode::InheritAndSet(
            environment,
        ))
        .with_containment(crate::process_runner::ContainmentPolicy::TrustedBestEffort)
        .with_stdin(crate::process_runner::StdinMode::Null)
        .with_timeout(Some(std::time::Duration::from_secs(90))),
    );
    let output = match launched {
        Ok(output) => output,
        Err(error) => panic!("cam socket parser child failed to launch: {error}"),
    };
    let stdout = String::from_utf8_lossy(output.stdout.as_bytes());
    let stderr = String::from_utf8_lossy(output.stderr.as_bytes());
    let receipt_present = output
        .stdout
        .as_bytes()
        .windows(receipt.len())
        .any(|window| window == receipt.as_bytes());
    assert!(
        output
            .status
            .as_ref()
            .is_some_and(|status| status.success())
            && !output.timed_out
            && output.process_error.is_none()
            && output.stdin_error.is_none()
            && receipt_present,
        "cam socket parser child did not prove Clap parsed the socket environment\nstatus: {:?}\ntimed_out: {}\nprocess_error: {:?}\nstdin_error: {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status,
        output.timed_out,
        output.process_error,
        output.stdin_error,
    );
}

#[test]
fn supervise_cam_authority_socket_reads_env_alias() {
    const TEST_NAME: &str = "supervise_cam_authority_socket_reads_env_alias";
    if cam_socket_parse_child_selected(TEST_NAME) {
        let parsed = Cli::try_parse_from(["mars", "supervise", "resume", "interrupted-run"])
            .expect("supervise resume should inherit cam authority socket from env");
        let supervise = expect_supervise_command(parsed.command);
        let SuperviseSubcommand::Resume(args) = supervise.command else {
            panic!("expected supervise resume command");
        };
        assert_eq!(
            args.cam_authority_socket.as_deref(),
            Some("/tmp/mars-authority-from-env.sock")
        );
        println!("{CAM_SOCKET_ENV_ALIAS_PARSE_RECEIPT}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        return;
    }
    assert_isolated_cam_socket_parser_child(
        TEST_NAME,
        "CAM env alias parse",
        Some("/tmp/mars-authority-from-env.sock"),
        CAM_SOCKET_ENV_ALIAS_PARSE_RECEIPT,
    );
}

#[test]
fn supervise_cam_authority_socket_missing_stays_none() {
    const TEST_NAME: &str = "supervise_cam_authority_socket_missing_stays_none";
    if cam_socket_parse_child_selected(TEST_NAME) {
        // SAFETY: this isolated child clears the socket variable before Clap reads it.
        // The parent process environment is left unchanged.
        unsafe { std::env::remove_var(CAM_AUTHORITY_SOCKET_ENV_NAME) };
        let parsed = Cli::try_parse_from([
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--machine-global-config",
            "/tmp/mars-machine-global.json",
            "--machine-global-runtime-root-id",
            "runtime",
        ])
        .expect("supervise run without cam authority socket should parse");
        let supervise = expect_supervise_command(parsed.command);
        let SuperviseSubcommand::Run(args) = supervise.command else {
            panic!("expected supervise run command");
        };
        assert_eq!(args.cam_authority_socket, None);
        println!("{CAM_SOCKET_ENV_MISSING_PARSE_RECEIPT}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        return;
    }
    assert_isolated_cam_socket_parser_child(
        TEST_NAME,
        "CAM env missing parse",
        None,
        CAM_SOCKET_ENV_MISSING_PARSE_RECEIPT,
    );
}

#[test]
fn pin_cam_authority_socket_rejects_explicit_empty_value() {
    let _guard = CamAuthoritySocketEnvironmentGuard::install_unset();
    let error = pin_cam_authority_socket(Some("")).expect_err("empty socket must fail closed");
    assert!(
        error
            .to_string()
            .contains("--cam-authority-socket must not be empty"),
        "unexpected error: {error}"
    );
}

#[test]
fn pin_cam_authority_socket_pins_trimmed_path() {
    let _guard = CamAuthoritySocketEnvironmentGuard::install_unset();
    pin_cam_authority_socket(Some("  /tmp/mars-authority.sock  ")).expect("trimmed socket pins");
    assert_eq!(
        crate::account_authority::authority_socket_config::cam_authority_socket_value(),
        Some(OsString::from("/tmp/mars-authority.sock"))
    );
}

#[test]
fn supervise_reaudit_requires_authenticated_source_scope_and_cleanup_binding() {
    let parsed = Cli::try_parse_from([
        "mars",
        "supervise",
        "re-audit",
        "source-run",
        "child-a",
        "--run-id",
        "destination-run",
        "--repo",
        "repo",
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
        "--json",
    ])
    .expect("complete supervise re-audit command should parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Reaudit(reaudit) = supervise.command else {
        panic!("expected supervise re-audit command");
    };
    assert_eq!(reaudit.source_run_id, "source-run");
    assert_eq!(reaudit.assignment_id, "child-a");
    assert_eq!(reaudit.run_id.as_deref(), Some("destination-run"));
    assert_eq!(reaudit.repo, PathBuf::from("repo"));
    assert_eq!(
        reaudit.machine_global_config,
        PathBuf::from("/tmp/mars-machine-global.json")
    );
    assert_eq!(reaudit.machine_global_runtime_root_id, "runtime");
    assert!(reaudit.json);
    assert_eq!(reaudit.runtime, None);

    assert!(
        Cli::try_parse_from(["mars", "supervise", "re-audit", "source-run", "child-a",]).is_err()
    );
}

#[test]
fn supervise_reaudit_omitted_runtime_fails_closed_before_side_effects() {
    let temp = tempfile::tempdir().expect("tempdir");
    let untouched_repo = temp.path().join("untouched-repo");
    let parsed = Cli::try_parse_from([
        OsString::from("mars"),
        OsString::from("supervise"),
        OsString::from("re-audit"),
        OsString::from("source-run"),
        OsString::from("child-a"),
        OsString::from("--run-id"),
        OsString::from("destination-run"),
        OsString::from("--repo"),
        untouched_repo.clone().into_os_string(),
        OsString::from("--machine-global-config"),
        OsString::from("/tmp/mars-machine-global.json"),
        OsString::from("--machine-global-runtime-root-id"),
        OsString::from("runtime"),
        OsString::from("--json"),
    ])
    .expect("complete supervise re-audit command should parse");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Reaudit(reaudit) = &supervise.command else {
        panic!("expected supervise re-audit command");
    };
    assert_eq!(reaudit.runtime, None);

    let error = run_supervise_command(supervise.command, None, None)
        .expect_err("omitted --runtime must fail closed");
    assert_eq!(error.to_string(), SUPERVISE_REAUDIT_RUNTIME_REQUIRED);
    assert!(
        !untouched_repo.exists(),
        "omitted --runtime must refuse before repository or runtime side effects"
    );
}

fn sniff_fixture_repo() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("src");
    fs::write(repo.join("README.md"), "hello\n").expect("readme");
    git2::Repository::init(&repo).expect("init repository");
    (temp, repo)
}

fn write_sniff_plan(path: &Path, runtime: Option<&str>) {
    let mut assignment = serde_json::json!({
        "id": "child-a",
        "phase": "execution",
        "assigned_paths": ["README.md"],
        "worker_assignments": []
    });
    if let Some(runtime) = runtime {
        assignment["runtime"] = serde_json::json!(runtime);
    }
    fs::write(
        path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "sniff fixture",
            "assignments": [assignment]
        }))
        .expect("serialize sniff plan"),
    )
    .expect("write sniff plan");
}

fn write_cited_sniff_plan(path: &Path) {
    fs::write(
        path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "task": "decision-ref sniff fixture",
            "max_depth": 2,
            "max_child_assignments": 1,
            "assignments": [{
                "id": "child-a",
                "phase": "execution",
                "role": "child_orchestrator",
                "assigned_paths": ["README.md"],
                "worker_assignments": [],
                "decision_refs": [{
                    "question_key": "api.transport",
                    "expected_resolution": "Use HTTP"
                }]
            }],
            "assignment_schedule": [{
                "assignment_id": "child-a",
                "depth": 2,
                "flattened_index": 0
            }]
        }))
        .expect("serialize cited sniff plan"),
    )
    .expect("write cited sniff plan");
}

#[test]
fn sniff_loadable_plan_without_assignment_runtime_defaults_codex() {
    let (_temp, repo) = sniff_fixture_repo();
    let plan = repo.join("plan.json");
    write_sniff_plan(&plan, None);
    assert_eq!(
        sniff_supervise_runtime_from_plan(&plan, &repo).expect("loadable plan sniffs"),
        supervise::SupervisorRuntime::Codex
    );
}

#[test]
fn sniff_loadable_plan_with_assignment_runtime_uses_plan_runtime() {
    let (_temp, repo) = sniff_fixture_repo();
    let plan = repo.join("plan.json");
    write_sniff_plan(&plan, Some("grok"));
    assert_eq!(
        sniff_supervise_runtime_from_plan(&plan, &repo).expect("plan runtime sniffs"),
        supervise::SupervisorRuntime::Grok
    );
}

#[cfg(unix)]
#[test]
fn sniff_loads_without_local_identity_and_plan_command_refuses() {
    let (_temp, repo) = sniff_fixture_repo();
    let plan = repo.join("plan.json");
    write_sniff_plan(&plan, None);
    assert_eq!(
        sniff_supervise_runtime_from_plan(&plan, &repo)
            .expect("sniff ignores repository-local identity"),
        supervise::SupervisorRuntime::Codex
    );
    supervise::load_supervisor_plan_file_in_repo(&plan, &repo)
        .expect("load ignores repository-local identity");
    let parsed = Cli::try_parse_from([
        "mars",
        "supervise",
        "plan",
        plan.to_str().expect("plan path"),
        "--repo",
        repo.to_str().expect("repo path"),
        "--json",
    ])
    .expect("parse supervise plan");
    let error = run_supervise_command(expect_supervise_command(parsed.command).command, None, None)
        .expect_err("plan --repo refuses a writable plan without local identity");
    let diagnostic = format!("{error:#}");
    assert!(
        diagnostic.contains("static repository conditions refuse this writable plan"),
        "{diagnostic}"
    );
    assert!(diagnostic.contains("user.name"), "{diagnostic}");
}

#[test]
fn sniff_missing_and_unparsable_plans_require_runtime() {
    let (_temp, repo) = sniff_fixture_repo();
    let missing = sniff_supervise_runtime_from_plan(&repo.join("missing.json"), &repo)
        .expect_err("missing plan must fail closed");
    assert_eq!(missing.to_string(), SUPERVISE_SNIFF_RUNTIME_REQUIRED);

    let unparsable = repo.join("goal.md");
    fs::write(&unparsable, "Update README.md.\n").expect("write unparsable plan");
    let error = sniff_supervise_runtime_from_plan(&unparsable, &repo)
        .expect_err("unparsable plan must fail closed");
    assert_eq!(error.to_string(), SUPERVISE_SNIFF_RUNTIME_REQUIRED);
}

#[test]
fn sniff_literal_instruction_sentinel_requires_runtime() {
    let (_temp, repo) = sniff_fixture_repo();
    let error = sniff_supervise_runtime_from_plan(Path::new("<literal-instruction>"), &repo)
        .expect_err("literal sentinel must fail closed");
    assert_eq!(error.to_string(), SUPERVISE_SNIFF_RUNTIME_REQUIRED);
}

#[test]
fn sniff_decision_ref_load_error_is_not_a_runtime_fallback() {
    let (_temp, repo) = sniff_fixture_repo();
    let plan = repo.join("cited.json");
    write_cited_sniff_plan(&plan);
    let error = sniff_supervise_runtime_from_plan(&plan, &repo)
        .expect_err("cited plan without a store must stay a DecisionRef error");
    assert!(
        decision_ref_error_in_chain(&error),
        "DecisionRef must remain in the error chain: {error:#}"
    );
    assert_ne!(error.to_string(), SUPERVISE_SNIFF_RUNTIME_REQUIRED);
    assert!(
        format!("{error:#}").contains("decision store is missing"),
        "{error:#}"
    );
}

#[test]
fn route_literal_instruction_args_injects_codex_runtime() {
    let routed = route_literal_instruction_args(["mars", "Update README.md"]);
    assert_eq!(
        routed,
        [
            OsString::from("mars"),
            OsString::from("run"),
            OsString::from("--literal-goal"),
            OsString::from("Update README.md"),
            OsString::from("--runtime"),
            OsString::from("codex"),
        ]
    );

    let forced =
        route_literal_instruction_args(["mars", "--", "supervise", "is quoted instruction text"]);
    assert_eq!(
        forced,
        [
            OsString::from("mars"),
            OsString::from("run"),
            OsString::from("--literal-goal"),
            OsString::from("supervise is quoted instruction text"),
            OsString::from("--runtime"),
            OsString::from("codex"),
        ]
    );

    let parsed = Cli::try_parse_from(routed).expect("routed literal must parse");
    let Command::Run(args) = parsed.command else {
        panic!("expected run");
    };
    assert_eq!(args.runtime, Some(supervise::SupervisorRuntime::Codex));
    assert_eq!(args.literal_goal.as_deref(), Some("Update README.md"));

    let quoted = Cli::try_parse_from(route_literal_instruction_args([
        "mars",
        "Update README.md",
        "--runtime-bin",
        "/opt/codex",
    ]))
    .expect("option-shaped words other than --runtime remain literal text");
    let Command::Run(args) = quoted.command else {
        panic!("expected run");
    };
    assert_eq!(args.runtime, Some(supervise::SupervisorRuntime::Codex));
    assert_eq!(
        args.literal_goal.as_deref(),
        Some("Update README.md --runtime-bin /opt/codex")
    );

    let explicit = Cli::try_parse_from(route_literal_instruction_args([
        "mars",
        "run",
        "--literal-goal",
        "Update README.md",
        "--runtime",
        "grok",
    ]))
    .expect("explicit run retains its runtime");
    let Command::Run(args) = explicit.command else {
        panic!("expected run");
    };
    assert_eq!(args.runtime, Some(supervise::SupervisorRuntime::Grok));
    assert_eq!(args.literal_goal.as_deref(), Some("Update README.md"));

    assert_eq!(
        route_literal_instruction_args(["mars", "supervise", "status", "run-id"]),
        [
            OsString::from("mars"),
            OsString::from("supervise"),
            OsString::from("status"),
            OsString::from("run-id"),
        ]
    );
}

#[test]
fn route_literal_instruction_args_honors_runtime_flag_equals_and_default() {
    let separate = Cli::try_parse_from(route_literal_instruction_args([
        "mars",
        "Update",
        "--runtime",
        "grok",
        "README.md",
    ]))
    .expect("separate --runtime is a runtime override");
    let Command::Run(args) = separate.command else {
        panic!("expected run");
    };
    assert_eq!(args.runtime, Some(supervise::SupervisorRuntime::Grok));
    assert_eq!(args.literal_goal.as_deref(), Some("Update README.md"));

    let equals = Cli::try_parse_from(route_literal_instruction_args([
        "mars",
        "Update README.md",
        "--runtime=codex",
    ]))
    .expect("equals --runtime is a runtime override");
    let Command::Run(args) = equals.command else {
        panic!("expected run");
    };
    assert_eq!(args.runtime, Some(supervise::SupervisorRuntime::Codex));
    assert_eq!(args.literal_goal.as_deref(), Some("Update README.md"));

    let defaulted =
        Cli::try_parse_from(route_literal_instruction_args(["mars", "Update README.md"]))
            .expect("bare instruction defaults runtime");
    let Command::Run(args) = defaulted.command else {
        panic!("expected run");
    };
    assert_eq!(args.runtime, Some(supervise::SupervisorRuntime::Codex));
    assert_eq!(args.literal_goal.as_deref(), Some("Update README.md"));
}

#[test]
fn plan_and_run_dry_run_require_config_with_runtime_root_id() -> Result<()> {
    use clap::{builder::Resettable, error::ErrorKind, FromArgMatches};

    // Keep the missing-config case independent of the caller's environment.
    let parser = Cli::command().mut_subcommand("plan", |plan| {
        plan.mut_arg("machine_global_config", |arg| arg.env(Resettable::Reset))
            .mut_arg("machine_global_runtime_root_id", |arg| {
                arg.env(Resettable::Reset)
            })
    });
    let config = ["--machine-global-config", "/srv/config.json"];
    let runtime = ["--machine-global-runtime-root-id", "runtime"];
    for command in [
        &["plan", "plan.json"][..],
        &["run", "--dry-run", "plan.json"],
        &["run", "plan.json", "--dry-run"],
    ] {
        let argv = ["mars"].into_iter().chain(command.iter().copied());
        let error = parser
            .clone()
            .try_get_matches_from(route_literal_instruction_args(argv.clone().chain(runtime)))
            .expect_err("plan runtime root ID requires machine-global config");
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        assert!(error.to_string().contains("--machine-global-config"));

        parser
            .clone()
            .try_get_matches_from(route_literal_instruction_args(argv.clone().chain(config)))?;
        let matches = parser
            .clone()
            .try_get_matches_from(route_literal_instruction_args(
                argv.chain(config).chain(runtime),
            ))?;
        let Command::Plan(args) = Cli::from_arg_matches(&matches)?.command else {
            panic!("expected plan command");
        };
        assert_eq!(
            args.machine_global_config.as_deref(),
            Some(Path::new(config[1]))
        );
        assert_eq!(
            args.machine_global_runtime_root_id.as_deref(),
            Some(runtime[1])
        );
    }
    Ok(())
}

#[test]
fn supervise_machine_global_binding_names_each_missing_flag() {
    let both = resolve_supervise_machine_global_binding(false, None, None)
        .expect_err("explicit run requires both flags");
    let both = both.to_string();
    assert!(both.contains("--machine-global-config"), "{both}");
    assert!(both.contains("--machine-global-runtime-root-id"), "{both}");

    let config = resolve_supervise_machine_global_binding(true, None, Some("runtime".to_string()))
        .expect_err("runtime root alone is incomplete");
    let config = config.to_string();
    assert!(
        config.contains("missing --machine-global-config"),
        "{config}"
    );

    let root = resolve_supervise_machine_global_binding(
        true,
        Some(PathBuf::from("/tmp/machine-global.json")),
        None,
    )
    .expect_err("config alone is incomplete");
    let root = root.to_string();
    assert!(
        root.contains("missing --machine-global-runtime-root-id"),
        "{root}"
    );
}

#[test]
fn supervise_feedback_parses_fake_and_rejects_git_forge() {
    let parsed = Cli::try_parse_from([
        "mars",
        "supervise",
        "feedback",
        "--run-id",
        "run-1",
        "--repo",
        ".",
        "--forge",
        "fake",
        "--dry-run",
        "--json",
    ])
    .expect("feedback command parses");
    let supervise = expect_supervise_command(parsed.command);
    let SuperviseSubcommand::Feedback(args) = supervise.command else {
        panic!("expected supervise feedback");
    };
    assert_eq!(args.run_id, "run-1");
    assert_eq!(args.repo, PathBuf::from("."));
    assert_eq!(args.forge, supervise::FeedbackForge::Fake);
    assert!(args.dry_run);
    assert!(args.json);

    let error = Cli::try_parse_from([
        "mars",
        "supervise",
        "feedback",
        "--run-id",
        "run-1",
        "--forge",
        "git",
    ])
    .expect_err("git is not a feedback forge");
    let rendered = error.to_string();
    assert!(
        rendered.contains("expected one of: fake, github"),
        "{rendered}"
    );
}
