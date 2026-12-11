use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::external_agent::vibe_tests::{run_loopback_vibe_fixture, LOOPBACK_FIXTURE_KEY};
use crate::machine_global::MachineGlobalRetentionBinding;
use crate::supervise::*;

const REJECTION: &str =
    r#"{"object":"error","type":"backend_out_of_capacity","code":"3505","raw_status_code":429}"#;

// A Vibe wire-contract double. Use the production adapter's argv and private
// export directory and produce the SDK's error envelope from actual HTTP I/O.
// No provider binary, HTTP proxy, DNS, or external endpoint is involved.
const CLIENT: &str = r#"#!/bin/bash
set -eu
umask 077
port=__PORT__
output=
prompt=
while (($#)); do
    case "$1" in
        --output-dir) output=$2; shift ;;
        --prompt-file) prompt=$2; shift ;;
    esac
    shift
done
[[ -d $output && -s $prompt ]]

request() {
    local protocol reason header
    exec 3<>"/dev/tcp/127.0.0.1/$port"
    printf 'GET /%s HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n' "$1" "$MISTRAL_API_KEY" >&3
    read -r protocol status reason <&3
    [[ $protocol = HTTP/1.1 ]]
    while IFS= read -r header <&3 && [[ $header != $'\r' ]]; do :; done
    IFS= read -r body <&3
    exec 3>&-
}

request usage
[[ $status = 200 ]]
printf '%s\n' "$body" > "$output/export.json"
request rejection
[[ $status = 429 ]]
printf 'API error occurred: Status %s. Body: %s\n' "$status" "$body" >&2
exit 2
"#;

fn serve_loopback(listener: TcpListener, finished: &AtomicBool) -> Result<usize> {
    let replies = [
        (
            "usage",
            "200 OK",
            r#"{"usage":{"input_tokens":11,"output_tokens":7,"cached_input_tokens":3,"total_tokens":18}}"#,
        ),
        ("rejection", "429 Too Many Requests", REJECTION),
        (
            "usage",
            "200 OK",
            r#"{"usage":{"input_tokens":13,"output_tokens":9,"cached_input_tokens":4,"total_tokens":22}}"#,
        ),
        ("rejection", "429 Too Many Requests", REJECTION),
    ];
    let auth_header = format!("Authorization: Bearer {LOOPBACK_FIXTURE_KEY}\r\n");
    let deadline = std::time::Instant::now() + Duration::from_secs(45);
    let mut completed = 0;
    loop {
        let (mut stream, peer) = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if finished.load(Ordering::Acquire) {
                    return Ok(completed);
                }
                if std::time::Instant::now() >= deadline {
                    bail!("loopback fixture exceeded its deadline");
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let (path, status, body) = replies.get(completed).context("unexpected extra request")?;
        assert!(peer.ip().is_loopback());
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut reader = BufReader::new((&stream).take(2048));
        let mut line = String::new();
        reader.read_line(&mut line)?;
        assert!(line == format!("GET /{path} HTTP/1.1\r\n"));
        let mut authorized = false;
        loop {
            line.clear();
            if reader.read_line(&mut line)? == 0 {
                bail!("incomplete loopback request headers");
            }
            if line == "\r\n" {
                break;
            }
            authorized |= line == auth_header;
        }
        assert!(
            authorized,
            "loopback fixture requires the synthetic credential"
        );
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}\n",
            body.len() + 1
        )?;
        completed += 1;
    }
}

fn fixture_retention(root: &Path, run_id: &RunId) -> Result<MachineGlobalRetentionBinding> {
    let state = root.join("retention-state");
    let runtime = root.join("retention-runtime");
    for path in [&state, &runtime] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    let config = root.join("retention.json");
    fs::write(
        &config,
        serde_json::to_vec(&json!({
            "version": 1,
            "state_root": state,
            "roots": [{
                "id": "runtime", "path": runtime, "protected_paths": [],
                "quarantine_grace_seconds": 60,
            }],
        }))?,
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    Ok(MachineGlobalRetentionBinding {
        config,
        root_id: "runtime".into(),
        owner: "mars-supervise-test".into(),
        correction_correlation_id: run_id.as_str().into(),
    })
}

#[test]
#[ignore = "qualification test requires a verified Linux systemd user scope and sandbox"]
fn vibe_worker_loopback_http_429_retries_once_and_settles_reported_usage() -> Result<()> {
    let (temp, repo) = tests::injected_repository();
    let root = temp.path().canonicalize()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    let program = root.join("vibe-http-fixture");
    fs::write(
        &program,
        CLIENT.replace("__PORT__", &listener.local_addr()?.port().to_string()),
    )?;
    fs::set_permissions(&program, fs::Permissions::from_mode(0o700))?;

    let loaded = parse_supervisor_plan_with_consultant(
        &json!({
            "task": "Exercise transient provider rejection on one terminal Worker.",
            "max_depth": 2, "max_child_assignments": 1, "max_child_retries": 0,
            "max_gate_corrections": 0, "child_timeout_seconds": 15,
            "semantic_coordination": "off",
            "role_models": {"worker": {"model": "fixture-vibe-model"}},
            "assignments": [{
                "id": "worker", "phase": "execution", "runtime": "vibe", "role": "worker",
                "role_category": "non_delegating_terminal_worker", "assigned_paths": ["README.md"],
            }],
        })
        .to_string(),
    )?;
    let plan = &loaded.plan;
    let assignment = &plan.assignments[0];
    let run_id = RunId::new("vibe-worker-loopback-429")?;
    let options = SupervisorRunOptions {
        repo: repo.clone(),
        plan_file: root.join("plan.json"),
        run_id: run_id.clone(),
        parent_node: None,
        runtime: SupervisorRuntime::Vibe,
        codex_bin: program.clone(),
        allow_dirty_primary: false,
        allow_live_run_collision: false,
        development_codex_network: false,
        admission_overrides: SupervisorAdmissionConfig::default(),
        budget_overrides: RunBudgetLimits::default(),
        budget_max_duration_seconds: None,
        machine_global_retention: Some(fixture_retention(&root, &run_id)?),
    };
    let _runtime = runtime_executables::bind_new(&repo, &run_id, options.runtime, &program, &[])?;
    let mut writer =
        ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Supervise, run_id.clone(), "test")?;
    let metadata = SupervisorPlanMetadata {
        assignment_schedule: vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }],
        ..Default::default()
    };
    schema_artifacts::write_plan_snapshot(
        &mut writer,
        Path::new("assignments/supervisor-plan.json"),
        plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &metadata,
    )?;
    messaging_bridge::initialize_supervisor_messaging_session(&mut writer, plan, &metadata)?;
    let run_dir = writer.run_dir().to_path_buf();
    let dirs = RunDirs::for_writer(&writer);
    schema_artifacts::write_worker_schema(
        &mut writer,
        Path::new("schemas/worker-report.schema.json"),
    )?;
    schema_artifacts::write_orchestrator_schema(
        &mut writer,
        Path::new("schemas/orchestrator-review-report.schema.json"),
    )?;
    schema_artifacts::write_auditor_schema(
        &mut writer,
        Path::new("schemas/auditor-report.schema.json"),
    )?;
    let mut journal = initialize_orchestration_event_journal(&repo, &run_id, None);
    assert!(journal.is_some());
    let mut kpis = AutonomyKpiCollector::default();
    let artifacts = Mutex::new(SharedSupervisorArtifacts {
        writer: &mut writer,
        journal: &mut journal,
        autonomy_kpis: &mut kpis,
        checkpoint: None,
    });
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(1_000_000),
        ..Default::default()
    })?;
    let launch = |command: &ExternalAgentCommand,
                  cancellation: &ProcessCancellation,
                  review: Option<ExternalPreActionReviewRuntime<'_>>| {
        assert!(review.is_none());
        assert_eq!(command.program, program);
        assert_eq!(command.model.as_deref(), Some("fixture-vibe-model"));
        let expected_usage = match command.assignment_process_launch_attempt {
            Some(1) => 18,
            Some(2) => {
                let settled = ledger.report().expect("budget before retry dispatch");
                assert_eq!(settled.consumed.tokens, 18);
                assert!(settled.usage_complete);
                assert!(settled.new_dispatch_allowed);
                22
            }
            _ => panic!("unexpected Worker attempt"),
        };
        let run = run_loopback_vibe_fixture(command, cancellation);
        assert_eq!(
            run.exit_code,
            Some(2),
            "adapter failed before HTTP rejection: {:?}",
            run.error
        );
        let failure = run
            .provider_capacity_failure()
            .expect("typed HTTP rejection");
        assert_eq!(failure.raw_http_status, Some(429));
        assert_eq!(failure.provider_error_code.as_deref(), Some("3505"));
        assert!(external_containment_verified(&run, SupervisorRuntime::Vibe));
        assert!(run.scratch_quiescence_verified());
        let (usage, complete) = run.vibe_usage(command).expect("parent-held usage export");
        assert!(complete);
        assert_eq!(usage.total_tokens, expected_usage);
        run
    };
    let manager = WorktreeManager::new(&repo);
    let cleanliness = manager.acquire_repository_cleanliness()?;
    let context = AssignmentExecutionContext {
        index: 0,
        concurrent_mode: false,
        plan,
        requested_plan: plan,
        execution_target: None,
        budget_config: &SupervisorBudgetConfig::default(),
        consultant: &loaded.consultant,
        assignment_metadata: &loaded.assignment_metadata,
        assignment,
        evidence_only_reaudit: None,
        options: &options,
        repo: &repo,
        run_dir: &run_dir,
        dirs: &dirs,
        execution_runtime: SupervisorExecutionRuntime::Verified,
        worktree_creation: SupervisorWorktreeCreation::Bound(&cleanliness),
        manager: &manager,
        reused: false,
        sync_store: &SyncStore::open(&repo)?,
        semantic_store: &SemanticIntentStore::open(&repo)?,
        prepared_semantic_token: None,
        prepared_semantic_findings: &[],
        prepared_semantic_signals: &[],
        prepared_semantic_failed: false,
        assignment_schedule: &metadata.assignment_schedule,
        field_guide: &SupervisorFieldGuidePrompt::empty()?,
        serial_semantic_warn_intents: None,
        semantic_block_order: None,
        semantic_block_gate: None,
        artifacts: &artifacts,
        budget_ledger: &ledger,
        budget_policy: AssignmentBudgetPolicy::default(),
        admission_commit: None,
        runtime_model_catalog: &RuntimeModelCatalog::OperatorDeclared,
        cancellation: ProcessCancellation::new(),
        external_runner: &launch,
    };

    let finished = AtomicBool::new(false);
    let (outcome, requests) = std::thread::scope(|scope| {
        let server = scope.spawn(|| serve_loopback(listener, &finished));
        let outcome = assignment_execution::execute_supervisor_assignment(context);
        finished.store(true, Ordering::Release);
        (outcome, server.join().expect("loopback stub panicked"))
    });
    assert!(outcome.fatal_error.is_none(), "{:?}", outcome.fatal_error);
    assert_eq!(
        requests?, 4,
        "each launch must receive one usage and one rejection response"
    );
    assert_eq!(outcome.command_records.len(), 2);
    assert!(outcome.assignment_failed);
    assert!(!outcome.external_containment_failed);
    for record in &outcome.command_records {
        assert_eq!(record.exit_code, Some(2));
        assert_eq!(record.environment_failures.len(), 1);
        assert_eq!(
            record.environment_failures[0].category,
            EnvironmentFailureCategory::NetworkUnavailable
        );
        assert!(record.environment_failures[0]
            .summary
            .contains("transient provider capacity"));
        assert!(record.environment_failures[0].summary.contains("3505"));
        assert!(record.capacity_retry_recovered.is_none());
    }
    let report = outcome
        .report
        .context("repeated rejection must produce an assignment report")?;
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(report
        .environment_failures
        .iter()
        .any(|failure| failure.summary.contains("3505")));

    let budget = ledger.report()?;
    assert_eq!(budget.consumed.tokens, 40);
    assert_eq!(budget.active_reservations, 0);
    assert!(budget.usage_complete);
    assert!(budget.new_dispatch_allowed);
    assert_ne!(budget.action, BudgetAction::OwnerEscalation);
    assert!(!budget.reasons.contains(&BudgetReason::MissingPricing));
    assert!(!budget
        .reasons
        .contains(&BudgetReason::EstimatedProviderUsage));

    let events =
        fs::read_to_string(run_dir.join(crate::orchestration_event::ORCHESTRATION_EVENT_PATH))?;
    let retry_events = events
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<serde_json::Result<Vec<_>>>()?;
    let retry_events = retry_events
        .iter()
        .map(|event| &event["payload"])
        .filter(|payload| payload["reason"] == "transient_provider_capacity")
        .collect::<Vec<_>>();
    assert_eq!(retry_events.len(), 1);
    let event = retry_events[0];
    assert_eq!(event["attempt"], 1);
    assert_eq!(event["retry_path"], "bounded_delay_then_reselect");
    assert_eq!(event["retry_delay_ms"], 250);
    assert_eq!(event["retry_limit"], 1);
    assert_eq!(event["provider_capacity_failure"]["raw_http_status"], 429);
    assert_eq!(
        event["provider_capacity_failure"]["provider_error_code"],
        "3505"
    );
    Ok(())
}
