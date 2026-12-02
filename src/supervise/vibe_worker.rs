//! Vibe admission contract for managed assignments.
//!
//! Vibe is admitted for exactly one shape: a direct execution-phase Worker with
//! the non-delegating terminal Worker category and no nested worker
//! assignments. Every other phase, role, category, or delegating shape is
//! refused here, before any launch is bound. The predicate is pure so the plan
//! validator, the launch binder, and the workspace binder all consult the same
//! rule, including when the effective runtime comes from the selector rather
//! than from `assignment.runtime`.

use anyhow::{bail, Result};

use super::{AssignmentPhase, OrchestratorAssignment, RoleCategory, SupervisorRuntime};

/// Live supervisor custody only. A public command/report cannot authorize a
/// resolution, and an unrelated Worker's completion cannot consume this entry.
pub(super) struct PendingCapacityRetry {
    record_index: usize,
    rejected_record: super::CommandRunRecord,
    failure: crate::external_agent::ProviderCapacityFailure,
    retry_attempt: usize,
    retry_prompt: std::path::PathBuf,
}

fn capacity_assignment_key(
    command: &super::ExternalAgentCommand,
) -> Option<(String, String, String)> {
    let identity = command.agent_lifecycle.as_ref()?;
    (identity.role == "worker").then(|| {
        (
            identity.run_id.clone(),
            identity.parent.clone().unwrap_or_default(),
            identity.task_id.clone(),
        )
    })
}

/// Called only after the retry's report, candidate and safety checks passed.
/// Failed attempt diagnostics and status are deliberately never rewritten.
pub(super) fn resolve_capacity_retry(
    outcome: &mut super::AssignmentExecutionOutcome,
    run: &super::ExternalAgentRun,
    command: &super::ExternalAgentCommand,
) {
    let Some(key) = capacity_assignment_key(command) else {
        return;
    };
    let Some(runtime) = command
        .invocation
        .adapter_id()
        .and_then(|id| id.to_runtime_id())
    else {
        return;
    };
    if !super::external_process_completed(run, runtime)
        || !super::external_containment_verified(run, runtime)
        || !run.environment_failures().is_empty()
        || !run.gate_denials().is_empty()
        || !run.sandbox_denials().is_empty()
        || run.external_side_effect_state().is_some()
    {
        return;
    }
    let Some(pending) = outcome.pending_capacity_retries.get(&key) else {
        return;
    };
    if command.assignment_process_launch_attempt != Some(pending.retry_attempt)
        || command.prompt != pending.retry_prompt
    {
        return;
    }
    let pending = outcome
        .pending_capacity_retries
        .remove(&key)
        .expect("checked pending retry");
    if let Some(record) = outcome.command_records.get_mut(pending.record_index) {
        if *record == pending.rejected_record {
            record.capacity_retry_recovered = Some(pending.failure);
        }
    }
}

pub(super) fn resolve_capacity_retry_for_worker_report(
    outcome: &mut super::AssignmentExecutionOutcome,
    run: &super::ExternalAgentRun,
    command: &super::ExternalAgentCommand,
    report: &super::WorkerReport,
) {
    // The Worker's acceptance bit cannot supply or withhold parent review
    // authority. Explicit rejection and all technical failures still bind.
    if !super::worker_technical_failure(report, &[]) {
        resolve_capacity_retry(outcome, run, command);
    }
}

pub(super) fn capacity_retry_artifact_path(path: &std::path::Path) -> std::path::PathBuf {
    // A directory component cannot collide with any valid authored Worker id.
    path.parent()
        .unwrap_or(std::path::Path::new(""))
        .join("capacity-retry-1")
        .join(path.file_name().unwrap_or_default())
}

#[cfg(test)]
pub(super) fn retain_vibe_worker_run_for_test(
    run: &mut super::ExternalAgentRun,
    command: &super::ExternalAgentCommand,
    capacity: bool,
) -> Result<()> {
    run.retain_vibe_fixture_for_test(
        command,
        Some(br#"{"usage":{"input_tokens":10,"output_tokens":4,"cached_input_tokens":0,"total_tokens":14}}"#),
        b"{\"type\":\"message\",\"role\":\"assistant\",\"generationStatus\":\"completed\",\"content\":[{\"type\":\"text\",\"text\":\"done\"}]}\n",
    )?;
    if capacity {
        run.exit_code = Some(2);
        run.output_last_message = None;
        run.retain_provider_capacity_fixture_for_test(br#"{"raw_status_code":429,"code":"3505"}"#);
    }
    Ok(())
}

/// Consume the assignment's single capacity retry only after settlement and
/// verified containment. The caller also checks the assignment's safety gates.
pub(super) fn capacity_retry_event(
    run: &super::ExternalAgentRun,
    command: &super::ExternalAgentCommand,
    attempt: usize,
    new_dispatch_allowed: bool,
    used: &mut bool,
) -> Option<serde_json::Value> {
    if *used
        || !new_dispatch_allowed
        || run.held_provider_capacity_failure(command).is_none()
        || !super::external_containment_verified(run, SupervisorRuntime::Vibe)
        || run.timed_out
        || run.exit_code != Some(2)
        || run.stdout.raw_capture_truncated()
        || run.environment_failures().len() != 1
        // Capacity cannot override an unresolved safety or cleanup gate.
        || !run.gate_denials().is_empty()
        || !run.sandbox_denials().is_empty()
        || run.external_side_effect_state().is_some()
    {
        return None;
    }
    *used = true;
    Some(serde_json::json!({
        "scope": "attempt",
        "attempt": attempt,
        "reason": "transient_provider_capacity",
        "retry_path": "bounded_delay_then_reselect",
        "retry_delay_ms": 250,
        "retry_limit": 1,
        "provider_capacity_failure": run.provider_capacity_failure(),
    }))
}

/// All Worker routes call this after settlement, evidence retention and their
/// primary/candidate safety checks, before treating a rejected run as incomplete.
#[allow(clippy::too_many_arguments)]
pub(super) fn retry_capacity_failure(
    context: &super::AssignmentExecutionContext<'_, '_>,
    outcome: &mut super::AssignmentExecutionOutcome,
    worker_id: &str,
    parent_id: &str,
    attempt: usize,
    run: &super::ExternalAgentRun,
    command: &super::ExternalAgentCommand,
    same_attempt: bool,
    used: &mut bool,
) -> Result<bool> {
    if context.cancellation.is_cancelled() {
        return Ok(false);
    }
    let Some(event) = capacity_retry_event(
        run,
        command,
        attempt,
        context.budget_ledger.report()?.new_dispatch_allowed,
        used,
    ) else {
        return Ok(false);
    };
    let key = capacity_assignment_key(command)
        .filter(|(_, parent, worker)| parent == parent_id && worker == worker_id)
        .ok_or_else(|| anyhow::anyhow!("capacity retry requires the exact Worker lifecycle"))?;
    let record_index = outcome
        .command_records
        .len()
        .checked_sub(1)
        .ok_or_else(|| anyhow::anyhow!("capacity retry has no retained rejected command"))?;
    let rejected_record =
        super::command_record_from_external_for_runtime(run, command, SupervisorRuntime::Vibe);
    if outcome.command_records[record_index] != rejected_record
        || outcome.pending_capacity_retries.contains_key(&key)
    {
        bail!("capacity retry rejected command custody mismatch");
    }
    super::record_shared_orchestration_event(
        context.artifacts,
        worker_id,
        Some(parent_id),
        super::OrchestrationRole::Worker,
        super::OrchestrationEventKind::Reject,
        event,
    )?;
    outcome.pending_capacity_retries.insert(
        key,
        PendingCapacityRetry {
            record_index,
            rejected_record,
            failure: run
                .held_provider_capacity_failure(command)
                .expect("eligibility checked")
                .clone(),
            retry_attempt: if same_attempt {
                attempt
            } else {
                attempt.saturating_add(1)
            },
            retry_prompt: if same_attempt {
                capacity_retry_artifact_path(&command.prompt)
            } else {
                command.prompt.with_file_name(format!(
                    "{worker_id}.attempt-{}.prompt.md",
                    attempt.saturating_add(1)
                ))
            },
        },
    );
    outcome
        .health_signals
        .push(super::SwarmHealthSignal::AssignmentOutcome(
            super::AssignmentHealthOutcome::Retried,
        ));
    std::thread::sleep(std::time::Duration::from_millis(250));
    Ok(!context.cancellation.is_cancelled())
}

pub(super) fn reselect_capacity_worker(
    context: &super::AssignmentExecutionContext<'_, '_>,
    outcome: &mut super::AssignmentExecutionOutcome,
    policy: &mut super::AssignmentBudgetPolicy,
    worker_id: &str,
    attempt: usize,
) -> Result<()> {
    let decisions = policy.reselect(
        context.options.runtime,
        context.runtime_model_catalog,
        super::SelectorReselectionRequest {
            roles: &[super::AgentRole::Worker],
            assignment_id: Some(worker_id),
            attempt,
            primary_cause: super::SupervisorSelectionEventCause::Retry,
            retry_count: 1,
            budget_signal: crate::selection::BudgetSignal::Continue,
            environment_rejections: &[],
        },
    )?;
    outcome.selection_decisions.extend(decisions);
    Ok(())
}

/// Refuse every Vibe assignment that is not a direct execution-phase
/// non-delegating terminal Worker.
///
/// Non-Vibe runtimes are a no-op: their admission stays with the runtime that
/// owns them. A `None` runtime is also a no-op, because the Codex default is
/// applied later by the caller.
pub(super) fn validate_assignment(
    assignment: &OrchestratorAssignment,
    runtime: SupervisorRuntime,
) -> Result<()> {
    if runtime != SupervisorRuntime::Vibe {
        return Ok(());
    }
    let direct_execution_worker = assignment.phase == AssignmentPhase::Execution
        && assignment.role == super::AgentRole::Worker
        && assignment.effective_role_category() == RoleCategory::NonDelegatingTerminalWorker
        && assignment.worker_assignments.is_empty();
    if !direct_execution_worker {
        bail!(
            "{}: Vibe is admitted only for a direct execution-phase, non-delegating terminal Worker \
             with no nested worker assignments; assignment '{}' is phase '{}', role '{}', category \
             '{}' with {} nested worker assignment(s)",
            crate::external_agent::WRITABLE_VIBE_TERMINAL_WORKER_REQUIRED,
            assignment.id,
            match assignment.phase {
                AssignmentPhase::Planning => "planning",
                AssignmentPhase::Execution => "execution",
            },
            assignment.role.as_str(),
            assignment.effective_role_category().as_str(),
            assignment.worker_assignments.len()
        );
    }
    Ok(())
}

/// Refuse a Vibe Worker under a runtime-native child bridge.
///
/// A runtime-native bridge launches its terminal workers inside the enclosing
/// child session and cannot run Vibe, so the refusal is explicit rather than a
/// silent fallthrough into another runtime arm. Managed parent cycles launch
/// Vibe Workers through MACO's contained terminal Worker runner instead (#1051).
pub(super) fn refuse_nested_worker_launch() -> Result<()> {
    bail!("Vibe is not admitted for Worker assignments under a runtime-native child bridge")
}

#[cfg(test)]
mod capacity_recovery_tests {
    use super::*;
    use crate::process_runner::{ContainmentBackend, SideEffectConfinementProfileKind};
    use crate::runtime_adapter::RuntimeAdapterConfig;
    use crate::supervise::*;

    fn command(worker: &str, attempt: usize) -> ExternalAgentCommand {
        let mut command = ExternalAgentCommand::codex(
            "vibe-fixture",
            "/workspace",
            format!("/private/{worker}.attempt-{attempt}.prompt.md"),
            "/private/log",
            "/private/report",
            std::time::Duration::from_secs(1),
        )
        .with_runtime_adapter(
            SupervisorRuntime::Vibe,
            RuntimeAdapterConfig::defaults(SupervisorRuntime::Vibe),
        )
        .with_model_selection(Some("fixture-model".into()), None)
        .with_agent_lifecycle("/workspace", "worker", "vibe-capacity-finalization", worker)
        .with_agent_parent("parent");
        command.assignment_process_launch_attempt = Some(attempt);
        command
    }

    fn run(command: &ExternalAgentCommand, capacity: Option<&[u8]>) -> ExternalAgentRun {
        let mut run = deterministic_fake_run(command, b"done".to_vec());
        run.publishable = true;
        run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
            ContainmentBackend::SystemdUserService,
        ));
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex,
        ));
        retain_vibe_worker_run_for_test(&mut run, command, false).unwrap();
        if let Some(payload) = capacity {
            run.exit_code = Some(2);
            run.retain_provider_capacity_fixture_for_test(payload);
        }
        run
    }

    fn rejected_attempt(payload: &[u8]) -> AssignmentExecutionOutcome {
        let rejected_command = command("worker", 1);
        let rejected_run = run(&rejected_command, Some(payload));
        assert!(
            capacity_retry_event(&rejected_run, &rejected_command, 1, true, &mut false).is_some()
        );
        let record = command_record_from_external_for_runtime(
            &rejected_run,
            &rejected_command,
            SupervisorRuntime::Vibe,
        );
        let pending = PendingCapacityRetry {
            record_index: 0,
            rejected_record: record.clone(),
            failure: rejected_run
                .held_provider_capacity_failure(&rejected_command)
                .unwrap()
                .clone(),
            retry_attempt: 2,
            retry_prompt: command("worker", 2).prompt,
        };
        AssignmentExecutionOutcome {
            command_records: vec![record],
            pending_capacity_retries: [(
                capacity_assignment_key(&rejected_command).unwrap(),
                pending,
            )]
            .into(),
            ..Default::default()
        }
    }

    #[test]
    fn vibe_capacity_retry_finalization_preserves_diagnostics_and_recovers_only_success() {
        for payload in [
            &br#"{"status":429,"code":"3505"}"#[..],
            &br#"{"error":"backend_out_of_capacity"}"#[..],
        ] {
            for repeated_failure in [false, true] {
                let mut outcome = rejected_attempt(payload);
                let original = outcome.command_records[0].clone();
                let retry_command = command("worker", 2);
                let retry_run = run(&retry_command, repeated_failure.then_some(payload));
                outcome
                    .command_records
                    .push(command_record_from_external_for_runtime(
                        &retry_run,
                        &retry_command,
                        SupervisorRuntime::Vibe,
                    ));
                let raw_worker: WorkerReport = serde_json::from_value(serde_json::json!({
                    "id":"worker", "role":"worker", "assigned_paths":["README.md"],
                    "commands_run":[], "environment_failures":[], "files_changed":[],
                    "validation_results":[], "findings":[], "accepted":false,
                    "rejected":false, "status":"succeeded",
                    "remaining_risk":"awaits parent review", "next_safe_action":"review"
                }))
                .unwrap();
                resolve_capacity_retry_for_worker_report(
                    &mut outcome,
                    &retry_run,
                    &retry_command,
                    &raw_worker,
                );
                assert!(!raw_worker.accepted, "raw acceptance must stay unchanged");
                let run_id = RunId::new("vibe-capacity-finalization").unwrap();
                let mut report = super::super::tests::artifact_test_final_report(&run_id);
                // The scheduler derives its terminal result from this same aggregate.
                report.environment_failures =
                    aggregate_environment_failures(&outcome.command_records, &[]);
                report.success = report.environment_failures.is_empty();
                report.commands_run = outcome.command_records;
                enforce_supervisor_final_environment_failure_outcome(&mut report);
                // Exercise the production reporting finalization boundary on
                // every platform, without weakening platform storage admission.
                let finalized: SupervisorFinalReport =
                    serde_json::from_slice(&encode_final_report(&report).unwrap()).unwrap();
                #[cfg(target_os = "linux")]
                let finalized = {
                    let (_temp, repo) = super::super::tests::injected_repository();
                    let mut writer = ArtifactRunWriter::reserve(
                        &repo,
                        RunArtifactFamily::Supervise,
                        run_id.clone(),
                        "test",
                    )
                    .unwrap();
                    write_final_report(&mut writer, &report).unwrap();
                    writer
                        .finalize(
                            RunArtifactFamily::Supervise.final_report_relative_path(),
                            report.success,
                        )
                        .unwrap();
                    let reader =
                        ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)
                            .unwrap();
                    let authenticated = read_supervisor_final_report(&reader).unwrap();
                    assert_eq!(authenticated, finalized);
                    authenticated
                };
                assert_eq!(finalized.success, !repeated_failure);
                assert_eq!(
                    finalized.status,
                    if repeated_failure {
                        ReviewStatus::Failed
                    } else {
                        ReviewStatus::Succeeded
                    }
                );
                assert_eq!(finalized.environment_failures.is_empty(), !repeated_failure);
                assert_eq!(
                    finalized.commands_run[0].environment_failures,
                    original.environment_failures
                );
                assert_eq!(finalized.commands_run[0].error, original.error);
                assert_eq!(finalized.commands_run[0].status, ReviewStatus::Failed);
                assert_eq!(
                    finalized.commands_run[0].capacity_retry_recovered.is_some(),
                    !repeated_failure
                );
                // Encoding a collected report normalizes it again; resolution
                // and diagnostic retention must survive that second boundary.
                let collected: SupervisorFinalReport =
                    serde_json::from_slice(&encode_final_report(&finalized).unwrap()).unwrap();
                assert_eq!(collected, finalized);
            }
        }
    }

    #[test]
    fn vibe_capacity_retry_resolution_refuses_foreign_late_and_gate_denied_success() {
        let payload = br#"{"status":429,"code":"3505"}"#;
        for case in [
            "foreign-worker",
            "foreign-parent",
            "foreign-run",
            "later-cycle",
            "wrong-prompt",
            "gate-denied",
            "timeout",
        ] {
            let mut outcome = rejected_attempt(payload);
            let mut retry_command = command("worker", 2);
            match case {
                "foreign-worker" => {
                    retry_command.agent_lifecycle.as_mut().unwrap().task_id = "other".into()
                }
                "foreign-parent" => {
                    retry_command.agent_lifecycle.as_mut().unwrap().parent = Some("other".into())
                }
                "foreign-run" => {
                    retry_command.agent_lifecycle.as_mut().unwrap().run_id = "other".into()
                }
                "later-cycle" => retry_command.assignment_process_launch_attempt = Some(3),
                "wrong-prompt" => retry_command.prompt = "/private/other.prompt.md".into(),
                _ => {}
            }
            let mut retry_run = run(&retry_command, None);
            if case == "gate-denied" {
                retry_run.retain_gate_denial_for_test(
                    GateDenial::from_destructive_active_claim_intersection(
                        "capacity-cleanup",
                        "worker",
                        crate::protected_path::DeclaredPathCoordinate::new(
                            "runtime",
                            std::path::Path::new("output").join("staging"),
                        )
                        .unwrap(),
                        crate::protected_path::DeclaredPathCoordinate::new("runtime", "output")
                            .unwrap(),
                    )
                    .unwrap(),
                );
            }
            if case == "timeout" {
                retry_run.timed_out = true;
            }
            resolve_capacity_retry(&mut outcome, &retry_run, &retry_command);
            assert!(
                outcome.command_records[0]
                    .capacity_retry_recovered
                    .is_none(),
                "accepted {case}"
            );
            assert!(!aggregate_environment_failures(&outcome.command_records, &[]).is_empty());
        }
    }

    #[test]
    fn vibe_direct_capacity_retry_journal_paths_are_distinct() {
        let original = worker_execution_journal_evidence_relative("worker", "worker");
        assert!(direct_worker_attempt_journal_root("worker", 1).is_none());
        let retry = direct_worker_attempt_journal_root("worker", 2)
            .unwrap()
            .join(worker_execution_journal_file_name("worker"));
        assert_ne!(retry, original);
        assert_eq!(
            retry,
            std::path::Path::new("logs/workers/worker/attempt-2/worker.jsonl")
        );
        assert_ne!(
            direct_worker_attempt_journal_root("worker", 2),
            direct_worker_attempt_journal_root("worker", 3),
        );
        assert_ne!(
            direct_worker_attempt_journal_root("worker", 2),
            direct_worker_attempt_journal_root("other-worker", 2),
        );
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "authenticated journal retention requires qualified Linux no-follow safe-root handles"
    )]
    fn vibe_direct_capacity_retry_retains_both_trusted_journals() {
        let (_temp, repo) = super::super::tests::injected_repository();
        let run_id = RunId::new("vibe-journal-retry").unwrap();
        let mut writer =
            ArtifactRunWriter::reserve(&repo, RunArtifactFamily::Supervise, run_id.clone(), "test")
                .unwrap();
        let assignment: OrchestratorAssignment = serde_json::from_value(serde_json::json!({
            "id":"worker", "phase":"execution", "role":"worker",
            "role_category":"non_delegating_terminal_worker", "assigned_paths":["README.md"]
        }))
        .unwrap();
        let mut retained = Vec::new();
        for attempt in [1, 2] {
            let incoming = writer
                .create_scratch_dir(format!("journal-attempt-{attempt}"))
                .unwrap();
            let mut bytes = Vec::new();
            append_worker_execution_journal_record(
                &mut bytes,
                &WorkerExecutionJournalEntry {
                    command: vec![format!("attempt-{attempt}-validation")],
                    cwd: repo.clone(),
                    start_timestamp: "2026-12-03T00:00:00Z".into(),
                    end_timestamp: "2026-12-03T00:00:01Z".into(),
                    changed_paths: Vec::new(),
                    observation: None,
                },
            )
            .unwrap();
            let command = command("worker", attempt);
            let mut run = run(&command, None);
            run.replace_worker_journal_artifacts(vec![
                crate::external_agent::WorkerJournalArtifactCapture {
                    worker_id: "worker".into(),
                    path: incoming
                        .path()
                        .join(worker_execution_journal_incoming_relative_for_id("worker")),
                    command_binding: None,
                    status: crate::external_agent::WorkerJournalArtifactCaptureStatus::Loaded(
                        bytes.clone(),
                    ),
                },
            ]);
            let root = direct_worker_attempt_journal_root("worker", attempt);
            let evidence = import_worker_execution_journals_at(
                &mut writer,
                &assignment,
                &incoming,
                &run,
                root.as_deref(),
            )
            .unwrap();
            let evidence = &evidence["worker"];
            assert!(matches!(
                evidence.status,
                WorkerExecutionJournalStatus::Loaded(_)
            ));
            retained.push((evidence.evidence_relative_path.clone(), bytes));
            writer.discard_scratch(&incoming).unwrap();
        }
        assert_ne!(retained[0].0, retained[1].0);
        assert_eq!(
            retained[0].0,
            std::path::Path::new("logs/workers/worker/worker.jsonl")
        );
        assert_eq!(
            retained[1].0,
            std::path::Path::new("logs/workers/worker/attempt-2/worker.jsonl")
        );
        let report = super::super::tests::artifact_test_final_report(&run_id);
        write_final_report(&mut writer, &report).unwrap();
        writer
            .finalize(
                RunArtifactFamily::Supervise.final_report_relative_path(),
                true,
            )
            .unwrap();
        let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id).unwrap();
        for (path, expected) in retained {
            assert_eq!(reader.read(path).unwrap(), expected);
        }
    }

    #[test]
    fn vibe_capacity_recovery_is_rejected_in_child_reports() {
        let mut outcome = rejected_attempt(br#"{"status":429}"#);
        let retry_command = command("worker", 2);
        resolve_capacity_retry(&mut outcome, &run(&retry_command, None), &retry_command);
        let worker: WorkerReport = serde_json::from_value(serde_json::json!({
            "id":"worker", "role":"worker", "assigned_paths":["README.md"],
            "commands_run":outcome.command_records, "environment_failures":[],
            "files_changed":[], "validation_results":[], "findings":[],
            "accepted":true, "rejected":false, "status":"succeeded",
            "remaining_risk":"none", "next_safe_action":"review"
        }))
        .unwrap();
        let bytes = serde_json::to_vec(&worker).unwrap();
        let error =
            read_worker_report(Some(&bytes), std::path::Path::new("worker.json")).unwrap_err();
        assert!(error
            .to_string()
            .contains("supervisor-owned capacity retry recovery"));
        let mut child = direct_worker_report_envelope(worker);
        child.role = AgentRole::ChildOrchestrator;
        let bytes = serde_json::to_vec(&child).unwrap();
        assert!(read_child_report(Some(&bytes), std::path::Path::new("child.json")).is_err());
        // Native researcher and supervisor-parsed continuations pass the same
        // collection boundary even when they do not use the raw child reader.
        child.role = AgentRole::Researcher;
        reject_child_asserted_capacity_retry_recovery(
            std::path::Path::new("researcher.json"),
            &mut child,
        );
        assert!(child
            .commands_run
            .iter()
            .chain(
                child
                    .worker_reports
                    .iter()
                    .flat_map(|worker| &worker.commands_run)
            )
            .all(|record| record.capacity_retry_recovered.is_none()));
        assert!(child.findings.iter().any(|finding| finding
            .message
            .contains("supervisor-owned capacity retry recovery")));
        enforce_orchestrator_environment_failure_outcome(&mut child);
        assert!(report_failed(&child));
        assert!(!aggregate_environment_failures(&[], &[child]).is_empty());
        let schema = schema_artifacts::codex_response_format_schema(
            schema_artifacts::terminal_worker_output_schema_value(),
        )
        .unwrap();
        assert!(schema["properties"]["commands_run"]["items"]["properties"]
            .get("capacity_retry_recovered")
            .is_none());
    }

    #[test]
    fn vibe_capacity_recovery_cannot_hide_noncapacity_or_additional_failures() {
        let payload = br#"{"status":429,"code":"3505"}"#;
        let mut outcome = rejected_attempt(payload);
        let retry_command = command("worker", 2);
        resolve_capacity_retry(&mut outcome, &run(&retry_command, None), &retry_command);
        let recovered = outcome.command_records[0].clone();
        for mixed_failure in [false, true] {
            let mut record = recovered.clone();
            let mut failure = record.environment_failures[0].clone();
            failure.category = EnvironmentFailureCategory::ProbeFailed;
            if mixed_failure {
                record.environment_failures.push(failure);
            } else {
                record.environment_failures[0] = failure;
            }
            assert!(!aggregate_environment_failures(&[record], &[]).is_empty());
        }
    }
}
