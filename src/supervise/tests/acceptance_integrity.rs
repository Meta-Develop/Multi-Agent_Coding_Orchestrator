use super::*;

#[cfg(unix)]
#[test]
fn deepseek_cited_capture_to_researcher_acceptance_requires_successful_exact_read() {
    use crate::external_agent::deepseek_tests::{capture, command, fixture_events, stream};
    let (temp, repo_path) = injected_repository();
    for root in [".mars", ".mars-cache", ".codex", ".agents"] {
        fs::create_dir_all(repo_path.join(root)).unwrap();
    }
    let mut assignment = injected_assignment(false);
    assignment.role = AgentRole::Researcher;
    assignment.role_category = Some(RoleCategory::ReadOnlyResearcher);
    assignment.worker_assignments.clear();
    assignment.assigned_paths = vec![PathBuf::from("README.md")];
    let mut child = injected_child_report(&assignment);
    child.role = AgentRole::Researcher;
    child.worker_reports.clear();
    child.audit_reports.clear();
    child.files_changed.clear();
    child.commands_run.clear();
    child.validation_results.clear();
    let mut wire = serde_json::to_value(&child).unwrap();
    wire["read_only"] = json!(true);
    wire["no_further_delegation"] = json!(true);
    for case in [
        "valid",
        "failed-bash",
        "wrong-path",
        "relative-read",
        "failed-read",
        "missing-result",
        "truncated-call",
        "truncated-result",
        "duplicate-call",
        "duplicate-result",
        "wrong-result-id",
        "nonzero",
        "stream-truncated",
        "observed-diff",
        "claimed-shell",
        "truncated-progress",
    ] {
        let root = temp.path().join(case);
        fs::create_dir(&root).unwrap();
        let mut command = command(&root).unwrap();
        command.cwd = repo_path.clone();
        let mut events = fixture_events();
        events[0]["cwd"] = json!(repo_path);
        let call = events
            .iter()
            .position(|e| e["type"] == "tool_call")
            .unwrap();
        let result = call + 1;
        events[call]["input"] = json!({"file_path": repo_path.join("README.md")});
        match case {
            "failed-bash" => {
                events[call]["tool"] = json!("bash");
                events[call]["input"] = json!({"command":"echo README.md"});
                events[result]["status"] = json!("error");
            }
            "wrong-path" => {
                events[call]["input"] = json!({"file_path":repo_path.join("other-README.md")})
            }
            "relative-read" => events[call]["input"] = json!({"file_path":"README.md"}),
            "failed-read" => events[result]["status"] = json!("error"),
            "missing-result" => {
                events.remove(result);
            }
            "truncated-call" => events[call]["truncated"] = json!(true),
            "truncated-result" => events[result]["truncated"] = json!(true),
            "duplicate-call" => events.insert(call, events[call].clone()),
            "duplicate-result" => events.insert(result, events[result].clone()),
            "wrong-result-id" => events[result]["callId"] = json!("unmatched"),
            "truncated-progress" => {
                events[call - 1] =
                    json!({"type":"thinking","text":"bounded progress","truncated":true})
            }
            _ => {}
        }
        let mut report_wire = wire.clone();
        if case == "claimed-shell" {
            report_wire["commands_run"] = json!([injected_command_record()]);
        }
        events.last_mut().unwrap()["text"] = json!(report_wire.to_string());
        let run = capture(
            &command,
            stream(&events),
            case == "stream-truncated",
            if case == "nonzero" { 1 } else { 0 },
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        let changed = if case == "observed-diff" {
            assignment.assigned_paths.clone()
        } else {
            vec![]
        };
        let (report, problems) = collect_child_report_for_runtime(
            ChildReportCollectionContext {
                assignment: &assignment,
                assignment_metadata: &AssignmentMetadata::new(),
                report_path: &command.output_last_message,
                external_run: &run,
                external_command: &command,
                worktree_path: &repo_path,
                child_base_head: &injected_repository_head(&repo_path),
                observed_changed_paths: Some(&changed),
                worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
                evidence_only_source: None,
            },
            SupervisorRuntime::DeepSeek,
        );
        if matches!(case, "valid" | "truncated-progress") {
            assert!(problems.is_empty(), "{problems:?}");
            assert!(!report_failed(&report), "{:?}", report.findings);
            assert!(parent_auditor_required(&assignment, &report));
            let mut accepted = report;
            let mut audit = injected_auditor_report(&assignment, &accepted);
            audit.commands_run.push(injected_command_record());
            accepted.audit_reports.push(audit);
            validate_auditor_reports(&assignment, &command.output_last_message, &mut accepted);
            assert!(!report_failed(&accepted), "{:?}", accepted.findings);
        } else {
            assert!(report_failed(&report), "accepted {case}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn managed_parent_collection<'a>(
    assignment: &'a OrchestratorAssignment,
    metadata: &'a AssignmentMetadata,
    report_path: &'a Path,
    external_run: &'a ExternalAgentRun,
    external_command: &'a ExternalAgentCommand,
    worktree_path: &'a Path,
    child_base_head: &'a git2::Oid,
    journals: &'a WorkerExecutionJournalEvidenceSet,
    observed_changed_paths: Option<&'a [PathBuf]>,
) -> ChildReportCollectionContext<'a> {
    ChildReportCollectionContext {
        assignment,
        assignment_metadata: metadata,
        report_path,
        external_run,
        external_command,
        worktree_path,
        child_base_head,
        worker_journals: journals,
        evidence_only_source: None,
        observed_changed_paths,
    }
}

fn injected_repository_head(repo_path: &Path) -> git2::Oid {
    git2::Repository::open(repo_path)
        .expect("open injected repository")
        .head()
        .expect("injected repository HEAD")
        .target()
        .expect("injected repository HEAD oid")
}

fn asserted_review_lens_aggregate() -> ReviewLensAggregate {
    serde_json::from_value(serde_json::json!({
        "version": 1,
        "policy": ReviewAggregationPolicy::AllMustAccept,
        "decision": "accept",
        "required_accepts": 1,
        "validated_accepts": 1,
        "rejected_lenses": 0,
        "procedural_failures": 0,
        "required_coverage": {"worker_ids": [], "paths": []},
        "lens_verdicts": []
    }))
    .expect("review lens aggregate fixture")
}

#[test]
fn managed_parent_report_rejects_asserted_codex_parent_evidence() {
    let (_temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    assert_eq!(assignment.role, AgentRole::ChildOrchestrator);
    assert!(!assignment.worker_assignments.is_empty());
    let metadata = AssignmentMetadata::new();
    let report_path = Path::new("managed-parent-codex-evidence.json");
    let command = control_test_command(&repo_path, _temp.path());
    let external_run = injected_verified_run(&command);
    let journals =
        injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(Vec::new()));
    let observed = Vec::new();
    let child_base_head = injected_repository_head(&repo_path);
    let mut asserted = injected_child_report(&assignment);
    asserted.accepted = true;
    asserted.rejected = false;
    asserted.status = ReviewStatus::Succeeded;
    let mut record = command_record_from_external(&external_run, &command);
    record.codex_parent_evidence = Some(forged_codex_parent_evidence());
    asserted.commands_run.push(record);
    let context = managed_parent_collection(
        &assignment,
        &metadata,
        report_path,
        &external_run,
        &command,
        &repo_path,
        &child_base_head,
        &journals,
        Some(&observed),
    );
    let (report, _) = collect_managed_parent_report_for_runtime(
        context,
        SupervisorRuntime::Codex,
        Ok(ParsedReport {
            report: asserted,
            recovered: false,
        }),
        None,
    );
    assert!(!report.accepted);
    assert!(report.rejected);
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(finding_messages(&report)
        .contains("child report attempted to self-assert parent-process Codex model, effort, and usage evidence"));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.codex_parent_evidence.is_none()));
}

#[test]
fn managed_parent_report_rejects_self_supplied_audit_and_aggregate_evidence() {
    let (_temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let metadata = AssignmentMetadata::new();
    let report_path = Path::new("managed-parent-audit-aggregate.json");
    let command = control_test_command(&repo_path, _temp.path());
    let external_run = injected_verified_run(&command);
    let journals =
        injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(Vec::new()));
    let observed = Vec::new();
    let child_base_head = injected_repository_head(&repo_path);
    let mut asserted = injected_child_report(&assignment);
    asserted.accepted = true;
    asserted.rejected = false;
    asserted.status = ReviewStatus::Succeeded;
    let auditor = injected_auditor_report(&assignment, &asserted);
    asserted.audit_reports.push(auditor);
    asserted.review_lens_aggregate = Some(asserted_review_lens_aggregate());
    let context = managed_parent_collection(
        &assignment,
        &metadata,
        report_path,
        &external_run,
        &command,
        &repo_path,
        &child_base_head,
        &journals,
        Some(&observed),
    );
    let (report, _) = collect_managed_parent_report_for_runtime(
        context,
        SupervisorRuntime::Codex,
        Ok(ParsedReport {
            report: asserted,
            recovered: false,
        }),
        None,
    );
    assert!(!report.accepted);
    assert!(report.rejected);
    assert!(report.audit_reports.is_empty());
    assert!(report.review_lens_aggregate.is_none());
    let messages = finding_messages(&report);
    assert!(
        messages.contains("child report attempted to self-assert supervisor-owned audit reports")
    );
    assert!(messages.contains(
        "child report attempted to self-assert a supervisor-owned review-lens aggregate"
    ));
}

#[test]
fn managed_parent_parsed_error_or_wrong_role_cannot_become_accepted() {
    let (_temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let metadata = AssignmentMetadata::new();
    let report_path = Path::new("managed-parent-parse-error.json");
    let command = control_test_command(&repo_path, _temp.path());
    let external_run = injected_verified_run(&command);
    let journals = injected_worker_journal_evidence(WorkerExecutionJournalStatus::Missing);
    let observed = Vec::new();
    let child_base_head = injected_repository_head(&repo_path);
    let context = managed_parent_collection(
        &assignment,
        &metadata,
        report_path,
        &external_run,
        &command,
        &repo_path,
        &child_base_head,
        &journals,
        Some(&observed),
    );
    let (report, problems) = collect_managed_parent_report_for_runtime(
        context,
        SupervisorRuntime::Codex,
        Err(anyhow!("managed parent parser rejected the continuation")),
        None,
    );
    assert!(!report.accepted);
    assert!(report.rejected);
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(problems.iter().any(|problem| {
        problem.contains("required assignment report is missing or invalid")
            && problem.contains("managed parent parser rejected the continuation")
    }));

    let mut wrong_role = injected_assignment(true);
    wrong_role.role = AgentRole::Worker;
    let mut success = injected_child_report(&assignment);
    success.accepted = true;
    success.rejected = false;
    success.status = ReviewStatus::Succeeded;
    success.role = AgentRole::Worker;
    let wrong_context = managed_parent_collection(
        &wrong_role,
        &metadata,
        report_path,
        &external_run,
        &command,
        &repo_path,
        &child_base_head,
        &journals,
        Some(&observed),
    );
    let (report, problems) = collect_managed_parent_report_for_runtime(
        wrong_context,
        SupervisorRuntime::Codex,
        Ok(ParsedReport {
            report: success,
            recovered: false,
        }),
        None,
    );
    assert!(!report.accepted);
    assert!(report.rejected);
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(problems.iter().any(|problem| {
        problem.contains("required assignment report is missing or invalid")
            && problem.contains("restricted to a Codex child orchestrator")
    }));
    assert!(!finding_messages(&report).contains("Codex model, effort, and usage evidence"));
}

#[test]
#[cfg(unix)]
fn parent_report_slots_reject_child_time_symlink_rebinding_without_clobbering_sentinels() {
    use std::os::unix::fs::symlink;

    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(false);
    let plan = injected_plan(assignment.clone(), 0);
    let options = injected_options(&repo_path, temp.path(), "parent-report-rebind");
    let child_sentinel = temp.path().join("child-sentinel");
    let final_sentinel = temp.path().join("final-sentinel");
    fs::write(&child_sentinel, "child untouched").expect("write child sentinel");
    fs::write(&final_sentinel, "final untouched").expect("write final sentinel");

    let mut runner = |command: &ExternalAgentCommand| {
        let run_root = command
            .output_last_message
            .parent()
            .and_then(Path::parent)
            .expect("incoming path under run root");
        let normalized = run_root.join("reports/child-a.json");
        let supervisor_final = run_root.join("reports/supervisor-final.json");
        fs::create_dir_all(
            normalized
                .parent()
                .expect("normalized report has parent directory"),
        )
        .expect("create reports directory");
        fs::set_permissions(
            normalized
                .parent()
                .expect("normalized report has parent directory"),
            <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .expect("private reports directory");
        remove_report_slot_if_present(&normalized).expect("remove reserved normalized report");
        symlink(&child_sentinel, &normalized).expect("rebind normalized report");
        remove_report_slot_if_present(&supervisor_final).expect("remove reserved final report");
        symlink(&final_sentinel, &supervisor_final).expect("rebind final report");
        write_injected_json(
            &command.output_last_message,
            &injected_child_report(&assignment),
        );
        injected_verified_run(command)
    };

    let error = run_supervisor_plan_with_selected_concurrent_injected_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect_err("rebound supervisor final slot must fail closed");

    assert!(error
        .to_string()
        .contains("failed to write normalized supervisor final report"));
    assert_eq!(
        fs::read_to_string(&child_sentinel).expect("read child sentinel"),
        "child untouched"
    );
    assert_eq!(
        fs::read_to_string(&final_sentinel).expect("read final sentinel"),
        "final untouched"
    );
}

#[test]
fn reviewed_worker_raw_false_acceptance_does_not_fail_final_reporting() {
    skip_without_containment!();
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let options = injected_options(&repo_path, temp.path(), "reviewed-worker-raw-false");
    let mut child = injected_child_report(&assignment);
    child.worker_reports[0].accepted = false;
    let mut calls = Vec::new();
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .unwrap()
            .to_string_lossy();
        calls.push(name.to_string());
        if name.contains("review-auditor") {
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&assignment, &child),
            );
        } else {
            write_injected_json(&command.output_last_message, &child);
        }
        injected_verified_run(command)
    };
    let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("collect reviewed Worker");
    assert!(calls.iter().any(|name| name.contains("review-auditor")));
    assert!(report.success, "{report:#?}");
    assert!(
        !report.orchestrator_reports[0].worker_reports[0].accepted,
        "raw Worker evidence must remain unchanged"
    );
    assert!(!report
        .findings
        .iter()
        .any(|finding| finding.message.contains("failed or rejected worker output")));
    let events = fs::read_to_string(
        repo_path
            .join(&report.run_dir)
            .join(ORCHESTRATION_EVENT_PATH),
    )
    .unwrap();
    let event = events
        .lines()
        .map(|line| serde_json::from_str::<OrchestrationEvent>(line).unwrap())
        .find(|event| {
            event.role == OrchestrationRole::Worker && event.kind == OrchestrationEventKind::Accept
        })
        .expect("reviewed Worker acceptance event");
    assert_eq!(event.payload["raw_accepted"], false);
    assert_eq!(event.payload["accepted"], true);
}

#[test]
fn worker_command_failure_requires_later_identical_clean_success() {
    let clean = injected_command_record();
    for cause in ["status", "exit", "timeout", "status-and-exit"] {
        let mut failed = clean.clone();
        match cause {
            "status" => failed.status = ReviewStatus::Failed,
            "exit" => failed.exit_code = Some(1),
            "timeout" => failed.timed_out = true,
            "status-and-exit" => {
                failed.status = ReviewStatus::Failed;
                failed.exit_code = Some(1);
            }
            _ => unreachable!(),
        }
        assert_worker_command_technical_failure(vec![failed.clone(), clean.clone()], false);
        assert_worker_command_technical_failure(vec![failed.clone()], true);
        assert_worker_command_technical_failure(vec![clean.clone(), failed.clone()], true);
        let mut different = clean.clone();
        different.command.push("different-argument".into());
        assert_worker_command_technical_failure(vec![failed.clone(), different], true);
        for cwd in ["other-directory", "./."] {
            let mut different = clean.clone();
            different.cwd = PathBuf::from(cwd);
            assert_worker_command_technical_failure(vec![failed.clone(), different], true);
        }
        assert_worker_command_technical_failure(vec![failed.clone(), clean.clone(), failed], true);
    }
}

fn assert_worker_command_technical_failure(commands: Vec<CommandRunRecord>, expected: bool) {
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let mut parent = injected_child_report(&assignment);
    parent.worker_reports[0].commands_run = commands;
    parent
        .audit_reports
        .push(injected_auditor_report(&assignment, &parent));
    attach_parent_computed_review_lens_aggregate(&plan, &assignment, &mut parent);
    let worker = &parent.worker_reports[0];
    assert_eq!(
        worker_technical_failure(worker, &[]),
        expected,
        "{worker:?}"
    );
    assert_eq!(reviewed_worker_failed(&parent, worker), expected);
    assert_eq!(decomposition_worker_technical_failure(worker), expected);
}

#[test]
fn worker_command_supersession_requires_clean_evidence() {
    let clean = injected_command_record();
    let mut failed = clean.clone();
    failed.status = ReviewStatus::Failed;
    failed.exit_code = Some(1);
    for cause in [
        "sandbox",
        "environment",
        "error",
        "missing-exit",
        "timeout",
        "status",
    ] {
        let mut unclean = clean.clone();
        match cause {
            "sandbox" => unclean.sandbox_denials.push(denial_fixture(
                SandboxDenialBoundary::InnerCodex,
                "mars_external_codex_inner_v1",
                Some("AGENTS.md"),
                SandboxDenialRetryability::RequiresDeclaredException,
            )),
            "environment" => unclean
                .environment_failures
                .push(EnvironmentFailure::probe_failed("fixture failure".into())),
            "error" => unclean.error = Some("fixture error".into()),
            "missing-exit" => unclean.exit_code = None,
            "timeout" => unclean.timed_out = true,
            "status" => unclean.status = ReviewStatus::Failed,
            _ => unreachable!(),
        }
        assert_worker_command_technical_failure(vec![failed.clone(), unclean.clone()], true);
        if matches!(cause, "sandbox" | "environment" | "error") {
            assert_worker_command_technical_failure(vec![unclean, clean.clone()], true);
        }
    }
}

#[test]
fn journal_bound_exploratory_failure_does_not_fail_validated_worker() {
    let assignment = injected_assignment(true);
    let mut worker = injected_child_report(&assignment).worker_reports.remove(0);
    let validation = vec!["cargo".to_string(), "test".to_string()];
    worker.validation_results[0].command = validation.clone();
    let mut exploratory = injected_command_record();
    exploratory.command = vec!["git".to_string(), "log".to_string(), "-1".to_string()];
    exploratory.status = ReviewStatus::Failed;
    exploratory.exit_code = Some(128);
    exploratory.journal_record = Some(JournalRecordReference {
        line: 3,
        start_timestamp: "2026-11-16T20:05:00Z".to_string(),
    });
    worker.commands_run = vec![exploratory.clone()];
    assert!(!worker_technical_failure(&worker, &[]));
    assert!(!decomposition_worker_technical_failure(&worker));

    // Without a journal record the existing strict rule applies.
    let mut unbound = exploratory.clone();
    unbound.journal_record = None;
    worker.commands_run = vec![unbound];
    assert!(worker_technical_failure(&worker, &[]));

    // A failed listed validation command, a timeout or a runner error is never excused.
    let mut failed_validation = exploratory.clone();
    failed_validation.command = validation;
    let mut timed_out = exploratory.clone();
    timed_out.timed_out = true;
    let mut errored = exploratory.clone();
    errored.error = Some("fixture error".to_string());
    for record in [failed_validation, timed_out, errored] {
        worker.commands_run = vec![record];
        assert!(worker_technical_failure(&worker, &[]));
    }

    // Nothing is excused unless every listed validation succeeded with its command recorded.
    worker.commands_run = vec![exploratory];
    worker.validation_results[0].status = ReviewStatus::Failed;
    assert!(worker_technical_failure(&worker, &[]));
    worker.validation_results[0].status = ReviewStatus::Succeeded;
    worker.validation_results[0].command = Vec::new();
    assert!(worker_technical_failure(&worker, &[]));
}

#[test]
fn journal_bound_rerun_without_exit_code_repairs_a_failed_validation() {
    let assignment = injected_assignment(true);
    let mut worker = injected_child_report(&assignment).worker_reports.remove(0);
    let command = vec!["cargo".to_string(), "fmt".to_string()];
    worker.validation_results[0].command = command.clone();
    let mut failed = injected_command_record();
    failed.command = command;
    failed.status = ReviewStatus::Failed;
    failed.exit_code = Some(1);
    failed.journal_record = Some(JournalRecordReference {
        line: 3,
        start_timestamp: "2026-11-18T14:30:00Z".to_string(),
    });
    let mut rerun = failed.clone();
    rerun.status = ReviewStatus::Succeeded;
    rerun.exit_code = None;
    rerun.journal_record = Some(JournalRecordReference {
        line: 5,
        start_timestamp: "2026-11-18T14:31:00Z".to_string(),
    });

    worker.commands_run = vec![failed.clone(), rerun.clone()];
    assert!(!worker_technical_failure(&worker, &[]));

    let mut unbound = rerun.clone();
    unbound.journal_record = None;
    worker.commands_run = vec![failed.clone(), unbound];
    assert!(worker_technical_failure(&worker, &[]));

    let mut elsewhere = rerun.clone();
    elsewhere.cwd = std::path::PathBuf::from("elsewhere");
    worker.commands_run = vec![failed.clone(), elsewhere];
    assert!(worker_technical_failure(&worker, &[]));

    let mut timed_out = rerun;
    timed_out.timed_out = true;
    worker.commands_run = vec![failed, timed_out];
    assert!(worker_technical_failure(&worker, &[]));
}

#[test]
fn worker_command_license_does_not_excuse_timeout() {
    let assignment = injected_assignment(true);
    let mut worker = injected_child_report(&assignment).worker_reports.remove(0);
    let mut failed = injected_command_record();
    failed.status = ReviewStatus::Failed;
    failed.exit_code = Some(1);
    failed.stderr = "fixture licensed failure".into();
    let licensed = [LicensedDependentFailure {
        dependent_id: "fixture-dependent".into(),
        validation_name: "fixture-validation".into(),
        failure_signature: failed.stderr.clone(),
        paths: Vec::new(),
        interfaces: Vec::new(),
    }];
    worker.commands_run = vec![failed];
    assert!(!worker_technical_failure(&worker, &licensed));
    worker.commands_run[0].timed_out = true;
    assert!(worker_technical_failure(&worker, &licensed));
    worker.commands_run.push(injected_command_record());
    assert!(!worker_technical_failure(&worker, &licensed));
}

#[test]
fn reviewed_worker_acceptance_requires_authoritative_review_and_technical_success() {
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let mut parent = injected_child_report(&assignment);
    assert!(
        reviewed_worker_failed(&parent, &parent.worker_reports[0]),
        "self-acceptance is not parent review"
    );
    parent.worker_reports[0].accepted = false;
    assert!(reviewed_worker_failed(&parent, &parent.worker_reports[0]));
    parent
        .audit_reports
        .push(injected_auditor_report(&assignment, &parent));
    attach_parent_computed_review_lens_aggregate(&plan, &assignment, &mut parent);
    assert!(!reviewed_worker_failed(&parent, &parent.worker_reports[0]));
    let restored: OrchestratorReviewReport =
        serde_json::from_value(serde_json::to_value(&parent).unwrap()).unwrap();
    assert!(reviewed_worker_failed(
        &restored,
        &restored.worker_reports[0]
    ));
    for cause in [
        "rejected",
        "failed",
        "validation",
        "environment",
        "evidence",
    ] {
        let mut changed = parent.clone();
        let worker = &mut changed.worker_reports[0];
        match cause {
            "rejected" => worker.rejected = true,
            "failed" => worker.status = ReviewStatus::Failed,
            "validation" => worker.validation_results[0].status = ReviewStatus::Failed,
            "environment" => worker
                .environment_failures
                .push(EnvironmentFailure::probe_failed("fixture failure".into())),
            "evidence" => worker.findings.push(Finding {
                severity: FindingSeverity::Error,
                message: "fixture evidence failure".into(),
                paths: vec![],
            }),
            _ => unreachable!(),
        }
        assert!(
            reviewed_worker_failed(&changed, &changed.worker_reports[0]),
            "{cause}"
        );
    }
    parent.accepted = false;
    parent.rejected = true;
    assert!(reviewed_worker_failed(&parent, &parent.worker_reports[0]));
}

#[test]
fn injected_parent_auditor_primary_mutation_is_rejected() {
    skip_without_containment!();
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let options = injected_options(&repo_path, temp.path(), "injected-auditor-mutation");
    let primary = repo_path.clone();
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default();
        let child = injected_child_report(&assignment);
        if name.contains("review-auditor") {
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&assignment, &child),
            );
            fs::write(primary.join("README.md"), "auditor mutation\n")
                .expect("mutate primary during auditor");
        } else {
            write_injected_json(&command.output_last_message, &child);
        }
        injected_verified_run(command)
    };
    let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("run injected auditor mutation");
    assert!(!report.success);
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.message.contains("primary")));
}

#[test]
fn injected_missing_child_or_auditor_and_failed_child_propagate_final_failure() {
    skip_without_containment!();
    for scenario in [
        "missing-child",
        "failed-child",
        "failed-worker",
        "missing-auditor",
    ] {
        let (temp, repo_path) = injected_repository();
        let with_worker = matches!(
            scenario,
            "missing-child" | "failed-worker" | "missing-auditor"
        );
        let assignment = injected_assignment(with_worker);
        let plan = injected_plan(assignment.clone(), 0);
        let options = injected_options(&repo_path, temp.path(), &format!("injected-{scenario}"));
        let mut invocations = Vec::new();
        let mut runner = |command: &ExternalAgentCommand| {
            let name = command
                .output_last_message
                .file_name()
                .and_then(OsStr::to_str)
                .unwrap_or_default()
                .to_string();
            invocations.push(name.clone());
            if with_worker && !name.contains("review-auditor") {
                assert_eq!(command.worker_journal_artifacts.len(), 1);
                let artifact = &command.worker_journal_artifacts[0];
                let journal = &artifact.path;
                assert_eq!(artifact.worker_id, "worker-a");
                assert_eq!(
                    artifact.incoming_root,
                    command.output_last_message.parent().unwrap()
                );
                assert!(journal.is_file());
                assert_eq!(
                    journal.parent().and_then(Path::file_name),
                    Some(OsStr::new("worker-journals"))
                );
                assert_eq!(journal.file_name(), Some(OsStr::new("worker-a.jsonl")));
            } else {
                assert!(command.worker_journal_artifacts.is_empty());
            }
            match scenario {
                "missing-child" => {}
                "failed-child" => {
                    let mut child = injected_child_report(&assignment);
                    child.status = ReviewStatus::Failed;
                    child.accepted = false;
                    child.rejected = true;
                    child.remaining_risk = "injected child failure".to_string();
                    write_injected_json(&command.output_last_message, &child);
                }
                "failed-worker" if name.contains("review-auditor") => {
                    let child = injected_child_report(&assignment);
                    write_injected_json(
                        &command.output_last_message,
                        &injected_auditor_report(&assignment, &child),
                    );
                }
                "failed-worker" => {
                    let mut child = injected_child_report(&assignment);
                    child.status = ReviewStatus::Failed;
                    child.accepted = false;
                    child.rejected = true;
                    child.worker_reports[0].status = ReviewStatus::Failed;
                    child.worker_reports[0].accepted = false;
                    child.worker_reports[0].rejected = true;
                    child.remaining_risk = "injected worker failure".to_string();
                    write_injected_json(&command.output_last_message, &child);
                }
                "missing-auditor" if !name.contains("review-auditor") => {
                    write_injected_json(
                        &command.output_last_message,
                        &injected_child_report(&assignment),
                    );
                }
                "missing-auditor" => {}
                _ => unreachable!(),
            }
            injected_verified_run(command)
        };

        let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
            plan,
            SupervisorConsultantPlan::default(),
            options,
            SupervisorExecutionRuntime::NonpublishableSimulation,
            &temp,
            &mut runner,
        )
        .expect("collect injected missing or failed report");

        assert!(
            !report.success,
            "scenario {scenario} unexpectedly succeeded"
        );
        assert!(!report.accepted);
        assert!(report.rejected);
        assert_eq!(report.status, ReviewStatus::Failed);
        assert_eq!(
            invocations
                .iter()
                .filter(|name| name.contains("review-auditor"))
                .count(),
            usize::from(matches!(scenario, "failed-worker" | "missing-auditor")),
            "scenario {scenario} launched the wrong follow-ups"
        );
        if scenario == "missing-child" {
            assert!(finding_messages(&report.orchestrator_reports[0])
                .contains("required child report is missing or invalid"));
        }
        if scenario == "missing-auditor" {
            assert!(report.orchestrator_reports[0]
                .audit_reports
                .iter()
                .any(report_failed));
        }
    }
}

#[test]
fn injected_diff_reconciliation_rejects_unattributed_worker_diff() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let options = injected_options(&repo_path, temp.path(), "injected-diff-reconciliation");
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default();
        let child = injected_child_report(&assignment);
        if name.contains("review-auditor") {
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&assignment, &child),
            );
        } else {
            fs::write(command.cwd.join("README.md"), "child worktree edit\n")
                .expect("write assigned child diff");
            write_injected_json(&command.output_last_message, &child);
        }
        injected_verified_run(command)
    };

    let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("run injected diff reconciliation");

    assert!(!report.success);
    assert_eq!(report.files_changed, vec![PathBuf::from("README.md")]);
    let child = &report.orchestrator_reports[0];
    assert_eq!(child.files_changed, vec![PathBuf::from("README.md")]);
    assert_eq!(child.status, ReviewStatus::Failed);
    let messages = finding_messages(child);
    assert!(messages.contains("child-reported files_changed does not match actual"));
    assert!(messages.contains("worker files_changed union differs from actual"));
    assert!(messages.contains("observed-but-not-reported: README.md"));
}

#[test]
fn injected_runner_rejects_missing_worker_execution_journal() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let options = injected_options(&repo_path, temp.path(), "injected-missing-journal");
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default();
        if name.contains("review-auditor") {
            let child = injected_child_report(&assignment);
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&assignment, &child),
            );
            return injected_verified_run(command);
        }
        write_injected_json(
            &command.output_last_message,
            &injected_child_report(&assignment),
        );
        injected_verified_run_without_journals(command)
    };

    let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("run injected missing journal");

    assert!(!report.success);
    let child = &report.orchestrator_reports[0];
    assert_eq!(child.status, ReviewStatus::Failed);
    assert!(finding_messages(child).contains("execution journal is missing"));
}

#[test]
fn injected_runner_rejects_unexpected_worker_journal_capture() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let options = injected_options(&repo_path, temp.path(), "injected-extra-journal-capture");
    let mut runner = |command: &ExternalAgentCommand| {
        let name = command
            .output_last_message
            .file_name()
            .and_then(OsStr::to_str)
            .unwrap_or_default();
        let child = injected_child_report(&assignment);
        if name.contains("review-auditor") {
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&assignment, &child),
            );
            return injected_verified_run(command);
        }
        write_injected_json(&command.output_last_message, &child);
        let mut run = injected_verified_run(command);
        let mut captures = run.worker_journal_artifacts().to_vec();
        captures.push(WorkerJournalArtifactCapture {
            worker_id: "worker-extra".to_string(),
            path: command
                .output_last_message
                .parent()
                .expect("incoming report root")
                .join("worker-journals/worker-extra.jsonl"),
            command_binding: None,
            status: WorkerJournalArtifactCaptureStatus::Loaded(Vec::new()),
        });
        run.replace_worker_journal_artifacts(captures);
        run
    };

    let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("unexpected journal capture should produce a finalized rejection report");

    assert!(!report.success);
    assert!(report.rejected);
    assert!(report.findings.iter().any(|finding| {
        finding
            .message
            .contains("trusted worker journal capture set violates the assignment contract")
            && finding
                .message
                .contains("unexpected worker journal capture 'worker-extra'")
    }));
}

#[test]
fn injected_zero_worker_assignment_rejects_nonempty_worker_journal_capture_set() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(false);
    let plan = injected_plan(assignment.clone(), 0);
    let options = injected_options(
        &repo_path,
        temp.path(),
        "injected-zero-worker-extra-journal",
    );
    let mut runner = |command: &ExternalAgentCommand| {
        write_injected_json(
            &command.output_last_message,
            &injected_child_report(&assignment),
        );
        let mut run = injected_verified_run(command);
        assert!(run.worker_journal_artifacts().is_empty());
        run.replace_worker_journal_artifacts(vec![WorkerJournalArtifactCapture {
            worker_id: "worker-extra".to_string(),
            path: command
                .output_last_message
                .parent()
                .expect("incoming report root")
                .join("worker-journals/worker-extra.jsonl"),
            command_binding: None,
            status: WorkerJournalArtifactCaptureStatus::Loaded(Vec::new()),
        }]);
        run
    };

    let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("zero-worker unexpected capture should produce a finalized rejection report");

    assert!(!report.success);
    assert!(report.rejected);
    assert!(report.orchestrator_reports.is_empty());
    assert!(report.findings.iter().any(|finding| {
        finding
            .message
            .contains("trusted worker journal capture set violates the assignment contract")
            && finding
                .message
                .contains("unexpected worker journal capture 'worker-extra'")
    }));
}

#[test]
fn injected_schema_and_evidence_matrix_rejects_missing_fields_and_extra_workers() {
    let assignment = injected_assignment(true);
    let mut missing_evidence = injected_child_report(&assignment);
    missing_evidence.worker_reports.clear();
    missing_evidence.audit_reports.clear();
    validate_worker_report_delegation_attestations(
        &assignment,
        Path::new("missing-evidence.json"),
        &mut missing_evidence,
    );
    validate_auditor_reports(
        &assignment,
        Path::new("missing-evidence.json"),
        &mut missing_evidence,
    );
    assert_eq!(missing_evidence.status, ReviewStatus::Failed);
    let missing_messages = finding_messages(&missing_evidence);
    assert!(missing_messages.contains("omitted required worker reports"));
    assert!(missing_messages.contains("omitted required review auditor report"));

    let mut extra_worker = injected_child_report(&assignment);
    let mut undeclared = extra_worker.worker_reports[0].clone();
    undeclared.id = "worker-extra".to_string();
    undeclared.files_changed = vec![PathBuf::from("README.md")];
    extra_worker.worker_reports.push(undeclared);
    validate_worker_report_evidence(
        &assignment,
        &AssignmentMetadata::new(),
        Path::new("extra-worker.json"),
        &mut extra_worker,
    );
    assert_eq!(extra_worker.status, ReviewStatus::Failed);
    assert!(finding_messages(&extra_worker).contains("is not declared in assignment"));

    for scenario in [
        "reviewed-worker-ids",
        "reviewed-paths",
        "commands",
        "validation",
        "terminal-attestation",
        "read-only",
        "remaining-risk",
        "next-action",
    ] {
        let mut child = injected_child_report(&assignment);
        let mut auditor = injected_auditor_report(&assignment, &child);
        auditor.commands_run.push(injected_command_record());
        match scenario {
            "reviewed-worker-ids" => auditor.reviewed_worker_ids.clear(),
            "reviewed-paths" => auditor.reviewed_paths.clear(),
            "commands" => auditor.commands_run.clear(),
            "validation" => auditor.validation_results.clear(),
            "terminal-attestation" => auditor.no_further_delegation = None,
            "read-only" => auditor.read_only = false,
            "remaining-risk" => auditor.remaining_risk.clear(),
            "next-action" => auditor.next_safe_action.clear(),
            _ => unreachable!(),
        }
        child.audit_reports.push(auditor);
        validate_auditor_reports(&assignment, Path::new("auditor-evidence.json"), &mut child);
        assert_eq!(
            child.status,
            ReviewStatus::Failed,
            "missing {scenario} evidence was accepted"
        );
        assert!(child.audit_reports[0].findings.iter().any(|finding| {
            finding.severity == FindingSeverity::Error && finding.message.contains("omitted")
        }));
    }

    for (label, schema, required) in [
        (
            "orchestrator",
            orchestrator_report_schema_value(),
            &[
                "decomposition_completions",
                "worker_reports",
                "audit_reports",
                "remaining_risk",
                "next_safe_action",
            ][..],
        ),
        (
            "worker",
            worker_report_schema_value(),
            &[
                "assignment_kind",
                "target_path",
                "bloated_file_flags",
                "decomposition_completion",
                "no_further_delegation",
                "validation_results",
                "remaining_risk",
            ][..],
        ),
        (
            "auditor",
            auditor_report_schema_value(),
            &[
                "reviewed_worker_ids",
                "reviewed_paths",
                "commands_run",
                "validation_results",
                "no_further_delegation",
                "read_only",
                "remaining_risk",
                "next_safe_action",
            ][..],
        ),
    ] {
        assert_eq!(schema["additionalProperties"], false, "{label} schema open");
        let required_fields = schema["required"]
            .as_array()
            .expect("schema required array");
        for field in required {
            assert!(
                required_fields.iter().any(|value| value == field),
                "{label} schema omitted required field {field}"
            );
        }
    }
}

#[test]
fn worker_report_identity_rejects_declared_assignment_scope_mismatches() {
    let mut assignment = injected_assignment(true);
    assignment.worker_assignments[0].semantic_symbols = vec!["crate::expected_symbol".to_string()];
    assignment.worker_assignments[0].semantic_modules = vec!["crate::expected_module".to_string()];

    for field in ["assigned_paths", "semantic_symbols", "semantic_modules"] {
        let mut report = injected_child_report(&assignment);
        match field {
            "assigned_paths" => {
                report.worker_reports[0].assigned_paths = vec![PathBuf::from("src/other.rs")];
            }
            "semantic_symbols" => {
                report.worker_reports[0].semantic_symbols = vec!["crate::other_symbol".to_string()];
            }
            "semantic_modules" => {
                report.worker_reports[0].semantic_modules = vec!["crate::other_module".to_string()];
            }
            _ => unreachable!(),
        }

        validate_worker_report_evidence(
            &assignment,
            &AssignmentMetadata::new(),
            Path::new("worker-assignment-identity.json"),
            &mut report,
        );

        assert_eq!(
            report.status,
            ReviewStatus::Failed,
            "mismatched {field} was accepted"
        );
        assert!(!report.accepted, "mismatched {field} retained acceptance");
        assert!(report.rejected, "mismatched {field} was not rejected");
        assert_eq!(report.worker_reports[0].status, ReviewStatus::Failed);
        assert!(!report.worker_reports[0].accepted);
        assert!(report.worker_reports[0].rejected);
        assert!(
            finding_messages(&report).contains(&format!(
                "{field} do not exactly match the declared worker assignment"
            )),
            "missing assignment-identity finding for {field}: {}",
            finding_messages(&report)
        );
    }
}

#[test]
fn worker_report_identity_restores_declared_order_for_reordered_fields() {
    let mut assignment = injected_assignment(true);
    assignment.worker_assignments[0].semantic_symbols =
        vec!["crate::alpha".to_string(), "crate::beta".to_string()];
    assignment.worker_assignments[0].semantic_modules =
        vec!["crate::one".to_string(), "crate::two".to_string()];
    assignment
        .assigned_paths
        .push(PathBuf::from("src/extra.rs"));
    assignment.worker_assignments[0]
        .assigned_paths
        .push(PathBuf::from("src/extra.rs"));
    let worker = assignment.worker_assignments[0].clone();

    let mut report = injected_child_report(&assignment);
    report.worker_reports[0].assigned_paths.reverse();
    report.worker_reports[0].semantic_symbols.reverse();
    report.worker_reports[0].semantic_modules.reverse();
    assert_ne!(
        report.worker_reports[0].assigned_paths,
        worker.assigned_paths
    );
    assert_ne!(
        report.worker_reports[0].semantic_symbols,
        worker.semantic_symbols
    );
    assert_ne!(
        report.worker_reports[0].semantic_modules,
        worker.semantic_modules
    );

    validate_worker_report_evidence(
        &assignment,
        &AssignmentMetadata::new(),
        Path::new("worker-assignment-identity.json"),
        &mut report,
    );

    assert!(
        !finding_messages(&report).contains("do not exactly match the declared"),
        "unexpected identity finding: {}",
        finding_messages(&report)
    );
    assert_eq!(
        report.worker_reports[0].assigned_paths,
        worker.assigned_paths
    );
    assert_eq!(
        report.worker_reports[0].semantic_symbols,
        worker.semantic_symbols
    );
    assert_eq!(
        report.worker_reports[0].semantic_modules,
        worker.semantic_modules
    );
}

#[test]
fn restore_declared_order_rejects_different_sets() {
    let declared = vec!["a".to_string(), "b".to_string()];

    let mut reported = declared.clone();
    assert!(restore_declared_order(&mut reported, &declared));
    assert_eq!(reported, declared);

    let mut reported = vec!["b".to_string(), "a".to_string()];
    assert!(restore_declared_order(&mut reported, &declared));
    assert_eq!(reported, declared);

    for mut reported in [
        vec!["a".to_string(), "b".to_string(), "c".to_string()],
        vec!["a".to_string()],
        vec!["a".to_string(), "c".to_string()],
        vec!["a".to_string(), "a".to_string()],
    ] {
        let unchanged = reported.clone();
        assert!(!restore_declared_order(&mut reported, &declared));
        assert_eq!(reported, unchanged);
    }
}

#[test]
fn typed_decomposition_prompt_report_and_final_evidence_remain_gated() {
    let mut assignment = injected_assignment(true);
    assignment
        .assigned_paths
        .push(PathBuf::from("src/readme_part.md"));
    assignment.worker_assignments[0]
        .assigned_paths
        .push(PathBuf::from("src/readme_part.md"));
    let worker = &assignment.worker_assignments[0];
    let metadata = WorkerAssignmentMetadata {
        kind: AssignmentKind::MegafileDecomposition,
        target_path: Some(PathBuf::from("README.md")),
        mechanical_duty: None,
    };
    let assignment_metadata: AssignmentMetadata =
        BTreeMap::from([((assignment.id.clone(), worker.id.clone()), metadata.clone())]).into();

    let worker_value =
        worker_assignment_value(worker, &metadata).expect("serialize typed worker assignment");
    assert_eq!(worker_value["kind"], "megafile_decomposition");
    assert_eq!(worker_value["target_path"], "README.md");
    let assignment_value = orchestrator_assignment_value(&assignment, &assignment_metadata)
        .expect("serialize typed orchestrator assignment");
    assert_eq!(
        assignment_value["worker_assignments"][0]["kind"],
        "megafile_decomposition"
    );
    assert_eq!(
        assignment_value["worker_assignments"][0]["target_path"],
        "README.md"
    );

    let plan = injected_plan(assignment.clone(), 0);
    let prompt = worker_prompt_with_incoming_root(
        &plan,
        &assignment,
        worker,
        &metadata,
        Path::new("/tmp/mars-run"),
        Path::new("/tmp/mars-run/incoming"),
        Path::new("/tmp/mars-run/schemas/worker-report.schema.json"),
    )
    .expect("render typed worker prompt");
    assert!(prompt.contains("Assignment kind: megafile_decomposition"));
    assert!(prompt.contains("Decomposition target path: README.md"));
    assert!(prompt.contains("\"kind\": \"megafile_decomposition\""));
    assert!(prompt.contains("\"target_path\": \"README.md\""));
    assert!(prompt.contains("does not bypass the isolated worktree, hard claim"));

    let mut child = injected_child_report(&assignment);
    child.worker_reports[0].assignment_kind = AssignmentKind::MegafileDecomposition;
    child.worker_reports[0].target_path = Some(PathBuf::from("./README.md"));
    child.worker_reports[0].files_changed = vec![
        PathBuf::from("./README.md"),
        PathBuf::from("./src/readme_part.md"),
    ];
    child.files_changed = vec![
        PathBuf::from("README.md"),
        PathBuf::from("src/readme_part.md"),
    ];
    child.worker_reports[0].bloated_file_flags = vec![
        BloatedFileFlag {
            path: PathBuf::from("./README.md"),
        },
        BloatedFileFlag {
            path: PathBuf::from("README.md"),
        },
    ];
    child.worker_reports[0].decomposition_completion = Some(DecompositionCompletion {
        target_path: PathBuf::from("./README.md"),
        replacement_paths: vec![PathBuf::from("./src/readme_part.md")],
        supervisor_candidate_binding: None,
    });
    child.decomposition_completions = vec![DecompositionCompletion {
        target_path: PathBuf::from("./README.md"),
        replacement_paths: vec![PathBuf::from("./src/readme_part.md")],
        supervisor_candidate_binding: None,
    }];
    validate_worker_report_evidence(
        &assignment,
        &assignment_metadata,
        Path::new("typed-worker.json"),
        &mut child,
    );
    validate_assignment_report_plumbing(
        &assignment,
        &assignment_metadata,
        Path::new("typed-child.json"),
        &mut child,
    );
    assert_eq!(child.status, ReviewStatus::Succeeded);
    assert_eq!(
        child.worker_reports[0].bloated_file_flags,
        vec![BloatedFileFlag {
            path: PathBuf::from("README.md")
        }]
    );
    assert_eq!(
        child.decomposition_completions,
        vec![DecompositionCompletion {
            target_path: PathBuf::from("README.md"),
            replacement_paths: vec![PathBuf::from("src/readme_part.md")],
            supervisor_candidate_binding: None,
        }]
    );

    assert!(accepted_bloated_file_flags(std::slice::from_ref(&child)).is_empty());
    child
        .audit_reports
        .push(injected_auditor_report(&assignment, &child));
    attach_parent_computed_review_lens_aggregate(&plan, &assignment, &mut child);
    let reports = vec![child.clone(), child];
    assert_eq!(
        accepted_bloated_file_flags(&reports),
        vec![BloatedFileFlag {
            path: PathBuf::from("README.md")
        }]
    );
    assert_eq!(
        accepted_decomposition_candidates(&reports),
        vec![DecompositionCompletion {
            target_path: PathBuf::from("README.md"),
            replacement_paths: vec![PathBuf::from("src/readme_part.md")],
            supervisor_candidate_binding: None,
        }]
    );
    let mut final_report =
        artifact_test_final_report(&RunId::new("typed-megafile-final").expect("run id"));
    final_report.bloated_file_flags = accepted_bloated_file_flags(&reports);
    final_report.decomposition_candidates = accepted_decomposition_candidates(&reports);
    let final_value = serde_json::to_value(final_report).expect("serialize final report");
    assert_eq!(final_value["bloated_file_flags"][0]["path"], "README.md");
    assert_eq!(
        final_value["decomposition_candidates"][0]["target_path"],
        "README.md"
    );
    assert!(final_value.get("successful_decompositions").is_none());
}

#[test]
fn typed_decomposition_rejects_missing_target_replacements_and_ordinary_pseudo_evidence() {
    let mut assignment = injected_assignment(true);
    assignment
        .assigned_paths
        .push(PathBuf::from("src/readme_part.md"));
    assignment.worker_assignments[0]
        .assigned_paths
        .push(PathBuf::from("src/readme_part.md"));
    let worker = &assignment.worker_assignments[0];
    let metadata = WorkerAssignmentMetadata {
        kind: AssignmentKind::MegafileDecomposition,
        target_path: Some(PathBuf::from("README.md")),
        mechanical_duty: None,
    };
    let assignment_metadata: AssignmentMetadata =
        BTreeMap::from([((assignment.id.clone(), worker.id.clone()), metadata)]).into();

    let mut no_replacements = injected_child_report(&assignment);
    no_replacements.files_changed = vec![
        PathBuf::from("README.md"),
        PathBuf::from("src/readme_part.md"),
    ];
    no_replacements.worker_reports[0].assignment_kind = AssignmentKind::MegafileDecomposition;
    no_replacements.worker_reports[0].target_path = Some(PathBuf::from("README.md"));
    no_replacements.worker_reports[0].files_changed = no_replacements.files_changed.clone();
    no_replacements.worker_reports[0].decomposition_completion = Some(DecompositionCompletion {
        target_path: PathBuf::from("README.md"),
        replacement_paths: Vec::new(),
        supervisor_candidate_binding: None,
    });
    validate_worker_report_evidence(
        &assignment,
        &assignment_metadata,
        Path::new("no-replacements.json"),
        &mut no_replacements,
    );
    assert_eq!(no_replacements.status, ReviewStatus::Failed);
    assert!(finding_messages(&no_replacements).contains("at least one replacement path"));

    let mut no_target_change = injected_child_report(&assignment);
    no_target_change.files_changed = vec![PathBuf::from("src/readme_part.md")];
    no_target_change.worker_reports[0].assignment_kind = AssignmentKind::MegafileDecomposition;
    no_target_change.worker_reports[0].target_path = Some(PathBuf::from("README.md"));
    no_target_change.worker_reports[0].files_changed = no_target_change.files_changed.clone();
    no_target_change.worker_reports[0].decomposition_completion = Some(DecompositionCompletion {
        target_path: PathBuf::from("README.md"),
        replacement_paths: vec![PathBuf::from("src/readme_part.md")],
        supervisor_candidate_binding: None,
    });
    validate_worker_report_evidence(
        &assignment,
        &assignment_metadata,
        Path::new("no-target-change.json"),
        &mut no_target_change,
    );
    assert_eq!(no_target_change.status, ReviewStatus::Failed);
    assert!(finding_messages(&no_target_change).contains("files_changed omits the exact target"));

    let ordinary_metadata = AssignmentMetadata::new();
    let mut ordinary = injected_child_report(&assignment);
    ordinary.worker_reports[0].decomposition_completion = Some(DecompositionCompletion {
        target_path: PathBuf::from("README.md"),
        replacement_paths: vec![PathBuf::from("src/readme_part.md")],
        supervisor_candidate_binding: None,
    });
    validate_worker_report_evidence(
        &assignment,
        &ordinary_metadata,
        Path::new("ordinary-pseudo-decomposition.json"),
        &mut ordinary,
    );
    assert_eq!(ordinary.status, ReviewStatus::Failed);
    assert!(finding_messages(&ordinary)
        .contains("ordinary assignment must not report decomposition_completion"));

    let mut self_asserted = injected_child_report(&assignment);
    self_asserted.files_changed = vec![
        PathBuf::from("README.md"),
        PathBuf::from("src/readme_part.md"),
    ];
    self_asserted.worker_reports[0].assignment_kind = AssignmentKind::MegafileDecomposition;
    self_asserted.worker_reports[0].target_path = Some(PathBuf::from("README.md"));
    self_asserted.worker_reports[0].files_changed = self_asserted.files_changed.clone();
    self_asserted.worker_reports[0].decomposition_completion = Some(DecompositionCompletion {
        target_path: PathBuf::from("README.md"),
        replacement_paths: vec![PathBuf::from("src/readme_part.md")],
        supervisor_candidate_binding: Some(CandidateValidationBinding {
            version: 1,
            agent_id: assignment.id.clone(),
            primary_head: None,
            agent_head: None,
            merge_base: None,
            diff_oid: "0000000000000000000000000000000000000000".to_string(),
        }),
    });
    validate_worker_report_evidence(
        &assignment,
        &assignment_metadata,
        Path::new("worker-self-asserted-binding.json"),
        &mut self_asserted,
    );
    assert_eq!(self_asserted.status, ReviewStatus::Failed);
    assert!(finding_messages(&self_asserted)
        .contains("must not self-assert supervisor_candidate_binding"));
    assert!(decomposition_completion_schema_value()["properties"]
        .get("supervisor_candidate_binding")
        .is_none());
}

#[test]
fn finalized_decomposition_evidence_binds_exact_candidate_and_exposes_chain_ids() {
    skip_without_containment!();
    let (_temp, repo_path) = injected_repository();
    let manager = WorktreeManager::new(&repo_path);
    let agent = manager
        .create_for_test(WorktreeCreateOptions {
            agent_id: "agent-a".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create finalized-evidence agent worktree");
    fs::write(agent.path.join("README.md"), "x\n").expect("shrink test target");
    fs::create_dir_all(agent.path.join("src")).expect("create test replacement parent");
    fs::write(agent.path.join("src/readme_part.md"), "part\n").expect("write test replacement");
    let run_id = RunId::new("verified-decomposition-chain").expect("run id");
    write_test_finalized_megafile_decomposition_evidence(
        &repo_path,
        run_id.clone(),
        "agent-a",
        "worker-a",
        PathBuf::from("README.md"),
        vec![PathBuf::from("src/readme_part.md")],
    )
    .expect("write finalized decomposition evidence");
    let exact_paths = vec![
        PathBuf::from("README.md"),
        PathBuf::from("src/readme_part.md"),
    ];
    let evidence = verified_megafile_decomposition_evidence(
        &repo_path,
        run_id.clone(),
        "agent-a",
        Path::new("README.md"),
        &exact_paths,
    )
    .expect("verify exact finalized evidence");
    assert_eq!(evidence.run_id, run_id);
    assert_eq!(evidence.orchestrator_id, "agent-a");
    assert_eq!(evidence.worker_id, "worker-a");
    assert_eq!(evidence.target_path, PathBuf::from("README.md"));
    assert_eq!(
        evidence.replacement_paths,
        vec![PathBuf::from("src/readme_part.md")]
    );
    assert_eq!(evidence.supervisor_candidate_binding.agent_id, "agent-a");

    let missing_binding_run =
        RunId::new("missing-decomposition-content-binding").expect("missing binding run id");
    write_test_finalized_megafile_decomposition_evidence_with_binding(
        &repo_path,
        missing_binding_run.clone(),
        "agent-a",
        "worker-a",
        PathBuf::from("README.md"),
        vec![PathBuf::from("src/readme_part.md")],
        false,
    )
    .expect("write finalized evidence without supervisor binding");
    let missing_error = verified_megafile_decomposition_evidence(
        &repo_path,
        missing_binding_run,
        "agent-a",
        Path::new("README.md"),
        &exact_paths,
    )
    .expect_err("missing finalized content binding must fail closed");
    assert!(missing_error
        .to_string()
        .contains("missing the supervisor-inspected candidate binding"));

    let mut extra_paths = exact_paths;
    extra_paths.push(PathBuf::from("unrelated.txt"));
    let error = verified_megafile_decomposition_evidence(
        &repo_path,
        run_id,
        "agent-a",
        Path::new("README.md"),
        &extra_paths,
    )
    .expect_err("unrelated candidate path must break exact run binding");
    assert!(error
        .to_string()
        .contains("files_changed does not exactly match the merge candidate"));
}

#[test]
fn supervisor_injects_binding_from_stable_candidate_and_detects_later_bytes() {
    skip_without_containment!();
    let (_temp, repo_path) = injected_repository();
    let mut assignment = injected_assignment(true);
    assignment
        .assigned_paths
        .push(PathBuf::from("src/readme_part.md"));
    assignment.worker_assignments[0]
        .assigned_paths
        .push(PathBuf::from("src/readme_part.md"));
    let metadata = WorkerAssignmentMetadata {
        kind: AssignmentKind::MegafileDecomposition,
        target_path: Some(PathBuf::from("README.md")),
        mechanical_duty: None,
    };
    let assignment_metadata: AssignmentMetadata = BTreeMap::from([(
        (
            assignment.id.clone(),
            assignment.worker_assignments[0].id.clone(),
        ),
        metadata,
    )])
    .into();

    let manager = WorktreeManager::new(&repo_path);
    let agent = manager
        .create_for_test(WorktreeCreateOptions {
            agent_id: assignment.id.clone(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create supervisor-inspection worktree");
    fs::write(agent.path.join("README.md"), "x\n").expect("shrink inspected target");
    fs::create_dir_all(agent.path.join("src")).expect("create inspected replacement parent");
    fs::write(agent.path.join("src/readme_part.md"), "reviewed\n")
        .expect("write inspected replacement");

    let mut child = injected_child_report(&assignment);
    child.files_changed = vec![
        PathBuf::from("README.md"),
        PathBuf::from("src/readme_part.md"),
    ];
    child.worker_reports[0].assignment_kind = AssignmentKind::MegafileDecomposition;
    child.worker_reports[0].target_path = Some(PathBuf::from("README.md"));
    child.worker_reports[0].files_changed = child.files_changed.clone();
    let completion = DecompositionCompletion {
        target_path: PathBuf::from("README.md"),
        replacement_paths: vec![PathBuf::from("src/readme_part.md")],
        supervisor_candidate_binding: None,
    };
    child.worker_reports[0].decomposition_completion = Some(completion.clone());
    child.decomposition_completions = vec![completion];
    validate_worker_report_evidence(
        &assignment,
        &assignment_metadata,
        Path::new("stable-candidate-worker.json"),
        &mut child,
    );
    validate_assignment_report_plumbing(
        &assignment,
        &assignment_metadata,
        Path::new("stable-candidate-child.json"),
        &mut child,
    );
    assert_eq!(child.status, ReviewStatus::Succeeded);

    let lease = manager
        .acquire_write_execution_lease(&assignment.id)
        .expect("acquire supervisor candidate lease");
    let before =
        bind_supervisor_decomposition_candidate(&repo_path, &assignment, &mut child, &lease, None)
            .expect("bind supervisor candidate")
            .expect("typed decomposition inspection");
    assert_eq!(
        child.decomposition_completions[0].supervisor_candidate_binding,
        Some(before.binding.clone())
    );
    assert_eq!(
        child.worker_reports[0]
            .decomposition_completion
            .as_ref()
            .and_then(|completion| completion.supervisor_candidate_binding.clone()),
        Some(before.binding.clone())
    );

    fs::write(agent.path.join("src/readme_part.md"), "substituted\n")
        .expect("substitute inspected replacement bytes");
    let after = inspect_supervisor_candidate(&repo_path, &assignment, &lease, None)
        .expect("recapture substituted candidate");
    assert_eq!(after.changed_paths, before.changed_paths);
    assert_ne!(after.binding, before.binding);
}

#[test]
fn worker_bloated_file_flags_are_bounded_and_fail_closed() {
    let assignment = injected_assignment(true);
    let mut child = injected_child_report(&assignment);
    child.worker_reports[0].bloated_file_flags = (0..=MAX_BLOATED_FILE_FLAGS_PER_WORKER)
        .map(|_| BloatedFileFlag {
            path: PathBuf::from("README.md"),
        })
        .collect();
    validate_worker_report_evidence(
        &assignment,
        &AssignmentMetadata::new(),
        Path::new("too-many-flags.json"),
        &mut child,
    );
    assert_eq!(child.status, ReviewStatus::Failed);
    assert!(child.worker_reports[0].bloated_file_flags.is_empty());
    assert!(finding_messages(&child).contains("at most 64 are allowed"));

    let schema = worker_report_schema_value();
    assert_eq!(
        schema["properties"]["bloated_file_flags"]["maxItems"],
        MAX_BLOATED_FILE_FLAGS_PER_WORKER
    );
    assert_eq!(
        schema["properties"]["bloated_file_flags"]["items"]["additionalProperties"],
        false
    );
}

#[test]
fn injected_worker_execution_journals_reject_material_mismatches() {
    let assignment = injected_assignment(true);
    let report_path = Path::new("worker-journal-evidence.json");

    let mut missing = injected_child_report(&assignment);
    missing.files_changed = vec![PathBuf::from("README.md")];
    missing.worker_reports[0].files_changed = vec![PathBuf::from("README.md")];
    validate_worker_execution_journal_evidence(
        &assignment,
        report_path,
        &injected_worker_journal_evidence(WorkerExecutionJournalStatus::Missing),
        &mut missing,
    );
    assert_eq!(missing.status, ReviewStatus::Failed);
    assert!(finding_messages(&missing).contains("execution journal is missing"));

    let mut invalid = injected_child_report(&assignment);
    validate_worker_execution_journal_evidence(
        &assignment,
        report_path,
        &injected_worker_journal_evidence(WorkerExecutionJournalStatus::Invalid(
            "not JSONL".to_string(),
        )),
        &mut invalid,
    );
    assert_eq!(invalid.status, ReviewStatus::Failed);
    assert!(finding_messages(&invalid).contains("execution journal"));
    assert!(finding_messages(&invalid).contains("invalid"));

    let mut unsupported_by_journal = injected_child_report(&assignment);
    unsupported_by_journal.files_changed = vec![PathBuf::from("README.md")];
    unsupported_by_journal.worker_reports[0].files_changed = vec![PathBuf::from("README.md")];
    validate_worker_execution_journal_evidence(
        &assignment,
        report_path,
        &injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(Vec::new())),
        &mut unsupported_by_journal,
    );
    assert_eq!(unsupported_by_journal.status, ReviewStatus::Failed);
    assert!(
        finding_messages(&unsupported_by_journal).contains("not supported by execution journal")
    );

    let mut unsupported_by_git = injected_child_report(&assignment);
    unsupported_by_git.worker_reports[0].files_changed = vec![PathBuf::from("README.md")];
    validate_worker_execution_journal_evidence(
        &assignment,
        report_path,
        &injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(vec![
            injected_journal_entry(vec![PathBuf::from("README.md")]),
        ])),
        &mut unsupported_by_git,
    );
    assert_eq!(unsupported_by_git.status, ReviewStatus::Failed);
    assert!(finding_messages(&unsupported_by_git)
        .contains("not supported by supervisor-inspected Git diff"));

    let mut outside_assigned = injected_child_report(&assignment);
    validate_worker_execution_journal_evidence(
        &assignment,
        report_path,
        &injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(vec![
            injected_journal_entry(vec![PathBuf::from("Cargo.toml")]),
        ])),
        &mut outside_assigned,
    );
    assert_eq!(outside_assigned.status, ReviewStatus::Failed);
    assert!(finding_messages(&outside_assigned).contains("outside assigned_paths"));

    let mut journal_claim_without_git = injected_child_report(&assignment);
    validate_worker_execution_journal_evidence(
        &assignment,
        report_path,
        &injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(vec![
            injected_journal_entry(vec![PathBuf::from("README.md")]),
        ])),
        &mut journal_claim_without_git,
    );
    assert_eq!(journal_claim_without_git.status, ReviewStatus::Failed);
    assert!(finding_messages(&journal_claim_without_git)
        .contains("changed paths are not supported by supervisor-inspected Git diff"));

    let mut command_claim_without_journal = injected_child_report(&assignment);
    command_claim_without_journal.worker_reports[0]
        .commands_run
        .push(injected_command_record());
    validate_worker_execution_journal_evidence(
        &assignment,
        report_path,
        &injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(Vec::new())),
        &mut command_claim_without_journal,
    );
    assert_eq!(command_claim_without_journal.status, ReviewStatus::Failed);
    assert!(finding_messages(&command_claim_without_journal)
        .contains("commands_run entries are not supported by execution journal"));
}

#[cfg(target_os = "linux")]
fn observed_parent_journal(
    script: &str,
) -> (
    tempfile::TempDir,
    PathBuf,
    Oid,
    Vec<WorkerExecutionJournalEntry>,
) {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let temp = tempfile::tempdir().unwrap();
    let worktree = temp.path().canonicalize().unwrap().join("worktree");
    let repo = Repository::init(&worktree).unwrap();
    fs::write(worktree.join("README.md"), "original\n").unwrap();
    let mut index = repo.index().unwrap();
    index.add_path(Path::new("README.md")).unwrap();
    index.write().unwrap();
    let tree_id = index.write_tree().unwrap();
    let tree = repo.find_tree(tree_id).unwrap();
    let signature = git2::Signature::now("Fixture", "fixture@example.invalid").unwrap();
    let base = repo
        .commit(Some("HEAD"), &signature, &signature, "fixture", &tree, &[])
        .unwrap();
    let journal = temp.path().canonicalize().unwrap().join("worker.jsonl");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&journal)
        .unwrap();
    let identity = crate::safe_state::FileIdentity {
        device: file.metadata().unwrap().dev(),
        file: file.metadata().unwrap().ino(),
    };
    let entry = WorkerExecutionJournalEntry {
        command: vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()],
        cwd: worktree.clone(),
        ..injected_journal_entry(Vec::new())
    };
    run_worker_execution_journal_command(&journal, &identity, &entry, false).unwrap();
    let entries = parse_worker_execution_journal(&fs::read(&journal).unwrap(), &journal).unwrap();
    (temp, worktree, base, entries)
}

#[cfg(target_os = "linux")]
#[test]
fn observed_worker_journal_accepts_edit_without_declared_path_and_rejects_outside_scope() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let assignment = injected_assignment(true);
    for (script, accepted) in [
        ("printf edited >> README.md", true),
        (
            "printf edited >> README.md; printf outside > Cargo.toml",
            false,
        ),
    ] {
        let (_temp, worktree, base, entries) = observed_parent_journal(script);
        let mut report = injected_child_report(&assignment);
        report.files_changed = entries[1].changed_paths.clone();
        report.worker_reports[0].files_changed = report.files_changed.clone();
        let journals =
            injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(entries));
        validate_worker_journal_worktree_binding(&journals, &worktree, &base, &mut report);
        validate_worker_execution_journal_evidence(
            &assignment,
            Path::new("report.json"),
            &journals,
            &mut report,
        );
        assert_eq!(report.accepted, accepted, "{}", finding_messages(&report));
        assert_eq!(
            report.status,
            if accepted {
                ReviewStatus::Succeeded
            } else {
                ReviewStatus::Failed
            }
        );
        if !accepted {
            assert!(finding_messages(&report).contains("outside assigned_paths"));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn observed_worker_journal_parent_rejects_forged_delta_worktree_and_base() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let assignment = injected_assignment(true);
    let (_temp, worktree, base, entries) = observed_parent_journal("printf edited >> README.md");
    for spoof in ["delta", "worktree", "identity", "head"] {
        let mut forged = entries.clone();
        match spoof {
            "delta" => forged[1].changed_paths.clear(),
            "worktree" => {
                for entry in &mut forged {
                    entry.observation.as_mut().unwrap().worktree = PathBuf::from("/unrelated");
                }
            }
            "identity" => {
                for entry in &mut forged {
                    entry.observation.as_mut().unwrap().worktree_identity.file += 1;
                }
            }
            "head" => {
                for entry in &mut forged {
                    entry.observation.as_mut().unwrap().head_oid = Some("0".repeat(40));
                }
            }
            _ => unreachable!(),
        }
        let mut report = injected_child_report(&assignment);
        report.files_changed = vec![PathBuf::from("README.md")];
        report.worker_reports[0].files_changed = report.files_changed.clone();
        let journals =
            injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(forged));
        validate_worker_journal_worktree_binding(&journals, &worktree, &base, &mut report);
        validate_worker_execution_journal_evidence(
            &assignment,
            Path::new("report.json"),
            &journals,
            &mut report,
        );
        assert!(!report.accepted, "spoof {spoof} accepted");
        assert_eq!(report.status, ReviewStatus::Failed);
    }
}

#[test]
fn worker_journal_reconciliation_accepts_exact_multiline_and_failed_command_identities() {
    let assignment = injected_assignment(true);
    let report_path = Path::new("worker-journal-exact-command-identities.json");
    let cwd = PathBuf::from("/native/local/tmp/c6/a1/.mars/worktrees/r/assignment-001");
    let multiline_command = vec![
        "bash".to_string(),
        "-lc".to_string(),
        "set -euo pipefail\nprivate_git=/native/local/tmp/c6/a1/r/.git/worktrees/assignment-001/mars-private-git-v1\ncommon_objects=/native/local/tmp/c6/a1/r/.git/objects\nGIT_ALTERNATE_OBJECT_DIRECTORIES=\"$common_objects\" git --git-dir=\"$private_git\" --work-tree=/native/local/tmp/c6/a1/.mars/worktrees/r/assignment-001 status --short".to_string(),
    ];
    let failed_command = vec![
        "bash".to_string(),
        "-lc".to_string(),
        "git add -- RELEASE_NOTES.md".to_string(),
    ];

    let mut multiline_record = injected_command_record();
    multiline_record.command = multiline_command.clone();
    multiline_record.cwd = cwd.clone();
    let mut failed_record = injected_command_record();
    failed_record.command = failed_command.clone();
    failed_record.cwd = cwd.clone();
    failed_record.exit_code = Some(128);
    failed_record.status = ReviewStatus::Failed;
    failed_record.error = Some("managed worktree index is read-only".to_string());

    let journals = injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(vec![
        WorkerExecutionJournalEntry {
            command: multiline_command,
            cwd: cwd.clone(),
            start_timestamp: "2026-08-25T02:16:22Z".to_string(),
            end_timestamp: "2026-08-25T02:16:22Z".to_string(),
            changed_paths: Vec::new(),
            observation: None,
        },
        WorkerExecutionJournalEntry {
            command: failed_command,
            cwd,
            start_timestamp: "2026-08-25T02:15:49Z".to_string(),
            end_timestamp: "2026-08-25T02:15:49Z".to_string(),
            changed_paths: Vec::new(),
            observation: None,
        },
    ]));

    let mut exact = injected_child_report(&assignment);
    exact.worker_reports[0].commands_run = vec![multiline_record, failed_record];
    validate_worker_execution_journal_evidence(&assignment, report_path, &journals, &mut exact);

    assert_eq!(exact.status, ReviewStatus::Succeeded);
    assert!(exact.accepted);
    assert!(!exact.rejected);
    assert_eq!(
        exact.worker_reports[0].commands_run[1].status,
        ReviewStatus::Failed,
        "a failed command remains reportable when its command and cwd identity are exact"
    );
    assert!(!finding_messages(&exact).contains("not supported by execution journal"));

    // A private launch schema accepts the absolute spelling, but only the
    // exact journal-bound cwd may survive reconciliation (including whitespace).
    for wrong_cwd in [
        ".",
        "/private/other-worker",
        " /native/local/tmp/c6/a1/.mars/worktrees/r/assignment-001",
    ] {
        let mut wrong = injected_child_report(&assignment);
        wrong.worker_reports[0].commands_run = exact.worker_reports[0].commands_run.clone();
        wrong.worker_reports[0].commands_run[0].cwd = PathBuf::from(wrong_cwd);
        validate_worker_execution_journal_evidence(&assignment, report_path, &journals, &mut wrong);
        assert!(!wrong.accepted);
        assert_eq!(wrong.status, ReviewStatus::Failed);
        assert!(finding_messages(&wrong)
            .contains("commands_run entries are not supported by execution journal"));
    }

    let mut paraphrased = injected_child_report(&assignment);
    paraphrased.worker_reports[0].commands_run = exact.worker_reports[0].commands_run.clone();
    paraphrased.worker_reports[0].commands_run[0].command[2] =
        "validate private Git status".to_string();
    validate_worker_execution_journal_evidence(
        &assignment,
        report_path,
        &journals,
        &mut paraphrased,
    );

    assert_eq!(paraphrased.status, ReviewStatus::Failed);
    assert!(!paraphrased.accepted);
    assert!(paraphrased.rejected);
    assert!(finding_messages(&paraphrased)
        .contains("commands_run entries are not supported by execution journal"));
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_native_and_wrapped_edit_reports_require_exact_observed_command() {
    use clap::Parser;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    // R39x1b captured a native Codex edit between two --observe-changes -- true
    // calls, then reported an unjournaled apply_patch. Exercise both documented
    // native reporting choices and the productive Grok wrapped-shell path.
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    for mode in [
        "native_true",
        "native_payload",
        "native_pending",
        "native_relaunch",
        "wrapped_shell",
    ] {
        let (temp, worktree, base, _) = observed_parent_journal("true");
        let mut journal = temp.path().canonicalize().unwrap().join("worker.jsonl");
        let metadata = fs::metadata(&journal).unwrap();
        let mut identity = crate::safe_state::FileIdentity {
            device: metadata.dev(),
            file: metadata.ino(),
        };
        let automatic_entry = |command: Vec<String>| WorkerExecutionJournalEntry {
            command,
            cwd: worktree.clone(),
            start_timestamp: String::new(),
            end_timestamp: String::new(),
            changed_paths: Vec::new(),
            observation: None,
        };
        let patch = format!(
            "*** Begin Patch\n*** Update File: {}/README.md\n@@\n original\n+Hello from MARS\n*** End Patch",
            worktree.display()
        );
        let native_argv = vec!["apply_patch".to_string(), patch];
        let edit_argv = match mode {
            "wrapped_shell" => vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf 'Hello from MARS\\n' >> README.md".into(),
            ],
            "native_payload" => native_argv.clone(),
            _ => vec!["true".into()],
        };
        if mode != "wrapped_shell" {
            run_worker_execution_journal_command_with_clock(
                &journal,
                &identity,
                &automatic_entry(vec!["true".into()]),
                true,
                true,
            )
            .unwrap();
            // Stand in for the runtime's native edit; observation must not
            // launch apply_patch or apply its payload a second time.
            fs::write(worktree.join("README.md"), "original\nHello from MARS\n").unwrap();
        }
        let verify_argv = vec![
            "/bin/sh".into(),
            "-c".into(),
            "test \"$(cat README.md)\" = \"$(printf 'original\\nHello from MARS')\"".into(),
        ];
        if matches!(mode, "native_pending" | "native_relaunch") {
            if mode == "native_relaunch" {
                // Production corrections keep the worktree and bind a new,
                // empty journal. Never reuse or repair the previous attempt.
                journal = journal.with_file_name("relaunch.jsonl");
                let file = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&journal)
                    .unwrap();
                identity = crate::safe_state::FileIdentity {
                    device: file.metadata().unwrap().dev(),
                    file: file.metadata().unwrap().ino(),
                };
            }
            let before = fs::read(&journal).unwrap();
            let error = run_worker_execution_journal_command_with_clock(
                &journal,
                &identity,
                &automatic_entry(verify_argv.clone()),
                false,
                true,
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.starts_with("WorkerJournalObservationRequired:"),
                "{error}"
            );
            assert_eq!(fs::read(&journal).unwrap(), before);
            let argv: Vec<String> = serde_json::from_str(
                error
                    .split_once("Observation argv (JSON array): ")
                    .unwrap()
                    .1,
            )
            .unwrap();
            crate::cli::Cli::try_parse_from(argv)
                .unwrap()
                .run()
                .unwrap();
        } else {
            run_worker_execution_journal_command_with_clock(
                &journal,
                &identity,
                &automatic_entry(edit_argv.clone()),
                mode != "wrapped_shell",
                true,
            )
            .unwrap();
        }
        run_worker_execution_journal_command_with_clock(
            &journal,
            &identity,
            &automatic_entry(verify_argv.clone()),
            false,
            true,
        )
        .unwrap();
        let entries =
            parse_worker_execution_journal(&fs::read(&journal).unwrap(), &journal).unwrap();
        assert!(entries.iter().any(|entry| {
            entry.command == edit_argv && entry.changed_paths == vec![PathBuf::from("README.md")]
        }));
        let journals =
            injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(entries));
        let mut assignment = injected_assignment(true);
        let mut report = injected_child_report(&assignment);
        assignment.id = "worker-a".into();
        assignment.role = AgentRole::Worker;
        assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        assignment.worker_assignments.clear();
        report.id = assignment.id.clone();
        report.files_changed = vec![PathBuf::from("README.md")];
        let worker = &mut report.worker_reports[0];
        worker.files_changed = report.files_changed.clone();
        worker.commands_run = [edit_argv, verify_argv.clone()]
            .into_iter()
            .map(|command| CommandRunRecord {
                command,
                cwd: worktree.clone(),
                journal_record: None,
                ..injected_command_record()
            })
            .collect();
        worker.validation_results[0].command = verify_argv;
        report.commands_run = worker.commands_run.clone();
        report.validation_results = worker.validation_results.clone();
        let report_path = Path::new("native-edit-report.json");
        validate_worker_journal_worktree_binding(&journals, &worktree, &base, &mut report);
        validate_worker_execution_journal_evidence(
            &assignment,
            report_path,
            &journals,
            &mut report,
        );
        assert!(report.accepted, "{mode}: {}", finding_messages(&report));
        let finalized = finalized_direct_worker_report(&assignment, &report, report_path);
        assert!(finalized.accepted);
        assert_eq!(finalized.status, ReviewStatus::Succeeded);
        assert_eq!(
            fs::read_to_string(worktree.join("README.md")).unwrap(),
            "original\nHello from MARS\n"
        );

        if matches!(mode, "native_pending" | "native_relaunch") {
            let mut outside_scope = assignment.clone();
            outside_scope.assigned_paths = vec![PathBuf::from("src/allowed.rs")];
            let mut rejected = report.clone();
            validate_worker_execution_journal_evidence(
                &outside_scope,
                report_path,
                &journals,
                &mut rejected,
            );
            assert!(!rejected.accepted, "{mode}: recovered edit escaped scope");
            assert!(finding_messages(&rejected).contains("outside assigned_paths"));
        }

        // Neither a true observation nor an observed content digest is a
        // license to infer a native command identity. A modified payload is
        // equally unsupported even when its filename and cwd are unchanged.
        let mut unsupported = report;
        let mut unjournaled_native = native_argv;
        if mode == "native_payload" {
            unjournaled_native[1].push('\n');
        }
        unsupported.worker_reports[0].commands_run[0].command = unjournaled_native;
        unsupported.commands_run = unsupported.worker_reports[0].commands_run.clone();
        validate_worker_execution_journal_evidence(
            &assignment,
            report_path,
            &journals,
            &mut unsupported,
        );
        assert!(!unsupported.accepted, "{mode}");
        assert!(finding_messages(&unsupported)
            .contains("commands_run entries are not supported by execution journal"));
        assert!(!finalized_direct_worker_report(&assignment, &unsupported, report_path).accepted);
    }
}

#[cfg(target_os = "linux")]
fn wrapper_journal_fixture(
    observe: bool,
) -> (
    tempfile::TempDir,
    WorkerExecutionJournalEvidenceSet,
    Vec<String>,
) {
    use std::os::unix::fs::MetadataExt;
    let (temp, cwd, _, mut entries) =
        observed_parent_journal("printf '%s\\n' 'literal $value' > /dev/null");
    let journal = temp.path().canonicalize().unwrap().join("worker.jsonl");
    let metadata = fs::metadata(&journal).unwrap();
    let binding = WorkerJournalCommandBinding {
        executable: PathBuf::from("/run/provided MARS/mars"),
        journal: journal.clone(),
        device: metadata.dev(),
        inode: metadata.ino(),
        cwd: cwd.clone(),
    };
    if observe {
        let entry = WorkerExecutionJournalEntry {
            command: vec!["true".into()],
            cwd,
            ..injected_journal_entry(Vec::new())
        };
        run_worker_execution_journal_command(
            &journal,
            &crate::safe_state::FileIdentity {
                device: binding.device,
                file: binding.inode,
            },
            &entry,
            true,
        )
        .unwrap();
        entries = parse_worker_execution_journal(&fs::read(&journal).unwrap(), &journal).unwrap();
    }
    let entry = entries.last().unwrap();
    let mut wrapper = vec![
        binding.executable.to_str().unwrap().to_string(),
        "supervise".into(),
        "journal-append".into(),
        "--journal".into(),
        binding.journal.to_str().unwrap().to_string(),
        "--device".into(),
        binding.device.to_string(),
        "--inode".into(),
        binding.inode.to_string(),
        "--cwd".into(),
        binding.cwd.to_str().unwrap().to_string(),
        "--start-timestamp".into(),
        entry.start_timestamp.clone(),
        "--end-timestamp".into(),
        entry.end_timestamp.clone(),
    ];
    if observe {
        wrapper.push("--observe-changes".into());
    }
    wrapper.push("--".into());
    wrapper.extend(entry.command.clone());
    let mut journals =
        injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(entries));
    journals.get_mut("worker-a").unwrap().command_binding = Some(binding);
    (temp, journals, wrapper)
}

#[cfg(target_os = "linux")]
fn shell_quote_wrapper(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| format!("'{}'", arg.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(target_os = "linux")]
fn reconcile_wrapper(
    journals: &WorkerExecutionJournalEvidenceSet,
    wrapper: Vec<String>,
) -> OrchestratorReviewReport {
    let assignment = injected_assignment(true);
    let mut report = injected_child_report(&assignment);
    let mut record = injected_command_record();
    record.cwd = journals["worker-a"]
        .command_binding
        .as_ref()
        .unwrap()
        .cwd
        .clone();
    record.command = wrapper.clone();
    report.worker_reports[0].commands_run = vec![record];
    report.worker_reports[0]
        .validation_results
        .push(ValidationResult {
            name: "wrapper validation".into(),
            command: wrapper,
            status: ReviewStatus::Succeeded,
            message: None,
        });
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("wrapper-report.json"),
        journals,
        &mut report,
    );
    report
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_wrapper_forms_canonicalize_only_to_finished_bound_records() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    for observe in [false, true] {
        let (_temp, journals, wrapper) = wrapper_journal_fixture(observe);
        let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
            panic!("loaded")
        };
        let expected = &entries.last().unwrap().command;
        let mut dynamic = wrapper.clone();
        dynamic[12] = "$start_ts".into();
        dynamic[14] = "$(date -u +%FT%TZ)".into();
        let dynamic_script = shell_quote_wrapper(&dynamic)
            .replace("'$start_ts'", "\"$start_ts\"")
            .replace("'$(date -u +%FT%TZ)'", "\"$(date -u +%FT%TZ)\"");
        for command in [
            wrapper.clone(),
            // clap also accepts literal --flag=value options.
            wrapper[..3]
                .iter()
                .cloned()
                .chain(
                    wrapper[3..15]
                        .chunks(2)
                        .map(|pair| format!("{}={}", pair[0], pair[1])),
                )
                .chain(wrapper[15..].iter().cloned())
                .collect(),
            vec![
                "/bin/bash".into(),
                "-lc".into(),
                shell_quote_wrapper(&wrapper),
            ],
            vec![
                "/bin/bash".into(),
                "-c".into(),
                shell_quote_wrapper(&wrapper),
            ],
            vec![
                "/bin/bash".into(),
                "-lc".into(),
                format!("start_ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ'); {dynamic_script}"),
            ],
        ] {
            let report = reconcile_wrapper(&journals, command.clone());
            assert!(
                report.accepted,
                "observe={observe}, command={command:?}, findings={:?}",
                report.findings
            );
            assert_eq!(&report.worker_reports[0].commands_run[0].command, expected);
            assert_eq!(
                &report.worker_reports[0]
                    .validation_results
                    .last()
                    .unwrap()
                    .command,
                expected
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_wrapper_forms_refuse_wrong_bindings_missing_commands_and_ambiguous_shell() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals, wrapper) = wrapper_journal_fixture(false);
    for index in [0, 4, 6, 8, 10, 12, 14, 16] {
        let mut wrong = wrapper.clone();
        if matches!(index, 6 | 8) {
            wrong[index] = (wrong[index].parse::<u64>().unwrap() + 1).to_string();
        } else {
            wrong[index].push_str("-wrong");
        }
        for command in [
            wrong.clone(),
            vec![
                "/bin/bash".into(),
                "-lc".into(),
                shell_quote_wrapper(&wrong),
            ],
        ] {
            let report = reconcile_wrapper(&journals, command.clone());
            assert!(!report.accepted, "index={index} command={command:?}");
            assert!(finding_messages(&report).contains("commands_run entries are not supported"));
            assert_eq!(report.worker_reports[0].commands_run[0].command, command);
        }
    }
    let script = shell_quote_wrapper(&wrapper);
    for ambiguous in [
        format!("false; {script}"),
        format!("{script}; true"),
        format!("{script} && true"),
        format!("{script}\ntrue"),
        format!("{script} > /tmp/output"),
        format!("start_ts=$(other-command); {script}"),
        format!("start_ts=$(date -u +%FT%TZ); {script};"),
        script.replace(&format!("'{}'", wrapper[12]), "\"$unknown\""),
        script.replace(&format!("'{}'", wrapper[12]), "\"$(date -u +%FT%TZ"),
        script.replace(
            &format!("'{}'", wrapper[12]),
            "\"$(date -u +%FT%TZ; false)\"",
        ),
        format!(
            "start_ts=$(date -u +%FT%TZ); {}",
            script.replace(&format!("'{}'", wrapper[12]), "\"$start_ts\"'suffix'")
        ),
        format!("{} --cwd '{}'", script, wrapper[10]),
    ] {
        let report = reconcile_wrapper(
            &journals,
            vec!["/bin/bash".into(), "-lc".into(), ambiguous.clone()],
        );
        assert!(!report.accepted, "ambiguous={ambiguous}");
    }
    for flag in [
        "--journal",
        "--device",
        "--inode",
        "--cwd",
        "--start-timestamp",
        "--end-timestamp",
    ] {
        let mut missing = wrapper.clone();
        let index = missing.iter().position(|arg| arg == flag).unwrap();
        missing.drain(index..index + 2);
        assert!(
            !reconcile_wrapper(&journals, missing).accepted,
            "missing {flag}"
        );
        let mut duplicate = wrapper.clone();
        duplicate.splice(3..3, [flag.to_string(), wrapper[index + 1].clone()]);
        assert!(
            !reconcile_wrapper(&journals, duplicate).accepted,
            "duplicate {flag}"
        );
    }
    let mut absent = journals.clone();
    absent.get_mut("worker-a").unwrap().status = WorkerExecutionJournalStatus::Loaded(Vec::new());
    assert!(!reconcile_wrapper(&absent, wrapper.clone()).accepted);
    let mut legacy = journals.clone();
    let WorkerExecutionJournalStatus::Loaded(entries) =
        &mut legacy.get_mut("worker-a").unwrap().status
    else {
        panic!("loaded")
    };
    for entry in entries {
        entry.observation = None;
    }
    assert!(!reconcile_wrapper(&legacy, wrapper.clone()).accepted);
    let mut wrong_declaration = wrapper.clone();
    wrong_declaration.splice(3..3, ["--changed-path".into(), "absent.txt".into()]);
    assert!(!reconcile_wrapper(&journals, wrong_declaration).accepted);
    let mut no_separator = wrapper.clone();
    no_separator.remove(15);
    assert!(!reconcile_wrapper(&journals, no_separator).accepted);
    for mismatch in [
        "report-cwd",
        "missing-launch-binding",
        "wrong-mode",
        "unfinished",
    ] {
        let assignment = injected_assignment(true);
        let mut report = injected_child_report(&assignment);
        let mut record = injected_command_record();
        record.command = wrapper.clone();
        record.cwd = journals["worker-a"]
            .command_binding
            .as_ref()
            .unwrap()
            .cwd
            .clone();
        let mut evidence = journals.clone();
        match mismatch {
            "report-cwd" => record.cwd.push("wrong"),
            "missing-launch-binding" => {
                evidence.get_mut("worker-a").unwrap().command_binding = None
            }
            "wrong-mode" => record.command.insert(15, "--observe-changes".into()),
            "unfinished" => {
                let WorkerExecutionJournalStatus::Loaded(entries) =
                    &mut evidence.get_mut("worker-a").unwrap().status
                else {
                    panic!("loaded")
                };
                entries.pop();
            }
            _ => unreachable!(),
        }
        report.worker_reports[0].commands_run = vec![record];
        validate_worker_execution_journal_evidence(
            &assignment,
            Path::new("wrapper-report.json"),
            &evidence,
            &mut report,
        );
        assert!(!report.accepted, "{mismatch}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_repeated_wrappers_require_literal_timestamps_and_exact_paths() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, mut journals, wrapper) = wrapper_journal_fixture(false);
    let WorkerExecutionJournalStatus::Loaded(entries) =
        &mut journals.get_mut("worker-a").unwrap().status
    else {
        panic!("loaded")
    };
    let mut repeated = entries.clone();
    for entry in &mut repeated {
        entry.start_timestamp = "2026-01-01T00:00:02Z".into();
        entry.end_timestamp = "2026-01-01T00:00:03Z".into();
    }
    entries.extend(repeated);
    assert!(validate_worker_journal_observations(entries).is_ok());
    let script = shell_quote_wrapper(&wrapper)
        .replace(&format!("'{}'", wrapper[12]), "\"$(date -u +%FT%TZ)\"")
        .replace(&format!("'{}'", wrapper[14]), "\"$(date -u +%FT%TZ)\"");
    let command = vec!["/bin/bash".into(), "-lc".into(), script];
    let report = reconcile_wrapper(&journals, command.clone());
    assert!(!report.accepted, "{}", finding_messages(&report));
    assert_eq!(report.worker_reports[0].commands_run[0].command, command);
    assert!(reconcile_wrapper(&journals, wrapper.clone()).accepted);

    // Exercise row selection directly: repeated argv requires an explicit exact
    // declaration, even when literal timestamps identify just one row.
    let journal = &journals["worker-a"];
    let WorkerExecutionJournalStatus::Loaded(entries) = &journal.status else {
        panic!("loaded")
    };
    let mut candidates = entries.clone();
    candidates[1].changed_paths = vec![PathBuf::from("README.md")];
    let mut record = injected_command_record();
    record.cwd = journal.command_binding.as_ref().unwrap().cwd.clone();
    record.command = wrapper.clone();
    assert!(journal_command::canonicalize_wrapper(&record, journal, &candidates).is_none());
    record
        .command
        .splice(3..3, ["--changed-path".into(), "README.md".into()]);
    assert_eq!(
        journal_command::canonicalize_wrapper(&record, journal, &candidates),
        Some(candidates[1].command.clone())
    );
    record.command[4] = "other.txt".into();
    assert!(journal_command::canonicalize_wrapper(&record, journal, &candidates).is_none());
    // Identical literal identities still cannot choose between two finished rows.
    candidates.push(candidates[1].clone());
    record.command[4] = "README.md".into();
    assert!(journal_command::canonicalize_wrapper(&record, journal, &candidates).is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_auto_timestamp_wrapper_requires_unique_finished_command() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, mut journals, mut wrapper) = wrapper_journal_fixture(false);
    wrapper.splice(11..15, ["--auto-timestamps".to_string()]);
    assert!(reconcile_wrapper(&journals, wrapper.clone()).accepted);
    let WorkerExecutionJournalStatus::Loaded(entries) =
        &mut journals.get_mut("worker-a").unwrap().status
    else {
        panic!("loaded")
    };
    entries.extend(entries.clone());
    // Automatic timestamps do not resolve ambiguous repeated wrapper identities.
    assert!(!reconcile_wrapper(&journals, wrapper.clone()).accepted);
    wrapper.splice(3..3, ["--start-timestamp".into(), "invented".into()]);
    assert!(!reconcile_wrapper(&journals, wrapper).accepted);
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_wrapper_rejects_non_shell_whitespace() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals, wrapper) = wrapper_journal_fixture(false);
    let script = shell_quote_wrapper(&wrapper);
    for whitespace in ['\u{a0}', '\u{b}', '\u{2028}', '\r'] {
        for script in [
            format!("{whitespace}{script}"),
            format!("start_ts=$(date -u +%FT%TZ);{whitespace}{script}"),
        ] {
            let command = vec!["/bin/bash".into(), "-lc".into(), script];
            let report = reconcile_wrapper(&journals, command.clone());
            assert!(!report.accepted, "whitespace={whitespace:?}");
            assert_eq!(report.worker_reports[0].commands_run[0].command, command);
        }
    }
    assert!(
        reconcile_wrapper(
            &journals,
            vec!["bash".into(), "-lc".into(), format!(" \t\n{script}\n")],
        )
        .accepted
    );
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_prefixed_shell_wrapper_is_rejected_and_left_unchanged() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals, wrapper) = wrapper_journal_fixture(false);
    let assignment = injected_assignment(true);
    let command = vec![
        "bash".into(),
        "-lc".into(),
        format!("LC_ALL=C {}", shell_quote_wrapper(&wrapper)),
    ];
    for location in 0..3 {
        let mut report = injected_child_report(&assignment);
        let mut record = injected_command_record();
        record.cwd = journals["worker-a"]
            .command_binding
            .as_ref()
            .unwrap()
            .cwd
            .clone();
        record.command = wrapper.clone();
        report.worker_reports[0].commands_run = vec![record.clone()];
        match location {
            0 => {
                record.command = command.clone();
                report.commands_run = vec![record];
            }
            1 => report.validation_results[0].command = command.clone(),
            _ => report.worker_reports[0].validation_results[0].command = command.clone(),
        }
        validate_worker_execution_journal_evidence(
            &assignment,
            Path::new("prefixed-wrapper.json"),
            &journals,
            &mut report,
        );
        assert!(!report.accepted, "location={location}");
        let actual = match location {
            0 => &report.commands_run[0].command,
            1 => &report.validation_results[0].command,
            _ => &report.worker_reports[0].validation_results[0].command,
        };
        assert_eq!(actual, &command, "location={location}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_wrapper_started_only_is_rejected_by_canonicalizer_phase_filter() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals, wrapper) = wrapper_journal_fixture(false);
    let journal = &journals["worker-a"];
    let WorkerExecutionJournalStatus::Loaded(entries) = &journal.status else {
        panic!("loaded")
    };
    let mut record = injected_command_record();
    record.cwd = journal.command_binding.as_ref().unwrap().cwd.clone();
    record.command = wrapper;
    assert!(journal_command::canonicalize_wrapper(&record, journal, entries).is_some());
    assert_eq!(
        entries[0].observation.as_ref().unwrap().phase,
        WorkerJournalObservationPhase::Started
    );
    // Bypass observation validation so only the canonicalizer can reject this.
    assert!(journal_command::canonicalize_wrapper(&record, journal, &entries[..1]).is_none());
}

#[cfg(target_os = "linux")]
fn journal_record_reference_fixture(
    script: &str,
) -> (tempfile::TempDir, WorkerExecutionJournalEvidenceSet) {
    use std::os::unix::fs::MetadataExt;
    let (temp, cwd, _, entries) = observed_parent_journal(script);
    let journal = temp.path().canonicalize().unwrap().join("worker.jsonl");
    let metadata = fs::metadata(&journal).unwrap();
    let mut journals =
        injected_worker_journal_evidence(WorkerExecutionJournalStatus::Loaded(entries));
    journals.get_mut("worker-a").unwrap().command_binding = Some(WorkerJournalCommandBinding {
        executable: PathBuf::from("/run/provided MARS/mars"),
        journal,
        device: metadata.dev(),
        inode: metadata.ino(),
        cwd,
    });
    (temp, journals)
}

#[cfg(target_os = "linux")]
#[test]
fn journal_record_reference_resolves_multiline_command() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let script = "printf 'a\\n'\n\nprintf 'b\\n'";
    let (_temp, journals) = journal_record_reference_fixture(script);
    let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
        panic!("loaded")
    };
    let line = entries.len() as u64;
    let entry = entries.last().unwrap();
    let assignment = injected_assignment(true);
    let mut report = injected_child_report(&assignment);
    let mut record = injected_command_record();
    record.command = Vec::new();
    record.cwd = entry.cwd.clone();
    record.journal_record = Some(JournalRecordReference {
        line,
        start_timestamp: entry.start_timestamp.clone(),
    });
    report.worker_reports[0].commands_run = vec![record];
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("journal-record-reference.json"),
        &journals,
        &mut report,
    );
    assert!(report.accepted, "{}", finding_messages(&report));
    assert_eq!(
        &report.worker_reports[0].commands_run[0].command,
        &entry.command
    );
}

#[cfg(target_os = "linux")]
#[test]
fn journal_record_reference_accepts_exact_matching_command() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let script = "printf 'a\\n'\n\nprintf 'b\\n'";
    let (_temp, journals) = journal_record_reference_fixture(script);
    let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
        panic!("loaded")
    };
    let line = entries.len() as u64;
    let entry = entries.last().unwrap();
    let assignment = injected_assignment(true);
    let mut report = injected_child_report(&assignment);
    let mut record = injected_command_record();
    record.command = entry.command.clone();
    record.cwd = entry.cwd.clone();
    record.journal_record = Some(JournalRecordReference {
        line,
        start_timestamp: entry.start_timestamp.clone(),
    });
    report.worker_reports[0].commands_run = vec![record];
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("journal-record-reference.json"),
        &journals,
        &mut report,
    );
    assert!(report.accepted, "{}", finding_messages(&report));
    assert_eq!(
        &report.worker_reports[0].commands_run[0].command,
        &entry.command
    );

    let assignment = injected_assignment(true);
    let mut report = injected_child_report(&assignment);
    let mut record = injected_command_record();
    record.command = entry.command.clone();
    record.cwd = PathBuf::from("/nonexistent-cwd");
    record.journal_record = Some(JournalRecordReference {
        line,
        start_timestamp: entry.start_timestamp.clone(),
    });
    report.worker_reports[0].commands_run = vec![record];
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("journal-record-reference.json"),
        &journals,
        &mut report,
    );
    assert!(!report.accepted);
    assert!(finding_messages(&report).contains("journal_record"));
}

#[cfg(target_os = "linux")]
#[test]
fn journal_record_reference_completes_omitted_journal_commands() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals) = journal_record_reference_fixture("printf 'a\\n'");
    let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
        panic!("loaded")
    };
    let line = entries.len() as u64;
    let entry = entries.last().unwrap();
    let assignment = injected_assignment(true);
    let mut report = injected_child_report(&assignment);
    report.worker_reports[0].commands_run = Vec::new();
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("omitted-journal-command.json"),
        &journals,
        &mut report,
    );
    assert!(report.accepted, "{}", finding_messages(&report));
    let worker = &report.worker_reports[0];
    assert_eq!(worker.commands_run.len(), 1);
    let appended = &worker.commands_run[0];
    assert_eq!(appended.command, entry.command);
    assert_eq!(appended.cwd, entry.cwd);
    assert_eq!(appended.status, ReviewStatus::Succeeded);
    assert!(appended.stdout.is_empty() && appended.stderr.is_empty());
    assert_eq!(
        appended.journal_record,
        Some(JournalRecordReference {
            line,
            start_timestamp: entry.start_timestamp.clone(),
        })
    );
    assert!(worker.findings.iter().any(|finding| {
        finding.severity == FindingSeverity::Info
            && finding
                .message
                .contains("MARS appended 1 commands_run entries")
    }));
}

#[cfg(target_os = "linux")]
#[test]
fn journal_record_reference_binds_complete_commands_run() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals) = journal_record_reference_fixture("printf 'a\\n'");
    let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
        panic!("loaded")
    };
    let entry = entries.last().unwrap();
    let assignment = injected_assignment(true);
    let mut report = injected_child_report(&assignment);
    let mut record = injected_command_record();
    record.command = entry.command.clone();
    record.cwd = entry.cwd.clone();
    report.worker_reports[0].commands_run = vec![record.clone()];
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("complete-journal-commands.json"),
        &journals,
        &mut report,
    );
    assert!(report.accepted, "{}", finding_messages(&report));
    // The reported command is bound to its journal record (#1075); nothing is appended.
    record.journal_record = Some(JournalRecordReference {
        line: entries.len() as u64,
        start_timestamp: entry.start_timestamp.clone(),
    });
    assert_eq!(report.worker_reports[0].commands_run, vec![record]);
    assert!(!report.worker_reports[0]
        .findings
        .iter()
        .any(|finding| finding.message.contains("MARS appended")));
}

#[cfg(target_os = "linux")]
#[test]
fn reported_journal_command_binding_excuses_direct_worker_exploratory_failure() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, mut journals) = journal_record_reference_fixture("printf 'a\\n'");
    let WorkerExecutionJournalStatus::Loaded(entries) =
        &mut journals.get_mut("worker-a").unwrap().status
    else {
        panic!("loaded")
    };
    // The exploratory command exited 1, like rg without a match (#1075).
    entries
        .last_mut()
        .unwrap()
        .observation
        .as_mut()
        .unwrap()
        .exit_code = Some(1);
    let entry = entries.last().unwrap().clone();
    let reference = Some(JournalRecordReference {
        line: entries.len() as u64,
        start_timestamp: entry.start_timestamp.clone(),
    });
    let direct_report = |record: CommandRunRecord| {
        let mut assignment = injected_assignment(true);
        let mut worker = injected_child_report(&assignment).worker_reports.remove(0);
        assignment.id = worker.id.clone();
        assignment.role = AgentRole::Worker;
        assignment.worker_assignments.clear();
        worker.commands_run = vec![record];
        worker.validation_results[0].command = vec!["cargo".to_string(), "test".to_string()];
        let mut report = direct_worker_report_envelope(worker);
        validate_worker_execution_journal_evidence(
            &assignment,
            Path::new("reported-exploratory-failure.json"),
            &journals,
            &mut report,
        );
        report
    };
    let mut record = injected_command_record();
    record.command = entry.command.clone();
    record.cwd = entry.cwd.clone();
    record.status = ReviewStatus::Failed;
    record.exit_code = Some(1);

    // The reported failure is bound in the envelope and in its nested report
    // alike, so it does not fail the validated Worker (#1061).
    let report = direct_report(record.clone());
    assert!(report.accepted, "{}", finding_messages(&report));
    assert_eq!(report.commands_run.len(), 1);
    assert_eq!(report.commands_run[0].journal_record, reference);
    assert_eq!(report.worker_reports[0].commands_run, report.commands_run);
    assert!(!worker_technical_failure(&report.worker_reports[0], &[]));

    // A reported status that differs from the journal record stays unbound; the
    // journal record is appended separately, as before (#1053).
    record.status = ReviewStatus::Succeeded;
    record.exit_code = Some(0);
    let report = direct_report(record);
    let commands = &report.worker_reports[0].commands_run;
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0].journal_record, None);
    assert_eq!(commands[1].journal_record, reference);
    assert_eq!(&report.commands_run, commands);
}

#[cfg(target_os = "linux")]
#[test]
fn journal_record_reference_rejects_invalid_references() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals) = journal_record_reference_fixture("printf 'a\\n'\n\nprintf 'b\\n'");
    let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
        panic!("loaded")
    };
    let finished = entries.last().unwrap();
    let valid_line = entries.len() as u64;
    for (line, start_timestamp, command) in [
        (0, finished.start_timestamp.clone(), Vec::new()),
        (valid_line + 1, finished.start_timestamp.clone(), Vec::new()),
        (1, entries[0].start_timestamp.clone(), Vec::new()),
        (valid_line, "1970-01-01T00:00:00Z".to_string(), Vec::new()),
        (
            valid_line,
            finished.start_timestamp.clone(),
            vec!["retyped".to_string()],
        ),
    ] {
        let assignment = injected_assignment(true);
        let mut report = injected_child_report(&assignment);
        let mut record = injected_command_record();
        record.command = command;
        record.cwd = finished.cwd.clone();
        record.journal_record = Some(JournalRecordReference {
            line,
            start_timestamp,
        });
        report.worker_reports[0].commands_run = vec![record];
        validate_worker_execution_journal_evidence(
            &assignment,
            Path::new("journal-record-reference.json"),
            &journals,
            &mut report,
        );
        assert!(!report.accepted, "line={line}");
        assert!(
            finding_messages(&report).contains("journal_record"),
            "line={line}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn journal_record_reference_invalid_wrapper_command_stays_unchanged() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals, wrapper) = wrapper_journal_fixture(false);
    let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
        panic!("loaded")
    };
    let entry = entries.last().unwrap();
    let assignment = injected_assignment(true);
    let mut report = injected_child_report(&assignment);
    let mut record = injected_command_record();
    record.command = wrapper.clone();
    record.cwd = journals["worker-a"]
        .command_binding
        .as_ref()
        .unwrap()
        .cwd
        .clone();
    record.journal_record = Some(JournalRecordReference {
        line: entries.len() as u64,
        start_timestamp: entry.start_timestamp.clone(),
    });
    report.worker_reports[0].commands_run = vec![record];
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("journal-record-reference.json"),
        &journals,
        &mut report,
    );
    assert!(!report.accepted);
    assert!(finding_messages(&report).contains("journal_record"));
    assert_eq!(report.worker_reports[0].commands_run[0].command, wrapper);
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_child_envelope_and_distinct_validation_wrappers_are_rewritten() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals, wrapper) = wrapper_journal_fixture(false);
    let assignment = injected_assignment(true);
    let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
        panic!("loaded")
    };
    let expected = &entries.last().unwrap().command;
    for invalid_top_level in [false, true] {
        let mut report = injected_child_report(&assignment);
        let mut record = injected_command_record();
        record.cwd = journals["worker-a"]
            .command_binding
            .as_ref()
            .unwrap()
            .cwd
            .clone();
        record.command = wrapper.clone();
        report.worker_reports[0].commands_run = vec![record.clone()];
        report.worker_reports[0].validation_results[0].command =
            vec!["bash".into(), "-lc".into(), shell_quote_wrapper(&wrapper)];
        record.command = report.worker_reports[0].validation_results[0]
            .command
            .clone();
        if invalid_top_level {
            record.command[2].insert(0, '\u{a0}');
        }
        report.commands_run = vec![record];
        report.validation_results[0].command = wrapper.clone();
        validate_worker_execution_journal_evidence(
            &assignment,
            Path::new("child-wrapper.json"),
            &journals,
            &mut report,
        );
        assert_eq!(
            report.accepted,
            !invalid_top_level,
            "{}",
            finding_messages(&report)
        );
        assert_eq!(&report.worker_reports[0].commands_run[0].command, expected);
        assert_eq!(
            &report.worker_reports[0].validation_results[0].command,
            expected
        );
        assert_eq!(&report.validation_results[0].command, expected);
        if !invalid_top_level {
            assert_eq!(&report.commands_run[0].command, expected);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_direct_envelope_requires_matching_rewritten_evidence() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, journals, wrapper) = wrapper_journal_fixture(false);
    let mut assignment = injected_assignment(true);
    let mut worker = injected_child_report(&assignment).worker_reports.remove(0);
    assignment.id = worker.id.clone();
    assignment.role = AgentRole::Worker;
    assignment.worker_assignments.clear();
    let mut record = injected_command_record();
    record.cwd = journals["worker-a"]
        .command_binding
        .as_ref()
        .unwrap()
        .cwd
        .clone();
    record.command = wrapper.clone();
    worker.commands_run = vec![record];
    worker.validation_results[0].command = wrapper.clone();
    for mismatch in [
        "none",
        "omitted-commands",
        "omitted-commands-plain-wrapper",
        "omitted-commands-prefixed-wrapper",
        "metadata",
        "validation",
        "missing-worker",
        "extra-worker",
    ] {
        let mut journals = journals.clone();
        let mut report = direct_worker_report_envelope(worker.clone());
        report.commands_run[0].command =
            vec!["bash".into(), "-lc".into(), shell_quote_wrapper(&wrapper)];
        match mismatch {
            "omitted-commands" => report.commands_run.clear(),
            "omitted-commands-plain-wrapper" | "omitted-commands-prefixed-wrapper" => {
                report.commands_run.clear();
                let command = if mismatch == "omitted-commands-plain-wrapper" {
                    wrapper.clone()
                } else {
                    vec![
                        "bash".into(),
                        "-lc".into(),
                        format!("LC_ALL=C {}", shell_quote_wrapper(&wrapper)),
                    ]
                };
                let journal = journals.get_mut("worker-a").unwrap();
                let WorkerExecutionJournalStatus::Loaded(entries) = &mut journal.status else {
                    panic!("loaded")
                };
                // Keep validation evidence equal and free of wrappers so only
                // the nested commands_run backstop can reject this report.
                report.validation_results[0].command = entries.last().unwrap().command.clone();
                report.worker_reports[0].validation_results = report.validation_results.clone();
                for entry in entries.iter_mut() {
                    entry.command = command.clone();
                }
                report.worker_reports[0].commands_run[0].command = command;
            }
            "metadata" => report.commands_run[0].stdout = "different output".into(),
            "validation" => report.validation_results[0].command = vec!["unrelated".into()],
            "missing-worker" => report.worker_reports.clear(),
            "extra-worker" => report.worker_reports.push(worker.clone()),
            _ => {}
        }
        let original_command = report
            .worker_reports
            .first()
            .map(|worker| worker.commands_run[0].command.clone());
        validate_worker_execution_journal_evidence(
            &assignment,
            Path::new("direct-wrapper.json"),
            &journals,
            &mut report,
        );
        assert_eq!(
            report.accepted,
            matches!(mismatch, "none" | "omitted-commands"),
            "{mismatch}: {}",
            finding_messages(&report)
        );
        if matches!(mismatch, "none" | "omitted-commands") {
            if mismatch == "omitted-commands" {
                assert!(report.commands_run.is_empty());
            } else {
                assert_eq!(report.commands_run, report.worker_reports[0].commands_run);
            }
            let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
                panic!("loaded")
            };
            assert_eq!(
                report.worker_reports[0].commands_run[0].command,
                entries.last().unwrap().command
            );
            assert_eq!(
                report.validation_results,
                report.worker_reports[0].validation_results
            );
        } else if matches!(
            mismatch,
            "omitted-commands-plain-wrapper" | "omitted-commands-prefixed-wrapper"
        ) {
            assert!(report.rejected);
            assert!(report.commands_run.is_empty());
            assert_eq!(
                report.worker_reports[0].commands_run[0].command,
                original_command.unwrap()
            );
            assert_eq!(
                report.validation_results,
                report.worker_reports[0].validation_results
            );
            assert_eq!(
                finding_messages(&report),
                "report command references contain journal wrappers unsupported by execution journal evidence"
            );
        } else {
            let expected = match mismatch {
                "metadata" | "validation" => "direct worker envelope and its single nested report disagree after journal command canonicalization".to_string(),
                "missing-worker" | "extra-worker" => format!(
                    "direct worker envelope must contain exactly one report bound to assignment '{}' (found {} WorkerReport entries)",
                    assignment.id, report.worker_reports.len()
                ),
                _ => unreachable!("handled mismatch: {mismatch}"),
            };
            assert!(
                finding_messages(&report).contains(&expected),
                "{mismatch}: {}",
                finding_messages(&report)
            );
        }
    }
}

#[test]
fn worker_journal_real_missing_report_is_not_an_envelope_disagreement() {
    let mut assignment = injected_assignment(true);
    let worker = injected_child_report(&assignment).worker_reports.remove(0);
    assignment.id = worker.id.clone();
    assignment.role = AgentRole::Worker;
    assignment.worker_assignments.clear();
    let mut report = direct_worker_report_envelope(worker);
    // Minimal supervisor fallback from both R27 real runs. The sole command is
    // the failed host process, not a command emitted by a nested WorkerReport.
    let mut host = injected_command_record();
    host.command = vec!["codex".into(), "app-server".into(), "--stdio".into()];
    host.status = ReviewStatus::Failed;
    host.exit_code = Some(255);
    host.error = Some(
        "unexpected app-server message during turn: unsupported method turn/moderationMetadata"
            .into(),
    );
    report.commands_run = vec![host.clone()];
    report.worker_reports.clear();
    report.validation_results.clear();
    report.status = ReviewStatus::Missing;
    report.accepted = false;
    report.rejected = true;
    report.findings.clear();
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("evidence/incoming/assignment-001.json"),
        &WorkerExecutionJournalEvidenceSet::default(),
        &mut report,
    );
    assert!(report.rejected);
    assert!(!report.accepted);
    assert_eq!(report.commands_run, vec![host]);
    assert!(finding_messages(&report).contains("exactly one report bound to assignment"));
    assert!(!finding_messages(&report).contains("disagree after journal command canonicalization"));
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_wrapper_native_payload_preserves_shell_metacharacters() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, mut journals, mut wrapper) = wrapper_journal_fixture(true);
    let command = vec![
        "apply_patch".to_string(),
        "*** Begin Patch\n*** Add File: a b\n+'$HOME' `date` \\\"\n*** End Patch".to_string(),
    ];
    let WorkerExecutionJournalStatus::Loaded(entries) =
        &mut journals.get_mut("worker-a").unwrap().status
    else {
        panic!("loaded")
    };
    entries.last_mut().unwrap().command = command.clone();
    wrapper.truncate(17);
    wrapper.extend(command.clone());
    let report = reconcile_wrapper(
        &journals,
        vec![
            "/bin/bash".into(),
            "-lc".into(),
            shell_quote_wrapper(&wrapper),
        ],
    );
    assert!(report.accepted, "{:?}", report.findings);
    assert_eq!(report.worker_reports[0].commands_run[0].command, command);
}

#[cfg(target_os = "linux")]
#[test]
fn worker_journal_wrapper_direct_envelope_preserves_failed_command_metadata() {
    let _error = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
    let (_temp, mut journals, mut wrapper) = wrapper_journal_fixture(false);
    let journal = journals.get_mut("worker-a").unwrap();
    let binding = journal.command_binding.as_ref().unwrap();
    let WorkerExecutionJournalStatus::Loaded(entries) = &journal.status else {
        panic!("loaded")
    };
    let entry = WorkerExecutionJournalEntry {
        command: vec!["/bin/sh".into(), "-c".into(), "exit 7".into()],
        observation: None,
        ..entries.last().unwrap().clone()
    };
    assert!(run_worker_execution_journal_command(
        &binding.journal,
        &crate::safe_state::FileIdentity {
            device: binding.device,
            file: binding.inode,
        },
        &entry,
        false,
    )
    .is_err());
    wrapper.truncate(16);
    wrapper.extend(entry.command.clone());
    journal.status = WorkerExecutionJournalStatus::Loaded(
        parse_worker_execution_journal(&fs::read(&binding.journal).unwrap(), &binding.journal)
            .unwrap(),
    );
    let mut assignment = injected_assignment(true);
    assignment.id = "worker-a".into();
    assignment.role = AgentRole::Worker;
    assignment.worker_assignments.clear();
    let mut worker = injected_child_report(&injected_assignment(true))
        .worker_reports
        .remove(0);
    let mut record = injected_command_record();
    record.command = wrapper.clone();
    record.cwd = entry.cwd;
    record.status = ReviewStatus::Failed;
    record.exit_code = Some(7);
    record.stderr = "failed validation".into();
    worker.commands_run = vec![record.clone()];
    worker.validation_results = vec![ValidationResult {
        name: "failed check".into(),
        command: wrapper,
        status: ReviewStatus::Failed,
        message: Some("exit 7".into()),
    }];
    let mut report = direct_worker_report_envelope(worker);
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("direct-wrapper.json"),
        &journals,
        &mut report,
    );
    record.command = entry.command.clone();
    // The reported failed command is bound to its completed record (#1075).
    let WorkerExecutionJournalStatus::Loaded(entries) = &journals["worker-a"].status else {
        panic!("loaded")
    };
    record.journal_record = Some(JournalRecordReference {
        line: entries.len() as u64,
        start_timestamp: entries.last().unwrap().start_timestamp.clone(),
    });
    // The unreported completed record at line 2 is appended (#1053); the
    // reported failed command keeps its metadata and is not duplicated.
    assert_eq!(report.commands_run.len(), 2);
    assert_eq!(report.commands_run[0], record);
    assert_eq!(
        report.commands_run[1]
            .journal_record
            .as_ref()
            .map(|reference| reference.line),
        Some(2)
    );
    assert_eq!(report.commands_run[1].status, ReviewStatus::Succeeded);
    assert_eq!(report.commands_run, report.worker_reports[0].commands_run);
    assert_eq!(report.validation_results[0].command, entry.command);
    assert_eq!(
        report.validation_results,
        report.worker_reports[0].validation_results
    );
    assert!(!finding_messages(&report).contains("commands_run entries are not supported"));
    // Canonicalization and journal completion are idempotent: a second pass adds nothing.
    let normalized = report.clone();
    validate_worker_execution_journal_evidence(
        &assignment,
        Path::new("direct-wrapper.json"),
        &journals,
        &mut report,
    );
    assert_eq!(report, normalized);
}

#[test]
fn primary_integrity_matrix_covers_index_flags_split_sparse_submodule_non_utf8_and_runtime_roots() {
    let base = injected_primary_snapshot();
    let replacement = injected_oid("replacement");
    let mut cases = Vec::new();

    for (name, tag) in [("assume-unchanged", b'h'), ("skip-worktree", b'S')] {
        let mut before = base.clone();
        before
            .index
            .get_mut(&injected_index_key("README.md"))
            .unwrap()
            .tag = tag;
        let mut after = before.clone();
        after.worktree.insert(
            b"README.md".to_vec(),
            PrimaryPathState::File {
                id: replacement,
                mode: 0o100644,
            },
        );
        cases.push((
            name,
            before,
            after,
            "worktree content/type changed",
            PathBuf::from("README.md"),
        ));
    }

    let before = base.clone();
    let mut after = before.clone();
    after.index_storage.worktree_index = IndexFileSnapshot::Present {
        bytes: 9,
        digest: replacement,
    };
    cases.push((
        "raw-index",
        before,
        after,
        "raw worktree index",
        PathBuf::from(".git/index"),
    ));

    let mut before = base.clone();
    before.index_storage.shared_index = Some(SharedIndexFileSnapshot {
        path: PathBuf::from(".git/sharedindex.test"),
        storage: IndexFileSnapshot::Present {
            bytes: 7,
            digest: injected_oid("shared"),
        },
    });
    let mut after = before.clone();
    after.index_storage.shared_index = None;
    cases.push((
        "split-index",
        before,
        after,
        "split-index storage changed",
        PathBuf::from(".git/index"),
    ));

    let mut before = base.clone();
    before.index.insert(
        injected_index_key("other"),
        PrimaryIndexEntryState {
            id: injected_oid("sparse-tree"),
            mode: SPARSE_DIRECTORY_MODE,
            tag: b'S',
        },
    );
    before.worktree.insert(
        b"other".to_vec(),
        PrimaryPathState::Directory {
            nested_repository: None,
            contents_digest: Some(injected_oid("sparse-before")),
            mode: 0o040755,
        },
    );
    let mut after = before.clone();
    after.worktree.insert(
        b"other".to_vec(),
        PrimaryPathState::Directory {
            nested_repository: None,
            contents_digest: Some(injected_oid("sparse-after")),
            mode: 0o040755,
        },
    );
    cases.push((
        "sparse-directory",
        before,
        after,
        "worktree content/type changed",
        PathBuf::from("other"),
    ));

    let nested_before = base.clone();
    let mut nested_after = nested_before.clone();
    nested_after.worktree.insert(
        b"README.md".to_vec(),
        PrimaryPathState::File {
            id: replacement,
            mode: 0o100644,
        },
    );
    let mut before = base.clone();
    before.index.insert(
        injected_index_key("deps/nested"),
        PrimaryIndexEntryState {
            id: injected_oid("gitlink"),
            mode: GITLINK_MODE,
            tag: b'H',
        },
    );
    before.worktree.insert(
        b"deps/nested".to_vec(),
        PrimaryPathState::Directory {
            nested_repository: Some(Box::new(nested_before)),
            contents_digest: None,
            mode: 0o040755,
        },
    );
    let mut after = before.clone();
    after.worktree.insert(
        b"deps/nested".to_vec(),
        PrimaryPathState::Directory {
            nested_repository: Some(Box::new(nested_after)),
            contents_digest: None,
            mode: 0o040755,
        },
    );
    cases.push((
        "submodule",
        before,
        after,
        "worktree content/type changed",
        PathBuf::from("deps/nested"),
    ));

    let non_utf8 = vec![b'o', b'p', b'-', 0x80];
    let before = base.clone();
    let mut after = before.clone();
    after.worktree.insert(
        non_utf8.clone(),
        PrimaryPathState::File {
            id: replacement,
            mode: 0o100644,
        },
    );
    cases.push((
        "non-utf8",
        before,
        after,
        "worktree content/type changed",
        finding_path_from_git_bytes(&non_utf8),
    ));

    let mut before = base.clone();
    before.status.insert(
        b".mars-cache/tracked.txt".to_vec(),
        PrimaryStatusState {
            code: *b" M",
            original_path: None,
        },
    );
    let mut after = before.clone();
    after
        .status
        .get_mut(b".mars-cache/tracked.txt".as_slice())
        .unwrap()
        .code = *b"MM";
    cases.push((
        "tracked-runtime-root",
        before,
        after,
        "Git status changed",
        PathBuf::from(".mars-cache/tracked.txt"),
    ));

    for (name, before, after, detail, path) in cases {
        let changes = primary_integrity_changes(&before, &after);
        assert!(!changes.is_empty(), "scenario {name} was not detected");
        assert!(
            changes.details.iter().any(|value| value.contains(detail)),
            "scenario {name} lacked detail {detail}: {:?}",
            changes.details
        );
        assert!(
            changes.paths.contains(&path),
            "scenario {name} lacked path {path:?}"
        );
    }

    let mut stable_flagged = base.clone();
    stable_flagged
        .index
        .get_mut(&injected_index_key("README.md"))
        .unwrap()
        .tag = b'h';
    assert!(primary_integrity_changes(&stable_flagged, &stable_flagged).is_empty());
    for path in [
        b".mars/run.json".as_slice(),
        b".mars-cache/state.json".as_slice(),
        b".agents/live/claims/test.md".as_slice(),
    ] {
        assert!(is_untracked_runtime_artifact_bytes(path));
    }
    assert!(!is_untracked_runtime_artifact_bytes(b".mars-visible"));
    assert!(!is_untracked_runtime_artifact_bytes(b".agents/config.json"));
}

#[test]
fn primary_snapshot_captures_real_index_flags_split_storage_and_ignores_untracked_runtime() {
    let (_temp, repo_path) = injected_repository();
    run_injected_git(
        &repo_path,
        &["update-index", "--assume-unchanged", "README.md"],
    );
    let assumed = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot assume-unchanged index");
    assert!(assumed.index[&injected_index_key("README.md")]
        .tag
        .is_ascii_lowercase());

    run_injected_git(
        &repo_path,
        &["update-index", "--no-assume-unchanged", "README.md"],
    );
    run_injected_git(
        &repo_path,
        &["update-index", "--skip-worktree", "README.md"],
    );
    let skipped = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot skip-worktree index");
    assert_eq!(skipped.index[&injected_index_key("README.md")].tag, b'S');

    run_injected_git(
        &repo_path,
        &["update-index", "--no-skip-worktree", "README.md"],
    );
    let ordinary = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot ordinary index");
    run_injected_git(&repo_path, &["update-index", "--split-index"]);
    let split = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot split index");
    assert!(split.index_storage.shared_index.is_some());
    let split_changes = primary_integrity_changes(&ordinary, &split);
    assert!(split_changes
        .details
        .iter()
        .any(|detail| detail.contains("split-index storage changed")));
    let split_stable = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("repeat stable split-index snapshot");
    assert!(primary_integrity_changes(&split, &split_stable).is_empty());

    fs::create_dir_all(repo_path.join(".mars-cache")).expect("create runtime root");
    fs::write(repo_path.join(".mars-cache/runtime.json"), "{}\n").expect("write runtime artifact");
    let runtime = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot runtime artifact");
    assert!(!runtime
        .status
        .contains_key(b".mars-cache/runtime.json".as_slice()));
}

#[cfg(target_os = "linux")]
#[test]
fn primary_snapshot_verified_traverses_submodule_without_mars_state() {
    let (_temp, repo_path) = injected_repository();
    let (_source_temp, source_path) = injected_repository();
    crate::safe_state::SafeRoot::open_or_create(repo_path.join(".git/maco/state"))
        .expect("parent has existing MARS state");
    run_injected_git(
        &repo_path,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            source_path.to_str().expect("fixture path"),
            "ordinary",
        ],
    );
    commit_injected_repository(&repo_path, "track ordinary submodule");
    let submodule_path = repo_path.join("ordinary");
    let submodule = crate::git_repository::open(&submodule_path).expect("open submodule");
    let mars_path = submodule.commondir().join("maco");
    assert!(!mars_path.exists());

    let before = primary_worktree_snapshot(&repo_path, SupervisorExecutionRuntime::Verified)
        .expect("Verified baseline must traverse ordinary submodule without MARS state");
    assert!(before.inspection_problem().is_none());
    let PrimaryPathState::Directory {
        nested_repository: Some(nested),
        ..
    } = &before.worktree[b"ordinary".as_slice()]
    else {
        panic!("gitlink must include its recursive integrity snapshot");
    };
    assert!(nested.index.contains_key(&injected_index_key("README.md")));
    assert!(
        !mars_path.exists(),
        "snapshot must not initialize MARS state"
    );

    fs::write(submodule_path.join("README.md"), "submodule edit\n").expect("edit submodule");
    let after = primary_worktree_snapshot(&repo_path, SupervisorExecutionRuntime::Verified)
        .expect("snapshot must still inspect submodule edits");
    assert!(primary_integrity_changes(&before, &after)
        .paths
        .contains(&PathBuf::from("ordinary")));

    crate::safe_state::SafeRoot::open_or_create(&mars_path).expect("empty MARS directory");
    let partial = primary_worktree_snapshot(&repo_path, SupervisorExecutionRuntime::Verified)
        .expect("safely absent state below existing MARS directory");
    assert!(partial.inspection_problem().is_none());
    assert!(!mars_path.join("state").exists());

    crate::safe_state::SafeRoot::open_or_create(mars_path.join("state"))
        .expect("existing submodule state");
    let existing = primary_worktree_snapshot(&repo_path, SupervisorExecutionRuntime::Verified)
        .expect("existing submodule state remains supported");
    assert!(existing.inspection_problem().is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn primary_snapshot_verified_rejects_unsafe_or_inaccessible_state_paths() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    for component in ["maco", "maco/state"] {
        for failure in [
            "dangling-link",
            "directory-link",
            "file",
            "writable",
            "denied",
        ] {
            // A privileged process can open mode-000 directories; permission-denial
            // coverage applies to the ordinary delegated user used by Linux CI.
            if failure == "denied" && unsafe { libc::geteuid() } == 0 {
                continue;
            }
            let (temp, repo_path) = injected_repository();
            let candidate = repo_path.join(".git").join(component);
            fs::create_dir_all(candidate.parent().expect("candidate parent"))
                .expect("create candidate parent");
            match failure {
                "dangling-link" => {
                    symlink(temp.path().join("missing"), &candidate).expect("dangling state link")
                }
                "directory-link" => {
                    let target = temp.path().join("elsewhere");
                    fs::create_dir(&target).expect("link target");
                    symlink(target, &candidate).expect("state directory link");
                }
                "file" => fs::write(&candidate, "not a directory").expect("state file"),
                "writable" | "denied" => {
                    fs::create_dir(&candidate).expect("state directory");
                    fs::set_permissions(
                        &candidate,
                        fs::Permissions::from_mode(if failure == "writable" { 0o777 } else { 0 }),
                    )
                    .expect("unsafe state permissions");
                }
                _ => unreachable!(),
            }
            let result =
                primary_worktree_snapshot(&repo_path, SupervisorExecutionRuntime::Verified);
            if matches!(failure, "writable" | "denied") {
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700))
                    .expect("restore fixture permissions for cleanup");
            }
            let Err(error) = result else {
                panic!("accepted unsafe {component}: {failure}");
            };
            assert!(
                format!("{error:#}").contains("failed to verify snapshot sensitive state mask"),
                "wrong refusal for {component}/{failure}: {error:#}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn primary_snapshot_allows_managed_default_creation_and_still_detects_primary_edits() {
    skip_without_containment!();
    let (_temp, repo_path) = injected_repository();
    fs::create_dir_all(repo_path.join(".mars")).expect("runtime directory");
    fs::write(repo_path.join(".mars/tracked.txt"), "tracked runtime\n")
        .expect("tracked runtime file");
    commit_injected_repository(&repo_path, "track runtime file");
    fs::write(repo_path.join(".gitignore"), "ignored.txt\n").expect("ignore ordinary primary file");
    commit_injected_repository(&repo_path, "track ignore rule");
    fs::write(repo_path.join("ignored.txt"), "ignored baseline\n")
        .expect("primary file matching ignore rule");
    run_injected_git(&repo_path, &["add", "-f", "ignored.txt"]);
    commit_injected_repository(&repo_path, "track primary file matching ignore rule");
    run_injected_git(
        &repo_path,
        &["update-index", "--skip-worktree", "README.md"],
    );
    let before = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("primary baseline");
    let lane = WorktreeManager::new(&repo_path)
        .create_for_test(crate::worktree::WorktreeCreateOptions {
            agent_id: "integrity-child".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect("create authenticated managed lane");
    assert_eq!(
        lane.path,
        repo_path.join(".mars/worktrees/repo/integrity-child")
    );
    assert!(repo_path
        .join(".mars/worktrees/repo/.cargo/config.toml")
        .is_file());
    let generated = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot generated managed runtime");
    assert!(primary_integrity_changes(&before, &generated).is_empty());
    fs::write(
        repo_path.join("README.md"),
        "changed status-hidden primary file\n",
    )
    .expect("primary edit");
    fs::write(
        repo_path.join(".mars/tracked.txt"),
        "changed tracked runtime\n",
    )
    .expect("tracked runtime edit");
    fs::write(repo_path.join("ignored.txt"), "changed ignored primary\n")
        .expect("ignored primary edit");
    fs::create_dir_all(repo_path.join(".worktrees")).expect("manual root");
    fs::write(
        repo_path.join(".worktrees/foreign.txt"),
        "ordinary primary content\n",
    )
    .expect("foreign content");
    let after = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot primary edits");
    let changes = primary_integrity_changes(&generated, &after);
    for path in [
        "README.md",
        ".mars/tracked.txt",
        "ignored.txt",
        ".worktrees/foreign.txt",
    ] {
        assert!(
            changes.paths.contains(&PathBuf::from(path)),
            "primary guard lost {path}: {changes:?}"
        );
    }
}

#[test]
fn primary_snapshot_detects_changes_to_preexisting_dirty_untracked_and_tracked_runtime_paths() {
    let (_temp, repo_path) = injected_repository();
    fs::create_dir_all(repo_path.join(".mars-cache")).expect("create tracked runtime root");
    fs::write(
        repo_path.join(".mars-cache/tracked.txt"),
        "tracked runtime\n",
    )
    .expect("write tracked runtime file");
    commit_injected_repository(&repo_path, "track runtime file");
    fs::write(repo_path.join("README.md"), "preexisting dirty\n")
        .expect("write dirty tracked path");
    fs::write(
        repo_path.join("operator-notes.txt"),
        "preexisting untracked\n",
    )
    .expect("write preexisting untracked path");

    let before = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot preexisting state");
    let unchanged = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("repeat unchanged preexisting snapshot");
    assert!(primary_integrity_changes(&before, &unchanged).is_empty());

    fs::write(repo_path.join("README.md"), "changed dirty path\n")
        .expect("mutate dirty tracked path");
    fs::write(
        repo_path.join("operator-notes.txt"),
        "changed untracked path\n",
    )
    .expect("mutate untracked path");
    fs::write(
        repo_path.join(".mars-cache/tracked.txt"),
        "changed tracked runtime\n",
    )
    .expect("mutate tracked runtime path");
    let after = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("snapshot changed preexisting state");
    let changes = primary_integrity_changes(&before, &after);
    for path in [
        PathBuf::from("README.md"),
        PathBuf::from("operator-notes.txt"),
        PathBuf::from(".mars-cache/tracked.txt"),
    ] {
        assert!(
            changes.paths.contains(&path),
            "missing changed path {path:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn primary_snapshot_supports_non_utf8_repository_root_without_lossy_git_arguments() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let temp = tempfile::tempdir().expect("temporary non-UTF-8 root");
    let repo_path = temp.path().join(OsString::from_vec(b"repo-\x80".to_vec()));
    Repository::init(&repo_path).expect("initialize non-UTF-8 repository");
    fs::write(repo_path.join("README.md"), "baseline\n").expect("write baseline");
    commit_injected_repository(&repo_path, "baseline");

    let snapshot = primary_worktree_snapshot(
        &repo_path,
        SupervisorExecutionRuntime::NonpublishableSimulation,
    )
    .expect("capture non-UTF-8 primary snapshot");
    assert!(snapshot.inspection_problem().is_none());
    let serialized = serializable_path(&repo_path);
    assert!(serialized.starts_with("<non-utf8-git-path>/"));
    assert!(serialized.is_ascii());
    assert!(!serialized.contains('\u{fffd}'));
}

#[test]
fn parses_clean_child_report_json_without_recovery() {
    let parsed: ParsedReport<OrchestratorReviewReport> =
        parse_report_json(&sample_child_report_json("child-a"))
            .expect("clean child report should parse");
    assert_eq!(parsed.report.id, "child-a");
    assert!(!parsed.recovered);
}

#[test]
fn parses_fenced_auditor_report_json_with_recovery() {
    let contents = format!("```json\n{}\n```", sample_auditor_report_json("auditor-a"));
    let parsed: ParsedReport<AuditorReport> =
        parse_report_json(&contents).expect("fenced auditor report should parse");
    assert_eq!(parsed.report.id, "auditor-a");
    assert!(parsed.recovered);
}

#[test]
fn extracts_last_top_level_child_report_json_with_recovery() {
    let contents = format!(
        "summary before\n{{\"ignored\": true}}\n{}\ntrailing notes",
        sample_child_report_json("child-prose")
    );
    let parsed: ParsedReport<OrchestratorReviewReport> =
        parse_report_json(&contents).expect("prose-wrapped child report should parse");
    assert_eq!(parsed.report.id, "child-prose");
    assert!(parsed.recovered);
}

#[test]
fn rejects_report_garbage_beyond_recovery() {
    let error =
        parse_report_json::<OrchestratorReviewReport>("{\n  \"role\": \"child_orchestrator\"\n}")
            .expect_err("malformed contract should not parse");
    let message = error.to_string();
    assert!(message.contains("report JSON/contract parse failed"));
    assert!(message.contains("missing field `id` at line 3 column 1"));
    assert!(message.contains("lenient JSON extraction did not produce"));
}

#[test]
fn missing_child_report_preserves_original_and_adds_actionable_contract_finding() {
    let temp = tempfile::tempdir().expect("temporary report fixture");
    let workspace = temp.path().join("workspace");
    let artifacts = temp.path().join("artifacts");
    fs::create_dir(&workspace).expect("create report fixture workspace");
    fs::create_dir(&artifacts).expect("create report fixture artifacts");
    let command = control_test_command(&workspace, &artifacts);
    let external_run = injected_verified_run_without_journals(&command);
    let assignment = injected_assignment(false);
    let report_path = Path::new("assignments/child-a.raw.json");
    let parse_error = "failed to parse child report assignments/child-a.raw.json: report JSON/contract parse failed: missing field `id` at line 3 column 1";
    let report = missing_child_report(
        &assignment,
        report_path,
        &external_run,
        &command,
        SupervisorRuntime::Codex,
        parse_error.to_string(),
    );
    assert_eq!(report.findings.len(), 2);
    assert_eq!(
        report.findings[0].message,
        format!("required child report is missing or invalid: {parse_error}")
    );
    assert_eq!(report.findings[0].severity, FindingSeverity::Error);
    assert_eq!(report.findings[1].severity, FindingSeverity::Error);
    assert!(report.findings[1]
        .message
        .contains("assignments/child-a.raw.json"));
    assert!(report.findings[1]
        .message
        .contains("missing field `id` at line 3 column 1"));
    assert!(report.findings[1].message.contains("Corrective action"));
    assert_eq!(report.findings[1].paths, vec![report_path.to_path_buf()]);
    assert!(report.findings[1]
        .message
        .contains("one OrchestratorReviewReport"));

    let mut direct_worker = assignment;
    direct_worker.role = AgentRole::Worker;
    direct_worker.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    let report = missing_child_report(
        &direct_worker,
        report_path,
        &external_run,
        &command,
        SupervisorRuntime::Grok,
        "external run did not capture a descriptor-held direct worker report".to_string(),
    );
    assert!(report.findings[1]
        .message
        .contains("one non-delegating WorkerReport"));
    assert!(report.findings[1]
        .message
        .contains("supervisor runs the independent auditor"));
    assert!(!report.findings[1]
        .message
        .contains("OrchestratorReviewReport"));
    assert!(!report.accepted);
    assert_eq!(report.status, ReviewStatus::Missing);
}

#[test]
fn contained_adapter_timeout_is_not_completion_or_acceptance_evidence() {
    let temp = tempfile::tempdir().unwrap();
    let command = control_test_command(temp.path(), temp.path());
    for (runtime, profile) in [
        (
            SupervisorRuntime::Grok,
            SideEffectConfinementProfileKind::ExternalGrok,
        ),
        (
            SupervisorRuntime::Cursor,
            SideEffectConfinementProfileKind::ExternalCursor,
        ),
        (
            SupervisorRuntime::ClaudeCode,
            SideEffectConfinementProfileKind::ExternalClaude,
        ),
        (
            SupervisorRuntime::GeminiCli,
            SideEffectConfinementProfileKind::GeminiOnlineBridge,
        ),
        (
            SupervisorRuntime::DeepSeek,
            SideEffectConfinementProfileKind::ExternalCodex,
        ),
    ] {
        let mut run = injected_verified_run_without_journals(&command);
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(profile));
        run.program_trust = ExternalProgramTrust::ExplicitCustom;
        run.codex_permissions = None;
        run.exit_code = Some(255);
        run.timed_out = true;
        run.publishable = false;
        run.error = Some("external agent timed out after 1200 seconds".into());
        assert!(external_containment_verified(&run, runtime), "{runtime:?}");
        assert!(!external_process_completed(&run, runtime), "{runtime:?}");
        assert!(!external_safety_verified(&run, runtime), "{runtime:?}");
        // The identical evidence cannot satisfy the trusted Codex boundary.
        assert!(!external_containment_verified(
            &run,
            SupervisorRuntime::Codex
        ));
        for process_tree in [
            None,
            Some(ProcessTreeEvidence::Unverified(
                ContainmentBackend::SystemdUserService,
            )),
            Some(ProcessTreeEvidence::TrustedBestEffort(
                ContainmentBackend::SystemdUserService,
            )),
        ] {
            let mut unknown = run.clone();
            unknown.process_tree = process_tree;
            assert!(!external_containment_verified(&unknown, runtime));
        }
        for side_effects in [
            None,
            Some(SideEffectConfinementEvidence::Unverified(profile)),
            Some(SideEffectConfinementEvidence::TrustedBestEffort(profile)),
        ] {
            let mut unknown = run.clone();
            unknown.side_effects = side_effects;
            assert!(!external_containment_verified(&unknown, runtime));
        }
    }
}

#[test]
fn thread_id_parser_uses_first_valid_id_in_bounded_stdout_jsonl() {
    let stdout = b"diagnostic prelude\n{\"type\":\"thread.started\",\"thread_id\":\"thread-first\"}\n{\"thread_id\":\"thread-later\"}\n";
    assert_eq!(
        codex_thread_id_from_stdout(stdout).as_deref(),
        Some("thread-first")
    );
    assert_eq!(
        codex_thread_id_from_stdout(
            b"{\"type\":\"turn.started\"}\n{\"thread_id\":\"thread-later\"}\n"
        )
        .as_deref(),
        Some("thread-later")
    );
    assert_eq!(
            codex_thread_id_from_stdout(
                b"{\"thread_id\":\"\"}\n{\"thread_id\":\"bad\\nthread\"}\n{\"thread_id\":\"thread-valid\"}\n"
            )
            .as_deref(),
            Some("thread-valid")
        );
}

#[cfg(unix)]
#[test]
fn finding_serialization_escapes_non_utf8_paths_reversibly() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let finding = Finding {
        severity: FindingSeverity::Error,
        message: "non-UTF8 evidence".to_string(),
        paths: vec![PathBuf::from(OsString::from_vec(vec![
            b'b', b'a', b'd', b'-', 0x80,
        ]))],
    };

    let value = serde_json::to_value(finding).expect("serialize finding");
    assert_eq!(value["paths"][0], "<non-utf8-git-path>/6261642d80");
}

#[cfg(unix)]
#[test]
fn supervisor_required_optional_and_vector_paths_share_reversible_serialization() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let path = PathBuf::from(OsString::from_vec(vec![b'r', b'o', b'o', b't', 0x80]));
    let encoded = "<non-utf8-git-path>/726f6f7480";
    let plan = SupervisorPlan {
        version: SUPERVISOR_SCHEMA_VERSION,
        task: "path serialization".to_string(),
        task_file: Some(path.clone()),
        max_depth: 2,
        max_child_assignments: 1,
        max_child_retries: 0,
        max_gate_corrections: 0,
        child_timeout_seconds: 1,
        semantic_coordination: SemanticCoordinationMode::Off,
        role_models: BTreeMap::new(),
        model_pricing: BTreeMap::new(),
        review_lenses: default_supervisor_review_lenses(),
        review_lens_correlation: Default::default(),
        review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
        assignments: vec![OrchestratorAssignment {
            assignment_shape: None,
            id: "child-a".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![path.clone()],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: vec![WorkerAssignment {
                id: "worker-a".to_string(),
                role: AgentRole::Worker,
                role_category: None,
                selection_source: None,
                assigned_paths: vec![path.clone()],
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                task: None,
                environment_requirements: Vec::new(),
                report_path: Some(path.clone()),
            }],
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }],
    };
    let value = serde_json::to_value(plan).expect("serialize plan paths");
    assert_eq!(value["task_file"], encoded);
    assert_eq!(value["assignments"][0]["assigned_paths"][0], encoded);
    assert_eq!(
        value["assignments"][0]["worker_assignments"][0]["report_path"],
        encoded
    );

    let record = CommandRunRecord {
        command: Vec::new(),
        cwd: path,
        exit_code: Some(0),
        status: ReviewStatus::Succeeded,
        timeout_seconds: 1,
        duration_ms: 0,
        timed_out: false,
        stdout: String::new(),
        stderr: String::new(),
        sandbox_denials: Vec::new(),
        environment_preflight_results: Vec::new(),
        environment_failures: Vec::new(),
        capacity_retry_recovered: None,
        error: None,
        grok_stream_usage_evidence: None,
        grok_acp_parent_evidence: None,
        codex_parent_evidence: None,
        runtime_identity: None,
        fixed_version_probe_evidence: None,
        journal_record: None,
    };
    let value = serde_json::to_value(record).expect("serialize command cwd");
    assert_eq!(value["cwd"], encoded);
}

fn forged_grok_native_command_record() -> CommandRunRecord {
    use crate::runtime_adapter::grok::{GrokStreamUsageEvidence, GrokStreamUsageNativeEvidence};

    let mut record = injected_command_record();
    record.grok_stream_usage_evidence = Some(GrokStreamUsageEvidence::Native(
        GrokStreamUsageNativeEvidence {
            served_identity: None,
            input_tokens: 99,
            output_tokens: 1,
            cache_read_input_tokens: None,
            cache_creation_input_tokens: None,
            reasoning_tokens: None,
            total_tokens: Some(100),
        },
    ));
    record
}

fn forged_grok_acp_parent_command_record() -> CommandRunRecord {
    use crate::runtime_adapter::grok::{
        GrokAcpNativeCostEquivalent, GrokAcpParentEvidence, GrokAcpParentResolvedField,
    };

    let mut record = injected_command_record();
    record.grok_acp_parent_evidence = Some(GrokAcpParentEvidence {
        protocol: "grok_acp_stdio".to_string(),
        session_id: "forged-session".to_string(),
        requested_model: None,
        requested_effort: None,
        client_resolved_model: GrokAcpParentResolvedField::Known("forged-model".to_string()),
        client_resolved_effort: GrokAcpParentResolvedField::Known("high".to_string()),
        resolution_status: "complete".to_string(),
        terminal_usage: None,
        native_cost_equivalent_microunits: GrokAcpNativeCostEquivalent::Known {
            cost_usd_ticks: 1,
            microunits: 0,
        },
        permission_escalation_refused: false,
        structured_output: None,
        structured_output_error: None,
        final_text: None,
        stop_reason: None,
    });
    record
}

const CHILD_ASSERTED_GROK_STREAM_USAGE_MESSAGE: &str =
    "child report attempted to self-assert parent-process Grok stream usage evidence";
const CHILD_ASSERTED_GROK_ACP_PARENT_EVIDENCE_MESSAGE: &str =
    "child report attempted to self-assert parent-process Grok ACP evidence";

fn collect_fixture_child_report(
    assignment: &OrchestratorAssignment,
    command: &ExternalAgentCommand,
    external_run: &ExternalAgentRun,
) -> (OrchestratorReviewReport, Vec<String>) {
    collect_child_report(ChildReportCollectionContext {
        assignment,
        assignment_metadata: &AssignmentMetadata::new(),
        report_path: Path::new("grok-forgery-child.json"),
        external_run,
        external_command: command,
        worktree_path: Path::new("."),
        child_base_head: &injected_oid("grok-forgery-base"),
        observed_changed_paths: None,
        worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
        evidence_only_source: None,
    })
}

#[test]
fn collect_child_report_rejects_orchestrator_self_asserted_grok_acp_parent_evidence() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("prompt-acp-forgery.md"),
        temp.path().join("events-acp-forgery.jsonl"),
        temp.path().join("report-acp-forgery.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    child
        .commands_run
        .push(forged_grok_acp_parent_command_record());
    write_injected_json(&command.output_last_message, &child);
    let external_run = injected_verified_run(&command);
    let (report, shape_problems) =
        collect_fixture_child_report(&assignment, &command, &external_run);
    assert!(shape_problems.is_empty());
    assert!(report.rejected);
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_GROK_ACP_PARENT_EVIDENCE_MESSAGE));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.grok_acp_parent_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_orchestrator_self_asserted_grok_stream_usage_evidence() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("prompt.md"),
        temp.path().join("events.jsonl"),
        temp.path().join("report.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    child.commands_run.push(forged_grok_native_command_record());
    write_injected_json(&command.output_last_message, &child);
    let external_run = injected_verified_run(&command);
    let (report, shape_problems) =
        collect_fixture_child_report(&assignment, &command, &external_run);
    assert!(shape_problems.is_empty());
    assert!(report.rejected);
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_GROK_STREAM_USAGE_MESSAGE));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.grok_stream_usage_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_nested_worker_and_auditor_self_asserted_grok_acp_parent_evidence() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("prompt-worker-auditor-acp.md"),
        temp.path().join("events-worker-auditor-acp.jsonl"),
        temp.path().join("report-worker-auditor-acp.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    let auditor = injected_auditor_report(&assignment, &child);
    child.audit_reports.push(auditor);
    child.worker_reports[0]
        .commands_run
        .push(forged_grok_acp_parent_command_record());
    child.audit_reports[0]
        .commands_run
        .push(forged_grok_acp_parent_command_record());
    write_injected_json(&command.output_last_message, &child);
    let external_run = injected_verified_run(&command);
    let (report, _) = collect_fixture_child_report(&assignment, &command, &external_run);
    assert!(report.rejected);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_GROK_ACP_PARENT_EVIDENCE_MESSAGE));
    assert!(report.worker_reports[0]
        .commands_run
        .iter()
        .all(|record| record.grok_acp_parent_evidence.is_none()));
    assert!(report.audit_reports[0]
        .commands_run
        .iter()
        .all(|record| record.grok_acp_parent_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_nested_worker_and_auditor_self_asserted_grok_usage() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("prompt-worker-auditor.md"),
        temp.path().join("events-worker-auditor.jsonl"),
        temp.path().join("report-worker-auditor.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    let auditor = injected_auditor_report(&assignment, &child);
    child.audit_reports.push(auditor);
    child.worker_reports[0]
        .commands_run
        .push(forged_grok_native_command_record());
    child.audit_reports[0]
        .commands_run
        .push(forged_grok_native_command_record());
    write_injected_json(&command.output_last_message, &child);
    let external_run = injected_verified_run(&command);
    let (report, _) = collect_fixture_child_report(&assignment, &command, &external_run);
    assert!(report.rejected);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_GROK_STREAM_USAGE_MESSAGE));
    assert!(report.worker_reports[0]
        .commands_run
        .iter()
        .all(|record| record.grok_stream_usage_evidence.is_none()));
    assert!(report.audit_reports[0]
        .commands_run
        .iter()
        .all(|record| record.grok_stream_usage_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_direct_worker_self_asserted_grok_acp_parent_evidence() {
    let (temp, repo_path) = injected_repository();
    let mut assignment = injected_assignment(false);
    assignment.id = "direct-worker-grok-acp-forgery".to_string();
    assignment.role = AgentRole::Worker;
    assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("direct-worker-acp-prompt.md"),
        temp.path().join("direct-worker-acp-events.jsonl"),
        temp.path().join("direct-worker-acp-report.json"),
        Duration::from_secs(1),
    );
    let worker = WorkerReport {
        id: assignment.id.clone(),
        role: AgentRole::Worker,
        assignment_kind: AssignmentKind::Ordinary,
        target_path: None,
        assigned_paths: assignment.assigned_paths.clone(),
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        claim_token: Some(1),
        semantic_intent_token: Some(2),
        commands_run: vec![forged_grok_acp_parent_command_record()],
        environment_failures: Vec::new(),
        files_changed: Vec::new(),
        validation_results: Vec::new(),
        findings: Vec::new(),
        field_guide_entries: Vec::new(),
        bloated_file_flags: Vec::new(),
        decomposition_completion: None,
        no_further_delegation: Some(true),
        accepted: true,
        rejected: false,
        status: ReviewStatus::Succeeded,
        remaining_risk: String::new(),
        next_safe_action: String::new(),
    };
    write_injected_json(&command.output_last_message, &worker);
    let external_run = injected_verified_run(&command);
    let (report, _) = collect_fixture_child_report(&assignment, &command, &external_run);
    assert!(report.rejected);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_GROK_ACP_PARENT_EVIDENCE_MESSAGE));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.grok_acp_parent_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_direct_worker_self_asserted_grok_stream_usage_evidence() {
    let (temp, repo_path) = injected_repository();
    let mut assignment = injected_assignment(false);
    assignment.id = "direct-worker-grok-forgery".to_string();
    assignment.role = AgentRole::Worker;
    assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("direct-worker-prompt.md"),
        temp.path().join("direct-worker-events.jsonl"),
        temp.path().join("direct-worker-report.json"),
        Duration::from_secs(1),
    );
    let worker = WorkerReport {
        id: assignment.id.clone(),
        role: AgentRole::Worker,
        assignment_kind: AssignmentKind::Ordinary,
        target_path: None,
        assigned_paths: assignment.assigned_paths.clone(),
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        claim_token: Some(1),
        semantic_intent_token: Some(2),
        commands_run: vec![forged_grok_native_command_record()],
        environment_failures: Vec::new(),
        files_changed: Vec::new(),
        validation_results: Vec::new(),
        findings: Vec::new(),
        field_guide_entries: Vec::new(),
        bloated_file_flags: Vec::new(),
        decomposition_completion: None,
        no_further_delegation: Some(true),
        accepted: true,
        rejected: false,
        status: ReviewStatus::Succeeded,
        remaining_risk: String::new(),
        next_safe_action: String::new(),
    };
    write_injected_json(&command.output_last_message, &worker);
    let external_run = injected_verified_run(&command);
    let (report, _) = collect_fixture_child_report(&assignment, &command, &external_run);
    assert!(report.rejected);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_GROK_STREAM_USAGE_MESSAGE));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.grok_stream_usage_evidence.is_none()));
    assert!(report.worker_reports[0]
        .commands_run
        .iter()
        .all(|record| record.grok_stream_usage_evidence.is_none()));
}

#[test]
fn collect_child_report_preserves_parent_grok_evidence_when_child_report_missing_or_malformed() {
    use crate::runtime_adapter::grok::{GrokStreamUsageEvidence, GrokStreamUsageNativeEvidence};

    let parent_evidence = GrokStreamUsageEvidence::Native(GrokStreamUsageNativeEvidence {
        served_identity: None,
        input_tokens: 7,
        output_tokens: 2,
        cache_read_input_tokens: None,
        cache_creation_input_tokens: None,
        reasoning_tokens: None,
        total_tokens: Some(9),
    });
    for (label, write_malformed) in [("missing", false), ("malformed", true)] {
        let (temp, repo_path) = injected_repository();
        let assignment = injected_assignment(true);
        let command = ExternalAgentCommand::codex(
            "codex",
            &repo_path,
            temp.path().join(format!("{label}-prompt.md")),
            temp.path().join(format!("{label}-events.jsonl")),
            temp.path().join(format!("{label}-report.json")),
            Duration::from_secs(1),
        );
        if write_malformed {
            fs::write(
                &command.output_last_message,
                "{\n  \"role\": \"child_orchestrator\"\n}",
            )
            .expect("write malformed child report");
        }
        let mut external_run = injected_verified_run(&command);
        external_run.grok_stream_usage_evidence = Some(parent_evidence.clone());
        let (report, _) = collect_fixture_child_report(&assignment, &command, &external_run);
        assert!(
            report.rejected && !report.accepted && report.status != ReviewStatus::Succeeded,
            "{label} child report must remain failed"
        );
        assert!(
            finding_messages(&report).contains("missing or invalid"),
            "{label} child report must keep the missing/invalid finding"
        );
        assert!(
            !finding_messages(&report).contains(CHILD_ASSERTED_GROK_STREAM_USAGE_MESSAGE),
            "{label} child report must not emit a false self-assertion finding"
        );
        assert_eq!(
            report.commands_run.len(),
            1,
            "{label} parent command record"
        );
        assert_eq!(
            report.commands_run[0].grok_stream_usage_evidence,
            Some(parent_evidence.clone()),
            "{label} must preserve captured parent evidence"
        );
    }
}

#[test]
fn collect_parent_auditor_report_rejects_self_asserted_grok_acp_but_retains_parent_process_evidence(
) {
    use crate::runtime_adapter::grok::{
        GrokAcpNativeCostEquivalent, GrokAcpParentEvidence, GrokAcpParentResolvedField,
    };

    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let child = injected_child_report(&assignment);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("parent-auditor-acp-prompt.md"),
        temp.path().join("parent-auditor-acp-events.jsonl"),
        temp.path().join("parent-auditor-acp-report.json"),
        Duration::from_secs(1),
    );
    let expected_id = parent_auditor_id(&assignment);
    let mut auditor = injected_auditor_report(&assignment, &child);
    auditor
        .commands_run
        .push(forged_grok_acp_parent_command_record());
    write_injected_json(&command.output_last_message, &auditor);
    let mut external_run = injected_verified_run(&command);
    let parent_evidence = GrokAcpParentEvidence {
        protocol: "grok_acp_stdio".to_string(),
        session_id: "parent-session".to_string(),
        requested_model: Some("grok-req".to_string()),
        requested_effort: Some("low".to_string()),
        client_resolved_model: GrokAcpParentResolvedField::Known("grok-res".to_string()),
        client_resolved_effort: GrokAcpParentResolvedField::Known("high".to_string()),
        resolution_status: "complete".to_string(),
        terminal_usage: None,
        native_cost_equivalent_microunits: GrokAcpNativeCostEquivalent::Known {
            cost_usd_ticks: 20_000_000,
            microunits: 200,
        },
        permission_escalation_refused: false,
        structured_output: None,
        structured_output_error: None,
        final_text: Some("parent".to_string()),
        stop_reason: Some("end_turn".to_string()),
    };
    external_run.grok_acp_parent_evidence = Some(parent_evidence.clone());
    let report = collect_parent_auditor_report(
        &expected_id,
        Path::new("parent-auditor-grok-acp-forgery.json"),
        &external_run,
        &command,
        SupervisorRuntime::Codex,
    );
    assert!(report.rejected);
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.message == CHILD_ASSERTED_GROK_ACP_PARENT_EVIDENCE_MESSAGE));
    assert_eq!(report.commands_run.len(), 2);
    assert_eq!(report.commands_run[0].grok_acp_parent_evidence, None);
    assert_eq!(
        report.commands_run[1].grok_acp_parent_evidence,
        Some(parent_evidence)
    );
}

#[test]
fn collect_parent_auditor_report_rejects_self_asserted_grok_but_retains_parent_process_evidence() {
    use crate::runtime_adapter::grok::{GrokStreamUsageEvidence, GrokStreamUsageNativeEvidence};

    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let child = injected_child_report(&assignment);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("parent-auditor-prompt.md"),
        temp.path().join("parent-auditor-events.jsonl"),
        temp.path().join("parent-auditor-report.json"),
        Duration::from_secs(1),
    );
    let expected_id = parent_auditor_id(&assignment);
    let mut auditor = injected_auditor_report(&assignment, &child);
    auditor
        .commands_run
        .push(forged_grok_native_command_record());
    write_injected_json(&command.output_last_message, &auditor);
    let mut external_run = injected_verified_run(&command);
    let parent_evidence = GrokStreamUsageEvidence::Native(GrokStreamUsageNativeEvidence {
        served_identity: None,
        input_tokens: 7,
        output_tokens: 2,
        cache_read_input_tokens: None,
        cache_creation_input_tokens: None,
        reasoning_tokens: None,
        total_tokens: Some(9),
    });
    external_run.grok_stream_usage_evidence = Some(parent_evidence.clone());
    let report = collect_parent_auditor_report(
        &expected_id,
        Path::new("parent-auditor-grok-forgery.json"),
        &external_run,
        &command,
        SupervisorRuntime::Codex,
    );
    assert!(report.rejected);
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.message == CHILD_ASSERTED_GROK_STREAM_USAGE_MESSAGE));
    assert_eq!(report.commands_run.len(), 2);
    assert_eq!(report.commands_run[0].grok_stream_usage_evidence, None);
    assert_eq!(
        report.commands_run[1].grok_stream_usage_evidence,
        Some(parent_evidence)
    );
}

fn forged_fixed_version_probe_command_record() -> CommandRunRecord {
    use crate::external_agent::{
        EnvironmentExecutable, EnvironmentFixedVersionProbeEvidence,
        EnvironmentFixedVersionProbeStream,
    };
    use crate::process_runner::{
        ContainmentBackend, ProcessTreeEvidence, SideEffectConfinementEvidence,
        SideEffectConfinementProfileKind,
    };

    let mut record = injected_command_record();
    record.fixed_version_probe_evidence = Some(EnvironmentFixedVersionProbeEvidence {
        executable: EnvironmentExecutable::Codex,
        exit_code: Some(101),
        timed_out: false,
        stdout: EnvironmentFixedVersionProbeStream {
            text: "child-forged-fixed-version-probe-stdout-31".to_string(),
            truncated: false,
        },
        stderr: EnvironmentFixedVersionProbeStream {
            text: "child-forged-fixed-version-probe-stderr-31".to_string(),
            truncated: false,
        },
        process_tree: ProcessTreeEvidence::VerifiedEmpty(ContainmentBackend::SystemdUserService),
        side_effects: SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex,
        ),
    });
    record
}

fn parent_authenticated_fixed_version_probe_evidence(
) -> crate::external_agent::EnvironmentFixedVersionProbeEvidence {
    use crate::external_agent::{
        EnvironmentExecutable, EnvironmentFixedVersionProbeEvidence,
        EnvironmentFixedVersionProbeStream,
    };
    use crate::process_runner::{
        ContainmentBackend, ProcessTreeEvidence, SideEffectConfinementEvidence,
        SideEffectConfinementProfileKind,
    };

    EnvironmentFixedVersionProbeEvidence {
        executable: EnvironmentExecutable::Codex,
        exit_code: Some(101),
        timed_out: false,
        stdout: EnvironmentFixedVersionProbeStream {
            text: String::new(),
            truncated: false,
        },
        stderr: EnvironmentFixedVersionProbeStream {
            text: "parent-authenticated-fixed-version-probe-stderr-31".to_string(),
            truncated: false,
        },
        process_tree: ProcessTreeEvidence::VerifiedEmpty(ContainmentBackend::SystemdUserService),
        side_effects: SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex,
        ),
    }
}

const CHILD_ASSERTED_FIXED_VERSION_PROBE_MESSAGE: &str =
    "child report attempted to self-assert parent-process fixed version preflight probe evidence";

fn collect_fixture_child_report_fixed_version_probe(
    assignment: &OrchestratorAssignment,
    command: &ExternalAgentCommand,
    external_run: &ExternalAgentRun,
) -> (OrchestratorReviewReport, Vec<String>) {
    collect_child_report(ChildReportCollectionContext {
        assignment,
        assignment_metadata: &AssignmentMetadata::new(),
        report_path: Path::new("fixed-version-probe-forgery-child.json"),
        external_run,
        external_command: command,
        worktree_path: Path::new("."),
        child_base_head: &injected_oid("fixed-version-probe-forgery-base"),
        observed_changed_paths: None,
        worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
        evidence_only_source: None,
    })
}

#[test]
fn collect_child_report_rejects_orchestrator_self_asserted_fixed_version_probe_evidence() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("fixed-version-orchestrator-prompt.md"),
        temp.path().join("fixed-version-orchestrator-events.jsonl"),
        temp.path().join("fixed-version-orchestrator-report.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    child
        .commands_run
        .push(forged_fixed_version_probe_command_record());
    write_injected_json(&command.output_last_message, &child);
    let external_run = injected_verified_run(&command);
    let (report, shape_problems) =
        collect_fixture_child_report_fixed_version_probe(&assignment, &command, &external_run);
    assert!(shape_problems.is_empty());
    assert!(report.rejected);
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_FIXED_VERSION_PROBE_MESSAGE));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.fixed_version_probe_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_nested_worker_and_auditor_self_asserted_fixed_version_probe() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("fixed-version-worker-auditor-prompt.md"),
        temp.path()
            .join("fixed-version-worker-auditor-events.jsonl"),
        temp.path().join("fixed-version-worker-auditor-report.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    let auditor = injected_auditor_report(&assignment, &child);
    child.audit_reports.push(auditor);
    child.worker_reports[0]
        .commands_run
        .push(forged_fixed_version_probe_command_record());
    child.audit_reports[0]
        .commands_run
        .push(forged_fixed_version_probe_command_record());
    write_injected_json(&command.output_last_message, &child);
    let external_run = injected_verified_run(&command);
    let (report, _) =
        collect_fixture_child_report_fixed_version_probe(&assignment, &command, &external_run);
    assert!(report.rejected);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_FIXED_VERSION_PROBE_MESSAGE));
    assert!(report.worker_reports[0]
        .commands_run
        .iter()
        .all(|record| record.fixed_version_probe_evidence.is_none()));
    assert!(report.audit_reports[0]
        .commands_run
        .iter()
        .all(|record| record.fixed_version_probe_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_direct_worker_self_asserted_fixed_version_probe_evidence() {
    let (temp, repo_path) = injected_repository();
    let mut assignment = injected_assignment(false);
    assignment.id = "direct-worker-fixed-version-forgery".to_string();
    assignment.role = AgentRole::Worker;
    assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("direct-worker-fixed-version-prompt.md"),
        temp.path().join("direct-worker-fixed-version-events.jsonl"),
        temp.path().join("direct-worker-fixed-version-report.json"),
        Duration::from_secs(1),
    );
    let worker = WorkerReport {
        id: assignment.id.clone(),
        role: AgentRole::Worker,
        assignment_kind: AssignmentKind::Ordinary,
        target_path: None,
        assigned_paths: assignment.assigned_paths.clone(),
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        claim_token: Some(1),
        semantic_intent_token: Some(2),
        commands_run: vec![forged_fixed_version_probe_command_record()],
        environment_failures: Vec::new(),
        files_changed: Vec::new(),
        validation_results: Vec::new(),
        findings: Vec::new(),
        field_guide_entries: Vec::new(),
        bloated_file_flags: Vec::new(),
        decomposition_completion: None,
        no_further_delegation: Some(true),
        accepted: true,
        rejected: false,
        status: ReviewStatus::Succeeded,
        remaining_risk: String::new(),
        next_safe_action: String::new(),
    };
    write_injected_json(&command.output_last_message, &worker);
    let external_run = injected_verified_run(&command);
    let (report, _) =
        collect_fixture_child_report_fixed_version_probe(&assignment, &command, &external_run);
    assert!(report.rejected);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_FIXED_VERSION_PROBE_MESSAGE));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.fixed_version_probe_evidence.is_none()));
    assert!(report.worker_reports[0]
        .commands_run
        .iter()
        .all(|record| record.fixed_version_probe_evidence.is_none()));
}

#[test]
fn collect_parent_auditor_report_rejects_self_asserted_fixed_version_probe_but_retains_parent_evidence(
) {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let child = injected_child_report(&assignment);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("parent-auditor-fixed-version-prompt.md"),
        temp.path()
            .join("parent-auditor-fixed-version-events.jsonl"),
        temp.path().join("parent-auditor-fixed-version-report.json"),
        Duration::from_secs(1),
    );
    let expected_id = parent_auditor_id(&assignment);
    let mut auditor = injected_auditor_report(&assignment, &child);
    auditor
        .commands_run
        .push(forged_fixed_version_probe_command_record());
    write_injected_json(&command.output_last_message, &auditor);
    let mut external_run = injected_verified_run(&command);
    let parent_evidence = parent_authenticated_fixed_version_probe_evidence();
    external_run.attach_fixed_version_probe_evidence_for_test(parent_evidence.clone());
    let report = collect_parent_auditor_report(
        &expected_id,
        Path::new("parent-auditor-fixed-version-forgery.json"),
        &external_run,
        &command,
        SupervisorRuntime::Codex,
    );
    assert!(report.rejected);
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.message == CHILD_ASSERTED_FIXED_VERSION_PROBE_MESSAGE));
    assert_eq!(report.commands_run.len(), 2);
    assert_eq!(report.commands_run[0].fixed_version_probe_evidence, None);
    assert_eq!(
        report.commands_run[1].fixed_version_probe_evidence,
        Some(parent_evidence)
    );
}

fn forged_codex_parent_evidence() -> crate::external_agent::CodexParentEvidence {
    use crate::external_agent::{
        CodexParentEvidence, CodexParentResolvedField, CodexParentTurnUsage,
    };

    CodexParentEvidence {
        codex_version: Some("0.144.4".to_string()),
        thread_id: Some("forged-thread".to_string()),
        requested_model: Some("gpt-5-codex".to_string()),
        requested_effort: Some("high".to_string()),
        rollout_model: CodexParentResolvedField::Known("forged-cheaper-model".to_string()),
        rollout_effort: CodexParentResolvedField::Known("xhigh".to_string()),
        observed_model: CodexParentResolvedField::Known("forged-cheaper-model".to_string()),
        observed_effort: CodexParentResolvedField::Known("xhigh".to_string()),
        server_rerouted_model: None,
        model_mismatch: true,
        turn_usage: CodexParentTurnUsage::Known {
            input_tokens: 1,
            output_tokens: 1,
            cached_input_tokens: 0,
            reasoning_output_tokens: 0,
        },
        resolution_status: "complete".to_string(),
    }
}

fn forged_codex_parent_command_record() -> CommandRunRecord {
    let mut record = injected_command_record();
    record.codex_parent_evidence = Some(forged_codex_parent_evidence());
    record
}

const CHILD_ASSERTED_CODEX_PARENT_EVIDENCE_MESSAGE: &str =
    "child report attempted to self-assert parent-process Codex model, effort, and usage evidence";

fn collect_fixture_child_report_codex_parent_evidence(
    assignment: &OrchestratorAssignment,
    command: &ExternalAgentCommand,
    external_run: &ExternalAgentRun,
) -> (OrchestratorReviewReport, Vec<String>) {
    collect_child_report(ChildReportCollectionContext {
        assignment,
        assignment_metadata: &AssignmentMetadata::new(),
        report_path: Path::new("codex-parent-evidence-forgery-child.json"),
        external_run,
        external_command: command,
        worktree_path: Path::new("."),
        child_base_head: &injected_oid("codex-parent-evidence-forgery-base"),
        observed_changed_paths: None,
        worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
        evidence_only_source: None,
    })
}

#[test]
fn collect_child_report_rejects_orchestrator_self_asserted_codex_parent_evidence() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("codex-evidence-orchestrator-prompt.md"),
        temp.path().join("codex-evidence-orchestrator-events.jsonl"),
        temp.path().join("codex-evidence-orchestrator-report.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    child
        .commands_run
        .push(forged_codex_parent_command_record());
    write_injected_json(&command.output_last_message, &child);
    let external_run = injected_verified_run(&command);
    let (report, shape_problems) =
        collect_fixture_child_report_codex_parent_evidence(&assignment, &command, &external_run);
    assert!(shape_problems.is_empty());
    assert!(report.rejected);
    assert_eq!(report.status, ReviewStatus::Failed);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_CODEX_PARENT_EVIDENCE_MESSAGE));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.codex_parent_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_self_asserted_requested_identity_basis() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("identity-prompt.md"),
        temp.path().join("identity-log.jsonl"),
        temp.path().join("identity-report.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    let mut forged = injected_command_record();
    forged.runtime_identity = Some(crate::runtime_adapter::RuntimeIdentityObservation {
        requested_model: Some("cursor-model".into()),
        requested_effort: Some("low".into()),
        model: None,
        effort: None,
        model_basis: Some(crate::runtime_adapter::IdentityBasis::Requested),
        effort_basis: Some(crate::runtime_adapter::IdentityBasis::Requested),
    });
    child.commands_run.push(forged);
    write_injected_json(&command.output_last_message, &child);
    let run = injected_verified_run(&command);
    let (report, _) =
        collect_fixture_child_report_codex_parent_evidence(&assignment, &command, &run);
    assert!(report.rejected);
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.runtime_identity.is_none()));
}

fn collect_evidence_only_identity_report(
    source: &OrchestratorReviewReport,
    child: &OrchestratorReviewReport,
) -> OrchestratorReviewReport {
    let (temp, repo) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo,
        temp.path().join("identity-prompt.md"),
        temp.path().join("identity-log.jsonl"),
        temp.path().join("identity-report.json"),
        Duration::from_secs(1),
    );
    write_injected_json(&command.output_last_message, child);
    let run = injected_verified_run(&command);
    let (report, shape_problems) = collect_child_report(ChildReportCollectionContext {
        assignment: &assignment,
        assignment_metadata: &AssignmentMetadata::new(),
        report_path: &command.output_last_message,
        external_run: &run,
        external_command: &command,
        worktree_path: Path::new("."),
        child_base_head: &injected_oid("evidence-only-identity-base"),
        observed_changed_paths: None,
        worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
        evidence_only_source: Some(source),
    });
    assert!(shape_problems.is_empty());
    report
}

fn evidence_only_identity_source(
    effort_basis: crate::runtime_adapter::IdentityBasis,
) -> OrchestratorReviewReport {
    use crate::runtime_adapter::{IdentityBasis, RuntimeIdentityObservation};
    let mut source = injected_child_report(&injected_assignment(true));
    let mut record = injected_command_record();
    record.runtime_identity = Some(RuntimeIdentityObservation {
        requested_model: Some("grok-4.6".into()),
        requested_effort: Some("low".into()),
        model: Some("grok-4.6-build".into()),
        effort: (effort_basis == IdentityBasis::ProviderReported).then(|| "low".into()),
        model_basis: Some(IdentityBasis::ProviderReported),
        effort_basis: Some(effort_basis),
    });
    source.commands_run.push(record.clone());
    source.worker_reports[0].commands_run.push(record);
    source
}

#[test]
fn evidence_only_identity_preserves_authenticated_records_and_restores_schema_omissions() {
    use crate::runtime_adapter::IdentityBasis;
    for basis in [IdentityBasis::Requested, IdentityBasis::ProviderReported] {
        for omit_identity in [false, true] {
            let source = evidence_only_identity_source(basis);
            let mut child = source.clone();
            if omit_identity {
                child.commands_run[0].runtime_identity = None;
                child.worker_reports[0].commands_run[0].runtime_identity = None;
            }
            let report = collect_evidence_only_identity_report(&source, &child);
            assert_eq!(report.status, ReviewStatus::Succeeded, "{report:#?}");
            assert_eq!(report.commands_run, source.commands_run);
            assert_eq!(report.worker_reports, source.worker_reports);
        }
    }
}

#[test]
fn evidence_only_identity_rejects_contradictions_rebinding_and_new_parent_claims() {
    use crate::runtime_adapter::IdentityBasis;
    for case in [
        "effort",
        "basis",
        "command",
        "worker",
        "auditor",
        "native",
        "ambiguous",
    ] {
        let mut source = evidence_only_identity_source(IdentityBasis::Requested);
        let mut child = source.clone();
        match case {
            "effort" => {
                child.commands_run[0]
                    .runtime_identity
                    .as_mut()
                    .unwrap()
                    .effort = Some("xhigh".into());
            }
            "basis" => {
                child.commands_run[0]
                    .runtime_identity
                    .as_mut()
                    .unwrap()
                    .effort_basis = Some(IdentityBasis::ProviderReported);
            }
            "command" => child.commands_run[0].command.push("changed-command".into()),
            "worker" => child.worker_reports[0].id = "another-worker".into(),
            "auditor" => {
                let mut auditor = injected_auditor_report(&injected_assignment(true), &child);
                auditor.commands_run = source.commands_run.clone();
                child.audit_reports.push(auditor);
            }
            "native" => {
                child.commands_run[0].codex_parent_evidence = Some(forged_codex_parent_evidence())
            }
            "ambiguous" => {
                let mut other = source.commands_run[0].clone();
                other.runtime_identity.as_mut().unwrap().effort_basis =
                    Some(IdentityBasis::ProviderReported);
                source.commands_run.push(other);
                child.commands_run[0].runtime_identity = None;
            }
            _ => unreachable!(),
        }
        let report = collect_evidence_only_identity_report(&source, &child);
        assert!(report.rejected, "{case}: {report:#?}");
        assert!(
            finding_messages(&report).contains(CHILD_ASSERTED_CODEX_PARENT_EVIDENCE_MESSAGE),
            "{case}: {report:#?}"
        );
    }
}

#[test]
fn collect_child_report_rejects_nested_worker_and_auditor_self_asserted_codex_parent_evidence() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("codex-evidence-worker-auditor-prompt.md"),
        temp.path()
            .join("codex-evidence-worker-auditor-events.jsonl"),
        temp.path()
            .join("codex-evidence-worker-auditor-report.json"),
        Duration::from_secs(1),
    );
    let mut child = injected_child_report(&assignment);
    let auditor = injected_auditor_report(&assignment, &child);
    child.audit_reports.push(auditor);
    child.worker_reports[0]
        .commands_run
        .push(forged_codex_parent_command_record());
    child.audit_reports[0]
        .commands_run
        .push(forged_codex_parent_command_record());
    write_injected_json(&command.output_last_message, &child);
    let external_run = injected_verified_run(&command);
    let (report, _) =
        collect_fixture_child_report_codex_parent_evidence(&assignment, &command, &external_run);
    assert!(report.rejected);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_CODEX_PARENT_EVIDENCE_MESSAGE));
    assert!(report.worker_reports[0]
        .commands_run
        .iter()
        .all(|record| record.codex_parent_evidence.is_none()));
    assert!(report.audit_reports[0]
        .commands_run
        .iter()
        .all(|record| record.codex_parent_evidence.is_none()));
}

#[test]
fn collect_child_report_rejects_direct_worker_self_asserted_codex_parent_evidence() {
    let (temp, repo_path) = injected_repository();
    let mut assignment = injected_assignment(false);
    assignment.id = "direct-worker-codex-evidence-forgery".to_string();
    assignment.role = AgentRole::Worker;
    assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("direct-worker-codex-evidence-prompt.md"),
        temp.path()
            .join("direct-worker-codex-evidence-events.jsonl"),
        temp.path().join("direct-worker-codex-evidence-report.json"),
        Duration::from_secs(1),
    );
    let worker = WorkerReport {
        id: assignment.id.clone(),
        role: AgentRole::Worker,
        assignment_kind: AssignmentKind::Ordinary,
        target_path: None,
        assigned_paths: assignment.assigned_paths.clone(),
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        claim_token: Some(1),
        semantic_intent_token: Some(2),
        commands_run: vec![forged_codex_parent_command_record()],
        environment_failures: Vec::new(),
        files_changed: Vec::new(),
        validation_results: Vec::new(),
        findings: Vec::new(),
        field_guide_entries: Vec::new(),
        bloated_file_flags: Vec::new(),
        decomposition_completion: None,
        no_further_delegation: Some(true),
        accepted: true,
        rejected: false,
        status: ReviewStatus::Succeeded,
        remaining_risk: String::new(),
        next_safe_action: String::new(),
    };
    write_injected_json(&command.output_last_message, &worker);
    let external_run = injected_verified_run(&command);
    let (report, _) =
        collect_fixture_child_report_codex_parent_evidence(&assignment, &command, &external_run);
    assert!(report.rejected);
    assert!(finding_messages(&report).contains(CHILD_ASSERTED_CODEX_PARENT_EVIDENCE_MESSAGE));
    assert!(report
        .commands_run
        .iter()
        .all(|record| record.codex_parent_evidence.is_none()));
    assert!(report.worker_reports[0]
        .commands_run
        .iter()
        .all(|record| record.codex_parent_evidence.is_none()));
}

#[test]
fn collect_parent_auditor_report_rejects_self_asserted_codex_but_retains_parent_process_evidence() {
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let child = injected_child_report(&assignment);
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("parent-auditor-codex-evidence-prompt.md"),
        temp.path()
            .join("parent-auditor-codex-evidence-events.jsonl"),
        temp.path()
            .join("parent-auditor-codex-evidence-report.json"),
        Duration::from_secs(1),
    );
    let expected_id = parent_auditor_id(&assignment);
    let mut auditor = injected_auditor_report(&assignment, &child);
    auditor
        .commands_run
        .push(forged_codex_parent_command_record());
    write_injected_json(&command.output_last_message, &auditor);
    let mut external_run = injected_verified_run(&command);
    let mut parent_evidence = forged_codex_parent_evidence();
    parent_evidence.thread_id = Some("parent-observed-thread".to_string());
    external_run.codex_parent_evidence = Some(parent_evidence.clone());
    let report = collect_parent_auditor_report(
        &expected_id,
        Path::new("parent-auditor-codex-evidence-forgery.json"),
        &external_run,
        &command,
        SupervisorRuntime::Codex,
    );
    assert!(report.rejected);
    assert!(report
        .findings
        .iter()
        .any(|finding| finding.message == CHILD_ASSERTED_CODEX_PARENT_EVIDENCE_MESSAGE));
    assert_eq!(report.commands_run.len(), 2);
    assert_eq!(report.commands_run[0].codex_parent_evidence, None);
    assert_eq!(
        report.commands_run[1].codex_parent_evidence,
        Some(parent_evidence)
    );
}

#[test]
fn authored_researcher_collects_zero_diff_evidence_and_requires_subject_audit() {
    exercise_authored_researcher_collection(false);
}

#[cfg(target_os = "linux")]
#[test]
fn researcher_finalization_persists_typed_success_failures_and_terminal_decisions() {
    exercise_authored_researcher_collection(true);
}

#[cfg(target_os = "linux")]
#[test]
fn researcher_foreign_id_collision_after_retry_keeps_final_evidence_on_authored_subject() {
    let (temp, repo) = injected_repository();
    fs::write(repo.join("other.md"), "other research subject\n").unwrap();
    commit_injected_repository(&repo, "add second research subject");
    let mut first = injected_assignment(false);
    first.role = AgentRole::Researcher;
    first.role_category = Some(RoleCategory::ReadOnlyResearcher);
    let mut second = first.clone();
    second.id = "researcher-b".to_string();
    second.assigned_paths = vec![PathBuf::from("other.md")];
    let mut plan = injected_plan(first.clone(), 1);
    plan.max_child_assignments = 2;
    plan.assignments.push(second.clone());
    let options = injected_options(&repo, temp.path(), "researcher-id-collision");
    let run_id = options.run_id.clone();
    let mut calls = BTreeMap::<String, usize>::new();
    let mut runner = |command: &ExternalAgentCommand| {
        let identity = command.agent_lifecycle.as_ref().unwrap();
        if identity.role == "auditor" {
            let subject = if identity.task_id.starts_with(&second.id) {
                &second
            } else {
                &first
            };
            let child = injected_child_report(subject);
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(subject, &child),
            );
            return injected_verified_run(command);
        }
        assert_eq!(identity.role, "researcher");
        *calls.entry(identity.task_id.clone()).or_default() += 1;
        let subject = if identity.task_id == first.id {
            &first
        } else {
            &second
        };
        assert_eq!(identity.task_id, subject.id);
        let mut child = injected_child_report(subject);
        child.role = AgentRole::Researcher;
        // Both turns report failure; the first also impersonates an authored sibling.
        child.id.clone_from(&second.id);
        child.status = ReviewStatus::Failed;
        child.accepted = false;
        child.rejected = true;
        let mut wire = serde_json::to_value(child).unwrap();
        wire["read_only"] = json!(true);
        wire["no_further_delegation"] = json!(true);
        write_injected_json(&command.output_last_message, &wire);
        injected_verified_run(command)
    };
    let final_report = run_supervisor_plan_with_selected_concurrent_injected_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("finalize exhausted researcher attempts");
    assert_eq!(
        calls.get(&first.id),
        Some(&2),
        "exercise exhausted structural retry"
    );
    assert!(calls.contains_key(&second.id), "sibling must also execute");
    assert!(!final_report.success);
    assert!(final_report.rejected);
    assert_eq!(final_report.orchestrator_reports.len(), 2);
    let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id).unwrap();
    let stored_final: SupervisorFinalReport = serde_json::from_slice(
        &reader
            .read(RunArtifactFamily::Supervise.final_report_relative_path())
            .unwrap(),
    )
    .unwrap();
    let events = read_finalized_orchestration_events(&reader);
    for subject in [&first, &second] {
        let matching = final_report
            .orchestrator_reports
            .iter()
            .filter(|report| report.id == subject.id)
            .collect::<Vec<_>>();
        assert_eq!(
            matching.len(),
            1,
            "foreign ID must not collide in parent aggregate"
        );
        let aggregate = matching[0];
        assert_eq!(aggregate.role, AgentRole::Researcher);
        assert_eq!(aggregate.status, ReviewStatus::Failed);
        assert!(!aggregate.accepted && aggregate.rejected);
        let private: OrchestratorReviewReport = serde_json::from_slice(
            &reader
                .read(Path::new(&format!("reports/{}.json", subject.id)))
                .unwrap(),
        )
        .unwrap();
        let aggregate_wire = serde_json::to_value(aggregate).unwrap();
        assert_eq!(
            serde_json::to_value(&private).unwrap(),
            aggregate_wire,
            "private receipt and aggregate must have identical wire evidence"
        );
        let stored = stored_final
            .orchestrator_reports
            .iter()
            .find(|r| r.id == subject.id)
            .expect("stored final report must retain this researcher");
        assert_eq!(serde_json::to_value(stored).unwrap(), aggregate_wire);
        let decisions = events
            .iter()
            .filter(|event| {
                event.node == subject.id
                    && matches!(
                        event.kind,
                        OrchestrationEventKind::Accept | OrchestrationEventKind::Reject
                    )
            })
            .collect::<Vec<_>>();
        let terminal = decisions
            .last()
            .expect("final researcher decision must be recorded after retry events");
        assert_eq!(terminal.role, OrchestrationRole::Researcher);
        assert_eq!(terminal.kind, OrchestrationEventKind::Reject);
        assert_eq!(terminal.payload["status"], json!(aggregate.status));
        assert_eq!(terminal.payload["accepted"], json!(aggregate.accepted));
        assert_eq!(terminal.payload["rejected"], json!(aggregate.rejected));
        if subject.id == first.id {
            assert!(aggregate
                .findings
                .iter()
                .any(|finding| finding.message.contains("differs from authored researcher")));
        }
    }
}

fn exercise_authored_researcher_collection(persist_final: bool) {
    use crate::external_agent::codex_app_server::{
        CommandExecutionEvidence, CommandExecutionObservation, CommandExecutionSnapshot,
        CommandExecutionStatus, TurnTerminalStatus,
    };
    let (temp, repo_path) = injected_repository();
    let mut assignment = injected_assignment(false);
    assignment.role = AgentRole::Researcher;
    assignment.role_category = Some(RoleCategory::ReadOnlyResearcher);
    assignment.worker_assignments.clear();
    let persist = |report: &OrchestratorReviewReport, case: &str| {
        if persist_final {
            assert_researcher_final_persistence(&repo_path, &assignment, report, case);
        }
    };
    let command = ExternalAgentCommand::codex(
        "codex",
        &repo_path,
        temp.path().join("prompt"),
        temp.path().join("events"),
        temp.path().join("report"),
        Duration::from_secs(1),
    )
    .with_workspace_access(WorkspaceAccess::ReadOnly);
    let mut child = injected_child_report(&assignment);
    child.role = AgentRole::Researcher;
    child.worker_reports.clear();
    child.audit_reports.clear();
    child.files_changed.clear();
    child.validation_results.clear();
    let mut inspection = injected_command_record();
    inspection.command = vec!["git status".to_string()];
    inspection.cwd = repo_path.clone();
    inspection.timeout_seconds = 0;
    inspection.duration_ms = 0;
    child.commands_run.push(inspection);
    child.validation_results.push(ValidationResult {
        name: "read-only inspection".to_string(),
        status: ReviewStatus::Succeeded,
        command: vec!["git status".to_string()],
        message: None,
    });
    let mut wire = serde_json::to_value(&child).unwrap();
    wire["read_only"] = json!(true);
    wire["no_further_delegation"] = json!(true);
    write_injected_json(&command.output_last_message, &wire);
    let mut external_run = injected_verified_run(&command);
    let started = CommandExecutionSnapshot {
        command: "/bin/bash -lc 'git status'".to_string(),
        cwd: repo_path.to_string_lossy().into_owned(),
        status: CommandExecutionStatus::InProgress,
        exit_code: None,
    };
    external_run.set_codex_command_execution_evidence_for_test(CommandExecutionEvidence {
        thread_id: "researcher-thread".to_string(),
        turn_id: "researcher-turn".to_string(),
        turn_status: TurnTerminalStatus::Completed,
        observations: vec![CommandExecutionObservation::Complete {
            item_id: "inspection".to_string(),
            completed: CommandExecutionSnapshot {
                status: CommandExecutionStatus::Completed,
                exit_code: Some(0),
                ..started.clone()
            },
            started,
        }],
    });
    for changed in [vec![], assignment.assigned_paths.clone()] {
        let (report, problems) = collect_child_report(ChildReportCollectionContext {
            assignment: &assignment,
            assignment_metadata: &AssignmentMetadata::new(),
            report_path: &command.output_last_message,
            external_run: &external_run,
            external_command: &command,
            worktree_path: &repo_path,
            child_base_head: &injected_oid("researcher-base"),
            observed_changed_paths: Some(&changed),
            worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
            evidence_only_source: None,
        });
        assert!(problems.is_empty(), "{problems:?}");
        if !changed.is_empty() {
            assert!(report_failed(&report));
            persist(&report, "observed-diff");
            continue;
        }
        assert!(!report_failed(&report), "{:?}", report.findings);
        assert!(parent_auditor_required(&assignment, &report));
        assert_eq!(
            required_auditor_prompt_subject_ids(&assignment, &report),
            vec![assignment.id.clone()]
        );
        let mut audit = injected_auditor_report(&assignment, &report);
        audit.commands_run.push(injected_command_record());
        let mut accepted = report.clone();
        accepted.audit_reports.push(audit.clone());
        validate_auditor_reports(&assignment, &command.output_last_message, &mut accepted);
        assert!(!report_failed(&accepted), "{:?}", accepted.findings);
        persist(&accepted, "accepted");
        audit.reviewed_worker_ids = vec!["wrong-subject".to_string()];
        for (index, audits) in [vec![], vec![audit]].into_iter().enumerate() {
            let mut rejected = report.clone();
            rejected.audit_reports = audits;
            validate_auditor_reports(&assignment, &command.output_last_message, &mut rejected);
            assert!(report_failed(&rejected));
            persist(&rejected, &format!("audit-rejected-{index}"));
        }
    }
    let unchanged = Vec::<PathBuf>::new();
    for (index, untrusted) in [injected_verified_run(&command), {
        let mut run = external_run.clone();
        run.program_trust = ExternalProgramTrust::ExplicitCustom;
        run
    }]
    .into_iter()
    .enumerate()
    {
        let (rejected, problems) = collect_child_report(ChildReportCollectionContext {
            assignment: &assignment,
            assignment_metadata: &AssignmentMetadata::new(),
            report_path: &command.output_last_message,
            external_run: &untrusted,
            external_command: &command,
            worktree_path: &repo_path,
            child_base_head: &injected_oid("researcher-base"),
            observed_changed_paths: Some(&unchanged),
            worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
            evidence_only_source: None,
        });
        assert!(report_failed(&rejected));
        assert!(problems
            .iter()
            .any(|message| message.contains("researcher host command evidence rejected")));
        persist(&rejected, &format!("untrusted-{index}"));
    }
    // Missing/invalid child output still needs an authenticated typed failure receipt.
    for (case, bytes) in [
        ("missing", None),
        ("malformed", Some(b"not a report".to_vec())),
        ("foreign-id", {
            wire["id"] = json!("other-researcher");
            Some(serde_json::to_vec(&wire).unwrap())
        }),
    ] {
        let mut run = external_run.clone();
        run.output_last_message = bytes;
        let (report, problems) = collect_child_report(ChildReportCollectionContext {
            assignment: &assignment,
            assignment_metadata: &AssignmentMetadata::new(),
            report_path: &command.output_last_message,
            external_run: &run,
            external_command: &command,
            worktree_path: &repo_path,
            child_base_head: &injected_oid("researcher-base"),
            observed_changed_paths: Some(&unchanged),
            worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
            evidence_only_source: None,
        });
        assert!(!problems.is_empty());
        assert!(report_failed(&report));
        persist(&report, case);
    }
}

fn assert_researcher_final_persistence(
    repo: &Path,
    assignment: &OrchestratorAssignment,
    report: &OrchestratorReviewReport,
    case: &str,
) {
    drop(crate::artifacts::repository_auth_writer(repo).unwrap());
    let run = RunId::new(format!("researcher-final-{case}")).unwrap();
    let mut writer = ArtifactRunWriter::reserve(
        repo,
        RunArtifactFamily::Supervise,
        run.clone(),
        "supervise-test",
    )
    .unwrap();
    let mut journal = Some(initialize_orchestration_event_journal(repo, &run, None).unwrap());
    write_researcher_schemas(&mut writer).unwrap();
    record_orchestration_event(
        &mut journal,
        &mut writer,
        &assignment.id,
        Some(run.as_str()),
        OrchestrationRole::Researcher,
        OrchestrationEventKind::Spawn,
        record_supervision_spawn_payload_with_category(
            &assignment.id,
            run.as_str(),
            OrchestrationRole::Researcher,
            AgentRole::Researcher,
            assignment.category_override(),
            write_boundary_refs(&assignment.assigned_paths),
            &assignment_scope_ref(&assignment.id),
            json!({"attempt": 1}),
        )
        .unwrap(),
    );
    let relative = Path::new("reports/researcher.json");
    let path = writer.run_dir().join(relative);
    if case == "accepted" {
        assert!(
            persist_final_assignment_report(
                &mut writer,
                &mut journal,
                assignment,
                run.as_str(),
                Path::new("../outside-run.json"),
                &path,
                report,
            )
            .is_err(),
            "a refused artifact write must not emit an acceptance decision"
        );
    }
    persist_final_assignment_report(
        &mut writer,
        &mut journal,
        assignment,
        run.as_str(),
        relative,
        &path,
        report,
    )
    .expect("supervisor persists typed researcher final report");
    write_final_report(&mut writer, &artifact_test_final_report(&run)).unwrap();
    writer
        .finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )
        .unwrap();
    let reader = ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, &run).unwrap();
    for expected in [
        relative,
        Path::new("schemas/researcher-final-report.schema.json"),
    ] {
        assert!(reader.finalization().files.iter().any(|record| {
            record.path == expected
                && record.disposition == ArtifactFileDisposition::PrivateEvidence
        }));
    }
    let bytes = reader.read(relative).unwrap();
    let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let persisted: OrchestratorReviewReport = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(persisted.role, AgentRole::Researcher);
    assert_eq!(persisted.id, assignment.id);
    assert_eq!(persisted.status, report.status);
    assert_eq!(persisted.accepted, report.accepted);
    assert_eq!(persisted.rejected, report.rejected);
    assert_eq!(persisted.commands_run, report.commands_run);
    assert_eq!(persisted.files_changed, report.files_changed);
    assert_eq!(persisted.audit_reports, report.audit_reports);
    assert_eq!(
        persisted.review_lens_aggregate,
        report.review_lens_aggregate
    );
    assert!(report
        .findings
        .iter()
        .all(|finding| persisted.findings.contains(finding)));
    assert!(
        wire.get("read_only").is_none(),
        "do not synthesize child attestations"
    );
    assert!(wire.get("no_further_delegation").is_none());
    assert!(
        read_researcher_report(Some(&bytes), relative).is_err(),
        "final evidence is not child input authority"
    );
    assert!(read_child_report(Some(&bytes), relative).is_err());
    if case == "accepted" {
        let command = ExternalAgentCommand::codex(
            "injected-codex",
            repo,
            path.with_extension("prompt"),
            path.with_extension("events"),
            &path,
            Duration::from_secs(1),
        )
        .with_workspace_access(WorkspaceAccess::ReadOnly);
        let external_run = injected_verified_run_without_journals(&command);
        for (role, expected_problem) in [
            (AgentRole::Researcher, "read_only"),
            (AgentRole::ChildOrchestrator, "non-child role"),
        ] {
            let mut subject = assignment.clone();
            subject.role = role;
            let (replayed, problems) = collect_child_report(ChildReportCollectionContext {
                assignment: &subject,
                assignment_metadata: &AssignmentMetadata::new(),
                report_path: relative,
                external_run: &external_run,
                external_command: &command,
                worktree_path: repo,
                child_base_head: &current_head_oid(repo).unwrap(),
                observed_changed_paths: Some(&[]),
                worker_journals: &WorkerExecutionJournalEvidenceSet::default(),
                evidence_only_source: None,
            });
            assert!(report_failed(&replayed));
            assert!(
                problems
                    .iter()
                    .any(|problem| problem.contains(expected_problem)),
                "{problems:?}"
            );
        }
    }

    let schema: serde_json::Value = serde_json::from_slice(
        &reader
            .read(Path::new("schemas/researcher-final-report.schema.json"))
            .unwrap(),
    )
    .unwrap();
    let mut compiler = boon::Compiler::new();
    assert_eq!(schema["title"], "FinalResearcherReport");
    assert_eq!(schema["properties"]["role"]["const"], "researcher");
    let id = "https://example.invalid/final-researcher-report";
    compiler.add_resource(id, schema).unwrap();
    let mut schemas = boon::Schemas::new();
    let index = compiler.compile(id, &mut schemas).unwrap();
    schemas.validate(&wire, index).unwrap();
    let mut mislabeled = wire.clone();
    mislabeled["role"] = json!("child_orchestrator");
    assert!(schemas.validate(&mislabeled, index).is_err());

    let events = read_finalized_orchestration_events(&reader);
    let decisions = events
        .iter()
        .filter(|event| {
            matches!(
                event.kind,
                OrchestrationEventKind::Accept | OrchestrationEventKind::Reject,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(decisions.len(), 1);
    let decision = decisions[0];
    assert_eq!(decision.node, assignment.id);
    assert_eq!(decision.parent.as_deref(), Some(run.as_str()));
    assert_eq!(decision.role, OrchestrationRole::Researcher);
    assert_eq!(
        decision.kind,
        if report_failed(&persisted) {
            OrchestrationEventKind::Reject
        } else {
            OrchestrationEventKind::Accept
        }
    );
    assert_eq!(decision.payload["status"], wire["status"]);
    assert_eq!(decision.payload["accepted"], wire["accepted"]);
    assert_eq!(decision.payload["rejected"], wire["rejected"]);
    reconstruct_hierarchy_ledger(&events).expect("researcher terminal decision replays");
}

fn generated_direct_worker_report(assignment: &OrchestratorAssignment) -> OrchestratorReviewReport {
    let mut worker = injected_child_report(&injected_assignment(true))
        .worker_reports
        .remove(0);
    worker.id = assignment.id.clone();
    worker.assigned_paths = assignment.assigned_paths.clone();
    worker.semantic_symbols = assignment.semantic_symbols.clone();
    worker.semantic_modules = assignment.semantic_modules.clone();
    direct_worker_report_envelope(worker)
}

#[test]
fn generated_direct_workers_reject_missing_invalid_and_inconsistent_journals() {
    for plan in
        crate::supervise::plan_api::generated_terminal_worker_tests::generated_plans_for_gate_tests(
        )
    {
        let assignment = plan.assignments.last().unwrap();
        let report_path = Path::new("direct-worker-report.json");
        let command = injected_command_record();
        let entry = WorkerExecutionJournalEntry {
            command: command.command.clone(),
            cwd: command.cwd.clone(),
            ..injected_journal_entry(assignment.assigned_paths.clone())
        };
        let mut valid = generated_direct_worker_report(assignment);
        valid.files_changed = assignment.assigned_paths.clone();
        valid.worker_reports[0].files_changed = assignment.assigned_paths.clone();
        valid.worker_reports[0].commands_run = vec![command];
        let evidence = |status| {
            BTreeMap::from([(
                assignment.id.clone(),
                WorkerExecutionJournalEvidence {
                    incoming_relative_path: worker_execution_journal_incoming_relative_for_id(
                        &assignment.id,
                    ),
                    evidence_relative_path: worker_execution_journal_evidence_relative(
                        &assignment.id,
                        &assignment.id,
                    ),
                    command_binding: None,
                    status,
                },
            )])
        };
        let mut accepted = valid.clone();
        validate_worker_execution_journal_evidence(
            assignment,
            report_path,
            &evidence(WorkerExecutionJournalStatus::Loaded(vec![entry.clone()])),
            &mut accepted,
        );
        assert_eq!(accepted, valid, "matching direct-worker evidence must pass");

        let mut command_mismatch = entry.clone();
        command_mismatch.command = vec!["different-command".to_string()];
        let mut cwd_mismatch = entry.clone();
        cwd_mismatch.cwd = PathBuf::from("different-cwd");
        let mut paths_missing = entry.clone();
        paths_missing.changed_paths.clear();
        let mut outside_scope = entry.clone();
        outside_scope
            .changed_paths
            .push(PathBuf::from("unassigned.txt"));
        let mut wrong_id = evidence(WorkerExecutionJournalStatus::Loaded(vec![entry]));
        let journal = wrong_id.remove(&assignment.id).unwrap();
        wrong_id.insert(format!("{}-worker", assignment.id), journal);
        for (journals, expected) in [
            (BTreeMap::new(), "was not imported"),
            (wrong_id, "was not imported"),
            (
                evidence(WorkerExecutionJournalStatus::Missing),
                "execution journal is missing",
            ),
            (
                evidence(WorkerExecutionJournalStatus::Invalid(
                    "invalid JSON".to_string(),
                )),
                "is invalid",
            ),
            (
                evidence(WorkerExecutionJournalStatus::Loaded(vec![command_mismatch])),
                "commands_run entries are not supported",
            ),
            (
                evidence(WorkerExecutionJournalStatus::Loaded(vec![cwd_mismatch])),
                "commands_run entries are not supported",
            ),
            (
                evidence(WorkerExecutionJournalStatus::Loaded(vec![paths_missing])),
                "files_changed paths are not supported",
            ),
            (
                evidence(WorkerExecutionJournalStatus::Loaded(vec![outside_scope])),
                "outside assigned_paths",
            ),
        ] {
            let mut rejected = valid.clone();
            validate_worker_execution_journal_evidence(
                assignment,
                report_path,
                &journals,
                &mut rejected,
            );
            assert_eq!(rejected.status, ReviewStatus::Failed, "{expected}");
            assert!(!rejected.accepted);
            assert!(rejected.rejected);
            assert_eq!(rejected.worker_reports[0].status, ReviewStatus::Failed);
            assert!(finding_messages(&rejected).contains(expected), "{expected}");
        }
    }
}

#[test]
fn generated_direct_workers_require_parent_audit_for_zero_diff_success() {
    for plan in
        crate::supervise::plan_api::generated_terminal_worker_tests::generated_plans_for_gate_tests(
        )
    {
        let assignment = plan.assignments.last().unwrap();
        let report_path = Path::new("direct-worker-report.json");
        let report = generated_direct_worker_report(assignment);
        assert!(report.files_changed.is_empty());
        assert!(parent_auditor_required(assignment, &report));
        assert_eq!(
            required_auditor_prompt_subject_ids(assignment, &report),
            vec![assignment.id.clone()]
        );
        let mut audit = injected_auditor_report(assignment, &report);
        audit.commands_run.push(injected_command_record());

        let mut accepted = report.clone();
        accepted.audit_reports.push(audit.clone());
        validate_auditor_reports(assignment, report_path, &mut accepted);
        assert_eq!(accepted.status, ReviewStatus::Succeeded);
        assert!(accepted.accepted);
        assert!(!accepted.rejected);

        let mut wrong_subject = audit.clone();
        wrong_subject.reviewed_worker_ids = vec![format!("{}-worker", assignment.id)];
        let mut wrong_parent = audit.clone();
        wrong_parent.id = "unrelated-auditor".to_string();
        let mut wrong_paths = audit;
        wrong_paths.reviewed_paths = vec![PathBuf::from("unassigned.txt")];
        for audits in [
            vec![],
            vec![wrong_subject],
            vec![wrong_parent],
            vec![wrong_paths],
        ] {
            let mut rejected = report.clone();
            rejected.audit_reports = audits;
            validate_auditor_reports(assignment, report_path, &mut rejected);
            assert_eq!(rejected.status, ReviewStatus::Failed);
            assert!(!rejected.accepted);
            assert!(rejected.rejected);
        }
    }
}

#[test]
fn audit_parent_forged_aggregate_cannot_accept_worker() {
    skip_without_containment!();
    let (temp, repo_path) = injected_repository();
    let assignment = injected_assignment(true);
    let plan = injected_plan(assignment.clone(), 0);
    let options = injected_options(&repo_path, temp.path(), "audit-forged-aggregate");
    let mut child = injected_child_report(&assignment);
    child.worker_reports[0].accepted = false;
    child
        .audit_reports
        .push(injected_auditor_report(&assignment, &child));
    attach_parent_computed_review_lens_aggregate(&plan, &assignment, &mut child);
    let mut runner = |command: &ExternalAgentCommand| {
        if command
            .output_last_message
            .file_name()
            .unwrap()
            .to_string_lossy()
            .contains("review-auditor")
        {
            write_injected_json(
                &command.output_last_message,
                &injected_auditor_report(&assignment, &child),
            );
        } else {
            write_injected_json(&command.output_last_message, &child);
        }
        injected_verified_run(command)
    };
    let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
        plan,
        SupervisorConsultantPlan::default(),
        options,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        &temp,
        &mut runner,
    )
    .expect("collect forged parent");
    assert!(!report.success, "forged review was accepted: {report:#?}");
    assert!(
        report
            .orchestrator_reports
            .iter()
            .flat_map(|parent| &parent.findings)
            .any(|finding| finding
                .message
                .contains("self-assert a supervisor-owned review-lens aggregate")),
        "{report:#?}"
    );
}

#[test]
fn audit_worker_report_failures_do_not_gain_acceptance_from_raw_bit() {
    skip_without_containment!();
    let mut accepted_failures = Vec::new();
    for cause in ["validation", "finding", "command"] {
        for raw_accepted in [false, true] {
            let (temp, repo_path) = injected_repository();
            let assignment = injected_assignment(true);
            let plan = injected_plan(assignment.clone(), 0);
            let options = injected_options(
                &repo_path,
                temp.path(),
                &format!("audit-raw-bit-{cause}-{raw_accepted}"),
            );
            let mut child = injected_child_report(&assignment);
            let worker = &mut child.worker_reports[0];
            worker.accepted = raw_accepted;
            match cause {
                "validation" => worker.validation_results[0].status = ReviewStatus::Failed,
                "finding" => worker.findings.push(Finding {
                    severity: FindingSeverity::Error,
                    message: "unresolved worker evidence failure".into(),
                    paths: vec![],
                }),
                "command" => {
                    if worker.commands_run.is_empty() {
                        worker.commands_run.push(injected_command_record());
                    }
                    worker.commands_run[0].status = ReviewStatus::Failed;
                    worker.commands_run[0].exit_code = Some(1);
                    worker.commands_run[0].error = Some("unresolved command failure".into());
                }
                _ => unreachable!(),
            }
            let mut runner = |command: &ExternalAgentCommand| {
                if command
                    .output_last_message
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .contains("review-auditor")
                {
                    write_injected_json(
                        &command.output_last_message,
                        &injected_auditor_report(&assignment, &child),
                    );
                } else {
                    write_injected_json(&command.output_last_message, &child);
                }
                injected_verified_run(command)
            };
            let report = run_supervisor_plan_with_selected_default_parent_acceptance_fixture(
                plan,
                SupervisorConsultantPlan::default(),
                options,
                SupervisorExecutionRuntime::NonpublishableSimulation,
                &temp,
                &mut runner,
            )
            .expect("collect worker technical failure");
            let effective = report
                .orchestrator_reports
                .first()
                .and_then(|parent| {
                    parent
                        .worker_reports
                        .first()
                        .map(|worker| !reviewed_worker_failed(parent, worker))
                })
                .unwrap_or(false);
            println!("audit failure case={cause}, raw_accepted={raw_accepted}, success={}, effective_accepted={effective}, parents={}", report.success, report.orchestrator_reports.len());
            if report.orchestrator_reports.is_empty() {
                println!(
                    "audit refusal findings: {:?}",
                    report
                        .findings
                        .iter()
                        .map(|finding| &finding.message)
                        .collect::<Vec<_>>()
                );
            }
            if effective || report.success {
                accepted_failures.push((cause, raw_accepted));
            }
        }
    }
    assert!(
        accepted_failures.is_empty(),
        "accepted failing Worker reports: {accepted_failures:?}"
    );
}
