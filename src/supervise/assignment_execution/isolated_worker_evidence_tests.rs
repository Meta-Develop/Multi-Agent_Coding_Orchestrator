use super::*;
use crate::external_agent::codex_app_server::{
    BudgetInterruption, CommandExecutionEvidence, TurnTerminalStatus,
};
use crate::external_agent::{
    CapturedOutput, CodexParentEvidence, CodexParentResolvedField, CodexParentTurnUsage,
};

pub(super) const CHECKPOINT_FAILURE_CASE: &str = "managed-cycle-isolated-interrupted-checkpoint";
pub(super) const JOURNAL_FAILURE_CASE: &str = "managed-cycle-isolated-interrupted-journal-failure";
pub(super) const CLEAN_BUDGET_STOP_CASE: &str = "managed-cycle-isolated-clean-budget-stop";

pub(super) fn complete_returned_worker_at_grant(
    command: &ExternalAgentCommand,
    run: &mut ExternalAgentRun,
) {
    let grant = command.live_token_grant_for_test().unwrap();
    grant.exhaust();
    let thread_id = "worker-thread".to_string();
    let turn_id = "worker-turn".to_string();
    run.stdout.target_launch_attempted = true;
    run.codex_parent_evidence = Some(CodexParentEvidence {
        codex_version: Some("0.162.0".into()),
        thread_id: Some(thread_id.clone()),
        requested_model: command.model.clone(),
        requested_effort: command.reasoning_effort.clone(),
        rollout_model: CodexParentResolvedField::Unknown,
        rollout_effort: CodexParentResolvedField::Unknown,
        observed_model: CodexParentResolvedField::Known(command.model.clone().unwrap()),
        observed_effort: CodexParentResolvedField::Known(command.reasoning_effort.clone().unwrap()),
        server_rerouted_model: None,
        model_mismatch: false,
        turn_usage: CodexParentTurnUsage::Known {
            input_tokens: grant.tokens(),
            output_tokens: 0,
            cached_input_tokens: 0,
            reasoning_output_tokens: 0,
        },
        resolution_status: "turn_failed".into(),
    });
    run.set_codex_command_execution_evidence_for_test(CommandExecutionEvidence {
        thread_id: thread_id.clone(),
        turn_id: turn_id.clone(),
        turn_status: TurnTerminalStatus::Completed,
        observations: Vec::new(),
    });
    run.set_budget_interruption_for_test(BudgetInterruption {
        grant: grant.tokens(),
        observed_floor: grant.tokens(),
        thread_id,
        turn_id,
        terminal_acknowledgement: Some(TurnTerminalStatus::Completed),
    });
    run.exit_code = None;
    run.error = Some("Codex app-server token grant exhausted".into());
    run.publishable = false;
    run.retain_app_server_parent_evidence_for_test();
    assert!(run.authenticated_app_server_usage_complete());
}

pub(super) fn interrupt_returned_worker(
    case: &str,
    command: &ExternalAgentCommand,
    cancellation: &ProcessCancellation,
    subject: &OrchestratorAssignment,
    run: &mut ExternalAgentRun,
) {
    if subject.id == "parent" {
        run.stdout = CapturedOutput::from_captured_bytes_for_test(
            &crate::process_runner::CapturedBytes::from_bytes_for_test(
                b"{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":43043,\"output_tokens\":190}}\n".to_vec(),
            ),
        );
        run.stdout.target_launch_attempted = true;
        return;
    }
    assert_eq!(
        subject.id, "worker",
        "Worker 2 must be refused before invocation"
    );
    let grant = command.live_token_grant_for_test().unwrap();
    assert_eq!(grant.tokens(), 21_767);
    grant.exhaust();
    // The host can finish draining the interrupted process without cancelling
    // the enclosing parent token. Completion must use the held process outcome.
    if !case.ends_with("host-outcome") {
        cancellation.cancel();
    }
    if case.ends_with("empty") {
        fs::write(command.cwd.join("src/lib.rs"), "pub fn selected() {}\n").unwrap();
    } else {
        fs::write(command.cwd.join("src/lib.rs"), "// partial worker repair\n").unwrap();
    }
    let mut captures = run.worker_journal_artifacts().to_vec();
    let journal = json!({
        "command":["fixture-inspect"], "cwd":command.cwd,
        "start_timestamp":"fixture-start", "end_timestamp":"fixture-end",
        "changed_paths":if case.ends_with("empty") { Vec::<String>::new() } else { vec!["src/lib.rs".into()] }
    });
    captures[0].status = crate::external_agent::WorkerJournalArtifactCaptureStatus::Loaded(
        serde_json::to_vec(&journal).unwrap(),
    );
    if case == CHECKPOINT_FAILURE_CASE || case == JOURNAL_FAILURE_CASE {
        // Preserve real source bytes as well as the returned descriptor capture.
        fs::write(&captures[0].path, serde_json::to_vec(&journal).unwrap()).unwrap();
    }
    let mut raw = Vec::new();
    for (input, output) in [(18_965, 360), (38_557, 564)] {
        raw.extend(
            serde_json::to_vec(&json!({
                "method":"thread/tokenUsage/updated", "params":{
                    "threadId":"worker-thread", "turnId":"worker-turn", "tokenUsage":{"total":{
                        "inputTokens":input, "outputTokens":output, "cachedInputTokens":0,
                        "reasoningOutputTokens":0, "totalTokens":input + output}}}
            }))
            .unwrap(),
        );
        raw.push(b'\n');
    }
    raw.extend_from_slice(b"{\"id\":4,\"result\":{}}\n{\"method\":\"turn/completed\",\"params\":{\"threadId\":\"worker-thread\",\"turn\":{\"id\":\"worker-turn\",\"status\":\"interrupted\",\"error\":null}}}\n");
    run.stdout = CapturedOutput::from_captured_bytes_for_test(
        &crate::process_runner::CapturedBytes::from_bytes_for_test(raw),
    );
    run.stdout.target_launch_attempted = true;
    run.replace_worker_journal_artifacts(captures);
    run.codex_parent_evidence = Some(CodexParentEvidence {
        codex_version: Some("0.162.0".into()),
        thread_id: Some("worker-thread".into()),
        requested_model: command.model.clone(),
        requested_effort: command.reasoning_effort.clone(),
        rollout_model: CodexParentResolvedField::Unknown,
        rollout_effort: CodexParentResolvedField::Unknown,
        observed_model: CodexParentResolvedField::Known(command.model.clone().unwrap()),
        observed_effort: CodexParentResolvedField::Known(command.reasoning_effort.clone().unwrap()),
        server_rerouted_model: None,
        model_mismatch: false,
        turn_usage: CodexParentTurnUsage::Known {
            input_tokens: 38_557,
            output_tokens: 564,
            cached_input_tokens: 19_200,
            reasoning_output_tokens: 125,
        },
        resolution_status: "turn_failed".into(),
    });
    run.exit_code = Some(255);
    run.error = Some("Codex app-server token grant exhausted: 39121 >= 21767".into());
    run.set_budget_interruption_for_test(
        crate::external_agent::codex_app_server::BudgetInterruption {
            grant: 21_767,
            observed_floor: 39_121,
            thread_id: "worker-thread".into(),
            turn_id: "worker-turn".into(),
            terminal_acknowledgement: Some(
                crate::external_agent::codex_app_server::TurnTerminalStatus::Interrupted,
            ),
        },
    );
    run.publishable = false;
    run.output_last_message = Some(
        if case.ends_with("malformed") || case == JOURNAL_FAILURE_CASE {
            b"{partial".to_vec()
        } else {
            Vec::new()
        },
    );
    run.retain_app_server_parent_evidence_for_test();
    run.retain_live_budget_invocation_for_test(command);
    let restored: ExternalAgentRun =
        serde_json::from_value(serde_json::to_value(&*run).unwrap()).unwrap();
    assert!(
        restored.budget_interruption().is_none(),
        "wire evidence cannot restore host interruption authority"
    );
    assert!(!run.authenticated_app_server_usage_complete());
    if case == CHECKPOINT_FAILURE_CASE {
        super::super::checkpoint::install_checkpoint_failure(
            &command.agent_lifecycle.as_ref().unwrap().run_id,
            "child_dispatch_completed",
        );
    }
}

pub(super) fn check_interrupted_result(
    case: &str,
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    outcome: &AssignmentExecutionOutcome,
    result: Result<CollectedChildAttempt<'_>>,
    observed: &[String],
) -> Result<()> {
    assert!(result.is_err(), "interrupted candidate was accepted");
    if case.ends_with("host-outcome") {
        assert!(result
            .as_ref()
            .err()
            .unwrap()
            .chain()
            .any(|cause| cause.is::<super::worker_completion::IncompleteWorkerOutcome>()));
        let error = format!("{:#}", result.as_ref().err().unwrap());
        assert!(error.contains("budget interruption"), "{error}");
        assert!(!error.contains("parse direct worker report"), "{error}");
        assert!(!error.contains("EOF"), "{error}");
        let retained: Value = serde_json::from_slice(&fs::read(
            context
                .run_dir
                .join("evidence/incoming/worker.outcome.json"),
        )?)?;
        assert_eq!(retained["status"], "rejected_incomplete");
        assert_eq!(retained["usage_complete"], false);
        assert_eq!(retained["cause"]["kind"], "budget_interruption");
        assert_eq!(retained["cause"]["grant"], 21_767);
        assert_eq!(retained["cause"]["observed_floor"], 39_121);
        assert_eq!(retained["cause"]["terminal_acknowledgement"], "interrupted");
    }
    assert!(outcome.assignment_failed);
    assert!(outcome.usage_incomplete);
    assert_eq!(observed, ["parent", "worker"]);
    let budget = context.budget_ledger.report()?;
    assert_eq!(budget.consumed.tokens, 82_354);
    assert_eq!(budget.charges.len(), 2);
    assert_eq!(budget.charges[0].tokens, 43_233);
    assert!(budget.charges[0].usage_complete);
    assert_eq!(budget.charges[1].tokens, 39_121);
    assert!(!budget.charges[1].usage_complete);
    assert!(!budget.usage_complete);
    assert!(!budget.new_dispatch_allowed);
    assert_eq!(budget.active_reservations, 0);
    assert_eq!(budget.reserved.tokens, 0);
    assert!(outcome.gate_denials.iter().any(|denial| {
        denial.context.owner == "worker-two"
            && matches!(denial.reason, GateDenialReason::BudgetAdmission { .. })
    }));
    assert_eq!(
        context.sync_store.snapshot()?,
        vec![preflight.claim.clone()]
    );
    assert_eq!(
        fs::read_to_string(context.repo.join("src/lib.rs"))?,
        "pub fn selected() {}\n"
    );
    assert_eq!(
        fs::read_to_string(preflight.worktree.path.join("src/lib.rs"))?,
        "pub fn selected() {}\n"
    );

    let (incoming_name, capture_name) = invocation_scratch_names(1, 1, false, true);
    let source_journal = context
        .run_dir
        .join(&incoming_name)
        .join("worker-journals/worker.jsonl");
    if case == CHECKPOINT_FAILURE_CASE || case == JOURNAL_FAILURE_CASE {
        let error = format!("{:#}", result.as_ref().err().unwrap());
        if case == CHECKPOINT_FAILURE_CASE {
            assert!(
                error.contains("injected supervise checkpoint failure"),
                "{error}"
            );
            assert!(
                context
                    .run_dir
                    .join("logs/workers/worker/worker.jsonl")
                    .is_file(),
                "checkpoint failure bypassed Worker journal retention"
            );
        } else {
            assert!(
                error.contains("isolated Worker evidence retention failed: journals:"),
                "{error}"
            );
            assert!(!context
                .run_dir
                .join("logs/workers/worker/worker.jsonl")
                .is_file());
        }
        assert!(
            source_journal.is_file(),
            "failed retention deleted the source journal"
        );
        assert!(
            context.run_dir.join(&capture_name).is_dir(),
            "failed retention deleted capture scratch"
        );
        assert!(context.run_dir.join("logs/worker.jsonl").is_file());
    }
    let raw_report = Path::new("evidence/incoming/worker.json");
    let manifest_path = raw_report.with_extension("candidate.json");
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(context.run_dir.join(&manifest_path))?)?;
    assert_eq!(manifest["assignment_id"], "worker");
    assert_eq!(manifest["reservation_id"], budget.charges[1].reservation_id);
    assert_eq!(
        manifest["base_commit"],
        preflight.child_base_head.to_string()
    );
    assert_eq!(manifest["review_status"], "pending");
    assert_eq!(manifest["acceptance_authority"], false);
    let journal_path = manifest["worker_journal"].as_str().unwrap();
    let retained_journal = if case == JOURNAL_FAILURE_CASE {
        source_journal
    } else {
        context.run_dir.join(journal_path)
    };
    let entries = parse_worker_execution_journal(&fs::read(&retained_journal)?, &retained_journal)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].command, ["fixture-inspect"]);
    let patch_path = manifest["patch"]["path"].as_str().unwrap();
    let patch = fs::read(context.run_dir.join(patch_path))?;
    assert_eq!(
        manifest["patch"]["sha256"],
        crate::artifacts::state_auth::sha256_hex(&patch)
    );
    let review_dir = tempfile::tempdir()?;
    let review = git2::Repository::clone(context.repo.to_str().unwrap(), review_dir.path())?;
    if !patch.is_empty() {
        review.apply(
            &git2::Diff::from_buffer(&patch)?,
            git2::ApplyLocation::WorkDir,
            None,
        )?;
    }
    let expected = if case.ends_with("empty") {
        "pub fn selected() {}\n"
    } else {
        "// partial worker repair\n"
    };
    assert_eq!(
        fs::read_to_string(review_dir.path().join("src/lib.rs"))?,
        expected
    );
    let mut index = review.index()?;
    index.add_all(["*"], git2::IndexAddOption::DEFAULT, None)?;
    assert_eq!(manifest["candidate_tree"], index.write_tree()?.to_string());
    // Independent check on the reconstructed candidate, including the unchanged
    // seed case. A stopped Worker supplies neither this test nor its outcome.
    let review_result = std::process::Command::new("python3").args(["-B", "-c", "import pathlib, unittest\nclass Review(unittest.TestCase):\n def test_repair_complete(self):\n  self.assertIn('// completed worker repair', pathlib.Path('src/lib.rs').read_text())\nunittest.main()\n"])
        .current_dir(review_dir.path()).output()?;
    assert!(!review_result.status.success());
    assert!(String::from_utf8_lossy(&review_result.stderr).contains("FAILED (failures=1)"));
    let expected_report: &[u8] = if case.ends_with("malformed") || case == JOURNAL_FAILURE_CASE {
        b"{partial"
    } else {
        b""
    };
    assert_eq!(fs::read(context.run_dir.join(raw_report))?, expected_report);
    Ok(())
}

#[test]
fn writable_launch_binds_only_the_isolated_worker_cycle_sibling() {
    use super::bound_parent_turn::isolated_worker_worktree_id;
    use crate::external_agent::managed_worktree_binds_assignment;
    // The writable launch checks accept exactly this Worker's cycle sibling (#1050).
    for attempt in [1, 3] {
        let sibling = isolated_worker_worktree_id("worker", attempt);
        assert!(managed_worktree_binds_assignment(
            &sibling, "worker", attempt
        ));
    }
    assert!(managed_worktree_binds_assignment("worker", "worker", 3));
    assert!(!managed_worktree_binds_assignment(
        "worker.attempt-3",
        "worker",
        5
    ));
    assert!(!managed_worktree_binds_assignment(
        "worker-two.attempt-3",
        "worker",
        3
    ));
    assert!(!managed_worktree_binds_assignment(
        "worker.attempt-1",
        "worker",
        1
    ));
}

#[test]
fn later_managed_parent_cycle_uses_fresh_isolated_worker_identity() -> Result<()> {
    use super::bound_parent_turn::isolated_worker_worktree_id;
    use super::isolated_worker_evidence::isolated_worker_journal_root;
    assert_eq!(isolated_worker_worktree_id("worker", 1), "worker");
    assert_eq!(isolated_worker_worktree_id("worker", 3), "worker.attempt-3");
    assert_eq!(isolated_worker_journal_root("worker", 1), None);
    assert_eq!(
        isolated_worker_journal_root("worker", 3),
        Some(std::path::PathBuf::from("logs/workers/worker/attempt-3"))
    );
    let temp = tempfile::tempdir()?;
    let repo = temp.path().join("repo");
    crate::worktree::WorktreeManager::init_repository(&repo, "main")?;
    fs::write(repo.join("lib.rs"), "pub fn base() {}\n")?;
    let git = crate::git_repository::open(&repo)?;
    let mut index = git.index()?;
    index.add_path(std::path::Path::new("lib.rs"))?;
    index.write()?;
    let tree = git.find_tree(index.write_tree()?)?;
    let signature = git2::Signature::now("test", "test@example.invalid")?;
    git.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])?;
    let manager = crate::worktree::WorktreeManager::new(&repo);
    let create = |agent_id: String| {
        manager.create_for_test(crate::worktree::WorktreeCreateOptions {
            agent_id,
            branch: None,
            base: None,
            worktree_root: Some(temp.path().join("worktrees")),
        })
    };
    // Cycle 1 leaves its Worker worktree with a retained candidate.
    let first = create(isolated_worker_worktree_id("worker", 1))?;
    fs::write(first.path.join("lib.rs"), "pub fn first_cycle() {}\n")?;
    assert!(
        create(isolated_worker_worktree_id("worker", 1)).is_err(),
        "the identity of the first cycle cannot be created again"
    );
    let second = create(isolated_worker_worktree_id("worker", 3))?;
    assert_ne!(first.path, second.path);
    assert_ne!(first.branch, second.branch);
    assert_eq!(
        fs::read_to_string(first.path.join("lib.rs"))?,
        "pub fn first_cycle() {}\n"
    );
    assert_eq!(
        fs::read_to_string(second.path.join("lib.rs"))?,
        "pub fn base() {}\n"
    );
    let lease = manager.acquire_write_execution_lease("worker.attempt-3")?;
    assert_eq!(lease.record().name, "worker.attempt-3");
    Ok(())
}

#[test]
fn interrupted_isolated_worker_uses_host_outcome_before_empty_report() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-interrupted-host-outcome")
}

#[test]
fn clean_partitioned_budget_stop_finishes_current_batch_and_skips_later_worker() -> Result<()> {
    super::nested_driver_tests::driver_fixture(CLEAN_BUDGET_STOP_CASE)
}

#[test]
fn interrupted_worker_without_report_retains_unchanged_candidate_and_journals() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-interrupted-empty")
}

#[test]
fn interrupted_worker_partial_candidate_can_be_independently_reviewed_and_rejected() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-interrupted-partial")
}

#[test]
fn interrupted_worker_malformed_report_cannot_hide_candidate_or_journals() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-interrupted-malformed")
}

#[test]
fn interrupted_worker_checkpoint_failure_retains_candidate_journal_report_and_source() -> Result<()>
{
    super::nested_driver_tests::driver_fixture(CHECKPOINT_FAILURE_CASE)
}

#[test]
fn interrupted_worker_journal_retention_failure_preserves_source_and_other_evidence() -> Result<()>
{
    super::nested_driver_tests::driver_fixture(JOURNAL_FAILURE_CASE)
}
