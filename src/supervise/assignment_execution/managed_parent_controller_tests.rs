use super::*;
use crate::messaging::transport::{
    AssignmentMessagingLaunch, ENV_MESSAGE_ENDPOINT, ENV_MESSAGE_TOKEN,
};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;

pub(super) const WEEKLY_RELEASE_CASE: &str = "managed-cycle-isolated-weekly-claim";
pub(super) const STALE_COORDINATOR_RESERVE_CASE: &str = "managed-cycle-isolated-stale-coordinator";

#[derive(Clone, Copy, PartialEq, Eq)]
enum WeeklyContinuationFixture {
    Chained,
    StalePreparation,
    StaleCoordinator,
    LaunchBinding,
    TransportRefused,
    AdmissionRefused,
    ClaimInFlight,
    Returned,
    ReturnedWithDrift,
    ReturnedCompleted,
}

impl WeeklyContinuationFixture {
    fn for_case(case: &str) -> Option<Self> {
        match case {
            "managed-cycle-isolated-weekly-chained" => Some(Self::Chained),
            "managed-cycle-isolated-weekly-stale-preparation" => Some(Self::StalePreparation),
            STALE_COORDINATOR_RESERVE_CASE => Some(Self::StaleCoordinator),
            "managed-cycle-isolated-weekly-launch-binding" => Some(Self::LaunchBinding),
            "managed-cycle-isolated-weekly-transport" => Some(Self::TransportRefused),
            "managed-cycle-isolated-weekly-admission" => Some(Self::AdmissionRefused),
            WEEKLY_RELEASE_CASE => Some(Self::ClaimInFlight),
            "managed-cycle-isolated-weekly-returned" => Some(Self::Returned),
            "managed-cycle-isolated-weekly-returned-with-drift" => Some(Self::ReturnedWithDrift),
            "managed-cycle-isolated-weekly-completed" => Some(Self::ReturnedCompleted),
            _ => None,
        }
    }
}

pub(super) fn observe_weekly_preparation_fixture(ledger: &RunBudgetLedger) -> Result<()> {
    use crate::account_admission::WeeklyAllowanceExhausted;

    let fixture = WEEKLY_CONTINUATION_FIXTURE.get();
    if fixture == Some(WeeklyContinuationFixture::StaleCoordinator) {
        let now = crate::budget_ledger::unix_now()?;
        assert_eq!(
            ledger.shared_account.weekly_admission_error("codex", now),
            None
        );
        // Age the coordinator snapshot for the next reserve only, after both Workers return.
        crate::peer_quota::authority::set_next_reserve_time_for_test(now + 3_600);
        return Ok(());
    }
    if !matches!(
        fixture,
        Some(
            WeeklyContinuationFixture::Chained
                | WeeklyContinuationFixture::StalePreparation
                | WeeklyContinuationFixture::LaunchBinding
        )
    ) {
        return Ok(());
    }
    let now = crate::budget_ledger::unix_now()?;
    let observed = WeeklyAllowanceExhausted {
        observed_at_secs: if fixture == Some(WeeklyContinuationFixture::StalePreparation) {
            now - account_quota::WEEKLY_NOTICE_MAX_AGE_SECS - 1
        } else {
            now
        },
        reset_at_secs: Some(now + 3_600),
    };
    if fixture != Some(WeeklyContinuationFixture::StalePreparation) {
        ledger
            .shared_account
            .record_weekly_exhaustion("cursor", observed, now);
    }
    let _finding = account_quota::observe_weekly_exhaustion(
        ledger,
        AgentRole::ChildOrchestrator,
        SupervisorRuntime::Codex,
        Some(observed),
    );
    Ok(())
}

thread_local! {
    static WEEKLY_CONTINUATION_FIXTURE: std::cell::Cell<Option<WeeklyContinuationFixture>> =
        const { std::cell::Cell::new(None) };
}

// Set up the refusal after preparation so the controller runs the real entry gates.
pub(super) fn configure_weekly_pre_entry_fixture(
    ledger: &RunBudgetLedger,
    prepared: &mut PreparedChildAttempt<'_>,
) {
    match WEEKLY_CONTINUATION_FIXTURE.get() {
        Some(WeeklyContinuationFixture::TransportRefused) => {
            prepared.weekly_continuation_fallback = true;
            prepared.command.model = None;
        }
        Some(WeeklyContinuationFixture::AdmissionRefused) => {
            prepared.weekly_continuation_fallback = true;
            prepared.command.assignment_process_launch_attempt = None;
        }
        Some(WeeklyContinuationFixture::ClaimInFlight) => {
            assert!(!prepared.weekly_continuation_fallback);
            assert_eq!(prepared.launch_runtime, SupervisorRuntime::Codex);
            let shared_account = ledger.shared_account.clone();
            crate::peer_quota::authority::set_claim_hook_for_test(move || {
                // Keep the coordinator claim open until a sibling records exhaustion.
                std::thread::spawn(move || {
                    let now = crate::budget_ledger::unix_now().unwrap();
                    shared_account.record_weekly_exhaustion(
                        "fake",
                        crate::account_admission::WeeklyAllowanceExhausted {
                            observed_at_secs: now,
                            reset_at_secs: None,
                        },
                        now,
                    );
                })
                .join()
                .unwrap();
            });
        }
        _ => {}
    }
}

// Inject at the trusted observation boundary. The ordinary injected runner
// still supplies the returned process and settlement evidence.
pub(super) fn weekly_return_fixture() -> bool {
    matches!(
        WEEKLY_CONTINUATION_FIXTURE.get(),
        Some(
            WeeklyContinuationFixture::Returned
                | WeeklyContinuationFixture::ReturnedWithDrift
                | WeeklyContinuationFixture::ReturnedCompleted
        )
    )
}

pub(super) fn submit_worker_request(
    launch: &AssignmentMessagingLaunch,
    run: &str,
    request: &str,
    worker: &str,
    read_response: bool,
) -> Result<()> {
    let env: BTreeMap<_, _> = launch.environment_for(run, "parent")?.into_iter().collect();
    let mut stream = TcpStream::connect(&env[ENV_MESSAGE_ENDPOINT])?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    if read_response {
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    }
    writeln!(
        stream,
        "{}",
        json!({"bearer":env[ENV_MESSAGE_TOKEN], "request":{
            "operation":"submit_worker_request", "request_id":request, "worker_id":worker
        }})
    )?;
    stream.flush()?;
    if read_response {
        let mut response = String::new();
        BufReader::new(stream).read_line(&mut response)?;
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&response)?["ok"],
            true
        );
    }
    Ok(())
}

fn held_resources(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
) -> Result<()> {
    assert!(preflight.worktree_write_lease.is_some());
    assert_eq!(
        context.sync_store.snapshot()?,
        vec![preflight.claim.clone()]
    );
    Ok(())
}

pub(super) fn exercise(
    case: &str,
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    outcome: &mut AssignmentExecutionOutcome,
    prepared: Box<PreparedChildAttempt<'_>>,
    calls: &Mutex<Vec<String>>,
    overlapping_workers: &super::nested_driver_tests::WorkerRendezvous,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    if case.starts_with("managed-cycle-process-") {
        return super::managed_parent_process_tests::exercise(
            case, context, preflight, outcome, prepared, calls,
        );
    }
    if case.starts_with("managed-cycle-retained-") {
        return exercise_retained_failure(case, context, preflight, outcome, prepared, calls);
    }
    let schemas = &context.dirs.schemas;
    if case == "managed-cycle-initial-import-error" {
        let report = context
            .run_dir
            .join(&prepared.attempt_artifacts.raw_report_relative);
        if report.exists() {
            bail!(
                "initial evidence report path already exists; refusing to replace it: {}",
                report.display()
            );
        }
        if let Some(parent) = report.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir(&report)
            .context("plant a directory where the initial evidence file must be imported")?;
    }
    let original_weekly_fixture =
        WEEKLY_CONTINUATION_FIXTURE.replace(WeeklyContinuationFixture::for_case(case));
    let result = super::managed_parent_controller::dispatch_and_collect_managed_parent_attempt(
        context,
        outcome,
        preflight,
        context.options.run_id.as_str(),
        1,
        prepared,
        &context.budget_policy,
        1,
        &schemas.join("orchestrator-review-report.schema.json"),
        &schemas.join("worker-report.schema.json"),
        &schemas.join("auditor-report.schema.json"),
    );
    WEEKLY_CONTINUATION_FIXTURE.set(original_weekly_fixture);
    overlapping_workers.check()?;
    let observed = calls.lock().unwrap().clone();
    if case.starts_with("managed-cycle-isolated-") {
        return exercise_isolated_result(case, context, preflight, outcome, result, &observed);
    }
    match case {
        "managed-cycle-happy" | "managed-cycle-lost-reply" => {
            let collected = result?;
            assert!(
                !report_failed(&collected.attempt_report),
                "managed parent collection failed: {:?}",
                collected.attempt_report
            );
            assert!(
                collected.report_shape_problems.is_empty(),
                "managed parent report shape problems: {:?}",
                collected.report_shape_problems
            );
            assert!(collected.attempt_containment_verified);
            if case == "managed-cycle-isolated-raw-false" {
                assert!(
                    collected
                        .attempt_report
                        .worker_reports
                        .iter()
                        .all(|worker| {
                            !worker.accepted
                                && !worker.rejected
                                && worker.status == ReviewStatus::Succeeded
                        }),
                    "the captured Worker acceptance bits must remain unchanged"
                );
            }
            assert_eq!(collected._worker_journal_evidence.len(), 2);
            assert!(collected._worker_journal_evidence.contains_key("worker"));
            assert!(collected
                ._worker_journal_evidence
                .contains_key("worker-two"));
            assert_eq!(observed, ["parent", "worker", "worker-two", "parent"]);
            assert!(!outcome.usage_incomplete);
            assert!(outcome
                .usage_samples
                .iter()
                .any(|sample| sample.role == AgentRole::ChildOrchestrator));
            assert!(outcome
                .usage_samples
                .iter()
                .any(|sample| sample.role == AgentRole::Worker));
            let edited = fs::read_to_string(preflight.worktree.path.join("src/lib.rs"))?;
            assert!(
                edited.contains("written by worker-two"),
                "final worktree candidate lost the worker edit: {edited}"
            );
        }
        "managed-cycle-foreign-yield" => {
            assert!(result.is_err(), "foreign yield was accepted");
            assert_eq!(observed, ["parent"]);
        }
        "managed-cycle-cancel-after-first" => {
            assert!(result.is_err(), "cancelled cycle was accepted");
            assert_eq!(observed, ["parent", "worker"]);
        }
        "managed-cycle-worker-preflight-failure" => {
            let error = result.err().context("preflight refusal was accepted")?;
            assert!(error
                .to_string()
                .contains("nested worker process did not complete successfully"));
            assert_eq!(observed, ["parent", "worker"]);
            assert!(outcome.assignment_failed);
            assert_eq!(context.budget_ledger.report()?.active_reservations, 0);
            assert_eq!(
                fs::read_to_string(context.repo.join("src/lib.rs"))?,
                "pub fn selected() {}\n"
            );
        }
        "managed-cycle-initial-import-error" => {
            let error = match result {
                Err(error) => error,
                Ok(_) => bail!("initial evidence import failure was accepted"),
            };
            let text = format!("{error:#}");
            assert!(
                text.to_ascii_lowercase().contains("import"),
                "missing import failure diagnostic: {text}"
            );
            assert_eq!(observed, ["parent", "worker", "worker-two", "parent"]);
            let edited = fs::read_to_string(preflight.worktree.path.join("src/lib.rs"))?;
            assert!(edited.contains("written by worker-two"));
            assert_eq!(
                current_head_oid(&preflight.worktree.path)?,
                preflight.child_base_head
            );
            assert_eq!(
                fs::read_to_string(context.repo.join("src/lib.rs"))?,
                "pub fn selected() {}\n"
            );
        }
        "managed-cycle-final-forgery" => {
            assert!(result.is_err(), "forged final report was accepted");
            assert_eq!(observed, ["parent", "worker", "worker-two", "parent"]);
            let edited = fs::read_to_string(preflight.worktree.path.join("src/lib.rs"))?;
            assert!(edited.contains("written by worker-two"));
            assert_eq!(
                fs::read_to_string(context.repo.join("src/lib.rs"))?,
                "pub fn selected() {}\n"
            );
        }
        "managed-cycle-final-unknown-containment" | "managed-cycle-final-panic" => {
            assert!(result.is_err());
            assert!(outcome.nested_quiescence_unknown);
            assert!(outcome.external_containment_failed);
            assert!(context.cancellation.is_cancelled());
            assert!(outcome.usage_incomplete);
            let budget = context.budget_ledger.report()?;
            assert_eq!(budget.active_reservations, 0);
            if case == "managed-cycle-final-panic" {
                assert!(!budget.usage_complete);
                assert_eq!(budget.consumed.tokens, 44);
                assert_eq!(budget.charges.len(), 4);
            }
            assert_eq!(observed, ["parent", "worker", "worker-two", "parent"]);
        }
        other => bail!("unknown managed cycle case {other}"),
    }
    held_resources(context, preflight)?;
    Ok(())
}

fn exercise_isolated_result(
    case: &str,
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    outcome: &AssignmentExecutionOutcome,
    result: Result<CollectedChildAttempt<'_>>,
    observed: &[String],
) -> Result<()> {
    if case.starts_with("managed-cycle-isolated-capacity-") {
        return exercise_isolated_capacity_result(
            case, context, preflight, outcome, result, observed,
        );
    }
    if case.starts_with("managed-cycle-isolated-interrupted-") {
        return super::isolated_worker_evidence_tests::check_interrupted_result(
            case, context, preflight, outcome, result, observed,
        );
    }
    if case == super::isolated_worker_evidence_tests::CLEAN_BUDGET_STOP_CASE {
        let error = result
            .err()
            .expect("parent must reject the incomplete Worker");
        assert!(
            error
                .chain()
                .any(|cause| cause.is::<super::worker_completion::IncompleteWorkerOutcome>()),
            "{error:#}"
        );
        let batch_error = error
            .chain()
            .find_map(|cause| {
                let message = cause.to_string();
                message
                    .starts_with("isolated Worker set failed;")
                    .then_some(message)
            })
            .context("missing isolated Worker batch rejection")?;
        assert!(
            batch_error.ends_with("terminal_acknowledgement=Some(Completed)"),
            "only the Worker at its grant should be rejected: {error:#}"
        );
        assert!(outcome.assignment_failed);
        assert_eq!(observed.first().map(String::as_str), Some("parent"));
        let mut workers = observed[1..].to_vec();
        workers.sort_unstable();
        assert_eq!(workers, ["worker", "worker-two"]);
        let budget = context.budget_ledger.report()?;
        assert_eq!(budget.charges.len(), 3);
        assert!(budget.usage_complete, "{budget:?}");
        assert!(budget.new_dispatch_allowed);
        assert!(!context.budget_ledger.dispatch_stopped());
        assert_eq!(budget.active_reservations, 0);
        let rejection: Value = serde_json::from_slice(&fs::read(
            context
                .run_dir
                .join("evidence/incoming/worker.outcome.json"),
        )?)?;
        assert_eq!(rejection["status"], "rejected_incomplete");
        assert_eq!(rejection["usage_complete"], true);
        assert_eq!(rejection["cause"]["terminal_acknowledgement"], "completed");
        return Ok(());
    }
    if case == "managed-cycle-isolated-worker-malformed" {
        let error = result
            .as_ref()
            .err()
            .expect("malformed completed report must fail");
        assert!(
            format!("{error:#}").contains("failed to parse direct worker report"),
            "{error:#}"
        );
        assert!(!error
            .chain()
            .any(|cause| cause.is::<super::worker_completion::IncompleteWorkerOutcome>()));
    }
    if case == "managed-cycle-isolated-final-acceptance-forgery" {
        let error = result
            .as_ref()
            .err()
            .expect("parent acceptance forgery must fail");
        assert!(
            format!("{error:#}").contains("must omit worker_reports"),
            "{error:#}"
        );
    }
    assert_eq!(observed.first().map(String::as_str), Some("parent"));
    if case == "managed-cycle-isolated-unstarted" {
        assert!(result.is_err());
        assert_eq!(observed, ["parent"]);
        let budget = context.budget_ledger.report()?;
        assert_eq!(budget.active_reservations, 0);
        assert!(!budget
            .roles
            .iter()
            .any(|role| role.role == AgentRole::Worker && role.consumed.tokens != 0));
        assert!(
            preflight.issue_nested_turn(1).is_err(),
            "unstarted grant replay was accepted"
        );
        held_resources(context, preflight)?;
        return Ok(());
    }
    let worker_calls = observed
        .iter()
        .filter(|id| id.as_str() != "parent")
        .cloned()
        .collect::<BTreeSet<_>>();
    assert_eq!(
        worker_calls,
        BTreeSet::from(["worker".into(), "worker-two".into()]),
        "isolated worker call set mismatch; controller error: {:#?}; error_finding_messages: {:?}",
        result.as_ref().err(),
        outcome
            .findings
            .iter()
            .rev()
            .filter(|finding| matches!(finding.severity, FindingSeverity::Error))
            .take(4)
            .map(|finding| finding.message.chars().take(512).collect::<String>())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        observed.iter().filter(|id| id.as_str() == "worker").count(),
        1
    );
    assert_eq!(
        observed
            .iter()
            .filter(|id| id.as_str() == "worker-two")
            .count(),
        1
    );
    let budget = context.budget_ledger.report()?;
    assert_eq!(
        budget.active_reservations, 0,
        "started dispatch reservation remained live"
    );
    assert_eq!(budget.reserved.tokens, 0);
    let worker_budget = budget
        .roles
        .iter()
        .find(|role| role.role == AgentRole::Worker)
        .context("actual Worker settlement")?;
    assert_eq!(
        worker_budget.consumed.tokens, 28,
        "both returned Worker usages must settle exactly once"
    );
    let worker_charges = budget
        .charges
        .iter()
        .filter(|charge| charge.role == AgentRole::Worker)
        .collect::<Vec<_>>();
    assert_eq!(worker_charges.len(), 2);
    assert!(worker_charges.iter().all(|charge| charge.tokens == 14));
    assert_ne!(
        worker_charges[0].reservation_id,
        worker_charges[1].reservation_id
    );
    assert_eq!(worker_budget.active_reservations, 0);
    if case.ends_with("final-panic") {
        assert!(
            outcome.usage_incomplete,
            "failed entered parent was reported with complete usage"
        );
        assert!(
            !budget.usage_complete,
            "missing usage disappeared from the run ledger"
        );
    }
    assert_eq!(
        fs::read_to_string(context.repo.join("src/lib.rs"))?,
        "pub fn selected() {}\n"
    );
    assert_eq!(
        fs::read_to_string(context.repo.join("src/other.rs"))?,
        "pub fn other() {}\n"
    );
    assert_eq!(
        current_head_oid(context.repo)?,
        preflight.child_base_head,
        "primary HEAD changed"
    );
    assert!(
        preflight.issue_nested_turn(1).is_err(),
        "spent frozen turn was replayed"
    );
    if let Some(fixture) = WeeklyContinuationFixture::for_case(case).filter(|fixture| {
        !matches!(
            fixture,
            WeeklyContinuationFixture::ReturnedCompleted
                | WeeklyContinuationFixture::StaleCoordinator
        )
    }) {
        return assert_weekly_continuation_checkpoint(
            fixture, context, preflight, outcome, result, observed,
        );
    }
    if matches!(
        case,
        "managed-cycle-isolated-happy"
            | "managed-cycle-isolated-raw-false"
            | "managed-cycle-isolated-weekly-completed"
    ) {
        let collected = result?;
        assert!(!report_failed(&collected.attempt_report));
        assert!(collected.report_shape_problems.is_empty());
        assert!(collected.attempt_containment_verified);
        if case == "managed-cycle-isolated-raw-false" {
            assert!(
                collected
                    .attempt_report
                    .worker_reports
                    .iter()
                    .all(|worker| {
                        !worker.accepted
                            && !worker.rejected
                            && worker.status == ReviewStatus::Succeeded
                    }),
                "the captured Worker acceptance bits must remain unchanged"
            );
        }
        assert_eq!(observed.len(), 4);
        assert_eq!(observed.last().map(String::as_str), Some("parent"));
        assert_eq!(collected._worker_journal_evidence.len(), 2);
        assert_ne!(
            crate::external_agent::bind_existing_managed_child_git_boundary(
                &preflight.worktree.path,
            )?
            .revalidate()?,
            preflight.child_base_head,
            "accepted isolated parent candidate was not committed"
        );
        for (path, worker) in [("src/lib.rs", "worker"), ("src/other.rs", "worker-two")] {
            assert_eq!(
                fs::read_to_string(preflight.worktree.path.join(path))?,
                format!("// written by {worker}\n")
            );
        }
        held_resources(context, preflight)?;
    } else {
        assert!(result.is_err(), "isolated refusal case accepted: {case}");
        if case == STALE_COORDINATOR_RESERVE_CASE {
            let error = result
                .as_ref()
                .err()
                .context("coordinator reserve succeeded")?;
            assert_eq!(
                error.downcast_ref::<crate::peer_quota::PeerQuotaError>(),
                Some(&crate::peer_quota::PeerQuotaError::LedgerStale)
            );
            assert!(outcome.assignment_failed);
            assert!(outcome.candidate_inspection.is_none());
            assert!(outcome.release_errors.is_empty());
            assert_eq!(outcome.released_claims.len(), 2);
        }
        if case == "managed-cycle-isolated-final-ineligible-parent" {
            assert!(format!("{:#}", result.err().unwrap())
                .contains("isolated parent failed ordinary materialization eligibility"));
        }
        let unknown_final = case.ends_with("final-unknown-containment")
            || case.ends_with("final-panic")
            || case.ends_with("final-ineligible-parent");
        assert_eq!(
            fs::read_to_string(preflight.worktree.path.join("src/lib.rs"))?,
            if unknown_final {
                "// written by worker\n"
            } else {
                "pub fn selected() {}\n"
            }
        );
        assert_eq!(
            fs::read_to_string(preflight.worktree.path.join("src/other.rs"))?,
            if unknown_final {
                "// written by worker-two\n"
            } else {
                "pub fn other() {}\n"
            }
        );
        assert_eq!(
            current_head_oid(&preflight.worktree.path)?,
            preflight.child_base_head
        );
        if case.ends_with("unknown-containment")
            || case.ends_with("final-panic")
            || case.ends_with("final-ineligible-parent")
        {
            assert!(outcome.external_containment_failed);
            let claims = context.sync_store.snapshot()?;
            assert!(claims.contains(&preflight.claim));
            assert!(
                claims.iter().any(|claim| claim.agent_id == "worker"),
                "unknown child was released"
            );
            if case == "managed-cycle-isolated-unknown-containment" {
                assert_eq!(
                    claims
                        .iter()
                        .map(|claim| claim.agent_id.as_str())
                        .collect::<BTreeSet<_>>(),
                    BTreeSet::from(["parent", "worker"]),
                    "only the parent and the exact unknown child must remain quarantined"
                );
            }
            assert!(
                context.sync_store.release(preflight.claim.token).is_err(),
                "quarantined descendant allowed parent release"
            );
        } else {
            held_resources(context, preflight)?;
        }
        if case.contains("-final-") {
            assert_eq!(observed.len(), 4);
        } else {
            assert_eq!(
                observed.len(),
                3,
                "continuation ran after worker failure/cancellation"
            );
        }
    }
    Ok(())
}

fn assert_weekly_continuation_checkpoint(
    fixture: WeeklyContinuationFixture,
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    outcome: &AssignmentExecutionOutcome,
    result: Result<CollectedChildAttempt<'_>>,
    observed: &[String],
) -> Result<()> {
    let error = result
        .err()
        .context("exhausted continuation was accepted")?;
    assert!(
        error.downcast_ref::<WeeklyContinuationBlocked>().is_some(),
        "{error:#}"
    );
    let (parent_calls, error_fragment) = match fixture {
        WeeklyContinuationFixture::Chained => {
            assert!(
                outcome.selection_decisions.is_empty(),
                "C was authorized using A's policy"
            );
            let replay = |source| {
                context.budget_policy.clone().reselect_with_weekly_source(
                    context.options.runtime,
                    context.runtime_model_catalog,
                    SelectorReselectionRequest {
                        roles: &[AgentRole::ChildOrchestrator],
                        assignment_id: Some(&preflight.assignment.id),
                        attempt: 2,
                        primary_cause: SupervisorSelectionEventCause::Retry,
                        retry_count: 0,
                        budget_signal: crate::selection::BudgetSignal::Continue,
                        environment_rejections: &[],
                    },
                    Some(source),
                )
            };
            assert!(
                replay(SupervisorRuntime::Codex).is_err(),
                "B forbids fallback"
            );
            let events = replay(SupervisorRuntime::Cursor)?;
            let decision = &events[0].provenance;
            assert_eq!(
                decision
                    .choice
                    .as_ref()
                    .context("A authorizes C")?
                    .candidate
                    .runtime,
                "grok"
            );
            let mut input = decision.normalized_input.clone();
            context
                .budget_ledger
                .shared_account
                .constrain_weekly_selection(&mut input, "codex", crate::budget_ledger::unix_now()?);
            assert!(input.pools.iter().all(|pool| !pool.admission_open));
            (1, "weekly allowance exhaustion stopped")
        }
        WeeklyContinuationFixture::StalePreparation => {
            assert_eq!(
                error.downcast_ref::<crate::peer_quota::PeerQuotaError>(),
                Some(&crate::peer_quota::PeerQuotaError::LedgerStale)
            );
            (1, "account usage snapshot stale")
        }
        WeeklyContinuationFixture::LaunchBinding => {
            let decision = &outcome.selection_decisions[0].provenance;
            assert_eq!(
                decision
                    .choice
                    .as_ref()
                    .context("B authorizes C")?
                    .candidate
                    .runtime,
                "grok"
            );
            assert_eq!(
                decision
                    .normalized_input
                    .quota_source
                    .as_ref()
                    .context("fallback allowance")?
                    .runtime
                    .as_str(),
                "codex"
            );
            (1, "Grok executable")
        }
        WeeklyContinuationFixture::TransportRefused => (1, "no verified managed control transport"),
        WeeklyContinuationFixture::AdmissionRefused => (
            1,
            "does not bind the current run, parent, subject and attempt",
        ),
        WeeklyContinuationFixture::ClaimInFlight => {
            assert_eq!(
                error.downcast_ref::<crate::peer_quota::PeerQuotaError>(),
                Some(&crate::peer_quota::PeerQuotaError::QuotaExhausted)
            );
            (
                1,
                "weekly allowance fence closed before provider invocation",
            )
        }
        WeeklyContinuationFixture::Returned | WeeklyContinuationFixture::ReturnedWithDrift => {
            (2, "weekly allowance exhaustion stopped")
        }
        WeeklyContinuationFixture::ReturnedCompleted
        | WeeklyContinuationFixture::StaleCoordinator => {
            bail!("expected a stopped continuation fixture")
        }
    };
    assert!(format!("{error:#}").contains(error_fragment), "{error:#}");
    assert_eq!(
        observed.iter().filter(|id| id.as_str() == "parent").count(),
        parent_calls
    );
    assert!(outcome.assignment_failed);
    let (incoming, capture) = invocation_scratch_names(context.index, 2, false, true);
    assert!(!context.run_dir.join(incoming).exists());
    assert!(!context.run_dir.join(capture).exists());
    assert_eq!(
        current_head_oid(&preflight.worktree.path)?,
        preflight.child_base_head
    );
    assert_eq!(
        fs::read(preflight.worktree.path.join("src/other.rs"))?.as_slice(),
        b"// written by worker-two\n"
    );
    if fixture == WeeklyContinuationFixture::ReturnedWithDrift {
        assert!(outcome.authority_requires_quarantine());
        assert!(outcome.candidate_inspection.is_none());
        assert!(outcome.released_claims.is_empty());
        assert_eq!(context.sync_store.snapshot()?.len(), 3);
        assert!(outcome
            .release_errors
            .iter()
            .any(|error| error.contains("bound parent candidate snapshot changed")));
    } else {
        assert!(!outcome.authority_requires_quarantine());
        assert!(outcome.release_errors.is_empty());
        held_resources(context, preflight)?;
        assert_eq!(outcome.released_claims.len(), 2);
        let receipt = outcome
            .candidate_inspection
            .as_ref()
            .context("missing Worker checkpoint receipt")?;
        assert_eq!(
            receipt.changed_paths,
            [PathBuf::from("src/lib.rs"), PathBuf::from("src/other.rs")]
        );
        assert_eq!(
            receipt.binding,
            inspect_assignment_candidate(context, preflight)?.binding
        );
        assert_eq!(
            fs::read(preflight.worktree.path.join("src/lib.rs"))?.as_slice(),
            b"// written by worker\n"
        );
    }
    Ok(())
}

#[test]
fn managed_cycle_chained_weekly_fallback_uses_the_interrupted_allowance() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-weekly-chained")
}

#[test]
fn managed_cycle_weekly_preparation_refusals_keep_verified_worker_candidate() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-weekly-stale-preparation")?;
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-weekly-launch-binding")
}

#[test]
fn managed_cycle_stale_coordinator_reserve_discards_worker_candidate() -> Result<()> {
    super::nested_driver_tests::driver_fixture(STALE_COORDINATOR_RESERVE_CASE)
}

#[test]
fn managed_cycle_weekly_fallback_keeps_workers_when_pre_entry_gates_refuse() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-weekly-transport")?;
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-weekly-admission")
}

#[test]
fn managed_cycle_weekly_claim_refusal_keeps_original_route_checkpoint() -> Result<()> {
    super::nested_driver_tests::driver_fixture(WEEKLY_RELEASE_CASE)
}

#[test]
fn managed_cycle_weekly_return_keeps_workers_only_when_the_candidate_stays_verified() -> Result<()>
{
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-weekly-returned")?;
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-weekly-returned-with-drift")
}

#[test]
fn managed_cycle_completed_parent_still_finishes_when_it_reports_weekly_exhaustion() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-weekly-completed")
}

fn exercise_isolated_capacity_result(
    case: &str,
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    outcome: &AssignmentExecutionOutcome,
    result: Result<CollectedChildAttempt<'_>>,
    observed: &[String],
) -> Result<()> {
    let retry = case.ends_with("retry");
    let attempts = if case.ends_with("changed") { 1 } else { 2 };
    assert_eq!(
        observed.iter().filter(|id| id.as_str() == "worker").count(),
        attempts
    );
    let budget = context.budget_ledger.report()?;
    assert_eq!(budget.active_reservations, 0);
    let worker_charges = budget
        .charges
        .iter()
        .filter(|charge| charge.role == AgentRole::Worker)
        .collect::<Vec<_>>();
    assert_eq!(worker_charges.len(), attempts + usize::from(retry));
    assert!(worker_charges.iter().all(|charge| charge.tokens == 14));
    let identities = worker_charges
        .iter()
        .map(|charge| charge.reservation_id)
        .collect::<BTreeSet<_>>();
    assert_eq!(identities.len(), worker_charges.len());
    assert!(context.run_dir.join("logs/worker.summary.json").is_file());
    if attempts == 2 {
        assert!(context
            .run_dir
            .join("logs/capacity-retry-1/worker.summary.json")
            .is_file());
    }
    if retry {
        let collected = result?;
        assert!(!report_failed(&collected.attempt_report));
        assert_eq!(
            observed,
            ["parent", "worker", "worker", "worker-two", "parent"]
        );
        assert_eq!(collected._worker_journal_evidence.len(), 2);
        assert!(context
            .run_dir
            .join("evidence/incoming/capacity-retry-1/worker.json")
            .is_file());
        assert!(context
            .dirs
            .assignments
            .join("capacity-retry-1/worker.prompt.md")
            .is_file());
        assert!(context
            .run_dir
            .join("logs/workers/worker/attempt-1/capacity-retry-1/worker.jsonl")
            .is_file());
    } else {
        assert!(result.is_err());
        assert_eq!(observed.len(), attempts + 1);
        assert!(outcome.assignment_failed);
    }
    let rejected = outcome
        .command_records
        .iter()
        .find(|record| record.exit_code == Some(2))
        .context("isolated Worker capacity rejection was not retained")?;
    assert_eq!(rejected.capacity_retry_recovered.is_some(), retry);
    assert_eq!(rejected.status, ReviewStatus::Failed);
    assert!(!rejected.environment_failures.is_empty());
    let mut report = crate::supervise::tests::artifact_test_final_report(&context.options.run_id);
    report.commands_run = outcome.command_records.clone();
    report.environment_failures = aggregate_environment_failures(&report.commands_run, &[]);
    report.success = !outcome.assignment_failed && report.environment_failures.is_empty();
    enforce_supervisor_final_environment_failure_outcome(&mut report);
    let finalized: SupervisorFinalReport = serde_json::from_slice(&encode_final_report(&report)?)?;
    assert_eq!(finalized.success, retry);
    assert_eq!(
        finalized.status,
        if retry {
            ReviewStatus::Succeeded
        } else {
            ReviewStatus::Failed
        }
    );
    assert_eq!(finalized.environment_failures.is_empty(), retry);
    held_resources(context, preflight)
}

#[test]
fn isolated_worker_capacity_outcome_merge_retains_retry_selection_in_final_report() -> Result<()> {
    let plan: SupervisorPlan = serde_json::from_value(json!({
        "task": "isolated retry selection fixture"
    }))?;
    let provenance = crate::selection::select(&crate::selection::selection_test_base_input())?;
    let initial = SupervisorSelectionEvent {
        assignment_id: Some("parent".into()),
        attempt: 1,
        role: AgentRole::ChildOrchestrator,
        primary_cause: SupervisorSelectionEventCause::Initial,
        provenance: provenance.clone(),
    };
    let retry = SupervisorSelectionEvent {
        assignment_id: Some("worker".into()),
        attempt: 1,
        role: AgentRole::Worker,
        primary_cause: SupervisorSelectionEventCause::Retry,
        provenance,
    };
    for failed in [false, true] {
        let mut outcome = AssignmentExecutionOutcome {
            selection_decisions: vec![initial.clone()],
            ..Default::default()
        };
        let child = AssignmentExecutionOutcome {
            selection_decisions: vec![retry.clone()],
            assignment_failed: failed,
            ..Default::default()
        };
        merge_isolated_worker_outcome(&mut outcome, child);
        let expected = vec![initial.clone(), retry.clone()];
        assert_eq!(outcome.selection_decisions, expected);
        let run_id = RunId::new("isolated-retry-selection")?;
        let mut report = crate::supervise::tests::artifact_test_final_report(&run_id);
        report.role_economics_profile =
            Some(super::nested_driver_tests::fixture_selection_profile(
                &plan,
                outcome.selection_decisions,
            ));
        let finalized: SupervisorFinalReport =
            serde_json::from_slice(&encode_final_report(&report)?)?;
        let execution = finalized
            .role_economics_profile
            .as_ref()
            .and_then(|profile| profile.execution.as_ref())
            .context("finalized selector execution evidence")?;
        assert_eq!(execution.selection_decisions, expected);
    }
    Ok(())
}

#[test]
fn bound_parent_turn_seals_and_revalidates_first_cycle_isolated_capacity_retry() -> Result<()> {
    // This first-cycle fixture keeps worker_attempt == 1 for the capacity retry.
    // Reaching the final parent requires sealing and revalidating the isolated
    // capture with unnumbered report and prompt paths under capacity-retry-1.
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-capacity-retry")
}

#[test]
fn managed_isolated_worker_capacity_retry_reaches_parent_continuation_and_is_bounded() -> Result<()>
{
    for case in [
        "managed-cycle-isolated-capacity-retry",
        "managed-cycle-isolated-capacity-exhausted",
        "managed-cycle-isolated-capacity-changed",
    ] {
        super::nested_driver_tests::driver_fixture(case)?;
    }
    Ok(())
}

#[test]
fn managed_cycle_isolated_ineligible_parent_refuses_before_worker_import() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-final-ineligible-parent")
}

#[test]
fn managed_cycle_isolated_workers_overlap_and_import_exact_union() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-happy")
}

#[test]
fn managed_cycle_isolated_unstarted_threads_release_spent_grants_without_usage() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-unstarted")
}

#[test]
fn managed_cycle_isolated_cancellation_settles_both_started_workers() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-cancel-both")
}

#[test]
fn managed_cycle_isolated_settled_seal_rejection_releases_children() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-seal-rejection")
}

#[cfg(unix)]
#[test]
fn managed_cycle_isolated_unknown_containment_quarantines_exact_child() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-isolated-unknown-containment")
}

#[cfg(unix)]
#[test]
fn managed_cycle_isolated_unknown_final_return_and_panic_keep_completed_owners() -> Result<()> {
    for case in [
        "managed-cycle-isolated-final-unknown-containment",
        "managed-cycle-isolated-final-panic",
    ] {
        super::nested_driver_tests::driver_fixture(case)?;
    }
    Ok(())
}

#[test]
fn managed_cycle_isolated_final_rejections_release_quiescent_children_without_import() -> Result<()>
{
    for case in [
        "managed-cycle-isolated-final-forgery",
        "managed-cycle-isolated-final-malformed",
    ] {
        super::nested_driver_tests::driver_fixture(case)?;
    }
    Ok(())
}

#[test]
fn managed_cycle_happy_runs_both_workers_and_final_parent() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-happy")
}

#[test]
fn managed_cycle_lost_reply_retries_the_same_request_once() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-lost-reply")
}

#[test]
fn managed_cycle_foreign_yield_dispatches_no_worker() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-foreign-yield")
}

#[test]
fn managed_cycle_final_forgery_keeps_edits_unmaterialized() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-final-forgery")
}

#[test]
fn d714l_nested_worker_preflight_failure_finalizes_failed_run() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-worker-preflight-failure")
}

#[test]
fn managed_cycle_cancel_after_first_skips_worker_two() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-cancel-after-first")
}

#[test]
fn managed_cycle_initial_import_error_keeps_worker_edits_unmaterialized() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-initial-import-error")
}

#[test]
fn managed_cycle_serial_unknown_final_and_panic_retain_parent_lease() -> Result<()> {
    for case in [
        "managed-cycle-final-unknown-containment",
        "managed-cycle-final-panic",
    ] {
        super::nested_driver_tests::driver_fixture(case)?;
    }
    Ok(())
}

// Reuse the managed-cycle runner and ownership fixture; only its returned bytes
// and terminal result are injected. Never recover evidence from the writable path.
fn exercise_retained_failure(
    case: &str,
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    outcome: &mut AssignmentExecutionOutcome,
    prepared: Box<PreparedChildAttempt<'_>>,
    calls: &Mutex<Vec<String>>,
) -> Result<()> {
    use crate::external_agent::{
        CapturedOutput, CodexParentEvidence, CodexParentResolvedField, CodexParentTurnUsage,
    };
    use std::os::unix::fs::PermissionsExt;
    let checkpoint_failure = case == "managed-cycle-retained-checkpoint-error";
    let continuation_failure = case == "managed-cycle-retained-continuation" || checkpoint_failure;
    let import_failure = case == "managed-cycle-retained-import-error";
    let initial_scratch = prepared.capture_scratch.path().to_path_buf();
    let blocked_raw = context
        .run_dir
        .join(&prepared.attempt_artifacts.raw_stdout_relative);
    if import_failure {
        let logs = blocked_raw.parent().unwrap();
        fs::create_dir_all(logs)?;
        fs::set_permissions(logs, fs::Permissions::from_mode(0o700))?;
        fs::create_dir(&blocked_raw)?;
    }
    let retained = Mutex::new(Vec::<(PathBuf, Vec<u8>)>::new());
    let runner = |command: &ExternalAgentCommand,
                  cancellation: &ProcessCancellation,
                  review: Option<ExternalPreActionReviewRuntime<'_>>| {
        let mut run = (context.external_runner)(command, cancellation, review);
        assert!(run.scratch_quiescence_verified());
        if command.agent_lifecycle.as_ref().unwrap().task_id != "parent" {
            return run;
        }
        let final_turn = command.codex_managed_readonly_continuation_enabled();
        let failed = !continuation_failure && !import_failure;
        let mut raw = serde_json::to_vec(&json!({
            "method":"item/agentMessage/delta", "params":{"delta":"x".repeat(40 * 1024)}
        }))
        .unwrap();
        raw.push(b'\n');
        for (method, status, exit_code) in [
            ("item/started", "inProgress", serde_json::Value::Null),
            ("item/completed", "completed", json!(0)),
        ] {
            raw.extend(
                serde_json::to_vec(&json!({
                    "method":method, "params":{"threadId":"held-parent", "turnId":"held-turn",
                        "item":{"id":"late-command", "type":"commandExecution",
                            "command":"git status --short", "cwd":command.cwd,
                            "status":status,"exitCode":exit_code}}
                }))
                .unwrap(),
            );
            raw.push(b'\n');
        }
        // The public summary keeps the start and the end of the stream (#1000); this later
        // message keeps the late command in its omitted middle, retained only privately.
        raw.extend(
            serde_json::to_vec(&json!({
                "method":"item/agentMessage/delta", "params":{"delta":"y".repeat(40 * 1024)}
            }))
            .unwrap(),
        );
        raw.push(b'\n');
        raw.extend(
            serde_json::to_vec(&json!({
                "method":"thread/tokenUsage/updated", "params":{
                    "threadId":"held-parent", "turnId":"held-turn", "tokenUsage":{"total":{
                        "inputTokens":35000,"outputTokens":2000,"cachedInputTokens":0,
                        "reasoningOutputTokens":0,"totalTokens":37000}}}
            }))
            .unwrap(),
        );
        raw.push(b'\n');
        let journals = run.worker_journal_artifacts().to_vec();
        run.stdout = CapturedOutput::from_captured_bytes_for_test(
            &crate::process_runner::CapturedBytes::from_bytes_for_test(raw.clone()),
        );
        run.stdout.target_launch_attempted = true;
        run.replace_worker_journal_artifacts(journals);
        run.codex_parent_evidence = Some(CodexParentEvidence {
            codex_version: Some("0.144.4".into()),
            thread_id: Some("held-parent".into()),
            requested_model: command.model.clone(),
            requested_effort: command.reasoning_effort.clone(),
            rollout_model: CodexParentResolvedField::Unknown,
            rollout_effort: CodexParentResolvedField::Unknown,
            observed_model: CodexParentResolvedField::Known("gpt-5.6-sol".into()),
            observed_effort: CodexParentResolvedField::Known("high".into()),
            server_rerouted_model: None,
            model_mismatch: false,
            turn_usage: CodexParentTurnUsage::Known {
                input_tokens: 35_000,
                output_tokens: 2_000,
                cached_input_tokens: 0,
                reasoning_output_tokens: 0,
            },
            resolution_status: if failed { "turn_failed" } else { "complete" }.into(),
        });
        run.retain_app_server_parent_evidence_for_test();
        assert!(!run.stdout.text.contains("late-command"));
        let relative = PathBuf::from("logs").join(command.json_log.file_name().unwrap());
        retained.lock().unwrap().push((relative, raw));
        if failed {
            run.publishable = false;
            run.output_last_message = None;
            match case {
                "managed-cycle-retained-timeout" => run.timed_out = true,
                "managed-cycle-retained-cancel" => {
                    cancellation.cancel();
                    run.error = Some("injected cancelled app-server turn".into());
                }
                "managed-cycle-retained-protocol" => {
                    run.error = Some("injected app-server protocol loss".into());
                }
                _ => panic!("unknown retained failure case"),
            }
            assert!(!external_process_completed(&run, SupervisorRuntime::Codex));
            assert!(!run.publishable);
        } else if final_turn && checkpoint_failure {
            let budget = context
                .budget_ledger
                .report()
                .expect("healthy ledger before return");
            assert_eq!(budget.consumed.tokens, 37_028);
            assert_eq!(budget.reserved.tokens, 2);
            assert_eq!(budget.active_reservations, 1);
            super::super::checkpoint::install_checkpoint_failure(
                context.options.run_id.as_str(),
                "child_dispatch_completed",
            );
        } else if final_turn {
            // A valid envelope at the writable path must not rescue malformed
            // descriptor-held bytes or confer acceptance during evidence retention.
            fs::write(
                &command.output_last_message,
                run.output_last_message().unwrap(),
            )
            .expect("write conflicting valid continuation envelope");
            run.output_last_message = Some(b"{malformed continuation".to_vec());
        }
        run
    };
    let wrapped = AssignmentExecutionContext {
        external_runner: &runner,
        budget_policy: context.budget_policy.clone(),
        admission_commit: context.admission_commit.clone(),
        cancellation: context.cancellation.clone(),
        ..*context
    };
    let schemas = &context.dirs.schemas;
    let result = super::managed_parent_controller::dispatch_and_collect_managed_parent_attempt(
        &wrapped,
        outcome,
        preflight,
        context.options.run_id.as_str(),
        1,
        prepared,
        &context.budget_policy,
        1,
        &schemas.join("orchestrator-review-report.schema.json"),
        &schemas.join("worker-report.schema.json"),
        &schemas.join("auditor-report.schema.json"),
    );
    let error = match result {
        Err(error) => error,
        Ok(_) => bail!("failed parent capture was accepted or materialized"),
    };
    if import_failure {
        assert!(format!("{error:#}").contains("evidence import"));
    }
    if checkpoint_failure {
        assert!(
            format!("{error:#}").contains(
                "injected supervise checkpoint failure before phase 'child_dispatch_completed'"
            ),
            "continuation failed before the injected checkpoint boundary: {error:#}"
        );
    }
    assert!(
        outcome.report.is_none(),
        "no accepted report may be published"
    );
    assert!(
        outcome.candidate_inspection.is_none(),
        "no publishable candidate"
    );
    let observed = calls.lock().unwrap().clone();
    if continuation_failure {
        assert_eq!(observed, ["parent", "worker", "worker-two", "parent"]);
    } else {
        assert_eq!(observed, ["parent"], "dispatch continued after refusal");
    }
    assert_eq!(
        current_head_oid(&preflight.worktree.path)?,
        preflight.child_base_head
    );
    assert_eq!(
        fs::read_to_string(context.repo.join("src/lib.rs"))?,
        "pub fn selected() {}\n"
    );
    let budget = context.budget_ledger.report()?;
    assert_eq!(
        budget.consumed.tokens,
        if continuation_failure { 74_028 } else { 37_000 }
    );
    assert_eq!(budget.reserved.tokens, 0);
    assert_eq!(budget.active_reservations, 0);
    if !continuation_failure && !import_failure {
        assert!(outcome.usage_incomplete);
    }
    // Exercise the same identity-bound terminal cleanup used by the scheduler,
    // only after every injected returned process proved quiescent above.
    with_supervisor_artifacts(context.artifacts, |writer, _| {
        writer.discard_supervisor_invocation_scratches_after_quiescence(
            crate::artifacts::ArtifactScratchQuiescence::Verified,
        )?;
        Ok(())
    })?;
    assert!(!initial_scratch.exists());
    for (relative, _) in retained.lock().unwrap().iter() {
        let summary = relative.with_extension("summary.json");
        let receipt = relative.with_extension("summary.target-containment.json");
        with_supervisor_artifacts(context.artifacts, |writer, _| {
            let summary_bytes = writer.read_authenticated(&summary, MAX_SUPERVISOR_REPORT_BYTES)?;
            let bytes = writer.read_authenticated(&receipt, 16 * 1024)?;
            let receipt: serde_json::Value = serde_json::from_slice(&bytes)?;
            assert_eq!(receipt["version"], 1);
            assert_eq!(
                receipt["binding"]["run_id"],
                context.options.run_id.as_str()
            );
            assert_eq!(receipt["binding"]["task_id"], "parent");
            assert_eq!(receipt["binding"]["runtime"], "codex");
            assert_eq!(
                receipt["binding"]["command_summary"],
                serde_json::to_value(&summary)?
            );
            assert_eq!(
                receipt["command_summary_sha256"],
                crate::artifacts::state_auth::sha256_hex(&summary_bytes)
            );
            assert_eq!(receipt["target_process_tree"]["status"], "observed");
            assert_eq!(
                receipt["target_process_tree"]["evidence"]["status"],
                "verified_empty"
            );
            assert_eq!(receipt["target_side_effects"]["status"], "observed");
            assert_eq!(
                receipt["target_side_effects"]["evidence"]["status"],
                "verified"
            );
            Ok(())
        })?;
    }
    if !import_failure {
        for (relative, raw) in retained.lock().unwrap().iter() {
            let imported = fs::read(context.run_dir.join(relative))?;
            assert_eq!(&imported, raw);
            let late = imported
                .windows(b"late-command".len())
                .position(|window| window == b"late-command")
                .unwrap();
            assert!(late > 32 * 1024);
        }
    }
    held_resources(context, preflight)?;
    Ok(())
}

#[test]
fn managed_cycle_timeout_retains_private_tail_after_terminal_cleanup() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-retained-timeout")
}

#[test]
fn managed_cycle_cancellation_retains_private_tail_after_terminal_cleanup() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-retained-cancel")
}

#[test]
fn managed_cycle_protocol_failure_retains_private_tail_after_terminal_cleanup() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-retained-protocol")
}

#[test]
fn managed_cycle_malformed_continuation_retains_private_tail_after_terminal_cleanup() -> Result<()>
{
    super::nested_driver_tests::driver_fixture("managed-cycle-retained-continuation")
}

#[test]
fn managed_cycle_continuation_checkpoint_failure_settles_once_and_retains_private_tail(
) -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-retained-checkpoint-error")
}

#[test]
fn managed_cycle_returned_import_error_settles_once_and_stops_dispatch() -> Result<()> {
    super::nested_driver_tests::driver_fixture("managed-cycle-retained-import-error")
}
