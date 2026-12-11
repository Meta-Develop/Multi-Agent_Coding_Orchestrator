use super::*;
use crate::supervise::*;

#[cfg(unix)]
pub(in crate::supervise) fn fixture(
    limit: u64,
) -> (
    tempfile::TempDir,
    crate::peer_quota::authority::PeerQuotaStore,
    SharedAccountRoute,
) {
    fixture_with_staleness(limit, 60)
}

#[cfg(unix)]
pub(in crate::supervise) fn fixture_with_staleness(
    limit: u64,
    max_staleness_secs: u64,
) -> (
    tempfile::TempDir,
    crate::peer_quota::authority::PeerQuotaStore,
    SharedAccountRoute,
) {
    use crate::peer_quota::{authority::*, AccountQuotaState, SharedQuotaLedger};
    use std::{os::unix::fs::PermissionsExt, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 7,
            generation: 1,
        },
        Duration::from_secs(1),
    )
    .unwrap();
    store
        .provision(
            SharedQuotaLedger::new(
                max_staleness_secs,
                2,
                BTreeMap::from([(
                    1,
                    AccountQuotaState::new(limit, 0, crate::budget_ledger::unix_now().unwrap()),
                )]),
            )
            .unwrap(),
        )
        .unwrap();
    let admission = CoordinatorAccountAdmission::new(
        PeerQuotaClient::CoordinatorLocal(store.clone()),
        1,
        11,
        10,
    )
    .unwrap();
    (
        directory,
        store,
        SharedAccountRoute {
            runtime: "fake".into(),
            admission,
        },
    )
}

fn plan() -> SupervisorPlan {
    SupervisorPlan {
        version: SUPERVISOR_SCHEMA_VERSION,
        task: "shared account admission fixture".into(),
        task_file: None,
        max_depth: 2,
        max_child_assignments: 1,
        max_child_retries: 0,
        max_gate_corrections: 0,
        child_timeout_seconds: 10,
        semantic_coordination: SemanticCoordinationMode::Off,
        role_models: BTreeMap::new(),
        model_pricing: BTreeMap::new(),
        review_lenses: Vec::new(),
        review_lens_correlation: Default::default(),
        review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
        assignments: Vec::new(),
    }
}

fn budget() -> SupervisorBudgetConfig {
    SupervisorBudgetConfig {
        limits: RunBudgetLimits::default(),
        worker_live_token_limits: BTreeMap::new(),
        role_token_reservations: BTreeMap::from([
            (AgentRole::Worker, 1),
            (AgentRole::Auditor, 1),
            (AgentRole::ChildOrchestrator, 1),
        ]),
    }
}

fn command(path: &std::path::Path) -> ExternalAgentCommand {
    ExternalAgentCommand::codex(
        "never-invoke",
        path,
        "prompt",
        "events",
        "report",
        std::time::Duration::from_secs(1),
    )
}

#[cfg(unix)]
fn ssh_metadata(worker_id: Option<&str>) -> AssignmentMetadata {
    let mut metadata = AssignmentMetadata::new();
    metadata.executors.insert(
        ("assignment".into(), worker_id.map(str::to_string)),
        serde_json::from_value(serde_json::json!({
            "kind": "ssh",
            "target": {"host_id": "test-host", "endpoint": "test.invalid", "user": "runner",
                       "port": 22, "helper": "/opt/test/helper", "root": "/srv/test/workspaces"}
        }))
        .unwrap(),
    );
    metadata
}

#[cfg(unix)]
pub(in crate::supervise) fn prepare_ssh_budget<'a>(
    ledger: &'a RunBudgetLedger,
    command: &ExternalAgentCommand,
    metadata: &AssignmentMetadata,
    worker_id: Option<&str>,
) -> DispatchBudgetReservation<'a> {
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget_cancellable(
        &plan(),
        &budget(),
        ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        command,
        &metadata.executor("assignment", worker_id),
        &ProcessCancellation::new(),
    )
    .unwrap() else {
        panic!("run budget must permit entry into SSH dispatch")
    };
    held.mark_invoked_for_executor(SupervisorRuntime::Codex, metadata, "assignment", worker_id)
        .unwrap();
    held
}

#[cfg(unix)]
#[test]
fn production_dispatch_reserves_claims_and_exhausts_same_account_after_run_restart() {
    let (directory, store, route) = fixture(10);
    let guard = bind_shared_account_routes(vec![route.clone()]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    drop(guard);
    // The run captures its route once; scheduler threads do not need ambient
    // bindings. No provider executable is launched anywhere in this fixture.
    let path = directory.path().to_path_buf();
    std::thread::spawn(move || {
        let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
            &plan(),
            &budget(),
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::Fake),
            &command(&path),
        )
        .unwrap() else {
            panic!("first dispatch must be admitted")
        };
        held.mark_invoked_for_runtime(SupervisorRuntime::Fake)
            .unwrap();
        drop(held); // interruption/unknown allowance usage retains the hold
    })
    .join()
    .unwrap();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let restarted = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let result = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &restarted,
        (AgentRole::Auditor, SupervisorRuntime::Fake),
        &command(directory.path()),
    );
    assert!(matches!(result, Err(error)
        if error.downcast_ref::<PeerQuotaError>() == Some(&PeerQuotaError::QuotaExhausted)
            && error.downcast_ref::<WeeklyReservationRefused>().is_none()));
    assert_eq!(restarted.report().unwrap().active_reservations, 0);
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn invoked_missing_usage_charges_budget_and_keeps_shared_account_claim() {
    let (directory, store, mut route) = fixture(10);
    route.runtime = "codex".into();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("dispatch must be admitted");
    };
    let tokens = held.reservation.tokens;
    held.mark_invoked_for_runtime(SupervisorRuntime::Codex)
        .unwrap();
    held.settle_invoked_without_usage().unwrap();
    assert_eq!(held.state, DispatchBudgetReservationState::Settled);
    drop(held);
    let report = ledger.report().unwrap();
    assert_eq!(report.active_reservations, 0);
    assert_eq!(report.consumed.tokens, tokens);
    assert!(!report.usage_complete);
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn terminal_run_reconciles_authority_usage_even_when_token_capture_is_missing() {
    use crate::peer_quota::PeerUsageSettlement;

    let (directory, store, mut route) = fixture(10);
    route.runtime = "codex".into();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("dispatch must be admitted")
    };
    held.mark_invoked_for_runtime(SupervisorRuntime::Codex)
        .unwrap();
    let shared = &ledger.shared_account;
    assert_eq!(shared.finish(held.reservation.id.get()).unwrap(), None);
    let request = {
        let reservations = shared.lock().unwrap();
        let (_, DispatchClaim::Attempted(request)) = &reservations[&held.reservation.id.get()]
        else {
            panic!("expected a durable claim")
        };
        *request
    };
    let now = crate::budget_ledger::unix_now().unwrap();
    store
        .record_observed_usage(
            PeerUsageSettlement {
                account_id: request.account_id,
                host_id: request.host_id,
                reservation_id: request.reservation_id,
                actual_units: 3,
            },
            now,
        )
        .unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, now),
        Err(PeerQuotaError::QuotaExhausted)
    );
    held.settle_invoked_without_usage().unwrap();
    drop(held);
    assert!(!ledger.report().unwrap().usage_complete);
    let now = crate::budget_ledger::unix_now().unwrap();
    store.reserve(1, 12, 7, now).unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, now),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn placed_model_dispatch_requires_authority_for_the_exact_runtime() {
    let (directory, _store, route) = fixture(10);
    for routes in [Vec::new(), vec![route]] {
        let _guard = bind_shared_account_routes(routes).unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let mut held = prepare_ssh_budget(
            &ledger,
            &command(directory.path()),
            &ssh_metadata(None),
            None,
        );
        let key = [1; 32];
        assert!(held
            .claim_before_ssh_launch(key, Some("fake"))
            .unwrap_err()
            .to_string()
            .contains("runtime does not match"));
        let error = held
            .claim_before_ssh_launch(key, Some("codex"))
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<PeerQuotaError>(),
            Some(&PeerQuotaError::LedgerUnavailable)
        );
        held.settle_not_started().unwrap();
    }
}

#[cfg(unix)]
#[test]
fn direct_ssh_reserves_shared_quota_only_at_the_launch_hook() {
    let (directory, store, mut route) = fixture(10);
    route.runtime = "codex".into();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let metadata = ssh_metadata(None);
    let command = command(directory.path());
    let key = [1; 32];
    let mut held = prepare_ssh_budget(&ledger, &command, &metadata, None);
    assert!(ledger.shared_account.lock().unwrap().is_empty());
    assert_eq!(store.claimed_attempt(1, 11, key).unwrap(), None);
    held.claim_before_ssh_launch(key, None).unwrap();
    assert!(store.claimed_attempt(1, 11, key).unwrap().is_some());
    held.settle_invoked_without_usage().unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn direct_ssh_can_launch_without_a_shared_route_for_its_runtime() {
    let (directory, _store, other_runtime_route) = fixture(10);
    let command = command(directory.path());
    let metadata = ssh_metadata(None);
    for routes in [Vec::new(), vec![other_runtime_route]] {
        let _guard = bind_shared_account_routes(routes).unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let mut held = prepare_ssh_budget(&ledger, &command, &metadata, None);
        held.claim_before_ssh_launch([1; 32], None).unwrap();
        held.settle_invoked_without_usage().unwrap();
    }
}

#[cfg(unix)]
#[test]
fn placed_ssh_rollback_after_claim_keeps_authority_hold_without_observation() {
    let (directory, store, mut route) = fixture(10);
    route.runtime = "codex".into();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let mut held = prepare_ssh_budget(
        &ledger,
        &command(directory.path()),
        &ssh_metadata(None),
        None,
    );
    let key = [1; 32];
    held.claim_before_ssh_launch(key, Some("codex")).unwrap();
    held.settle_not_started().unwrap();
    drop(held);
    assert_eq!(ledger.report().unwrap().active_reservations, 0);
    assert!(store.claimed_attempt(1, 11, key).unwrap().is_some());
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn preparation_failure_refunds_only_never_claimed_shared_reservation() {
    let (directory, _store, route) = fixture(10);
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    for role in [
        AgentRole::ChildOrchestrator,
        AgentRole::Auditor,
        AgentRole::Worker,
    ] {
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let DispatchBudgetAdmission::Admitted(held) = reserve_dispatch_budget(
            &plan(),
            &budget(),
            &ledger,
            (role, SupervisorRuntime::Fake),
            &command(directory.path()),
        )
        .unwrap() else {
            panic!("unclaimed preparation should refund prior hold")
        };
        drop(held);
        assert_eq!(ledger.report().unwrap().active_reservations, 0);
    }
}

#[cfg(unix)]
#[test]
fn authority_removed_between_reservation_and_launch_prevents_invocation() {
    let (directory, _store, route) = fixture(10);
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Fake),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("reservation")
    };
    let state = directory.path().join("peer-quota-authority.json");
    std::fs::rename(&state, directory.path().join("offline.json")).unwrap();
    assert!(held
        .mark_invoked_for_runtime(SupervisorRuntime::Fake)
        .is_err());
    assert_eq!(
        held.state,
        DispatchBudgetReservationState::Reserved(SupervisorRuntime::Fake)
    );
    drop(held);
    assert!(
        !state.exists(),
        "dispatch must not create a replacement authority"
    );
}

#[cfg(unix)]
#[test]
fn runtime_change_or_replayed_claim_cannot_bypass_original_account_hold() {
    let (_directory, _store, route) = fixture(20);
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let dispatch = capture().unwrap().unwrap();
    dispatch.reserve(1, "fake").unwrap();
    assert_eq!(
        dispatch.claim(1, "codex"),
        Err(PeerQuotaError::ReservationConflict)
    );
    dispatch.claim(1, "fake").unwrap();
    assert_eq!(
        dispatch.claim(1, "fake"),
        Err(PeerQuotaError::AlreadyClaimed)
    );
    assert_eq!(
        dispatch.claim(1, "codex"),
        Err(PeerQuotaError::ReservationConflict)
    );
    assert_eq!(dispatch.finish(1).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn two_runtime_routes_share_the_same_entitlement_and_cannot_refill_each_other() {
    let (directory, _store, route) = fixture(10);
    let second = SharedAccountRoute {
        runtime: "codex".into(),
        ..route.clone()
    };
    let _guard = bind_shared_account_routes(vec![route, second]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let DispatchBudgetAdmission::Admitted(mut first) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Fake),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("first reservation")
    };
    first
        .mark_invoked_for_runtime(SupervisorRuntime::Fake)
        .unwrap();
    assert!(reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path())
    )
    .is_err());
}

#[test]
fn unconfigured_dispatch_keeps_existing_local_admission() {
    let _guard = bind_shared_account_routes(Vec::new()).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    assert!(ledger.shared_account.routes.is_empty());
    let directory = tempfile::tempdir().unwrap();
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Fake),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("existing local admission")
    };
    held.mark_invoked_for_runtime(SupervisorRuntime::Fake)
        .unwrap();
}

#[cfg(unix)]
#[test]
fn fresh_weekly_observation_after_precheck_marks_the_reservation_refusal() {
    let (directory, _store, source) = fixture(100);
    let alias = SharedAccountRoute {
        runtime: "codex".into(),
        admission: source.admission.clone(),
    };
    let _guard = bind_shared_account_routes(vec![source, alias]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    assert!(weekly_launch_refusal(&ledger, AgentRole::Worker, SupervisorRuntime::Codex).is_none());
    let now = crate::budget_ledger::unix_now().unwrap();
    ledger.shared_account.record_weekly_exhaustion(
        "fake",
        WeeklyAllowanceExhausted {
            observed_at_secs: now,
            reset_at_secs: Some(now + 3_600),
        },
        now,
    );
    let result = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path()),
    );
    assert!(matches!(result, Err(error)
        if error.downcast_ref::<PeerQuotaError>() == Some(&PeerQuotaError::QuotaExhausted)
            && error.downcast_ref::<WeeklyReservationRefused>().is_some()));
    assert_eq!(ledger.report().unwrap().active_reservations, 0);
}

#[cfg(unix)]
#[test]
fn weekly_prelaunch_observation_blocks_an_alias_before_coordinator_reserve() {
    let (directory, _store, mut source) = fixture(100);
    let now = crate::budget_ledger::unix_now().unwrap();
    source.admission = source
        .admission
        .with_weekly_exhaustion(Some(WeeklyAllowanceExhausted {
            observed_at_secs: now,
            reset_at_secs: Some(now + 3_600),
        }));
    let alias = SharedAccountRoute {
        runtime: "codex".into(),
        admission: source.admission.clone(),
    };
    let _guard = bind_shared_account_routes(vec![source, alias]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let result = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path()),
    );
    assert!(matches!(result, Err(error)
        if error.downcast_ref::<PeerQuotaError>() == Some(&PeerQuotaError::QuotaExhausted)));
    let dispatch = &ledger.shared_account;
    let observed = dispatch.weekly_exhaustion("codex", now).unwrap();
    let warning = weekly_finding(
        observed,
        "codex",
        "worker",
        ExhaustionStage::PreLaunch,
        None,
        None,
    );
    assert_eq!(warning.severity, FindingSeverity::Warning);
    assert!(warning.message.contains("runtime codex, role worker"));
    assert!(warning.message.contains(&format!("Reset: {}", now + 3_600)));
    assert!(warning.message.contains("Withheld the launch"));
}

#[cfg(unix)]
#[test]
fn weekly_mid_execution_observation_blocks_a_pending_claim_and_keeps_reset_unknown() {
    let (_directory, _store, source) = fixture(100);
    let alias = SharedAccountRoute {
        runtime: "codex".into(),
        admission: source.admission.clone(),
    };
    let _guard = bind_shared_account_routes(vec![source, alias]).unwrap();
    let dispatch = capture().unwrap().unwrap();
    dispatch.reserve(1, "fake").unwrap();
    dispatch.reserve(2, "codex").unwrap();
    dispatch.claim(1, "fake").unwrap();
    let now = crate::budget_ledger::unix_now().unwrap();
    let observed = WeeklyAllowanceExhausted {
        observed_at_secs: now,
        reset_at_secs: None,
    };
    dispatch.record_weekly_exhaustion("fake", observed, now);
    assert_eq!(
        dispatch.claim(2, "codex"),
        Err(PeerQuotaError::QuotaExhausted)
    );
    assert_eq!(dispatch.weekly_exhaustion("fake", now - 1), None);
    assert_eq!(
        dispatch.weekly_exhaustion("fake", now + WEEKLY_NOTICE_MAX_AGE_SECS + 1),
        None
    );
    assert_eq!(
        dispatch.weekly_admission_error("codex", now + WEEKLY_NOTICE_MAX_AGE_SECS + 1),
        Some(PeerQuotaError::LedgerStale)
    );
    assert_eq!(dispatch.weekly_exhaustion("grok", now), None);
    let warning = weekly_finding(
        observed,
        "fake",
        "worker",
        ExhaustionStage::MidExecution,
        None,
        None,
    );
    assert!(warning.message.contains("Reset: unknown."));
    assert!(warning
        .message
        .contains("reconcile a verified restart point"));
    assert_eq!(dispatch.finish(2).unwrap(), None);
    assert_eq!(dispatch.finish(1).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn weekly_exhaustion_during_coordinator_claim_refuses_provider_release() {
    use std::{sync::mpsc::sync_channel, time::Duration};

    let (directory, store, source) = fixture(10);
    let alias = SharedAccountRoute {
        runtime: "codex".into(),
        admission: source.admission.clone(),
    };
    let _guard = bind_shared_account_routes(vec![source, alias]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let (claim_entered, entered) = sync_channel(0);
    let (resume_claim, resume) = sync_channel(0);
    std::thread::scope(|scope| {
        let ledger = &ledger;
        let path = directory.path();
        let dispatch = scope.spawn(move || {
            let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
                &plan(),
                &budget(),
                ledger,
                (AgentRole::Worker, SupervisorRuntime::Codex),
                &command(path),
            )
            .unwrap() else {
                panic!("dispatch must reserve before the notice");
            };
            crate::peer_quota::authority::set_claim_hook_for_test(move || {
                claim_entered.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(5)).unwrap();
            });
            let error = held
                .mark_invoked_for_runtime(SupervisorRuntime::Codex)
                .expect_err("a completed claim must still pass the provider release fence");
            assert_eq!(
                error.downcast_ref::<PeerQuotaError>(),
                Some(&PeerQuotaError::QuotaExhausted)
            );
            assert_eq!(
                held.state,
                DispatchBudgetReservationState::Reserved(SupervisorRuntime::Codex)
            );
        });
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        let now = crate::budget_ledger::unix_now().unwrap();
        assert!(observe_weekly_exhaustion(
            ledger,
            AgentRole::Worker,
            SupervisorRuntime::Fake,
            Some(WeeklyAllowanceExhausted {
                observed_at_secs: now,
                reset_at_secs: None,
            }),
        )
        .is_some());
        resume_claim.send(()).unwrap();
        dispatch.join().unwrap();
    });
    let report = ledger.report().unwrap();
    assert_eq!(report.active_reservations, 0);
    assert!(report.charges.is_empty());
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted),
        "the durable claim remains charged to the shared allowance"
    );
}

#[cfg(unix)]
#[test]
fn weekly_selector_excludes_shared_unfunded_and_already_closed_routes() {
    use crate::optimizer::{
        ids::RuntimeSlug,
        quota_pools::{
            AccountId, ConsumptionSource, ExhaustionBehavior, PoolKind, PoolReference, ResetWindow,
        },
    };
    use crate::selection::RuntimePoolState;

    let (_directory, store, primary) = fixture(100);
    let route = |runtime: &str, account_id| SharedAccountRoute {
        runtime: runtime.to_owned(),
        admission: CoordinatorAccountAdmission::new(
            crate::peer_quota::authority::PeerQuotaClient::CoordinatorLocal(store.clone()),
            account_id,
            11,
            10,
        )
        .unwrap(),
    };
    let _guard = bind_shared_account_routes(vec![
        primary,
        route("codex", 1),
        route("cursor", 2),
        route("grok", 3),
        route("claude-code", 4),
    ])
    .unwrap();
    let dispatch = capture().unwrap().unwrap();
    let now = 1_000;
    dispatch.record_weekly_exhaustion(
        "fake",
        WeeklyAllowanceExhausted {
            observed_at_secs: now,
            reset_at_secs: Some(now + 30),
        },
        now,
    );
    let pool = |runtime: &str, account: &str, kind, open| RuntimePoolState {
        runtime: runtime.to_owned(),
        admission_open: open,
        pool_reference: Some(PoolReference {
            runtime: RuntimeSlug::new(runtime).unwrap(),
            account: AccountId::new(account).unwrap(),
            window: ResetWindow::CalendarMonth,
        }),
        pool_kind: Some(kind),
        entitlement_bounded: true,
        entitlement_capacity_units: 100,
        entitlement_remaining_units: 100,
        pool_pressure_basis_points: 0,
        observed_consumption_units: 0,
        marginal_cost_microunits: 0,
        exhausted: false,
        exhaustion_behavior: Some(ExhaustionBehavior::FailClosed),
        authorized_alternatives: Vec::new(),
        observation_revision: "fixture".to_owned(),
        observation_source: Some(ConsumptionSource::LocalObserved),
        admission_provenance: "fixture".to_owned(),
        failover_provenance: None,
    };
    let mut pools = [
        pool("fake", "one", PoolKind::SubscriptionIncluded, true),
        pool("codex", "alias", PoolKind::SubscriptionIncluded, true),
        pool("cursor", "two", PoolKind::PrepaidCredits, true),
        pool("grok", "three", PoolKind::Metered, true),
        pool("claude-code", "four", PoolKind::SubscriptionIncluded, false),
        pool("deepseek", "unbound", PoolKind::SubscriptionIncluded, true),
    ];
    let source = pools[0].pool_reference.clone();
    pools[0].exhaustion_behavior = Some(ExhaustionBehavior::Degrade);
    let authorized = pools[1..]
        .iter()
        .filter_map(|pool| pool.pool_reference.clone())
        .collect();
    pools[0].authorized_alternatives = authorized;
    let mut expired = pools.clone();
    dispatch.constrain_weekly_pools(&mut expired, source.as_ref(), "fake", now + 30);
    assert_eq!(expired, pools);
    dispatch.constrain_weekly_pools(&mut pools, source.as_ref(), "fake", now);
    assert_eq!(
        pools.map(|pool| pool.admission_open),
        [false, false, true, false, false, false]
    );
}

#[cfg(unix)]
#[test]
fn stale_weekly_source_cannot_select_an_otherwise_eligible_paid_runtime() {
    use crate::optimizer::{
        ids::RuntimeSlug,
        quota_pools::{
            AccountId, ConsumptionSource, ExhaustionBehavior, PoolKind, PoolReference, ResetWindow,
        },
    };
    use crate::selection::{select, selection_test_base_input};

    let (_directory, store, mut source) = fixture(100);
    source.runtime = "codex".into();
    let paid = SharedAccountRoute {
        runtime: "grok".into(),
        admission: CoordinatorAccountAdmission::new(
            crate::peer_quota::authority::PeerQuotaClient::CoordinatorLocal(store),
            2,
            11,
            10,
        )
        .unwrap(),
    };
    let _guard = bind_shared_account_routes(vec![source, paid]).unwrap();
    let dispatch = capture().unwrap().unwrap();
    let observed_at = 1_000;
    let reset_at = 1_600;
    dispatch.record_weekly_exhaustion(
        "codex",
        WeeklyAllowanceExhausted {
            observed_at_secs: observed_at,
            reset_at_secs: Some(reset_at),
        },
        observed_at,
    );

    let mut input = selection_test_base_input();
    input.catalogs.retain(|catalog| catalog.runtime != "cursor");
    input.pools.retain(|pool| pool.runtime != "cursor");
    for pool in &mut input.pools {
        let source = pool.runtime == "codex";
        pool.pool_reference = Some(PoolReference {
            runtime: RuntimeSlug::new(&pool.runtime).unwrap(),
            account: AccountId::new(if source { "subscription" } else { "paid" }).unwrap(),
            window: ResetWindow::CalendarMonth,
        });
        pool.pool_kind = Some(if source {
            PoolKind::SubscriptionIncluded
        } else {
            PoolKind::Metered
        });
        pool.exhaustion_behavior = Some(ExhaustionBehavior::FailClosed);
        pool.observation_source = Some(ConsumptionSource::LocalObserved);
        if source {
            input.quota_source.clone_from(&pool.pool_reference);
            input.constraints.forbidden_runtimes.insert("codex".into());
        } else {
            pool.entitlement_bounded = false;
            pool.entitlement_capacity_units = 0;
            pool.entitlement_remaining_units = 0;
            pool.marginal_cost_microunits = 5;
        }
    }
    assert_eq!(
        select(&input).unwrap().choice.unwrap().candidate.runtime,
        "grok"
    );
    let mut stale = input.clone();
    let now = observed_at + WEEKLY_NOTICE_MAX_AGE_SECS + 1;
    assert_eq!(dispatch.weekly_exhaustion("codex", now), None);
    assert_eq!(
        dispatch.weekly_admission_error("codex", now),
        Some(PeerQuotaError::LedgerStale)
    );
    // The paid runtime can be the previous choice during ordinary replay.
    let source = dispatch
        .fenced_quota_source(&stale, now)
        .unwrap_or("grok")
        .to_owned();
    dispatch.constrain_weekly_selection(&mut stale, &source, now);
    let decision = select(&stale).unwrap();
    assert!(decision.choice.is_none());
    assert!(!decision.quota.unwrap().source_exhausted);
    dispatch.constrain_weekly_selection(&mut input, "codex", reset_at);
    assert_eq!(
        select(&input).unwrap().choice.unwrap().candidate.runtime,
        "grok"
    );
}

#[test]
fn weekly_continuation_status_names_the_verified_checkpoint_and_action() {
    let observed = WeeklyAllowanceExhausted {
        observed_at_secs: 10,
        reset_at_secs: None,
    };
    let retained = weekly_finding(
        observed,
        "codex",
        "child_orchestrator",
        ExhaustionStage::MidExecution,
        None,
        Some(3),
    );
    assert!(retained
        .message
        .contains("Withheld the continuation after attempt 3"));
    assert!(retained
        .message
        .contains("retained its verified checkpoint"));
    let selected = weekly_finding(
        observed,
        "codex",
        "child_orchestrator",
        ExhaustionStage::MidExecution,
        Some("grok"),
        Some(3),
    );
    assert!(selected.message.contains("selected authorized route grok"));
    assert!(selected
        .message
        .contains("verified continuation after attempt 3"));
}
