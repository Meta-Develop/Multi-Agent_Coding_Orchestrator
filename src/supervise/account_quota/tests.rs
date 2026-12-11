use super::*;
use crate::supervise::*;

#[cfg(unix)]
fn fixture(
    limit: u64,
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
                60,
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
fn ssh_identity(worker_id: Option<&str>) -> remote_execution::SshDispatchIdentity {
    remote_execution::SshDispatchIdentity {
        run_id: "fixture".into(),
        assignment_id: "assignment".into(),
        worker_id: worker_id.map(str::to_string),
        attempt: std::num::NonZeroU32::new(1).unwrap(),
    }
}

#[cfg(unix)]
fn prepare_ssh_budget<'a>(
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
    assert!(reserve_dispatch_budget(
        &plan(),
        &budget(),
        &restarted,
        (AgentRole::Auditor, SupervisorRuntime::Fake),
        &command(directory.path())
    )
    .is_err());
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
    let shared = ledger.shared_account.as_ref().unwrap();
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
        let identity = ssh_identity(None);
        assert!(held
            .claim_before_ssh_launch(&identity, Some("fake"))
            .unwrap_err()
            .to_string()
            .contains("runtime does not match"));
        let error = held
            .claim_before_ssh_launch(&identity, Some("codex"))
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
    let identity = ssh_identity(None);
    let key = crate::artifacts::state_auth::sha256_bytes(&serde_json::to_vec(&identity).unwrap());
    let mut held = prepare_ssh_budget(&ledger, &command, &metadata, None);
    assert!(ledger
        .shared_account
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .is_empty());
    assert_eq!(store.claimed_attempt(1, 11, key).unwrap(), None);
    held.claim_before_ssh_launch(&identity, None).unwrap();
    assert!(store.claimed_attempt(1, 11, key).unwrap().is_some());
    held.settle_invoked_without_usage().unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn direct_ssh_can_prepare_recovery_with_exhausted_quota() {
    for worker_id in [None, Some("worker")] {
        let (directory, store, mut route) = fixture(10);
        route.runtime = "codex".into();
        let _guard = bind_shared_account_routes(vec![route]).unwrap();
        let command = command(directory.path());
        let metadata = ssh_metadata(worker_id);
        let first = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let identity = ssh_identity(worker_id);
        let key =
            crate::artifacts::state_auth::sha256_bytes(&serde_json::to_vec(&identity).unwrap());
        let mut held = prepare_ssh_budget(&first, &command, &metadata, worker_id);
        held.claim_before_ssh_launch(&identity, None).unwrap();
        let claim = store.claimed_attempt(1, 11, key).unwrap().unwrap();
        held.settle_invoked_without_usage().unwrap();

        let restarted = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let mut recovery = prepare_ssh_budget(&restarted, &command, &metadata, worker_id);
        recovery.settle_invoked_without_usage().unwrap();
        assert_eq!(store.claimed_attempt(1, 11, key).unwrap(), Some(claim));

        let mut fresh = prepare_ssh_budget(&restarted, &command, &metadata, worker_id);
        let mut next = identity;
        next.attempt = std::num::NonZeroU32::new(2).unwrap();
        let error = fresh.claim_before_ssh_launch(&next, None).unwrap_err();
        assert_eq!(
            error.downcast_ref::<PeerQuotaError>(),
            Some(&PeerQuotaError::QuotaExhausted)
        );
        fresh.settle_not_started().unwrap();
    }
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
        held.claim_before_ssh_launch(&ssh_identity(None), None)
            .unwrap();
        held.settle_invoked_without_usage().unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn placed_ssh_prepares_recovery_with_exhausted_quota_and_refuses_a_new_launch() {
    use crate::peer_placement::{OperatorPeerAdmission, OperatorPeerQualification};

    const TEST_HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";

    for worker_id in [None, Some("worker")] {
        let (directory, store, mut route) = fixture(10);
        route.runtime = "codex".into();
        let _guard = bind_shared_account_routes(vec![route]).unwrap();
        let repo = directory.path().join("repo");
        Repository::init(&repo).unwrap();
        let command = command(&repo);
        let mut metadata = ssh_metadata(worker_id);
        let selection = metadata.executor("assignment", worker_id);
        let role_category = AgentRole::Worker.authority_category();
        let host = remote_execution::cleaned_failure_host(selection, false)
            .with_peer_admission(OperatorPeerAdmission {
                host_key: TEST_HOST_KEY.into(),
                key_generation: 1,
                advertised_at: 0,
                expires_at: 0,
                effective_capacity: 0,
                runtimes: Vec::new(),
                role_categories: Vec::new(),
                qualifications: vec![OperatorPeerQualification {
                    runtime: "codex".into(),
                    role_category,
                    qualified_at: 0,
                    expires_at: 0,
                }],
            })
            .with_peer_capacity_probe(|_, _| panic!("recovery queried capacity for a new launch"))
            .bind_peer_assignment(remote_execution::PeerAssignmentRequest {
                peer_id: "test-host".into(),
                runtime: "codex".into(),
                role_category,
                assignment_id: "assignment".into(),
                worker_id: worker_id.map(str::to_string),
            })
            .unwrap();
        metadata.ssh_hosts.push(host);
        let placed_runtime = metadata.placed_ssh_runtime("assignment", worker_id);
        assert_eq!(placed_runtime, Some("codex"));
        let first = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let restarted = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let identity = ssh_identity(worker_id);
        let key =
            crate::artifacts::state_auth::sha256_bytes(&serde_json::to_vec(&identity).unwrap());
        let mut held = prepare_ssh_budget(&first, &command, &metadata, worker_id);
        assert!(first
            .shared_account
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .is_empty());
        held.claim_before_ssh_launch(&identity, placed_runtime)
            .unwrap();
        let claim = store.claimed_attempt(1, 11, key).unwrap().unwrap();
        held.settle_invoked_without_usage().unwrap();
        drop(held);

        let mut recovery = prepare_ssh_budget(&restarted, &command, &metadata, worker_id);
        let error = assignment_executor::dispatch_assignment_external(
            &metadata,
            &repo,
            &RunId::new("fixture").unwrap(),
            "assignment",
            worker_id,
            1,
            &[],
            &command,
            &ProcessCancellation::new(),
            None,
            &|_, _, _| panic!("placed SSH must not invoke the local runner"),
            &|_| panic!("recovery reached new launch admission"),
        )
        .unwrap_err();
        assert!(
            remote_execution::terminal_cleanup_confirmed(&error),
            "{error:#}"
        );
        recovery.settle_invoked_without_usage().unwrap();
        drop(recovery);

        let mut fresh = prepare_ssh_budget(&restarted, &command, &metadata, worker_id);
        let mut next = identity;
        next.attempt = std::num::NonZeroU32::new(2).unwrap();
        let refusal = fresh
            .claim_before_ssh_launch(&next, placed_runtime)
            .unwrap_err();
        assert_eq!(
            refusal.downcast_ref::<PeerQuotaError>(),
            Some(&PeerQuotaError::QuotaExhausted)
        );
        fresh.settle_not_started().unwrap();
        assert_eq!(store.claimed_attempt(1, 11, key).unwrap(), Some(claim));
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
    let identity = ssh_identity(None);
    let key = crate::artifacts::state_auth::sha256_bytes(&serde_json::to_vec(&identity).unwrap());
    held.claim_before_ssh_launch(&identity, Some("codex"))
        .unwrap();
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
        dispatch.claim(1, "codex", None),
        Err(PeerQuotaError::ReservationConflict)
    );
    dispatch.claim(1, "fake", None).unwrap();
    assert_eq!(
        dispatch.claim(1, "fake", None),
        Err(PeerQuotaError::AlreadyClaimed)
    );
    assert_eq!(
        dispatch.claim(1, "codex", None),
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
    assert!(ledger.shared_account.is_none());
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
