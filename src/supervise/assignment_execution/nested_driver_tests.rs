use super::*;
use crate::selection::routing_policy;
use crate::supervise::messaging_bridge::{
    with_supervisor_messaging_session,
    worker_requests::{
        frozen::{WorkerInboxEndpoint, WorkerInboxResources, WorkerInboxTurn},
        WorkerRequestInbox,
    },
};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// The Grok fixture's binary override is scoped to the fixture and restored even
// on assertion failure. Its exact native tests run serially in this module.
static GROK_BINARY_ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Default)]
pub(super) struct WorkerRendezvous {
    state: Mutex<WorkerRendezvousState>,
    ready: std::sync::Condvar,
}

#[derive(Default)]
struct WorkerRendezvousState {
    workers: Vec<(
        String,
        PathBuf,
        std::time::Instant,
        Option<std::time::Instant>,
    )>,
    failure: Option<String>,
}

impl WorkerRendezvous {
    fn arrive(&self, worker: &str, cwd: &Path, timeout: Option<Duration>) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        state
            .workers
            .push((worker.into(), cwd.into(), std::time::Instant::now(), None));
        self.ready.notify_all();
        if let Some(timeout) = timeout {
            // The peer still has to prepare its private worktree before entering
            // this runner. Wait for its arrival, with a generous deadlock bound.
            // A timeout notification alone is not proof the predicate is false:
            // the other Worker may have arrived while this lock was reacquired.
            let (observed, _) = self
                .ready
                .wait_timeout_while(state, timeout, |state| {
                    state.workers.len() < 2 && state.failure.is_none()
                })
                .unwrap();
            state = observed;
            if state.workers.len() < 2 && state.failure.is_none() {
                state.failure =
                    Some(format!(
                    "fake Worker `{worker}` timed out waiting for its peer; arrived Workers: {:?}",
                    state.workers.iter().map(|entry| &entry.0).collect::<Vec<_>>()
                ));
                self.ready.notify_all();
            }
        }
        // Return the error normally so callers panic only after dropping the
        // guard. A failed rendezvous must never poison the sibling's mutex.
        if let Some(failure) = &state.failure {
            bail!("{failure}");
        }
        Ok(())
    }

    fn run<T>(&self, worker: &str, run: impl FnOnce() -> T) -> T {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
            Ok(output) => {
                let mut state = self.state.lock().unwrap();
                if let Some(entry) = state.workers.iter_mut().find(|entry| entry.0 == worker) {
                    entry.3 = Some(std::time::Instant::now());
                }
                output
            }
            Err(payload) => {
                let detail = payload
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| payload.downcast_ref::<&str>().copied())
                    .unwrap_or("unspecified panic payload");
                let mut state = self.state.lock().unwrap();
                state
                    .failure
                    .get_or_insert_with(|| format!("fake Worker `{worker}` panicked: {detail}"));
                drop(state);
                self.ready.notify_all();
                // Preserve the real controller's panic/containment path, but
                // surface this original diagnostic before result assertions.
                std::panic::resume_unwind(payload)
            }
        }
    }

    pub(super) fn check(&self) -> Result<()> {
        if let Some(failure) = &self.state.lock().unwrap().failure {
            bail!("isolated Worker fixture failed: {failure}");
        }
        Ok(())
    }
}

#[test]
fn worker_rendezvous_timeout_preserves_failure_without_poisoning() {
    let rendezvous = WorkerRendezvous::default();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rendezvous.run("worker", || {
            rendezvous
                .arrive("worker", Path::new("worker"), Some(Duration::ZERO))
                .unwrap();
        });
    }));
    assert!(panic.is_err());
    assert!(!rendezvous.state.is_poisoned());
    let failure = rendezvous.check().unwrap_err().to_string();
    assert!(failure.contains("fake Worker `worker` timed out waiting for its peer"));
    let peer_error = rendezvous
        .arrive("worker-two", Path::new("worker-two"), Some(Duration::ZERO))
        .unwrap_err();
    assert!(failure.contains(&peer_error.to_string()));
    assert_eq!(rendezvous.check().unwrap_err().to_string(), failure);
}

#[test]
fn worker_rendezvous_peer_panic_wakes_waiting_worker() {
    let rendezvous = WorkerRendezvous::default();
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            rendezvous.arrive("worker", Path::new("worker"), Some(Duration::from_secs(60)))
        });
        let (state, _) = rendezvous
            .ready
            .wait_timeout_while(
                rendezvous.state.lock().unwrap(),
                Duration::from_secs(60),
                |state| state.workers.is_empty(),
            )
            .unwrap();
        let arrived = state.workers.len();
        drop(state);
        assert_eq!(arrived, 1);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rendezvous.run("worker-two", || panic!("injected peer panic"));
        }));
        assert!(panic.is_err());
        let failure = waiting.join().unwrap().unwrap_err().to_string();
        assert_eq!(
            failure,
            "fake Worker `worker-two` panicked: injected peer panic"
        );
    });
    assert!(!rendezvous.state.is_poisoned());
}

#[test]
fn isolated_fixture_worker_panic_reports_before_settlement_assertions() {
    let error = driver_fixture("managed-cycle-isolated-fixture-panic").unwrap_err();
    assert_eq!(
        error.to_string(),
        "isolated Worker fixture failed: fake Worker `worker` panicked: injected isolated Worker fixture panic"
    );
}

const INVALID_CONTINUATION_CASES: [&str; 8] = [
    "continuation-missing",
    "continuation-duplicate",
    "continuation-forged-id",
    "continuation-forged-summary",
    "continuation-wrong-attempt-artifact",
    "continuation-missing-journal",
    "continuation-restored",
    "continuation-oversize",
];

struct GrokBinaryEnvironmentGuard {
    previous: Option<std::ffi::OsString>,
}

impl GrokBinaryEnvironmentGuard {
    fn install(program: &Path) -> (std::sync::MutexGuard<'static, ()>, Self) {
        let lock = GROK_BINARY_ENVIRONMENT_LOCK
            .lock()
            .expect("lock Grok binary environment");
        let previous = std::env::var_os("MARS_GROK_BIN");
        std::env::set_var("MARS_GROK_BIN", program);
        (lock, Self { previous })
    }
}

impl Drop for GrokBinaryEnvironmentGuard {
    fn drop(&mut self) {
        match self.previous.take() {
            Some(previous) => std::env::set_var("MARS_GROK_BIN", previous),
            None => std::env::remove_var("MARS_GROK_BIN"),
        }
    }
}

// Real managed resources and the existing prepare/collect boundary, with an
// injected deterministic runner. No provider process or native subagent runs.
pub(super) fn driver_fixture(case: &str) -> Result<()> {
    driver_fixture_with_scheduler(case, None)
}

pub(super) fn fixture_selection_profile(
    plan: &SupervisorPlan,
    selection_decisions: Vec<SupervisorSelectionEvent>,
) -> RoleEconomicsProfile {
    let mut profile = plan.effective_role_economics_profile();
    profile.execution = Some(SupervisorExecutionMetadata {
        assignment_count: plan.assignments.len(),
        started_assignment_count: 0,
        completed_assignment_count: 0,
        concurrency: SupervisorConcurrencyReport {
            configured_max_concurrent_children: 1,
            policy_input_observation: ProcessObservation::NotProcessObservable,
            policy_input: None,
            policy_input_details: None,
            policy_input_unavailable_reason: Some("selector evidence fixture".into()),
            achieved_max_concurrent_children: 0,
            achieved_mean_concurrent_children: None,
            achieved_mean_observation: ProcessObservation::NotProcessObservable,
            achieved_mean_unavailable_reason: Some("selector evidence fixture".into()),
        },
        role_bindings: BTreeMap::new(),
        assignment_effort_bindings: Vec::new(),
        budget_degradations: Vec::new(),
        assignment_selection_ledger: build_assignment_selection_ledger(
            plan,
            &selection_decisions,
            SupervisorRuntime::Codex,
        ),
        selection_decisions,
        accepted_task_cost: None,
        accepted_task_cost_cohorts: None,
        usage: SupervisorExecutionUsageReport {
            total_usage: None,
            total_cost_usd: None,
            usage_complete: false,
            observation: RoleUsageObservation::NotProcessObservable,
            unavailable_reason: Some("selector evidence fixture".into()),
        },
    });
    profile
}

fn driver_fixture_with_scheduler(case: &str, scheduler: Option<(usize, bool)>) -> Result<()> {
    let case = case.to_owned();
    // The unoptimized nested driver can exceed the default test thread stack.
    std::thread::Builder::new()
        .name("driver-fixture".into())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || run_driver_fixture(&case, scheduler))?
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn run_driver_fixture(case: &str, scheduler: Option<(usize, bool)>) -> Result<()> {
    let attached_capture = matches!(
        case,
        "attached-capture-success"
            | "attached-capture-panic"
            | "attached-capture-unquiescent"
            | "attached-capture-errors"
    );
    let bound_parent = case.starts_with("bound-");
    let unbound_parent = !case.starts_with("managed-cycle-") && !attached_capture && !bound_parent;
    let _cam_authority = (attached_capture || bound_parent || unbound_parent).then(|| {
        crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
            None,
        )
    });
    let isolated = case.starts_with("managed-cycle-isolated-")
        || case.starts_with("managed-cycle-process-isolated-");
    let managed_process = case.starts_with("managed-cycle-process-");
    let interrupted_worker = case.starts_with("managed-cycle-isolated-interrupted-");
    let clean_budget_stop = case == super::isolated_worker_evidence_tests::CLEAN_BUDGET_STOP_CASE;
    let observed_alive_after_worker_stop = AtomicBool::new(false);
    let third_worker_prepared = Arc::new(AtomicBool::new(false));
    let capacity_worker = case.starts_with("managed-cycle-isolated-capacity-");
    let capacity_serial = case == "continuation-capacity-retry";
    let grok_continuation = case == "continuation-grok-happy";
    let weekly_selector = matches!(
        case,
        "managed-cycle-isolated-weekly-chained" | "managed-cycle-isolated-weekly-launch-binding"
    );
    let temp = tempfile::tempdir()?;
    let repo = temp.path().join("repo");
    WorktreeManager::init_repository(&repo, "main")?;
    fs::create_dir(repo.join("src"))?;
    fs::write(
        repo.join("src/lib.rs"),
        if scheduler.is_some() {
            "pub mod shared { pub fn selected() {} }\n"
        } else {
            "pub fn selected() {}\n"
        },
    )?;
    if isolated || managed_process {
        fs::write(repo.join("src/other.rs"), "pub fn other() {}\n")?;
    }
    if clean_budget_stop {
        fs::write(repo.join("src/third.rs"), "pub fn third() {}\n")?;
    }
    let git = crate::git_repository::open(&repo)?;
    // Every nested writable-child fixture must have a local materialization author.
    let mut local = git2::Config::open(&git.commondir().join("config"))?;
    local.set_str("user.name", "Fixture Owner")?;
    local.set_str("user.email", "fixture@example.invalid")?;
    let mut index = git.index()?;
    index.add_path(Path::new("src/lib.rs"))?;
    if isolated || managed_process {
        index.add_path(Path::new("src/other.rs"))?;
    }
    if clean_budget_stop {
        index.add_path(Path::new("src/third.rs"))?;
    }
    index.write()?;
    let tree = git.find_tree(index.write_tree()?)?;
    let signature = git2::Signature::now("test", "test@example.invalid")?;
    git.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])?;
    let protected_index = fs::read(git.path().join("index"))?;
    let mut parent: OrchestratorAssignment = serde_json::from_value(json!({
        "id":"parent", "phase":"execution", "role":"child_orchestrator",
        "assigned_paths":["src"], "task":"parent task",
        "worker_assignments":[{"id":"worker", "role":"worker",
            "assigned_paths":["src/lib.rs"], "task":"worker task", "report_path":"worker.json"}]
    }))?;
    if case.starts_with("continuation-")
        || case.starts_with("bound-")
        || case.starts_with("managed-cycle-")
    {
        let mut second = parent.worker_assignments[0].clone();
        second.id = "worker-two".into();
        second.report_path = Some("worker-two.json".into());
        if isolated || managed_process {
            second.assigned_paths = vec!["src/other.rs".into()];
        }
        parent.worker_assignments.push(second);
    }
    if clean_budget_stop {
        let mut third = parent.worker_assignments[0].clone();
        third.id = "worker-three".into();
        third.report_path = Some("worker-three.json".into());
        third.assigned_paths = vec!["src/third.rs".into()];
        parent.worker_assignments.push(third);
    }
    if managed_process {
        parent.task =
            Some("Implement first() returning 40 and other::second() returning first() + 2".into());
        parent.worker_assignments[0].task = Some(
            "Add first() -> u32 returning 40 and expose the other module in src/lib.rs".into(),
        );
        parent.worker_assignments[1].task =
            Some("Add second() -> u32 returning crate::first() + 2 in src/other.rs".into());
    }
    if scheduler.is_some() {
        parent.semantic_modules = vec!["shared".into()];
    }
    let worker: OrchestratorAssignment = serde_json::from_value(json!({
        "id":"worker", "phase":"execution", "role":"worker",
        "assigned_paths":["src/lib.rs"], "task":"worker task", "worker_assignments":[]
    }))?;
    let mut worker_two = worker.clone();
    worker_two.id = "worker-two".into();
    if isolated || managed_process {
        worker_two.assigned_paths = vec!["src/other.rs".into()];
    }
    let mut worker_three = worker.clone();
    worker_three.id = "worker-three".into();
    worker_three.assigned_paths = vec!["src/third.rs".into()];
    let mut plan: SupervisorPlan = serde_json::from_value(json!({
        "version":SUPERVISOR_SCHEMA_VERSION, "task":"nested driver fixture",
        "max_depth":2, "max_child_assignments": if case.starts_with("managed-cycle-") { 2 } else { 1 }, "max_child_retries":0,
        "max_gate_corrections":0, "child_timeout_seconds":10,
        "semantic_coordination":"off", "assignments":[parent],
        "role_models":{
            "child_orchestrator":{"model":"gpt-6.1-sol", "reasoning_effort":"high"},
            "worker":{"model":"gpt-6.1-sol", "reasoning_effort": if case.starts_with("managed-cycle-") { "xhigh" } else { "high" }},
            "auditor":{"model":"gpt-6.1-sol", "reasoning_effort":"high"}
        }
    }))?;
    if clean_budget_stop {
        plan.max_child_assignments = 3;
    }
    if scheduler.is_some() {
        plan.semantic_coordination = SemanticCoordinationMode::Block;
    }
    if managed_process {
        plan.max_depth = 3;
        plan.max_child_assignments = 3;
        plan.child_timeout_seconds = 30;
        if case.starts_with("managed-cycle-process-isolated-second-cycle") {
            plan.max_gate_corrections = 1;
        }
        plan = validate_supervisor_plan(
            plan,
            SupervisorPlanMetadata {
                assignment_schedule: vec![AssignmentScheduleEntry {
                    assignment_id: parent.id.clone(),
                    parent_assignment_id: None,
                    depth: 2,
                    flattened_index: 0,
                }],
                ..Default::default()
            },
        )?
        .0;
    }
    let run_id =
        if case.starts_with("managed-cycle-") || attached_capture || bound_parent || unbound_parent
        {
            RunId::new(format!(
                "nested-driver-test-{}",
                crate::artifacts::state_auth::random_identifier()?
            ))?
        } else {
            RunId::new("nested-driver-test")?
        };
    #[cfg(target_os = "linux")]
    if case.starts_with("managed-cycle-") || attached_capture || bound_parent || unbound_parent {
        crate::account_authority::record_observed_codex_selection(
            Some(run_id.as_str()),
            crate::account_authority::CODEX_CLI_PROVIDER_ID,
            Some("nested-driver-fixture-authority".into()),
            Some(
                &coding_agent_manager_lib::account_authority::SelectedAccountBinding {
                    provider_id: crate::account_authority::CODEX_CLI_PROVIDER_ID.into(),
                    account_id: "nested-driver-fixture-account".into(),
                    account_incarnation: "nested-driver-fixture-incarnation".into(),
                    selection_revision: 1,
                },
            ),
        );
    }
    let manager = WorktreeManager::new(&repo);
    let worktree = manager.create(crate::worktree::WorktreeCreateOptions {
        agent_id: parent.id.clone(),
        branch: None,
        base: None,
        worktree_root: Some(temp.path().join("worktrees")),
    })?;
    let lease = manager.acquire_write_execution_lease(&parent.id)?;
    let sync_store = SyncStore::open(&repo)?;
    let semantic_store = SemanticIntentStore::open(&repo)?;
    let claim = sync_store.claim_paths_for_run(&run_id, &parent.id, &parent.assigned_paths)?;
    let cancellation = ProcessCancellation::new();
    let preflight = AssignmentExecutionPreflight {
        nested_turn_attempt: std::sync::atomic::AtomicUsize::new(0),
        journal_parent_id: run_id.as_str(),
        environment_requirements: Vec::new(),
        semantic_token: None,
        child_base_head: current_head_oid(&worktree.path)?,
        mandatory_worktree_controls: provision_mandatory_worktree_controls(&worktree.path)?,
        worktree: worktree.clone(),
        worktree_write_lease: Some(lease),
        primary_scope_baseline: None,
        claim: claim.clone(),
        managed_process_cancellation: sync_store
            .managed_process_cancellation_for_claim(claim.token, &cancellation)?,
        assignment: parent.clone(),
        _semantic_block_turn: None,
    };
    let options = SupervisorRunOptions {
        repo: repo.clone(),
        plan_file: temp.path().join("plan.json"),
        run_id: run_id.clone(),
        parent_node: None,
        codex_bin: "never-invoke-provider".into(),
        runtime: SupervisorRuntime::Codex,
        allow_dirty_primary: false,
        allow_live_run_collision: false,
        development_codex_network: false,
        admission_overrides: Default::default(),
        budget_overrides: Default::default(),
        budget_max_duration_seconds: None,
        machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
            config: temp.path().join("unused-retention.json"),
            root_id: "runtime".into(),
            owner: "mars-supervise".into(),
            correction_correlation_id: run_id.as_str().into(),
        }),
    };
    let grok_program = temp.path().join("pinned-grok");
    let (_grok_environment_lock, _grok_environment_guard) = if grok_continuation {
        fs::write(&grok_program, "#!/bin/sh\nexit 99\n")?;
        #[cfg(unix)]
        fs::set_permissions(&grok_program, fs::Permissions::from_mode(0o755))?;
        let (lock, guard) = GrokBinaryEnvironmentGuard::install(&grok_program);
        (Some(lock), Some(guard))
    } else if weekly_selector {
        let (lock, guard) = GrokBinaryEnvironmentGuard::install(&grok_program);
        (Some(lock), Some(guard))
    } else {
        (None, None)
    };
    if grok_continuation {
        crate::account_authority::admit_grok_run_account_binding(
            run_id.as_str(),
            Some(crate::account_authority::FrozenGrokSelectedBinding {
                authority_socket: None,
                authority_id: Some("nested-grok-authority".into()),
                provider_id: crate::account_authority::GROK_CLI_PROVIDER_ID.into(),
                account_id: "nested-grok-account".into(),
                account_incarnation: "nested-grok-incarnation".into(),
                selection_revision: 1,
            }),
        );
    }
    let mut writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        run_id.clone(),
        "nested-driver-test",
    )?;
    let run_dir = writer.run_dir().to_path_buf();
    let dirs = RunDirs::for_writer(&writer);
    write_worker_schema(&mut writer, Path::new("schemas/worker-report.schema.json"))?;
    write_codex_worker_schema(
        &mut writer,
        Path::new("schemas/worker-report.codex-output.schema.json"),
    )?;
    write_orchestrator_schema(
        &mut writer,
        Path::new("schemas/orchestrator-review-report.schema.json"),
    )?;
    write_codex_orchestrator_schema(
        &mut writer,
        Path::new("schemas/orchestrator-review-report.codex-output.schema.json"),
    )?;
    write_auditor_schema(&mut writer, Path::new("schemas/auditor-report.schema.json"))?;
    let schedule = vec![AssignmentScheduleEntry {
        assignment_id: parent.id.clone(),
        parent_assignment_id: None,
        depth: if managed_process { 2 } else { 1 },
        flattened_index: 0,
    }];
    super::super::messaging_bridge::initialize_supervisor_messaging_session(
        &mut writer,
        &plan,
        &SupervisorPlanMetadata {
            assignment_schedule: schedule.clone(),
            ..Default::default()
        },
    )?;
    let weekly_claim = case == super::managed_parent_controller_tests::WEEKLY_RELEASE_CASE;
    let stale_coordinator =
        case == super::managed_parent_controller_tests::STALE_COORDINATOR_RESERVE_CASE;
    let _account_routes = if weekly_selector || weekly_claim || stale_coordinator {
        use crate::account_admission::CoordinatorAccountAdmission;
        use crate::peer_quota::authority::PeerQuotaClient;
        use crate::supervise::account_quota::{
            bind_shared_account_routes, tests::fixture_with_staleness, SharedAccountRoute,
        };

        let (directory, store, source) = fixture_with_staleness(100, 3_600);
        let current = SharedAccountRoute {
            runtime: "codex".into(),
            admission: source.admission.clone(),
        };
        let route = |runtime: &str, account_id| -> Result<_> {
            Ok(SharedAccountRoute {
                runtime: runtime.into(),
                admission: CoordinatorAccountAdmission::new(
                    PeerQuotaClient::CoordinatorLocal(store.clone()),
                    account_id,
                    11,
                    10,
                )?,
            })
        };
        let routes = if stale_coordinator {
            vec![current]
        } else if weekly_claim {
            vec![current, source]
        } else {
            vec![current, route("cursor", 2)?, route("grok", 3)?]
        };
        let guard = bind_shared_account_routes(routes)?;
        Some((directory, guard))
    } else {
        None
    };
    let mut ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: (interrupted_worker || clean_budget_stop || managed_process).then_some(65_000),
        ..Default::default()
    })?;
    let (worker_finished_tx, worker_finished_rx) = std::sync::mpsc::sync_channel(1);
    let worker_finished_rx = Mutex::new(worker_finished_rx);
    let _worker_finished_hook = clean_budget_stop.then(|| {
        let third_worker_prepared = Arc::clone(&third_worker_prepared);
        install_budget_admission_test_hook(
            run_id.as_str(),
            Arc::new(move |stage, owner| {
                if stage == "isolated_worker_finished" && owner == "worker" {
                    worker_finished_tx.send(()).unwrap();
                }
                if stage == "preparing" && owner == "worker-three" {
                    third_worker_prepared.store(true, Ordering::Release);
                }
            }),
        )
    });
    let metadata = AssignmentMetadata::new();
    let consultant = SupervisorConsultantPlan::default();
    // Bind the existing checkpoint writer for completion-failure cases before
    // preparation creates non-resumable scratches.
    let checkpoint_failure = case == "managed-cycle-retained-checkpoint-error"
        || case == super::isolated_worker_evidence_tests::CHECKPOINT_FAILURE_CASE;
    let mut checkpoint = if checkpoint_failure {
        Some(SupervisorCheckpointWriter::create(
            &repo,
            SupervisorCheckpointPreparation::new(
                &run_id,
                &current_head_oid(&repo)?,
                normalized_supervisor_plan_sha256(
                    &plan,
                    &consultant,
                    &metadata,
                    &SupervisorPlanMetadata {
                        assignment_schedule: schedule.clone(),
                        ..Default::default()
                    },
                )?,
                1,
                &plan,
                writer.resume_binding()?,
                ledger.report()?,
            ),
        )?)
    } else {
        None
    };
    let mut journal = initialize_orchestration_event_journal(&repo, &run_id, None);
    let mut kpis = AutonomyKpiCollector::default();
    let artifacts = Mutex::new(SharedSupervisorArtifacts {
        writer: &mut writer,
        journal: &mut journal,
        autonomy_kpis: &mut kpis,
        checkpoint: checkpoint.as_mut(),
    });
    if checkpoint_failure {
        record_assignment_started_checkpoint(&artifacts, &parent, 0, &ledger)?;
    }
    let budget_config = SupervisorBudgetConfig {
        worker_live_token_limits: if managed_process {
            BTreeMap::from([("worker".into(), 1_000), ("worker-two".into(), 1_000)])
        } else {
            BTreeMap::new()
        },
        role_token_reservations: BTreeMap::from([
            (
                AgentRole::ChildOrchestrator,
                if interrupted_worker { 4_000 } else { 2 },
            ),
            (
                AgentRole::Worker,
                if interrupted_worker { 1_000 } else { 2 },
            ),
        ]),
        ..Default::default()
    };
    if clean_budget_stop {
        super::super::scheduler::configure_coordinator_dispatch_budget(
            &ledger,
            &budget_config,
            plan.assignments.iter(),
            plan.review_lenses.len(),
            2,
        )?;
        assert!(ledger.has_planned_dispatches()?);
    }
    let guide = SupervisorFieldGuidePrompt::empty()?;
    let catalog =
        RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-6.1-sol"])?);
    // This fixture exercises the actual loaded selector and controller path.
    // Its policy preferences are test inputs, not product effort defaults.
    let mut weekly_selector_state = None;
    let _routing_policy = if isolated {
        use crate::selection::routing_policy::{bind_routing_policy, load_routing_policy};
        let mut frozen = load_routing_policy(&repo)?;
        frozen.policy.objective.effort_distance_weight = 1_000_000_000_000;
        let mut worker_preference = frozen.policy.default_role.clone();
        worker_preference.preferred_effort = Some(crate::selection::ReasoningEffort::Xhigh);
        frozen
            .policy
            .role_preferences
            .insert("worker".into(), worker_preference);
        let mut parent_preference = frozen.policy.default_role.clone();
        parent_preference.preferred_effort = Some(crate::selection::ReasoningEffort::High);
        frozen
            .policy
            .role_preferences
            .insert("child_orchestrator".into(), parent_preference);
        frozen.sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&frozen.policy)?);
        // The parent coordinates these authored terminal Workers; it is not a
        // third independent task, and their disjoint scopes remain separate.
        let assignments = plan
            .assignments
            .iter()
            .flat_map(|parent| {
                parent.worker_assignments.iter().map(move |worker| {
                    Ok(crate::planning::TaskAssignmentProposal {
                        id: worker.id.clone(),
                        task: worker
                            .task
                            .clone()
                            .context("isolated fixture requires its authored Worker task")?,
                        fragment_ids: vec![worker.id.clone()],
                        assigned_paths: worker.assigned_paths.clone(),
                        semantic_symbols: worker.semantic_symbols.clone(),
                        semantic_modules: worker.semantic_modules.clone(),
                        decision_dependencies: parent
                            .decision_refs
                            .iter()
                            .map(|reference| reference.question_key().to_owned())
                            .collect(),
                    })
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let disjointness = crate::planning::task_assignment_disjointness(&assignments)?;
        let proposal = crate::planning::TaskDecompositionProposal {
            fragments: assignments
                .iter()
                .map(|assignment| crate::planning::TaskSpecFragment {
                    id: assignment.id.clone(),
                    text: assignment.task.clone(),
                })
                .collect(),
            assignments,
            coverage_gaps: Vec::new(),
            diagnostics: Default::default(),
            disjointness,
        };
        let assessment =
            super::super::task_routing::assess_task_routing(&plan.task, &proposal, &frozen)?;
        let guard = bind_routing_policy(Some(frozen))?;
        plan.role_models.clear();
        let admission = SupervisorAdmissionPolicyInput::resolve_with_quota(
            &repo,
            2,
            SupervisorAdmissionConfig::default(),
            options.admission_overrides,
            None,
        )?;
        let selected =
            super::super::selection_bridge::initialize_supervisor_selection_with_assessment(
                &mut plan,
                SupervisorRuntime::Codex,
                &catalog,
                &admission,
                &super::super::selection_bridge::AdvertisedCatalogSet::empty(),
                Some(&crate::objective_profile::default_resolved_objective_profile()?),
                super::super::selection_bridge::SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&assessment),
            )?;
        assert!(
            selected.selection_preflight_failure.is_none(),
            "fixture selector refused: {:?}",
            selected.selection_preflight_failure
        );
        if weekly_selector {
            weekly_selector_state = Some(
                super::super::selection_bridge::tests::weekly_continuation_selector_fixture(
                    &selected.decisions,
                    &mut ledger,
                    &repo,
                    run_id.as_str(),
                    case == "managed-cycle-isolated-weekly-launch-binding",
                )?,
            );
        }
        Some(guard)
    } else {
        None
    };
    if capacity_worker {
        // Keep the fixture's real loaded selector binding, replacing only this
        // synthetic runner's Worker runtime. No provider or credential is used.
        let mut authorizations = routing_policy::captured_selected_authorizations();
        authorizations
            .get_mut("worker")
            .context("selected Worker fixture binding")?
            .runtime = "vibe".into();
        routing_policy::install_selected_authorizations(authorizations);
    }
    let parent_running = AtomicBool::new(false);
    let calls = Mutex::new(Vec::new());
    let managed_parent_turns = AtomicUsize::new(0);
    let captured_worker_reports = Mutex::new(Vec::<WorkerReport>::new());
    let captured_worker_claims = Mutex::new(Vec::new());
    let overlapping_workers = WorkerRendezvous::default();
    let run_fixture = |command: &ExternalAgentCommand,
                       runner_cancellation: &ProcessCancellation,
                       _: Option<ExternalPreActionReviewRuntime<'_>>| {
        let subject = if command.agent_lifecycle.as_ref().unwrap().task_id == "parent" {
            assert!(!parent_running.swap(true, Ordering::SeqCst));
            &parent
        } else {
            let identity = command.agent_lifecycle.as_ref().unwrap();
            let subject = match identity.task_id.as_str() {
                "worker-two" => &worker_two,
                "worker-three" => &worker_three,
                _ => &worker,
            };
            assert!(
                !parent_running.load(Ordering::SeqCst),
                "overlapping parent and worker"
            );
            assert_eq!(command.reasoning_effort.as_deref(), Some("xhigh"));
            if isolated {
                let launch = command
                    .assignment_messaging_launch()
                    .expect("worker assignment messaging launch");
                assert_eq!(identity.run_id, run_id.as_str());
                assert_eq!(identity.task_id, subject.id);
                assert!(launch.environment_for(run_id.as_str(), &subject.id).is_ok());
                assert!(launch.environment_for("foreign-run", &subject.id).is_err());
                assert!(launch.environment_for(run_id.as_str(), &parent.id).is_err());
                assert!(command
                    .verify_assignment_messaging_protocol_instructions()
                    .is_ok());
                assert!(!command.codex_managed_worker_requests_enabled());
                assert!(!command.codex_managed_readonly_continuation_enabled());
            } else {
                assert!(command.assignment_messaging_launch().is_none());
            }
            subject
        };
        let invocation = {
            let mut calls = calls.lock().unwrap();
            calls.push(subject.id.clone());
            calls.iter().filter(|id| *id == &subject.id).count()
        };
        if case == "managed-cycle-isolated-fixture-panic" && subject.id == "worker" {
            panic!("injected isolated Worker fixture panic");
        }
        if attached_capture || ((bound_parent || unbound_parent) && subject.id == "parent") {
            let identity = command.agent_lifecycle.as_ref().unwrap();
            assert_eq!(identity.run_id, run_id.as_str());
            assert_eq!(identity.task_id, parent.id);
            assert_eq!(identity.role, "child_orchestrator");
            assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
            assert!(command.codex_native_delegation_is_disabled());
            assert!(command.codex_managed_worker_requests_enabled());
            assert!(!command.codex_managed_readonly_continuation_enabled());
            assert!(command.worker_journal_artifacts.is_empty());
            let launch = command
                .assignment_messaging_launch()
                .expect("attached managed parent inbox launch");
            assert!(launch.environment_for(run_id.as_str(), &parent.id).is_ok());
            assert!(launch.environment_for("foreign-run", &parent.id).is_err());
            assert!(launch.environment_for(run_id.as_str(), &worker.id).is_err());
            command
                .verify_assignment_messaging_protocol_instructions()
                .expect("attached managed parent inbox protocol instructions");
        }
        if case == "attached-capture-panic" && subject.id == "parent" {
            panic!("attached parent runner panicked");
        }
        let parent_claim = if scheduler.is_some() {
            let claims = sync_store.snapshot().unwrap();
            assert_eq!(claims.len(), 1);
            assert_eq!(claims[0].agent_id, "parent");
            assert_eq!(semantic_store.snapshot().unwrap().len(), 1);
            claims[0].clone()
        } else {
            claim.clone()
        };
        let launch_claim = if isolated && subject.id != "parent" {
            assert_ne!(
                command.cwd, worktree.path,
                "isolated worker borrowed parent worktree"
            );
            let claims = sync_store.snapshot().unwrap();
            assert!(
                claims.contains(&claim),
                "parent union authority was released"
            );
            let child = claims
                .into_iter()
                .find(|entry| entry.agent_id == subject.id)
                .unwrap();
            assert_eq!(child.paths, subject.assigned_paths);
            let mut captured_claims = captured_worker_claims.lock().unwrap();
            if !captured_claims.contains(&child) {
                captured_claims.push(child.clone());
            }
            drop(captured_claims);
            overlapping_workers
                .arrive(
                    &subject.id,
                    &command.cwd,
                    (!interrupted_worker && !capacity_worker).then_some(Duration::from_secs(60)),
                )
                .unwrap_or_else(|error| panic!("{error:#}"));
            // Recheck the held read-only source after the overlap rendezvous.
            assert_eq!(
                fs::read_to_string(worktree.path.join("src/lib.rs")).unwrap(),
                "pub fn selected() {}\n"
            );
            if case == "managed-cycle-isolated-cancel-both" {
                runner_cancellation.cancel();
            }
            child
        } else {
            assert_eq!(command.cwd, worktree.path);
            if isolated
                && subject.id == "parent"
                && command.codex_managed_readonly_continuation_enabled()
            {
                let mut children = captured_worker_claims.lock().unwrap().clone();
                if case.starts_with("managed-cycle-process-isolated-second-cycle")
                    && children.len() == 2 * parent.worker_assignments.len()
                {
                    // The second cycle's final parent holds only that cycle's Worker claims.
                    children = children.split_off(parent.worker_assignments.len());
                }
                assert!(
                    children.len() == parent.worker_assignments.len(),
                    "isolated final parent requires every captured worker claim"
                );
                let mut expected = vec![claim.clone()];
                expected.extend(children);
                expected.sort_by(|left, right| left.agent_id.cmp(&right.agent_id));
                let mut observed = sync_store.snapshot().unwrap();
                observed.sort_by(|left, right| left.agent_id.cmp(&right.agent_id));
                assert!(
                    observed == expected,
                    "isolated final parent lost the exact held claim set"
                );
            } else {
                assert!(
                    sync_store.snapshot().unwrap() == vec![parent_claim.clone()],
                    "initial parent or serial runner lost the exact parent claim"
                );
            }
            parent_claim
        };
        let mut simulated = command.clone();
        simulated.model = None;
        let mut fake_subject = subject.clone();
        if (case.starts_with("managed-cycle-")
            || attached_capture
            || bound_parent
            || unbound_parent)
            && subject.id == "parent"
        {
            fake_subject.worker_assignments.clear();
        }
        if case.starts_with("managed-cycle-") && subject.id != "parent" {
            assert_eq!(
                command.workspace_access,
                WorkspaceAccess::ReadWrite,
                "managed-cycle worker launch must be read-write"
            );
            assert_eq!(
                command.writable_launch_target,
                crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree,
                "managed-cycle worker launch must target the managed child worktree"
            );
            if case == "managed-cycle-worker-preflight-failure" {
                // Deliberately refuse an otherwise admitted Worker before launch.
                // The already-returned parent must still be imported and cleaned.
                let mut refused = command.clone();
                refused.worker_journal_artifacts.clear();
                return crate::external_agent::run_external_agent(&refused);
            }
            crate::external_agent::prepare_managed_child_git_boundary_for_test(&command.cwd)
                .expect(
                    "managed-cycle worker fixture failed to prepare the private child Git boundary",
                );
        }
        if isolated
            && !managed_process
            && subject.id == "parent"
            && case != "managed-cycle-isolated-final-ineligible-parent"
        {
            // The real contained runner prepares this boundary for read-only
            // coordination turns too. Acceptance now gates the Worker import
            // on the parent's complete materialization eligibility.
            crate::external_agent::prepare_managed_child_git_boundary_for_test(&command.cwd)
                .expect("isolated parent fixture requires its private Git boundary");
        }
        let mut run = deterministic_fake_child_run(
            &simulated,
            &fake_subject,
            &metadata,
            launch_claim.token.get(),
            scheduler.map(|_| semantic_store.snapshot().unwrap()[0].token.get()),
        )
        .unwrap();
        #[cfg(target_os = "linux")]
        if case.starts_with("managed-cycle-process-") {
            let journal_worktree = if subject.id == "worker" {
                match case {
                    "managed-cycle-process-isolated-journal-parent" => Some(worktree.path.clone()),
                    "managed-cycle-process-isolated-journal-sibling" => Some(
                        overlapping_workers
                            .state
                            .lock()
                            .unwrap()
                            .workers
                            .iter()
                            .find(|entry| entry.0 == "worker-two")
                            .expect("both isolated Workers arrived")
                            .1
                            .clone(),
                    ),
                    _ => None,
                }
            } else {
                None
            };
            let run = super::managed_parent_process_tests::run(
                case,
                command,
                runner_cancellation,
                &run,
                &captured_worker_reports,
                journal_worktree.as_deref(),
            )
            .unwrap_or_else(|error| panic!("contained fixture failed: {error:#}"));
            if subject.id == "parent" {
                parent_running.store(false, Ordering::SeqCst);
            }
            return run;
        }
        let preserved_journals = run.worker_journal_artifacts().to_vec();
        if case == "attached-capture-success"
            || case == "attached-capture-errors"
            || case.starts_with("managed-cycle-")
            || (bound_parent && subject.id == "parent")
        {
            run.stdout = crate::external_agent::CapturedOutput::from_captured_bytes_for_test(
                &crate::process_runner::CapturedBytes::from_bytes_for_test(
                    b"{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":4}}\n"
                        .to_vec(),
                ),
            );
        }
        run.stdout.target_launch_attempted = true;
        if case.starts_with("managed-cycle-") {
            run.replace_worker_journal_artifacts(preserved_journals);
        }
        run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
            crate::process_runner::ContainmentBackend::SystemdUserService,
        ));
        let grok_worker = subject.id != "parent" && grok_continuation;
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(if grok_worker {
            crate::process_runner::SideEffectConfinementProfileKind::ExternalGrok
        } else {
            crate::process_runner::SideEffectConfinementProfileKind::ExternalCodex
        }));
        run.publishable = true;
        run.program_trust = if grok_worker {
            ExternalProgramTrust::ExplicitCustom
        } else {
            ExternalProgramTrust::TrustedSystemCodex
        };
        run.codex_permissions =
            (!grok_worker).then(|| crate::external_agent::CodexPermissionEvidence {
                codex_version: "0.142.3".into(),
                minimum_version: "0.138.0".into(),
                permission_profile: "mars_external_codex".into(),
                workspace_access: command.workspace_access,
                network_enabled: false,
                argv_digest: "fixture".into(),
                executable_identity: "fixture".into(),
            });
        if capacity_serial && subject.id != "parent" {
            vibe_worker::retain_vibe_worker_run_for_test(
                &mut run,
                command,
                subject.id == "worker" && invocation == 1,
            )
            .unwrap();
            if subject.id == "worker" && invocation == 1 {
                return run;
            }
        }
        if subject.id == "parent" {
            if bound_parent {
                run.output_last_message = Some(
                    serde_json::to_vec(&super::bound_parent_turn_tests::yield_report(
                        run_id.as_str(),
                    ))
                    .unwrap(),
                );
            }
            if case.starts_with("yield-") || case.starts_with("continuation-") {
                let mut report = json!({
                    "version":1, "outcome":"yield_workers", "run_id":run_id.as_str(),
                    "parent_id":"parent", "parent_attempt":1,
                    "requests":[{"request_id":"request-1", "worker_id":"worker"}]
                });
                if case.starts_with("continuation-") {
                    report["requests"] = json!([
                        {"request_id":"request-2", "worker_id":"worker-two"},
                        {"request_id":"request-1", "worker_id":"worker"}
                    ]);
                }
                let mut captured = report.clone();
                if case == "yield-forged-capture" {
                    captured["requests"][0]["request_id"] = json!("forged");
                }
                // Path bytes disagree with the held descriptor result. Yield
                // validation must use the latter, including when it is invalid.
                fs::write(
                    &command.output_last_message,
                    serde_json::to_vec(&report).unwrap(),
                )
                .unwrap();
                run.output_last_message = Some(serde_json::to_vec(&captured).unwrap());
            }
            if case.starts_with("managed-cycle-") {
                assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
                assert!(command.codex_native_delegation_is_disabled());
                assert_eq!(
                    command
                        .agent_lifecycle
                        .as_ref()
                        .map(|identity| identity.role.as_str()),
                    Some("child_orchestrator")
                );
                let turn = managed_parent_turns.fetch_add(1, Ordering::SeqCst) + 1;
                if turn == 1 {
                    assert!(command.codex_managed_worker_requests_enabled());
                    let launch = command
                        .assignment_messaging_launch()
                        .expect("managed parent inbox launch");
                    if case == "managed-cycle-lost-reply" {
                        super::managed_parent_controller_tests::submit_worker_request(
                            launch,
                            run_id.as_str(),
                            "r1",
                            "worker",
                            false,
                        )
                        .unwrap();
                    }
                    let requests = if case == "managed-cycle-foreign-yield" {
                        json!([{"request_id":"unacked-foreign","worker_id":"worker"}])
                    } else {
                        json!(parent
                            .worker_assignments
                            .iter()
                            .enumerate()
                            .map(|(ordinal, worker)| {
                                let request = format!("r{}", ordinal + 1);
                                super::managed_parent_controller_tests::submit_worker_request(
                                    launch,
                                    run_id.as_str(),
                                    &request,
                                    &worker.id,
                                    true,
                                )
                                .unwrap();
                                json!({"request_id":request,"worker_id":worker.id})
                            })
                            .collect::<Vec<_>>())
                    };
                    run.output_last_message = Some(
                        serde_json::to_vec(&json!({
                            "version":1, "outcome":"yield_workers",
                            "run_id":run_id.as_str(), "parent_id":"parent", "parent_attempt":1,
                            "requests": requests
                        }))
                        .unwrap(),
                    );
                } else {
                    if case == "managed-cycle-isolated-final-panic"
                        || case == "managed-cycle-final-panic"
                    {
                        panic!("injected unknown final runner result");
                    }
                    assert!(command.assignment_messaging_launch().is_none());
                    assert!(command.codex_managed_readonly_continuation_enabled());
                    assert!(!command.codex_managed_worker_requests_enabled());
                    let mut reports = captured_worker_reports.lock().unwrap().clone();
                    if isolated {
                        reports.sort_by_key(|report| {
                            parent
                                .worker_assignments
                                .iter()
                                .position(|worker| worker.id == report.id)
                                .unwrap()
                        });
                    }
                    let completed_worker_ids: Vec<_> =
                        reports.iter().map(|report| report.id.clone()).collect();
                    let mut report: OrchestratorReviewReport =
                        serde_json::from_slice(run.output_last_message().unwrap()).unwrap();
                    report.worker_reports = reports;
                    report.files_changed = if isolated {
                        vec!["src/lib.rs".into(), "src/other.rs".into()]
                    } else {
                        vec!["src/lib.rs".into()]
                    };
                    report.audit_reports.clear();
                    report.review_lens_aggregate = None;
                    let mut turn =
                        super::parent_continuation_response::final_turn_for_test(command, &report);
                    if case == "managed-cycle-isolated-final-acceptance-forgery" {
                        assert!(report.worker_reports[0].accepted);
                        report.worker_reports[0].accepted = false;
                        turn["report"]["worker_reports"] = json!(report.worker_reports);
                    }
                    if case == "managed-cycle-final-forgery"
                        || case == "managed-cycle-isolated-final-forgery"
                    {
                        turn["worker_report_refs"][0]["assignment_id"] = json!("forged");
                    }
                    run.output_last_message = Some(
                        serde_json::to_vec(&json!({
                            "version":2,
                            "run_id":run_id.as_str(),
                            "parent_id":"parent",
                            "source_parent_attempt":1,
                            "parent_attempt":2,
                            "completed_worker_ids": completed_worker_ids,
                            "turn": turn
                        }))
                        .unwrap(),
                    );
                    if case == "managed-cycle-isolated-final-malformed" {
                        run.output_last_message = Some(b"{invalid final".to_vec());
                    }
                    if matches!(
                        case,
                        "managed-cycle-isolated-weekly-returned"
                            | "managed-cycle-isolated-weekly-returned-with-drift"
                    ) {
                        run.exit_code = Some(1);
                        run.publishable = false;
                        run.output_last_message = None;
                        assert!(!external_process_completed(&run, SupervisorRuntime::Codex));
                        assert!(external_containment_verified(
                            &run,
                            SupervisorRuntime::Codex
                        ));
                        if case.ends_with("with-drift") {
                            fs::write(
                                command.cwd.join("src/lib.rs"),
                                "// unexpected final turn edit\n",
                            )
                            .unwrap();
                        }
                    }
                    if case == "managed-cycle-isolated-final-unknown-containment"
                        || case == "managed-cycle-final-unknown-containment"
                    {
                        run.process_tree = None;
                    }
                }
            }
            parent_running.store(false, Ordering::SeqCst);
        } else if case == "worker-uncertain" {
            run.process_tree = None;
        } else if case.starts_with("bound-evidence-") {
            match case {
                "bound-evidence-edits" | "bound-evidence-second-failure"
                    if case == "bound-evidence-edits" || subject.id == "worker-two" =>
                {
                    fs::write(
                        command.cwd.join("src/lib.rs"),
                        format!("// written by {}\n", subject.id),
                    )
                    .unwrap();
                    let mut report: WorkerReport =
                        serde_json::from_slice(run.output_last_message().unwrap()).unwrap();
                    report.files_changed = vec!["src/lib.rs".into()];
                    report.commands_run = vec![serde_json::from_value(json!({
                        "command":["fixture-edit"], "cwd":command.cwd, "exit_code":0,
                        "status":"succeeded", "timeout_seconds":1, "duration_ms":1, "timed_out":false
                    })).unwrap()];
                    run.output_last_message = Some(serde_json::to_vec(&report).unwrap());
                    let mut captures = run.worker_journal_artifacts().to_vec();
                    captures[0].status = crate::external_agent::WorkerJournalArtifactCaptureStatus::Loaded(
                        serde_json::to_vec(&json!({"command":["fixture-edit"], "cwd":command.cwd,
                            "start_timestamp":"fixture-start", "end_timestamp":"fixture-end", "changed_paths":["src/lib.rs"]})).unwrap());
                    run.replace_worker_journal_artifacts(captures);
                }
                "bound-evidence-forged" | "bound-evidence-widened" => {
                    let mut report: WorkerReport =
                        serde_json::from_slice(run.output_last_message().unwrap()).unwrap();
                    if case == "bound-evidence-forged" {
                        report.id = "forged".into();
                    } else {
                        report.assigned_paths.push("outside".into());
                    }
                    run.output_last_message = Some(serde_json::to_vec(&report).unwrap());
                }
                "bound-evidence-failure" | "bound-evidence-second-failure" => {
                    run.exit_code = Some(1)
                }
                "bound-evidence-cancel-during" => cancellation.cancel(),
                "bound-evidence-unquiescent" => run.process_tree = None,
                _ => {}
            }
        } else if case.starts_with("managed-cycle-") {
            if capacity_worker
                && subject.id == "worker"
                && (invocation == 1 || case.ends_with("exhausted"))
            {
                vibe_worker::retain_vibe_worker_run_for_test(&mut run, command, true).unwrap();
                if case.ends_with("changed") {
                    fs::write(
                        command.cwd.join(&subject.assigned_paths[0]),
                        "// earlier billed turn\n",
                    )
                    .unwrap();
                }
                return run;
            }
            let edited_path = if isolated {
                subject.assigned_paths[0].as_path()
            } else {
                Path::new("src/lib.rs")
            };
            fs::write(
                command.cwd.join(edited_path),
                format!("// written by {}\n", subject.id),
            )
            .unwrap();
            let mut report: WorkerReport =
                serde_json::from_slice(run.output_last_message().unwrap()).unwrap();
            report.files_changed = vec![edited_path.into()];
            report.commands_run = vec![serde_json::from_value(json!({
                "command":["fixture-edit"], "cwd":command.cwd, "exit_code":0,
                "status":"succeeded", "timeout_seconds":1, "duration_ms":1, "timed_out":false
            }))
            .unwrap()];
            run.output_last_message = Some(serde_json::to_vec(&report).unwrap());
            let mut captures = run.worker_journal_artifacts().to_vec();
            captures[0].status = crate::external_agent::WorkerJournalArtifactCaptureStatus::Loaded(
                serde_json::to_vec(&json!({
                    "command":["fixture-edit"], "cwd":command.cwd,
                    "start_timestamp":"fixture-start", "end_timestamp":"fixture-end",
                    "changed_paths":[edited_path]
                }))
                .unwrap(),
            );
            run.replace_worker_journal_artifacts(captures);
            if case == "managed-cycle-isolated-seal-rejection" && subject.id == "worker" {
                report.assigned_paths.push("outside-authority".into());
                run.output_last_message = Some(serde_json::to_vec(&report).unwrap());
            }
            if case == "managed-cycle-isolated-unknown-containment" && subject.id == "worker" {
                run.process_tree = None;
            }
            if case == "managed-cycle-isolated-raw-false" {
                report.accepted = false;
                run.output_last_message = Some(serde_json::to_vec(&report).unwrap());
            }
            captured_worker_reports.lock().unwrap().push(report);
            if capacity_worker {
                vibe_worker::retain_vibe_worker_run_for_test(&mut run, command, false).unwrap();
            }
            if case == "managed-cycle-cancel-after-first" && subject.id == "worker" {
                cancellation.cancel();
            }
        }
        if case == "managed-cycle-worker-unknown-containment" && subject.id == "worker" {
            run.process_tree = None;
        }
        if case == "managed-cycle-worker-unverified-containment" && subject.id == "worker" {
            // The tree is empty but full containment qualification failed.
            // Exercise external_containment_failed independently of the nested
            // unknown-quiescence latch, without weakening the scratch proof.
            assert!(run.scratch_quiescence_verified());
            run.codex_permissions = None;
        }
        if case == "managed-cycle-isolated-worker-malformed" && subject.id == "worker" {
            assert!(external_process_completed(&run, SupervisorRuntime::Codex));
            run.output_last_message = Some(b"{malformed completed Worker".to_vec());
        }
        if interrupted_worker {
            super::isolated_worker_evidence_tests::interrupt_returned_worker(
                case,
                command,
                runner_cancellation,
                subject,
                &mut run,
            );
        }
        if clean_budget_stop && subject.id != "parent" {
            run.retain_live_budget_invocation_for_test(command);
            if subject.id == "worker" {
                super::isolated_worker_evidence_tests::complete_returned_worker_at_grant(
                    command, &mut run,
                );
                assert!(
                    !ledger.dispatch_stopped(),
                    "Worker must exhaust a partitioned grant"
                );
            } else if subject.id == "worker-two" {
                worker_finished_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(60))
                    .expect("the first Worker must settle and finish its budget stop");
                assert!(!runner_cancellation.is_cancelled());
                assert!(!ledger.dispatch_stopped());
                observed_alive_after_worker_stop.store(true, Ordering::Release);
            }
        }
        if case == super::isolated_worker_evidence_tests::JOURNAL_FAILURE_CASE
            && subject.id == "worker"
        {
            fs::create_dir_all(run_dir.join("logs/workers/worker/worker.jsonl")).unwrap();
        }
        if subject.id == "parent" && case == "attached-capture-errors" {
            sync_store.release(claim.token).unwrap();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = artifacts.lock().unwrap();
                panic!("poison supervisor artifacts");
            }));
        }
        if subject.id == "parent" && case == "attached-capture-unquiescent" {
            run.process_tree = None;
        }
        run
    };
    let runner = |command: &ExternalAgentCommand,
                  runner_cancellation: &ProcessCancellation,
                  review: Option<ExternalPreActionReviewRuntime<'_>>| {
        let identity = command.agent_lifecycle.as_ref().unwrap();
        if isolated && identity.task_id != "parent" {
            overlapping_workers.run(&identity.task_id, || {
                run_fixture(command, runner_cancellation, review)
            })
        } else {
            run_fixture(command, runner_cancellation, review)
        }
    };
    let context = AssignmentExecutionContext {
        index: 0,
        concurrent_mode: false,
        plan: &plan,
        requested_plan: &plan,
        budget_config: &budget_config,
        consultant: &consultant,
        assignment_metadata: &metadata,
        assignment: &parent,
        evidence_only_reaudit: None,
        options: &options,
        repo: &repo,
        run_dir: &run_dir,
        dirs: &dirs,
        execution_runtime: SupervisorExecutionRuntime::Verified,
        execution_target: None,
        worktree_creation: if isolated {
            SupervisorWorktreeCreation::VerifiedTestOnly
        } else {
            SupervisorWorktreeCreation::ExistingOnly
        },
        manager: &manager,
        reused: true,
        sync_store: &sync_store,
        semantic_store: &semantic_store,
        prepared_semantic_token: None,
        prepared_semantic_findings: &[],
        prepared_semantic_signals: &[],
        prepared_semantic_failed: false,
        assignment_schedule: &schedule,
        field_guide: &guide,
        serial_semantic_warn_intents: None,
        semantic_block_order: None,
        semantic_block_gate: None,
        artifacts: &artifacts,
        budget_ledger: &ledger,
        budget_policy: {
            let mut policy = AssignmentBudgetPolicy::default();
            policy.worker_dispatch_limit = if isolated && !interrupted_worker && !capacity_worker {
                2
            } else {
                1
            };
            if capacity_worker {
                policy.set_selected_runtime_for_test(AgentRole::Worker, SupervisorRuntime::Vibe);
            }
            if let Some(state) = weekly_selector_state {
                policy.set_selector_state_for_test(state);
            }
            policy
        },
        admission_commit: None,
        runtime_model_catalog: &catalog,
        cancellation: cancellation.clone(),
        external_runner: &runner,
    };
    if let Some((width, release_per_assignment)) = scheduler {
        // The controller fixture's hand-built resources are discarded first.
        // The actual scheduler must prepare its own lease, claim, semantic
        // reservation and populated outcome through the production entrypoint.
        drop(preflight);
        sync_store.release(claim.token)?;
        super::super::scheduler::exercise_quarantined_assignment_schedule(
            &context,
            width,
            release_per_assignment,
            case != "managed-cycle-worker-unverified-containment",
        )?;
        let expected: &[&str] = match case {
            "managed-cycle-worker-unknown-containment" => &["parent", "worker"],
            "managed-cycle-final-panic" => &["parent", "worker", "worker-two", "parent"],
            "managed-cycle-worker-unverified-containment" => &["parent", "worker"],
            _ => bail!("unknown scheduler quarantine fixture"),
        };
        assert_eq!(*calls.lock().unwrap(), expected);
        return Ok(());
    }
    // Keep the real initial-parent endpoint owner alive through collected-turn
    // handoff; a matching launch value alone does not own its journal or service.
    let unbound_binding = if unbound_parent {
        Some(with_supervisor_messaging_session(&run_dir, |factory| {
            factory.worker_request_binding(&run_id, &parent, 1, "generation")
        })?)
    } else {
        None
    };
    let unbound_turn = unbound_binding
        .as_ref()
        .map(|binding| {
            WorkerInboxTurn::new(
                binding.clone(),
                1,
                WorkerInboxResources {
                    repo: &repo,
                    parent: &preflight.assignment,
                    lease: preflight.worktree_write_lease.as_ref().unwrap(),
                    claim: &preflight.claim,
                    claims: &sync_store,
                },
            )
        })
        .transpose()?;
    let unbound_endpoint = unbound_turn
        .as_ref()
        .map(|turn| {
            WorkerInboxEndpoint::start(
                &run_dir,
                turn,
                WorkerRequestInbox::create(
                    crate::artifacts::repository_authenticator_key_only(&repo)?,
                    unbound_binding
                        .as_ref()
                        .context("unbound parent lost its fresh inbox binding")?
                        .clone(),
                )?,
                cancellation.clone(),
            )
        })
        .transpose()?;
    let unbound_launch = unbound_endpoint.as_ref().map(WorkerInboxEndpoint::launch);
    let mut outcome = AssignmentExecutionOutcome::default();
    ISOLATED_TEST_REFUSE_SPAWN.with(|flag| flag.set(case == "managed-cycle-isolated-unstarted"));
    let Some(mut collected) = prepare_and_collect_fixture_parent(
        case,
        &context,
        &preflight,
        &mut outcome,
        &calls,
        &overlapping_workers,
        unbound_launch.as_ref(),
    )?
    else {
        if matches!(
            case,
            "bound-evidence-unquiescent"
                | "managed-cycle-final-panic"
                | "managed-cycle-final-unknown-containment"
        ) {
            assert!(outcome.nested_quiescence_unknown);
            finish_assignment_preflight(&mut outcome, preflight);
            assert!(
                manager.acquire_write_execution_lease(&parent.id).is_err(),
                "unknown serial Worker released the parent write lease"
            );
            assert_eq!(sync_store.snapshot()?, vec![claim.clone()]);
        }
        if isolated {
            assert_eq!(
                fs::read(git.path().join("index"))?,
                protected_index,
                "protected primary index bytes changed"
            );
        }
        if case == "managed-cycle-process-isolated-initial-import-failure" {
            assert!(overlapping_workers.state.lock().unwrap().workers.is_empty());
        } else if isolated
            && !interrupted_worker
            && !capacity_worker
            && case != "managed-cycle-isolated-unstarted"
            && !case.starts_with("managed-cycle-process-isolated-second-cycle")
        {
            let live = overlapping_workers.state.lock().unwrap().workers.clone();
            assert_eq!(live.len(), 2);
            let latest_start = live.iter().map(|entry| entry.2).max().unwrap();
            let first_finish = live
                .iter()
                .map(|entry| entry.3.expect("worker returned"))
                .min()
                .unwrap();
            assert!(
                latest_start < first_finish,
                "independent leased workers had no overlapping live interval"
            );
            assert_ne!(live[0].1, live[1].1);
            assert!(live.iter().all(|entry| entry.1 != worktree.path));
        }
        if clean_budget_stop {
            assert!(observed_alive_after_worker_stop.load(Ordering::Acquire));
            assert!(
                !third_worker_prepared.load(Ordering::Acquire),
                "the next batch must never begin Worker preparation"
            );
        }
        if case == "managed-cycle-worker-preflight-failure" || capacity_worker {
            drop(context);
            artifacts
                .into_inner()
                .map_err(|_| anyhow!("test artifacts poisoned"))?;
            let mut report = crate::supervise::tests::artifact_test_final_report(&run_id);
            report.commands_run = outcome.command_records;
            report.environment_failures = aggregate_environment_failures(&report.commands_run, &[]);
            report.success = capacity_worker
                && !outcome.assignment_failed
                && report.environment_failures.is_empty();
            report.rejected = !report.success;
            report.status = if report.success {
                ReviewStatus::Succeeded
            } else {
                ReviewStatus::Failed
            };
            report.run_budget = Some(ledger.report()?);
            report.role_economics_profile = Some(fixture_selection_profile(
                &plan,
                outcome.selection_decisions,
            ));
            report.role_usage = crate::supervise::scheduler::complete_role_usage_reports_for_test(
                role_usage_report(&plan, outcome.usage_samples)?.reports,
            );
            write_final_report(&mut writer, &report)?;
            writer.finalize(
                RunArtifactFamily::Supervise.final_report_relative_path(),
                report.success,
            )?;
            let collected = crate::supervise::collect_supervisor_run(&repo, run_id.clone())?;
            assert_eq!(collected.run_lifecycle, SupervisorRunLifecycle::Finalized);
            let expected_success = case == "managed-cycle-isolated-capacity-retry";
            assert_eq!(collected.success, expected_success);
            assert_eq!(collected.rejected, !expected_success);
            if !expected_success {
                assert!(!collected.publishable);
            }
        }
        return Ok(());
    };
    assert_eq!(*calls.lock().unwrap(), ["parent"]);
    if case.starts_with("permit-") {
        match case {
            "permit-failed-issue" => {
                assert!(preflight.issue_nested_turn(0).is_err());
            }
            "permit-failed-construction" => {
                let evidence = collected.external_run.process_tree.take();
                assert!(NestedWorkerSerialDriver::from_collected_parent(
                    &context,
                    &preflight,
                    &mut outcome,
                    1,
                    &collected,
                )
                .is_err());
                collected.external_run.process_tree = evidence;
            }
            "permit-drop" => {
                drop(NestedWorkerSerialDriver::from_collected_parent(
                    &context,
                    &preflight,
                    &mut outcome,
                    1,
                    &collected,
                )?);
            }
            "permit-race" => {
                let barrier = std::sync::Barrier::new(2);
                std::thread::scope(|scope| {
                    let construct = || {
                        let mut independent_outcome = AssignmentExecutionOutcome::default();
                        barrier.wait();
                        let result = NestedWorkerSerialDriver::from_collected_parent(
                            &context,
                            &preflight,
                            &mut independent_outcome,
                            1,
                            &collected,
                        );
                        // Hold the successful driver until both constructors return.
                        barrier.wait();
                        result.is_ok()
                    };
                    let first = scope.spawn(construct);
                    let second = scope.spawn(construct);
                    assert_eq!(
                        usize::from(first.join().unwrap()) + usize::from(second.join().unwrap()),
                        1
                    );
                });
            }
            _ => bail!("unknown permit case {case}"),
        }
        // A continuation attempt never receives a nested turn, and a refused
        // request burns every later source attempt as well (#1050).
        for (attempt, expected) in [
            (1, "already been issued"),
            (2, "source attempt"),
            (3, "already been issued"),
        ] {
            let mut different_outcome = AssignmentExecutionOutcome::default();
            let error = NestedWorkerSerialDriver::from_collected_parent(
                &context,
                &preflight,
                &mut different_outcome,
                attempt,
                &collected,
            )
            .err()
            .context("nested permit was reissued")?;
            assert!(
                error.to_string().contains(expected),
                "attempt {attempt}: {error}"
            );
        }
        assert_eq!(*calls.lock().unwrap(), ["parent"]);
        assert_eq!(sync_store.snapshot()?, vec![claim.clone()]);
        assert_eq!(ledger.report()?.active_reservations, 0);
        return Ok(());
    }
    if case.starts_with("continuation-") {
        return exercise_fixture_continuation(
            case,
            &context,
            &preflight,
            &mut outcome,
            &collected,
            &calls,
        );
    }
    match case {
        "yield-blocked" => collected.environment_blocked = true,
        "yield-side-effects" => {
            collected.external_side_effect_state = Some(ExternalSideEffectState::Ambiguous)
        }
        "yield-side-effects-completed" => {
            collected.external_side_effect_state = Some(ExternalSideEffectState::Completed)
        }
        "parent-uncertain" | "yield-nonquiescent" => collected.external_run.process_tree = None,
        "parent-unconfined" => collected.external_run.side_effects = None,
        "parent-never-started" => collected.external_run.stdout.target_launch_attempted = false,
        "parent-failed" => collected.external_run.exit_code = Some(1),
        "parent-external-side-effect-ambiguous" => {
            collected.external_side_effect_state = Some(ExternalSideEffectState::Ambiguous);
        }
        "parent-external-side-effect-completed" => {
            collected.external_side_effect_state = Some(ExternalSideEffectState::Completed);
        }
        "parent-wrong-worktree" => collected.external_run.cwd = repo.clone(),
        "parent-restored" | "yield-restored" => {
            collected.external_run =
                serde_json::from_value(serde_json::to_value(&collected.external_run)?)?;
        }
        "parent-wrong-id" => {
            collected._command.agent_lifecycle.as_mut().unwrap().task_id = "other".into()
        }
        "cancelled-before" => cancellation.cancel(),
        _ => {}
    }
    let attempt = if case == "parent-wrong-attempt" { 2 } else { 1 };
    let binding = NestedWorkerSerialDriver::from_collected_parent(
        &context,
        &preflight,
        &mut outcome,
        attempt,
        &collected,
    );
    if matches!(case, "yield-side-effects" | "yield-side-effects-completed") {
        // Side effects invalidate the handoff itself, before a driver may
        // inspect the yield report or expose any requested Worker IDs.
        let error = binding
            .err()
            .context("accepted parent external side effects")?;
        assert_eq!(
            error.to_string(),
            "nested serial handoff requires verified parent-process quiescence and integrity",
            "unexpected handoff refusal for {case}"
        );
    } else if case.starts_with("parent-")
        || matches!(
            case,
            "cancelled-before" | "yield-nonquiescent" | "yield-restored" | "yield-side-effects"
        )
    {
        assert!(binding.is_err(), "accepted {case}");
    } else if case.starts_with("yield-") {
        let driver = binding?;
        if case == "yield-revoked" {
            sync_store.release(claim.token)?;
        }
        if case == "yield-cancelled" {
            cancellation.cancel();
        }
        let expected = [parent_turn_yield::ExpectedWorkerRequest::new(
            "request-1",
            "worker",
        )?];
        let result = driver.validate_parent_turn_yield(&expected);
        if case == "yield-happy" {
            let validated = result?;
            assert_eq!(validated.parent_binding(), (run_id.as_str(), "parent", 1));
            assert_eq!(
                validated.requests().collect::<Vec<_>>(),
                [("request-1", "worker")]
            );
        } else {
            assert!(result.is_err(), "accepted {case}");
        }
    } else {
        let mut driver = binding?;
        let mut active_policy = context.budget_policy.clone();
        active_policy.set_selector_binding_for_test(
            AgentRole::Worker,
            if case == "current-runtime-refused" {
                SupervisorRuntime::Grok
            } else {
                SupervisorRuntime::Codex
            },
            RoleModelSelection {
                model: Some("gpt-6.1-sol".into()),
                reasoning_effort: Some("xhigh".into()),
                ..Default::default()
            },
        );
        match case {
            "cancelled-after" => cancellation.cancel(),
            "claim-revoked" => {
                sync_store.release(claim.token)?;
            }
            _ => {}
        }
        let result = driver.execute_worker(
            if case == "unknown-worker" {
                "other"
            } else {
                "worker"
            },
            &active_policy,
        );
        if case == "happy" {
            let evidence = result?;
            assert_eq!(evidence.report().id, "worker");
            assert_eq!(evidence.journals().len(), 1);
            assert!(
                driver.execute_worker("worker", &active_policy).is_err(),
                "replayed worker"
            );
            assert!(!cancellation.is_cancelled());
        } else {
            assert!(result.is_err(), "accepted {case}");
            if case == "worker-uncertain" {
                assert!(cancellation.is_cancelled());
                assert!(driver.outcome.assignment_failed);
                assert!(driver.outcome.external_containment_failed);
            }
        }
    }
    let expected = if matches!(case, "happy" | "worker-uncertain") {
        vec!["parent", "worker"]
    } else {
        vec!["parent"]
    };
    assert_eq!(
        *calls.lock().unwrap(),
        expected,
        "unexpected dispatch for {case}"
    );
    assert_eq!(manager.list_managed_verified()?.len(), 1);
    manager.verify_write_execution_lease(
        &parent.id,
        preflight.worktree_write_lease.as_ref().unwrap(),
    )?;
    if !matches!(case, "claim-revoked" | "yield-revoked") {
        assert_eq!(sync_store.snapshot()?, vec![claim.clone()]);
    }
    assert_eq!(ledger.report()?.active_reservations, 0);
    assert_eq!(
        context
            .budget_policy
            .selected_runtime_for(AgentRole::Worker),
        None
    );
    Ok(())
}

// Keep preparation and dispatch values out of the shared setup/case frame.
#[inline(never)]
fn prepare_and_collect_fixture_parent<'a>(
    case: &str,
    context: &AssignmentExecutionContext<'a, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    outcome: &mut AssignmentExecutionOutcome,
    calls: &Mutex<Vec<String>>,
    overlapping_workers: &WorkerRendezvous,
    unbound_launch: Option<&crate::messaging::transport::AssignmentMessagingLaunch>,
) -> Result<Option<Box<CollectedChildAttempt<'a>>>> {
    let run_id = &context.options.run_id;
    let dirs = context.dirs;
    if case.starts_with("managed-cycle-")
        || case.starts_with("attached-capture-")
        || case.starts_with("bound-")
    {
        let prepared = match prepare_managed_parent_initial_attempt(
            context,
            outcome,
            &context.budget_policy,
            preflight,
            run_id.as_str(),
            1,
            1,
            &None,
            &dirs.schemas.join("orchestrator-review-report.schema.json"),
            &dirs.schemas.join("worker-report.schema.json"),
            &dirs.schemas.join("auditor-report.schema.json"),
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("managed parent preparation unexpectedly completed")
            }
        };
        if case.starts_with("bound-") {
            super::bound_parent_turn_tests::exercise(case, context, preflight, outcome, prepared)?;
            let expected = match case {
                "bound-shared-driver"
                | "bound-evidence-happy"
                | "bound-evidence-edits"
                | "bound-evidence-candidate-after"
                | "bound-evidence-cancel-after"
                | "bound-evidence-second-failure"
                | "bound-evidence-claim-revoked" => vec!["parent", "worker-two", "worker"],
                "bound-evidence-forged"
                | "bound-evidence-widened"
                | "bound-evidence-failure"
                | "bound-evidence-cancel-during" => vec!["parent", "worker-two"],
                "bound-evidence-unquiescent" => vec!["parent", "worker-two"],
                case if case.starts_with("bound-evidence-handoff-") => vec!["parent", "worker-two"],
                _ => vec!["parent"],
            };
            assert_eq!(*calls.lock().unwrap(), expected);
            context.manager.verify_write_execution_lease(
                &preflight.assignment.id,
                preflight.worktree_write_lease.as_ref().unwrap(),
            )?;
            assert_eq!(context.manager.list_managed_verified()?.len(), 1);
            assert_eq!(context.budget_ledger.report()?.active_reservations, 0);
            return Ok(None);
        }
        if case.starts_with("attached-capture-") {
            let result = super::attached_parent_capture_tests::exercise(
                case, context, preflight, outcome, prepared,
            );
            assert_eq!(*calls.lock().unwrap(), ["parent"]);
            result?;
            return Ok(None);
        }
        super::managed_parent_controller_tests::exercise(
            case,
            context,
            preflight,
            outcome,
            prepared,
            calls,
            overlapping_workers,
        )?;
        return Ok(None);
    }
    let mut prepared = match prepare_managed_parent_initial_attempt(
        context,
        outcome,
        &context.budget_policy,
        preflight,
        run_id.as_str(),
        1,
        1,
        &None,
        &dirs.schemas.join("orchestrator-review-report.schema.json"),
        &dirs.schemas.join("worker-report.schema.json"),
        &dirs.schemas.join("auditor-report.schema.json"),
    )? {
        AssignmentExecutionDisposition::Continue(prepared) => prepared,
        AssignmentExecutionDisposition::Complete => {
            bail!("parent preparation unexpectedly completed")
        }
    };
    let launch = unbound_launch.context("unbound parent requires its held fresh inbox endpoint")?;
    prepared.command = prepared
        .command
        .clone()
        .with_assignment_messaging(launch.clone());
    prepared
        .command
        .verify_assignment_messaging_protocol_instructions()?;
    assert_eq!(prepared.command.assignment_messaging_launch(), Some(launch));
    prepared.command_admission = Some(
        super::managed_parent_controller::admit_attached_parent_initial_for_test(
            context, preflight, &prepared,
        )?,
    );
    let collected = dispatch_and_collect_child_attempt(
        context,
        outcome,
        preflight,
        run_id.as_str(),
        1,
        prepared,
    )?;
    Ok(Some(Box::new(collected)))
}

// Continuation-only temporaries must not overlap initial parent preparation.
#[inline(never)]
fn exercise_fixture_continuation(
    case: &str,
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    outcome: &mut AssignmentExecutionOutcome,
    collected: &CollectedChildAttempt<'_>,
    calls: &Mutex<Vec<String>>,
) -> Result<()> {
    let run_id = &context.options.run_id;
    let dirs = context.dirs;
    let worktree = &preflight.worktree;
    let sync_store = context.sync_store;
    let claim = &preflight.claim;
    let ledger = context.budget_ledger;
    let cancellation = &context.cancellation;
    let grok_continuation = case == "continuation-grok-happy";
    let capacity_serial = case == "continuation-capacity-retry";
    let mut policy = context.budget_policy.clone();
    policy.set_selector_binding_for_test(
        AgentRole::Worker,
        if capacity_serial {
            SupervisorRuntime::Vibe
        } else if grok_continuation {
            SupervisorRuntime::Grok
        } else {
            SupervisorRuntime::Codex
        },
        RoleModelSelection {
            model: Some(if grok_continuation {
                "grok-4.6".into()
            } else {
                "gpt-6.1-sol".into()
            }),
            reasoning_effort: Some("xhigh".into()),
            ..Default::default()
        },
    );
    let mut driver =
        NestedWorkerSerialDriver::from_collected_parent(context, preflight, outcome, 1, collected)?;
    let expected = [
        parent_turn_yield::ExpectedWorkerRequest::new("request-2", "worker-two")?,
        parent_turn_yield::ExpectedWorkerRequest::new("request-1", "worker")?,
    ];
    let yielded = driver.validate_parent_turn_yield(&expected)?;
    // Input completion order is deliberately different from the frozen yield order.
    let mut completed = vec![
        driver.execute_worker("worker", &policy)?,
        driver.execute_worker("worker-two", &policy)?,
    ];
    drop(driver);
    if case == "continuation-invalid-results" {
        // Provision the authenticated parent and execute its two deterministic
        // Workers once. Each refusal still receives independent held evidence;
        // rebuilding the complete durable fixture eight times can spend the
        // entire test deadline in filesystem syncs on a busy host.
        let valid = ParentContinuationLaunch::from_unbound_completed_workers_for_test(
            context, preflight, &yielded, &completed,
        )?;
        assert_eq!(valid.worker_ids(), ["worker-two", "worker"]);
        drop(valid);
        for invalid_case in INVALID_CONTINUATION_CASES {
            let mut invalid = completed.clone();
            if invalid_case == "continuation-missing" {
                invalid.pop();
            } else {
                nested_worker_executor::corrupt_continuation_evidence_for_test(
                    &mut invalid,
                    invalid_case,
                    MAX_PARENT_CONTINUATION_BYTES,
                )?;
            }
            assert!(
                ParentContinuationLaunch::from_unbound_completed_workers_for_test(
                    context, preflight, &yielded, &invalid,
                )
                .is_err(),
                "accepted {invalid_case}"
            );
        }
        assert_eq!(*calls.lock().unwrap(), ["parent", "worker", "worker-two"]);
        assert_eq!(sync_store.snapshot()?, vec![claim.clone()]);
        assert_eq!(ledger.report()?.active_reservations, 0);
        return Ok(());
    }
    if case == "continuation-missing" {
        completed.pop();
    } else {
        nested_worker_executor::corrupt_continuation_evidence_for_test(
            &mut completed,
            case,
            MAX_PARENT_CONTINUATION_BYTES,
        )?;
    }
    let contract = ParentContinuationLaunch::from_unbound_completed_workers_for_test(
        context, preflight, &yielded, &completed,
    );
    if case == "continuation-missing-live-inbox-binding" {
        // The same held results pass all staged preparation checks, but
        // matching run/attempt paths do not prove state-instance/generation.
        let fixture = contract?;
        fixture.revalidate(context, preflight, 2)?;
        let error = ParentContinuationLaunch::from_completed_workers(
            context, preflight, &yielded, &completed,
        )
        .err()
        .context("constructed continuation without a live inbox binding")?;
        assert!(error.to_string().contains("construction unavailable"));
        assert!(error
            .to_string()
            .contains("state-instance and inbox-generation"));
    } else if let Some(drift) = case.strip_prefix("continuation-candidate-") {
        let mut contract = contract?;
        let candidate_git = crate::git_repository::open(&worktree.path)?;
        match drift {
            "content" => fs::write(worktree.path.join("src/lib.rs"), "changed after binding\n")?,
            "untracked" => fs::write(worktree.path.join("src/new.rs"), "new after binding\n")?,
            "index" => {
                let mut index = candidate_git.index()?;
                index.remove_path(Path::new("src/lib.rs"))?;
                index.write()?;
            }
            "head" => {
                // Keep the held metadata inode intact: test the snapshot
                // check, not the separate replaced-metadata identity gate.
                fs::write(
                    candidate_git.path().join("HEAD"),
                    format!("{}\n", candidate_git.head()?.target().unwrap()),
                )?
            }
            "uninspectable" => fs::write(candidate_git.path().join("index"), b"invalid index")?,
            "incomplete-held" => {
                contract.candidate_snapshot.inspection_error = Some("incomplete fixture".into());
            }
            _ => bail!("unknown candidate drift case {drift}"),
        }
        let error = prepare_child_attempt(
            context,
            outcome,
            &policy,
            preflight,
            run_id.as_str(),
            2,
            1,
            &None,
            &dirs.schemas.join("orchestrator-review-report.schema.json"),
            &dirs.schemas.join("worker-report.schema.json"),
            &dirs.schemas.join("auditor-report.schema.json"),
            Some(&contract),
        )
        .err()
        .with_context(|| format!("accepted candidate drift: {drift}"))?;
        assert!(
            error.to_string().contains("candidate snapshot"),
            "{error:#}"
        );
        assert!(!dirs
            .schemas
            .join("parent-continuation-2.schema.json")
            .exists());
    } else if !matches!(
        case,
        "continuation-happy" | "continuation-grok-happy" | "continuation-capacity-retry"
    ) {
        assert!(contract.is_err(), "accepted {case}");
    } else {
        let contract = contract?;
        assert_eq!(contract.worker_ids(), ["worker-two", "worker"]);
        let summaries: serde_json::Value = serde_json::from_str(contract.summaries())?;
        assert_eq!(summaries[0]["worker_id"], "worker-two");
        assert_eq!(summaries[0]["request_id"], "request-2");
        assert_eq!(
            summaries[0]["worker_report"],
            serde_json::to_value(completed[1].report())?
        );
        assert!(contract.revalidate(context, preflight, 1).is_err());
        let prepared = match prepare_child_attempt(
            context,
            outcome,
            &policy,
            preflight,
            run_id.as_str(),
            2,
            1,
            &None,
            &dirs.schemas.join("orchestrator-review-report.schema.json"),
            &dirs.schemas.join("worker-report.schema.json"),
            &dirs.schemas.join("auditor-report.schema.json"),
            Some(&contract),
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("continuation preparation refused")
            }
        };
        assert!(!prepared.corrective_retry_used);
        assert_eq!(prepared.command.workspace_access, WorkspaceAccess::ReadOnly);
        assert!(prepared.command.worktree_control_exceptions.is_empty());
        assert!(prepared.command.cam_authority_socket_pin().is_none());
        assert!(prepared.command_admission.is_none());
        assert!(prepared.command.worker_journal_artifacts.is_empty());
        assert!(!prepared
            .incoming_scratch
            .path()
            .join("worker-journals")
            .exists());
        let prompt = fs::read_to_string(&prepared.attempt_artifacts.prompt_path)?;
        let initial = fs::read_to_string(&collected.attempt_artifacts.prompt_path)?;
        assert!(initial.contains("Source and Git are read-only"));
        assert!(initial.contains(
            "Do not use Native SubAgent, spawn_agent, a raw provider CLI, or nested MARS worker launches."
        ));
        assert!(initial.contains("mars_worker_request"));
        assert!(initial.contains("outcome=yield_workers"));
        assert!(initial.contains("request_id=r1 worker_id=worker"));
        assert!(initial.contains("request_id=r2 worker_id=worker-two"));
        assert!(!prompt.contains("Launch every supplied terminal worker"));
        assert!(prompt.contains("Native SubAgent, spawn_agent, raw CLI/provider processes and nested MARS launches are forbidden"));
        assert!(prompt.contains(contract.summaries()));
        assert!(prompt.contains("Fresh parent turn: 2"));
        assert!(prompt.contains("No Worker-journal write capability"));
        assert!(prompt.contains("Source is read-only"));
        assert!(prompt.contains("do not edit, stage, commit, reset"));
        contract.revalidate(context, preflight, 2)?;
        assert_eq!(
            contract
                .worker_report_references()?
                .iter()
                .map(|reference| reference.assignment_id.as_str())
                .collect::<Vec<_>>(),
            ["worker", "worker-two"],
            "final references must follow authorship even when frozen execution order differs"
        );
        let schema_path = prepared.command.output_schema.as_ref().unwrap();
        assert!(schema_path.ends_with("parent-continuation-2.codex-output.schema.json"));
        let codex_schema: serde_json::Value = serde_json::from_slice(&fs::read(schema_path)?)?;
        let schema = super::super::schema_artifacts::parent_continuation_schema_value(&contract);
        assert_eq!(codex_schema["title"], "ParentContinuationTurn");
        let instance = json!({"version":2, "run_id":run_id.as_str(), "parent_id":"parent",
            "source_parent_attempt":1, "parent_attempt":2,
            "completed_worker_ids":["worker-two", "worker"],
            "turn":{"outcome":"yield_workers", "requests":[{"request_id":"next", "worker_id":"unresolved"}]}});
        for schema in [schema, codex_schema] {
            let authoritative = schema["properties"]["turn"].get("oneOf").is_some();
            let variants = schema["properties"]["turn"]
                .get("oneOf")
                .or_else(|| schema["properties"]["turn"].get("anyOf"))
                .unwrap();
            let final_schema = &variants[1]["properties"];
            assert!(final_schema["report"]["properties"]
                .get("worker_reports")
                .is_none());
            assert!(final_schema["worker_report_refs"]["items"]["properties"]
                .get("capture_sha256")
                .is_some());
            let mut compiler = boon::Compiler::new();
            compiler.set_default_draft(boon::Draft::V2020_12);
            compiler
                .add_resource("urn:mars:continuation-test", schema)
                .expect("register continuation schema");
            let mut schemas = boon::Schemas::new();
            let index = compiler
                .compile("urn:mars:continuation-test", &mut schemas)
                .expect("compile continuation schema");
            schemas
                .validate(&instance, index)
                .expect("valid yield envelope");
            if authoritative {
                let mut final_turn = instance.clone();
                final_turn["turn"] = super::parent_continuation_response::final_turn_for_test(
                    &prepared.command,
                    &collected.attempt_report,
                );
                schemas
                    .validate(&final_turn, index)
                    .expect("valid final report envelope");
                let mut echo = final_turn.clone();
                echo["turn"]["report"]["worker_reports"] = json!([]);
                assert!(schemas.validate(&echo, index).is_err());
                final_turn["turn"]["requests"] = instance["turn"]["requests"].clone();
                assert!(schemas.validate(&final_turn, index).is_err());
            }
            let mut mixed = instance.clone();
            mixed["turn"]["report"] = json!({});
            assert!(schemas.validate(&mixed, index).is_err());
            mixed["turn"]["outcome"] = json!("final_report");
            assert!(schemas.validate(&mixed, index).is_err());
            for ids in [
                json!(["worker", "worker-two"]),
                json!(["worker", "worker"]),
                json!(["forged", "worker"]),
                json!(["worker"]),
            ] {
                // The provider projection only lists the completed Worker ids
                // (#1050); the authoritative schema and the supervisor's exact
                // parse refuse a reordered, repeated or missing list.
                if !authoritative && ids != json!(["forged", "worker"]) {
                    continue;
                }
                let mut wrong = instance.clone();
                wrong["completed_worker_ids"] = ids;
                assert!(schemas.validate(&wrong, index).is_err());
            }
            assert!(schemas.validate(&instance["turn"], index).is_err());
        }
        // Preparation only: no fresh parent, IPC, collector or acceptance is invoked.
        drop(prepared);
        cancellation.cancel();
        assert!(contract.revalidate(context, preflight, 2).is_err());
    }
    if capacity_serial {
        assert_eq!(
            *calls.lock().unwrap(),
            ["parent", "worker", "worker", "worker-two"]
        );
        assert_eq!(
            ledger
                .report()?
                .charges
                .iter()
                .filter(|charge| charge.role == AgentRole::Worker)
                .count(),
            3
        );
    } else {
        assert_eq!(*calls.lock().unwrap(), ["parent", "worker", "worker-two"]);
    }
    assert_eq!(sync_store.snapshot()?, vec![claim.clone()]);
    assert_eq!(ledger.report()?.active_reservations, 0);
    if grok_continuation {
        crate::account_authority::admit_grok_run_account_binding(run_id.as_str(), None);
    }
    Ok(())
}

#[test]
fn nested_worker_capacity_retry_keeps_exact_parent_continuation_binding() -> Result<()> {
    driver_fixture("continuation-capacity-retry")
}

#[test]
fn nested_driver_permit_is_one_shot_across_failure_drop_and_concurrent_issuance() -> Result<()> {
    for case in [
        "permit-failed-issue",
        "permit-failed-construction",
        "permit-drop",
        "permit-race",
    ] {
        driver_fixture(case)?;
    }
    Ok(())
}

#[test]
fn nested_driver_serial_handoff_uses_current_policy_and_retains_parent_resources() -> Result<()> {
    driver_fixture("happy")
}

#[test]
fn nested_driver_refuses_unverified_or_substituted_parent_completion() -> Result<()> {
    for case in [
        "parent-uncertain",
        "parent-unconfined",
        "parent-never-started",
        "parent-failed",
        "parent-wrong-worktree",
        "parent-restored",
        "parent-wrong-id",
        "parent-wrong-attempt",
        "cancelled-before",
    ] {
        driver_fixture(case)?;
    }
    Ok(())
}

#[test]
fn nested_driver_refuses_ambiguous_parent_external_side_effect() -> Result<()> {
    driver_fixture("parent-external-side-effect-ambiguous")
}

#[test]
fn nested_driver_refuses_completed_parent_external_side_effect() -> Result<()> {
    driver_fixture("parent-external-side-effect-completed")
}

#[test]
fn nested_driver_revalidates_authority_cancellation_and_current_policy_before_worker() -> Result<()>
{
    for case in [
        "cancelled-after",
        "claim-revoked",
        "current-runtime-refused",
        "unknown-worker",
    ] {
        driver_fixture(case)?;
    }
    Ok(())
}

#[test]
fn nested_driver_uncertain_worker_cancels_parent_continuation() -> Result<()> {
    driver_fixture("worker-uncertain")
}

#[test]
fn parent_turn_yield_validates_held_capture_without_executing_workers() -> Result<()> {
    driver_fixture("yield-happy")?;
    driver_fixture("yield-forged-capture")
}

#[test]
fn parent_turn_yield_refuses_nonquiescent_restored_or_revoked_parent() -> Result<()> {
    for case in [
        "yield-nonquiescent",
        "yield-restored",
        "yield-revoked",
        "yield-cancelled",
        "yield-blocked",
        "yield-side-effects",
        "yield-side-effects-completed",
    ] {
        driver_fixture(case).with_context(|| format!("parent-turn yield fixture case: {case}"))?;
    }
    Ok(())
}

#[test]
fn parent_continuation_preparation_binds_held_results_without_worker_journal_capability(
) -> Result<()> {
    driver_fixture("continuation-happy")
}

#[cfg(target_os = "linux")]
#[test]
fn parent_continuation_preparation_accepts_qualified_native_grok_workers() -> Result<()> {
    driver_fixture("continuation-grok-happy")
}

#[test]
fn parent_continuation_rejects_missing_forged_duplicate_or_oversized_held_results() -> Result<()> {
    driver_fixture("continuation-invalid-results")
}

#[test]
fn parent_continuation_construction_requires_unavailable_live_inbox_binding() -> Result<()> {
    driver_fixture("continuation-missing-live-inbox-binding")
}

#[test]
fn parent_continuation_refuses_candidate_drift_or_incomplete_snapshot() -> Result<()> {
    for drift in [
        "content",
        "untracked",
        "index",
        "head",
        "uninspectable",
        "incomplete-held",
    ] {
        driver_fixture(&format!("continuation-candidate-{drift}"))?;
    }
    Ok(())
}

#[test]
fn parent_continuation_accepts_only_contained_qualified_native_grok_completion() -> Result<()> {
    let mut run = ExternalAgentRun {
        command: vec!["/pinned/grok".into()],
        cwd: "/managed/parent".into(),
        timeout_seconds: 30,
        exit_code: Some(0),
        duration_ms: 1,
        timed_out: false,
        process_tree: Some(ProcessTreeEvidence::VerifiedEmpty(
            crate::process_runner::ContainmentBackend::SystemdUserService,
        )),
        side_effects: Some(SideEffectConfinementEvidence::Verified(
            crate::process_runner::SideEffectConfinementProfileKind::ExternalGrok,
        )),
        publishable: true,
        program_trust: ExternalProgramTrust::ExplicitCustom,
        codex_permissions: None,
        stdout: crate::external_agent::CapturedOutput::default(),
        stderr: crate::external_agent::CapturedOutput::default(),
        error: None,
        output_last_message: Some(b"{}".to_vec()),
        grok_stream_usage_evidence: None,
        grok_acp_parent_evidence: None,
        cursor_managed_parent_evidence: None,
        codex_parent_evidence: None,
    };
    run.stdout.target_launch_attempted = true;
    let mut provenance = CompletedLaunchModelProvenance {
        launch_runtime: SupervisorRuntime::Grok,
        configured_model: Some("grok-4.6".into()),
        launched_model: Some("grok-4.6".into()),
        resolution_observation: ModelResolutionObservation::PreferredModel,
    };
    assert_eq!(
        super::parent_continuation_binding::verified_worker_completion_runtime(&provenance, &run,)?,
        SupervisorRuntime::Grok
    );
    provenance.launched_model = Some("account-selected-model".into());
    assert_eq!(
        super::parent_continuation_binding::verified_worker_completion_runtime(&provenance, &run,)?,
        SupervisorRuntime::Grok
    );
    provenance.launched_model = Some("grok-4.7".into());
    assert_eq!(
        super::parent_continuation_binding::verified_worker_completion_runtime(&provenance, &run,)?,
        SupervisorRuntime::Grok
    );
    run.process_tree = None;
    assert!(
        super::parent_continuation_binding::verified_worker_completion_runtime(&provenance, &run,)
            .is_err()
    );
    provenance.launch_runtime = SupervisorRuntime::Cursor;
    assert!(
        super::parent_continuation_binding::verified_worker_completion_runtime(&provenance, &run,)
            .is_err()
    );
    Ok(())
}

#[test]
fn audit_parent_cannot_substitute_captured_raw_acceptance() -> Result<()> {
    driver_fixture("managed-cycle-isolated-final-acceptance-forgery")
}

#[test]
fn audit_completed_malformed_worker_still_parses_and_fails() -> Result<()> {
    driver_fixture("managed-cycle-isolated-worker-malformed")
}

#[test]
fn audit_isolated_technically_successful_raw_false_worker_reaches_parent() -> Result<()> {
    driver_fixture("managed-cycle-isolated-raw-false")
}

#[test]
fn scheduler_quarantine_uncertain_worker_retains_path_and_semantic_authority() -> Result<()> {
    for mode in [(1, false), (1, true), (2, true)] {
        driver_fixture_with_scheduler("managed-cycle-worker-unknown-containment", Some(mode))?;
    }
    Ok(())
}

#[test]
fn scheduler_quarantine_final_parent_panic_retains_path_and_semantic_authority() -> Result<()> {
    for mode in [(1, false), (1, true), (2, true)] {
        driver_fixture_with_scheduler("managed-cycle-final-panic", Some(mode))?;
    }
    Ok(())
}

#[test]
fn scheduler_quarantine_containment_failure_without_nested_flag_retains_authority() -> Result<()> {
    for mode in [(1, false), (1, true), (2, true)] {
        driver_fixture_with_scheduler("managed-cycle-worker-unverified-containment", Some(mode))?;
    }
    Ok(())
}
