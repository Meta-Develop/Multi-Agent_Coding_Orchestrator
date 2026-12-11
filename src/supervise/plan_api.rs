use super::*;
use crate::decision_claim::{DecisionClaimStatus, DecisionRecord, DecisionScope};
use crate::decision_ref::{
    check_decision_ref, DecisionRef, DecisionRefError, StaleDecisionRefReason,
};
use crate::decision_store::DecisionStore;
use crate::follow_up_queue::GeneratedFollowUpQueueEntrypoint;
use crate::hierarchy_ledger::{observe_hierarchy, ObservedHierarchyNode};
use crate::optimizer::depth_decision::{
    decide_depth, DepthCostModel, DepthDecision, DepthDecisionInput, DepthDecisionRecord,
};

pub const SUPERVISOR_COLLECT_ARTIFACT_KIND: &str = "supervisor_collect_report";
pub const SUPERVISOR_COLLECT_SCHEMA_VERSION: u32 = 1;
pub const SUPERVISOR_COLLECT_SCHEMA_ID: &str = "https://raw.githubusercontent.com/Meta-Develop/Multi-Agent_Runtime_System/main/schemas/supervisor-collect-report-v1.schema.json";
pub(super) const SUPERVISOR_COLLECT_UNFINALIZED_PLAN_FILE: &str = "<unavailable-until-finalized>";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorCollectState {
    Active,
    Resumable,
    Uncertain,
    Interrupted,
    Finalized,
    InconsistentFinalized,
}

impl SupervisorCollectState {
    fn from_lifecycle(lifecycle: SupervisorRunLifecycle) -> Self {
        match lifecycle {
            SupervisorRunLifecycle::Active => Self::Active,
            SupervisorRunLifecycle::Resumable => Self::Resumable,
            SupervisorRunLifecycle::Uncertain => Self::Uncertain,
            SupervisorRunLifecycle::Interrupted => Self::Interrupted,
            SupervisorRunLifecycle::Finalized => Self::Finalized,
        }
    }
}

/// Public `supervise collect` artifact.
///
/// The flattened report projection preserves the version-1 Rust and JSON field
/// surface for existing finalized consumers. The leading metadata identifies
/// this as a distinct lifecycle-aware artifact, so non-finalized snapshots are
/// never advertised as `supervisor-final-report-v1`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SupervisorCollectReport {
    pub artifact_kind: &'static str,
    pub schema: &'static str,
    pub schema_version: u32,
    pub collection_state: SupervisorCollectState,
    pub final_report_available: bool,
    #[serde(flatten)]
    pub report: SupervisorFinalReport,
}

impl std::ops::Deref for SupervisorCollectReport {
    type Target = SupervisorFinalReport;

    fn deref(&self) -> &Self::Target {
        &self.report
    }
}

impl SupervisorCollectReport {
    fn finalized(report: SupervisorFinalReport) -> Self {
        Self {
            artifact_kind: SUPERVISOR_COLLECT_ARTIFACT_KIND,
            schema: SUPERVISOR_COLLECT_SCHEMA_ID,
            schema_version: SUPERVISOR_COLLECT_SCHEMA_VERSION,
            collection_state: SupervisorCollectState::Finalized,
            final_report_available: true,
            report,
        }
    }

    fn lifecycle_snapshot(
        report: SupervisorFinalReport,
        collection_state: SupervisorCollectState,
    ) -> Self {
        Self {
            artifact_kind: SUPERVISOR_COLLECT_ARTIFACT_KIND,
            schema: SUPERVISOR_COLLECT_SCHEMA_ID,
            schema_version: SUPERVISOR_COLLECT_SCHEMA_VERSION,
            collection_state,
            final_report_available: false,
            report,
        }
    }
}

/// Planner/executor coordination-depth output. Depth is derived from the
/// assignment graph; it is not an operator-selected input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoordinationTopology {
    pub derived_coordination_depth: u32,
    pub caller_selected_coordination_depth: bool,
    pub planned_max_depth: u8,
}

pub fn coordination_topology_from_plan(
    plan: &SupervisorPlan,
    schedule: &[AssignmentScheduleEntry],
) -> CoordinationTopology {
    let observed = observe_hierarchy(schedule.iter().filter_map(|entry| {
        let assignment = plan
            .assignments
            .iter()
            .find(|assignment| assignment.id == entry.assignment_id)?;
        Some(ObservedHierarchyNode {
            id: assignment.id.as_str(),
            parent: entry.parent_assignment_id.as_deref(),
            coordinator: assignment.effective_role_category()
                == RoleCategory::DelegatingCoordinator,
        })
    }));
    let schedule_max = schedule.iter().map(|entry| entry.depth).max().unwrap_or(0);
    CoordinationTopology {
        derived_coordination_depth: observed.coordination_depth,
        caller_selected_coordination_depth: plan.max_depth != schedule_max,
        planned_max_depth: plan.max_depth,
    }
}

fn apply_objective_profile_override(
    loaded: &mut LoadedSupervisorPlan,
    objective_profile_override: Option<&str>,
) {
    if let Some(objective_profile_override) = objective_profile_override {
        loaded.plan_metadata.objective_profile = Some(objective_profile_override.to_string());
    }
}

fn validate_execution_target_pre_dispatch(
    loaded: &LoadedSupervisorPlan,
    allow_primary_worktree: bool,
) -> Result<()> {
    assignment_executor::validate_assignment_executors_pre_dispatch(&loaded.assignment_metadata)?;
    validate_execution_target_opt_in(
        loaded.plan_metadata.execution_target.as_ref(),
        allow_primary_worktree,
    )
}

// Public run entrypoints must reject invalid composed limits before granting or
// acquiring a catalog; scheduler preparation repeats this for internal callers.
fn validate_run_budget_pre_dispatch(
    loaded: &LoadedSupervisorPlan,
    options: &SupervisorRunOptions,
    verified_execution: bool,
) -> Result<()> {
    if loaded.plan_metadata.bounded_code_change.is_some()
        && options.runtime == SupervisorRuntime::Fake
    {
        bail!("bounded code change requires verified execution; fake runtime is unsupported");
    }
    super::plan_validation::validate_effective_run_budget_reservations(
        &loaded.plan,
        &loaded.plan_metadata.run_budget,
        options.budget_overrides,
        verified_execution
            && loaded.plan_metadata.execution_target.is_none()
            && loaded.plan_metadata.evidence_only_reaudit.is_none(),
    )?;
    validate_plan_storage_pre_dispatch(loaded, options, verified_execution)
}

pub(super) fn validate_plan_storage_pre_dispatch(
    loaded: &LoadedSupervisorPlan,
    options: &SupervisorRunOptions,
    verified_execution: bool,
) -> Result<()> {
    let repository = crate::git_repository::discover(&options.repo)?;
    let selection = crate::repository_state::control_selection(repository.commondir())?;
    let root = supervisor_worktree_root(&repository, selection.as_ref())?;
    let writable = super::plan_validation::plan_has_writable_worker_or_assignment(&loaded.plan);
    refuse_external_primary_target(
        selection.as_ref(),
        loaded.plan_metadata.execution_target.is_some(),
    )?;
    crate::repository_state::inspect_supervisor_plan_selection(
        &repository,
        selection.as_ref(),
        writable,
        root.as_ref(),
    )
    .context("repository state preflight refuses this supervisor plan")?;
    if let Some(selection) = selection
        .as_ref()
        .filter(|s| verified_execution && s.root().is_some())
    {
        crate::repository_state::validate_external_supervisor_runtime(
            selection,
            options.machine_global_retention.as_ref(),
            root.as_ref(),
        )?;
    }
    Ok(())
}

pub(super) fn refuse_external_primary_target(
    selection: Option<&crate::machine_global::RepositoryStateSelection>,
    primary_target: bool,
) -> Result<()> {
    if primary_target && selection.is_some_and(|s| s.root().is_some()) {
        bail!("external repository state requires isolated writable execution; primary worktree execution is unsupported");
    }
    Ok(())
}

pub(crate) fn supervisor_plan_has_writable_roles(plan: &SupervisorPlan) -> bool {
    super::plan_validation::plan_has_writable_worker_or_assignment(plan)
}

pub(crate) fn validate_goal_execution_target_opt_in(allow_primary_worktree: bool) -> Result<()> {
    validate_execution_target_opt_in(None, allow_primary_worktree)
}

// Intercept the real parsed-plan catalog boundary after all public CLI and
// composed-plan admission. This test seam never acquires a catalog or launches
// a provider, and is absent from production builds.
#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static TEST_PLAN_FILE_CATALOG_REFUSAL: std::cell::Cell<Option<usize>> = const {
        std::cell::Cell::new(None)
    };
    static TEST_PLAN_CATALOG_INPUTS: std::cell::RefCell<Option<Vec<SupervisorPlan>>> = const {
        std::cell::RefCell::new(None)
    };
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn with_test_plan_file_catalog_refusal<T>(f: impl FnOnce() -> T) -> (T, usize) {
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_PLAN_FILE_CATALOG_REFUSAL.with(|slot| slot.set(self.0));
        }
    }
    let _restore = Restore(TEST_PLAN_FILE_CATALOG_REFUSAL.with(|slot| slot.replace(Some(0))));
    let result = f();
    let count = TEST_PLAN_FILE_CATALOG_REFUSAL.with(|slot| slot.get().unwrap_or(0));
    (result, count)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn with_test_plan_catalog_inputs<T>(f: impl FnOnce() -> T) -> (T, Vec<SupervisorPlan>) {
    struct Restore(Option<Vec<SupervisorPlan>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_PLAN_CATALOG_INPUTS.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(TEST_PLAN_CATALOG_INPUTS.with(|slot| slot.replace(Some(Vec::new()))));
    let (result, _) = with_test_plan_file_catalog_refusal(f);
    let inputs = TEST_PLAN_CATALOG_INPUTS.with(|slot| slot.borrow_mut().take().unwrap_or_default());
    (result, inputs)
}

#[cfg(all(test, target_os = "linux"))]
fn test_plan_file_catalog_boundary(plan: &SupervisorPlan) -> Result<()> {
    TEST_PLAN_CATALOG_INPUTS.with(|slot| {
        if let Some(inputs) = &mut *slot.borrow_mut() {
            inputs.push(plan.clone());
        }
    });
    let intercepted = TEST_PLAN_FILE_CATALOG_REFUSAL.with(|slot| {
        let Some(count) = slot.get() else {
            return false;
        };
        slot.set(Some(count + 1));
        true
    });
    if intercepted {
        bail!("test mocked provider catalog boundary reached");
    }
    Ok(())
}

/// Opaque effective input: admission and execution own the same normalized
/// loaded plan. The source pathname in run options is provenance only.
#[derive(Debug)]
pub(crate) struct PreparedSupervisorPlan {
    repo: PathBuf,
    loaded: LoadedSupervisorPlan,
    runtime: SupervisorRuntime,
    cli_limits: RunBudgetLimits,
    allow_primary_worktree: bool,
}

impl PreparedSupervisorPlan {
    pub(crate) fn plan(&self) -> &SupervisorPlan {
        &self.loaded.plan
    }

    pub(crate) fn runtime(&self) -> SupervisorRuntime {
        self.runtime
    }

    pub(crate) fn uses_primary_worktree(&self) -> bool {
        self.loaded.plan_metadata.execution_target.is_some()
    }

    fn verify_options(&self, options: &SupervisorRunOptions) -> Result<()> {
        if discover_repo_root(&options.repo)? != self.repo
            || options.runtime != self.runtime
            || options.budget_overrides != self.cli_limits
        {
            bail!("prepared supervisor input differs from its admitted repository/runtime/budget");
        }
        Ok(())
    }
}

/// Pre-registration effective-CLI preparation through the ordinary core parser and
/// pre-dispatch validators. The transform operates on retained bytes before
/// parsing; it cannot cause a later pathname reload or bypass core validation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_supervisor_plan_input(
    contents: &[u8],
    repo: &Path,
    cli_limits: RunBudgetLimits,
    runtime: Option<SupervisorRuntime>,
    allow_primary_worktree: bool,
    objective_profile: Option<&str>,
    transform: impl FnOnce(&mut Value) -> Result<()>,
) -> Result<PreparedSupervisorPlan> {
    if contents.len() as u64 > MAX_SUPERVISOR_INPUT_BYTES {
        bail!("supervisor plan exceeds its input byte limit");
    }
    let contents = std::str::from_utf8(contents).context("supervisor plan is not valid UTF-8")?;
    let mut loaded =
        parse_supervisor_plan_with_effective_transform(contents, Some(repo), transform)?;
    apply_objective_profile_override(&mut loaded, objective_profile);
    validate_execution_target_pre_dispatch(&loaded, allow_primary_worktree)?;
    let runtime = runtime.unwrap_or_else(|| {
        loaded
            .plan
            .assignments
            .first()
            .and_then(|a| a.runtime)
            .unwrap_or(SupervisorRuntime::Codex)
    });
    if loaded.plan_metadata.bounded_code_change.is_some() && runtime == SupervisorRuntime::Fake {
        bail!("bounded code change requires verified execution; fake runtime is unsupported");
    }
    super::plan_validation::validate_effective_run_budget_reservations(
        &loaded.plan,
        &loaded.plan_metadata.run_budget,
        cli_limits,
        runtime != SupervisorRuntime::Fake
            && loaded.plan_metadata.execution_target.is_none()
            && loaded.plan_metadata.evidence_only_reaudit.is_none(),
    )?;
    Ok(PreparedSupervisorPlan {
        repo: discover_repo_root(repo)?,
        loaded,
        runtime,
        cli_limits,
        allow_primary_worktree,
    })
}

pub(crate) fn run_prepared_supervisor_plan_cascade(
    options: SupervisorRunOptions,
    prepared: PreparedSupervisorPlan,
    concurrency_policy: SupervisorConcurrencyPolicy,
    resume: bool,
) -> Result<SupervisorCascadeOutcome> {
    prepared.verify_options(&options)?;
    if resume {
        validate_execution_target_pre_dispatch(&prepared.loaded, false)?;
        return resume_generated_follow_up_cascade(
            prepared.repo,
            prepared.loaded,
            options,
            concurrency_policy,
        );
    }
    let outer_run_id = options.run_id.clone();
    let mut permit = |_plan: &SupervisorPlan| Ok(None);
    let cancellation_observed = AtomicBool::new(false);
    run_loaded_supervisor_plan_cascade_with_gate(
        options,
        prepared.loaded,
        concurrency_policy,
        GeneratedFollowUpQueueEntrypoint::SuperviseRun,
        &outer_run_id,
        None,
        &cancellation_observed,
        None,
        prepared.allow_primary_worktree,
        None,
        None,
        &mut permit,
        &run_external_agent_cancellable_reviewed,
    )
}

pub fn supervisor_plan_from_task_file(
    repo: impl AsRef<Path>,
    task_file: impl AsRef<Path>,
) -> Result<SupervisorPlan> {
    let loaded = supervisor_plan_and_consultant_from_task_file(repo, task_file)?;
    assignment_executor::validate_assignment_executors_pre_dispatch(&loaded.assignment_metadata)?;
    Ok(loaded.plan)
}

pub fn supervisor_plan_from_goal_spec(
    repo: impl AsRef<Path>,
    goal: &str,
    spec: &str,
) -> Result<SupervisorPlan> {
    let repo = discover_repo_root(repo.as_ref())?;
    Ok(supervisor_plan_and_consultant_from_goal_spec(&repo, goal, spec, None)?.plan)
}

pub fn supervisor_plan_document_from_goal_spec(
    repo: impl AsRef<Path>,
    goal: &str,
    spec: &str,
) -> Result<Value> {
    Ok(
        supervisor_plan_and_document_from_goal_spec(repo, goal, spec)?
            .1
            .into_value(),
    )
}

pub(crate) fn supervisor_plan_and_document_from_goal_spec(
    repo: impl AsRef<Path>,
    goal: &str,
    spec: &str,
) -> Result<(SupervisorPlan, SupervisorPlanDocument)> {
    let repo = discover_repo_root(repo.as_ref())?;
    let loaded = supervisor_plan_and_consultant_from_goal_spec(&repo, goal, spec, None)?;
    let document = SupervisorPlanDocument::from_loaded(&loaded)?;
    Ok((loaded.plan, document))
}

pub fn supervisor_plan_document_from_task_file(
    repo: impl AsRef<Path>,
    task_file: impl AsRef<Path>,
) -> Result<Value> {
    Ok(
        supervisor_plan_and_document_from_task_file(repo, task_file)?
            .1
            .into_value(),
    )
}

pub(crate) fn supervisor_plan_and_document_from_task_file(
    repo: impl AsRef<Path>,
    task_file: impl AsRef<Path>,
) -> Result<(SupervisorPlan, SupervisorPlanDocument)> {
    let loaded = supervisor_plan_and_consultant_from_task_file(repo, task_file)?;
    let document = SupervisorPlanDocument::from_loaded(&loaded)?;
    Ok((loaded.plan, document))
}

/// Carries lowering decisions through normal intake's in-process JSON edits.
/// Only the report is serialized. A plan loaded from JSON has no such receipt.
#[derive(Serialize)]
#[serde(transparent)]
pub(crate) struct SupervisorPlanDocument {
    value: Value,
    #[serde(skip)]
    lowering_evidence: Option<BoundLoweringEvidence>,
}

struct BoundLoweringEvidence {
    plan_sha256: String,
    depth: Option<DepthDecisionRecord>,
    fanout: Option<super::depth_record::PlanFanOutDecision>,
}

impl SupervisorPlanDocument {
    /// Normalize the authenticated snapshot of Autopilot's validated authored shape.
    pub(crate) fn from_authored_autopilot_bytes(repo: &Path, bytes: &[u8]) -> Result<Self> {
        let contents = std::str::from_utf8(bytes).context("authored plan is not valid UTF-8")?;
        let loaded = parse_supervisor_plan_with_consultant_in_repo(contents, Some(repo))?;
        Self::from_loaded(&loaded)
    }

    fn from_loaded(loaded: &LoadedSupervisorPlan) -> Result<Self> {
        let value = supervisor_plan_report_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )?;
        let depth = loaded.plan_metadata.applied_depth_decision.clone();
        let fanout = loaded.plan_metadata.applied_fanout_decision.clone();
        let lowering_evidence = if depth.is_some() || fanout.is_some() {
            Some(BoundLoweringEvidence {
                plan_sha256: lowering_document_sha256(&value)?,
                depth,
                fanout,
            })
        } else {
            None
        };
        Ok(Self {
            value,
            lowering_evidence,
        })
    }

    pub(crate) fn into_value(self) -> Value {
        self.value
    }

    fn load_normal_intake(self, repo: &Path) -> Result<LoadedSupervisorPlan> {
        let evidence = self
            .bound_lowering_evidence()?
            .map(|receipt| (receipt.depth.clone(), receipt.fanout.clone()));
        let mut loaded = load_normal_intake_document(self.value, repo)?;
        if let Some((depth, fanout)) = evidence {
            loaded.plan_metadata.applied_depth_decision = depth;
            loaded.plan_metadata.applied_fanout_decision = fanout;
        }
        Ok(loaded)
    }

    fn load_autopilot_dispatch(&self, path: &Path, repo: &Path) -> Result<LoadedSupervisorPlan> {
        let contents = read_supervisor_input(path, "supervisor plan")?;
        let mut loaded =
            parse_supervisor_plan_with_effective_transform(&contents, Some(repo), |value| {
                if *value != self.value {
                    bail!("bound Autopilot supervisor plan changed before dispatch");
                }
                Ok(())
            })?;
        if let Some(receipt) = self.bound_lowering_evidence()? {
            loaded.plan_metadata.applied_depth_decision = receipt.depth.clone();
            loaded.plan_metadata.applied_fanout_decision = receipt.fanout.clone();
        }
        Ok(loaded)
    }

    fn bound_lowering_evidence(&self) -> Result<Option<&BoundLoweringEvidence>> {
        let Some(receipt) = &self.lowering_evidence else {
            return Ok(None);
        };
        Ok((lowering_document_sha256(&self.value)? == receipt.plan_sha256).then_some(receipt))
    }
}

impl std::fmt::Debug for SupervisorPlanDocument {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.value, formatter)
    }
}

impl std::ops::Deref for SupervisorPlanDocument {
    type Target = Value;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl std::ops::DerefMut for SupervisorPlanDocument {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

fn lowering_document_sha256(document: &Value) -> Result<String> {
    // Normal intake appends its runtime selection after lowering. Bind all
    // other fields, including the receipt and the frozen routing policy.
    let bound_fields: BTreeMap<_, _> = document
        .as_object()
        .context("normalized supervisor plan must be a JSON object")?
        .iter()
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "normal_intake_selection"
                    | "normal_intake_decision"
                    | "normal_intake_decision_sha256"
            )
        })
        .collect();
    Ok(crate::artifacts::state_auth::sha256_hex(
        &serde_json::to_vec(&bound_fields)?,
    ))
}

/// Static repository conditions for the offline `supervise plan` command.
/// Shared parse and validation do not call this. A read-only plan is skipped.
pub(crate) fn refuse_writable_plan_static_repository_conditions(
    plan: &SupervisorPlan,
    repo: &Path,
) -> Result<()> {
    if super::plan_validation::plan_has_writable_worker_or_assignment(plan) {
        super::plan_validation::refuse_writable_static_repository_conditions(repo)?;
    }
    Ok(())
}

/// Machine-readable failure envelope for `supervise plan --json`.
///
/// The CLI still prints the full error chain on stderr and exits nonzero.
/// This envelope is the stdout payload for inventory and other planning
/// failures; it does not recover or fall back to a degraded plan.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SupervisorPlanErrorEnvelope {
    pub success: bool,
    pub status: &'static str,
    pub error: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<String>,
}

pub fn supervisor_plan_error_envelope(error: &anyhow::Error) -> SupervisorPlanErrorEnvelope {
    SupervisorPlanErrorEnvelope {
        success: false,
        status: "error",
        error: error.to_string(),
        causes: error
            .chain()
            .skip(1)
            .map(|cause| cause.to_string())
            .collect(),
    }
}

pub(super) fn supervisor_plan_and_consultant_from_task_file(
    repo: impl AsRef<Path>,
    task_file: impl AsRef<Path>,
) -> Result<LoadedSupervisorPlan> {
    let repo = discover_repo_root(repo.as_ref())?;
    let task_file = task_file.as_ref();
    let task = read_supervisor_input(task_file, "task file")?;
    if let Ok(value) = serde_json::from_str::<Value>(&task) {
        if value.get("kind").and_then(Value::as_str) == Some("bounded_code_change") {
            return bounded_change::author(
                &repo,
                serde_json::from_value(value).context("invalid bounded code change request")?,
            );
        }
        return parse_supervisor_plan_with_consultant_in_repo(&task, Some(&repo))
            .with_context(|| format!("failed to parse supervisor plan {}", task_file.display()));
    }

    supervisor_plan_and_consultant_from_goal_spec(
        &repo,
        "",
        &task,
        Some(path_relative_to(&repo, task_file)),
    )
    .map_err(|error| {
        error.context(format!(
            "failed to plan plain-text task specification {}",
            task_file.display()
        ))
    })
}

fn supervisor_plan_and_consultant_from_goal_spec(
    repo: &Path,
    goal: &str,
    spec: &str,
    task_file: Option<PathBuf>,
) -> Result<LoadedSupervisorPlan> {
    let proposal = planning::propose_task_decomposition(repo, goal, spec)
        .context("failed to decompose goal/spec into repository workstreams")?;
    supervisor_plan_and_consultant_from_goal_spec_proposal(
        goal,
        spec,
        task_file,
        proposal,
        Some(repo),
    )
}

/// Lowers an already validated planning session into the ordinary supervisor
/// plan type without invoking a provider or reading repository state.
///
/// Heuristic sessions retain the established read-only planning-root plus
/// execution-child shape. Provider sessions retain the provider's validated
/// recursive assignment forest. Execution leaves use direct terminal Workers;
/// planning nodes retain their parent-scheduled coordination role.
pub fn supervisor_plan_from_task_planning_session(
    goal: &str,
    spec: &str,
    session: &planning::TaskPlanningSession,
) -> Result<SupervisorPlan> {
    Ok(
        supervisor_plan_and_consultant_from_task_planning_session(goal, spec, None, session, None)?
            .plan,
    )
}

/// Lowers a validated planning session against a repository so generated
/// design-decision claims can use the authenticated DecisionStore.
pub fn supervisor_plan_from_task_planning_session_in_repo(
    repo: impl AsRef<Path>,
    goal: &str,
    spec: &str,
    session: &planning::TaskPlanningSession,
) -> Result<SupervisorPlan> {
    let repo = discover_repo_root(repo.as_ref())?;
    Ok(supervisor_plan_and_consultant_from_task_planning_session(
        goal,
        spec,
        None,
        session,
        Some(&repo),
    )?
    .plan)
}

/// Applies the heuristic feedback re-plan hook and lowers the revised remaining
/// work into an ordinary supervisor plan. This does not invoke a planner model.
pub fn supervisor_plan_from_feedback_replan(
    repo: impl AsRef<Path>,
    goal: &str,
    spec: &str,
    session: &mut planning::TaskPlanningSession,
    feedback: &planning::TaskExecutionFeedback,
) -> Result<SupervisorPlan> {
    let repo = discover_repo_root(repo.as_ref())?;
    planning::replan_task_decomposition_from_feedback(&repo, session, feedback)
        .context("failed to re-plan remaining work from execution feedback")?;
    supervisor_plan_and_consultant_from_task_planning_session(
        goal,
        spec,
        None,
        session,
        Some(&repo),
    )
    .map(|loaded| loaded.plan)
    .context("failed to lower the feedback re-plan into a supervisor plan")
}

/// Lowers an already validated planning session into the normalized,
/// round-trippable supervisor plan document used by the file-entry APIs.
pub fn supervisor_plan_document_from_task_planning_session(
    goal: &str,
    spec: &str,
    session: &planning::TaskPlanningSession,
) -> Result<Value> {
    let loaded =
        supervisor_plan_and_consultant_from_task_planning_session(goal, spec, None, session, None)?;
    supervisor_plan_report_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
}

fn remaining_routing_proposal(
    session: &planning::TaskPlanningSession,
) -> planning::TaskDecompositionProposal {
    let mut proposal = session.proposal().clone();
    proposal
        .fragments
        .retain(|fragment| !session.completed_fragment_ids().contains(&fragment.id));
    proposal
}

fn supervisor_plan_and_consultant_from_task_planning_session(
    goal: &str,
    spec: &str,
    task_file: Option<PathBuf>,
    session: &planning::TaskPlanningSession,
    repo: Option<&Path>,
) -> Result<LoadedSupervisorPlan> {
    match session.source() {
        planning::TaskPlanningSource::Heuristic => {
            if !session.provider_assignment_tree().is_empty() {
                bail!("heuristic planning session unexpectedly carries a provider assignment tree");
            }
            supervisor_plan_and_consultant_from_goal_spec_proposal(
                goal,
                spec,
                task_file,
                remaining_routing_proposal(session),
                repo,
            )
        }
        planning::TaskPlanningSource::Provider => {
            supervisor_plan_and_consultant_from_provider_session(
                goal, spec, task_file, session, repo,
            )
        }
    }
}

fn goal_spec_proposal_admits_task_routing_assessment(
    proposal: &planning::TaskDecompositionProposal,
) -> bool {
    !proposal.diagnostics.degraded
        && proposal.fragments.iter().all(|fragment| {
            proposal
                .assignments
                .iter()
                .any(|assignment| assignment.fragment_ids.contains(&fragment.id))
        })
}

pub(super) fn supervisor_plan_and_consultant_from_goal_spec_proposal(
    goal: &str,
    spec: &str,
    task_file: Option<PathBuf>,
    mut proposal: planning::TaskDecompositionProposal,
    repo: Option<&Path>,
) -> Result<LoadedSupervisorPlan> {
    if proposal.assignments.is_empty() {
        bail!("{}", empty_goal_spec_workstream_message(&proposal));
    }
    planning::validate_task_assignment_disjointness(&proposal.assignments)
        .context("goal/spec workstreams are not independently assignable")?;

    // Resolve the bounded repository policy before lowering; this exact receipt
    // travels with the plan and must not be reloaded during launch selection.
    let resolved_routing_policy = repo
        .map(crate::selection::routing_policy::load_routing_policy)
        .transpose()?;
    let task = combined_goal_spec(goal, spec);
    let task_routing_assessment = resolved_routing_policy
        .as_ref()
        .filter(|frozen| frozen.policy.task_estimation.is_some())
        .filter(|_| goal_spec_proposal_admits_task_routing_assessment(&proposal))
        .map(|frozen| super::assess_task_routing(&task, &proposal, frozen))
        .transpose()?;
    let has_declared_dependencies = proposal
        .assignments
        .iter()
        .any(|assignment| !assignment.decision_dependencies.is_empty());
    let (direct_worker, coordinated_workers, applied_fanout_decision) = if let Some(frozen) =
        resolved_routing_policy
            .as_ref()
            .filter(|_| goal_spec_proposal_admits_task_routing_assessment(&proposal))
    {
        let assessment = crate::selection::routing_policy::TaskRoutingFeatures {
            scope_paths: 0,
            scope_modules: 0,
            complexity: 0,
            risk: 0,
            horizon: 0,
            context_tokens: 0,
            dependency_edges: 0,
            independent_groups: 0,
            evidence: vec![
                "score_and_context_lower_bounds_unassessed_at_structural_lowering".into(),
            ],
        };
        let assessment_features = task_routing_assessment
            .as_ref()
            .map(|assessment| &assessment.features)
            .unwrap_or(&assessment);
        let tree = &frozen.policy.tree;
        let (features, grain) =
            super::task_routing::classify_proposal(&proposal, assessment_features, tree)?;
        // Grain alone can be DirectWorker when too few independent groups are
        // available for coordination. Keep the planning gates in that case.
        let direct_worker = grain == crate::selection::routing_policy::TaskGrain::DirectWorker
            && proposal.assignments.len() == 1
            && !has_declared_dependencies
            && features.complexity < tree.coordinated_complexity_min
            && features.risk < tree.coordinated_risk_min
            && features.horizon < tree.coordinated_horizon_min
            && features.context_tokens < tree.coordinated_context_tokens_min;
        let coordinated_workers = grain
            == crate::selection::routing_policy::TaskGrain::CoordinatedWorkers
            && features.independent_groups == proposal.assignments.len()
            && proposal.assignments.len() >= 2
            && !has_declared_dependencies
            && proposal
                .assignments
                .iter()
                .all(|assignment| !assignment.assigned_paths.is_empty());
        let fanout = (coordinated_workers || proposal.assignments.len() == 1)
            .then(|| {
                super::depth_record::apply_goal_spec_fanout(
                    &mut proposal,
                    frozen,
                    features,
                    task_routing_assessment.is_some(),
                    !direct_worker,
                )
            })
            .transpose()?;
        (direct_worker, coordinated_workers, fanout)
    } else {
        // Document-only callers without a resolved repository, and incomplete
        // or degraded proposals, keep the existing conservative graph. Never
        // read an ambient repository's policy here.
        (false, false, None)
    };
    if coordinated_workers {
        let frozen =
            resolved_routing_policy.context("coordinated lowering lost its frozen policy")?;
        let mut lowered = if let Some(max_workers_per_coordinator) =
            frozen.policy.tree.max_workers_per_coordinator
        {
            lower_depth_applied_coordinated_proposal(
                goal,
                spec,
                task_file,
                proposal,
                frozen,
                task_routing_assessment,
                repo,
                max_workers_per_coordinator,
            )
        } else {
            lower_coordinated_execution_proposal(
                goal,
                spec,
                task_file,
                proposal,
                frozen,
                task_routing_assessment,
                repo,
            )
        }?;
        lowered.plan_metadata.applied_fanout_decision = applied_fanout_decision;
        return Ok(lowered);
    }
    let explicit_new_file_workstream = authoritative_new_file_workstream_id(&proposal);
    let explicit_existing_file_edit_workstream =
        authoritative_existing_file_edit_workstream_id(&proposal);

    let spec_fragment_ids = proposal
        .fragments
        .iter()
        .map(|fragment| fragment.id.clone())
        .collect::<Vec<_>>();
    let declared_dependencies = proposal
        .assignments
        .iter()
        .filter(|assignment| !assignment.decision_dependencies.is_empty())
        .map(|assignment| {
            (
                assignment.id.clone(),
                assignment.decision_dependencies.clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut spec_fragment_ids_by_assignment = BTreeMap::new();
    let assignment_metadata = AssignmentMetadata::new();
    let workstream_count = proposal.assignments.len();
    let assignment_capacity = workstream_count
        .checked_mul(if direct_worker { 1 } else { 2 })
        .context("goal/spec workstream count overflowed the assignment capacity")?;
    let planned_depth = if direct_worker {
        MIN_SUPERVISOR_DEPTH
    } else {
        MIN_SUPERVISOR_DEPTH.saturating_add(1)
    };
    if let Some(frozen) = &resolved_routing_policy {
        if workstream_count > frozen.policy.tree.max_workers
            || usize::from(planned_depth) > frozen.policy.tree.max_depth
        {
            bail!("validated workstreams exceed the frozen routing tree limits");
        }
    }
    let mut assignments = Vec::with_capacity(assignment_capacity);
    let mut assignment_schedule = Vec::with_capacity(assignment_capacity);
    for assignment in proposal.assignments {
        let planning_id = format!("{}-planning", assignment.id);
        let planning_task = format!(
            "Read-only planning gate for workstream '{}'. Review the proposed scope and implementation task without editing files or delegating implementation. Confirm whether the execution child can proceed safely.\n\nExecution task:\n{}",
            assignment.id, assignment.task
        );
        let is_explicit_new_file_workstream =
            explicit_new_file_workstream.as_deref() == Some(assignment.id.as_str());
        let is_explicit_existing_file_edit_workstream =
            explicit_existing_file_edit_workstream.as_deref() == Some(assignment.id.as_str());
        let generated_preclaim_notes = if direct_worker && is_explicit_new_file_workstream {
            Some(direct_file_preclaim_directive(
                &assignment,
                "direct_explicit_new_file_creation",
            )?)
        } else if direct_worker && is_explicit_existing_file_edit_workstream {
            Some(direct_file_preclaim_directive(
                &assignment,
                "direct_existing_git_visible_regular_file_edit",
            )?)
        } else if is_explicit_new_file_workstream {
            Some(explicit_new_file_preclaim_directive(
                &assignment,
                &planning_id,
                &planning_task,
            )?)
        } else if is_explicit_existing_file_edit_workstream {
            Some(explicit_existing_file_edit_preclaim_directive(
                &assignment,
                &planning_id,
                &planning_task,
            )?)
        } else {
            None
        };
        if !direct_worker {
            let planning_index = assignments.len();
            assignments.push(OrchestratorAssignment {
                assignment_shape: None,
                id: planning_id.clone(),
                phase: AssignmentPhase::Planning,
                runtime: None,
                role: AgentRole::ChildOrchestrator,
                role_category: Some(AgentRole::ChildOrchestrator.authority_category()),
                selection_source: None,
                assigned_paths: assignment.assigned_paths.clone(),
                semantic_symbols: assignment.semantic_symbols.clone(),
                semantic_modules: assignment.semantic_modules.clone(),
                task: Some(planning_task),
                worker_assignments: Vec::new(),
                environment_requirements: Vec::new(),
                licensed_breakage: None,
                notes: generated_preclaim_notes.clone().or_else(|| {
                    Some(
                        "MARS-visible read-only planning root; its execution child is parent-gated"
                            .to_string(),
                    )
                }),
                decision_refs: Vec::new(),
            });
            assignment_schedule.push(AssignmentScheduleEntry {
                assignment_id: planning_id.clone(),
                parent_assignment_id: None,
                depth: MIN_SUPERVISOR_DEPTH,
                flattened_index: planning_index,
            });
        }

        spec_fragment_ids_by_assignment
            .insert(assignment.id.clone(), assignment.fragment_ids.clone());
        let execution_index = assignments.len();
        assignments.push(OrchestratorAssignment {
            assignment_shape: None,
            id: assignment.id.clone(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: Some(AgentRole::Worker.authority_category()),
            selection_source: None,
            assigned_paths: assignment.assigned_paths,
            semantic_symbols: assignment.semantic_symbols,
            semantic_modules: assignment.semantic_modules,
            task: Some(assignment.task),
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: generated_preclaim_notes.or_else(|| {
                if direct_worker {
                    return Some("Direct terminal Worker selected from validated task grain by frozen routing policy".into());
                }
                Some(format!(
                    "Execution child admitted only after read-only planning root '{planning_id}' succeeds"
                ))
            }),
            decision_refs: Vec::new(),
        });
        assignment_schedule.push(AssignmentScheduleEntry {
            assignment_id: assignment.id,
            parent_assignment_id: (!direct_worker).then_some(planning_id),
            depth: planned_depth,
            flattened_index: execution_index,
        });
    }
    apply_generated_design_decisions(
        repo,
        goal,
        spec,
        &mut assignments,
        &assignment_schedule,
        &declared_dependencies,
    )?;
    let plan = SupervisorPlan {
        version: SUPERVISOR_SCHEMA_VERSION,
        task,
        task_file,
        max_depth: planned_depth,
        max_child_assignments: if resolved_routing_policy.is_some() {
            assignment_capacity
        } else {
            assignment_capacity.max(DEFAULT_MAX_CHILD_ASSIGNMENTS)
        },
        max_child_retries: DEFAULT_MAX_CHILD_RETRIES,
        max_gate_corrections: GENERATED_PLAN_MAX_GATE_CORRECTIONS,
        child_timeout_seconds: DEFAULT_CHILD_TIMEOUT_SECONDS,
        semantic_coordination: SemanticCoordinationMode::Off,
        role_models: BTreeMap::new(),
        model_pricing: BTreeMap::new(),
        review_lenses: default_supervisor_review_lenses(),
        review_lens_correlation: Default::default(),
        review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
        assignments,
    };
    let metadata = SupervisorPlanMetadata {
        bounded_code_change: None,
        operator_pricing: None,
        objective_profile: None,
        resolved_objective_profile: None,
        execution_target: None,
        spec_fragment_ids,
        spec_fragment_ids_by_assignment,
        assignment_schedule,
        coverage_gaps: Vec::new(),
        run_budget: conservative_generated_role_budget(),
        run_budget_max_duration_seconds: None,
        admission: SupervisorAdmissionConfig::default(),
        evidence_only_reaudit: None,
        generated_follow_up: None,
        path_proposal: proposal.diagnostics.clone(),
        router: SupervisorRouterConfig::default(),
        resolved_routing_policy,
        applied_depth_decision: None,
        applied_fanout_decision,
        task_routing_assessment,
        normal_intake_selection: None,
        normal_intake_decision: None,
    };
    let (plan, plan_metadata) = validate_supervisor_plan_in_repo(plan, metadata, repo)?;
    Ok(LoadedSupervisorPlan {
        plan,
        consultant: SupervisorConsultantPlan::default(),
        assignment_metadata,
        plan_metadata,
    })
}

/// A newly authored Execution parent owns the exact union. Nested Workers remain
/// proposal data until its authenticated, quiescent frozen turn issues grants.
fn lower_coordinated_execution_proposal(
    goal: &str,
    spec: &str,
    task_file: Option<PathBuf>,
    proposal: planning::TaskDecompositionProposal,
    frozen: crate::selection::routing_policy::FrozenRoutingPolicy,
    task_routing_assessment: Option<TaskRoutingAssessment>,
    repo: Option<&Path>,
) -> Result<LoadedSupervisorPlan> {
    let worker_count = proposal.assignments.len();
    let depth = MIN_SUPERVISOR_DEPTH
        .checked_add(1)
        .context("coordinated depth overflow")?;
    if worker_count > frozen.policy.tree.max_workers
        || usize::from(depth) > frozen.policy.tree.max_depth
    {
        bail!("coordinated Execution tree exceeds the frozen routing limits");
    }
    let task = combined_goal_spec(goal, spec);
    let task_hash = crate::artifacts::state_auth::sha256_hex(task.as_bytes());
    let mut parent_id = format!("coordinated-execution-{}", &task_hash[..16]);
    while proposal
        .assignments
        .iter()
        .any(|worker| worker.id == parent_id)
    {
        parent_id.push_str("-parent");
    }
    let spec_fragment_ids = proposal
        .fragments
        .iter()
        .map(|fragment| fragment.id.clone())
        .collect::<Vec<_>>();
    let mut fragments_by_assignment =
        BTreeMap::from([(parent_id.clone(), spec_fragment_ids.clone())]);
    let mut paths = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    let mut modules = BTreeSet::new();
    let mut workers = Vec::with_capacity(worker_count);
    for assignment in proposal.assignments {
        let worker_paths = assignment
            .assigned_paths
            .into_iter()
            .map(crate::sync::normalize_repo_relative_path)
            .collect::<crate::sync::Result<BTreeSet<_>>>()?;
        paths.extend(worker_paths.iter().cloned());
        symbols.extend(assignment.semantic_symbols.iter().cloned());
        modules.extend(assignment.semantic_modules.iter().cloned());
        fragments_by_assignment.insert(assignment.id.clone(), assignment.fragment_ids);
        workers.push(WorkerAssignment {
            id: assignment.id,
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: None,
            assigned_paths: worker_paths.into_iter().collect(),
            semantic_symbols: assignment.semantic_symbols,
            semantic_modules: assignment.semantic_modules,
            task: Some(assignment.task),
            environment_requirements: Vec::new(),
            report_path: None,
        });
    }
    let parent = OrchestratorAssignment {
        assignment_shape: None,
        id:parent_id.clone(), phase:AssignmentPhase::Execution, runtime:None,
        role:AgentRole::ChildOrchestrator, role_category:Some(RoleCategory::DelegatingCoordinator),
        selection_source:None, assigned_paths:paths.into_iter().collect(),
        semantic_symbols:symbols.into_iter().collect(), semantic_modules:modules.into_iter().collect(),
        task:Some(task.clone()), worker_assignments:workers, environment_requirements:Vec::new(),
        licensed_breakage:None, notes:Some("Execution parent selected by frozen coordinated task grain; nested scopes require live authenticated frozen grants and actual isolated captures".into()),
        decision_refs:Vec::new(),
    };
    // No Planning identity is copied and no nested Worker is scheduled twice.
    let schedule = vec![AssignmentScheduleEntry {
        assignment_id: parent_id,
        parent_assignment_id: None,
        depth: MIN_SUPERVISOR_DEPTH,
        flattened_index: 0,
    }];
    let plan = SupervisorPlan {
        version: SUPERVISOR_SCHEMA_VERSION,
        task,
        task_file,
        max_depth: depth,
        max_child_assignments: worker_count
            .checked_add(1)
            .context("coordinated assignment capacity overflow")?,
        max_child_retries: DEFAULT_MAX_CHILD_RETRIES,
        max_gate_corrections: GENERATED_PLAN_MAX_GATE_CORRECTIONS,
        child_timeout_seconds: DEFAULT_CHILD_TIMEOUT_SECONDS,
        semantic_coordination: SemanticCoordinationMode::Off,
        role_models: BTreeMap::new(),
        model_pricing: BTreeMap::new(),
        review_lenses: default_supervisor_review_lenses(),
        review_lens_correlation: Default::default(),
        review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
        assignments: vec![parent],
    };
    let metadata = SupervisorPlanMetadata {
        spec_fragment_ids,
        spec_fragment_ids_by_assignment: fragments_by_assignment,
        assignment_schedule: schedule,
        run_budget: conservative_generated_role_budget(),
        path_proposal: proposal.diagnostics,
        resolved_routing_policy: Some(frozen),
        task_routing_assessment,
        ..SupervisorPlanMetadata::default()
    };
    let (plan, plan_metadata) = validate_supervisor_plan_in_repo(plan, metadata, repo)?;
    Ok(LoadedSupervisorPlan {
        plan,
        consultant: SupervisorConsultantPlan::default(),
        assignment_metadata: AssignmentMetadata::new(),
        plan_metadata,
    })
}

fn coordinated_goal_spec_depth_decision(
    workstream_count: usize,
    tree: &crate::selection::routing_policy::TreeRoutingPolicy,
    max_workers_per_coordinator: usize,
) -> Result<DepthDecisionRecord> {
    let model = DepthCostModel::uncalibrated_prior();
    let work_units = u32::try_from(workstream_count)
        .context("coordinated workstream count overflowed the depth decision")?;
    let input = DepthDecisionInput {
        work_units,
        estimated_work_tokens: u64::from(work_units).saturating_mul(model.worker_capacity_tokens),
        max_child_assignments: u32::try_from(max_workers_per_coordinator).unwrap_or(u32::MAX),
        depth_ceiling: u8::try_from(tree.max_depth.saturating_sub(1))
            .unwrap_or(3)
            .clamp(1, 3),
    };
    Ok(decide_depth(
        &input,
        &model,
        &crate::optimizer::EvaluationFunction::shipped_default(),
    )?)
}

/// Goal/spec coordinated lowering under the operator's per-coordinator Worker
/// bound (#830): the coordination-depth decision selects the plan shape.
///
/// Depth 2 keeps the single coordinated Execution parent byte-identical to the
/// unbounded plan; depth 3 nests Execution coordinators under one read-only
/// Planning root.
#[allow(clippy::too_many_arguments)]
fn lower_depth_applied_coordinated_proposal(
    goal: &str,
    spec: &str,
    task_file: Option<PathBuf>,
    proposal: planning::TaskDecompositionProposal,
    frozen: crate::selection::routing_policy::FrozenRoutingPolicy,
    task_routing_assessment: Option<TaskRoutingAssessment>,
    repo: Option<&Path>,
    max_workers_per_coordinator: usize,
) -> Result<LoadedSupervisorPlan> {
    let workstream_count = proposal.assignments.len();
    let record = coordinated_goal_spec_depth_decision(
        workstream_count,
        &frozen.policy.tree,
        max_workers_per_coordinator,
    )?;
    let mut lowered = match &record.decision {
        DepthDecision::Refused { reason } => bail!(
            "coordinated proposal refused by the applied coordination-depth decision: {reason}"
        ),
        DepthDecision::Selected { depth: 1, .. } => bail!(
            "coordinated proposal refused by the applied coordination-depth decision: depth 1 cannot hold coordinated workstreams"
        ),
        DepthDecision::Selected { workers, .. } if *workers != u64::from(record.input.work_units) =>
        {
            bail!(
                "coordinated proposal refused by the applied coordination-depth decision: merging workstreams is not supported (decision holds {workers} Workers for {workstream_count} workstreams)"
            )
        }
        DepthDecision::Selected { depth: 2, .. } => {
            lower_coordinated_execution_proposal(
                goal,
                spec,
                task_file,
                proposal,
                frozen,
                task_routing_assessment,
                repo,
            )
        }
        DepthDecision::Selected { depth: 3, .. } => {
            lower_nested_coordinated_execution_proposal(
                goal,
                spec,
                task_file,
                proposal,
                frozen,
                task_routing_assessment,
                repo,
                max_workers_per_coordinator,
            )
        }
        DepthDecision::Selected { depth, .. } => bail!(
            "coordinated proposal refused by the applied coordination-depth decision: depth {depth} exceeds the one nested coordinator level"
        ),
    }?;
    lowered.plan_metadata.applied_depth_decision = Some(record);
    Ok(lowered)
}

/// Depth-3 applied lowering: one read-only Planning root scheduling contiguous
/// groups of Workers under Execution coordinators.
#[allow(clippy::too_many_arguments)]
fn lower_nested_coordinated_execution_proposal(
    goal: &str,
    spec: &str,
    task_file: Option<PathBuf>,
    proposal: planning::TaskDecompositionProposal,
    frozen: crate::selection::routing_policy::FrozenRoutingPolicy,
    task_routing_assessment: Option<TaskRoutingAssessment>,
    repo: Option<&Path>,
    max_workers_per_coordinator: usize,
) -> Result<LoadedSupervisorPlan> {
    let worker_count = proposal.assignments.len();
    if worker_count > frozen.policy.tree.max_workers || 4 > frozen.policy.tree.max_depth {
        bail!("coordinated Execution tree exceeds the frozen routing limits");
    }
    let coordinator_count = worker_count.div_ceil(max_workers_per_coordinator);
    let base_group_size = worker_count / coordinator_count;
    let larger_groups = worker_count % coordinator_count;
    if base_group_size < 2 {
        bail!(
            "a nested Execution coordinator needs at least two Workers (bound {max_workers_per_coordinator}, workstreams {worker_count})"
        );
    }
    let task = combined_goal_spec(goal, spec);
    let task_hash = crate::artifacts::state_auth::sha256_hex(task.as_bytes());
    let mut id_suffix = String::new();
    let (planning_id, coordinator_ids) = loop {
        let planning_id = format!("coordinated-planning-{}{}", &task_hash[..16], id_suffix);
        let coordinator_ids = (1..=coordinator_count)
            .map(|index| {
                format!(
                    "coordinated-execution-{}{}-{index}",
                    &task_hash[..16],
                    id_suffix
                )
            })
            .collect::<Vec<_>>();
        if !proposal
            .assignments
            .iter()
            .any(|worker| worker.id == planning_id || coordinator_ids.contains(&worker.id))
        {
            break (planning_id, coordinator_ids);
        }
        id_suffix.push_str("-parent");
    };
    let spec_fragment_ids = proposal
        .fragments
        .iter()
        .map(|fragment| fragment.id.clone())
        .collect::<Vec<_>>();
    let mut fragments_by_assignment = BTreeMap::new();
    let mut root_paths = BTreeSet::new();
    let mut root_symbols = BTreeSet::new();
    let mut root_modules = BTreeSet::new();
    let mut workers = Vec::with_capacity(worker_count);
    for assignment in proposal.assignments {
        let worker_paths = assignment
            .assigned_paths
            .into_iter()
            .map(crate::sync::normalize_repo_relative_path)
            .collect::<crate::sync::Result<BTreeSet<_>>>()?;
        root_paths.extend(worker_paths.iter().cloned());
        root_symbols.extend(assignment.semantic_symbols.iter().cloned());
        root_modules.extend(assignment.semantic_modules.iter().cloned());
        fragments_by_assignment.insert(assignment.id.clone(), assignment.fragment_ids.clone());
        workers.push(WorkerAssignment {
            id: assignment.id,
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: None,
            assigned_paths: worker_paths.into_iter().collect(),
            semantic_symbols: assignment.semantic_symbols,
            semantic_modules: assignment.semantic_modules,
            task: Some(assignment.task),
            environment_requirements: Vec::new(),
            report_path: None,
        });
    }
    // Contiguous groups in proposal order; the first `larger_groups` groups
    // are one Worker larger than the rest.
    let mut groups: Vec<Vec<usize>> = Vec::with_capacity(coordinator_count);
    let mut start = 0;
    for group in 0..coordinator_count {
        let size = base_group_size + usize::from(group < larger_groups);
        groups.push((start..start + size).collect());
        start += size;
    }
    let mut coordinators = Vec::with_capacity(coordinator_count);
    for (coordinator_id, worker_indexes) in coordinator_ids.iter().zip(&groups) {
        let mut paths = BTreeSet::new();
        let mut symbols = BTreeSet::new();
        let mut modules = BTreeSet::new();
        let mut fragments = BTreeSet::new();
        let mut group_workers = Vec::with_capacity(worker_indexes.len());
        for &worker_index in worker_indexes {
            let worker = &workers[worker_index];
            paths.extend(worker.assigned_paths.iter().cloned());
            symbols.extend(worker.semantic_symbols.iter().cloned());
            modules.extend(worker.semantic_modules.iter().cloned());
            fragments.extend(
                fragments_by_assignment
                    .get(&worker.id)
                    .cloned()
                    .unwrap_or_default(),
            );
            group_workers.push(worker.clone());
        }
        fragments_by_assignment.insert(
            coordinator_id.clone(),
            fragments.into_iter().collect::<Vec<_>>(),
        );
        coordinators.push(OrchestratorAssignment {
            assignment_shape: None,
            id: coordinator_id.clone(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: Some(RoleCategory::DelegatingCoordinator),
            selection_source: None,
            assigned_paths: paths.into_iter().collect(),
            semantic_symbols: symbols.into_iter().collect(),
            semantic_modules: modules.into_iter().collect(),
            task: Some(task.clone()),
            worker_assignments: group_workers,
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: Some("Execution parent selected by frozen coordinated task grain; nested scopes require live authenticated frozen grants and actual isolated captures".into()),
            decision_refs: Vec::new(),
        });
    }
    fragments_by_assignment.insert(planning_id.clone(), spec_fragment_ids.clone());
    let planning_task = format!(
        "Read-only planning gate for the coordinated Execution tree. Review the proposed scopes and implementation tasks without editing files or delegating implementation. Confirm whether the Execution coordinators can proceed safely.\n\nExecution task:\n{task}"
    );
    let planning_root = OrchestratorAssignment {
        assignment_shape: None,
        id: planning_id.clone(),
        phase: AssignmentPhase::Planning,
        runtime: None,
        role: AgentRole::ChildOrchestrator,
        role_category: Some(AgentRole::ChildOrchestrator.authority_category()),
        selection_source: None,
        assigned_paths: root_paths.into_iter().collect(),
        semantic_symbols: root_symbols.into_iter().collect(),
        semantic_modules: root_modules.into_iter().collect(),
        task: Some(planning_task),
        worker_assignments: Vec::new(),
        environment_requirements: Vec::new(),
        licensed_breakage: None,
        notes: Some(
            "Read-only coordinated planning root; its Execution coordinators are parent-gated"
                .into(),
        ),
        decision_refs: Vec::new(),
    };
    // The Planning root schedules first; every Execution coordinator is its child.
    let mut schedule = vec![AssignmentScheduleEntry {
        assignment_id: planning_id.clone(),
        parent_assignment_id: None,
        depth: MIN_SUPERVISOR_DEPTH,
        flattened_index: 0,
    }];
    for (index, coordinator_id) in coordinator_ids.iter().enumerate() {
        schedule.push(AssignmentScheduleEntry {
            assignment_id: coordinator_id.clone(),
            parent_assignment_id: Some(planning_id.clone()),
            depth: MIN_SUPERVISOR_DEPTH.saturating_add(1),
            flattened_index: index + 1,
        });
    }
    let mut assignments = Vec::with_capacity(1 + coordinator_count);
    assignments.push(planning_root);
    assignments.extend(coordinators);
    let plan = SupervisorPlan {
        version: SUPERVISOR_SCHEMA_VERSION,
        task,
        task_file,
        max_depth: 4,
        max_child_assignments: 1usize
            .checked_add(coordinator_count)
            .and_then(|count| count.checked_add(worker_count))
            .context("coordinated assignment capacity overflow")?,
        max_child_retries: DEFAULT_MAX_CHILD_RETRIES,
        max_gate_corrections: GENERATED_PLAN_MAX_GATE_CORRECTIONS,
        child_timeout_seconds: DEFAULT_CHILD_TIMEOUT_SECONDS,
        semantic_coordination: SemanticCoordinationMode::Off,
        role_models: BTreeMap::new(),
        model_pricing: BTreeMap::new(),
        review_lenses: default_supervisor_review_lenses(),
        review_lens_correlation: Default::default(),
        review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
        assignments,
    };
    let metadata = SupervisorPlanMetadata {
        spec_fragment_ids,
        spec_fragment_ids_by_assignment: fragments_by_assignment,
        assignment_schedule: schedule,
        run_budget: conservative_generated_role_budget(),
        path_proposal: proposal.diagnostics,
        resolved_routing_policy: Some(frozen),
        task_routing_assessment,
        ..SupervisorPlanMetadata::default()
    };
    let (plan, plan_metadata) = validate_supervisor_plan_in_repo(plan, metadata, repo)?;
    Ok(LoadedSupervisorPlan {
        plan,
        consultant: SupervisorConsultantPlan::default(),
        assignment_metadata: AssignmentMetadata::new(),
        plan_metadata,
    })
}

fn direct_file_preclaim_directive(
    assignment: &planning::TaskAssignmentProposal,
    kind: &str,
) -> Result<String> {
    let [assigned_path] = assignment.assigned_paths.as_slice() else {
        bail!("direct file contract requires one exact assigned path");
    };
    let payload = json!({"verification_contract": {
        "kind":kind,
        "assigned_path": assigned_path.to_str().context("direct file path must be UTF-8")?,
        "execution_assignment": {
            "id": assignment.id,
            "phase": AssignmentPhase::Execution,
            "role": AgentRole::Worker,
            "role_category": AgentRole::Worker.authority_category(),
            "task_sha256": crate::artifacts::state_auth::sha256_hex(assignment.task.as_bytes()),
        }
    }});
    Ok(format!(
        "{GENERATED_PRECLAIM_DIRECTIVE_PREFIX}{}",
        serde_json::to_string(&payload)?
    ))
}

#[cfg(test)]
mod task_routing_lowering_tests {
    use super::*;

    fn proposal() -> planning::TaskDecompositionProposal {
        serde_json::from_value(json!({
            "fragments":[{"id":"a","text":"Create marker.txt with one line: ready"}],
            "assignments":[{"id":"a","task":"Create marker.txt with one line: ready",
                "fragment_ids":["a"],"assigned_paths":["marker.txt"],
                "semantic_symbols":[],"semantic_modules":[]}],
            "diagnostics":{"degraded":false,"notes":[AUTHORITATIVE_NEW_FILE_DIAGNOSTIC]},
            "disjointness":{"disjoint":true,"conflicts":[]}
        }))
        .unwrap()
    }

    fn loaded(repo: &Path, proposal: planning::TaskDecompositionProposal) -> LoadedSupervisorPlan {
        supervisor_plan_and_consultant_from_goal_spec_proposal(
            "Complete the assigned work",
            "Complete and verify all fragments",
            None,
            proposal,
            Some(repo),
        )
        .unwrap()
    }

    fn budget_preflight_options(repo: &Path, plan_file: PathBuf) -> SupervisorRunOptions {
        SupervisorRunOptions {
            repo: repo.to_path_buf(),
            plan_file,
            run_id: RunId::new("effective-budget-preflight").unwrap(),
            parent_node: None,
            codex_bin: PathBuf::from("unused-budget-preflight-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: None,
        }
    }

    #[test]
    fn authored_run_cli_ceilings_refuse_before_loaded_plan_gate_or_artifacts() {
        skip_without_containment!();
        for limits in [
            RunBudgetLimits {
                soft_tokens: Some(1_000_000),
                ..RunBudgetLimits::default()
            },
            RunBudgetLimits {
                hard_tokens: Some(1_000_000),
                ..RunBudgetLimits::default()
            },
            RunBudgetLimits {
                soft_cost_usd: Some(1.0),
                ..RunBudgetLimits::default()
            },
            RunBudgetLimits {
                hard_cost_usd: Some(1.0),
                ..RunBudgetLimits::default()
            },
        ] {
            for (effective_limits, reserved, expected_gate_calls) in [
                (limits, false, 0),
                (limits, true, 1),
                (RunBudgetLimits::default(), false, 1),
            ] {
                let (owner, repo) = super::super::tests::injected_repository();
                let mut document = json!({
                    "version": SUPERVISOR_SCHEMA_VERSION,
                    "task": "budget preflight",
                    "max_child_assignments": 1,
                    "assignments": [{
                        "id": "child", "phase": "execution", "assigned_paths": ["README.md"]
                    }]
                });
                if reserved {
                    document["run_budget"] = json!({"role_token_reservations": {
                        "child_orchestrator": 10, "auditor": 10
                    }});
                }
                let plan_file = owner.path().join("plan.json");
                fs::write(&plan_file, serde_json::to_vec(&document).unwrap()).unwrap();
                let mut options = budget_preflight_options(&repo, plan_file);
                options.budget_overrides = effective_limits;
                // Exercise the public authored-plan route as well as its gated core.
                if expected_gate_calls == 0 {
                    let error = run_supervisor_plan_file_cascade_with_concurrency_policy(
                        options.clone(),
                        SupervisorConcurrencyPolicy::default(),
                    )
                    .unwrap_err();
                    assert!(
                        format!("{error:#}")
                            .contains("run_budget.role_token_reservations.child_orchestrator"),
                        "{error:#}"
                    );
                    let error =
                        run_supervisor_plan_file_with_max_concurrent_children(options.clone(), 1)
                            .unwrap_err();
                    assert!(
                        format!("{error:#}")
                            .contains("run_budget.role_token_reservations.child_orchestrator"),
                        "{error:#}"
                    );
                }
                let outer_run_id = options.run_id.clone();
                let gate_calls = std::cell::Cell::new(0);
                let mut gate = |_plan: &SupervisorPlan| -> Result<Option<GateDenial>> {
                    gate_calls.set(gate_calls.get() + 1);
                    bail!("budget-preflight gate reached");
                };
                let external_runner = |_command: &ExternalAgentCommand,
                                       _cancellation: &ProcessCancellation,
                                       _review: Option<ExternalPreActionReviewRuntime<'_>>|
                 -> ExternalAgentRun {
                    panic!("budget preflight must not dispatch a provider")
                };
                let cancellation_observed = AtomicBool::new(false);
                let source_dispatch_started = AtomicBool::new(false);
                let error = run_supervisor_plan_file_cascade_with_gate(
                    options,
                    SupervisorConcurrencyPolicy::default(),
                    GeneratedFollowUpQueueEntrypoint::SuperviseRun,
                    &outer_run_id,
                    None,
                    &cancellation_observed,
                    Some(&source_dispatch_started),
                    false,
                    None,
                    None,
                    None,
                    &mut gate,
                    &external_runner,
                )
                .unwrap_err();
                let expected_error = if expected_gate_calls == 0 {
                    "run_budget.role_token_reservations.child_orchestrator"
                } else {
                    "budget-preflight gate reached"
                };
                assert!(format!("{error:#}").contains(expected_error), "{error:#}");
                assert_eq!(gate_calls.get(), expected_gate_calls);
                assert!(!source_dispatch_started.load(Ordering::SeqCst));
                assert!(!repo.join(".mars").exists());
            }
        }
    }

    #[test]
    fn normal_document_cli_budget_refuses_before_run_artifacts() {
        let (owner, repo) = super::super::tests::injected_repository();
        let mut normalized = loaded(&repo, proposal());
        // Use the supported legacy document carrier without an assessed task.
        normalized.plan_metadata.task_routing_assessment = None;
        normalized.plan_metadata.run_budget = SupervisorBudgetConfig::default();
        let document = intake_document(&normalized);
        let parsed = load_normal_intake_document(document.clone(), &repo).unwrap();
        assert!(parsed.plan_metadata.run_budget.is_unconfigured());
        let mut options = budget_preflight_options(&repo, owner.path().join("unused.json"));
        options.budget_overrides.hard_tokens = Some(1_000_000);
        let role = parsed.plan.assignments[0].role;
        let error = run_supervisor_normal_document_cascade(
            options.clone(),
            SupervisorPlanDocument::from_loaded(&normalized).unwrap(),
            SupervisorConcurrencyPolicy::default(),
            false,
            None,
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains(&format!(
                "run_budget.role_token_reservations.{}",
                role.as_str()
            )),
            "{error:#}"
        );
        assert!(!repo.join(".mars").exists());

        let mut explicitly_reserved = parsed.clone();
        explicitly_reserved.plan_metadata.run_budget = conservative_generated_role_budget();
        validate_run_budget_pre_dispatch(&explicitly_reserved, &options, true)
            .expect("normal intake accepts positive explicit estimates with a CLI ceiling");
        options.budget_overrides = RunBudgetLimits::default();
        validate_run_budget_pre_dispatch(&parsed, &options, true)
            .expect("normal intake without a ceiling still accepts no estimates");
    }

    #[test]
    fn readme_goal_lowering_carries_replayable_assessment_through_the_file_entry() {
        let (_owner, repo) = super::super::tests::injected_repository();
        let goal = "Update `README.md`: append one final line that reads exactly `Hello from MARS`. Do not change any other file.";
        let documented_goal = format!("{goal} {}", planning::LITERAL_FILE_EDIT_EXECUTION_WORKFLOW);
        for goal in [goal, documented_goal.as_str()] {
            let session = planning::task_planning_session_with_test_inventory(
                &repo,
                "",
                goal,
                vec![PathBuf::from("README.md")],
            )
            .unwrap();
            // Only inventory is injected; assessment, lowering, serialization and
            // the file-entry replay are the production goal path.
            let loaded = supervisor_plan_and_consultant_from_task_planning_session(
                "",
                goal,
                None,
                &session,
                Some(&repo),
            )
            .unwrap();
            let document = supervisor_plan_value(
                &loaded.plan,
                &loaded.consultant,
                &loaded.assignment_metadata,
                &loaded.plan_metadata,
            )
            .unwrap();
            let parsed = parse_supervisor_plan_with_consultant_in_repo(
                &serde_json::to_string(&document).unwrap(),
                Some(&repo),
            )
            .unwrap();
            let frozen = parsed
                .plan_metadata
                .resolved_routing_policy
                .as_ref()
                .unwrap();
            let assessment = parsed
                .plan_metadata
                .task_routing_assessment
                .as_ref()
                .unwrap();
            assert_eq!(
                *assessment,
                super::super::assess_task_routing(&parsed.plan.task, session.proposal(), frozen)
                    .unwrap()
            );
            assert_eq!(
                loaded.plan_metadata.task_routing_assessment,
                parsed.plan_metadata.task_routing_assessment
            );
            let [worker] = parsed.plan.assignments.as_slice() else {
                panic!("one direct Worker")
            };
            assert_eq!(worker.role, AgentRole::Worker);
            assert_eq!(worker.task.as_deref(), Some(goal));
            assert!(worker
                .notes
                .as_deref()
                .unwrap()
                .starts_with(GENERATED_PRECLAIM_DIRECTIVE_PREFIX));
            let features = super::super::selection_bridge::routing_features_with_assessment(
                &parsed.plan,
                Some(assessment),
                Some(frozen),
            )
            .unwrap();
            for role in [AgentRole::Worker, AgentRole::Supervisor, AgentRole::Auditor] {
                let profile = super::super::selection_bridge::task_profile_with_assessment(
                    role,
                    Some(assessment),
                    Some(&features),
                    Some(frozen),
                )
                .unwrap();
                assert_eq!(profile.risk, crate::selection::RiskLevel::Low);
                assert_ne!(profile.context, crate::selection::ContextSize::Unknown);
            }
        }
    }

    #[test]
    fn assessed_task_carrier_round_trips_and_refuses_declaration_or_estimate_drift() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let loaded = loaded(repo.path(), proposal());
        let assessment = loaded
            .plan_metadata
            .task_routing_assessment
            .as_ref()
            .unwrap();
        let frozen = loaded
            .plan_metadata
            .resolved_routing_policy
            .as_ref()
            .unwrap();
        assessment
            .validate_for_task(frozen, &loaded.plan.task)
            .unwrap();
        assert!(assessment.features.context_tokens > 0);
        let value = intake_document(&loaded);
        let parsed = load_normal_intake_document(value.clone(), repo.path()).unwrap();
        assert_eq!(
            parsed.plan_metadata.task_routing_assessment,
            loaded.plan_metadata.task_routing_assessment
        );
        assert_eq!(
            task_routing_assessment_from_plan_document(&parsed.plan, &value).unwrap(),
            loaded.plan_metadata.task_routing_assessment
        );
        assert_eq!(
            intake_document(&parsed)["task_routing_assessment"],
            value["task_routing_assessment"]
        );

        let mut changed_task = value.clone();
        changed_task["task"] = json!("A different declared task");
        assert!(load_normal_intake_document(changed_task, repo.path()).is_err());
        let mut changed_score = value.clone();
        changed_score["task_routing_assessment"]["features"]["risk"] = json!(9999);
        assert!(load_normal_intake_document(changed_score, repo.path()).is_err());
        let mut changed_digest = value.clone();
        changed_digest["task_routing_assessment"]["declared_input_sha256"] = json!("0".repeat(64));
        assert!(load_normal_intake_document(changed_digest, repo.path()).is_err());
        let mut null = value.clone();
        null["task_routing_assessment"] = Value::Null;
        assert!(load_normal_intake_document(null, repo.path()).is_err());
        let mut orphan = value;
        orphan
            .as_object_mut()
            .unwrap()
            .remove("resolved_routing_policy");
        assert!(load_normal_intake_document(orphan, repo.path()).is_err());
    }

    #[test]
    fn legacy_task_carrier_is_omitted_and_incompatible_frozen_policy_refuses() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let mut loaded = loaded(repo.path(), proposal());
        let mut incompatible = loaded
            .plan_metadata
            .resolved_routing_policy
            .clone()
            .unwrap();
        incompatible.policy.task_estimation = None;
        incompatible.sha256 = crate::artifacts::state_auth::sha256_hex(
            &serde_json::to_vec(&incompatible.policy).unwrap(),
        );
        assert!(loaded
            .plan_metadata
            .task_routing_assessment
            .as_ref()
            .unwrap()
            .validate(&incompatible)
            .is_err());
        loaded.plan_metadata.task_routing_assessment = None;
        loaded.plan_metadata.resolved_routing_policy = Some(incompatible);
        let value = intake_document(&loaded);
        assert!(value.get("task_routing_assessment").is_none());
        let parsed = load_normal_intake_document(value.clone(), repo.path()).unwrap();
        assert!(parsed.plan_metadata.task_routing_assessment.is_none());
        assert!(
            task_routing_assessment_from_plan_document(&parsed.plan, &value)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn small_scope_is_one_worker_with_actual_direct_preclaim_identity() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let loaded = loaded(repo.path(), proposal());
        assert_eq!(loaded.plan.assignments.len(), 1);
        let worker = &loaded.plan.assignments[0];
        assert_eq!(worker.role, AgentRole::Worker);
        assert_eq!(worker.phase, AssignmentPhase::Execution);
        assert!(worker.runtime.is_none());
        assert!(loaded.plan.role_models.is_empty());
        assert!(loaded.plan_metadata.assignment_schedule[0]
            .parent_assignment_id
            .is_none());
        let directive: Value = serde_json::from_str(
            worker
                .notes
                .as_ref()
                .unwrap()
                .strip_prefix(GENERATED_PRECLAIM_DIRECTIVE_PREFIX)
                .unwrap(),
        )
        .unwrap();
        let contract = &directive["verification_contract"];
        assert_eq!(contract["kind"], "direct_explicit_new_file_creation");
        assert!(contract.get("planning_assignment").is_none());
        assert_eq!(contract["execution_assignment"]["id"], worker.id);
        assert_eq!(
            contract["execution_assignment"]["task_sha256"],
            crate::artifacts::state_auth::sha256_hex(worker.task.as_ref().unwrap().as_bytes())
        );
    }

    #[test]
    fn frozen_policy_round_trip_refuses_tampering_and_ignores_later_file_change() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let loaded = loaded(repo.path(), proposal());
        let value = supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .unwrap();
        fs::write(
            repo.path()
                .join(crate::selection::routing_policy::ROUTING_POLICY_FILE),
            "invalid later policy",
        )
        .unwrap();
        let parsed = load_normal_intake_document(value.clone(), repo.path()).unwrap();
        assert_eq!(parsed.plan, loaded.plan);
        assert!(parsed.plan_metadata.normal_intake_decision.is_none());
        assert!(value.get("normal_intake_decision").is_none());
        assert!(value.get("normal_intake_decision_sha256").is_none());
        assert_eq!(
            parsed.plan_metadata.resolved_routing_policy,
            loaded.plan_metadata.resolved_routing_policy
        );
        let mut missing_receipt = value.clone();
        missing_receipt
            .as_object_mut()
            .unwrap()
            .remove("resolved_routing_policy");
        assert!(load_normal_intake_document(missing_receipt, repo.path()).is_err());
        let mut tampered = value.clone();
        tampered["resolved_routing_policy"]["policy"]["tree"]["max_workers"] = json!(99);
        assert!(
            parse_supervisor_plan_with_consultant(&serde_json::to_string(&tampered).unwrap())
                .is_err()
        );
        let mut unknown = value;
        unknown["resolved_routing_policy"]["authority"] = json!("child-supplied");
        assert!(
            parse_supervisor_plan_with_consultant(&serde_json::to_string(&unknown).unwrap())
                .is_err()
        );
    }

    #[test]
    fn normal_intake_receipt_round_trip_preserves_scope_and_refuses_policy_or_schema_changes() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let mut loaded = loaded(repo.path(), proposal());
        let policy_digest = loaded
            .plan_metadata
            .resolved_routing_policy
            .as_ref()
            .unwrap()
            .sha256
            .clone();
        // This legacy schema fixture deliberately has no assessed task carrier.
        loaded.plan_metadata.task_routing_assessment = None;
        // Parsing this fixture proves schema preservation only, never observed
        // account support or dispatch authority. Scheduler must recheck those.
        loaded.plan_metadata.normal_intake_selection = Some(
            serde_json::from_value(json!({
                "candidate":{"runtime":"fixture", "model":"fixture-model", "effort":"minimal"},
                "account_binding":{"provider_id":"fixture", "account_id":"fixture-account",
                    "account_incarnation":"fixture-incarnation", "selection_revision":1},
                "catalog_revision":"fixture-revision", "catalog_digest":"fixture-digest",
                "policy_digest":policy_digest,
                "task_features":{"scope_paths":1, "scope_modules":1, "complexity":0,
                    "risk":0, "horizon":0, "context_tokens":0, "dependency_edges":0,
                    "independent_groups":1, "evidence":["schema-fixture-only"]},
                "control_transport":null
            }))
            .unwrap(),
        );
        let value = supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .unwrap();
        let parsed = load_normal_intake_document(value.clone(), repo.path()).unwrap();
        assert_eq!(parsed.plan, loaded.plan);
        assert_eq!(
            parsed.plan_metadata.normal_intake_selection,
            loaded.plan_metadata.normal_intake_selection
        );
        let round_trip = supervisor_plan_value(
            &parsed.plan,
            &parsed.consultant,
            &parsed.assignment_metadata,
            &parsed.plan_metadata,
        )
        .unwrap();
        assert_eq!(
            round_trip["normal_intake_selection"],
            value["normal_intake_selection"]
        );
        let mut digest_changed = value.clone();
        digest_changed["normal_intake_selection"]["policy_digest"] = json!("different");
        assert!(load_normal_intake_document(digest_changed, repo.path()).is_err());
        let mut unknown = value.clone();
        unknown["normal_intake_selection"]["authority"] = json!("dispatch");
        assert!(load_normal_intake_document(unknown, repo.path()).is_err());
        let mut unknown_account = value;
        unknown_account["normal_intake_selection"]["account_binding"]["credential"] =
            json!("invalid");
        assert!(load_normal_intake_document(unknown_account, repo.path()).is_err());
        loaded
            .plan_metadata
            .normal_intake_selection
            .as_mut()
            .unwrap()
            .policy_digest = "different".into();
        assert!(supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .is_err());
    }

    fn loaded_with_intake_decision(repo: &Path) -> LoadedSupervisorPlan {
        let mut loaded = loaded(repo, proposal());
        // This fixture tests historical receipt data, not task estimation.
        loaded.plan_metadata.task_routing_assessment = None;
        let frozen = loaded
            .plan_metadata
            .resolved_routing_policy
            .clone()
            .unwrap();
        let features = serde_json::from_value(json!({
            "scope_paths":1, "scope_modules":1, "complexity":0, "risk":0,
            "horizon":0, "context_tokens":0, "dependency_edges":0,
            "independent_groups":1, "evidence":["typed-decision-schema-fixture"]
        }))
        .unwrap();
        let receipt = crate::selection::routing_policy::RoutingPolicyReceipt {
            frozen: frozen.clone(),
            role: "worker".into(),
            features,
        };
        let mut decision = crate::selection::select_with_loaded_routing_policy(
            &crate::selection::selection_test_base_input(),
            &[],
            Some(&receipt),
        )
        .unwrap();
        assert_eq!(decision.status, crate::selection::DecisionStatus::Selected);
        decision.outcome_history = Some(crate::selection::AuthenticatedOutcomeHistoryProvenance {
            snapshot_sha256: "1".repeat(64),
            source_digests: vec!["2".repeat(64)],
            exclusions: vec!["fixture excluded an unauthenticated source".into()],
            projected_attempt_count: 1,
        });
        decision.operator_prior_data = Some(crate::selection::OperatorPriorDataProvenance {
            relative_path: "fixture/prior.json".into(),
            raw_sha256: "3".repeat(64),
            effective_sha256: "4".repeat(64),
        });
        // This fixture exercises evidence persistence, never account support or authority.
        loaded.plan_metadata.normal_intake_selection = Some(
            serde_json::from_value(json!({
                "candidate":decision.choice.as_ref().unwrap().candidate,
                "account_binding":{"provider_id":"fixture", "account_id":"fixture-account",
                    "account_incarnation":"fixture-incarnation", "selection_revision":1},
                "catalog_revision":"fixture-revision", "catalog_digest":"fixture-account-digest",
                "policy_digest":frozen.sha256, "task_features":receipt.features,
                "control_transport":null
            }))
            .unwrap(),
        );
        loaded.plan_metadata.normal_intake_decision = Some(decision);
        loaded
    }

    fn intake_document(loaded: &LoadedSupervisorPlan) -> Value {
        supervisor_plan_report_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .unwrap()
    }

    fn independent_workstream_proposal(count: usize) -> planning::TaskDecompositionProposal {
        let mut proposal = proposal();
        proposal.diagnostics.notes.clear();
        for index in 1..count {
            let id = format!("workstream-{index}");
            let task = format!("Edit file-{index}.rs");
            proposal.fragments.push(planning::TaskSpecFragment {
                id: id.clone(),
                text: task.clone(),
            });
            proposal.assignments.push(planning::TaskAssignmentProposal {
                id: id.clone(),
                task,
                fragment_ids: vec![id],
                assigned_paths: vec![PathBuf::from(format!("file-{index}.rs"))],
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                decision_dependencies: Vec::new(),
            });
        }
        proposal
    }

    fn write_tree_policy(repo: &Path, min_independent_groups: usize, max_depth: usize) {
        use crate::selection::routing_policy::{load_routing_policy, ROUTING_POLICY_FILE};

        let mut policy = load_routing_policy(repo).unwrap().policy;
        policy.tree.max_workers_per_coordinator = Some(2);
        policy.tree.min_independent_groups = min_independent_groups;
        policy.tree.max_depth = max_depth;
        std::fs::write(
            repo.join(ROUTING_POLICY_FILE),
            serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn goal_spec_fanout_packs_only_when_task_features_allow_it() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let proposal = independent_workstream_proposal(3);
        for (goal, worker_count, prior) in [
            ("Complete the assigned work", 2, "bounded_workstream_prior"),
            (
                "Delete obsolete behavior",
                3,
                "demanding_workstream_capacity",
            ),
        ] {
            let generated = supervisor_plan_and_consultant_from_goal_spec_proposal(
                goal,
                "Complete and verify all fragments",
                None,
                proposal.clone(),
                Some(repo.path()),
            )
            .unwrap();
            let [parent] = generated.plan.assignments.as_slice() else {
                panic!("coordinated execution must retain its parent");
            };
            assert_eq!(
                parent.effective_role_category(),
                RoleCategory::DelegatingCoordinator
            );
            let workers = &parent.worker_assignments;
            assert_eq!(workers.len(), worker_count);
            assert_eq!(
                generated.plan.review_aggregation_policy,
                ReviewAggregationPolicy::AllMustAccept
            );
            assert!(!generated.plan.review_lenses.is_empty());
            assert!(workers.iter().all(|worker| {
                worker.effective_role_category() == RoleCategory::NonDelegatingTerminalWorker
            }));
            let paths: Vec<_> = workers
                .iter()
                .flat_map(|worker| &worker.assigned_paths)
                .collect();
            assert_eq!(
                paths.iter().copied().collect::<BTreeSet<_>>(),
                proposal
                    .assignments
                    .iter()
                    .flat_map(|unit| &unit.assigned_paths)
                    .collect()
            );
            assert_eq!(paths.len(), proposal.assignments.len());
            for unit in &proposal.assignments {
                let worker = workers
                    .iter()
                    .find(|worker| worker.assigned_paths.contains(&unit.assigned_paths[0]))
                    .unwrap();
                assert!(worker.task.as_deref().unwrap().contains(unit.task.as_str()));
                assert!(
                    generated.plan_metadata.spec_fragment_ids_by_assignment[&worker.id]
                        .contains(&unit.fragment_ids[0])
                );
            }
            let output = SupervisorPlanDocument::from_loaded(&generated).unwrap();
            let receipt = output["fanout_decision"].clone();
            assert_eq!(receipt["task_features"]["independent_groups"], 3);
            assert_eq!(receipt["record"]["input"]["work_units"], 3);
            assert_eq!(receipt["workload_prior"], prior);
            let candidates = receipt["record"]["candidates"].as_array().unwrap();
            let selected = candidates
                .iter()
                .find(|candidate| candidate["explanation"] == "selected")
                .unwrap();
            assert_eq!(
                selected["policy_id"],
                format!("fanout-parallel-{worker_count}")
            );
            assert_eq!(
                selected["topology"]["workers"]["Parallel"]["count"],
                worker_count
            );
            assert_eq!(selected["topology"]["planner"], "Single");
            assert!(selected["transitions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edge| edge["from"] == "plan" && edge["to"] == "execute"));
            assert!(selected["transitions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edge| { edge["from"] == "execute" && edge["to"] == "audit" }));
            let [emitted] = receipt["emitted_topology"].as_array().unwrap().as_slice() else {
                panic!("only the Execution parent is scheduled");
            };
            let mut scheduled = output["assignment_schedule"][0].clone();
            scheduled["phase"] = output["assignments"][0]["phase"].clone();
            scheduled["role_category"] = output["assignments"][0]["role_category"].clone();
            scheduled["nested_worker_proposals"] =
                json!(workers.iter().map(|worker| &worker.id).collect::<Vec<_>>());
            assert_eq!(emitted, &scheduled);
            assert_eq!(emitted["phase"], "execution");
            assert!(emitted.get("parent_assignment_id").is_none());
            let smaller = &candidates[0];
            assert_eq!(
                smaller["peak_work_tokens"],
                if worker_count == 2 { 400_000 } else { 800_000 }
            );
            if worker_count == 3 {
                assert!(smaller["explanation"]
                    .as_str()
                    .unwrap()
                    .contains("QualityConfidenceBelowThreshold"));
            } else {
                assert_eq!(
                    receipt["groups_by_worker"]["a"],
                    json!(["a", "workstream-1"])
                );
            }
            let reloaded = output.load_normal_intake(repo.path()).unwrap();
            assert_eq!(
                reloaded.plan.assignments[0].worker_assignments.len(),
                worker_count
            );
            assert_eq!(intake_document(&reloaded)["fanout_decision"], receipt);
        }
    }

    #[test]
    fn single_goal_spec_retains_its_planning_gate_and_excludes_the_hedge_graph() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        for (goal, planning_gate) in [
            ("Complete the assigned work", false),
            ("Delete obsolete behavior", true),
        ] {
            let generated = supervisor_plan_and_consultant_from_goal_spec_proposal(
                goal,
                "Complete and verify the fragment",
                None,
                proposal(),
                Some(repo.path()),
            )
            .unwrap();
            assert_eq!(
                generated.plan.assignments.len(),
                1 + usize::from(planning_gate)
            );
            assert_eq!(
                generated
                    .plan
                    .assignments
                    .iter()
                    .any(|assignment| assignment.phase == AssignmentPhase::Planning),
                planning_gate
            );
            let document = intake_document(&generated);
            let receipt = &document["fanout_decision"];
            let candidates = receipt["record"]["candidates"].as_array().unwrap();
            let [single, hedge] = candidates.as_slice() else {
                panic!("single workstream should expose only the direct and unavailable hedge templates");
            };
            assert_eq!(single["policy_id"], "fanout-single");
            assert_eq!(single["explanation"], "selected");
            assert_eq!(
                single["topology"]["planner"],
                if planning_gate { "Single" } else { "None" }
            );
            let emitted = receipt["emitted_topology"].as_array().unwrap();
            let schedule = document["assignment_schedule"].as_array().unwrap();
            assert_eq!(emitted.len(), schedule.len());
            let execution = emitted.last().unwrap();
            assert_eq!(execution["phase"], "execution");
            assert_eq!(execution["nested_worker_proposals"], json!([]));
            assert_eq!(
                execution["parent_assignment_id"],
                schedule.last().unwrap()["parent_assignment_id"]
            );
            if planning_gate {
                assert_eq!(emitted[0]["phase"], "planning");
                assert_eq!(
                    execution["parent_assignment_id"],
                    emitted[0]["assignment_id"]
                );
            } else {
                assert!(execution.get("parent_assignment_id").is_none());
            }
            assert_eq!(hedge["policy_id"], "fanout-delayed-hedge");
            assert!(hedge["explanation"]
                .as_str()
                .unwrap()
                .contains("delayed activation and cancellation"));
            assert!(hedge["transitions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edge| { edge["condition"] == "TimeoutRisk" && edge["to"] == "hedge" }));
            assert!(
                intake_document(&load_normal_intake_document(document, repo.path()).unwrap())
                    .get("fanout_decision")
                    .is_none()
            );
        }
    }

    #[test]
    fn fanout_keeps_original_scope_refusals() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let mut policy = crate::selection::routing_policy::load_routing_policy(repo.path())
            .unwrap()
            .policy;
        policy.tree.max_workers = 2;
        std::fs::write(
            repo.path()
                .join(crate::selection::routing_policy::ROUTING_POLICY_FILE),
            serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
        let lower = |proposal| {
            supervisor_plan_and_consultant_from_goal_spec_proposal(
                "Complete the assigned work",
                "Complete and verify all fragments",
                None,
                proposal,
                Some(repo.path()),
            )
        };
        let mut proposal = independent_workstream_proposal(3);
        assert!(lower(proposal.clone())
            .unwrap_err()
            .to_string()
            .contains("frozen routing tree limits"));
        proposal.assignments[1].assigned_paths = proposal.assignments[0].assigned_paths.clone();
        assert!(lower(proposal)
            .unwrap_err()
            .to_string()
            .contains("not independently assignable"));
    }

    #[test]
    fn applied_goal_spec_depth_survives_in_process_normal_intake() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        for (work_units, depth, coordinators) in [(2, 2, 1), (4, 3, 3)] {
            write_tree_policy(repo.path(), 2, usize::from(depth) + 1);
            let proposal = independent_workstream_proposal(work_units as usize);
            let expected_workers = proposal.assignments.clone();
            let generated = loaded(repo.path(), proposal);
            let workers = generated
                .plan
                .assignments
                .iter()
                .flat_map(|assignment| &assignment.worker_assignments)
                .collect::<Vec<_>>();
            assert_eq!(workers.len(), expected_workers.len());
            for (worker, expected) in workers.into_iter().zip(&expected_workers) {
                assert_eq!(worker.id, expected.id);
                assert_eq!(worker.assigned_paths, expected.assigned_paths);
                assert_eq!(
                    worker.role_category,
                    Some(RoleCategory::NonDelegatingTerminalWorker)
                );
            }

            let model = DepthCostModel::uncalibrated_prior();
            let input = DepthDecisionInput {
                work_units,
                estimated_work_tokens: u64::from(work_units) * model.worker_capacity_tokens,
                max_child_assignments: 2,
                depth_ceiling: depth,
            };
            let expected = decide_depth(
                &input,
                &model,
                &crate::optimizer::EvaluationFunction::shipped_default(),
            )
            .unwrap();
            let document = SupervisorPlanDocument::from_loaded(&generated).unwrap();
            assert_eq!(document["max_depth"], depth + 1);
            let emitted = document["fanout_decision"]["emitted_topology"]
                .as_array()
                .unwrap();
            let schedule = document["assignment_schedule"].as_array().unwrap();
            assert_eq!(emitted.len(), schedule.len());
            assert_eq!(emitted.len(), coordinators as usize);
            for (emitted, entry) in emitted.iter().zip(schedule) {
                assert_eq!(emitted["assignment_id"], entry["assignment_id"]);
                assert_eq!(
                    emitted["parent_assignment_id"],
                    entry["parent_assignment_id"]
                );
                assert_eq!(emitted["depth"], entry["depth"]);
            }
            assert_eq!(
                emitted[0]["phase"],
                if depth == 3 { "planning" } else { "execution" }
            );
            let emitted_workers = emitted
                .iter()
                .flat_map(|entry| entry["nested_worker_proposals"].as_array().unwrap());
            assert_eq!(
                emitted_workers.cloned().collect::<Vec<_>>(),
                expected_workers
                    .iter()
                    .map(|worker| json!(worker.id))
                    .collect::<Vec<_>>()
            );
            let decision = document["depth_decision"].clone();
            assert_eq!(decision["mode"], "applied");
            assert_eq!(
                decision["input_source"],
                "goal_spec_workstream_capacity_prior"
            );
            assert_eq!(decision["record"], serde_json::to_value(expected).unwrap());
            assert_eq!(decision["record"]["decision"]["depth"], depth);
            assert_eq!(decision["record"]["decision"]["coordinators"], coordinators);
            write_tree_policy(repo.path(), 3, 3);
            let reloaded = document.load_normal_intake(repo.path()).unwrap();
            assert_eq!(intake_document(&reloaded)["depth_decision"], decision);
        }
    }

    #[test]
    fn authored_shape_and_supplied_depth_decision_are_shadow_evidence() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        write_tree_policy(repo.path(), 2, 4);
        let generated = loaded(repo.path(), independent_workstream_proposal(4));
        let carried = SupervisorPlanDocument::from_loaded(&generated).unwrap();
        let mut authored = serde_json::to_value(&carried).unwrap();

        // Even the exact lowered shape and verbatim receipt can be supplied
        // by an author. Reopening JSON must never promote them to provenance.
        let file = repo.path().join("plan.json");
        assert_eq!(authored["depth_decision"]["mode"], "applied");
        std::fs::write(&file, serde_json::to_vec(&authored).unwrap()).unwrap();
        let autopilot = carried.load_autopilot_dispatch(&file, repo.path()).unwrap();
        assert_eq!(
            intake_document(&autopilot)["depth_decision"],
            authored["depth_decision"]
        );
        assert_eq!(
            intake_document(&autopilot)["fanout_decision"],
            authored["fanout_decision"]
        );
        let report = supervisor_plan_document_from_task_file(repo.path(), &file).unwrap();
        assert_eq!(report["assignments"], authored["assignments"]);
        assert_eq!(
            report["resolved_routing_policy"],
            authored["resolved_routing_policy"]
        );
        assert_eq!(report["depth_decision"]["mode"], "shadow");
        assert!(report.get("fanout_decision").is_none());

        authored.as_object_mut().unwrap().remove("depth_decision");
        std::fs::write(&file, serde_json::to_vec(&authored).unwrap()).unwrap();
        assert!(carried.load_autopilot_dispatch(&file, repo.path()).is_err());
        let reloaded = load_normal_intake_document(authored, repo.path()).unwrap();
        assert_eq!(
            intake_document(&reloaded)["depth_decision"]["mode"],
            "shadow"
        );

        let mut mutated = carried;
        mutated["max_gate_corrections"] = json!(0);
        let reloaded = mutated.load_normal_intake(repo.path()).unwrap();
        assert_eq!(
            intake_document(&reloaded)["depth_decision"]["mode"],
            "shadow"
        );
    }

    #[test]
    fn pre_upgrade_bounded_depth_three_snapshot_keeps_its_plan_binding() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        write_tree_policy(repo.path(), 2, 4);
        let generated = loaded(repo.path(), independent_workstream_proposal(4));
        let mut snapshot = intake_document(&generated);
        snapshot.as_object_mut().unwrap().remove("fanout_decision");
        assert_eq!(snapshot["max_depth"], 4);
        snapshot["depth_decision"] = serde_json::to_value(
            super::super::depth_record::plan_depth_decision(
                &generated.plan,
                &generated.plan_metadata.assignment_schedule,
                Some(2),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            snapshot["depth_decision"]["record"]["input"]["depth_ceiling"],
            4
        );
        let persisted_sha256 =
            crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&snapshot).unwrap());
        let binding = |loaded: &LoadedSupervisorPlan| {
            normalized_supervisor_plan_sha256(
                &loaded.plan,
                &loaded.consultant,
                &loaded.assignment_metadata,
                &loaded.plan_metadata,
            )
            .unwrap()
        };

        let reloaded = load_normal_intake_document(snapshot.clone(), repo.path()).unwrap();
        assert_eq!(binding(&reloaded), persisted_sha256);
        assert_eq!(binding(&generated), persisted_sha256);
        assert_eq!(
            intake_document(&reloaded)["depth_decision"]["mode"],
            "shadow"
        );

        snapshot["max_gate_corrections"] = json!(0);
        let changed = load_normal_intake_document(snapshot, repo.path()).unwrap();
        assert_ne!(binding(&changed), persisted_sha256);
    }

    #[test]
    fn direct_lowering_preserves_disjoint_workstreams_and_high_risk_planning() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        write_tree_policy(repo.path(), 3, 4);
        let proposal = independent_workstream_proposal(2);
        let expected_workers = proposal.assignments.clone();
        let generated = loaded(repo.path(), proposal);
        assert_eq!(generated.plan.assignments.len(), 4);
        for (pair, expected) in generated
            .plan
            .assignments
            .chunks_exact(2)
            .zip(expected_workers)
        {
            assert_eq!(pair[0].phase, AssignmentPhase::Planning);
            assert_eq!(pair[1].role, AgentRole::Worker);
            assert_eq!(pair[1].id, expected.id);
            assert_eq!(pair[1].assigned_paths, expected.assigned_paths);
        }
        assert_eq!(
            intake_document(&generated)["depth_decision"]["mode"],
            "shadow"
        );

        let generated = supervisor_plan_and_consultant_from_goal_spec_proposal(
            "",
            "Delete obsolete behavior in marker.txt.",
            None,
            independent_workstream_proposal(1),
            Some(repo.path()),
        )
        .unwrap();
        let [planning, worker] = generated.plan.assignments.as_slice() else {
            panic!("high-risk goal must retain planning and execution assignments");
        };
        assert_eq!(planning.phase, AssignmentPhase::Planning);
        assert_eq!(
            planning.effective_role_category(),
            RoleCategory::DelegatingCoordinator
        );
        assert_eq!(worker.role, AgentRole::Worker);
    }

    fn reseal_intake_decision(document: &mut Value) {
        let decision: crate::selection::SelectionProvenance =
            serde_json::from_value(document["normal_intake_decision"].clone()).unwrap();
        document["normal_intake_decision_sha256"] =
            json!(normal_intake_decision_sha256(&decision).unwrap());
    }

    #[test]
    fn assessed_normal_intake_pair_round_trips_with_selector_provenance() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let mut loaded = loaded(repo.path(), proposal());
        let assessment = loaded
            .plan_metadata
            .task_routing_assessment
            .clone()
            .unwrap();
        let frozen = loaded
            .plan_metadata
            .resolved_routing_policy
            .clone()
            .unwrap();
        assessment
            .validate_for_task(&frozen, &loaded.plan.task)
            .unwrap();
        let role = loaded.plan.assignments[0].role;
        let features = super::super::selection_bridge::routing_features_with_assessment(
            &loaded.plan,
            Some(&assessment),
            Some(&frozen),
        )
        .unwrap();
        let profile = super::super::selection_bridge::task_profile_with_assessment(
            role,
            Some(&assessment),
            Some(&features),
            Some(&frozen),
        )
        .unwrap();
        let mut input = crate::selection::selection_test_base_input();
        input.task = profile.clone();
        let receipt = crate::selection::routing_policy::RoutingPolicyReceipt {
            frozen: frozen.clone(),
            role: role.as_str().to_string(),
            features: features.clone(),
        };
        let decision =
            crate::selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))
                .unwrap();
        assert_eq!(decision.status, crate::selection::DecisionStatus::Selected);
        assert_eq!(decision.normalized_input.task, profile);
        assert_eq!(decision.normalized_task, profile);
        assert_eq!(decision.routing_policy.as_ref(), Some(&receipt));
        let candidate = decision.choice.as_ref().unwrap().candidate.clone();
        assert!(decision
            .candidate_set
            .iter()
            .any(|entry| entry.eligible && entry.candidate == candidate));

        // Reuse the historical schema-only account carrier, not launch authority.
        // Candidate, features and policy come from the current real selector result.
        let fixture = loaded_with_intake_decision(repo.path());
        let mut selected = serde_json::to_value(
            fixture
                .plan_metadata
                .normal_intake_selection
                .as_ref()
                .unwrap(),
        )
        .unwrap();
        selected["candidate"] = json!(candidate);
        selected["task_features"] = json!(features);
        selected["policy_digest"] = json!(frozen.sha256);
        loaded.plan_metadata.normal_intake_selection =
            Some(serde_json::from_value(selected).unwrap());
        loaded.plan_metadata.normal_intake_decision = Some(decision.clone());
        assert!(loaded.plan_metadata.task_routing_assessment.is_some());
        assert!(loaded.plan_metadata.normal_intake_decision.is_some());

        let document = intake_document(&loaded);
        let encoded = serde_json::to_string(&document).unwrap();
        let decoded: Value = serde_json::from_str(&encoded).unwrap();
        let parsed = load_normal_intake_document(decoded, repo.path()).unwrap();
        assert_eq!(parsed.plan.task, loaded.plan.task);
        assert_eq!(
            parsed.plan_metadata.task_routing_assessment.as_ref(),
            Some(&assessment)
        );
        assert_eq!(
            parsed.plan_metadata.normal_intake_decision.as_ref(),
            Some(&decision)
        );
        let parsed_assessment = parsed
            .plan_metadata
            .task_routing_assessment
            .as_ref()
            .unwrap();
        parsed_assessment
            .validate_for_task(&frozen, &parsed.plan.task)
            .unwrap();
        let parsed_selection = parsed
            .plan_metadata
            .normal_intake_selection
            .as_ref()
            .unwrap();
        assert_eq!(parsed_selection.candidate(), &candidate);
        assert_eq!(parsed_selection.task_features, receipt.features);
        assert_eq!(parsed_selection.policy_digest, assessment.policy_sha256);
        assert_eq!(receipt.frozen, frozen);
        assert_eq!(receipt.features.complexity, assessment.features.complexity);
        assert_eq!(receipt.features.risk, assessment.features.risk);
        assert_eq!(receipt.features.horizon, assessment.features.horizon);
        assert_eq!(
            receipt.features.context_tokens,
            assessment.features.context_tokens
        );
        assert_eq!(
            document["normal_intake_decision_sha256"],
            json!(normal_intake_decision_sha256(&decision).unwrap())
        );
        let round_trip = intake_document(&parsed);
        for field in [
            "task_routing_assessment",
            "normal_intake_decision",
            "normal_intake_decision_sha256",
            "normal_intake_selection",
            "resolved_routing_policy",
        ] {
            assert!(
                !document[field].is_null(),
                "missing paired carrier field: {field}"
            );
            assert_eq!(round_trip[field], document[field]);
        }
    }

    #[test]
    fn normal_intake_decision_round_trip_retains_why_history_and_typed_digest() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let loaded = loaded_with_intake_decision(repo.path());
        let value = intake_document(&loaded);
        let parsed = load_normal_intake_document(value.clone(), repo.path()).unwrap();
        assert_eq!(
            parsed.plan_metadata.normal_intake_decision,
            loaded.plan_metadata.normal_intake_decision
        );
        let decision = parsed
            .plan_metadata
            .normal_intake_decision
            .as_ref()
            .unwrap();
        assert!(!decision.decision_reason.is_empty());
        assert!(decision.outcome_history.is_some());
        assert!(decision.operator_prior_data.is_some());
        assert_eq!(
            value["normal_intake_decision_sha256"],
            json!(normal_intake_decision_sha256(decision).unwrap())
        );
        let round_trip = intake_document(&parsed);
        assert_eq!(
            round_trip["normal_intake_decision"],
            value["normal_intake_decision"]
        );
        assert_eq!(
            round_trip["normal_intake_decision_sha256"],
            value["normal_intake_decision_sha256"]
        );
    }

    #[test]
    fn normal_intake_decision_refuses_mismatched_or_malformed_evidence() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let mut loaded = loaded_with_intake_decision(repo.path());
        let value = intake_document(&loaded);
        for (path, replacement) in [
            (
                "/normal_intake_decision/choice/candidate/model",
                json!("different-model"),
            ),
            ("/normal_intake_decision/status", json!("fail_closed")),
            ("/normal_intake_decision/schema_version", json!(999)),
            ("/normal_intake_decision/choice", Value::Null),
            (
                "/normal_intake_decision/routing_policy/frozen/sha256",
                json!("different"),
            ),
            (
                "/normal_intake_decision/routing_policy/frozen/source",
                json!("different-source"),
            ),
            (
                "/normal_intake_decision/routing_policy/features/risk",
                json!(1),
            ),
            ("/normal_intake_decision/routing_policy", Value::Null),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(path).unwrap() = replacement;
            reseal_intake_decision(&mut changed);
            assert!(
                load_normal_intake_document(changed, repo.path()).is_err(),
                "accepted mismatch at {path}"
            );
        }
        for field in [
            "normal_intake_decision_sha256",
            "normal_intake_selection",
            "resolved_routing_policy",
            "normal_intake_decision",
        ] {
            let mut changed = value.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(
                load_normal_intake_document(changed, repo.path()).is_err(),
                "accepted orphan without {field}"
            );
        }
        for (field, replacement) in [
            ("normal_intake_decision_sha256", json!("different")),
            ("normal_intake_decision_sha256", Value::Null),
            ("normal_intake_decision_sha256", json!(7)),
            ("normal_intake_decision", Value::Null),
            ("normal_intake_decision", json!("malformed")),
        ] {
            let mut changed = value.clone();
            changed[field] = replacement;
            assert!(
                load_normal_intake_document(changed, repo.path()).is_err(),
                "accepted malformed {field}"
            );
        }
        let mut changed = value.clone();
        changed["normal_intake_decision"]["decision_reason"] = json!("changed without resealing");
        assert!(load_normal_intake_document(changed, repo.path()).is_err());
        let mut changed = value.clone();
        changed["normal_intake_decision"]["authority"] = json!("dispatch");
        assert!(load_normal_intake_document(changed, repo.path()).is_err());
        loaded
            .plan_metadata
            .normal_intake_decision
            .as_mut()
            .unwrap()
            .choice
            .as_mut()
            .unwrap()
            .candidate
            .model = "different-model".into();
        assert!(supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .is_err());
        let mut legacy = value;
        legacy
            .as_object_mut()
            .unwrap()
            .remove("normal_intake_decision");
        legacy
            .as_object_mut()
            .unwrap()
            .remove("normal_intake_decision_sha256");
        assert!(load_normal_intake_document(legacy, repo.path())
            .unwrap()
            .plan_metadata
            .normal_intake_decision
            .is_none());
    }

    #[cfg(unix)]
    #[test]
    fn normal_intake_decision_survives_authenticated_evidence_only_reaudit() {
        for assessed in [false, true] {
            use crate::artifacts::{ArtifactFileDisposition, ArtifactRunWriter, RunArtifactFamily};
            let repo = tempfile::tempdir().unwrap();
            git2::Repository::init(repo.path()).unwrap();
            let loaded = if assessed {
                loaded(repo.path(), proposal())
            } else {
                loaded_with_intake_decision(repo.path())
            };
            let assignment = &loaded.plan.assignments[0];
            let run_id = RunId::new("typed-intake-reaudit-source").unwrap();
            let binding = CandidateValidationBinding {
                version: 1,
                agent_id: assignment.id.clone(),
                primary_head: Some("1".repeat(40)),
                agent_head: Some("2".repeat(40)),
                merge_base: Some("1".repeat(40)),
                diff_oid: "3".repeat(40),
            };
            let denial = GateDenial::new(
                run_id.as_str(),
                GateDenialReason::AuditorRepair {
                    rejection: AuditorRejectionKind::EvidenceQuality,
                },
                VerifiedGateContext::new(
                    &assignment.id,
                    GateCheckSource::Auditor,
                    std::iter::empty::<&Path>(),
                )
                .unwrap(),
            )
            .unwrap();
            let report: SupervisorFinalReport = serde_json::from_value(json!({
                "version":1, "run_id":run_id, "role":"supervisor", "repo":".",
                "plan_file":"plan.json", "run_dir":".", "publishable":false,
                "success":false, "accepted":false, "rejected":true, "status":"rejected",
                "run_lifecycle":"finalized", "remaining_risk":"fixture", "next_safe_action":"re-audit",
                "orchestrator_reports":[{"id":assignment.id, "role":assignment.role,
                    "accepted":false, "rejected":true, "status":"rejected", "gate_denials":[denial]}],
                "assignment_traceability":[{"assignment_id":assignment.id, "depth":2,
                    "flattened_index":0, "produced_diff_binding":binding}]
            }))
            .unwrap();
            let mut writer = ArtifactRunWriter::reserve(
                repo.path(),
                RunArtifactFamily::Supervise,
                run_id.clone(),
                "typed-intake-reaudit-fixture",
            )
            .unwrap();
            writer
                .write_bytes(
                    "assignments/supervisor-plan.json",
                    &serde_json::to_vec(&intake_document(&loaded)).unwrap(),
                    ArtifactFileDisposition::PrivateEvidence,
                )
                .unwrap();
            writer
                .write_bytes(
                    RunArtifactFamily::Supervise.final_report_relative_path(),
                    &serde_json::to_vec(&report).unwrap(),
                    ArtifactFileDisposition::PrivateEvidence,
                )
                .unwrap();
            writer
                .finalize(
                    RunArtifactFamily::Supervise.final_report_relative_path(),
                    false,
                )
                .unwrap();
            let reaudit =
                evidence_only_reaudit_plan_from_source(repo.path(), &run_id, &assignment.id)
                    .unwrap();
            assert_ne!(reaudit.plan.task, loaded.plan.task);
            assert!(reaudit.plan_metadata.evidence_only_reaudit.is_some());
            assert_eq!(
                reaudit.plan_metadata.normal_intake_decision,
                loaded.plan_metadata.normal_intake_decision
            );
            let parsed =
                load_normal_intake_document(intake_document(&reaudit), repo.path()).unwrap();
            assert_eq!(
                parsed.plan_metadata.normal_intake_decision,
                loaded.plan_metadata.normal_intake_decision
            );

            assert_eq!(
                reaudit.plan_metadata.task_routing_assessment,
                loaded.plan_metadata.task_routing_assessment
            );
            assert_eq!(
                parsed.plan_metadata.task_routing_assessment,
                loaded.plan_metadata.task_routing_assessment
            );
            let operation = reaudit
                .plan_metadata
                .evidence_only_reaudit
                .as_ref()
                .unwrap();
            let expected_assignment = &reaudit.plan.assignments[0];
            let expected = reaudit.plan_metadata.task_routing_assessment.as_ref();
            verify_evidence_only_reaudit_source(
                repo.path(),
                operation,
                expected_assignment,
                expected,
            )
            .unwrap();
            let frozen = loaded
                .plan_metadata
                .resolved_routing_policy
                .as_ref()
                .unwrap();
            if let Some(original) = expected {
                original
                    .validate_for_task(frozen, &loaded.plan.task)
                    .unwrap();
                assert!(original
                    .validate_for_task(frozen, &reaudit.plan.task)
                    .is_err());
                let error = verify_evidence_only_reaudit_source(
                    repo.path(),
                    operation,
                    expected_assignment,
                    None,
                )
                .expect_err("removing authenticated assessment must refuse");
                assert!(error.to_string().contains("task assessment differs"));
            }
            // This is a valid, recomputed heuristic witness, never source authority.
            let replacement = super::super::task_routing::assess_task_routing(
                "Foreign independently sealed declaration",
                &proposal(),
                frozen,
            )
            .unwrap();
            replacement.validate(frozen).unwrap();
            let error = verify_evidence_only_reaudit_source(
                repo.path(),
                operation,
                expected_assignment,
                Some(&replacement),
            )
            .expect_err("replacement or addition must refuse");
            assert!(error.to_string().contains("task assessment differs"));
        }
    }

    fn authenticated_reaudit_source_fixture(
        assessed: bool,
    ) -> (
        tempfile::TempDir,
        LoadedSupervisorPlan,
        LoadedSupervisorPlan,
    ) {
        use crate::artifacts::{ArtifactFileDisposition, ArtifactRunWriter, RunArtifactFamily};
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let loaded = if assessed {
            loaded(repo.path(), proposal())
        } else {
            loaded_with_intake_decision(repo.path())
        };
        let assignment = &loaded.plan.assignments[0];
        let run_id = RunId::new("reaudit-routing-source").unwrap();
        let binding = CandidateValidationBinding {
            version: 1,
            agent_id: assignment.id.clone(),
            primary_head: Some("1".repeat(40)),
            agent_head: Some("2".repeat(40)),
            merge_base: Some("1".repeat(40)),
            diff_oid: "3".repeat(40),
        };
        let denial = GateDenial::new(
            run_id.as_str(),
            GateDenialReason::AuditorRepair {
                rejection: AuditorRejectionKind::EvidenceQuality,
            },
            VerifiedGateContext::new(
                &assignment.id,
                GateCheckSource::Auditor,
                std::iter::empty::<&Path>(),
            )
            .unwrap(),
        )
        .unwrap();
        let report: SupervisorFinalReport = serde_json::from_value(json!({
            "version":1, "run_id":run_id, "role":"supervisor", "repo":".",
            "plan_file":"plan.json", "run_dir":".", "publishable":false,
            "success":false, "accepted":false, "rejected":true, "status":"rejected",
            "run_lifecycle":"finalized", "remaining_risk":"fixture", "next_safe_action":"re-audit",
            "orchestrator_reports":[{"id":assignment.id, "role":assignment.role,
                "accepted":false, "rejected":true, "status":"rejected", "gate_denials":[denial]}],
            "assignment_traceability":[{"assignment_id":assignment.id, "depth":2,
                "flattened_index":0, "produced_diff_binding":binding}]
        }))
        .unwrap();
        let mut writer = ArtifactRunWriter::reserve(
            repo.path(),
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "reaudit-routing-fixture",
        )
        .unwrap();
        writer
            .write_bytes(
                "assignments/supervisor-plan.json",
                &serde_json::to_vec(&intake_document(&loaded)).unwrap(),
                ArtifactFileDisposition::PrivateEvidence,
            )
            .unwrap();
        writer
            .write_bytes(
                RunArtifactFamily::Supervise.final_report_relative_path(),
                &serde_json::to_vec(&report).unwrap(),
                ArtifactFileDisposition::PrivateEvidence,
            )
            .unwrap();
        writer
            .finalize(
                RunArtifactFamily::Supervise.final_report_relative_path(),
                false,
            )
            .unwrap();
        let reaudit =
            evidence_only_reaudit_plan_from_source(repo.path(), &run_id, &assignment.id).unwrap();
        (repo, loaded, reaudit)
    }

    #[test]
    fn authenticated_reaudit_source_assessment_supplies_selection_routing_features() {
        let (repo, loaded, reaudit) = authenticated_reaudit_source_fixture(true);
        let operation = reaudit
            .plan_metadata
            .evidence_only_reaudit
            .as_ref()
            .unwrap();
        let assessment = reaudit
            .plan_metadata
            .task_routing_assessment
            .as_ref()
            .unwrap();
        let frozen = reaudit
            .plan_metadata
            .resolved_routing_policy
            .as_ref()
            .unwrap();
        assert_eq!(
            assessment,
            loaded
                .plan_metadata
                .task_routing_assessment
                .as_ref()
                .unwrap()
        );
        // The rewritten re-audit task never validates through the ordinary
        // declared-task comparison.
        assert!(assessment
            .validate_for_task(frozen, &reaudit.plan.task)
            .is_err());
        // The production re-audit handling authenticates the copied source
        // assessment against the finalized source run before it may supply
        // the assessed routing dimensions.
        let authenticated = super::super::selection_bridge::authenticated_reaudit_assessment(
            repo.path(),
            &reaudit.plan,
            operation,
            Some(assessment),
            Some(frozen),
        )
        .unwrap()
        .unwrap();
        let features = super::super::selection_bridge::routing_features_with_task_binding(
            &reaudit.plan,
            Some(authenticated),
            Some(frozen),
            super::super::selection_bridge::AssessmentTaskBinding::AuthenticatedReauditSource,
        )
        .unwrap();
        assert_eq!(features.complexity, assessment.features.complexity);
        assert_eq!(features.risk, assessment.features.risk);
        assert_eq!(features.horizon, assessment.features.horizon);
        assert_eq!(features.context_tokens, assessment.features.context_tokens);
        assert!(!features.evidence.is_empty());
    }

    #[test]
    fn reaudit_selection_refuses_assessment_that_differs_from_source_run() {
        let (repo, _loaded, reaudit) = authenticated_reaudit_source_fixture(true);
        let operation = reaudit
            .plan_metadata
            .evidence_only_reaudit
            .as_ref()
            .unwrap();
        let frozen = reaudit
            .plan_metadata
            .resolved_routing_policy
            .as_ref()
            .unwrap();
        // A valid assessment of another task is still refused before any
        // candidate evaluation.
        let foreign = super::super::task_routing::assess_task_routing(
            "Foreign independently sealed declaration",
            &proposal(),
            frozen,
        )
        .unwrap();
        foreign.validate(frozen).unwrap();
        let error = super::super::selection_bridge::authenticated_reaudit_assessment(
            repo.path(),
            &reaudit.plan,
            operation,
            Some(&foreign),
            Some(frozen),
        )
        .expect_err("a differing assessment must be refused");
        assert!(error.to_string().contains("task assessment differs"));
        // The ordinary declared-task comparison keeps refusing the rewritten
        // re-audit task even for the authentic copied assessment.
        let assessment = reaudit
            .plan_metadata
            .task_routing_assessment
            .as_ref()
            .unwrap();
        assert!(
            super::super::selection_bridge::routing_features_with_assessment(
                &reaudit.plan,
                Some(assessment),
                Some(frozen),
            )
            .is_err()
        );
    }

    #[test]
    fn reaudit_selection_keeps_unknown_risk_without_source_assessment() {
        let (repo, _loaded, reaudit) = authenticated_reaudit_source_fixture(false);
        let operation = reaudit
            .plan_metadata
            .evidence_only_reaudit
            .as_ref()
            .unwrap();
        let frozen = reaudit
            .plan_metadata
            .resolved_routing_policy
            .as_ref()
            .unwrap();
        assert!(reaudit.plan_metadata.task_routing_assessment.is_none());
        // No assessment is inferred: the selector keeps refusing unknown risk.
        let authenticated = super::super::selection_bridge::authenticated_reaudit_assessment(
            repo.path(),
            &reaudit.plan,
            operation,
            reaudit.plan_metadata.task_routing_assessment.as_ref(),
            Some(frozen),
        )
        .unwrap();
        assert!(authenticated.is_none());
        let features = super::super::selection_bridge::routing_features_with_task_binding(
            &reaudit.plan,
            authenticated,
            Some(frozen),
            super::super::selection_bridge::AssessmentTaskBinding::AuthenticatedReauditSource,
        )
        .unwrap();
        assert_eq!(features.risk, 0);
        assert_eq!(features.complexity, 0);
        assert_eq!(features.horizon, 0);
        assert_eq!(features.context_tokens, 0);
    }

    #[test]
    fn coordinated_route_authors_distinct_execution_parent_and_exact_nested_workers() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let mut proposal = proposal();
        proposal.diagnostics.notes.clear();
        proposal.fragments.push(planning::TaskSpecFragment {
            id: "b".into(),
            text: "Edit b.rs".into(),
        });
        let mut second = proposal.assignments[0].clone();
        second.id = "b".into();
        second.task = "Edit b.rs".into();
        second.fragment_ids = vec!["b".into()];
        second.assigned_paths = vec![PathBuf::from("b.rs")];
        proposal.assignments.push(second);
        let expected = proposal.assignments.clone();
        let loaded = loaded(repo.path(), proposal);
        let assessment = loaded
            .plan_metadata
            .task_routing_assessment
            .as_ref()
            .unwrap();
        let frozen = loaded
            .plan_metadata
            .resolved_routing_policy
            .as_ref()
            .unwrap();
        assessment
            .validate_for_task(frozen, &loaded.plan.task)
            .unwrap();
        assert!(assessment.features.context_tokens > 0);
        let recounted = super::super::selection_bridge::routing_features_with_assessment(
            &loaded.plan,
            Some(assessment),
            Some(frozen),
        )
        .unwrap();
        assert_eq!(recounted.complexity, assessment.features.complexity);
        assert_eq!(recounted.scope_paths, 2);
        assert_eq!(loaded.plan.assignments.len(), 1);
        assert_eq!(loaded.plan.max_gate_corrections, 2);
        let parent = &loaded.plan.assignments[0];
        assert_eq!(parent.role, AgentRole::ChildOrchestrator);
        assert_eq!(parent.phase, AssignmentPhase::Execution);
        assert_eq!(parent.worker_assignments.len(), 2);
        assert!(parent.runtime.is_none());
        assert_eq!(loaded.plan_metadata.assignment_schedule.len(), 1);
        for (worker, proposal) in parent.worker_assignments.iter().zip(expected) {
            assert_ne!(worker.id, parent.id);
            assert_eq!(worker.id, proposal.id);
            assert_eq!(worker.assigned_paths, proposal.assigned_paths);
            assert_eq!(worker.task.as_ref(), Some(&proposal.task));
            assert_eq!(
                crate::artifacts::state_auth::sha256_hex(worker.task.as_ref().unwrap().as_bytes()),
                crate::artifacts::state_auth::sha256_hex(proposal.task.as_bytes())
            );
            assert_eq!(
                loaded.plan_metadata.spec_fragment_ids_by_assignment[&worker.id],
                proposal.fragment_ids
            );
        }
        assert_eq!(
            parent.assigned_paths,
            vec![PathBuf::from("b.rs"), PathBuf::from("marker.txt")]
        );
        let document = supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .unwrap();
        let parsed = load_normal_intake_document(document, repo.path()).unwrap();
        assert_eq!(parsed.plan, loaded.plan);
        assert_eq!(
            parsed.plan_metadata.task_routing_assessment,
            loaded.plan_metadata.task_routing_assessment
        );
        assert_eq!(
            parsed.plan_metadata.spec_fragment_ids_by_assignment,
            loaded.plan_metadata.spec_fragment_ids_by_assignment
        );
    }

    #[test]
    fn shared_decision_dependencies_keep_conservative_planning_graph() {
        let repo = tempfile::tempdir().unwrap();
        git2::Repository::init(repo.path()).unwrap();
        let mut proposal = proposal();
        proposal.diagnostics.notes.clear();
        proposal.fragments.push(planning::TaskSpecFragment {
            id: "b".into(),
            text: "Edit b.rs".into(),
        });
        proposal.assignments[0]
            .decision_dependencies
            .push("api-choice".into());
        let mut second = proposal.assignments[0].clone();
        second.id = "b".into();
        second.task = "Edit b.rs".into();
        second.fragment_ids = vec!["b".into()];
        second.assigned_paths = vec![PathBuf::from("b.rs")];
        proposal.assignments.push(second);
        let loaded = loaded(repo.path(), proposal);
        assert_eq!(loaded.plan.assignments.len(), 4);
        for pair in loaded.plan.assignments.chunks_exact(2) {
            assert_eq!(pair[0].phase, AssignmentPhase::Planning);
            assert!(pair[0].worker_assignments.is_empty());
            assert_eq!(pair[1].role, AgentRole::Worker);
        }
    }

    fn lowered_provider_tree() -> (Vec<OrchestratorAssignment>, u8) {
        let first = planning::ProviderTaskAssignmentTree::from(proposal().assignments.remove(0));
        let mut second = first.clone();
        second.id = "b".into();
        second.assigned_paths = vec![PathBuf::from("second.txt")];
        second.fragment_ids = vec!["b".into()];
        let mut root = first.clone();
        root.id = "parent".into();
        root.assigned_paths.extend(second.assigned_paths.clone());
        root.child_assignments = vec![first, second];
        let mut assignments = Vec::new();
        let mut depth = MIN_SUPERVISOR_DEPTH;
        lower_provider_assignment_tree(
            &root,
            None,
            MIN_SUPERVISOR_DEPTH,
            &mut assignments,
            &mut Vec::new(),
            &mut BTreeMap::new(),
            &mut BTreeSet::new(),
            &mut depth,
        )
        .unwrap();
        (assignments, depth)
    }

    #[test]
    fn provider_lowering_refuses_worker_count_above_frozen_policy() {
        let repo = tempfile::tempdir().unwrap();
        let mut frozen =
            crate::selection::routing_policy::load_routing_policy(repo.path()).unwrap();
        let (assignments, depth) = lowered_provider_tree();
        frozen.policy.tree.max_workers = 1;
        assert!(
            validate_provider_routing_limits(&assignments, depth, &frozen)
                .unwrap_err()
                .to_string()
                .contains("max_workers")
        );
    }

    #[test]
    fn provider_lowering_refuses_depth_above_frozen_policy() {
        let repo = tempfile::tempdir().unwrap();
        let mut frozen =
            crate::selection::routing_policy::load_routing_policy(repo.path()).unwrap();
        let (assignments, depth) = lowered_provider_tree();
        frozen.policy.tree.max_workers = 2;
        frozen.policy.tree.max_depth = usize::from(depth - 1);
        assert!(
            validate_provider_routing_limits(&assignments, depth, &frozen)
                .unwrap_err()
                .to_string()
                .contains("max_depth")
        );
    }

    #[test]
    fn provider_lowering_accepts_actual_tree_within_frozen_policy_without_reclassification() {
        let repo = tempfile::tempdir().unwrap();
        let mut frozen =
            crate::selection::routing_policy::load_routing_policy(repo.path()).unwrap();
        let (assignments, depth) = lowered_provider_tree();
        frozen.policy.tree.max_workers = 2;
        frozen.policy.tree.max_depth = usize::from(depth);
        validate_provider_routing_limits(&assignments, depth, &frozen).unwrap();
        assert_eq!(assignments[0].role, AgentRole::ChildOrchestrator);
        assert_eq!(assignments[0].phase, AssignmentPhase::Planning);
        assert!(assignments[1..]
            .iter()
            .all(|assignment| assignment.role == AgentRole::Worker));
    }

    #[test]
    fn remaining_complete_feedback_replan_assesses_without_dropping_session_history() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path();
        git2::Repository::init(repo).unwrap();
        std::fs::create_dir_all(repo.join("src")).unwrap();
        std::fs::write(repo.join("src/alpha.rs"), "pub fn alpha_task() {}\n").unwrap();
        std::fs::write(repo.join("src/beta.rs"), "pub fn beta_task() {}\n").unwrap();
        std::fs::write(repo.join("src/gamma.rs"), "pub fn gamma_task() {}\n").unwrap();
        let config = planning::ProviderPlanningConfig::new("replan", "planner-model");
        let spec = "- Update alpha_task in src/alpha.rs.\n- Update beta_task in src/beta.rs.";
        let mut session = planning::propose_task_decomposition_with_optional_provider(
            repo, "", spec, None, &config,
        )
        .unwrap();
        let feedback = planning::TaskExecutionFeedback {
            completed_assignment_ids: vec!["assignment-001".to_string()],
            failed_assignment_ids: vec!["assignment-002".to_string()],
            coverage_gap_fragment_ids: vec!["fragment-002".to_string()],
            notes: vec!["execution found the implementation in src/gamma.rs".to_string()],
        };
        planning::replan_task_decomposition_from_feedback(repo, &mut session, &feedback).unwrap();
        assert!(session.completed_fragment_ids().contains("fragment-001"));
        assert!(session
            .proposal()
            .fragments
            .iter()
            .any(|fragment| fragment.id == "fragment-001"));
        assert!(session
            .completed_assignments()
            .iter()
            .any(|assignment| assignment.id == "assignment-001"));

        let loaded = supervisor_plan_and_consultant_from_task_planning_session(
            "",
            spec,
            None,
            &session,
            Some(repo),
        )
        .unwrap();
        assert!(loaded.plan_metadata.resolved_routing_policy.is_some());
        let assessment = loaded
            .plan_metadata
            .task_routing_assessment
            .as_ref()
            .unwrap();
        assessment
            .validate_for_task(
                loaded
                    .plan_metadata
                    .resolved_routing_policy
                    .as_ref()
                    .unwrap(),
                &loaded.plan.task,
            )
            .unwrap();
        assert!(!loaded
            .plan_metadata
            .spec_fragment_ids
            .iter()
            .any(|id| id == "fragment-001"));
        assert!(loaded
            .plan_metadata
            .spec_fragment_ids
            .iter()
            .any(|id| id == "fragment-002"));
        assert!(loaded.plan.assignments.iter().any(|assignment| {
            assignment
                .assigned_paths
                .contains(&PathBuf::from("src/gamma.rs"))
        }));
        assert!(loaded
            .plan
            .assignments
            .iter()
            .all(|assignment| assignment.id != "assignment-001"));

        let document = supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .unwrap();
        let parsed = parse_supervisor_plan_with_consultant(&document.to_string()).unwrap();
        assert_eq!(parsed.plan, loaded.plan);
        assert_eq!(
            parsed.plan_metadata.task_routing_assessment,
            loaded.plan_metadata.task_routing_assessment
        );
        assert_eq!(
            parsed.plan_metadata.resolved_routing_policy,
            loaded.plan_metadata.resolved_routing_policy
        );
        assert!(session.completed_fragment_ids().contains("fragment-001"));
        assert!(session
            .proposal()
            .fragments
            .iter()
            .any(|fragment| fragment.id == "fragment-001"));
    }
}

const AUTHORITATIVE_NEW_FILE_DIAGNOSTIC: &str =
    "an explicit safe new-file creation directive bounded the task before semantic inference";
const GENERATED_PRECLAIM_DIRECTIVE_PREFIX: &str = "mars-preclaim-v1:";

fn authoritative_new_file_workstream_id(
    proposal: &planning::TaskDecompositionProposal,
) -> Option<String> {
    let [assignment] = proposal.assignments.as_slice() else {
        return None;
    };
    let [_assigned_path] = assignment.assigned_paths.as_slice() else {
        return None;
    };
    let authoritative_diagnostic_count = proposal
        .diagnostics
        .notes
        .iter()
        .filter(|note| note.as_str() == AUTHORITATIVE_NEW_FILE_DIAGNOSTIC)
        .count();
    (authoritative_diagnostic_count == 1
        && proposal.coverage_gaps.is_empty()
        && proposal.disjointness.disjoint
        && proposal.disjointness.conflicts.is_empty()
        && assignment.semantic_symbols.is_empty()
        && assignment.semantic_modules.is_empty())
    .then(|| assignment.id.clone())
}

fn authoritative_existing_file_edit_workstream_id(
    proposal: &planning::TaskDecompositionProposal,
) -> Option<String> {
    let [assignment] = proposal.assignments.as_slice() else {
        return None;
    };
    let [assigned_path] = assignment.assigned_paths.as_slice() else {
        return None;
    };
    let fragment_ids = proposal
        .fragments
        .iter()
        .map(|fragment| fragment.id.as_str())
        .collect::<Vec<_>>();
    let assignment_fragment_ids = assignment
        .fragment_ids
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    (!proposal.diagnostics.degraded
        && proposal.coverage_gaps.is_empty()
        && proposal.disjointness.disjoint
        && proposal.disjointness.conflicts.is_empty()
        && !proposal.disjointness.conflicts_truncated
        && assignment_fragment_ids == fragment_ids
        && assignment.semantic_symbols.is_empty()
        && assignment.semantic_modules.is_empty()
        // Literal append contracts must originate from the complete raw goal.
        // Fragment normalization alone can flatten an invalid multiline payload.
        && (planning::explicit_existing_file_line_edit_target(&assignment.task).is_none()
            || proposal.diagnostics.notes.iter().filter(|note|
                note.as_str() == planning::AUTHORITATIVE_LITERAL_FILE_EDIT_DIAGNOSTIC
            ).count() == 1)
        && explicit_existing_file_edit_verification_task(&assignment.task, assigned_path))
    .then(|| assignment.id.clone())
}

pub(super) fn explicit_existing_file_edit_verification_task(task: &str, target: &Path) -> bool {
    if planning::explicit_existing_file_line_edit_target(task).as_deref() == Some(target)
        || explicit_existing_file_rust_test_contract_task(task, target)
    {
        return true;
    }
    let Some(target) = target.to_str() else {
        return false;
    };
    if target.is_empty() {
        return false;
    }
    let normalized = task
        .to_ascii_lowercase()
        .replace(['`', '\'', '"'], "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let normalized = normalized.strip_suffix('.').unwrap_or(&normalized);
    let target = target.to_ascii_lowercase();
    let verification_clauses = [
        format!(
            ". verify the result with git diff --check and confirm {target} contains exactly that line"
        ),
        format!(
            ". verify the result with git diff --check and confirm that {target} contains exactly that line"
        ),
    ];
    if normalized.matches("git diff --check").count() != 1
        || normalized.matches("contains exactly that line").count() != 1
    {
        return false;
    }
    let mut matching_verification_clauses = verification_clauses
        .iter()
        .filter_map(|clause| normalized.strip_suffix(clause.as_str()));
    let Some(edit_clause) = matching_verification_clauses.next() else {
        return false;
    };
    if matching_verification_clauses.next().is_some() {
        return false;
    }

    let edit_prefixes = [format!("in {target}, "), format!("in {target} ")];
    let mut matching_edit_prefixes = edit_prefixes
        .iter()
        .filter_map(|prefix| edit_clause.strip_prefix(prefix.as_str()));
    let Some(replacement_directive) = matching_edit_prefixes.next() else {
        return false;
    };
    if matching_edit_prefixes.next().is_some() {
        return false;
    }

    let exact_replacement_markers = ["with exactly:", "with exactly one line:"];
    if exact_replacement_markers
        .iter()
        .map(|marker| replacement_directive.matches(*marker).count())
        .sum::<usize>()
        != 1
    {
        return false;
    }

    if let Some(payload) =
        replacement_directive.strip_prefix("replace the entire contents with exactly one line:")
    {
        return !payload.trim().is_empty();
    }

    let Some(replacement) = replacement_directive.strip_prefix("replace ") else {
        return false;
    };
    let Some((replaced_text, payload)) = replacement.split_once(" with exactly:") else {
        return false;
    };
    !replaced_text.trim().is_empty() && !payload.trim().is_empty()
}

fn explicit_existing_file_rust_test_contract_task(task: &str, target: &Path) -> bool {
    let Ok(target) = normalize_repo_relative_path(target) else {
        return false;
    };
    let Some(clauses) = existing_file_task_clauses(task) else {
        return false;
    };
    let Some(task_paths) = existing_file_task_paths(&clauses) else {
        return false;
    };
    if task_paths.len() != 1 || task_paths[0] != target {
        return false;
    }

    if clauses.iter().any(|clause| {
        clause_has_fail_closed_marker(clause)
            && (path_bearing_edit_clause(clause) || verification_related_clause(clause))
    }) {
        return false;
    }

    let mut path_bearing_edit_clauses = clauses
        .iter()
        .enumerate()
        .filter(|(_, clause)| path_bearing_edit_clause(clause));
    let Some((edit_clause_index, edit_clause)) = path_bearing_edit_clauses.next() else {
        return false;
    };
    if path_bearing_edit_clauses.next().is_some() {
        return false;
    }
    if !explicit_positive_existing_file_edit_clause(edit_clause, &target) {
        return false;
    }

    let mut contract_clauses = clauses
        .iter()
        .enumerate()
        .filter(|(_, clause)| verification_contract_language(clause));
    let Some((contract_clause_index, contract_clause)) = contract_clauses.next() else {
        return false;
    };
    if contract_clauses.next().is_some() {
        return false;
    }
    rust_test_verification_contract(contract_clause).is_some()
        && edit_clause_index != contract_clause_index
}

fn existing_file_task_clauses(task: &str) -> Option<Vec<&str>> {
    let mut clauses = Vec::new();
    let mut start = 0;
    let mut quote = None;
    let mut chars = task.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        match quote {
            Some(expected) if ch == expected => quote = None,
            Some(_) => continue,
            None if matches!(ch, '`' | '\'' | '"') => {
                quote = Some(ch);
                continue;
            }
            None => {}
        }

        let sentence_period =
            ch == '.' && chars.peek().is_none_or(|(_, next)| next.is_whitespace());
        if sentence_period || matches!(ch, '\n' | ';' | '!' | '?') {
            let clause = task[start..index].trim();
            if !clause.is_empty() {
                clauses.push(clause);
            }
            start = index + ch.len_utf8();
        }
    }
    if quote.is_some() {
        return None;
    }
    let clause = task[start..].trim();
    if !clause.is_empty() {
        clauses.push(clause);
    }
    Some(clauses)
}

fn existing_file_task_paths(clauses: &[&str]) -> Option<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for clause in clauses {
        let tokens = existing_file_clause_tokens(clause)?;
        let extensionless_operands = extensionless_edit_operand_indices(&tokens);
        for (index, raw) in tokens.iter().enumerate() {
            let token = trimmed_existing_file_task_token(raw);
            let path_like = looks_like_existing_file_task_path(token)
                || looks_like_unambiguous_extensionless_filename(token)
                || (extensionless_operands.contains(&index)
                    && looks_like_extensionless_edit_operand(token));
            if path_like {
                paths.push(normalize_repo_relative_path(token).ok()?);
            }
        }
    }
    Some(paths)
}

fn existing_file_clause_tokens(clause: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    for ch in clause.chars() {
        match quote {
            Some(expected) if ch == expected => quote = None,
            Some(_) => current.push(ch),
            None if matches!(ch, '`' | '\'' | '"') => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if quote.is_some() {
        return None;
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Some(tokens)
}

fn extensionless_edit_operand_indices(tokens: &[String]) -> Vec<usize> {
    const OPERAND_MODIFIERS: &[&str] = &[
        "just",
        "only",
        "the",
        "an",
        "a",
        "existing",
        "repository",
        "repo",
        "root",
        "file",
        "filename",
    ];

    structurally_plausible_edit_verb_indices(tokens)
        .into_iter()
        .filter_map(|verb_index| {
            ((verb_index + 1)..tokens.len()).find(|index| {
                !OPERAND_MODIFIERS.iter().any(|modifier| {
                    trimmed_clause_word(&tokens[*index]).eq_ignore_ascii_case(modifier)
                })
            })
        })
        .collect()
}

fn structurally_plausible_edit_verb_indices(tokens: &[String]) -> Vec<usize> {
    tokens
        .iter()
        .enumerate()
        .filter(|(_, token)| is_path_bearing_edit_verb(trimmed_clause_word(token)))
        .filter(|(verb_index, _)| plausible_edit_directive_prefix(&tokens[..*verb_index]))
        .map(|(verb_index, _)| verb_index)
        .collect()
}

fn plausible_edit_directive_prefix(prefix: &[String]) -> bool {
    const PREFIX_WORDS: &str = concat!(
        "also appropriate be can could do dont don't ever if is it may maybe might must ",
        "need needs necessary needed never no not only optionally please practical ready ",
        "required shall should skip then to unless when will without we you",
    );
    let segment_start = prefix
        .iter()
        .rposition(|token| {
            token.ends_with(',')
                || token.ends_with(':')
                || matches!(
                    trimmed_clause_word(token).to_ascii_lowercase().as_str(),
                    "and" | "but" | "then"
                )
        })
        .map_or(0, |index| index + 1);
    prefix[segment_start..].iter().all(|token| {
        PREFIX_WORDS
            .split_ascii_whitespace()
            .any(|prefix_word| trimmed_clause_word(token).eq_ignore_ascii_case(prefix_word))
    })
}

fn trimmed_clause_word(raw: &str) -> &str {
    raw.trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
}

fn trimmed_existing_file_task_token(raw: &str) -> &str {
    raw.trim()
        .trim_start_matches(|ch: char| {
            matches!(
                ch,
                ',' | ';' | ':' | ')' | '(' | '[' | ']' | '{' | '}' | '!' | '?'
            )
        })
        .trim_end_matches(|ch: char| {
            matches!(
                ch,
                ',' | ';' | ':' | ')' | '(' | '[' | ']' | '{' | '}' | '!' | '?' | '.'
            )
        })
}

fn looks_like_existing_file_task_path(token: &str) -> bool {
    if token.is_empty()
        || token == "."
        || token == ".."
        || token.contains("://")
        || token.contains("::")
    {
        return false;
    }
    token.contains('/')
        || token.starts_with('.')
        || Path::new(token)
            .extension()
            .is_some_and(|extension| !extension.is_empty())
}

fn looks_like_extensionless_edit_operand(token: &str) -> bool {
    if token.is_empty()
        || token.contains(['/', '.', ':', '_'])
        || !token
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '+'))
    {
        return false;
    }
    !matches!(
        token.to_ascii_lowercase().as_str(),
        "anything"
            | "nothing"
            | "something"
            | "it"
            | "this"
            | "that"
            | "these"
            | "those"
            | "code"
            | "behavior"
            | "behaviour"
            | "logic"
            | "semantics"
    )
}

fn looks_like_unambiguous_extensionless_filename(token: &str) -> bool {
    if token.len() < 2 || !token.chars().all(|ch| ch.is_ascii_alphanumeric()) {
        return false;
    }
    let lowercase = token.to_ascii_lowercase();
    (lowercase != "file" && lowercase.ends_with("file"))
        || token
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit())
}

fn path_bearing_edit_clause(clause: &str) -> bool {
    let Some(tokens) = existing_file_clause_tokens(clause) else {
        return true;
    };
    let Some(paths) = existing_file_task_paths(&[clause]) else {
        return true;
    };
    !paths.is_empty() && !structurally_plausible_edit_verb_indices(&tokens).is_empty()
}

fn explicit_positive_existing_file_edit_clause(clause: &str, target: &Path) -> bool {
    let words = clause_words(clause);
    let Some(first) = words.first() else {
        return false;
    };
    let edit_verbs = words
        .iter()
        .filter(|word| is_path_bearing_edit_verb(word))
        .collect::<Vec<_>>();
    matches!(
        first.to_ascii_lowercase().as_str(),
        "edit" | "change" | "update"
    ) && edit_verbs.len() == 1
        && matches!(
            edit_verbs[0].to_ascii_lowercase().as_str(),
            "edit" | "change" | "update"
        )
        && existing_file_task_paths(&[clause])
            .is_some_and(|paths| paths.len() == 1 && paths[0].as_path() == target)
}

fn is_path_bearing_edit_verb(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "edit" | "change" | "update" | "modify" | "alter" | "touch" | "patch" | "rewrite"
    )
}

fn clause_has_fail_closed_marker(clause: &str) -> bool {
    let words = clause_words(clause);
    words.iter().enumerate().any(|(index, word)| {
        let word = word.to_ascii_lowercase();
        let cfg_not_test = word == "not"
            && index > 0
            && index + 1 < words.len()
            && words[index - 1].eq_ignore_ascii_case("cfg")
            && words[index + 1].eq_ignore_ascii_case("test");
        !cfg_not_test
            && matches!(
                word.as_str(),
                "dont"
                    | "not"
                    | "no"
                    | "never"
                    | "without"
                    | "skip"
                    | "if"
                    | "unless"
                    | "when"
                    | "maybe"
                    | "optionally"
                    | "may"
                    | "might"
                    | "could"
            )
    }) || words.windows(2).any(|pair| {
        (pair[0].eq_ignore_ascii_case("do") && pair[1].eq_ignore_ascii_case("not"))
            || (pair[0].eq_ignore_ascii_case("don") && pair[1].eq_ignore_ascii_case("t"))
    })
}

fn verification_related_clause(clause: &str) -> bool {
    clause_words(clause).iter().any(|word| {
        matches!(
            word.to_ascii_lowercase().as_str(),
            "verify"
                | "verification"
                | "contract"
                | "cargo"
                | "git"
                | "run"
                | "running"
                | "execute"
                | "executing"
                | "command"
                | "commands"
                | "test"
                | "tests"
        )
    })
}

fn verification_contract_language(clause: &str) -> bool {
    clause_words(clause).iter().any(|word| {
        matches!(
            word.to_ascii_lowercase().as_str(),
            "verification" | "contract"
        )
    })
}

fn rust_test_verification_contract(clause: &str) -> Option<&str> {
    if clause_words(clause).iter().any(|word| {
        matches!(
            word.to_ascii_lowercase().as_str(),
            "cargo" | "git" | "run" | "running" | "execute" | "executing" | "command" | "commands"
        )
    }) {
        return None;
    }

    let words = clause.split_whitespace().collect::<Vec<_>>();
    let lowered = words
        .iter()
        .map(|word| {
            word.trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                .to_ascii_lowercase()
        })
        .collect::<Vec<_>>();
    let test_index = if lowered.ends_with(&[
        "is".to_string(),
        "the".to_string(),
        "verification".to_string(),
        "contract".to_string(),
    ]) {
        words.len().checked_sub(5)?
    } else if lowered.ends_with(&[
        "is".to_string(),
        "the".to_string(),
        "exact".to_string(),
        "verification".to_string(),
        "contract".to_string(),
    ]) {
        words.len().checked_sub(6)?
    } else {
        return None;
    };
    let test_path = words[test_index].trim_matches(['`', '\'', '"']);
    syntactically_valid_rust_test_path(test_path).then_some(test_path)
}

fn syntactically_valid_rust_test_path(test_path: &str) -> bool {
    let Ok(path) = syn::parse_str::<syn::Path>(test_path) else {
        return false;
    };
    path.leading_colon.is_none()
        && path.segments.len() >= 2
        && path
            .segments
            .iter()
            .all(|segment| matches!(&segment.arguments, syn::PathArguments::None))
}

fn clause_words(clause: &str) -> Vec<&str> {
    clause
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .filter(|word| !word.is_empty())
        .collect()
}

fn explicit_new_file_preclaim_directive(
    assignment: &planning::TaskAssignmentProposal,
    planning_id: &str,
    planning_task: &str,
) -> Result<String> {
    let [assigned_path] = assignment.assigned_paths.as_slice() else {
        bail!(
            "explicit new-file workstream '{}' lost its single-path binding",
            assignment.id
        );
    };
    let assigned_path = assigned_path.to_str().with_context(|| {
        format!(
            "explicit new-file workstream '{}' path is not UTF-8",
            assignment.id
        )
    })?;
    let payload = serde_json::json!({
        "verification_contract": {
            "kind": "explicit_new_file_creation",
            "assigned_path": assigned_path,
            "planning_assignment": {
                "id": planning_id,
                "phase": AssignmentPhase::Planning,
                "role": AgentRole::ChildOrchestrator,
                "role_category": AgentRole::ChildOrchestrator.authority_category(),
                "task_sha256": crate::artifacts::state_auth::sha256_hex(planning_task.as_bytes()),
            },
            "execution_assignment": {
                "id": assignment.id,
                "phase": AssignmentPhase::Execution,
                "role": AgentRole::Worker,
                "role_category": AgentRole::Worker.authority_category(),
                "task_sha256": crate::artifacts::state_auth::sha256_hex(assignment.task.as_bytes()),
            }
        }
    });
    Ok(format!(
        "{GENERATED_PRECLAIM_DIRECTIVE_PREFIX}{}",
        serde_json::to_string(&payload)
            .context("failed to serialize explicit new-file pre-claim contract")?
    ))
}

fn explicit_existing_file_edit_preclaim_directive(
    assignment: &planning::TaskAssignmentProposal,
    planning_id: &str,
    planning_task: &str,
) -> Result<String> {
    let [assigned_path] = assignment.assigned_paths.as_slice() else {
        bail!(
            "explicit existing-file workstream '{}' lost its single-path binding",
            assignment.id
        );
    };
    let assigned_path = assigned_path.to_str().with_context(|| {
        format!(
            "explicit existing-file workstream '{}' path is not UTF-8",
            assignment.id
        )
    })?;
    let payload = serde_json::json!({
        "verification_contract": {
            "kind": "existing_git_visible_regular_file_edit",
            "assigned_path": assigned_path,
            "planning_assignment": {
                "id": planning_id,
                "phase": AssignmentPhase::Planning,
                "role": AgentRole::ChildOrchestrator,
                "role_category": AgentRole::ChildOrchestrator.authority_category(),
                "task_sha256": crate::artifacts::state_auth::sha256_hex(planning_task.as_bytes()),
            },
            "execution_assignment": {
                "id": assignment.id,
                "phase": AssignmentPhase::Execution,
                "role": AgentRole::Worker,
                "role_category": AgentRole::Worker.authority_category(),
                "task_sha256": crate::artifacts::state_auth::sha256_hex(assignment.task.as_bytes()),
            }
        }
    });
    Ok(format!(
        "{GENERATED_PRECLAIM_DIRECTIVE_PREFIX}{}",
        serde_json::to_string(&payload)
            .context("failed to serialize explicit existing-file pre-claim contract")?
    ))
}

const CONSERVATIVE_GENERATED_ROLE_RESERVATION_TOKENS: usize = 1_024;

fn conservative_generated_role_budget() -> SupervisorBudgetConfig {
    SupervisorBudgetConfig {
        worker_live_token_limits: BTreeMap::new(),
        limits: RunBudgetLimits::default(),
        role_token_reservations: BTreeMap::from([
            (
                AgentRole::ChildOrchestrator,
                CONSERVATIVE_GENERATED_ROLE_RESERVATION_TOKENS,
            ),
            (
                AgentRole::Worker,
                CONSERVATIVE_GENERATED_ROLE_RESERVATION_TOKENS,
            ),
            (
                AgentRole::Auditor,
                CONSERVATIVE_GENERATED_ROLE_RESERVATION_TOKENS,
            ),
            (
                AgentRole::GateClassifier,
                CONSERVATIVE_GENERATED_ROLE_RESERVATION_TOKENS,
            ),
        ]),
    }
}

fn supervisor_plan_and_consultant_from_provider_session(
    goal: &str,
    spec: &str,
    task_file: Option<PathBuf>,
    session: &planning::TaskPlanningSession,
    repo: Option<&Path>,
) -> Result<LoadedSupervisorPlan> {
    let resolved_routing_policy = repo
        .map(crate::selection::routing_policy::load_routing_policy)
        .transpose()?;
    let task = combined_goal_spec(goal, spec);
    let remaining_proposal = remaining_routing_proposal(session);
    let task_routing_assessment = resolved_routing_policy
        .as_ref()
        .filter(|frozen| frozen.policy.task_estimation.is_some())
        .map(|frozen| super::assess_task_routing(&task, &remaining_proposal, frozen))
        .transpose()?;
    let roots = session.provider_assignment_tree();
    if roots.is_empty() {
        bail!("provider planning session has no validated provider assignment tree");
    }

    let mut assignments = Vec::new();
    let mut assignment_schedule = Vec::new();
    let assignment_metadata = AssignmentMetadata::new();
    let mut spec_fragment_ids_by_assignment = BTreeMap::new();
    let mut current_fragment_ids = BTreeSet::new();
    let mut actual_max_depth = MIN_SUPERVISOR_DEPTH;
    for root in roots {
        lower_provider_assignment_tree(
            root,
            None,
            MIN_SUPERVISOR_DEPTH,
            &mut assignments,
            &mut assignment_schedule,
            &mut spec_fragment_ids_by_assignment,
            &mut current_fragment_ids,
            &mut actual_max_depth,
        )?;
    }
    if let Some(frozen) = &resolved_routing_policy {
        validate_provider_routing_limits(&assignments, actual_max_depth, frozen)?;
    }
    let declared_dependencies = collect_provider_tree_decision_dependencies(roots);
    apply_generated_design_decisions(
        repo,
        goal,
        spec,
        &mut assignments,
        &assignment_schedule,
        &declared_dependencies,
    )?;
    if assignments.is_empty() || current_fragment_ids.is_empty() {
        bail!("provider planning session has no executable remaining work");
    }
    let actual_assignment_count = assignments.len();
    let plan = SupervisorPlan {
        version: SUPERVISOR_SCHEMA_VERSION,
        task,
        task_file,
        max_depth: actual_max_depth,
        max_child_assignments: actual_assignment_count,
        max_child_retries: DEFAULT_MAX_CHILD_RETRIES,
        max_gate_corrections: GENERATED_PLAN_MAX_GATE_CORRECTIONS,
        child_timeout_seconds: DEFAULT_CHILD_TIMEOUT_SECONDS,
        semantic_coordination: SemanticCoordinationMode::Off,
        role_models: BTreeMap::new(),
        model_pricing: BTreeMap::new(),
        review_lenses: default_supervisor_review_lenses(),
        review_lens_correlation: Default::default(),
        review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
        assignments,
    };
    let metadata = SupervisorPlanMetadata {
        bounded_code_change: None,
        operator_pricing: None,
        objective_profile: None,
        resolved_objective_profile: None,
        execution_target: None,
        spec_fragment_ids: current_fragment_ids.into_iter().collect(),
        spec_fragment_ids_by_assignment,
        assignment_schedule,
        coverage_gaps: Vec::new(),
        run_budget: conservative_generated_role_budget(),
        run_budget_max_duration_seconds: None,
        admission: SupervisorAdmissionConfig::default(),
        evidence_only_reaudit: None,
        generated_follow_up: None,
        path_proposal: session.proposal().diagnostics.clone(),
        router: SupervisorRouterConfig::default(),
        resolved_routing_policy,
        applied_depth_decision: None,
        applied_fanout_decision: None,
        task_routing_assessment,
        normal_intake_selection: None,
        normal_intake_decision: None,
    };
    let (plan, plan_metadata) = validate_supervisor_plan_in_repo(plan, metadata, repo)
        .context("validated provider planning session could not be lowered safely")?;
    Ok(LoadedSupervisorPlan {
        plan,
        consultant: SupervisorConsultantPlan::default(),
        assignment_metadata,
        plan_metadata,
    })
}

fn validate_provider_routing_limits(
    assignments: &[OrchestratorAssignment],
    actual_max_depth: u8,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
) -> Result<()> {
    let workers = assignments
        .iter()
        .filter(|assignment| assignment.role == AgentRole::Worker)
        .count();
    if workers > frozen.policy.tree.max_workers {
        bail!("provider Worker count exceeds the frozen routing policy max_workers");
    }
    if usize::from(actual_max_depth) > frozen.policy.tree.max_depth {
        bail!("provider assignment depth exceeds the frozen routing policy max_depth");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn lower_provider_assignment_tree(
    node: &planning::ProviderTaskAssignmentTree,
    parent_assignment_id: Option<&str>,
    depth: u8,
    assignments: &mut Vec<OrchestratorAssignment>,
    assignment_schedule: &mut Vec<AssignmentScheduleEntry>,
    spec_fragment_ids_by_assignment: &mut BTreeMap<String, Vec<String>>,
    current_fragment_ids: &mut BTreeSet<String>,
    actual_max_depth: &mut u8,
) -> Result<()> {
    if depth > MAX_SUPERVISOR_DEPTH {
        bail!(
            "provider assignment '{}' translates to supervisor depth {} above maximum {}",
            node.id,
            depth,
            MAX_SUPERVISOR_DEPTH
        );
    }
    *actual_max_depth = (*actual_max_depth).max(depth);
    let is_leaf = node.child_assignments.is_empty();
    if is_leaf {
        for fragment_id in &node.fragment_ids {
            current_fragment_ids.insert(fragment_id.clone());
        }
        spec_fragment_ids_by_assignment.insert(node.id.clone(), node.fragment_ids.clone());
    } else {
        spec_fragment_ids_by_assignment.insert(node.id.clone(), Vec::new());
    }
    let role = if is_leaf {
        AgentRole::Worker
    } else {
        AgentRole::ChildOrchestrator
    };

    let flattened_index = assignments.len();
    assignments.push(OrchestratorAssignment {
        assignment_shape: None,
        id: node.id.clone(),
        phase: if is_leaf {
            AssignmentPhase::Execution
        } else {
            AssignmentPhase::Planning
        },
        runtime: None,
        role,
        role_category: Some(role.authority_category()),
        selection_source: None,
        assigned_paths: node.assigned_paths.clone(),
        semantic_symbols: node.semantic_symbols.clone(),
        semantic_modules: node.semantic_modules.clone(),
        task: Some(node.task.clone()),
        worker_assignments: Vec::new(),
        environment_requirements: Vec::new(),
        licensed_breakage: None,
        notes: None,
        decision_refs: Vec::new(),
    });
    assignment_schedule.push(AssignmentScheduleEntry {
        assignment_id: node.id.clone(),
        parent_assignment_id: parent_assignment_id.map(str::to_string),
        depth,
        flattened_index,
    });

    let child_depth = depth.checked_add(1).with_context(|| {
        format!(
            "provider assignment '{}' overflows supervisor depth",
            node.id
        )
    })?;
    for child in &node.child_assignments {
        lower_provider_assignment_tree(
            child,
            Some(&node.id),
            child_depth,
            assignments,
            assignment_schedule,
            spec_fragment_ids_by_assignment,
            current_fragment_ids,
            actual_max_depth,
        )?;
    }
    Ok(())
}

type GeneratedDesignDecision = planning::DeclaredDesignDecision;

fn apply_generated_design_decisions(
    repo: Option<&Path>,
    goal: &str,
    spec: &str,
    assignments: &mut [OrchestratorAssignment],
    schedule: &[AssignmentScheduleEntry],
    declared_dependencies: &BTreeMap<String, Vec<String>>,
) -> Result<()> {
    let decisions = collect_generated_design_decisions(goal, spec, assignments)?;
    if decisions.is_empty() {
        return Ok(());
    }

    let mut pending = Vec::new();
    for decision in decisions {
        let scope = generated_decision_scope(&decision.question_key)?;
        let dependents = assignments
            .iter()
            .filter(|assignment| {
                let declared_keys =
                    declared_keys_for_assignment(&assignment.id, schedule, declared_dependencies);
                execution_assignment_depends_on_decision(
                    assignment,
                    &decision,
                    &scope,
                    &declared_keys,
                )
            })
            .map(|assignment| assignment.id.clone())
            .collect::<Vec<_>>();
        if dependents.is_empty() {
            bail!(
                "generated design decision '{}' was not mapped to any dependent execution assignment; dependent dispatch is blocked until reconciled",
                decision.question_key
            );
        }
        pending.push((decision, scope, dependents));
    }
    let Some(repo) = repo else {
        bail!(
            "generated design decisions require a repository-authenticated DecisionStore; no repository path was resolved"
        );
    };
    let store = DecisionStore::open(repo)
        .context("failed to open the authenticated DecisionStore for generated planning")?;

    for (decision, scope, dependents) in pending {
        let authority = planning_authority_assignment_id(assignments, schedule, &dependents[0]);
        let record = ensure_generated_design_decision(&store, &decision, &authority, scope)
            .with_context(|| {
                format!(
                    "conflicting ownership or resolution blocked dependent dispatch for '{}'",
                    decision.question_key
                )
            })?;
        let reference = DecisionRef::new(record.question_key())?
            .with_expected_resolution(record.resolution())?;
        for assignment in assignments.iter_mut() {
            if !dependents.iter().any(|id| id == &assignment.id) {
                continue;
            }
            if assignment
                .decision_refs
                .iter()
                .any(|existing| existing.question_key() == reference.question_key())
            {
                continue;
            }
            assignment.decision_refs.push(reference.clone());
        }
    }
    Ok(())
}

fn collect_provider_tree_decision_dependencies(
    roots: &[planning::ProviderTaskAssignmentTree],
) -> BTreeMap<String, Vec<String>> {
    let mut declared = BTreeMap::new();
    for root in roots {
        collect_provider_node_decision_dependencies(root, &mut declared);
    }
    declared
}

fn collect_provider_node_decision_dependencies(
    node: &planning::ProviderTaskAssignmentTree,
    declared: &mut BTreeMap<String, Vec<String>>,
) {
    if !node.decision_dependencies.is_empty() {
        declared.insert(node.id.clone(), node.decision_dependencies.clone());
    }
    for child in &node.child_assignments {
        collect_provider_node_decision_dependencies(child, declared);
    }
}

fn declared_keys_for_assignment(
    assignment_id: &str,
    schedule: &[AssignmentScheduleEntry],
    declared: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut keys = Vec::new();
    let mut current = Some(assignment_id);
    let mut seen = BTreeSet::new();
    while let Some(id) = current {
        if !seen.insert(id.to_string()) {
            break;
        }
        if let Some(declared_keys) = declared.get(id) {
            keys.extend(declared_keys.iter().cloned());
        }
        current = schedule
            .iter()
            .find(|entry| entry.assignment_id == id)
            .and_then(|entry| entry.parent_assignment_id.as_deref());
    }
    keys
}

fn collect_generated_design_decisions(
    goal: &str,
    spec: &str,
    assignments: &[OrchestratorAssignment],
) -> Result<Vec<GeneratedDesignDecision>> {
    let mut text = combined_goal_spec(goal, spec);
    for assignment in assignments {
        if let Some(task) = assignment.task.as_deref() {
            text.push('\n');
            text.push_str(task);
        }
    }
    parse_generated_design_decisions(&text)
}

fn parse_generated_design_decisions(text: &str) -> Result<Vec<GeneratedDesignDecision>> {
    planning::parse_declared_design_decisions(text)
}

fn generated_decision_scope(question_key: &str) -> Result<DecisionScope> {
    let module = question_key
        .split(['.', '/', ':'])
        .find(|part| !part.is_empty())
        .unwrap_or(question_key);
    DecisionScope::new(
        [module.to_string()],
        Vec::<String>::new(),
        [question_key.to_string()],
    )
    .map_err(Into::into)
}

fn execution_assignment_depends_on_decision(
    assignment: &OrchestratorAssignment,
    decision: &GeneratedDesignDecision,
    scope: &DecisionScope,
    declared_keys: &[String],
) -> bool {
    if assignment.phase != AssignmentPhase::Execution {
        return false;
    }
    if declared_keys
        .iter()
        .any(|key| key == &decision.question_key)
    {
        return true;
    }
    let task = assignment.task.as_deref().unwrap_or("");
    task.contains(decision.question_key.as_str())
        || assignment
            .semantic_modules
            .iter()
            .any(|module| scope.modules.contains(module))
        || assignment
            .semantic_symbols
            .iter()
            .any(|symbol| scope.symbols.contains(symbol))
}

fn planning_authority_assignment_id(
    assignments: &[OrchestratorAssignment],
    schedule: &[AssignmentScheduleEntry],
    dependent_id: &str,
) -> String {
    let Some(entry) = schedule
        .iter()
        .find(|entry| entry.assignment_id == dependent_id)
    else {
        return dependent_id.to_string();
    };
    if let Some(parent) = entry.parent_assignment_id.as_deref() {
        if assignments.iter().any(|assignment| {
            assignment.id == parent && assignment.phase == AssignmentPhase::Planning
        }) {
            return parent.to_string();
        }
    }
    dependent_id.to_string()
}

fn ensure_generated_design_decision(
    store: &DecisionStore,
    decision: &GeneratedDesignDecision,
    authority: &str,
    scope: DecisionScope,
) -> Result<DecisionRecord> {
    let reference =
        DecisionRef::new(&decision.question_key)?.with_expected_resolution(&decision.resolution)?;
    let registry = store
        .load_registry()
        .context("failed to load DecisionStore registry for generated planning")?;
    match check_decision_ref(&registry, &reference) {
        Ok(record) => Ok(record),
        Err(DecisionRefError::MissingQuestionKey { .. }) => {
            store
                .claim_open(&decision.question_key, &decision.question, authority)
                .with_context(|| {
                    format!(
                        "planning assignment '{authority}' could not claim design question '{}'",
                        decision.question_key
                    )
                })?;
            store
                .resolve_claim(
                    &decision.question_key,
                    authority,
                    &decision.resolution,
                    scope,
                )
                .with_context(|| {
                    format!(
                        "planning assignment '{authority}' could not resolve design question '{}'",
                        decision.question_key
                    )
                })
        }
        Err(DecisionRefError::StaleRef {
            reason: StaleDecisionRefReason::ClaimNotResolved { status },
            question_key,
        }) => {
            if status != DecisionClaimStatus::Open {
                bail!(
                    "design question '{question_key}' is {status:?} and cannot admit dependent dispatch until reconciled"
                );
            }
            let snapshot = registry
                .snapshot()
                .context("failed to snapshot DecisionStore registry for open-claim ownership")?;
            let claim = snapshot
                .claims
                .iter()
                .find(|claim| claim.question_key() == question_key.as_str())
                .with_context(|| {
                    format!("open design question '{question_key}' is missing from the registry snapshot")
                })?;
            if claim.owning_assignment() != authority {
                bail!(
                    "design question '{question_key}' is already open under assignment '{}'; assignment '{authority}' cannot dispatch dependents until ownership is reconciled",
                    claim.owning_assignment()
                );
            }
            store.resolve_claim(
                &decision.question_key,
                authority,
                &decision.resolution,
                scope,
            )
        }
        Err(DecisionRefError::StaleRef {
            reason: StaleDecisionRefReason::ResolutionMismatch { expected, actual },
            question_key,
        }) => bail!(
            "design question '{question_key}' has inconsistent resolutions (expected {expected}, actual {actual}); dependent dispatch is blocked until reconciled"
        ),
        Err(error) => {
            Err(error).context("generated design decision reference is not admissible")
        }
    }
}

fn combined_goal_spec(goal: &str, spec: &str) -> String {
    match (goal.is_empty(), spec.is_empty()) {
        (false, false) => format!("{goal}\n\n{spec}"),
        (false, true) => goal.to_string(),
        (true, _) => spec.to_string(),
    }
}

fn empty_goal_spec_workstream_message(proposal: &planning::TaskDecompositionProposal) -> String {
    let mut message = String::from(
        "goal/spec produced no actionable workstreams; name at least one repository path, Rust module, or Rust symbol to change; documentation, policy, and script files are valid scopes",
    );
    if let Some(gap) = proposal.coverage_gaps.first() {
        message.push_str("; ");
        message.push_str(&gap.message);
    }
    if let Some(note) = proposal.diagnostics.notes.first() {
        message.push_str("; ");
        message.push_str(note);
    }
    message
}

/// Opaque authority tying one validated provider planning session and its
/// exact normalized supervisor plan to one caller-selected supervisor run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderSupervisorExecutionBinding {
    run_id: RunId,
    session_plan_sha256: String,
}

impl ProviderSupervisorExecutionBinding {
    pub fn run_id(&self) -> &RunId {
        &self.run_id
    }
}

/// The typed plan/document pair and opaque execution binding produced from one
/// validated provider planning session.
#[derive(Debug, Clone, PartialEq)]
pub struct BoundProviderSupervisorPlan {
    pub plan: SupervisorPlan,
    pub document: Value,
    pub execution_binding: ProviderSupervisorExecutionBinding,
}

/// Lowers and binds a validated provider planning session to an exact future
/// supervisor run without invoking the provider or performing scheduler work.
pub fn bind_provider_task_planning_session_to_supervisor_run(
    goal: &str,
    spec: &str,
    session: &planning::TaskPlanningSession,
    run_id: RunId,
) -> Result<BoundProviderSupervisorPlan> {
    if session.source() != planning::TaskPlanningSource::Provider
        || session.provider_assignment_tree().is_empty()
    {
        bail!("supervisor execution binding requires a provider planning session and tree");
    }
    let loaded =
        supervisor_plan_and_consultant_from_task_planning_session(goal, spec, None, session, None)?;
    let document = supervisor_plan_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )?;
    let session_plan_sha256 = provider_session_plan_sha256(session, &document)?;
    Ok(BoundProviderSupervisorPlan {
        plan: loaded.plan,
        document,
        execution_binding: ProviderSupervisorExecutionBinding {
            run_id,
            session_plan_sha256,
        },
    })
}

/// Loads the binding's exact finalized supervisor run through authenticated
/// artifact state, verifies its persisted normalized plan and run identity,
/// and returns bounded provider re-planning feedback.
pub fn task_execution_feedback_from_authenticated_supervisor_run(
    repo: impl AsRef<Path>,
    goal: &str,
    spec: &str,
    session: &planning::TaskPlanningSession,
    binding: &ProviderSupervisorExecutionBinding,
) -> Result<planning::TaskExecutionFeedback> {
    let current = bind_provider_task_planning_session_to_supervisor_run(
        goal,
        spec,
        session,
        binding.run_id.clone(),
    )?;
    if current.execution_binding.session_plan_sha256 != binding.session_plan_sha256 {
        bail!("provider supervisor execution binding does not match the current session and normalized plan");
    }

    let repo = discover_repo_root(repo.as_ref())?;
    let report = read_finalized_supervisor_report(&repo, &binding.run_id)?.with_context(|| {
        format!(
            "provider supervisor run '{}' is not an authenticated finalized artifact",
            binding.run_id.as_str()
        )
    })?;
    let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &binding.run_id)
        .context("failed to reopen authenticated provider supervisor run")?;
    let plan_bytes = reader
        .read("assignments/supervisor-plan.json")
        .context("authenticated provider supervisor run has no normalized supervisor plan")?;
    let plan_text = String::from_utf8(plan_bytes)
        .context("authenticated provider supervisor plan is not UTF-8")?;
    let persisted = parse_supervisor_plan_with_consultant_in_repo(&plan_text, Some(&repo))
        .context("authenticated provider supervisor plan is invalid")?;
    let persisted_document = supervisor_plan_value(
        &persisted.plan,
        &persisted.consultant,
        &persisted.assignment_metadata,
        &persisted.plan_metadata,
    )?;
    if persisted_document != current.document {
        bail!("authenticated supervisor run normalized plan does not match its provider execution binding");
    }

    normalize_task_execution_feedback_from_supervisor_final_report(session, &report)
}

fn provider_session_plan_sha256(
    session: &planning::TaskPlanningSession,
    normalized_document: &Value,
) -> Result<String> {
    let payload = serde_json::to_vec(&json!({
        "version": 1,
        "planning_source": session.source(),
        "proposal": session.proposal(),
        "provider_assignment_tree": session.provider_assignment_tree(),
        "normalized_supervisor_plan": normalized_document,
    }))
    .context("failed to serialize provider supervisor execution binding")?;
    Ok(crate::artifacts::state_auth::sha256_hex(&payload))
}

fn normalize_task_execution_feedback_from_supervisor_final_report(
    session: &planning::TaskPlanningSession,
    report: &SupervisorFinalReport,
) -> Result<planning::TaskExecutionFeedback> {
    if session.source() != planning::TaskPlanningSource::Provider
        || session.provider_assignment_tree().is_empty()
    {
        bail!("supervisor execution feedback requires a provider planning session and tree");
    }
    if report.run_lifecycle != SupervisorRunLifecycle::Finalized {
        bail!("supervisor execution feedback requires a finalized report");
    }

    let mut assignments = BTreeMap::new();
    let mut flattened_index = 0usize;
    for root in session.provider_assignment_tree() {
        collect_provider_feedback_assignments(
            root,
            None,
            MIN_SUPERVISOR_DEPTH,
            &mut flattened_index,
            &mut assignments,
        )?;
    }
    let expected_assigned_paths = assignments
        .values()
        .flat_map(|assignment| assignment.assigned_paths.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let expected_semantic_symbols = assignments
        .values()
        .flat_map(|assignment| assignment.semantic_symbols.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let expected_semantic_modules = assignments
        .values()
        .flat_map(|assignment| assignment.semantic_modules.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if report.assigned_paths != expected_assigned_paths
        || report.semantic_symbols != expected_semantic_symbols
        || report.semantic_modules != expected_semantic_modules
    {
        bail!("supervisor execution report aggregate path or semantic scope does not match the current provider tree");
    }
    let executable_ids = assignments
        .iter()
        .filter_map(|(id, assignment)| assignment.executable.then_some(id.clone()))
        .collect::<BTreeSet<_>>();
    let proposal_assignments = session
        .proposal()
        .assignments
        .iter()
        .map(|assignment| (assignment.id.as_str(), assignment))
        .collect::<BTreeMap<_, _>>();
    if proposal_assignments.len() != executable_ids.len()
        || executable_ids
            .iter()
            .any(|id| !proposal_assignments.contains_key(id.as_str()))
    {
        bail!("provider planning session leaf tree and executable proposal disagree");
    }
    for id in &executable_ids {
        let proposal = proposal_assignments
            .get(id.as_str())
            .copied()
            .context("provider executable proposal disappeared during feedback validation")?;
        let proposal_fragments = proposal
            .fragment_ids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        let tree_fragments = &assignments
            .get(id)
            .context("provider executable tree node disappeared during feedback validation")?
            .fragment_ids;
        if &proposal_fragments != tree_fragments {
            bail!(
                "provider planning session leaf '{}' fragment mapping disagrees with its executable proposal",
                id
            );
        }
    }

    let current_fragment_ids = executable_ids
        .iter()
        .filter_map(|id| assignments.get(id))
        .flat_map(|assignment| assignment.fragment_ids.iter().cloned())
        .collect::<BTreeSet<_>>();
    let mut traceability_by_id = BTreeMap::new();
    for trace in &report.assignment_traceability {
        let assignment_id = trace.assignment_id.trim();
        let Some(provider_assignment) = assignments.get(assignment_id) else {
            bail!(
                "supervisor execution report references unknown provider assignment '{}'",
                trace.assignment_id
            );
        };
        if traceability_by_id
            .insert(assignment_id.to_string(), trace)
            .is_some()
        {
            bail!(
                "supervisor execution report repeats provider assignment '{}'",
                assignment_id
            );
        }
        if trace.parent_assignment_id != provider_assignment.parent_assignment_id
            || trace.depth != provider_assignment.depth
            || trace.flattened_index != provider_assignment.flattened_index
            || trace.assigned_paths != provider_assignment.assigned_paths
        {
            bail!(
                "supervisor execution report traceability for '{}' does not match the current provider schedule and scope",
                assignment_id
            );
        }
        let trace_fragments = normalized_report_fragment_ids(
            &trace.spec_fragment_ids,
            &current_fragment_ids,
            "assignment traceability",
        )?;
        if provider_assignment.executable {
            if trace_fragments != provider_assignment.fragment_ids {
                bail!(
                    "supervisor execution report fragment mapping for leaf '{}' does not match the current provider tree",
                    assignment_id
                );
            }
        } else if !trace_fragments.is_empty() {
            bail!(
                "supervisor execution report attributes spec fragments to internal provider assignment '{}'",
                assignment_id
            );
        }
    }

    for (assignment_id, provider_assignment) in &assignments {
        let trace = traceability_by_id.get(assignment_id).with_context(|| {
            format!(
                "supervisor execution report has no traceability row for provider tree node '{}'",
                assignment_id
            )
        })?;
        if !provider_assignment.executable && trace.report_status != Some(ReviewStatus::Succeeded) {
            bail!(
                "supervisor execution report internal provider node '{}' is not terminal succeeded",
                assignment_id
            );
        }
    }

    let mut completed_assignment_ids = BTreeSet::new();
    let mut failed_assignment_ids = BTreeSet::new();
    let mut completed_fragment_ids = BTreeSet::new();
    for assignment_id in &executable_ids {
        let trace = traceability_by_id.get(assignment_id).with_context(|| {
            format!(
                "supervisor execution report has no traceability row for provider leaf '{}'",
                assignment_id
            )
        })?;
        match trace.report_status {
            Some(ReviewStatus::Pending) => bail!(
                "supervisor execution report leaf '{}' is still pending",
                assignment_id
            ),
            Some(ReviewStatus::Succeeded) => {
                completed_assignment_ids.insert(assignment_id.clone());
                if let Some(assignment) = assignments.get(assignment_id) {
                    completed_fragment_ids.extend(assignment.fragment_ids.iter().cloned());
                }
            }
            Some(ReviewStatus::Failed | ReviewStatus::Rejected | ReviewStatus::Missing) | None => {
                failed_assignment_ids.insert(assignment_id.clone());
            }
        }
    }

    let mut coverage_gap_fragment_ids = BTreeSet::new();
    for gap in &report.coverage_gaps {
        let provider_assignment = if let Some(assignment_id) = gap.assignment_id.as_deref() {
            let assignment_id = assignment_id.trim();
            Some(assignments.get(assignment_id).with_context(|| {
                format!(
                    "supervisor execution coverage gap references unknown provider assignment '{}'",
                    assignment_id
                )
            })?)
        } else {
            None
        };
        let Some(fragment_id) = gap.spec_fragment_id.as_deref() else {
            bail!("supervisor execution report contains a fragmentless coverage gap that cannot be normalized safely");
        };
        let fragment_id = fragment_id.trim();
        if fragment_id.is_empty() || !current_fragment_ids.contains(fragment_id) {
            bail!(
                "supervisor execution coverage gap references unknown current fragment '{}'",
                fragment_id
            );
        }
        if let Some(provider_assignment) = provider_assignment {
            if !provider_assignment.executable
                || !provider_assignment.fragment_ids.contains(fragment_id)
            {
                bail!(
                    "supervisor execution coverage gap fragment '{}' does not belong to its provider leaf",
                    fragment_id
                );
            }
        }
        coverage_gap_fragment_ids.insert(fragment_id.to_string());
    }
    if let Some(contradiction) = completed_fragment_ids
        .intersection(&coverage_gap_fragment_ids)
        .next()
    {
        bail!(
            "supervisor execution report marks succeeded fragment '{}' as a coverage gap",
            contradiction
        );
    }

    Ok(planning::TaskExecutionFeedback {
        completed_assignment_ids: completed_assignment_ids.into_iter().collect(),
        failed_assignment_ids: failed_assignment_ids.into_iter().collect(),
        coverage_gap_fragment_ids: coverage_gap_fragment_ids.into_iter().collect(),
        notes: Vec::new(),
    })
}

struct ProviderFeedbackAssignment {
    parent_assignment_id: Option<String>,
    depth: u8,
    flattened_index: usize,
    assigned_paths: Vec<PathBuf>,
    semantic_symbols: Vec<String>,
    semantic_modules: Vec<String>,
    fragment_ids: BTreeSet<String>,
    executable: bool,
}

fn collect_provider_feedback_assignments(
    node: &planning::ProviderTaskAssignmentTree,
    parent_assignment_id: Option<&str>,
    depth: u8,
    flattened_index: &mut usize,
    assignments: &mut BTreeMap<String, ProviderFeedbackAssignment>,
) -> Result<()> {
    let assignment = ProviderFeedbackAssignment {
        parent_assignment_id: parent_assignment_id.map(str::to_string),
        depth,
        flattened_index: *flattened_index,
        assigned_paths: node.assigned_paths.clone(),
        semantic_symbols: node.semantic_symbols.clone(),
        semantic_modules: node.semantic_modules.clone(),
        fragment_ids: node.fragment_ids.iter().cloned().collect(),
        executable: node.child_assignments.is_empty(),
    };
    if assignments.insert(node.id.clone(), assignment).is_some() {
        bail!(
            "provider planning session repeats assignment id '{}'",
            node.id
        );
    }
    *flattened_index = flattened_index
        .checked_add(1)
        .context("provider feedback assignment index overflowed")?;
    let child_depth = depth
        .checked_add(1)
        .context("provider feedback assignment depth overflowed")?;
    for child in &node.child_assignments {
        collect_provider_feedback_assignments(
            child,
            Some(&node.id),
            child_depth,
            flattened_index,
            assignments,
        )?;
    }
    Ok(())
}

fn normalized_report_fragment_ids(
    fragment_ids: &[String],
    current_fragment_ids: &BTreeSet<String>,
    source: &str,
) -> Result<BTreeSet<String>> {
    let mut normalized = BTreeSet::new();
    for fragment_id in fragment_ids {
        let fragment_id = fragment_id.trim();
        if fragment_id.is_empty() || !current_fragment_ids.contains(fragment_id) {
            bail!(
                "supervisor execution {source} references unknown current fragment '{}'",
                fragment_id
            );
        }
        if !normalized.insert(fragment_id.to_string()) {
            bail!(
                "supervisor execution {source} repeats fragment '{}'",
                fragment_id
            );
        }
    }
    Ok(normalized)
}

pub fn load_supervisor_plan_file(path: impl AsRef<Path>) -> Result<SupervisorPlan> {
    let loaded = load_supervisor_plan_file_with_consultant(path, None)?;
    assignment_executor::validate_assignment_executors_pre_dispatch(&loaded.assignment_metadata)?;
    Ok(loaded.plan)
}

pub(crate) fn load_supervisor_plan_file_in_repo(
    path: impl AsRef<Path>,
    repo: impl AsRef<Path>,
) -> Result<SupervisorPlan> {
    let loaded = load_supervisor_plan_file_with_consultant(path, Some(repo.as_ref()))?;
    assignment_executor::validate_assignment_executors_pre_dispatch(&loaded.assignment_metadata)?;
    Ok(loaded.plan)
}

pub(super) fn load_supervisor_plan_file_with_consultant(
    path: impl AsRef<Path>,
    repo: Option<&Path>,
) -> Result<LoadedSupervisorPlan> {
    let path = path.as_ref();
    let contents = read_supervisor_input(path, "supervisor plan")?;
    parse_supervisor_plan_with_consultant_in_repo(&contents, repo)
        .with_context(|| format!("failed to parse supervisor plan {}", path.display()))
}

fn read_supervisor_input(path: &Path, label: &str) -> Result<String> {
    #[cfg(unix)]
    let bytes = BoundedRegularReader::read_tree_no_follow(path, MAX_SUPERVISOR_INPUT_BYTES);
    #[cfg(not(unix))]
    let bytes = BoundedRegularReader::read(path, MAX_SUPERVISOR_INPUT_BYTES);
    let bytes = bytes.with_context(|| format!("failed to read {label} {}", path.display()))?;
    String::from_utf8(bytes)
        .with_context(|| format!("{label} is not valid UTF-8: {}", path.display()))
}

pub(super) fn parse_supervisor_plan_with_consultant(
    contents: &str,
) -> Result<LoadedSupervisorPlan> {
    parse_supervisor_plan_with_consultant_in_repo(contents, None)
}

pub(super) fn parse_supervisor_plan_with_consultant_in_repo(
    contents: &str,
    repo: Option<&Path>,
) -> Result<LoadedSupervisorPlan> {
    parse_supervisor_plan_with_effective_transform(contents, repo, |_| Ok(()))
}

fn parse_supervisor_plan_with_effective_transform(
    contents: &str,
    repo: Option<&Path>,
    transform: impl FnOnce(&mut Value) -> Result<()>,
) -> Result<LoadedSupervisorPlan> {
    if contents.len() as u64 > MAX_SUPERVISOR_INPUT_BYTES {
        bail!("supervisor plan exceeds its input byte limit");
    }
    let mut value: Value = serde_json::from_str(contents).context("supervisor plan is not JSON")?;
    transform(&mut value)?;
    let consultant = consultant_from_plan_value(&value)?;
    let mut plan: SupervisorPlan =
        serde_json::from_value(value.clone()).context("supervisor plan fields are invalid")?;
    for (role, selection) in &plan.role_models {
        selection
            .validate_model_fallback()
            .with_context(|| format!("role_models.{} fallback is invalid", role.as_str()))?;
    }
    let mut plan_metadata = supervisor_plan_metadata_from_value(&value, plan.max_depth)?;
    // Keep raw byte-sensitive checks (including duplicate pricing fields) on
    // the retained original contents. The effective role-category transform
    // must not erase those checks by a Value -> JSON roundtrip.
    plan_metadata.operator_pricing = operator_pricing::load(contents, &mut plan)?;
    plan.assignments = assignments_from_plan_value(&value)?;
    let (mut plan, plan_metadata) = validate_supervisor_plan_in_repo(plan, plan_metadata, repo)?;
    bind_assignment_role_categories(&mut plan);
    validate_task_routing_assessment_binding(&plan, &plan_metadata)?;
    let assignment_metadata = assignment_metadata_from_plan_value(&value, &plan)?;
    validate_authored_check_metadata(&plan, &assignment_metadata)?;
    bounded_change::validate_plan(repo, &plan, plan_metadata.bounded_code_change.as_ref())?;
    if plan_metadata.bounded_code_change.is_some()
        && (plan_metadata.execution_target.is_some()
            || plan_metadata.evidence_only_reaudit.is_some()
            || plan_metadata.generated_follow_up.is_some())
    {
        bail!("bounded code change requires an ordinary isolated route; primary execution, re-audit and generated follow-ups are unsupported");
    }
    validate_consultant_plan(&consultant)?;
    Ok(LoadedSupervisorPlan {
        plan,
        consultant,
        assignment_metadata,
        plan_metadata,
    })
}

pub(crate) fn validate_generated_follow_up_plan_document_in_repo(
    generated: &GeneratedFollowUpSupervisorPlan,
    repo: Option<&Path>,
) -> Result<SupervisorPlan> {
    let serialized =
        serde_json::to_string(generated).context("failed to serialize generated follow-up plan")?;
    let loaded = parse_supervisor_plan_with_consultant_in_repo(&serialized, repo)
        .context("generated follow-up plan failed the ordinary full-document loader")?;
    if loaded.plan != generated.ordinary_plan()
        || loaded.consultant != generated.consultant
        || loaded.plan_metadata.assignment_schedule != generated.assignment_schedule
        || loaded.plan_metadata.run_budget != generated.run_budget
        || loaded.plan_metadata.generated_follow_up != Some(generated.generated_follow_up.clone())
        || loaded.plan_metadata.resolved_routing_policy != generated.resolved_routing_policy
        || loaded.plan_metadata.task_routing_assessment != generated.task_routing_assessment
        || !loaded.plan_metadata.spec_fragment_ids.is_empty()
    {
        bail!("ordinary full-document loader changed generated follow-up authority");
    }
    Ok(loaded.plan)
}

fn assignments_from_plan_value(value: &Value) -> Result<Vec<OrchestratorAssignment>> {
    let raw_assignments = value
        .get("assignments")
        .and_then(Value::as_array)
        .context("supervisor plan assignments must be an array")?;
    let mut assignments = Vec::new();
    flatten_assignments_from_value(raw_assignments, &mut assignments)?;
    Ok(assignments)
}

fn bind_assignment_role_categories(plan: &mut SupervisorPlan) {
    plan.bind_assignment_role_categories();
}

fn flatten_assignments_from_value(
    raw_assignments: &[Value],
    assignments: &mut Vec<OrchestratorAssignment>,
) -> Result<()> {
    for raw_assignment in raw_assignments {
        assignments.push(
            serde_json::from_value(raw_assignment.clone())
                .context("supervisor assignment fields are invalid")?,
        );
        let children = raw_assignment
            .get("child_assignments")
            .map(|children| {
                children
                    .as_array()
                    .context("child_assignments must be an array")
            })
            .transpose()?
            .map(Vec::as_slice)
            .unwrap_or_default();
        if raw_assignment.get("role").and_then(Value::as_str) == Some("researcher")
            && (!children.is_empty() || raw_assignment.get("mechanical_duty").is_some())
        {
            bail!("researcher assignments cannot delegate or declare mechanical_duty");
        }
        flatten_assignments_from_value(children, assignments)?;
    }
    Ok(())
}

fn supervisor_plan_metadata_from_value(
    value: &Value,
    max_depth: u8,
) -> Result<SupervisorPlanMetadata> {
    let resolved_routing_policy = value
        .get("resolved_routing_policy")
        .map(
            |receipt| -> Result<crate::selection::routing_policy::FrozenRoutingPolicy> {
                let frozen = serde_json::from_value(receipt.clone())
                    .context("resolved_routing_policy is invalid")?;
                validate_frozen_routing_policy(&frozen)?;
                Ok(frozen)
            },
        )
        .transpose()?;
    let task_routing_assessment = value
        .get("task_routing_assessment")
        .map(|assessment| {
            serde_json::from_value::<TaskRoutingAssessment>(assessment.clone())
                .context("task_routing_assessment is invalid")
        })
        .transpose()?;
    if let Some(assessment) = &task_routing_assessment {
        assessment.validate(
            resolved_routing_policy
                .as_ref()
                .context("task_routing_assessment requires its frozen routing policy")?,
        )?;
    }
    let normal_intake_selection = value
        .get("normal_intake_selection")
        .map(
            |receipt| -> Result<crate::selection::routing_policy::SelectedLaunchRequest> {
                let selection = serde_json::from_value(receipt.clone())
                    .context("normal_intake_selection is invalid")?;
                validate_normal_intake_policy_binding(
                    &selection,
                    resolved_routing_policy.as_ref(),
                )?;
                Ok(selection)
            },
        )
        .transpose()?;
    let normal_intake_decision = value
        .get("normal_intake_decision")
        .map(|receipt| -> Result<crate::selection::SelectionProvenance> {
            let decision = serde_json::from_value(receipt.clone())
                .context("normal_intake_decision is invalid")?;
            validate_normal_intake_decision_binding(
                &decision,
                normal_intake_selection.as_ref(),
                resolved_routing_policy.as_ref(),
            )?;
            let supplied_digest = value
                .get("normal_intake_decision_sha256")
                .and_then(Value::as_str)
                .context("normal_intake_decision requires its SHA256 receipt")?;
            if supplied_digest != normal_intake_decision_sha256(&decision)? {
                bail!("normal_intake_decision SHA256 differs from its typed receipt");
            }
            Ok(decision)
        })
        .transpose()?;
    if normal_intake_decision.is_none() && value.get("normal_intake_decision_sha256").is_some() {
        bail!("normal_intake_decision_sha256 requires its typed decision");
    }
    let objective_profile = value
        .get("objective_profile")
        .map(|profile| {
            profile
                .as_str()
                .context("objective_profile must be a string")
                .map(str::to_string)
        })
        .transpose()?;
    let spec_fragment_ids = optional_string_array(value, "spec_fragment_ids")?;
    let (run_budget, run_budget_max_duration_seconds) = value
        .get("run_budget")
        .map(|budget| -> Result<(SupervisorBudgetConfig, Option<u64>)> {
            let mut budget = budget
                .as_object()
                .context("run_budget must be an object")?
                .clone();
            let max_duration_seconds = budget
                .remove("max_duration_seconds")
                .map(|duration| -> Result<u64> {
                    let duration = serde_json::from_value::<u64>(duration)
                        .context("run_budget.max_duration_seconds must be a positive integer")?;
                    if duration == 0 {
                        bail!("run_budget.max_duration_seconds must be greater than zero");
                    }
                    Ok(duration)
                })
                .transpose()?;
            let config = serde_json::from_value::<SupervisorBudgetConfig>(Value::Object(budget))
                .context("run_budget is invalid")?;
            Ok((config, max_duration_seconds))
        })
        .transpose()?
        .unwrap_or_default();
    let admission = value
        .get("concurrency")
        .map(|concurrency| {
            serde_json::from_value::<SupervisorAdmissionConfig>(concurrency.clone())
                .context("concurrency is invalid")?
                .validate()
        })
        .transpose()?
        .unwrap_or_default();
    let evidence_only_reaudit = value
        .get("evidence_only_reaudit")
        .map(|operation| {
            serde_json::from_value::<EvidenceOnlyReauditPlan>(operation.clone())
                .context("evidence_only_reaudit is invalid")
        })
        .transpose()?;
    let generated_follow_up = value
        .get("generated_follow_up")
        .map(|context| {
            validate_generated_follow_up_document_sections(value)?;
            serde_json::from_value::<GeneratedFollowUpPlanContext>(context.clone())
                .context("generated_follow_up is invalid")
        })
        .transpose()?;
    let execution_target = value
        .get("execution_target")
        .map(|target| {
            serde_json::from_value::<SupervisorExecutionTarget>(target.clone())
                .context("execution_target is invalid")
        })
        .transpose()?;
    let path_proposal = value
        .get("path_proposal")
        .map(|diagnostics| {
            serde_json::from_value::<planning::TaskPathProposalDiagnostics>(diagnostics.clone())
                .context("path_proposal is invalid")
        })
        .transpose()?
        .unwrap_or_default();
    let router = value
        .get("router")
        .map(|config| {
            serde_json::from_value::<SupervisorRouterConfig>(config.clone())
                .context("router is invalid")
        })
        .transpose()?
        .unwrap_or_default();
    let raw_assignments = value
        .get("assignments")
        .and_then(Value::as_array)
        .context("supervisor plan assignments must be an array")?;
    let mut metadata = SupervisorPlanMetadata {
        bounded_code_change: value
            .get("bounded_code_change")
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .context("invalid bounded code change contract")?,
        objective_profile,
        spec_fragment_ids,
        run_budget,
        run_budget_max_duration_seconds,
        admission,
        evidence_only_reaudit,
        generated_follow_up,
        execution_target,
        path_proposal,
        router,
        resolved_routing_policy,
        task_routing_assessment,
        normal_intake_selection,
        normal_intake_decision,
        ..SupervisorPlanMetadata::default()
    };
    bind_live_router_config(metadata.router.clone());
    collect_assignment_plan_metadata(
        raw_assignments,
        None,
        MIN_SUPERVISOR_DEPTH,
        max_depth,
        &mut metadata,
    )?;
    if let Some(schedule_value) = value.get("assignment_schedule") {
        let supplied_schedule =
            serde_json::from_value::<Vec<AssignmentScheduleEntry>>(schedule_value.clone())
                .context("assignment_schedule is invalid")?;
        let supplied_schedule = validate_assignment_schedule(
            supplied_schedule,
            &metadata.assignment_schedule,
            max_depth,
        )?;
        if raw_assignment_tree_has_children(raw_assignments)
            && supplied_schedule != metadata.assignment_schedule
        {
            bail!("assignment_schedule does not match the recursive assignment tree");
        }
        metadata.assignment_schedule = supplied_schedule;
    }
    Ok(metadata)
}

fn validate_frozen_routing_policy(
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
) -> Result<()> {
    frozen.policy.validate()?;
    let digest = crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&frozen.policy)?);
    if frozen.sha256 != digest || frozen.source.trim().is_empty() {
        bail!("frozen routing policy digest or source identity is invalid");
    }
    Ok(())
}

fn validate_normal_intake_policy_binding(
    selection: &crate::selection::routing_policy::SelectedLaunchRequest,
    frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
) -> Result<()> {
    let frozen = frozen.context("normal_intake_selection requires its frozen routing policy")?;
    validate_frozen_routing_policy(frozen)?;
    if selection.policy_digest != frozen.sha256 {
        bail!("normal_intake_selection policy digest differs from its frozen routing policy");
    }
    Ok(())
}

/// Load the same typed metadata emitted by lowering, without granting execution authority.
pub(crate) fn task_routing_assessment_from_plan_document(
    plan: &SupervisorPlan,
    document: &Value,
) -> Result<Option<TaskRoutingAssessment>> {
    let metadata = supervisor_plan_metadata_from_value(document, plan.max_depth)?;
    if metadata.evidence_only_reaudit.is_some() {
        bail!("current normal intake cannot reuse a historical re-audit assessment");
    }
    validate_task_routing_assessment_binding(plan, &metadata)?;
    Ok(metadata.task_routing_assessment)
}

fn validate_task_routing_assessment_binding(
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
) -> Result<()> {
    assignment_shape::validate_assignment_shapes(plan, metadata)?;
    let Some(assessment) = &metadata.task_routing_assessment else {
        return Ok(());
    };
    let frozen = metadata
        .resolved_routing_policy
        .as_ref()
        .context("task_routing_assessment requires its frozen routing policy")?;
    assessment.validate(frozen)?;
    let historical = metadata.evidence_only_reaudit.is_some();
    if !historical {
        assessment.validate_for_task(frozen, &plan.task)?;
        if metadata.generated_follow_up.is_some()
            && *assessment
                != GeneratedFollowUpSupervisorPlan::assess_task_routing_for_plan(plan, frozen)?
        {
            bail!(
                "generated task assessment differs from the exact dependent declaration or scope"
            );
        }
    }
    if let Some(selected) = &metadata.normal_intake_selection {
        let features = &selected.task_features;
        if features.complexity != assessment.features.complexity
            || features.risk != assessment.features.risk
            || features.horizon != assessment.features.horizon
            || features.context_tokens != assessment.features.context_tokens
        {
            bail!("normal intake assessed dimensions differ from the stored assessment");
        }
        if !historical
            && *features
                != super::selection_bridge::routing_features_with_assessment(
                    plan,
                    Some(assessment),
                    Some(frozen),
                )?
        {
            bail!("normal intake features differ from revalidated final plan scopes");
        }
    }
    if let Some(decision) = &metadata.normal_intake_decision {
        let receipt = decision
            .routing_policy
            .as_ref()
            .context("assessed normal intake decision requires its routing receipt")?;
        let role: AgentRole = serde_json::from_value(Value::String(receipt.role.clone()))
            .context("assessed normal intake receipt has an invalid authority role")?;
        let projected = super::selection_bridge::task_profile_with_assessment(
            role,
            Some(assessment),
            Some(&receipt.features),
            Some(frozen),
        )?;
        if decision.normalized_input.task != projected {
            bail!("normal intake task profile differs from its policy assessment projection");
        }
    }
    // Historical task/features remain tied to their original declaration and receipt.
    // Authentication and live launch/account qualification remain downstream duties.
    Ok(())
}

fn normal_intake_decision_sha256(
    decision: &crate::selection::SelectionProvenance,
) -> Result<String> {
    Ok(crate::artifacts::state_auth::sha256_hex(
        &serde_json::to_vec(decision).context("failed to encode typed normal intake decision")?,
    ))
}

fn validate_normal_intake_decision_binding(
    decision: &crate::selection::SelectionProvenance,
    selection: Option<&crate::selection::routing_policy::SelectedLaunchRequest>,
    frozen: Option<&crate::selection::routing_policy::FrozenRoutingPolicy>,
) -> Result<()> {
    let selection =
        selection.context("normal_intake_decision requires its selected launch receipt")?;
    validate_normal_intake_policy_binding(selection, frozen)?;
    if decision.schema_version != 4 || decision.status != crate::selection::DecisionStatus::Selected
    {
        bail!("normal_intake_decision must be a supported selected decision");
    }
    let choice = decision
        .choice
        .as_ref()
        .context("normal_intake_decision has no selected choice")?;
    if choice.candidate.runtime.trim().is_empty()
        || choice.candidate.model.trim().is_empty()
        || &choice.candidate != selection.candidate()
    {
        bail!("normal_intake_decision candidate differs from its selected launch receipt");
    }
    let receipt = decision
        .routing_policy
        .as_ref()
        .context("normal_intake_decision requires its routing policy receipt")?;
    let frozen = frozen.context("normal_intake_decision requires its frozen routing policy")?;
    validate_frozen_routing_policy(&receipt.frozen)?;
    if &receipt.frozen != frozen || receipt.frozen.sha256 != selection.policy_digest {
        bail!("normal_intake_decision routing policy differs from its frozen launch policy");
    }
    if receipt.features != selection.task_features || receipt.role.trim().is_empty() {
        bail!("normal_intake_decision routing receipt constraints differ from its selection");
    }
    // This binds historical evidence, not account or execution authority. Its
    // initial role/features are retained even when a re-audit changes the plan.
    // The combined catalog digest and account-observation digest have different domains.
    Ok(())
}

fn validate_generated_follow_up_document_sections(value: &Value) -> Result<()> {
    for field in [
        "version",
        "task",
        "task_file",
        "max_depth",
        "max_child_assignments",
        "max_child_retries",
        "max_gate_corrections",
        "child_timeout_seconds",
        "semantic_coordination",
        "role_models",
        "model_pricing",
        "review_lenses",
        "review_aggregation_policy",
        "assignments",
        "spec_fragment_ids",
        "assignment_schedule",
        "run_budget",
        "consultant",
    ] {
        if value.get(field).is_none() {
            bail!("generated follow-up supervisor plan requires explicit '{field}' section");
        }
    }
    Ok(())
}

pub(super) fn validate_assignment_schedule(
    mut supplied: Vec<AssignmentScheduleEntry>,
    flattened_assignments: &[AssignmentScheduleEntry],
    max_depth: u8,
) -> Result<Vec<AssignmentScheduleEntry>> {
    if supplied.len() != flattened_assignments.len() {
        bail!("assignment_schedule must cover every flattened assignment exactly once");
    }
    let mut by_id = BTreeMap::<String, (usize, u8)>::new();
    for (index, entry) in supplied.iter_mut().enumerate() {
        entry.assignment_id = normalize_agent_id(&entry.assignment_id)?;
        entry.parent_assignment_id = entry
            .parent_assignment_id
            .take()
            .map(|parent| normalize_agent_id(&parent))
            .transpose()?;
        if entry.flattened_index != index {
            bail!(
                "assignment_schedule entry '{}' has flattened_index {} but expected {}",
                entry.assignment_id,
                entry.flattened_index,
                index
            );
        }
        if entry.assignment_id != flattened_assignments[index].assignment_id {
            bail!(
                "assignment_schedule entry {} names '{}' but flattened assignment is '{}'",
                index,
                entry.assignment_id,
                flattened_assignments[index].assignment_id
            );
        }
        if !(MIN_SUPERVISOR_DEPTH..=max_depth).contains(&entry.depth) {
            bail!(
                "assignment_schedule entry '{}' depth {} is outside configured range {}..={}",
                entry.assignment_id,
                entry.depth,
                MIN_SUPERVISOR_DEPTH,
                max_depth
            );
        }
        match entry.parent_assignment_id.as_deref() {
            None if entry.depth != MIN_SUPERVISOR_DEPTH => {
                bail!(
                    "root assignment_schedule entry '{}' must have depth {}",
                    entry.assignment_id,
                    MIN_SUPERVISOR_DEPTH
                )
            }
            None => {}
            Some(parent) => {
                let Some((parent_index, parent_depth)) = by_id.get(parent).copied() else {
                    bail!(
                        "assignment_schedule entry '{}' references parent '{}' that does not precede it",
                        entry.assignment_id,
                        parent
                    );
                };
                let expected_depth = parent_depth
                    .checked_add(1)
                    .context("assignment schedule depth overflowed")?;
                if entry.depth != expected_depth {
                    bail!(
                        "assignment_schedule entry '{}' depth {} does not follow parent '{}' at index {} depth {}",
                        entry.assignment_id,
                        entry.depth,
                        parent,
                        parent_index,
                        parent_depth
                    );
                }
            }
        }
        if by_id
            .insert(entry.assignment_id.clone(), (index, entry.depth))
            .is_some()
        {
            bail!(
                "assignment_schedule contains duplicate assignment id '{}'",
                entry.assignment_id
            );
        }
    }
    Ok(supplied)
}

fn raw_assignment_tree_has_children(assignments: &[Value]) -> bool {
    assignments.iter().any(|assignment| {
        assignment
            .get("child_assignments")
            .and_then(Value::as_array)
            .is_some_and(|children| {
                !children.is_empty() || raw_assignment_tree_has_children(children)
            })
    })
}

fn collect_assignment_plan_metadata(
    raw_assignments: &[Value],
    parent_assignment_id: Option<&str>,
    depth: u8,
    max_depth: u8,
    metadata: &mut SupervisorPlanMetadata,
) -> Result<()> {
    for raw_assignment in raw_assignments {
        let assignment_id = normalize_agent_id(
            raw_assignment
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        )?;
        if depth > max_depth {
            bail!(
                "assignment '{}' is at depth {} but supervisor max_depth is {}",
                assignment_id,
                depth,
                max_depth
            );
        }
        let flattened_index = metadata.assignment_schedule.len();
        metadata.assignment_schedule.push(AssignmentScheduleEntry {
            assignment_id: assignment_id.clone(),
            parent_assignment_id: parent_assignment_id.map(str::to_string),
            depth,
            flattened_index,
        });
        let fragments = optional_string_array(raw_assignment, "spec_fragment_ids")?;
        metadata
            .spec_fragment_ids_by_assignment
            .insert(assignment_id.clone(), fragments);
        if let Some(workers) = raw_assignment
            .get("worker_assignments")
            .and_then(Value::as_array)
        {
            for worker in workers {
                if worker.get("spec_fragment_ids").is_none() {
                    continue;
                }
                let worker_id = normalize_agent_id(
                    worker.get("id").and_then(Value::as_str).unwrap_or_default(),
                )?;
                if worker_id == assignment_id
                    || metadata
                        .spec_fragment_ids_by_assignment
                        .contains_key(&worker_id)
                {
                    bail!("nested spec fragment identity duplicates a normalized assignment");
                }
                metadata.spec_fragment_ids_by_assignment.insert(
                    worker_id,
                    optional_string_array(worker, "spec_fragment_ids")?,
                );
            }
        }
        let children = raw_assignment
            .get("child_assignments")
            .map(|children| {
                children
                    .as_array()
                    .context("child_assignments must be an array")
            })
            .transpose()?
            .map(Vec::as_slice)
            .unwrap_or_default();
        let child_depth = depth
            .checked_add(1)
            .context("assignment nesting depth overflowed")?;
        collect_assignment_plan_metadata(
            children,
            Some(&assignment_id),
            child_depth,
            max_depth,
            metadata,
        )?;
    }
    Ok(())
}

fn optional_string_array(value: &Value, field: &str) -> Result<Vec<String>> {
    value
        .get(field)
        .map(|value| {
            serde_json::from_value::<Vec<String>>(value.clone())
                .with_context(|| format!("{field} must be an array of strings"))
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

fn consultant_from_plan_value(value: &Value) -> Result<SupervisorConsultantPlan> {
    match value.get("consultant") {
        Some(consultant) => {
            serde_json::from_value(consultant.clone()).context("consultant plan field is invalid")
        }
        None => Ok(SupervisorConsultantPlan::default()),
    }
}

fn assignment_metadata_from_plan_value(
    value: &Value,
    plan: &SupervisorPlan,
) -> Result<AssignmentMetadata> {
    let raw_assignments = match value.get("assignments") {
        Some(assignments) => assignments
            .as_array()
            .context("supervisor plan assignments must be an array")?
            .as_slice(),
        None => &[],
    };
    let mut metadata_by_worker = AssignmentMetadata::new();
    let assignments_by_id = plan
        .assignments
        .iter()
        .map(|assignment| (assignment.id.as_str(), assignment))
        .collect::<BTreeMap<_, _>>();
    for raw_assignment in raw_assignments {
        collect_assignment_metadata(raw_assignment, &assignments_by_id, &mut metadata_by_worker)?;
    }
    Ok(metadata_by_worker)
}

fn collect_assignment_metadata(
    raw_assignment: &Value,
    assignments_by_id: &BTreeMap<&str, &OrchestratorAssignment>,
    metadata_by_worker: &mut AssignmentMetadata,
) -> Result<()> {
    let raw_id = raw_assignment
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    let assignment = assignments_by_id.get(raw_id).copied();
    if let Some(assignment) = assignment {
        assignment_executor::parse_assignment_executor(
            raw_assignment,
            &assignment.id,
            None,
            metadata_by_worker,
        )?;
        if let Some(raw_checks) = raw_assignment.get("authored_independent_checks") {
            let checks = serde_json::from_value(raw_checks.clone())
                .context("invalid authored_independent_checks")?;
            metadata_by_worker
                .authored_independent_checks
                .insert(assignment.id.clone(), checks);
        }
        if let Some(raw_inputs) = raw_assignment.get("source_inputs") {
            use crate::external_agent::researcher_inputs::{
                validate_declarations, ResearcherSourceInput,
            };
            if assignment.role != AgentRole::Researcher {
                bail!(
                    "source_inputs are only supported on operator-authored Researcher assignments"
                );
            }
            let inputs: Vec<ResearcherSourceInput> = serde_json::from_value(raw_inputs.clone())
                .context("invalid Researcher source_inputs")?;
            validate_declarations(&inputs)?;
            metadata_by_worker
                .source_inputs
                .insert(assignment.id.clone(), inputs);
        }
        if let Some(effort) = raw_assignment.get("reasoning_effort") {
            let effort =
                serde_json::from_value::<ReasoningEffort>(effort.clone()).with_context(|| {
                    format!("assignment '{}' reasoning_effort is invalid", assignment.id)
                })?;
            metadata_by_worker.insert_reasoning_effort(assignment.id.clone(), effort);
        }
        if assignment.role == AgentRole::Worker {
            if let Some(raw_duty) = raw_assignment.get("mechanical_duty") {
                let duty = serde_json::from_value::<MechanicalTerminalDuty>(raw_duty.clone())
                    .with_context(|| {
                        format!("assignment '{}' mechanical_duty is invalid", assignment.id)
                    })?;
                metadata_by_worker.insert_direct_mechanical_duty(assignment.id.clone(), duty);
            }
        }
        let workers_by_id = assignment
            .worker_assignments
            .iter()
            .map(|worker| (worker.id.as_str(), worker))
            .collect::<BTreeMap<_, _>>();
        let raw_workers = raw_assignment
            .get("worker_assignments")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for raw_worker in raw_workers {
            if raw_worker.get("authored_independent_checks").is_some() {
                bail!("authored_independent_checks must be declared on the parent assignment");
            }
            if raw_worker.get("source_inputs").is_some() {
                bail!("source_inputs cannot be delegated to nested Workers");
            }
            let raw_worker_id = raw_worker
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            let Some(worker) = workers_by_id.get(raw_worker_id).copied() else {
                continue;
            };
            assignment_executor::parse_assignment_executor(
                raw_worker,
                &assignment.id,
                Some(&worker.id),
                metadata_by_worker,
            )?;
            let mut metadata: WorkerAssignmentMetadata = serde_json::from_value(raw_worker.clone())
                .with_context(|| {
                    format!(
                        "worker assignment '{}' kind/target_path is invalid",
                        worker.id
                    )
                })?;
            metadata.target_path = match (metadata.kind, metadata.target_path.take()) {
                (AssignmentKind::Ordinary, None) => None,
                (AssignmentKind::Ordinary, Some(_)) => {
                    bail!(
                        "ordinary worker assignment '{}' must not declare target_path",
                        worker.id
                    )
                }
                (AssignmentKind::MegafileDecomposition, None) => {
                    bail!(
                        "megafile decomposition worker assignment '{}' must declare target_path",
                        worker.id
                    )
                }
                (AssignmentKind::MegafileDecomposition, Some(path)) => {
                    let normalized = normalize_repo_relative_path(&path).with_context(|| {
                        format!(
                            "megafile decomposition worker assignment '{}' has invalid target_path '{}'",
                            worker.id,
                            path.display()
                        )
                    })?;
                    if normalized.as_os_str().is_empty() {
                        bail!(
                            "megafile decomposition worker assignment '{}' target_path must name a repository file",
                            worker.id
                        );
                    }
                    if !worker
                        .assigned_paths
                        .iter()
                        .any(|assigned| path_is_covered_by_claim(&normalized, assigned))
                    {
                        bail!(
                            "megafile decomposition worker assignment '{}' target_path '{}' is outside assigned_paths",
                            worker.id,
                            normalized.display()
                        );
                    }
                    Some(normalized)
                }
            };
            metadata_by_worker.insert((assignment.id.clone(), worker.id.clone()), metadata);
        }
    }
    for child in raw_assignment
        .get("child_assignments")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        collect_assignment_metadata(child, assignments_by_id, metadata_by_worker)?;
    }
    Ok(())
}

/// Historical canonical plan document used for checkpoint and cascade bindings.
pub(super) fn supervisor_plan_value(
    plan: &SupervisorPlan,
    consultant: &SupervisorConsultantPlan,
    assignment_metadata: &AssignmentMetadata,
    plan_metadata: &SupervisorPlanMetadata,
) -> Result<Value> {
    supervisor_plan_value_with_depth_evidence(
        plan,
        consultant,
        assignment_metadata,
        plan_metadata,
        false,
    )
}

/// Project decision evidence for reports while keeping canonical plan bytes
/// compatible with the historical checkpoint and cascade bindings.
pub(super) fn supervisor_plan_report_value(
    plan: &SupervisorPlan,
    consultant: &SupervisorConsultantPlan,
    assignment_metadata: &AssignmentMetadata,
    plan_metadata: &SupervisorPlanMetadata,
) -> Result<Value> {
    supervisor_plan_value_with_depth_evidence(
        plan,
        consultant,
        assignment_metadata,
        plan_metadata,
        true,
    )
}

fn supervisor_plan_value_with_depth_evidence(
    plan: &SupervisorPlan,
    consultant: &SupervisorConsultantPlan,
    assignment_metadata: &AssignmentMetadata,
    plan_metadata: &SupervisorPlanMetadata,
    render_applied_depth_evidence: bool,
) -> Result<Value> {
    validate_task_routing_assessment_binding(plan, plan_metadata)?;
    validate_authored_check_metadata(plan, assignment_metadata)?;
    let mut value =
        serde_json::to_value(plan).context("failed to serialize normalized supervisor plan")?;
    operator_pricing::write_plan_value(&mut value, plan, plan_metadata)?;
    let assignments = value
        .get_mut("assignments")
        .and_then(Value::as_array_mut)
        .context("normalized supervisor plan assignments did not serialize to an array")?;
    for (assignment_value, assignment) in assignments.iter_mut().zip(&plan.assignments) {
        assignment_executor::serialize_assignment_executor(
            assignment_value,
            &assignment.id,
            None,
            assignment_metadata,
        )?;
        if let Some(checks) = assignment_metadata
            .authored_independent_checks
            .get(&assignment.id)
        {
            assignment_value
                .as_object_mut()
                .context("normalized assignment is not an object")?
                .insert(
                    "authored_independent_checks".into(),
                    serde_json::to_value(checks)?,
                );
        }
        if let Some(inputs) = assignment_metadata.source_inputs.get(&assignment.id) {
            assignment_value
                .as_object_mut()
                .context("normalized assignment is not an object")?
                .insert("source_inputs".to_string(), serde_json::to_value(inputs)?);
        }
        if let Some(effort) = assignment_metadata.reasoning_effort(&assignment.id) {
            assignment_value
                .as_object_mut()
                .context("normalized assignment did not serialize to an object")?
                .insert(
                    "reasoning_effort".to_string(),
                    serde_json::to_value(effort)
                        .context("failed to serialize assignment reasoning effort")?,
                );
        }
        if let Some(duty) = assignment_metadata.direct_mechanical_duty(&assignment.id) {
            assignment_value
                .as_object_mut()
                .context("normalized assignment did not serialize to an object")?
                .insert(
                    "mechanical_duty".to_string(),
                    serde_json::to_value(duty)
                        .context("failed to serialize assignment mechanical duty")?,
                );
        }
        let workers = assignment_value
            .get_mut("worker_assignments")
            .and_then(Value::as_array_mut)
            .context("normalized worker_assignments did not serialize to an array")?;
        for (worker_value, worker) in workers.iter_mut().zip(&assignment.worker_assignments) {
            assignment_executor::serialize_assignment_executor(
                worker_value,
                &assignment.id,
                Some(&worker.id),
                assignment_metadata,
            )?;
            if let Some(fragments) = plan_metadata
                .spec_fragment_ids_by_assignment
                .get(&worker.id)
                .filter(|fragments| !fragments.is_empty())
            {
                worker_value
                    .as_object_mut()
                    .context("normalized Worker did not serialize to an object")?
                    .insert("spec_fragment_ids".into(), serde_json::to_value(fragments)?);
            }
            let metadata = assignment_metadata
                .get(&(assignment.id.clone(), worker.id.clone()))
                .cloned()
                .unwrap_or_default();
            let metadata_value = serde_json::to_value(metadata)
                .context("failed to serialize worker assignment metadata")?;
            let worker_object = worker_value
                .as_object_mut()
                .context("normalized worker assignment did not serialize to an object")?;
            let metadata_object = metadata_value
                .as_object()
                .context("worker assignment metadata did not serialize to an object")?;
            worker_object.extend(metadata_object.clone());
        }
        if let Some(fragments) = plan_metadata
            .spec_fragment_ids_by_assignment
            .get(&assignment.id)
            .filter(|fragments| !fragments.is_empty())
        {
            assignment_value
                .as_object_mut()
                .context("normalized assignment did not serialize to an object")?
                .insert(
                    "spec_fragment_ids".to_string(),
                    serde_json::to_value(fragments)
                        .context("failed to serialize assignment spec fragments")?,
                );
        }
    }
    let object = value
        .as_object_mut()
        .context("normalized supervisor plan did not serialize to an object")?;
    if let Some(contract) = &plan_metadata.bounded_code_change {
        object.insert(
            "bounded_code_change".into(),
            serde_json::to_value(contract)?,
        );
    }
    if let Some(objective_profile) = &plan_metadata.objective_profile {
        object.insert(
            "objective_profile".to_string(),
            Value::String(objective_profile.clone()),
        );
    }
    if let Some(frozen) = &plan_metadata.resolved_routing_policy {
        validate_frozen_routing_policy(frozen)?;
        object.insert(
            "resolved_routing_policy".to_string(),
            serde_json::to_value(frozen).context("failed to serialize frozen routing policy")?,
        );
    }
    if let Some(assessment) = &plan_metadata.task_routing_assessment {
        object.insert(
            "task_routing_assessment".to_string(),
            serde_json::to_value(assessment)
                .context("failed to serialize task routing assessment")?,
        );
    }
    if let Some(selection) = &plan_metadata.normal_intake_selection {
        validate_normal_intake_policy_binding(
            selection,
            plan_metadata.resolved_routing_policy.as_ref(),
        )?;
        object.insert(
            "normal_intake_selection".to_string(),
            serde_json::to_value(selection)
                .context("failed to serialize normal intake selection")?,
        );
    }
    if let Some(decision) = &plan_metadata.normal_intake_decision {
        validate_normal_intake_decision_binding(
            decision,
            plan_metadata.normal_intake_selection.as_ref(),
            plan_metadata.resolved_routing_policy.as_ref(),
        )?;
        object.insert(
            "normal_intake_decision".to_string(),
            serde_json::to_value(decision)
                .context("failed to serialize typed normal intake decision")?,
        );
        object.insert(
            "normal_intake_decision_sha256".to_string(),
            Value::String(normal_intake_decision_sha256(decision)?),
        );
    }
    if !plan_metadata.spec_fragment_ids.is_empty() || plan_metadata.generated_follow_up.is_some() {
        object.insert(
            "spec_fragment_ids".to_string(),
            serde_json::to_value(&plan_metadata.spec_fragment_ids)
                .context("failed to serialize plan spec fragments")?,
        );
    }
    object.insert(
        "assignment_schedule".to_string(),
        serde_json::to_value(&plan_metadata.assignment_schedule)
            .context("failed to serialize assignment schedule")?,
    );
    let topology = coordination_topology_from_plan(plan, &plan_metadata.assignment_schedule);
    let (applied_record, legacy_worker_bound) = if render_applied_depth_evidence {
        (plan_metadata.applied_depth_decision.clone(), None)
    } else {
        // Preserve the historical record verbatim in the canonical document,
        // including its mode label when the frozen policy supplies a bound.
        (
            None,
            plan_metadata
                .resolved_routing_policy
                .as_ref()
                .and_then(|frozen| frozen.policy.tree.max_workers_per_coordinator),
        )
    };
    let depth_decision = match applied_record {
        Some(record) => super::depth_record::PlanDepthDecision {
            mode: "applied".to_string(),
            input_source: "goal_spec_workstream_capacity_prior".to_string(),
            tokens_per_work_unit: record.model.worker_capacity_tokens,
            plan_coordination_depth: topology.derived_coordination_depth,
            record,
        },
        None => super::depth_record::plan_depth_decision(
            plan,
            &plan_metadata.assignment_schedule,
            legacy_worker_bound,
        )?,
    };
    object.insert(
        "coordination_topology".to_string(),
        serde_json::to_value(topology).context("failed to serialize coordination topology")?,
    );
    object.insert(
        "depth_decision".to_string(),
        serde_json::to_value(depth_decision).context("failed to serialize depth decision")?,
    );
    if render_applied_depth_evidence {
        if let Some(fanout) = &plan_metadata.applied_fanout_decision {
            object.insert(
                "fanout_decision".to_string(),
                fanout.report_value(plan, &plan_metadata.assignment_schedule)?,
            );
        }
    }
    if !plan_metadata.coverage_gaps.is_empty() {
        object.insert(
            "coverage_gaps".to_string(),
            serde_json::to_value(&plan_metadata.coverage_gaps)
                .context("failed to serialize plan coverage gaps")?,
        );
    }
    if !plan_metadata.run_budget.is_unconfigured()
        || plan_metadata.run_budget_max_duration_seconds.is_some()
    {
        object.insert(
            "run_budget".to_string(),
            supervisor_run_budget_value(
                &plan_metadata.run_budget,
                plan_metadata.run_budget_max_duration_seconds,
            )?,
        );
    }
    if !plan_metadata.admission.is_unconfigured() {
        object.insert(
            "concurrency".to_string(),
            serde_json::to_value(plan_metadata.admission)
                .context("failed to serialize concurrency plan field")?,
        );
    }
    if let Some(execution_target) = &plan_metadata.execution_target {
        object.insert(
            "execution_target".to_string(),
            serde_json::to_value(execution_target)
                .context("failed to serialize execution_target plan field")?,
        );
    }
    if !plan_metadata.path_proposal.is_empty() {
        object.insert(
            "path_proposal".to_string(),
            serde_json::to_value(&plan_metadata.path_proposal)
                .context("failed to serialize path_proposal plan field")?,
        );
    }
    if !plan_metadata.router.is_default() {
        object.insert(
            "router".to_string(),
            serde_json::to_value(&plan_metadata.router)
                .context("failed to serialize router plan field")?,
        );
    }
    if let Some(operation) = &plan_metadata.evidence_only_reaudit {
        object.insert(
            "evidence_only_reaudit".to_string(),
            serde_json::to_value(operation)
                .context("failed to serialize evidence_only_reaudit plan field")?,
        );
    }
    if let Some(context) = &plan_metadata.generated_follow_up {
        object.insert("task_file".to_string(), Value::Null);
        object
            .entry("role_models".to_string())
            .or_insert_with(|| json!({}));
        object
            .entry("model_pricing".to_string())
            .or_insert_with(|| json!({}));
        object.insert(
            "generated_follow_up".to_string(),
            serde_json::to_value(context)
                .context("failed to serialize generated_follow_up plan field")?,
        );
        object.insert(
            "run_budget".to_string(),
            supervisor_run_budget_value(
                &plan_metadata.run_budget,
                plan_metadata.run_budget_max_duration_seconds,
            )?,
        );
    }
    if !consultant.is_default() || plan_metadata.generated_follow_up.is_some() {
        object.insert(
            "consultant".to_string(),
            serde_json::to_value(consultant)
                .context("failed to serialize consultant plan field")?,
        );
    }
    Ok(value)
}

fn supervisor_run_budget_value(
    run_budget: &SupervisorBudgetConfig,
    max_duration_seconds: Option<u64>,
) -> Result<Value> {
    let mut value =
        serde_json::to_value(run_budget).context("failed to serialize run_budget plan field")?;
    if let Some(max_duration_seconds) = max_duration_seconds {
        value
            .as_object_mut()
            .context("serialized run_budget must be an object")?
            .insert(
                "max_duration_seconds".to_string(),
                Value::from(max_duration_seconds),
            );
    }
    Ok(value)
}

pub fn run_supervisor_plan_file(options: SupervisorRunOptions) -> Result<SupervisorFinalReport> {
    run_supervisor_plan_file_with_concurrency_policy(
        options,
        SupervisorConcurrencyPolicy::default(),
    )
}

/// Fixed nonpublishable experiment entrypoint. Only the parent supplies local
/// validation authority; ordinary plan JSON cannot enable this capability.
pub(crate) fn run_held_out_fake_experiment(
    options: SupervisorRunOptions,
    authority: held_out::ParentValidationAuthority,
) -> Result<SupervisorFinalReport> {
    if options.runtime != SupervisorRuntime::Fake {
        bail!("the held-out experiment entrypoint supports only nonpublishable Fake generation");
    }
    let repo = discover_repo_root(&options.repo)?;
    let mut loaded = load_supervisor_plan_file_with_consultant(&options.plan_file, Some(&repo))?;
    validate_execution_target_pre_dispatch(&loaded, false)?;
    if loaded.plan_metadata.execution_target.is_some()
        || loaded.plan.assignments.len() != 1
        || loaded.plan.assignments[0].id != authority.binding.assignment_id
        || options.run_id.as_str() != authority.binding.supervisor_run_id
    {
        bail!("experiment validation authority does not match the isolated assignment");
    }
    loaded.assignment_metadata.parent_validation = Some(authority);
    validate_run_budget_pre_dispatch(&loaded, &options, false)?;
    let runtime_model_catalog =
        admit_production_supervisor_catalog_preflight_grant(&options, &repo)
            .and_then(|grant| RuntimeModelCatalog::for_supervisor(&options, &repo, grant));
    let no_external_runner = |_command: &ExternalAgentCommand,
                              _cancellation: &ProcessCancellation,
                              _review: Option<ExternalPreActionReviewRuntime<'_>>|
     -> ExternalAgentRun {
        panic!("held-out Fake experiment cannot launch a provider")
    };
    run_supervisor_plan_with_runner_and_creation(
        loaded,
        options,
        1,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        SupervisorWorktreeCreation::NonpublishableSimulation,
        runtime_model_catalog,
        &no_external_runner,
    )
}

/// Frozen operator-owned caller plan for held-out real-provider experiments.
/// Assignment identity, metadata, and paths come from this document, never from
/// synthetic Fake generation.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FrozenHeldOutProductionCallerPlan {
    loaded: LoadedSupervisorPlan,
    pub(crate) caller_plan_bytes: Vec<u8>,
    pub(crate) caller_plan_sha256: String,
    pub assignment_id: String,
    pub assigned_paths: Vec<PathBuf>,
}

/// Read and freeze a caller plan once through the bounded/confined supervisor
/// loader. Generated follow-ups, execution targets, and extra assignments are
/// refused before any experiment artifact reservation.
#[cfg(test)]
pub(crate) fn freeze_held_out_production_caller_plan(
    plan_file: &Path,
) -> Result<FrozenHeldOutProductionCallerPlan> {
    freeze_held_out_production_caller_plan_in_repo(plan_file, None)
}

pub(crate) fn freeze_held_out_production_caller_plan_in_repo(
    plan_file: &Path,
    repo: Option<&Path>,
) -> Result<FrozenHeldOutProductionCallerPlan> {
    #[cfg(unix)]
    let caller_plan_bytes =
        BoundedRegularReader::read_tree_no_follow(plan_file, MAX_SUPERVISOR_INPUT_BYTES)
            .with_context(|| {
                format!(
                    "failed to read held-out production caller plan {}",
                    plan_file.display()
                )
            })?;
    #[cfg(not(unix))]
    let caller_plan_bytes = BoundedRegularReader::read(plan_file, MAX_SUPERVISOR_INPUT_BYTES)
        .with_context(|| {
            format!(
                "failed to read held-out production caller plan {}",
                plan_file.display()
            )
        })?;
    let contents = String::from_utf8(caller_plan_bytes.clone()).with_context(|| {
        format!(
            "held-out production caller plan is not UTF-8: {}",
            plan_file.display()
        )
    })?;
    let loaded =
        parse_supervisor_plan_with_consultant_in_repo(&contents, repo).with_context(|| {
            format!(
                "failed to parse held-out production caller plan {}",
                plan_file.display()
            )
        })?;
    refuse_held_out_production_caller_plan(&loaded)?;
    let assignment = &loaded.plan.assignments[0];
    let caller_plan_sha256 = crate::artifacts::state_auth::sha256_hex(&caller_plan_bytes);
    Ok(FrozenHeldOutProductionCallerPlan {
        caller_plan_bytes,
        caller_plan_sha256,
        assignment_id: assignment.id.clone(),
        assigned_paths: assignment.assigned_paths.clone(),
        loaded,
    })
}

/// Overlay only profile `role_models` onto the frozen full document, round-trip
/// through the ordinary loader, and refuse silent authority drift.
#[cfg(test)]
pub(crate) fn materialize_held_out_profile_effective_caller_plan(
    frozen: &FrozenHeldOutProductionCallerPlan,
    role_models: &BTreeMap<AgentRole, RoleModelSelection>,
) -> Result<Vec<u8>> {
    materialize_held_out_profile_effective_caller_plan_in_repo(frozen, role_models, None)
}

#[cfg(test)]
pub(crate) fn materialize_held_out_profile_effective_caller_plan_in_repo(
    frozen: &FrozenHeldOutProductionCallerPlan,
    role_models: &BTreeMap<AgentRole, RoleModelSelection>,
    repo: Option<&Path>,
) -> Result<Vec<u8>> {
    materialize_held_out_profile_runtime_caller_plan_in_repo(frozen, role_models, None, repo)
}

/// The only runtime intervention is a single direct, non-delegating Worker.
pub(crate) fn materialize_held_out_profile_runtime_caller_plan_in_repo(
    frozen: &FrozenHeldOutProductionCallerPlan,
    role_models: &BTreeMap<AgentRole, RoleModelSelection>,
    worker_runtime: Option<SupervisorRuntime>,
    repo: Option<&Path>,
) -> Result<Vec<u8>> {
    let mut loaded = frozen.loaded.clone();
    if let Some(runtime) = worker_runtime {
        if !matches!(runtime, SupervisorRuntime::Codex | SupervisorRuntime::Grok) {
            bail!("held-out worker_runtime supports only codex or grok");
        }
        let assignment = &mut loaded.plan.assignments[0];
        if assignment.role != AgentRole::Worker
            || assignment.phase != AssignmentPhase::Execution
            || !assignment.worker_assignments.is_empty()
            || assignment.category_is_operator_override()
        {
            bail!("worker_runtime requires one direct non-delegating execution Worker");
        }
        assignment.runtime = Some(runtime);
    }
    loaded.plan.role_models = role_models.clone();
    for (role, selection) in &loaded.plan.role_models {
        selection.validate_model_fallback().with_context(|| {
            format!("profile role_models.{} fallback is invalid", role.as_str())
        })?;
    }
    let (plan, plan_metadata) =
        validate_supervisor_plan_in_repo(loaded.plan, loaded.plan_metadata, repo)?;
    loaded.plan = plan;
    loaded.plan_metadata = plan_metadata;
    bind_assignment_role_categories(&mut loaded.plan);
    let value = supervisor_plan_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )?;
    let effective_bytes = serde_json::to_vec_pretty(&value)
        .context("failed to serialize effective held-out caller plan")?;
    let effective_text = String::from_utf8(effective_bytes.clone())
        .context("effective held-out caller plan is not UTF-8")?;
    let effective_loaded = parse_supervisor_plan_with_consultant_in_repo(&effective_text, repo)
        .context("effective held-out caller plan failed full-document validation")?;
    if effective_loaded.plan != loaded.plan
        || effective_loaded.consultant != loaded.consultant
        || effective_loaded.plan_metadata != loaded.plan_metadata
        || effective_loaded.assignment_metadata != loaded.assignment_metadata
    {
        bail!("effective held-out caller plan materialization changed plan authority");
    }
    Ok(effective_bytes)
}

pub(crate) fn refuse_held_out_production_runtime_executable_binding(
    runtime: SupervisorRuntime,
    requested_executable: &Path,
    options: &SupervisorRunOptions,
) -> Result<()> {
    assignment_execution::refuse_runtime_executable_binding_mismatch(
        runtime,
        requested_executable,
        options,
    )
}

/// One frozen executable binding. Stored as a Vec because [`SupervisorRuntime`]
/// lacks `Ord`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FrozenHeldOutRuntimeBinding {
    pub runtime: SupervisorRuntime,
    pub executable: PathBuf,
}

/// Explicit held-out launch allowlist. Primary is first; additional entries are
/// allowlist-only and never rewrite parent runtime selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FrozenHeldOutRuntimeAllowlist {
    bindings: Vec<FrozenHeldOutRuntimeBinding>,
}

impl FrozenHeldOutRuntimeAllowlist {
    pub(crate) fn from_frozen_bindings(
        bindings: Vec<(SupervisorRuntime, PathBuf)>,
    ) -> Result<Self> {
        if bindings.is_empty() {
            bail!("held-out production run requires a frozen runtime executable binding");
        }
        Ok(Self {
            bindings: bindings
                .into_iter()
                .map(|(runtime, executable)| FrozenHeldOutRuntimeBinding {
                    runtime,
                    executable,
                })
                .collect(),
        })
    }

    pub(crate) fn primary_runtime(&self) -> SupervisorRuntime {
        self.bindings[0].runtime
    }

    pub(crate) fn executable_for(&self, runtime: SupervisorRuntime) -> Option<&Path> {
        self.bindings
            .iter()
            .find(|binding| binding.runtime == runtime)
            .map(|binding| binding.executable.as_path())
    }

    pub(crate) fn bindings(&self) -> &[FrozenHeldOutRuntimeBinding] {
        &self.bindings
    }

    pub(crate) fn artifact_value(&self) -> Value {
        json!({
            "primary": {
                "runtime": self.bindings[0].runtime,
                "executable": self.bindings[0].executable,
            },
            "additional": self.bindings[1..].iter().map(|binding| json!({
                "runtime": binding.runtime,
                "executable": binding.executable,
            })).collect::<Vec<_>>(),
        })
    }
}

/// Canonicalize and verify every declared runtime executable against current
/// operator program selection. Does not mutate `MARS_*_BIN` or process
/// environment.
pub(crate) fn freeze_held_out_runtime_allowlist(
    primary_runtime: SupervisorRuntime,
    primary_executable: &Path,
    additional: &[(SupervisorRuntime, PathBuf)],
    options: &SupervisorRunOptions,
) -> Result<FrozenHeldOutRuntimeAllowlist> {
    refuse_held_out_additional_runtime_bindings(primary_runtime, additional)?;
    refuse_held_out_production_runtime_executable_binding(
        primary_runtime,
        primary_executable,
        options,
    )?;
    let mut bindings = vec![(
        primary_runtime,
        assignment_execution::canonicalize_explicit_runtime_executable(primary_executable)?,
    )];
    for (runtime, executable) in additional {
        refuse_held_out_production_runtime_executable_binding(*runtime, executable, options)?;
        bindings.push((
            *runtime,
            assignment_execution::canonicalize_explicit_runtime_executable(executable)?,
        ));
    }
    FrozenHeldOutRuntimeAllowlist::from_frozen_bindings(bindings)
}

/// Freeze an ordinary supervise run's explicit executable allowlist without
/// consulting the ambient runtime configuration. The caller must archive this
/// value before dispatch and use it for every selected launch in the run.
pub(crate) fn freeze_supervise_runtime_allowlist(
    primary_runtime: SupervisorRuntime,
    primary_executable: &Path,
    additional: &[(SupervisorRuntime, PathBuf)],
) -> Result<FrozenHeldOutRuntimeAllowlist> {
    if primary_runtime == SupervisorRuntime::Fake {
        bail!("explicit supervise runtime bindings refuse Fake as the primary runtime");
    }
    refuse_held_out_additional_runtime_bindings(primary_runtime, additional)?;
    super::runtime_executables::validate_executable(primary_executable)?;
    for (_, executable) in additional {
        super::runtime_executables::validate_executable(executable)?;
    }
    let mut bindings = vec![(
        primary_runtime,
        assignment_execution::canonicalize_explicit_runtime_executable(primary_executable)?,
    )];
    for (runtime, executable) in additional {
        bindings.push((
            *runtime,
            assignment_execution::canonicalize_explicit_runtime_executable(executable)?,
        ));
    }
    FrozenHeldOutRuntimeAllowlist::from_frozen_bindings(bindings)
}

pub(crate) fn refuse_held_out_additional_runtime_bindings(
    primary_runtime: SupervisorRuntime,
    additional: &[(SupervisorRuntime, PathBuf)],
) -> Result<()> {
    let mut seen = Vec::new();
    for (runtime, executable) in additional {
        if *runtime == SupervisorRuntime::Fake {
            bail!("held-out additional runtime binding refuses Fake runtime");
        }
        if executable.as_os_str().is_empty() {
            bail!("held-out additional runtime executable must not be empty");
        }
        if !executable.is_absolute() {
            bail!(
                "held-out additional runtime executable must be an absolute path; ambient PATH and relative resolution are refused (requested {})",
                executable.display()
            );
        }
        if *runtime == primary_runtime {
            bail!(
                "held-out additional runtime binding duplicates the primary runtime '{}'",
                runtime.as_str()
            );
        }
        if seen.contains(runtime) {
            bail!(
                "held-out additional runtime binding for '{}' is duplicated",
                runtime.as_str()
            );
        }
        seen.push(*runtime);
    }
    Ok(())
}

fn refuse_held_out_production_caller_plan(loaded: &LoadedSupervisorPlan) -> Result<()> {
    validate_execution_target_pre_dispatch(loaded, false)?;
    if loaded.plan_metadata.generated_follow_up.is_some() {
        bail!("held-out production caller plan must not declare generated_follow_up");
    }
    if loaded.plan_metadata.execution_target.is_some() {
        bail!("held-out production caller plan must not declare execution_target");
    }
    if loaded.plan_metadata.evidence_only_reaudit.is_some() {
        bail!("held-out production caller plan must not declare evidence_only_reaudit");
    }
    if loaded.plan.assignments.len() != 1 {
        bail!("held-out production caller plan must contain exactly one assignment");
    }
    Ok(())
}

/// Parent-captured launch and native-runtime observations from the production
/// external runner. Evidence is taken from live `ExternalAgentRun` fields, not
/// from report success, child JSON, or a requested execution enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldOutProductionLaunchObservation {
    pub target_launch_attempted: bool,
    pub native_runtime_result_captured: bool,
}

#[derive(Debug)]
pub(crate) struct HeldOutProductionExperimentOutcome {
    pub report: Result<SupervisorFinalReport>,
    pub launch: HeldOutProductionLaunchObservation,
}

pub(crate) fn validate_held_out_launch_binding(
    command: &ExternalAgentCommand,
    runtime: SupervisorRuntime,
    executable: &Path,
) -> Result<()> {
    if command.invocation.adapter_id() != Some(crate::runtime_adapter::AdapterId::from(runtime))
        || command.invocation.is_adapter_subprocess() != runtime.is_adapter_subprocess()
        || command.runtime_adapter.is_some() != runtime.is_adapter_subprocess()
    {
        bail!("held-out production run refused runtime substitution");
    }
    let actual = assignment_execution::canonicalize_explicit_runtime_executable(&command.program)?;
    if actual != executable {
        bail!("held-out production run refused executable substitution");
    }
    Ok(())
}

fn held_out_invocation_runtime(command: &ExternalAgentCommand) -> Result<SupervisorRuntime> {
    command
        .invocation
        .adapter_id()
        .and_then(crate::runtime_adapter::AdapterId::to_runtime_id)
        .filter(|runtime| *runtime != SupervisorRuntime::Fake)
        .ok_or_else(|| anyhow!("held-out production run refused unknown runtime"))
}

/// Require a declared frozen binding for the command's actual invocation
/// runtime, then apply the existing launch-binding checks against that exact
/// runtime and frozen executable. Never rereads process environment.
pub(crate) fn validate_held_out_declared_launch(
    command: &ExternalAgentCommand,
    allowlist: &FrozenHeldOutRuntimeAllowlist,
) -> Result<()> {
    let runtime = held_out_invocation_runtime(command)?;
    let Some(executable) = allowlist.executable_for(runtime) else {
        bail!(
            "held-out production run refused undeclared runtime '{}'",
            runtime.as_str()
        );
    };
    validate_held_out_launch_binding(command, runtime, executable)
}

pub(crate) fn held_out_native_runtime_result_captured(run: &ExternalAgentRun) -> bool {
    run.publishable
        && run.exit_code == Some(0)
        && !run.timed_out
        && run.error.is_none()
        && run.stdout.target_launch_attempted
        && run
            .process_tree
            .is_some_and(ProcessTreeEvidence::is_verified_empty)
        && run
            .side_effects
            .is_some_and(SideEffectConfinementEvidence::is_verified)
        && run
            .output_last_message()
            .is_some_and(|message| !message.is_empty())
}

/// Production held-out experiment entrypoint. Uses the ordinary Verified
/// supervisor, Bound worktree creation, production catalog/account admission,
/// and `run_external_agent_cancellable_reviewed`. Never reuses
/// NonpublishableSimulation or the Fake panic runner.
pub(crate) fn run_held_out_production_experiment(
    options: SupervisorRunOptions,
    authority: held_out::ParentValidationAuthority,
    runtime_allowlist: FrozenHeldOutRuntimeAllowlist,
) -> Result<HeldOutProductionExperimentOutcome> {
    run_held_out_production_experiment_with_runner(
        options,
        authority,
        runtime_allowlist,
        &run_external_agent_cancellable_reviewed,
    )
}

/// Narrow test injection following `run_fake_supervisor_plan_file_for_test`.
/// Injected runs are never production-eligible; launch evidence still comes
/// only from live `target_launch_attempted`.
#[cfg(test)]
#[allow(dead_code)]
pub(super) fn run_held_out_production_experiment_with_injected_runner(
    options: SupervisorRunOptions,
    authority: held_out::ParentValidationAuthority,
    runtime_allowlist: FrozenHeldOutRuntimeAllowlist,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<HeldOutProductionExperimentOutcome> {
    run_held_out_production_experiment_with_runner(
        options,
        authority,
        runtime_allowlist,
        external_runner,
    )
}

fn run_held_out_production_experiment_with_runner(
    options: SupervisorRunOptions,
    authority: held_out::ParentValidationAuthority,
    runtime_allowlist: FrozenHeldOutRuntimeAllowlist,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<HeldOutProductionExperimentOutcome> {
    if options.runtime == SupervisorRuntime::Fake {
        bail!("the held-out production experiment entrypoint requires a non-Fake runtime");
    }
    if options.codex_bin.as_os_str().is_empty() {
        bail!(
            "the held-out production experiment entrypoint requires an explicit runtime executable"
        );
    }
    if options.machine_global_retention.is_none() {
        bail!("the held-out production experiment entrypoint requires a caller-supplied machine-global retention binding");
    }
    if runtime_allowlist.primary_runtime() != options.runtime {
        bail!("held-out production frozen runtime allowlist must start with the parent runtime");
    }
    let repo = discover_repo_root(&options.repo)?;
    let mut loaded = load_supervisor_plan_file_with_consultant(&options.plan_file, Some(&repo))?;
    refuse_held_out_production_caller_plan(&loaded)?;
    if loaded.plan.assignments[0].id != authority.binding.assignment_id
        || options.run_id.as_str() != authority.binding.supervisor_run_id
    {
        bail!("experiment validation authority does not match the isolated assignment");
    }
    loaded.assignment_metadata.parent_validation = Some(authority);
    validate_run_budget_pre_dispatch(&loaded, &options, true)?;
    // Catalog preflight admits logical `codex` and binds the frozen absolute
    // `--runtime-bin` to trusted system resolution in
    // `admit_production_supervisor_catalog_preflight_grant` before any catalog
    // process is prepared.
    let runtime_model_catalog =
        admit_production_supervisor_catalog_preflight_grant(&options, &repo)
            .and_then(|grant| RuntimeModelCatalog::for_supervisor(&options, &repo, grant));
    let manager = WorktreeManager::new(&repo);
    let cleanliness = manager.acquire_repository_cleanliness()?;
    let launch_attempted = AtomicBool::new(false);
    let native_result_captured = AtomicBool::new(false);
    let wrapped_runner = |command: &ExternalAgentCommand,
                          cancellation: &ProcessCancellation,
                          review: Option<ExternalPreActionReviewRuntime<'_>>|
     -> ExternalAgentRun {
        if let Err(error) = validate_held_out_declared_launch(command, &runtime_allowlist) {
            return crate::external_agent::refused_external_run_before_launch(
                command,
                error.to_string(),
            );
        }
        let run = external_runner(command, cancellation, review);
        if run.stdout.target_launch_attempted {
            launch_attempted.store(true, Ordering::SeqCst);
        }
        if held_out_native_runtime_result_captured(&run) {
            native_result_captured.store(true, Ordering::SeqCst);
        }
        run
    };
    let report = run_supervisor_plan_with_runner_and_creation(
        loaded,
        options,
        1,
        SupervisorExecutionRuntime::Verified,
        SupervisorWorktreeCreation::Bound(&cleanliness),
        runtime_model_catalog,
        &wrapped_runner,
    );
    Ok(HeldOutProductionExperimentOutcome {
        report,
        launch: HeldOutProductionLaunchObservation {
            target_launch_attempted: launch_attempted.load(Ordering::SeqCst),
            native_runtime_result_captured: native_result_captured.load(Ordering::SeqCst),
        },
    })
}

/// Runs a Fake plan-file experiment through the nonpublishable-simulation
/// worktree path. This test wrapper verifies the same production seam used by
/// Fake autopilot while keeping direct Fake plan-file execution unavailable.
#[cfg(test)]
pub(crate) fn run_fake_supervisor_plan_file_for_test(
    options: SupervisorRunOptions,
) -> Result<SupervisorFinalReport> {
    if options.runtime != SupervisorRuntime::Fake {
        bail!("hermetic test plan-file execution requires the Fake runtime");
    }
    validate_max_concurrent_children(1)?;
    let loaded = load_supervisor_plan_file_with_consultant(
        &options.plan_file,
        Some(options.repo.as_path()),
    )?;
    validate_execution_target_pre_dispatch(&loaded, false)?;
    validate_run_budget_pre_dispatch(&loaded, &options, false)?;
    let runtime_model_catalog = test_runtime_model_catalog(&loaded.plan, options.runtime)?;
    let no_external_runner = |_command: &ExternalAgentCommand,
                              _cancellation: &ProcessCancellation,
                              _review_runtime: Option<ExternalPreActionReviewRuntime<'_>>|
     -> ExternalAgentRun {
        panic!("hermetic Fake plan-file execution must not launch an external process")
    };
    run_supervisor_plan_with_runner_and_creation(
        loaded,
        options,
        1,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        SupervisorWorktreeCreation::NonpublishableSimulation,
        Ok(runtime_model_catalog),
        &no_external_runner,
    )
}

pub fn run_supervisor_plan_file_with_concurrency_policy(
    options: SupervisorRunOptions,
    concurrency_policy: SupervisorConcurrencyPolicy,
) -> Result<SupervisorFinalReport> {
    let max_concurrent_children = concurrency_policy.resolve(HostProcessCapacity::measured());
    run_supervisor_plan_file_with_max_concurrent_children(options, max_concurrent_children)
}

pub fn run_supervisor_goal_spec_with_concurrency_policy(
    options: SupervisorRunOptions,
    goal: &str,
    spec: &str,
    concurrency_policy: SupervisorConcurrencyPolicy,
) -> Result<SupervisorFinalReport> {
    let max_concurrent_children = concurrency_policy.resolve(HostProcessCapacity::measured());
    run_supervisor_goal_spec_with_max_concurrent_children(
        options,
        goal,
        spec,
        max_concurrent_children,
    )
}

pub fn run_supervisor_plan_file_cascade_with_concurrency_policy(
    options: SupervisorRunOptions,
    concurrency_policy: SupervisorConcurrencyPolicy,
) -> Result<SupervisorCascadeOutcome> {
    run_supervisor_plan_file_cascade_with_concurrency_policy_and_primary_worktree_opt_in(
        options,
        concurrency_policy,
        false,
    )
}

pub fn run_supervisor_plan_file_cascade_with_concurrency_policy_and_primary_worktree_opt_in(
    options: SupervisorRunOptions,
    concurrency_policy: SupervisorConcurrencyPolicy,
    allow_primary_worktree: bool,
) -> Result<SupervisorCascadeOutcome> {
    run_supervisor_plan_file_cascade_with_concurrency_policy_and_primary_worktree_opt_in_and_objective_profile_override(
        options,
        concurrency_policy,
        allow_primary_worktree,
        None,
    )
}

pub fn run_supervisor_plan_file_cascade_with_concurrency_policy_and_primary_worktree_opt_in_and_objective_profile_override(
    options: SupervisorRunOptions,
    concurrency_policy: SupervisorConcurrencyPolicy,
    allow_primary_worktree: bool,
    objective_profile_override: Option<String>,
) -> Result<SupervisorCascadeOutcome> {
    let outer_run_id = options.run_id.clone();
    let mut permit = |_plan: &SupervisorPlan| Ok(None);
    let cancellation_observed = AtomicBool::new(false);
    run_supervisor_plan_file_cascade_with_gate(
        options,
        concurrency_policy,
        GeneratedFollowUpQueueEntrypoint::SuperviseRun,
        &outer_run_id,
        None,
        &cancellation_observed,
        None,
        allow_primary_worktree,
        objective_profile_override.as_deref(),
        None,
        None,
        &mut permit,
        &run_external_agent_cancellable_reviewed,
    )
}

pub fn run_supervisor_goal_spec_cascade_with_concurrency_policy(
    options: SupervisorRunOptions,
    goal: &str,
    spec: &str,
    concurrency_policy: SupervisorConcurrencyPolicy,
) -> Result<SupervisorCascadeOutcome> {
    run_supervisor_goal_spec_cascade_with_concurrency_policy_and_primary_worktree_opt_in(
        options,
        goal,
        spec,
        concurrency_policy,
        false,
    )
}

pub fn run_supervisor_goal_spec_cascade_with_concurrency_policy_and_primary_worktree_opt_in(
    options: SupervisorRunOptions,
    goal: &str,
    spec: &str,
    concurrency_policy: SupervisorConcurrencyPolicy,
    allow_primary_worktree: bool,
) -> Result<SupervisorCascadeOutcome> {
    run_supervisor_goal_spec_cascade_with_concurrency_policy_and_primary_worktree_opt_in_and_objective_profile_override(
        options,
        goal,
        spec,
        concurrency_policy,
        allow_primary_worktree,
        None,
    )
}

pub fn run_supervisor_goal_spec_cascade_with_concurrency_policy_and_primary_worktree_opt_in_and_objective_profile_override(
    options: SupervisorRunOptions,
    goal: &str,
    spec: &str,
    concurrency_policy: SupervisorConcurrencyPolicy,
    allow_primary_worktree: bool,
    objective_profile_override: Option<String>,
) -> Result<SupervisorCascadeOutcome> {
    let max_concurrent_children = concurrency_policy.resolve(HostProcessCapacity::measured());
    validate_max_concurrent_children(max_concurrent_children)?;
    let repo = discover_repo_root(&options.repo)?;
    let loaded = supervisor_plan_and_consultant_from_goal_spec(&repo, goal, spec, None)?;
    run_loaded_supervisor_normal_cascade(
        options,
        loaded,
        &repo,
        concurrency_policy,
        max_concurrent_children,
        allow_primary_worktree,
        objective_profile_override.as_deref(),
    )
}

/// Execute the same normalized document used for deterministic normal intake.
/// Its frozen policy receipt is required: this entrypoint neither lowers the
/// task again nor falls back to reading a later repository routing policy.
pub(crate) fn run_supervisor_normal_document_cascade(
    options: SupervisorRunOptions,
    document: SupervisorPlanDocument,
    concurrency_policy: SupervisorConcurrencyPolicy,
    allow_primary_worktree: bool,
    objective_profile_override: Option<String>,
) -> Result<SupervisorCascadeOutcome> {
    let max_concurrent_children = concurrency_policy.resolve(HostProcessCapacity::measured());
    validate_max_concurrent_children(max_concurrent_children)?;
    let repo = discover_repo_root(&options.repo)?;
    let loaded = document.load_normal_intake(&repo)?;
    run_loaded_supervisor_normal_cascade(
        options,
        loaded,
        &repo,
        concurrency_policy,
        max_concurrent_children,
        allow_primary_worktree,
        objective_profile_override.as_deref(),
    )
}

fn load_normal_intake_document(document: Value, repo: &Path) -> Result<LoadedSupervisorPlan> {
    let contents = serde_json::to_string(&document)
        .context("failed to encode normalized normal-intake document")?;
    if contents.len() as u64 > MAX_SUPERVISOR_INPUT_BYTES {
        bail!("normalized normal-intake document exceeds supervisor input bounds");
    }
    let loaded = parse_supervisor_plan_with_consultant_in_repo(&contents, Some(repo))
        .context("normalized normal-intake document failed ordinary plan validation")?;
    if loaded.plan_metadata.resolved_routing_policy.is_none() {
        bail!("normal-intake document requires its frozen routing policy receipt");
    }
    Ok(loaded)
}

#[allow(clippy::too_many_arguments)]
fn run_loaded_supervisor_normal_cascade(
    options: SupervisorRunOptions,
    mut loaded: LoadedSupervisorPlan,
    repo: &Path,
    concurrency_policy: SupervisorConcurrencyPolicy,
    max_concurrent_children: usize,
    allow_primary_worktree: bool,
    objective_profile_override: Option<&str>,
) -> Result<SupervisorCascadeOutcome> {
    let outer_run_id = options.run_id.clone();
    apply_objective_profile_override(&mut loaded, objective_profile_override);
    validate_execution_target_pre_dispatch(&loaded, allow_primary_worktree)?;
    validate_run_budget_pre_dispatch(
        &loaded,
        &options,
        options.runtime != SupervisorRuntime::Fake,
    )?;
    let source_loaded = loaded.clone();
    let template = options.clone();
    let runtime_model_catalog = admit_production_supervisor_catalog_preflight_grant(&options, repo)
        .and_then(|grant| {
            if let Some(selected) = &source_loaded.plan_metadata.normal_intake_selection {
                super::scheduler::acquire_normal_intake_catalog(
                    &options,
                    selected,
                    source_loaded
                        .plan_metadata
                        .resolved_routing_policy
                        .as_ref()
                        .ok_or_else(|| {
                            Box::new(EnvironmentFailure::runtime_model_catalog(
                                "normal intake catalog requires the frozen routing policy"
                                    .to_string(),
                            ))
                        })?,
                )
            } else {
                RuntimeModelCatalog::for_supervisor(&options, repo, grant)
            }
        });
    let source_report = if template.runtime == SupervisorRuntime::Fake {
        if source_loaded.plan_metadata.execution_target.is_some() {
            bail!("nonpublishable Fake cascade cannot use primary-worktree execution");
        }
        let no_external_runner = |_command: &ExternalAgentCommand,
                                  _cancellation: &ProcessCancellation,
                                  _review_runtime: Option<ExternalPreActionReviewRuntime<'_>>|
         -> ExternalAgentRun {
            panic!("nonpublishable Fake cascade must not launch an external process")
        };
        run_supervisor_plan_with_runner_and_creation(
            loaded,
            options,
            max_concurrent_children,
            SupervisorExecutionRuntime::NonpublishableSimulation,
            SupervisorWorktreeCreation::NonpublishableSimulation,
            runtime_model_catalog,
            &no_external_runner,
        )?
    } else {
        let manager = WorktreeManager::new(repo);
        let cleanliness = manager.acquire_repository_cleanliness()?;
        run_supervisor_plan_with_runner_and_creation(
            loaded,
            options,
            max_concurrent_children,
            SupervisorExecutionRuntime::Verified,
            SupervisorWorktreeCreation::Bound(&cleanliness),
            runtime_model_catalog,
            &run_external_agent_cancellable_reviewed,
        )?
    };
    let mut permit = |_plan: &SupervisorPlan| Ok(None);
    let cancellation_observed = AtomicBool::new(false);
    run_generated_follow_up_cascade(
        repo,
        &source_loaded,
        source_report,
        &template,
        FollowUpCascadeInvocation {
            outer_entrypoint: GeneratedFollowUpQueueEntrypoint::SuperviseRun,
            outer_command_run_id: &outer_run_id,
            concurrency_policy,
            runtime_catalog: FollowUpRuntimeCatalog::Production,
        },
        None,
        &cancellation_observed,
        &mut permit,
        &run_external_agent_cancellable_reviewed,
    )
}

pub fn resume_supervisor_plan_file_cascade_with_concurrency_policy(
    options: SupervisorRunOptions,
    concurrency_policy: SupervisorConcurrencyPolicy,
) -> Result<SupervisorCascadeOutcome> {
    let repo = discover_repo_root(&options.repo)?;
    let loaded = load_supervisor_plan_file_with_consultant(&options.plan_file, Some(&repo))?;
    validate_execution_target_pre_dispatch(&loaded, false)?;
    resume_generated_follow_up_cascade(repo, loaded, options, concurrency_policy)
}

pub fn resume_supervisor_goal_spec_cascade_with_concurrency_policy(
    options: SupervisorRunOptions,
    goal: &str,
    spec: &str,
    concurrency_policy: SupervisorConcurrencyPolicy,
) -> Result<SupervisorCascadeOutcome> {
    let repo = discover_repo_root(&options.repo)?;
    let loaded = supervisor_plan_and_consultant_from_goal_spec(&repo, goal, spec, None)?;
    validate_execution_target_pre_dispatch(&loaded, false)?;
    resume_generated_follow_up_cascade(repo, loaded, options, concurrency_policy)
}

pub(super) fn refuse_inbox_pr_repair_generic_resume(
    repo: &Path,
    run_id: &RunId,
    finalized: bool,
) -> Result<()> {
    // Admission must inspect even a transitional authenticated tail before any
    // recovery removes residue or republishes the head.
    let checkpoint_head = match inspect_supervisor_checkpoint_for_resume(repo, run_id) {
        Ok(snapshot) => snapshot.inbox_pr_source_head_oid,
        Err(_) if finalized => None,
        Err(error) => {
            return Err(error).context("failed to authenticate source checkpoint before resume");
        }
    };
    let artifact_head = if finalized {
        let reader = ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, run_id)?;
        if reader
            .finalization()
            .files
            .iter()
            .any(|record| record.path == Path::new(INBOX_PR_SOURCE_HEAD_MARKER))
        {
            let marker: InboxPrSourceHeadMarker =
                serde_json::from_slice(&reader.read(INBOX_PR_SOURCE_HEAD_MARKER)?)
                    .context("failed to decode authenticated Inbox PR source head marker")?;
            Some(marker.validated_head(run_id)?)
        } else {
            None
        }
    } else {
        None
    };
    if let (Some(checkpoint), Some(artifact)) = (checkpoint_head, artifact_head) {
        if checkpoint != artifact {
            bail!("authenticated Inbox PR source head marker and checkpoint disagree");
        }
    }
    if checkpoint_head.is_some() || artifact_head.is_some() {
        bail!(
            "source_head_not_execution_base: generic generated follow-up resume cannot dispatch an Inbox PR repair source without its parent-owned execution-head binding"
        );
    }
    Ok(())
}

fn resume_generated_follow_up_cascade(
    repo: PathBuf,
    loaded: LoadedSupervisorPlan,
    options: SupervisorRunOptions,
    concurrency_policy: SupervisorConcurrencyPolicy,
) -> Result<SupervisorCascadeOutcome> {
    let run_id = options.run_id.clone();
    let status = supervisor_status(&repo, run_id.clone())?;
    if matches!(
        status.lifecycle,
        SupervisorRunLifecycle::Finalized
            | SupervisorRunLifecycle::Resumable
            | SupervisorRunLifecycle::Interrupted
    ) {
        refuse_inbox_pr_repair_generic_resume(
            &repo,
            &run_id,
            status.lifecycle == SupervisorRunLifecycle::Finalized,
        )?;
    }
    let (source_report, source_was_finalized) = match status.lifecycle {
        SupervisorRunLifecycle::Finalized => (
            status
                .final_report
                .context("finalized supervise cascade source report is missing")?,
            true,
        ),
        // Read-only status refuses transitional heads and crash residue. The
        // resume opener authenticates and recovers those under the existing
        // run lock, and still refuses missing state or an unsafe lifecycle.
        SupervisorRunLifecycle::Resumable | SupervisorRunLifecycle::Interrupted => (
            source_report_from_resume(resume_supervisor_run(&repo, run_id.clone())?)?,
            false,
        ),
        SupervisorRunLifecycle::Active => {
            bail!("cannot resume generated follow-up cascade while its source run is active")
        }
        SupervisorRunLifecycle::Uncertain => {
            bail!("cannot resume generated follow-up cascade from an uncertain source run")
        }
    };
    if source_was_finalized {
        ensure_generated_follow_up_cascade_needs_resume(&repo, &loaded, &source_report)?;
    }
    operator_pricing::verify_continuation(&repo, &run_id, Some(&loaded.plan_metadata))?;
    let source_plan_sha256 = normalized_supervisor_plan_sha256(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )?;
    let outer_context = resolve_follow_up_cascade_outer_context_for_resume(
        &repo,
        &source_report,
        &source_plan_sha256,
        &run_id,
    )?;
    let mut permit = |_plan: &SupervisorPlan| Ok(None);
    let cancellation_observed = AtomicBool::new(false);
    run_generated_follow_up_cascade(
        &repo,
        &loaded,
        source_report,
        &options,
        FollowUpCascadeInvocation {
            outer_entrypoint: outer_context.outer_entrypoint,
            outer_command_run_id: &outer_context.outer_command_run_id,
            concurrency_policy,
            runtime_catalog: FollowUpRuntimeCatalog::Production,
        },
        None,
        &cancellation_observed,
        &mut permit,
        &run_external_agent_cancellable_reviewed,
    )
}

pub(crate) fn run_supervisor_plan_file_cascade_for_autopilot(
    options: SupervisorRunOptions,
    concurrency_policy: SupervisorConcurrencyPolicy,
    outer_command_run_id: &RunId,
    caller_cancellation: Option<&ProcessCancellation>,
    cancellation_observed: &AtomicBool,
    source_dispatch: AutopilotSourceDispatchBinding<'_>,
    before_dispatch: &mut dyn FnMut(&SupervisorPlan) -> Result<Option<GateDenial>>,
) -> Result<SupervisorCascadeOutcome> {
    match caller_cancellation {
        Some(caller_cancellation) => {
            let external_runner =
                |command: &ExternalAgentCommand,
                 scheduler_cancellation: &ProcessCancellation,
                 review_runtime: Option<ExternalPreActionReviewRuntime<'_>>| {
                    run_with_caller_process_cancellation(
                        caller_cancellation,
                        scheduler_cancellation,
                        cancellation_observed,
                        || {
                            run_external_agent_cancellable_reviewed(
                                command,
                                scheduler_cancellation,
                                review_runtime,
                            )
                        },
                    )
                };
            run_supervisor_plan_file_cascade_with_gate(
                options,
                concurrency_policy,
                GeneratedFollowUpQueueEntrypoint::AutopilotRun,
                outer_command_run_id,
                Some(caller_cancellation),
                cancellation_observed,
                Some(source_dispatch.started),
                false,
                None,
                source_dispatch.expected_head,
                source_dispatch.generated_document,
                before_dispatch,
                &external_runner,
            )
        }
        None => run_supervisor_plan_file_cascade_with_gate(
            options,
            concurrency_policy,
            GeneratedFollowUpQueueEntrypoint::AutopilotRun,
            outer_command_run_id,
            None,
            cancellation_observed,
            Some(source_dispatch.started),
            false,
            None,
            source_dispatch.expected_head,
            source_dispatch.generated_document,
            before_dispatch,
            &run_external_agent_cancellable_reviewed,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_supervisor_plan_file_cascade_with_gate(
    options: SupervisorRunOptions,
    concurrency_policy: SupervisorConcurrencyPolicy,
    outer_entrypoint: GeneratedFollowUpQueueEntrypoint,
    outer_command_run_id: &RunId,
    caller_cancellation: Option<&ProcessCancellation>,
    cancellation_observed: &AtomicBool,
    source_dispatch_started: Option<&AtomicBool>,
    allow_primary_worktree: bool,
    objective_profile_override: Option<&str>,
    expected_source_head: Option<Oid>,
    generated_document: Option<&SupervisorPlanDocument>,
    before_dispatch: &mut dyn FnMut(&SupervisorPlan) -> Result<Option<GateDenial>>,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<SupervisorCascadeOutcome> {
    let max_concurrent_children = concurrency_policy.resolve(HostProcessCapacity::measured());
    validate_max_concurrent_children(max_concurrent_children)?;
    let repo = discover_repo_root(&options.repo)?;
    let loaded = match generated_document {
        Some(document) => document.load_autopilot_dispatch(&options.plan_file, &repo)?,
        None => load_supervisor_plan_file_with_consultant(&options.plan_file, Some(&repo))?,
    };
    run_loaded_supervisor_plan_cascade_with_gate(
        options,
        loaded,
        concurrency_policy,
        outer_entrypoint,
        outer_command_run_id,
        caller_cancellation,
        cancellation_observed,
        source_dispatch_started,
        allow_primary_worktree,
        objective_profile_override,
        expected_source_head,
        before_dispatch,
        external_runner,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_loaded_supervisor_plan_cascade_with_gate(
    options: SupervisorRunOptions,
    mut loaded: LoadedSupervisorPlan,
    concurrency_policy: SupervisorConcurrencyPolicy,
    outer_entrypoint: GeneratedFollowUpQueueEntrypoint,
    outer_command_run_id: &RunId,
    caller_cancellation: Option<&ProcessCancellation>,
    cancellation_observed: &AtomicBool,
    source_dispatch_started: Option<&AtomicBool>,
    allow_primary_worktree: bool,
    objective_profile_override: Option<&str>,
    expected_source_head: Option<Oid>,
    before_dispatch: &mut dyn FnMut(&SupervisorPlan) -> Result<Option<GateDenial>>,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<SupervisorCascadeOutcome> {
    use crate::active_session_gate::coordinator::{
        bind_worker_coordinator, current_worker_coordinator,
    };
    let _caller_scope = caller_cancellation
        .map(|caller| bind_worker_coordinator(current_worker_coordinator(), caller));
    let max_concurrent_children = concurrency_policy.resolve(HostProcessCapacity::measured());
    validate_max_concurrent_children(max_concurrent_children)?;
    let repo = discover_repo_root(&options.repo)?;
    apply_objective_profile_override(&mut loaded, objective_profile_override);
    validate_execution_target_pre_dispatch(&loaded, allow_primary_worktree)?;
    validate_run_budget_pre_dispatch(
        &loaded,
        &options,
        options.runtime != SupervisorRuntime::Fake,
    )?;
    if observe_caller_cancellation(caller_cancellation, cancellation_observed) {
        bail!("autopilot caller cancelled before exact loaded-plan dispatch");
    }
    if let Some(denial) = before_dispatch(&loaded.plan)? {
        bail!(
            "effective supervisor plan was refused before exact loaded-plan dispatch by denial '{}'",
            denial.denial_id.as_str()
        );
    }
    if observe_caller_cancellation(caller_cancellation, cancellation_observed) {
        bail!("autopilot caller cancelled after gate before exact loaded-plan dispatch");
    }
    let source_loaded = loaded.clone();
    let template = options.clone();
    #[cfg(all(test, target_os = "linux"))]
    test_plan_file_catalog_boundary(&loaded.plan)?;
    let runtime_model_catalog =
        admit_production_supervisor_catalog_preflight_grant(&options, &repo)
            .and_then(|grant| RuntimeModelCatalog::for_supervisor(&options, &repo, grant));
    if observe_caller_cancellation(caller_cancellation, cancellation_observed) {
        bail!("autopilot caller cancelled after runtime catalog resolution before exact loaded-plan dispatch");
    }
    if let Some(source_dispatch_started) = source_dispatch_started {
        source_dispatch_started.store(true, Ordering::SeqCst);
    }
    let source_report = if template.runtime == SupervisorRuntime::Fake {
        if expected_source_head.is_some() {
            bail!("source-head execution binding requires a verified supervisor runtime");
        }
        if source_loaded.plan_metadata.execution_target.is_some() {
            bail!("nonpublishable Fake cascade cannot use primary-worktree execution");
        }
        let no_external_runner = |_command: &ExternalAgentCommand,
                                  _cancellation: &ProcessCancellation,
                                  _review_runtime: Option<ExternalPreActionReviewRuntime<'_>>|
         -> ExternalAgentRun {
            panic!("nonpublishable Fake cascade must not launch an external process")
        };
        run_supervisor_plan_with_runner_and_creation(
            loaded,
            options,
            max_concurrent_children,
            SupervisorExecutionRuntime::NonpublishableSimulation,
            SupervisorWorktreeCreation::NonpublishableSimulation,
            runtime_model_catalog,
            &no_external_runner,
        )?
    } else if source_loaded.plan_metadata.execution_target.is_some() {
        if expected_source_head.is_some() {
            bail!("source-head execution binding cannot use primary-worktree execution");
        }
        run_supervisor_plan_with_runner_and_creation(
            loaded,
            options,
            max_concurrent_children,
            SupervisorExecutionRuntime::Verified,
            SupervisorWorktreeCreation::PrimaryWorktree,
            runtime_model_catalog,
            external_runner,
        )?
    } else {
        let manager = WorktreeManager::new(&repo);
        let cleanliness = manager.acquire_repository_cleanliness()?;
        run_supervisor_plan_with_runner_and_creation(
            loaded,
            options,
            max_concurrent_children,
            SupervisorExecutionRuntime::Verified,
            match expected_source_head {
                Some(head) => SupervisorWorktreeCreation::BoundSourceHead(&cleanliness, head),
                None => SupervisorWorktreeCreation::Bound(&cleanliness),
            },
            runtime_model_catalog,
            external_runner,
        )?
    };
    run_generated_follow_up_cascade(
        &repo,
        &source_loaded,
        source_report,
        &template,
        FollowUpCascadeInvocation {
            outer_entrypoint,
            outer_command_run_id,
            concurrency_policy,
            runtime_catalog: FollowUpRuntimeCatalog::Production,
        },
        caller_cancellation,
        cancellation_observed,
        before_dispatch,
        external_runner,
    )
}

fn run_supervisor_goal_spec_with_max_concurrent_children(
    options: SupervisorRunOptions,
    goal: &str,
    spec: &str,
    max_concurrent_children: usize,
) -> Result<SupervisorFinalReport> {
    validate_max_concurrent_children(max_concurrent_children)?;
    let repo = discover_repo_root(&options.repo)?;
    let loaded = supervisor_plan_and_consultant_from_goal_spec(&repo, goal, spec, None)?;
    validate_execution_target_pre_dispatch(&loaded, false)?;
    validate_run_budget_pre_dispatch(&loaded, &options, true)?;
    let manager = WorktreeManager::new(&repo);
    let cleanliness = manager.acquire_repository_cleanliness()?;
    let runtime_model_catalog =
        admit_production_supervisor_catalog_preflight_grant(&options, &repo)
            .and_then(|grant| RuntimeModelCatalog::for_supervisor(&options, &repo, grant));
    run_supervisor_plan_with_runner_and_creation(
        loaded,
        options,
        max_concurrent_children,
        SupervisorExecutionRuntime::Verified,
        SupervisorWorktreeCreation::Bound(&cleanliness),
        runtime_model_catalog,
        &run_external_agent_cancellable_reviewed,
    )
}

pub fn run_supervisor_plan_file_with_max_concurrent_children(
    options: SupervisorRunOptions,
    max_concurrent_children: usize,
) -> Result<SupervisorFinalReport> {
    let external_runner = run_external_agent_cancellable_reviewed;
    run_supervisor_plan_file_with_runner_and_max_concurrent_children(
        options,
        max_concurrent_children,
        &external_runner,
    )
}

pub fn reaudit_supervisor_assignment(
    request: SupervisorEvidenceOnlyReauditOptions,
) -> Result<SupervisorEvidenceOnlyReauditReport> {
    if request.source_run_id == request.run_id {
        bail!("evidence-only re-audit source and destination run ids must differ");
    }
    let repo = discover_repo_root(&request.repo)?;
    let assignment_id = normalize_agent_id(&request.assignment_id)
        .context("evidence-only re-audit assignment id is invalid")?;
    let source_denial =
        source_auditor_repair_denial(&repo, &request.source_run_id, &assignment_id)?;
    if matches!(
        source_denial.reason,
        GateDenialReason::AuditorRepair {
            rejection: AuditorRejectionKind::ImplementationDefect
        }
    ) {
        return Ok(SupervisorEvidenceOnlyReauditReport {
            source_run_id: request.source_run_id,
            assignment_id,
            run_id: request.run_id,
            success: false,
            gate_denial: Some(source_denial),
            final_report: None,
        });
    }
    let loaded =
        evidence_only_reaudit_plan_from_source(&repo, &request.source_run_id, &assignment_id)?;
    let options = SupervisorRunOptions {
        repo: repo.clone(),
        plan_file: PathBuf::from("evidence-only-reaudit"),
        run_id: request.run_id,
        parent_node: None,
        codex_bin: request.codex_bin,
        runtime: request.runtime,
        allow_dirty_primary: request.allow_dirty_primary,
        allow_live_run_collision: false,
        development_codex_network: false,
        admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
        budget_overrides: crate::supervise::RunBudgetLimits::default(),
        budget_max_duration_seconds: None,
        machine_global_retention: request.machine_global_retention,
    };
    validate_run_budget_pre_dispatch(&loaded, &options, true)?;
    let runtime_model_catalog =
        admit_production_supervisor_catalog_preflight_grant(&options, &repo)
            .and_then(|grant| RuntimeModelCatalog::for_supervisor(&options, &repo, grant));
    let final_report = run_supervisor_plan_with_runner_and_creation(
        loaded,
        options,
        1,
        SupervisorExecutionRuntime::Verified,
        SupervisorWorktreeCreation::ExistingOnly,
        runtime_model_catalog,
        &run_external_agent_cancellable_reviewed,
    )?;
    Ok(SupervisorEvidenceOnlyReauditReport {
        source_run_id: request.source_run_id,
        assignment_id,
        run_id: final_report.run_id.clone(),
        success: final_report.success,
        gate_denial: final_report.gate_denials.last().cloned(),
        final_report: Some(final_report),
    })
}

fn source_auditor_repair_denial(
    repo: &Path,
    source_run_id: &RunId,
    assignment_id: &str,
) -> Result<GateDenial> {
    let reader = ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, source_run_id)
        .context("evidence-only re-audit source is not an authenticated finalized run")?;
    let report = read_supervisor_final_report(&reader)?;
    let child = report
        .orchestrator_reports
        .iter()
        .find(|child| child.id == assignment_id)
        .with_context(|| {
            format!(
                "authenticated source run has no report for assignment '{}'",
                assignment_id
            )
        })?;
    let denials = child
        .gate_denials
        .iter()
        .filter(|denial| {
            denial.context.owner == assignment_id
                && matches!(denial.reason, GateDenialReason::AuditorRepair { .. })
        })
        .collect::<Vec<_>>();
    denials
        .iter()
        .copied()
        .find(|denial| {
            matches!(
                denial.reason,
                GateDenialReason::AuditorRepair {
                    rejection: AuditorRejectionKind::ImplementationDefect
                }
            )
        })
        .or_else(|| denials.first().copied())
        .cloned()
        .context("source assignment has no typed parent-auditor rejection")
}

pub(super) fn evidence_only_reaudit_plan_from_source(
    repo: &Path,
    source_run_id: &RunId,
    assignment_id: &str,
) -> Result<LoadedSupervisorPlan> {
    let assignment_id = normalize_agent_id(assignment_id)
        .context("evidence-only re-audit assignment id is invalid")?;
    let reader = ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, source_run_id)
        .context("evidence-only re-audit source is not an authenticated finalized run")?;
    let source_report = read_supervisor_final_report(&reader)?;
    let source_plan_bytes = reader
        .read("assignments/supervisor-plan.json")
        .context("authenticated source run has no normalized supervisor plan")?;
    let source_plan_text = String::from_utf8(source_plan_bytes)
        .context("authenticated source supervisor plan is not UTF-8")?;
    let source_loaded =
        parse_supervisor_plan_with_consultant_in_repo(&source_plan_text, Some(repo))?;
    let source_assignment = source_loaded
        .plan
        .assignments
        .iter()
        .find(|assignment| assignment.id == assignment_id)
        .cloned()
        .with_context(|| {
            format!(
                "authenticated source plan has no assignment '{}'",
                assignment_id
            )
        })?;
    let attempt = source_report
        .evidence_only_reaudit
        .as_ref()
        .map(|record| record.attempt.saturating_add(1))
        .unwrap_or(1);
    let binding = source_report
        .assignment_traceability
        .iter()
        .find(|trace| trace.assignment_id == assignment_id)
        .and_then(|trace| trace.produced_diff_binding.clone())
        .context("evidence-only re-audit source has no preserved candidate binding")?;
    let operation = EvidenceOnlyReauditPlan {
        source_run_id: source_run_id.clone(),
        assignment_id: assignment_id.clone(),
        attempt,
        preserved_candidate_binding: binding,
    };
    verify_evidence_only_reaudit_source(
        repo,
        &operation,
        &source_assignment,
        source_loaded.plan_metadata.task_routing_assessment.as_ref(),
    )?;

    let mut plan = source_loaded.plan;
    plan.task = format!(
        "Evidence-only re-audit of assignment '{}' from authenticated run '{}'",
        assignment_id,
        source_run_id.as_str()
    );
    plan.task_file = None;
    plan.max_child_assignments = 1;
    plan.max_child_retries = 0;
    plan.max_gate_corrections = 0;
    plan.assignments = vec![source_assignment.clone()];
    let mut assignment_metadata = source_loaded.assignment_metadata;
    assignment_metadata.retain_assignment(&assignment_id);
    let fragments = source_loaded
        .plan_metadata
        .spec_fragment_ids_by_assignment
        .get(&assignment_id)
        .cloned()
        .unwrap_or_default();
    let mut fragments_by_assignment = BTreeMap::new();
    fragments_by_assignment.insert(assignment_id.clone(), fragments.clone());
    let plan_metadata = SupervisorPlanMetadata {
        bounded_code_change: source_loaded.plan_metadata.bounded_code_change.clone(),
        operator_pricing: source_loaded.plan_metadata.operator_pricing.clone(),
        objective_profile: source_loaded.plan_metadata.objective_profile,
        resolved_objective_profile: source_report
            .role_economics_profile
            .as_ref()
            .and_then(|profile| profile.resolved_objective_profile.clone()),
        spec_fragment_ids: fragments,
        spec_fragment_ids_by_assignment: fragments_by_assignment,
        assignment_schedule: vec![AssignmentScheduleEntry {
            assignment_id,
            parent_assignment_id: None,
            depth: MIN_SUPERVISOR_DEPTH,
            flattened_index: 0,
        }],
        coverage_gaps: Vec::new(),
        run_budget: source_loaded.plan_metadata.run_budget,
        run_budget_max_duration_seconds: source_loaded
            .plan_metadata
            .run_budget_max_duration_seconds,
        admission: source_loaded.plan_metadata.admission,
        evidence_only_reaudit: Some(operation),
        generated_follow_up: None,
        execution_target: None,
        path_proposal: source_loaded.plan_metadata.path_proposal.clone(),
        router: source_loaded.plan_metadata.router.clone(),
        resolved_routing_policy: source_loaded.plan_metadata.resolved_routing_policy.clone(),
        applied_depth_decision: None,
        applied_fanout_decision: None,
        task_routing_assessment: source_loaded.plan_metadata.task_routing_assessment.clone(),
        normal_intake_selection: source_loaded.plan_metadata.normal_intake_selection.clone(),
        normal_intake_decision: source_loaded.plan_metadata.normal_intake_decision.clone(),
    };
    let (plan, plan_metadata) = validate_supervisor_plan_in_repo(plan, plan_metadata, Some(repo))?;
    Ok(LoadedSupervisorPlan {
        plan,
        consultant: SupervisorConsultantPlan::default(),
        assignment_metadata,
        plan_metadata,
    })
}

pub(super) fn verify_evidence_only_reaudit_source(
    repo: &Path,
    operation: &EvidenceOnlyReauditPlan,
    expected_assignment: &OrchestratorAssignment,
    expected_assessment: Option<&TaskRoutingAssessment>,
) -> Result<EvidenceOnlyReauditSource> {
    let reader =
        ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, &operation.source_run_id)
            .context("evidence-only re-audit source is not an authenticated finalized run")?;
    let source_report = read_supervisor_final_report(&reader)?;
    let source_plan_bytes = reader
        .read("assignments/supervisor-plan.json")
        .context("authenticated source run has no normalized supervisor plan")?;
    let source_plan_text = String::from_utf8(source_plan_bytes)
        .context("authenticated source supervisor plan is not UTF-8")?;
    let source_loaded =
        parse_supervisor_plan_with_consultant_in_repo(&source_plan_text, Some(repo))?;
    let source_assignment = source_loaded
        .plan
        .assignments
        .iter()
        .find(|assignment| assignment.id == operation.assignment_id)
        .context("authenticated source plan does not contain the re-audit assignment")?;
    if source_assignment != expected_assignment {
        bail!("evidence-only re-audit assignment differs from its authenticated source plan");
    }
    if source_loaded.plan_metadata.task_routing_assessment.as_ref() != expected_assessment {
        bail!("evidence-only re-audit task assessment differs from its authenticated source plan");
    }
    let source_child = source_report
        .orchestrator_reports
        .iter()
        .find(|report| report.id == operation.assignment_id)
        .cloned()
        .context("authenticated source run has no report for the re-audit assignment")?;
    if !report_failed(&source_child) {
        bail!("evidence-only re-audit source assignment was not rejected");
    }
    let implementation_defect_denial = source_child.gate_denials.iter().any(|denial| {
        denial.context.owner == operation.assignment_id
            && matches!(
                denial.reason,
                GateDenialReason::AuditorRepair {
                    rejection: AuditorRejectionKind::ImplementationDefect
                }
            )
    });
    if implementation_defect_denial {
        bail!("evidence-only re-audit refused: source includes an implementation-defect rejection");
    }
    let evidence_denial = source_child.gate_denials.iter().any(|denial| {
        denial.context.owner == operation.assignment_id
            && matches!(
                denial.reason,
                GateDenialReason::AuditorRepair {
                    rejection: AuditorRejectionKind::EvidenceQuality
                }
            )
    });
    if !evidence_denial {
        bail!("evidence-only re-audit refused: source rejection is not typed as evidence quality");
    }
    let source_attempt = source_report
        .evidence_only_reaudit
        .as_ref()
        .map(|record| {
            if record.assignment_id != operation.assignment_id
                || record.source_run_id == operation.source_run_id
                || record.preserved_candidate_binding != operation.preserved_candidate_binding
                || record.accepted
            {
                bail!("authenticated source re-audit lineage is inconsistent");
            }
            Ok(record.attempt)
        })
        .transpose()?
        .unwrap_or(0);
    if operation.attempt != source_attempt.saturating_add(1)
        || operation.attempt == 0
        || operation.attempt > MAX_EVIDENCE_ONLY_REAUDITS
    {
        bail!("evidence-only re-audit attempt does not extend the authenticated bounded lineage");
    }
    let source_binding = source_report
        .assignment_traceability
        .iter()
        .find(|trace| trace.assignment_id == operation.assignment_id)
        .and_then(|trace| trace.produced_diff_binding.as_ref())
        .context("authenticated source assignment has no preserved candidate binding")?;
    if source_binding != &operation.preserved_candidate_binding {
        bail!("evidence-only re-audit candidate binding differs from its authenticated source");
    }
    Ok(EvidenceOnlyReauditSource {
        operation: operation.clone(),
        report: source_child,
    })
}

fn run_supervisor_plan_file_with_runner_and_max_concurrent_children(
    options: SupervisorRunOptions,
    max_concurrent_children: usize,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<SupervisorFinalReport> {
    validate_max_concurrent_children(max_concurrent_children)?;
    let repo = discover_repo_root(&options.repo)?;
    let manager = WorktreeManager::new(&repo);
    let cleanliness = manager.acquire_repository_cleanliness()?;
    let loaded = load_supervisor_plan_file_with_consultant(&options.plan_file, Some(&repo))?;
    validate_execution_target_pre_dispatch(&loaded, false)?;
    validate_run_budget_pre_dispatch(&loaded, &options, true)?;
    let runtime_model_catalog =
        admit_production_supervisor_catalog_preflight_grant(&options, &repo)
            .and_then(|grant| RuntimeModelCatalog::for_supervisor(&options, &repo, grant));
    run_supervisor_plan_with_runner_and_creation(
        loaded,
        options,
        max_concurrent_children,
        SupervisorExecutionRuntime::Verified,
        SupervisorWorktreeCreation::Bound(&cleanliness),
        runtime_model_catalog,
        external_runner,
    )
}

pub fn resume_supervisor_run(
    repo: impl AsRef<Path>,
    run_id: RunId,
) -> Result<SupervisorResumeReport> {
    let repo = discover_repo_root(repo.as_ref())?;
    // Without Unix safe-root handles, let checkpoint opening produce the typed refusal.
    #[cfg(unix)]
    if let Some(report) = read_finalized_supervisor_report(&repo, &run_id)? {
        return Ok(SupervisorResumeReport {
            run_id,
            repo: PathBuf::from("."),
            lifecycle: SupervisorRunLifecycle::Finalized,
            success: true,
            resumed: false,
            budget_reconciled_from_checkpoint: false,
            run_budget: report.run_budget.clone(),
            completed_assignments: report
                .orchestrator_reports
                .iter()
                .map(|child| child.id.clone())
                .collect(),
            pending_assignments: Vec::new(),
            uncertain_assignments: Vec::new(),
            gate_denial: None,
            diagnostic: None,
            final_report: Some(report),
        });
    }

    let (mut checkpoint, mut snapshot) = match open_supervisor_checkpoint_for_resume(&repo, &run_id)
    {
        Ok(opened) => opened,
        Err(error) => {
            return resume_refusal(
                &run_id,
                SupervisorRunLifecycle::Interrupted,
                ResumeCheckpointDenial::IntegrityFailure,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Some(format!("{error:#}")),
            )
        }
    };
    snapshot.reconcile_live_budget(&mut checkpoint)?;
    let recovered_live_budget =
        (!snapshot.run_budget.dispatch_bindings.is_empty()).then(|| snapshot.run_budget.clone());
    if !snapshot.uncertain_assignments.is_empty() {
        let denial = GateDenial::new(
            run_id.as_str(),
            GateDenialReason::ExternalSideEffect {
                state: ExternalSideEffectState::Ambiguous,
            },
            VerifiedGateContext::new(
                run_id.as_str(),
                GateCheckSource::ExternalSideEffect,
                std::iter::empty::<&Path>(),
            )?,
        )?;
        return Ok(SupervisorResumeReport {
            run_id,
            repo: PathBuf::from("."),
            lifecycle: SupervisorRunLifecycle::Uncertain,
            success: false,
            resumed: false,
            budget_reconciled_from_checkpoint: recovered_live_budget.is_some(),
            run_budget: recovered_live_budget,
            completed_assignments: snapshot.completed_assignments,
            pending_assignments: snapshot.pending_assignments,
            uncertain_assignments: snapshot.uncertain_assignments,
            gate_denial: Some(denial),
            diagnostic: None,
            final_report: None,
        });
    }
    let Some(plan) = snapshot.final_report.as_ref() else {
        let mut refusal = resume_refusal(
            &run_id,
            SupervisorRunLifecycle::Interrupted,
            ResumeCheckpointDenial::UnsupportedLifecycle,
            snapshot.completed_assignments,
            snapshot.pending_assignments,
            snapshot.uncertain_assignments,
            None,
        )?;
        refusal.budget_reconciled_from_checkpoint = recovered_live_budget.is_some();
        refusal.run_budget = recovered_live_budget;
        return Ok(refusal);
    };
    if snapshot.finalized {
        return resume_refusal(
            &run_id,
            SupervisorRunLifecycle::Interrupted,
            ResumeCheckpointDenial::IntegrityFailure,
            snapshot.completed_assignments,
            snapshot.pending_assignments,
            snapshot.uncertain_assignments,
            Some(
                "checkpoint claims finalization but the authenticated artifact marker is missing"
                    .to_string(),
            ),
        );
    }
    let manager = WorktreeManager::new(&repo);
    let _primary_cleanliness = match snapshot.verify_primary_binding(&repo, &manager) {
        Ok(cleanliness) => cleanliness,
        Err(error) => {
            return resume_refusal(
                &run_id,
                SupervisorRunLifecycle::Interrupted,
                ResumeCheckpointDenial::IntegrityFailure,
                snapshot.completed_assignments,
                snapshot.pending_assignments,
                snapshot.uncertain_assignments,
                Some(format!("{error:#}")),
            )
        }
    };
    if let Err(error) = snapshot.verify_completed_worktrees(&manager) {
        return resume_refusal(
            &run_id,
            SupervisorRunLifecycle::Interrupted,
            ResumeCheckpointDenial::IntegrityFailure,
            snapshot.completed_assignments,
            snapshot.pending_assignments,
            snapshot.uncertain_assignments,
            Some(format!("{error:#}")),
        );
    }
    let sync_store = SyncStore::open(&repo)?;
    let claim_disposition = (|| -> Result<()> {
        snapshot.verify_claim_disposition(&sync_store, &plan.report, !plan.artifact_committed)?;
        if !plan.artifact_committed {
            let semantic_store = SemanticIntentStore::open(&repo)?;
            complete_planned_scheduler_resource_release(
                &sync_store,
                &semantic_store,
                &plan.report,
            )?;
            snapshot.verify_claim_disposition(&sync_store, &plan.report, false)?;
        }
        Ok(())
    })();
    if let Err(error) = claim_disposition {
        return resume_refusal(
            &run_id,
            SupervisorRunLifecycle::Interrupted,
            ResumeCheckpointDenial::IntegrityFailure,
            snapshot.completed_assignments,
            snapshot.pending_assignments,
            snapshot.uncertain_assignments,
            Some(format!("{error:#}")),
        );
    }

    let report_path = RunArtifactFamily::Supervise.final_report_relative_path();
    let artifact_writer_result = if plan.artifact_committed {
        ArtifactRunWriter::reopen_unfinalized(&repo, &plan.artifact)
    } else {
        let recovery = ArtifactRecoveryFile {
            relative: &report_path,
            contents: &plan.report_bytes,
            disposition: ArtifactFileDisposition::PrivateEvidence,
        };
        ArtifactRunWriter::reopen_unfinalized_with_recovery(&repo, &plan.artifact, &[recovery])
    };
    let artifact_writer = match artifact_writer_result {
        Ok(writer) => writer,
        Err(error) => {
            return resume_refusal(
                &run_id,
                SupervisorRunLifecycle::Interrupted,
                ResumeCheckpointDenial::IntegrityFailure,
                snapshot.completed_assignments,
                snapshot.pending_assignments,
                snapshot.uncertain_assignments,
                Some(format!("{error:#}")),
            )
        }
    };
    let pricing_check = artifact_writer
        .read_optional_authenticated(
            Path::new("assignments/supervisor-plan.json"),
            MAX_SUPERVISOR_INPUT_BYTES as usize,
        )
        .and_then(|bytes| {
            bytes.map_or(Ok(()), |bytes| {
                operator_pricing::verify_snapshot(&bytes, None)
            })
        });
    if let Err(error) = pricing_check {
        return resume_refusal(
            &run_id,
            SupervisorRunLifecycle::Interrupted,
            ResumeCheckpointDenial::IntegrityFailure,
            snapshot.completed_assignments,
            snapshot.pending_assignments,
            snapshot.uncertain_assignments,
            Some(format!("{error:#}")),
        );
    }
    if !plan.artifact_committed {
        checkpoint.final_report_committed(
            &plan.report,
            &plan.report_bytes,
            artifact_writer.resume_binding()?,
        )?;
    }
    if !snapshot.finalization_started {
        checkpoint.finalization_started(&plan.report, &plan.report_bytes)?;
    }
    artifact_writer.finalize(&report_path, plan.publish_requested)?;
    checkpoint.finalized(&plan.report, &plan.report_bytes)?;
    let report = read_finalized_supervisor_report(&repo, &run_id)?
        .context("resumed supervise finalization did not publish a verified final report")?;
    if report != plan.report {
        bail!("resumed finalized report differs from its authenticated checkpoint plan");
    }
    Ok(SupervisorResumeReport {
        run_id,
        repo: PathBuf::from("."),
        lifecycle: SupervisorRunLifecycle::Finalized,
        success: true,
        resumed: true,
        budget_reconciled_from_checkpoint: true,
        run_budget: report.run_budget.clone(),
        completed_assignments: snapshot.completed_assignments,
        pending_assignments: snapshot.pending_assignments,
        uncertain_assignments: snapshot.uncertain_assignments,
        gate_denial: None,
        diagnostic: None,
        final_report: Some(report),
    })
}

fn resume_refusal(
    run_id: &RunId,
    lifecycle: SupervisorRunLifecycle,
    denial: ResumeCheckpointDenial,
    completed_assignments: Vec<String>,
    pending_assignments: Vec<String>,
    uncertain_assignments: Vec<String>,
    diagnostic: Option<String>,
) -> Result<SupervisorResumeReport> {
    let gate_denial = GateDenial::new(
        run_id.as_str(),
        GateDenialReason::ResumeCheckpoint { denial },
        VerifiedGateContext::new(
            run_id.as_str(),
            GateCheckSource::AuthenticatedCheckpoint,
            std::iter::empty::<&Path>(),
        )?,
    )?;
    Ok(SupervisorResumeReport {
        run_id: run_id.clone(),
        repo: PathBuf::from("."),
        lifecycle,
        success: false,
        resumed: false,
        budget_reconciled_from_checkpoint: false,
        run_budget: None,
        completed_assignments,
        pending_assignments,
        uncertain_assignments,
        gate_denial: Some(gate_denial),
        diagnostic,
        final_report: None,
    })
}

pub(super) fn source_report_from_resume(
    resumed: SupervisorResumeReport,
) -> Result<SupervisorFinalReport> {
    if let Some(report) = resumed.final_report {
        return Ok(report);
    }
    if let Some(gate_denial) = resumed.gate_denial {
        return Err(SupervisorResumeRefusal {
            gate_denial,
            diagnostic: resumed
                .diagnostic
                .unwrap_or_else(|| "authenticated checkpoint refused continuation".to_string()),
        }
        .into());
    }
    bail!("resumed supervise cascade source report is missing")
}

#[cfg(test)]
mod resume_refusal_tests {
    use super::*;

    #[test]
    fn pricing_resume_diagnostics_and_typed_gate_survive_cascade_conversion() {
        let mut plan: SupervisorPlan = serde_json::from_value(json!({
            "model_pricing": {"synthetic-model": {
                "input_usd_per_million_tokens": 2.0,
                "output_usd_per_million_tokens": 3.0
            }}
        }))
        .unwrap();
        let input = operator_pricing::synthetic_input(&plan, "synthetic-account").unwrap();
        let binding = serde_json::to_value(input).unwrap();
        let contract: Value =
            serde_json::from_str(binding["contract_json"].as_str().unwrap()).unwrap();
        let source = json!({
            "pricing_contract": contract,
            "pricing_plan_id": "synthetic-plan",
            "model_pricing": plan.model_pricing,
            "pricing_binding": binding,
        });
        operator_pricing::load(&source.to_string(), &mut plan).unwrap();
        for (case, expected_cause) in [
            ("expired", "expired"),
            ("scope", "does not match"),
            ("mutation", "binding changed"),
        ] {
            let mut source = source.clone();
            match case {
                "expired" => {
                    source["pricing_contract"]["valid_through"] = json!("2001-01-01");
                    source.as_object_mut().unwrap().remove("pricing_binding");
                }
                "scope" => source["pricing_plan_id"] = json!("another-plan"),
                _ => source["pricing_binding"]["normalized_sha256"] = json!("0".repeat(64)),
            }
            let cause =
                operator_pricing::verify_snapshot(&serde_json::to_vec(&source).unwrap(), None)
                    .expect_err("invalid pricing must refuse continuation");
            let diagnostic = format!("{cause:#}");
            assert!(diagnostic.contains(expected_cause), "{diagnostic}");
            let report = resume_refusal(
                &RunId::new(format!("synthetic-resume-{case}")).unwrap(),
                SupervisorRunLifecycle::Interrupted,
                ResumeCheckpointDenial::IntegrityFailure,
                vec!["completed".into()],
                vec!["pending".into()],
                Vec::new(),
                Some(diagnostic.clone()),
            )
            .unwrap();
            assert!(!report.success && report.final_report.is_none());
            assert_eq!(
                serde_json::to_value(&report).unwrap()["diagnostic"],
                diagnostic
            );
            let denial = report.gate_denial.clone().unwrap();
            assert_eq!(
                denial.reason,
                GateDenialReason::ResumeCheckpoint {
                    denial: ResumeCheckpointDenial::IntegrityFailure
                }
            );
            let error = source_report_from_resume(report)
                .expect_err("propagate the original resume refusal");
            let refused = error
                .downcast_ref::<SupervisorResumeRefusal>()
                .expect("typed gate denial");
            assert_eq!(refused.gate_denial, denial);
            assert_eq!(refused.diagnostic, diagnostic);
            assert!(error.to_string().contains(expected_cause));
            assert!(!error.to_string().contains("source report is missing"));
        }
    }
}

pub fn supervisor_status(repo: impl AsRef<Path>, run_id: RunId) -> Result<SupervisorStatusReport> {
    let repo = discover_repo_root(repo.as_ref())?;
    let run = resolve_supervisor_run(&repo, &run_id)?;
    let mut final_report = None;
    if let Some(run) = &run {
        if crate::artifacts::finalization_marker_present(
            &repo,
            RunArtifactFamily::Supervise,
            &run_id,
        )? {
            final_report = Some(read_marked_supervisor_report(&repo, &run_id, run)?);
        }
    }
    supervisor_status_snapshot(&repo, run_id, run.as_ref(), final_report)
}

fn supervisor_status_snapshot(
    repo: &Path,
    run_id: RunId,
    run: Option<&SafeRoot>,
    final_report: Option<SupervisorFinalReport>,
) -> Result<SupervisorStatusReport> {
    // The read-only authenticated checkpoint is also the sole source of
    // unfinished progress. Active/integrity-refused journals expose no rows.
    let checkpoint = if final_report.is_none() {
        Some(read_supervisor_checkpoint(repo, &run_id))
    } else {
        None
    };
    let operator_evidence = operator_evidence::project(
        final_report.as_ref(),
        checkpoint.as_ref().and_then(|value| value.as_ref().ok()),
    );
    let (lifecycle, resume_gate_denial) = if final_report.is_some() {
        (SupervisorRunLifecycle::Finalized, None)
    } else {
        match checkpoint.expect("unfinished status reads checkpoint") {
            Ok(snapshot) if !snapshot.uncertain_assignments.is_empty() => {
                let denial = GateDenial::new(
                    run_id.as_str(),
                    GateDenialReason::ExternalSideEffect {
                        state: ExternalSideEffectState::Ambiguous,
                    },
                    VerifiedGateContext::new(
                        run_id.as_str(),
                        GateCheckSource::ExternalSideEffect,
                        std::iter::empty::<&Path>(),
                    )?,
                )?;
                (SupervisorRunLifecycle::Uncertain, Some(denial))
            }
            Ok(snapshot) if snapshot.final_report.is_some() => {
                (SupervisorRunLifecycle::Resumable, None)
            }
            Ok(_) => {
                let refusal = resume_refusal(
                    &run_id,
                    SupervisorRunLifecycle::Interrupted,
                    ResumeCheckpointDenial::UnsupportedLifecycle,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )?;
                (SupervisorRunLifecycle::Interrupted, refusal.gate_denial)
            }
            Err(error)
                if error.to_string().contains("active elsewhere")
                    || error.to_string().contains("instance is active") =>
            {
                (SupervisorRunLifecycle::Active, None)
            }
            Err(_) => {
                let refusal = resume_refusal(
                    &run_id,
                    SupervisorRunLifecycle::Interrupted,
                    ResumeCheckpointDenial::IntegrityFailure,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    None,
                )?;
                (SupervisorRunLifecycle::Interrupted, refusal.gate_denial)
            }
        }
    };
    let run_dir = run
        .map(|run| run.path().to_path_buf())
        .unwrap_or_else(|| run_dir(repo, &run_id));
    let final_report_path = supervisor_final_report_path(&run_dir);
    let (heartbeats, operator_summary_exists) = if let Some(run) = run {
        run.verify()?;
        let heartbeats = crate::run_ops::read_heartbeat_ledger(run.path()).unwrap_or_default();
        let summary_exists =
            fs::symlink_metadata(run.path().join(crate::run_ops::OPERATOR_SUMMARY_RELATIVE))
                .is_ok_and(|metadata| metadata.is_file());
        run.verify()?;
        (heartbeats, summary_exists)
    } else {
        (Vec::new(), false)
    };
    Ok(SupervisorStatusReport {
        run_id,
        repo: PathBuf::from("."),
        run_dir: run_dir
            .strip_prefix(repo)
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| RunArtifactFamily::Supervise.run_root()),
        final_report_exists: final_report.is_some(),
        lifecycle,
        resume_gate_denial,
        operator_evidence,
        last_heartbeat: heartbeats.last().cloned(),
        heartbeat_count: heartbeats.len(),
        operator_summary_exists,
        final_report_path: final_report_path
            .strip_prefix(repo)
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| RunArtifactFamily::Supervise.final_report_relative_path()),
        final_report,
    })
}

pub fn collect_supervisor_run(
    repo: impl AsRef<Path>,
    run_id: RunId,
) -> Result<SupervisorCollectReport> {
    let repo = discover_repo_root(repo.as_ref())?;
    let run = resolve_supervisor_run(&repo, &run_id)?;
    let run_dir = run
        .as_ref()
        .map(|run| run.path().to_path_buf())
        .unwrap_or_else(|| run_dir(&repo, &run_id));
    let final_report_path = supervisor_final_report_path(&run_dir);
    let finalization_marker_present = crate::artifacts::finalization_marker_present(
        &repo,
        RunArtifactFamily::Supervise,
        &run_id,
    )?;
    if let Some(run) = run.as_ref().filter(|_| finalization_marker_present) {
        if let Ok(report) = read_marked_supervisor_report(&repo, &run_id, run) {
            if supervisor_final_report_is_current_contract(&report) {
                return Ok(SupervisorCollectReport::finalized(report));
            }
        }
        return supervisor_inconsistent_collect_report(&repo, &run_dir, &final_report_path, run_id);
    }
    let status = supervisor_status_snapshot(&repo, run_id.clone(), run.as_ref(), None)?;
    let lifecycle = status.lifecycle;
    let gate_denials = status.resume_gate_denial.into_iter().collect::<Vec<_>>();
    let (remaining_risk, next_safe_action) = match lifecycle {
        SupervisorRunLifecycle::Active => (
            "the supervise scheduler is still active and no finalized report exists".to_string(),
            "wait for the active scheduler or inspect status without starting a second run"
                .to_string(),
        ),
        SupervisorRunLifecycle::Resumable => (
            "the authenticated checkpoint can safely resume artifact finalization only".to_string(),
            format!(
                "from the selected repository root, run `mars resume {}` with the same global state selection",
                run_id.as_str()
            ),
        ),
        SupervisorRunLifecycle::Uncertain => (
            "an authenticated dispatch start lacks durable completion; repeating it could duplicate side effects".to_string(),
            "reconcile or explicitly abandon the uncertain attempt under a new identity; do not rerun it blindly".to_string(),
        ),
        SupervisorRunLifecycle::Interrupted => (
            "run artifacts are incomplete and the authenticated lifecycle is not safely resumable".to_string(),
            "inspect the typed checkpoint gate denial and start a new run only after reconciliation".to_string(),
        ),
        SupervisorRunLifecycle::Finalized => (
            "the finalized marker and report disagree".to_string(),
            "inspect authenticated artifact integrity before proceeding".to_string(),
        ),
    };

    let mut report = supervisor_collect_lifecycle_snapshot(
        &repo,
        &run_dir,
        &final_report_path,
        run_id,
        lifecycle,
        gate_denials,
        SupervisorCollectSnapshotNarrative {
            remaining_risk: &remaining_risk,
            next_safe_action: &next_safe_action,
            finding_message: "supervisor final report is missing",
        },
    );
    if lifecycle != SupervisorRunLifecycle::Active {
        if let Ok((_writer, snapshot)) = open_supervisor_checkpoint(&repo, &report.run_id) {
            if !snapshot.run_budget.dispatch_bindings.is_empty() {
                report.run_budget = Some(snapshot.run_budget);
            }
        }
    }
    let report = SupervisorCollectReport::lifecycle_snapshot(
        report,
        SupervisorCollectState::from_lifecycle(lifecycle),
    );
    Ok(report)
}

fn supervisor_final_report_is_current_contract(report: &SupervisorFinalReport) -> bool {
    report.version == SUPERVISOR_SCHEMA_VERSION
        && report.role == AgentRole::Supervisor
        && report.repo == Path::new(".")
        && !report.plan_file.as_os_str().is_empty()
        && report.plan_file != Path::new(SUPERVISOR_COLLECT_UNFINALIZED_PLAN_FILE)
        && report.run_lifecycle == SupervisorRunLifecycle::Finalized
        && report.role_economics_profile.is_some()
        && [
            AgentRole::Supervisor,
            AgentRole::ChildOrchestrator,
            AgentRole::Worker,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
        ]
        .iter()
        .all(|role| report.role_usage.contains_key(role))
        && report.publishable == report.accepted
        && (report.environment_failures.is_empty()
            || (!report.accepted && report.rejected && report.status == ReviewStatus::Failed))
}

fn supervisor_inconsistent_collect_report(
    repo: &Path,
    run_dir: &Path,
    final_report_path: &Path,
    run_id: RunId,
) -> Result<SupervisorCollectReport> {
    let gate_denial = GateDenial::new(
        run_id.as_str(),
        GateDenialReason::ResumeCheckpoint {
            denial: ResumeCheckpointDenial::IntegrityFailure,
        },
        VerifiedGateContext::new(
            run_id.as_str(),
            GateCheckSource::AuthenticatedCheckpoint,
            std::iter::empty::<&Path>(),
        )?,
    )?;
    let report = supervisor_collect_lifecycle_snapshot(
        repo,
        run_dir,
        final_report_path,
        run_id,
        SupervisorRunLifecycle::Finalized,
        vec![gate_denial],
        SupervisorCollectSnapshotNarrative {
            remaining_risk: "the finalized marker or its authenticated report is inconsistent",
            next_safe_action:
                "inspect and reconcile the authenticated finalized artifact before proceeding",
            finding_message: "supervisor finalized artifact is inconsistent",
        },
    );
    let report = SupervisorCollectReport::lifecycle_snapshot(
        report,
        SupervisorCollectState::InconsistentFinalized,
    );
    Ok(report)
}

struct SupervisorCollectSnapshotNarrative<'a> {
    remaining_risk: &'a str,
    next_safe_action: &'a str,
    finding_message: &'a str,
}

fn supervisor_collect_lifecycle_snapshot(
    repo: &Path,
    run_dir: &Path,
    final_report_path: &Path,
    run_id: RunId,
    lifecycle: SupervisorRunLifecycle,
    gate_denials: Vec<GateDenial>,
    narrative: SupervisorCollectSnapshotNarrative<'_>,
) -> SupervisorFinalReport {
    let relative_final_report_path = final_report_path
        .strip_prefix(repo)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| RunArtifactFamily::Supervise.final_report_relative_path());
    SupervisorFinalReport {
        version: SUPERVISOR_SCHEMA_VERSION,
        run_id,
        role: AgentRole::Supervisor,
        repo: PathBuf::from("."),
        plan_file: PathBuf::from(SUPERVISOR_COLLECT_UNFINALIZED_PLAN_FILE),
        run_dir: run_dir
            .strip_prefix(repo)
            .map(Path::to_path_buf)
            .unwrap_or_else(|_| RunArtifactFamily::Supervise.run_root()),
        runtime: SupervisorRuntime::Codex,
        publishable: false,
        success: false,
        accepted: false,
        rejected: true,
        status: ReviewStatus::Missing,
        run_lifecycle: lifecycle,
        evidence_only_reaudit: None,
        assigned_paths: Vec::new(),
        semantic_symbols: Vec::new(),
        semantic_modules: Vec::new(),
        claim_tokens: Vec::new(),
        semantic_intent_tokens: Vec::new(),
        role_economics_profile: None,
        run_budget: None,
        role_usage: BTreeMap::new(),
        review_lens_usage: Vec::new(),
        review_lens_total_usage: None,
        review_lens_total_cost_usd: None,
        total_usage: None,
        total_cost_usd: None,
        supervisor_own_usage: None,
        usage_complete: false,
        commands_run: Vec::new(),
        environment_failures: Vec::new(),
        sandbox_denials: Vec::new(),
        gate_denials,
        pre_action_review_metrics: Vec::new(),
        gate_correction_outcomes: Vec::new(),
        autonomy_kpis: AutonomyKpiReport::default(),
        files_changed: Vec::new(),
        validation_results: Vec::new(),
        findings: vec![Finding {
            severity: FindingSeverity::Error,
            message: narrative.finding_message.to_string(),
            paths: vec![relative_final_report_path],
        }],
        bloated_file_flags: Vec::new(),
        decomposition_candidates: Vec::new(),
        generated_follow_up_tasks: Vec::new(),
        assignment_traceability: Vec::new(),
        coverage_gaps: Vec::new(),
        breaker_trip: None,
        orchestrator_reports: Vec::new(),
        released_claims: Vec::new(),
        release_errors: Vec::new(),
        released_semantic_intents: Vec::new(),
        semantic_release_errors: Vec::new(),
        remaining_risk: narrative.remaining_risk.to_string(),
        next_safe_action: narrative.next_safe_action.to_string(),
        executable: Some(crate::build_identity::ExecutableBuildIdentity::compiled()),
    }
}

pub fn verified_megafile_decomposition_evidence(
    repo: impl AsRef<Path>,
    run_id: RunId,
    orchestrator_id: &str,
    target_path: &Path,
    candidate_changed_paths: &[PathBuf],
) -> Result<VerifiedMegafileDecompositionEvidence> {
    let repo = discover_repo_root(repo.as_ref())?;
    let normalized_target = normalize_report_target_path(
        Some(target_path.to_path_buf()),
        "megafile decomposition target",
    )?
    .context("megafile decomposition target is required")?;
    let normalized_candidate_paths =
        normalize_paths(candidate_changed_paths.to_vec()).context("candidate paths are invalid")?;
    if normalized_candidate_paths.is_empty() {
        bail!("candidate has no changed paths");
    }
    let report = read_finalized_supervisor_report(&repo, &run_id)?
        .with_context(|| format!("supervisor run '{}' is not finalized", run_id.as_str()))?;
    if report.runtime != SupervisorRuntime::Codex
        || !report.publishable
        || !report.success
        || !report.accepted
        || report.rejected
        || report.status != ReviewStatus::Succeeded
        || report.breaker_trip.is_some()
        || !report.release_errors.is_empty()
        || !report.semantic_release_errors.is_empty()
    {
        bail!(
            "supervisor run '{}' is not accepted successful publishable evidence",
            run_id.as_str()
        );
    }
    let normalized_supervisor_paths = normalize_paths(report.files_changed.clone())
        .context("supervisor files_changed invalid")?;
    if normalized_supervisor_paths != normalized_candidate_paths {
        bail!(
            "supervisor run '{}' files_changed does not exactly match the merge candidate",
            run_id.as_str()
        );
    }

    let matching_children = report
        .orchestrator_reports
        .iter()
        .filter(|child| child.id == orchestrator_id)
        .collect::<Vec<_>>();
    let child = match matching_children.as_slice() {
        [child] => *child,
        [] => bail!(
            "supervisor run '{}' has no child orchestrator report for merge candidate agent '{}'",
            run_id.as_str(),
            orchestrator_id
        ),
        _ => bail!(
            "supervisor run '{}' has ambiguous child orchestrator reports for merge candidate agent '{}'",
            run_id.as_str(),
            orchestrator_id
        ),
    };
    if child.role != AgentRole::ChildOrchestrator || report_failed(child) {
        bail!(
            "child orchestrator '{}' is not accepted successful evidence",
            orchestrator_id
        );
    }
    let normalized_child_paths =
        normalize_paths(child.files_changed.clone()).context("child files_changed invalid")?;
    if normalized_child_paths != normalized_candidate_paths {
        bail!(
            "child orchestrator '{}' files_changed does not exactly match the merge candidate",
            orchestrator_id
        );
    }

    let mut matching_workers = Vec::new();
    for worker in &child.worker_reports {
        if worker.assignment_kind != AssignmentKind::MegafileDecomposition {
            continue;
        }
        let worker_target =
            normalize_report_target_path(worker.target_path.clone(), "worker target_path")?;
        if worker_target.as_ref() == Some(&normalized_target) {
            matching_workers.push(worker);
        }
    }
    let worker = match matching_workers.as_slice() {
        [worker] => *worker,
        [] => bail!(
            "child orchestrator '{}' has no megafile_decomposition worker for exact target '{}'",
            orchestrator_id,
            normalized_target.display()
        ),
        _ => bail!(
            "child orchestrator '{}' has ambiguous megafile_decomposition workers for exact target '{}'",
            orchestrator_id,
            normalized_target.display()
        ),
    };
    // The authenticated finalized parent and covering Auditor supply acceptance;
    // the Worker's raw bit supplies neither review authority nor technical success.
    if worker.role != AgentRole::Worker
        || decomposition_worker_technical_failure(worker)
        || worker.no_further_delegation != Some(true)
    {
        bail!(
            "megafile_decomposition worker '{}' is not technically successful terminal evidence",
            worker.id
        );
    }
    let completion = worker
        .decomposition_completion
        .clone()
        .map(normalize_decomposition_completion)
        .transpose()?
        .context("accepted megafile_decomposition worker omitted completion evidence")?;
    if completion.target_path != normalized_target {
        bail!("worker decomposition completion target does not match the merge target");
    }
    let supervisor_candidate_binding = completion
        .supervisor_candidate_binding
        .clone()
        .context(
            "accepted megafile_decomposition worker evidence is missing the supervisor-inspected candidate binding",
        )?;
    if supervisor_candidate_binding.agent_id != child.id {
        bail!(
            "supervisor-inspected decomposition candidate binding agent '{}' does not match child orchestrator '{}'",
            supervisor_candidate_binding.agent_id,
            child.id
        );
    }
    let worker_paths =
        normalize_paths(worker.files_changed.clone()).context("worker files_changed invalid")?;
    let expected_decomposition_paths = std::iter::once(completion.target_path.clone())
        .chain(completion.replacement_paths.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if worker_paths != expected_decomposition_paths {
        bail!(
            "worker files_changed must exactly equal the decomposition target plus evidence-bound replacement paths"
        );
    }
    if normalized_candidate_paths != expected_decomposition_paths {
        bail!(
            "merge candidate changed paths must exactly equal the decomposition target plus evidence-bound replacement paths"
        );
    }

    let child_completions = child
        .decomposition_completions
        .iter()
        .cloned()
        .map(normalize_decomposition_completion)
        .collect::<Result<BTreeSet<_>>>()?;
    if !child_completions.contains(&completion) {
        bail!("child orchestrator omitted the accepted worker decomposition completion");
    }
    let final_completions = report
        .decomposition_candidates
        .iter()
        .cloned()
        .map(normalize_decomposition_completion)
        .collect::<Result<BTreeSet<_>>>()?;
    if !final_completions.contains(&completion) {
        bail!("supervisor final report omitted the accepted decomposition completion");
    }

    let expected_auditor_id = format!("{}-review-auditor", child.id);
    let expected_lens_auditor_prefix = format!("{}-review-auditor-lens-", child.id);
    let audit = child
        .audit_reports
        .iter()
        .find(|audit| {
            (audit.id == expected_auditor_id || audit.id.starts_with(&expected_lens_auditor_prefix))
                && audit.role == AgentRole::Auditor
                && !report_failed(*audit)
                && audit.no_further_delegation == Some(true)
                && audit.read_only
                && !audit.commands_run.is_empty()
                && !audit.validation_results.is_empty()
                && !audit.validation_results.iter().any(validation_failed)
                && audit.reviewed_worker_ids.iter().any(|id| id == &worker.id)
        })
        .context("accepted parent review-auditor evidence is missing")?;
    let reviewed_paths = audit
        .reviewed_paths
        .iter()
        .filter_map(|path| normalize_repo_relative_path(path).ok())
        .collect::<BTreeSet<_>>();
    let missing_audit_paths = normalized_candidate_paths
        .iter()
        .filter(|required| {
            !reviewed_paths
                .iter()
                .any(|reviewed| path_is_covered_by_claim(required, reviewed))
        })
        .cloned()
        .collect::<Vec<_>>();
    if !missing_audit_paths.is_empty() {
        bail!(
            "parent review-auditor evidence does not cover exact candidate paths: {}",
            display_paths(&missing_audit_paths)
        );
    }

    Ok(VerifiedMegafileDecompositionEvidence {
        run_id,
        orchestrator_id: child.id.clone(),
        worker_id: worker.id.clone(),
        target_path: completion.target_path,
        replacement_paths: completion.replacement_paths,
        supervisor_candidate_binding,
    })
}

#[cfg(test)]
pub(super) mod generated_terminal_worker_tests {
    use super::*;

    fn ordinary_proposal() -> planning::TaskDecompositionProposal {
        let task = "Update alpha behavior.";
        serde_json::from_value(json!({
            "fragments": [{"id": "fragment-001", "text": task}],
            "assignments": [{
                "id": "alpha", "task": task, "fragment_ids": ["fragment-001"],
                "assigned_paths": ["src/alpha.rs"],
                "semantic_symbols": ["crate::alpha::run"], "semantic_modules": ["crate::alpha"]
            }],
            "diagnostics": {}, "disjointness": {"disjoint": true}
        }))
        .expect("proposal fixture")
    }

    pub(in crate::supervise) fn generated_plans_for_gate_tests() -> Vec<SupervisorPlan> {
        let proposal = ordinary_proposal();
        let loaded = supervisor_plan_and_consultant_from_goal_spec_proposal(
            "",
            "Update alpha behavior.",
            None,
            proposal.clone(),
            None,
        )
        .expect("goal lowering");
        let mut plans = vec![loaded.plan.clone()];
        let leaf = planning::ProviderTaskAssignmentTree::from(proposal.assignments[0].clone());
        let mut root = leaf.clone();
        root.id = "parent".to_string();
        root.child_assignments = vec![leaf.clone()];
        for node in [root, leaf] {
            let mut plan = loaded.plan.clone();
            plan.assignments.clear();
            let mut metadata = loaded.plan_metadata.clone();
            metadata.assignment_schedule.clear();
            metadata.spec_fragment_ids_by_assignment.clear();
            lower_provider_assignment_tree(
                &node,
                None,
                MIN_SUPERVISOR_DEPTH,
                &mut plan.assignments,
                &mut metadata.assignment_schedule,
                &mut metadata.spec_fragment_ids_by_assignment,
                &mut BTreeSet::new(),
                &mut plan.max_depth,
            )
            .expect("provider lowering");
            plans.push(
                validate_supervisor_plan_in_repo(plan, metadata, None)
                    .expect("validate provider plan")
                    .0,
            );
        }
        plans
    }

    #[test]
    fn generated_gate_budget_round_trips_but_omitted_document_budget_stays_zero() {
        let loaded = supervisor_plan_and_consultant_from_goal_spec_proposal(
            "",
            "Update alpha behavior.",
            None,
            ordinary_proposal(),
            None,
        )
        .expect("generate goal plan");
        assert_eq!(loaded.plan.max_gate_corrections, 2);
        assert!(loaded.plan.max_gate_corrections < MAX_GATE_CORRECTIONS_LIMIT);
        assert_eq!(loaded.plan.max_child_retries, 0);

        let mut document = serde_json::to_value(&loaded.plan).expect("serialize generated plan");
        assert_eq!(document["max_gate_corrections"], 2);
        let decoded: SupervisorPlan =
            serde_json::from_value(document.clone()).expect("decode generated plan");
        assert_eq!(decoded.max_gate_corrections, 2);

        document
            .as_object_mut()
            .expect("plan object")
            .remove("max_gate_corrections");
        let decoded: SupervisorPlan =
            serde_json::from_value(document).expect("decode hand-authored plan without budget");
        assert_eq!(decoded.max_gate_corrections, 0);
        assert_eq!(decoded.max_child_retries, 0);
    }

    #[cfg(unix)]
    #[test]
    fn goal_generated_budget_authorizes_mocked_auditor_repair() -> Result<()> {
        let (_owner, repo) = super::super::tests::injected_repository();
        let generated = supervisor_plan_and_consultant_from_goal_spec_proposal(
            "",
            "Update alpha behavior.",
            None,
            ordinary_proposal(),
            Some(&repo),
        )?;
        let [worker] = generated.plan.assignments.as_slice() else {
            bail!("fixture must lower to a direct Worker");
        };
        let run_id = RunId::new("goal-generated-mocked-repair")?;
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "goal-generated-correction-test",
        )?;
        let mut journal = Some(OrchestrationEventJournal::new(
            "goal-generated-correction-fixture",
            run_id.as_str(),
        ));
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });

        // The lens rejection and successful repair are injected at the gate boundary.
        let denial = GateDenial::new(
            gate_correlation_id(&worker.id, 1),
            GateDenialReason::AuditorRepair {
                rejection: AuditorRejectionKind::ImplementationDefect,
            },
            VerifiedGateContext::new(&worker.id, GateCheckSource::Auditor, &worker.assigned_paths)?,
        )?;
        let mut tracker = GateCorrectionTracker::new(generated.plan.max_gate_corrections);
        let authorized = tracker.authorize(
            denial.clone(),
            &artifacts,
            &worker.id,
            run_id.as_str(),
            &mut Vec::new(),
        )?;
        assert_eq!(authorized, Some(denial));
        tracker.self_corrected(&artifacts, &worker.id, run_id.as_str())?;
        let [outcome] = tracker.outcomes.as_slice() else {
            bail!("expected one terminal correction outcome");
        };
        assert_eq!(outcome.correction_attempts, 1);
        assert_eq!(
            outcome.terminal_class,
            GateCorrectionTerminalClass::SelfCorrected
        );
        Ok(())
    }

    #[test]
    fn generated_leaf_lowering_preserves_scope_schedule_models_and_review() {
        let task = "Update alpha behavior.";
        let proposal = ordinary_proposal();
        let mut loaded = supervisor_plan_and_consultant_from_goal_spec_proposal(
            "",
            task,
            None,
            proposal.clone(),
            None,
        )
        .expect("lower ordinary goal proposal without repository inventory");
        assert_eq!(
            loaded.plan.assignments[0].role,
            AgentRole::ChildOrchestrator
        );
        assert_eq!(loaded.plan.assignments[0].phase, AssignmentPhase::Planning);
        assert!(loaded.assignment_metadata.workers.is_empty());
        let worker = &loaded.plan.assignments[1];
        assert_eq!(worker.role, AgentRole::Worker);
        assert_eq!(
            worker.role_category,
            Some(RoleCategory::NonDelegatingTerminalWorker)
        );
        assert_eq!(worker.phase, AssignmentPhase::Execution);
        assert!(worker.worker_assignments.is_empty());
        assert_eq!(
            worker.assigned_paths,
            proposal.assignments[0].assigned_paths
        );
        assert_eq!(
            worker.semantic_symbols,
            proposal.assignments[0].semantic_symbols
        );
        assert_eq!(
            worker.semantic_modules,
            proposal.assignments[0].semantic_modules
        );
        assert_eq!(worker.task.as_deref(), Some(task));
        assert_eq!(
            loaded.plan_metadata.assignment_schedule[1],
            AssignmentScheduleEntry {
                assignment_id: "alpha".to_string(),
                parent_assignment_id: Some("alpha-planning".to_string()),
                depth: 3,
                flattened_index: 1,
            }
        );
        assert_eq!(
            loaded.plan.review_lenses,
            default_supervisor_review_lenses()
        );
        assert_eq!(
            loaded.plan.review_aggregation_policy,
            ReviewAggregationPolicy::AllMustAccept
        );
        assert_eq!(
            loaded.plan.max_gate_corrections,
            GENERATED_PLAN_MAX_GATE_CORRECTIONS
        );
        loaded.plan.role_models.insert(
            AgentRole::Worker,
            RoleModelSelection {
                model: Some("grok-4.6".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let resolved = runtime_resolved_prompt_plan(
            &loaded.plan,
            &loaded.plan.assignments[1],
            SupervisorRuntime::Grok,
            SupervisorRuntime::Grok,
            &RuntimeModelCatalog::OperatorDeclared,
        )
        .expect("resolve generated worker model");
        assert_eq!(
            effective_role_model_selection(&resolved, AgentRole::Worker),
            loaded.plan.role_models[&AgentRole::Worker]
        );

        let leaf = planning::ProviderTaskAssignmentTree::from(proposal.assignments[0].clone());
        let mut root = leaf.clone();
        root.id = "parent".to_string();
        root.child_assignments = vec![leaf.clone()];
        // Cover both recursive providers and the accepted flat forest-of-leaves shape.
        for node in [root, leaf] {
            let mut assignments = Vec::new();
            let mut schedule = Vec::new();
            let mut fragments = BTreeMap::new();
            let mut current_fragments = BTreeSet::new();
            let mut depth = MIN_SUPERVISOR_DEPTH;
            lower_provider_assignment_tree(
                &node,
                None,
                MIN_SUPERVISOR_DEPTH,
                &mut assignments,
                &mut schedule,
                &mut fragments,
                &mut current_fragments,
                &mut depth,
            )
            .expect("lower provider tree");
            let worker = assignments.last().expect("provider leaf");
            assert_eq!(
                worker,
                &OrchestratorAssignment {
                    notes: None,
                    ..loaded.plan.assignments[1].clone()
                }
            );
            assert_eq!(fragments["alpha"], vec!["fragment-001"]);
            assert_eq!(
                current_fragments,
                BTreeSet::from(["fragment-001".to_string()])
            );
            if assignments.len() == 2 {
                assert_eq!(assignments[0].role, AgentRole::ChildOrchestrator);
                assert_eq!(assignments[0].phase, AssignmentPhase::Planning);
                assert!(assignments[0].worker_assignments.is_empty());
                assert_eq!(schedule[1].parent_assignment_id.as_deref(), Some("parent"));
                assert_eq!(schedule[1].depth, 3);
                assert_eq!(schedule[1].flattened_index, 1);
            } else {
                assert!(schedule[0].parent_assignment_id.is_none());
                assert_eq!(depth, 2);
            }
            let mut plan = loaded.plan.clone();
            plan.assignments = assignments;
            let metadata = SupervisorPlanMetadata {
                assignment_schedule: schedule,
                spec_fragment_ids_by_assignment: fragments,
                ..loaded.plan_metadata.clone()
            };
            validate_supervisor_plan_in_repo(plan, metadata, None)
                .expect("provider terminal tree retains plan validation");
        }
    }
}

#[cfg(test)]
mod diagnostics_emission_tests {
    use super::*;
    use git2::Signature;
    use tempfile::TempDir;

    fn commit_all(repo: &git2::Repository, message: &str) {
        let mut index = repo.index().expect("index");
        index
            .add_all(["*"], git2::IndexAddOption::DEFAULT, None)
            .expect("stage");
        index.write().expect("write index");
        let tree_id = index.write_tree().expect("tree");
        let tree = repo.find_tree(tree_id).expect("find tree");
        let signature = Signature::now("mars test", "mars-test@example.invalid").expect("sig");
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
        .expect("commit");
    }

    fn nested_planning_repo() -> (TempDir, PathBuf) {
        let temp = TempDir::new().expect("tempdir");
        let repo_path = temp.path().join("repo");
        fs::create_dir_all(repo_path.join("src")).expect("src");
        fs::write(repo_path.join("README.md"), "hello\n").expect("readme");
        fs::write(repo_path.join("src/lib.rs"), "pub fn ok() {}\n").expect("lib");
        let repo = git2::Repository::init(&repo_path).expect("init");
        commit_all(&repo, "outer");
        for boundary in [
            "zeta/nested",
            "alpha/nested",
            "middle/nested",
            "beta/nested",
        ] {
            let nested_path = repo_path.join(boundary);
            fs::create_dir_all(nested_path.join("src")).expect("nested src");
            fs::write(
                nested_path.join("src/excluded.rs"),
                "pub fn nested_only() {}\n",
            )
            .expect("excluded");
            let nested = git2::Repository::init(&nested_path).expect("nested init");
            commit_all(&nested, "nested");
        }
        (temp, repo_path)
    }

    #[test]
    fn existing_file_edit_verification_task_parser_is_exact_and_unambiguous() {
        let target = Path::new("README.md");
        for exact_literal_edit in [
            "In README.md, replace the old line with exactly: replacement. Verify the result with git diff --check and confirm README.md contains exactly that line.",
            "In `README.md`, replace the entire contents with exactly one line: replacement. Verify the result with git diff --check and confirm that `README.md` contains exactly that line.",
        ] {
            assert!(
                explicit_existing_file_edit_verification_task(exact_literal_edit, target),
                "failed to recognize exact literal edit: {exact_literal_edit}"
            );
        }

        for untrusted_or_ambiguous in [
            "Update README.md.",
            "In README.md, replace the old line and confirm README.md contains exactly that line.",
            "In README.md, replace something. Verify the result with git diff --check and confirm README.md contains exactly that line.",
            "In README.md, replace the old line with exactly: . Verify the result with git diff --check and confirm README.md contains exactly that line.",
            "In README.md, replace the entire contents with exactly one line: ``. Verify the result with git diff --check and confirm README.md contains exactly that line.",
            "In README.md, replace the old line with exactly: first, then replace it with exactly: second. Verify the result with git diff --check and confirm README.md contains exactly that line.",
            "In README.md, replace the entire contents with exactly one line: first, then replace the old line with exactly: second. Verify the result with git diff --check and confirm README.md contains exactly that line.",
            "In README.md, replace the old line. Verify with git diff --check.",
            "In OTHER.md, replace the old line. Verify with git diff --check and confirm OTHER.md contains exactly that line.",
            "In OTHER.md, replace the old line with exactly: replacement. Verify the result with git diff --check and confirm README.md contains exactly that line.",
            "In README.md, replace the old line with exactly: replacement. Verify the result with git diff --check and confirm OTHER.md contains exactly that line.",
            "In README.md, replace the old line. Run git diff --check twice: git diff --check, then confirm README.md contains exactly that line.",
            "In README.md, replace the old line with exactly: replacement. Verify the result with git diff --check and confirm README.md contains exactly that line, then confirm README.md contains exactly that line.",
            "In README.md, replace the old line with exactly: replacement. Verify the result with git diff --check and confirm README.md contains exactly that line. Verify the result with git diff --check and confirm README.md contains exactly that line.",
        ] {
            assert!(
                !explicit_existing_file_edit_verification_task(untrusted_or_ambiguous, target),
                "unexpectedly recognized: {untrusted_or_ambiguous}"
            );
        }
    }

    #[test]
    fn existing_file_edit_rust_test_contract_fallback_is_fail_closed() {
        const TARGET: &str = "src/process_runner/part3.rs";
        const TEST_PATH: &str =
            "process_runner::tests::stuck_owned_io_thread_aborts_instead_of_detaching";
        let target = Path::new(TARGET);
        let edit_task = format!(
            "Edit only the existing file {TARGET}. Change OwnedIoThread::finish so cfg(test) uses \
             TestIoFinalizationClock and cfg(not(test)) uses RealIoThreadClock, matching \
             finish_child_io. Do not alter THREAD_JOIN_GRACE, production behavior, or any other \
             file. "
        );
        let accepted = format!(
            "{edit_task}The existing exact test {TEST_PATH} is the verification contract. Run \
             that exact test, commit the one-file change, and report the commit."
        );

        assert_eq!(
            existing_file_task_paths(&[
                "Run that exact test, commit the one-file change, and report the commit"
            ]),
            Some(Vec::new()),
            "noun change in the final clause must not create a path"
        );

        for positive_directive in ["Edit", "Change", "Update"] {
            let task = accepted.replacen("Edit", positive_directive, 1);
            assert!(
                explicit_existing_file_edit_verification_task(&task, target),
                "failed to recognize positive {positive_directive} directive"
            );
        }

        for appended in [
            "Update Makefile.",
            "Also inspect Makefile.",
            "Also inspect `Dockerfile`.",
            "Do not modify src/process_runner/part3.rs.",
            "Modify src/process_runner/part3.rs when needed.",
            "Never run the test.",
            "Also inspect src/other.rs.",
            "Also inspect `src/other.rs`.",
            "Also inspect README.md.",
            "Also inspect \"README.md\".",
            "Also inspect src/process_runner/part3.rs.",
        ] {
            let task = format!("{accepted} {appended}");
            assert!(
                !explicit_existing_file_edit_verification_task(&task, target),
                "unexpectedly accepted appended clause: {appended}"
            );
        }

        for alternate_edit_verb in ["Modify", "Alter", "Touch", "Patch", "Rewrite"] {
            let task = accepted.replacen("Edit", alternate_edit_verb, 1);
            assert!(
                !explicit_existing_file_edit_verification_task(&task, target),
                "unexpectedly accepted {alternate_edit_verb} as the positive directive"
            );
        }

        for rejected_verification_clause in [
            "Do not run the test.",
            "Dont run the test.",
            "Not running the test is acceptable.",
            "No test execution is required.",
            "Never run the test.",
            "Verify without running the test.",
            "Skip the test.",
            "If needed, run the test.",
            "Unless convenient, skip the test.",
            "When practical, run the test.",
            "Maybe run the test.",
            "Optionally run the test.",
            "You may run the test.",
            "You might run the test.",
            "You could run the test.",
        ] {
            let task = format!("{accepted} {rejected_verification_clause}");
            assert!(
                !explicit_existing_file_edit_verification_task(&task, target),
                "unexpectedly accepted qualified verification: {rejected_verification_clause}"
            );
        }

        for generic_contract in [
            "Cargo test is the verification contract.",
            "Git status is the verification contract.",
            "Run tests is the verification contract.",
            "Execute tests is the verification contract.",
            "A command is the verification contract.",
        ] {
            let task = format!("{edit_task}{generic_contract}");
            assert!(
                !explicit_existing_file_edit_verification_task(&task, target),
                "unexpectedly accepted generic contract: {generic_contract}"
            );
        }

        assert!(
            !explicit_existing_file_edit_verification_task(&edit_task, target),
            "accepted a task with no verification contract"
        );
        let same_clause = format!(
            "Edit only the existing file {TARGET} and {TEST_PATH} is the verification contract."
        );
        assert!(
            !explicit_existing_file_edit_verification_task(&same_clause, target),
            "accepted an edit and contract in the same clause"
        );
        let unbalanced_quote = format!("{accepted} Also inspect \"src/other.rs.");
        assert!(
            !explicit_existing_file_edit_verification_task(&unbalanced_quote, target),
            "accepted an unbalanced quoted path"
        );

        for malformed_test_path in [
            "process_runner",
            "process_runner::tests::",
            "process_runner:tests::stuck_owned_io_thread",
            "process_runner::tests::stuck-owned-io-thread",
            "process_runner::tests::stuck_owned_io_thread()",
            "::process_runner::tests::stuck_owned_io_thread",
            "process_runner::tests::<stuck_owned_io_thread>",
        ] {
            let task = format!(
                "{edit_task}The existing exact test {malformed_test_path} is the exact \
                 verification contract."
            );
            assert!(
                !explicit_existing_file_edit_verification_task(&task, target),
                "unexpectedly accepted malformed Rust test path: {malformed_test_path}"
            );
        }
    }

    #[test]
    fn goal_derived_plan_preserves_sorted_nested_boundary_diagnostics() {
        let (_temp, repo_path) = nested_planning_repo();
        let document = supervisor_plan_document_from_goal_spec(
            &repo_path,
            "Update README.md",
            "Keep src/lib.rs working.",
        )
        .expect("plan nested repository");
        let diagnostics = document
            .get("path_proposal")
            .expect("path_proposal must be first-class");
        assert_eq!(diagnostics["degraded"], false);
        let notes = diagnostics["notes"]
            .as_array()
            .expect("notes")
            .iter()
            .map(|note| note.as_str().expect("note").to_string())
            .collect::<Vec<_>>();
        assert!(
            notes.iter().any(|note| {
                note.contains("showing first 3 sorted paths")
                    && note.contains("alpha/nested")
                    && note.contains("beta/nested")
                    && note.contains("middle/nested")
                    && !note.contains("zeta/nested")
            }),
            "sorted bounded notes missing: {notes:?}"
        );
        let assignment_tasks = document["assignments"]
            .as_array()
            .expect("assignments")
            .iter()
            .filter_map(|assignment| assignment["task"].as_str())
            .collect::<Vec<_>>();
        assert!(assignment_tasks
            .iter()
            .all(|task| !task.contains("Planning inventory diagnostics:")));

        let nested_workers = document["assignments"]
            .as_array()
            .expect("assignments")
            .iter()
            .flat_map(|assignment| {
                assignment["worker_assignments"]
                    .as_array()
                    .expect("worker_assignments")
                    .iter()
            })
            .collect::<Vec<_>>();
        assert!(!nested_workers.is_empty());
        assert!(nested_workers
            .iter()
            .all(|worker| worker["kind"] == "ordinary"));

        let serialized = serde_json::to_string(&document).expect("serialize");
        let reloaded = parse_supervisor_plan_with_consultant(&serialized).expect("reload");
        let round_trip = supervisor_plan_value(
            &reloaded.plan,
            &reloaded.consultant,
            &reloaded.assignment_metadata,
            &reloaded.plan_metadata,
        )
        .expect("re-emit");
        assert_eq!(round_trip["path_proposal"], document["path_proposal"]);
        assert_eq!(round_trip["path_proposal"]["degraded"], false);
        assert_eq!(round_trip["assignments"], document["assignments"]);
        assert_eq!(
            document["run_budget"]["role_token_reservations"]["child_orchestrator"],
            CONSERVATIVE_GENERATED_ROLE_RESERVATION_TOKENS
        );
        assert_eq!(
            document["run_budget"]["role_token_reservations"]["worker"],
            CONSERVATIVE_GENERATED_ROLE_RESERVATION_TOKENS
        );
        assert_eq!(
            document["run_budget"]["role_token_reservations"]["auditor"],
            CONSERVATIVE_GENERATED_ROLE_RESERVATION_TOKENS
        );
    }

    #[test]
    fn inventory_failure_envelope_keeps_error_chain() {
        let error = anyhow::anyhow!("bounded-status rejects Git object alternates")
            .context("repository inventory failed");
        let envelope = supervisor_plan_error_envelope(&error);
        assert!(!envelope.success);
        assert_eq!(envelope.status, "error");
        assert!(envelope.error.contains("repository inventory failed"));
        assert!(envelope
            .causes
            .iter()
            .any(|cause| cause.contains("bounded-status rejects Git object alternates")));
        let value = serde_json::to_value(&envelope).expect("serialize envelope");
        assert_eq!(value["success"], false);
        assert_eq!(value["status"], "error");
    }

    fn fixture_plan_json(role_category: &str, selection_source: Option<&str>) -> String {
        let selection = match selection_source {
            Some(source) => format!(r#", "selection_source": "{source}""#),
            None => String::new(),
        };
        format!(
            r#"{{
                "version": 1,
                "task": "fixture",
                "max_depth": 2,
                "max_child_assignments": 1,
                "assignments": [{{
                    "id": "child-a",
                    "phase": "execution",
                    "role": "child_orchestrator",
                    "role_category": "{role_category}"{selection},
                    "assigned_paths": ["README.md"],
                    "worker_assignments": [{{
                        "id": "child-a-worker",
                        "role": "worker",
                        "assigned_paths": ["README.md"]
                    }}]
                }}],
                "assignment_schedule": [{{
                    "assignment_id": "child-a",
                    "depth": 2,
                    "flattened_index": 0
                }}]
            }}"#
        )
    }

    #[test]
    fn plan_api_records_operator_category_override_and_keeps_automatic_default() {
        let automatic = parse_supervisor_plan_with_consultant(&fixture_plan_json(
            "delegating_coordinator",
            None,
        ))
        .expect("automatic plan");
        let assignment = &automatic.plan.assignments[0];
        assert_eq!(
            assignment.effective_role_category(),
            RoleCategory::DelegatingCoordinator
        );
        assert_ne!(
            assignment.selection_source,
            Some(AssignmentSelectionSource::OperatorOverride)
        );
        assert!(!assignment.category_is_operator_override());
        assert_eq!(
            assignment.worker_assignments[0].effective_role_category(),
            RoleCategory::NonDelegatingTerminalWorker
        );

        let overridden = parse_supervisor_plan_with_consultant(&fixture_plan_json(
            "read_only_researcher",
            Some("operator_override"),
        ))
        .expect("override plan");
        let assignment = &overridden.plan.assignments[0];
        assert_eq!(
            assignment.effective_role_category(),
            RoleCategory::ReadOnlyResearcher
        );
        assert_eq!(
            assignment.selection_source,
            Some(AssignmentSelectionSource::OperatorOverride)
        );
        assert!(assignment.category_is_operator_override());

        let implied = parse_supervisor_plan_with_consultant(&fixture_plan_json(
            "non_delegating_terminal_worker",
            None,
        ))
        .expect("implied override");
        let assignment = &implied.plan.assignments[0];
        assert_eq!(
            assignment.effective_role_category(),
            RoleCategory::NonDelegatingTerminalWorker
        );
        assert_eq!(
            assignment.selection_source,
            Some(AssignmentSelectionSource::OperatorOverride)
        );
    }

    #[test]
    fn plan_api_emits_non_default_coordination_depth_as_planner_output() {
        let document = r#"{
            "version": 1,
            "task": "three-layer topology",
            "max_depth": 4,
            "max_child_assignments": 3,
            "assignments": [{
                "id": "layer-0",
                "phase": "planning",
                "role": "child_orchestrator",
                "assigned_paths": ["README.md"],
                "worker_assignments": [],
                "child_assignments": [{
                    "id": "layer-1",
                    "phase": "execution",
                    "role": "child_orchestrator",
                    "assigned_paths": ["README.md"],
                    "worker_assignments": [],
                    "child_assignments": [{
                        "id": "layer-2",
                        "phase": "execution",
                        "role": "child_orchestrator",
                        "assigned_paths": ["src/lib.rs"],
                        "worker_assignments": []
                    }]
                }]
            }]
        }"#;
        let loaded = parse_supervisor_plan_with_consultant(document).expect("three-layer plan");
        let topology = coordination_topology_from_plan(
            &loaded.plan,
            &loaded.plan_metadata.assignment_schedule,
        );
        assert_eq!(topology.derived_coordination_depth, 3);
        assert_eq!(topology.planned_max_depth, 4);
        assert!(
            topology.derived_coordination_depth > 2,
            "fixture must be a non-default coordination depth, got {topology:?}"
        );

        let emitted = supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )
        .expect("emit topology");
        assert_eq!(
            emitted["coordination_topology"]["derived_coordination_depth"],
            3
        );
        assert_eq!(
            emitted["coordination_topology"]["caller_selected_coordination_depth"],
            topology.caller_selected_coordination_depth
        );
        assert_ne!(
            emitted["coordination_topology"]["derived_coordination_depth"], emitted["max_depth"],
            "derived depth is planner output, not a copy of operator max_depth"
        );
    }
}

#[cfg(test)]
mod decision_ref_live_reparse_tests {
    use super::*;
    #[cfg(unix)]
    use crate::artifacts::{ArtifactFileDisposition, ArtifactRunWriter, RunArtifactFamily};
    use crate::decision_claim::{DecisionRegistry, DecisionScope};
    use crate::decision_ref::{check_decision_ref, DecisionRef, DecisionRefError};
    use crate::decision_store::{DecisionStore, DECISION_STORE_STATE_NAMESPACE};
    use std::fs;

    fn cited_assignment_plan_json() -> String {
        serde_json::json!({
            "version": 1,
            "task": "decision-ref live re-parse fixture",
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
        })
        .to_string()
    }

    fn empty_ref_assignment_plan_json() -> String {
        serde_json::json!({
            "version": 1,
            "task": "decision-ref live re-parse fixture",
            "max_depth": 2,
            "max_child_assignments": 1,
            "assignments": [{
                "id": "child-a",
                "phase": "execution",
                "role": "child_orchestrator",
                "assigned_paths": ["README.md"],
                "worker_assignments": []
            }],
            "assignment_schedule": [{
                "assignment_id": "child-a",
                "depth": 2,
                "flattened_index": 0
            }]
        })
        .to_string()
    }

    fn write_plan(repo: &Path, name: &str, contents: &str) -> PathBuf {
        let path = repo.join(name);
        fs::write(&path, contents).expect("write plan");
        path
    }

    fn resolved_registry() -> DecisionRegistry {
        let registry = DecisionRegistry::new();
        registry
            .claim_open(
                "api.transport",
                "Which transport should the API use?",
                "planner-a",
            )
            .expect("open claim");
        registry
            .resolve_claim(
                "api.transport",
                "planner-a",
                "Use HTTP",
                DecisionScope::new(
                    ["api".to_string()],
                    Vec::<String>::new(),
                    Vec::<String>::new(),
                )
                .expect("scope"),
            )
            .expect("resolve claim");
        registry
    }

    fn init_repo() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().expect("temporary repository");
        let repo = temp.path().join("repo");
        fs::create_dir_all(repo.join("src")).expect("src");
        fs::write(repo.join("README.md"), "hello\n").expect("readme");
        git2::Repository::init(&repo).expect("initialize repository");
        (temp, repo)
    }

    #[cfg(unix)]
    fn write_finalized_cited_source(repo: &Path, run_id: &RunId, plan_json: &str) {
        let mut writer = ArtifactRunWriter::reserve(
            repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "decision-ref-live-reparse",
        )
        .expect("reserve source supervise run");
        writer
            .write_bytes(
                "assignments/supervisor-plan.json",
                plan_json.as_bytes(),
                ArtifactFileDisposition::PrivateEvidence,
            )
            .expect("write cited supervisor plan");
        let report: SupervisorFinalReport = serde_json::from_value(serde_json::json!({
            "version": 1,
            "run_id": run_id.as_str(),
            "role": "supervisor",
            "repo": ".",
            "plan_file": "plan.json",
            "run_dir": ".",
            "publishable": false,
            "success": true,
            "accepted": false,
            "rejected": false,
            "status": "succeeded",
            "remaining_risk": "test",
            "next_safe_action": "none"
        }))
        .expect("minimal final report");
        writer
            .write_bytes(
                RunArtifactFamily::Supervise.final_report_relative_path(),
                &serde_json::to_vec(&report).expect("encode final report"),
                ArtifactFileDisposition::PrivateEvidence,
            )
            .expect("write final report");
        writer
            .finalize(
                RunArtifactFamily::Supervise.final_report_relative_path(),
                false,
            )
            .expect("finalize source supervise run");
    }

    fn is_store_missing(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<DecisionRefError>()
                .is_some_and(|error| *error == DecisionRefError::StoreMissing)
                || cause.to_string().contains("decision store is missing")
        })
    }

    fn is_store_query_failed(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<DecisionRefError>()
                .is_some_and(|error| matches!(error, DecisionRefError::StoreQueryFailed { .. }))
                || cause.to_string().contains("decision store query failed")
        })
    }

    #[test]
    fn cited_plan_none_wrapper_is_store_missing() {
        let error = parse_supervisor_plan_with_consultant(&cited_assignment_plan_json())
            .expect_err("None wrapper must not admit cited plans");
        assert!(
            is_store_missing(&error),
            "None wrapper must be StoreMissing: {error:#}"
        );
    }

    #[test]
    fn cited_plan_in_repo_wrapper_fails_closed_when_repo_has_no_store() {
        let (_temp, repo) = init_repo();
        let error = parse_supervisor_plan_with_consultant_in_repo(
            &cited_assignment_plan_json(),
            Some(&repo),
        )
        .expect_err("cited plan + existing repo with no store must fail closed");
        assert!(
            is_store_missing(&error),
            "empty-of-store repo must be StoreMissing: {error:#}"
        );
        assert!(DecisionStore::open_existing(&repo)
            .expect("read-only query")
            .is_none());
    }

    #[test]
    fn cited_plan_in_repo_wrapper_queries_supplied_repo() {
        let (_temp, repo) = init_repo();
        fs::create_dir_all(
            repo.join(".git")
                .join("maco")
                .join("state")
                .join(DECISION_STORE_STATE_NAMESPACE),
        )
        .expect("create malformed decision-store namespace");
        let error = parse_supervisor_plan_with_consultant_in_repo(
            &cited_assignment_plan_json(),
            Some(&repo),
        )
        .expect_err("malformed store must fail closed through the supplied repo");
        assert!(
            is_store_query_failed(&error),
            "live in-repo wrapper must query the supplied repo: {error:#}"
        );
    }

    #[test]
    fn empty_ref_held_out_freeze_and_autopilot_reload_do_not_create_a_store() {
        let (_temp, repo) = init_repo();
        let plan = write_plan(&repo, "empty-refs.json", &empty_ref_assignment_plan_json());

        freeze_held_out_production_caller_plan_in_repo(&plan, Some(&repo))
            .expect("empty-ref freeze must validate");
        load_supervisor_plan_file_in_repo(&plan, &repo).expect("empty-ref autopilot reload");
        assert!(DecisionStore::open_existing(&repo)
            .expect("read-only query")
            .is_none());
        assert!(
            !repo.join(".git").join("maco").exists(),
            "empty-ref freeze and reload must not create decision-store state"
        );
    }

    #[test]
    fn cited_held_out_freeze_queries_open_existing() {
        let (_temp, repo) = init_repo();
        let plan = write_plan(&repo, "cited-freeze.json", &cited_assignment_plan_json());
        let missing = freeze_held_out_production_caller_plan_in_repo(&plan, Some(&repo))
            .expect_err("cited freeze without a store must fail closed");
        assert!(
            is_store_missing(&missing),
            "cited freeze without a store must be StoreMissing: {missing:#}"
        );

        fs::create_dir_all(
            repo.join(".git")
                .join("maco")
                .join("state")
                .join(DECISION_STORE_STATE_NAMESPACE),
        )
        .expect("create malformed decision-store namespace");
        let queried = freeze_held_out_production_caller_plan_in_repo(&plan, Some(&repo))
            .expect_err("malformed store must be visible on freeze");
        assert!(
            is_store_query_failed(&queried),
            "held-out freeze must query open_existing: {queried:#}"
        );
    }

    #[test]
    fn cited_autopilot_reload_queries_open_existing() {
        let (_temp, repo) = init_repo();
        let plan = write_plan(&repo, "cited-reload.json", &cited_assignment_plan_json());
        let missing = load_supervisor_plan_file_in_repo(&plan, &repo)
            .expect_err("cited reload without a store must fail closed");
        assert!(
            is_store_missing(&missing),
            "cited autopilot reload without a store must be StoreMissing: {missing:#}"
        );

        fs::create_dir_all(
            repo.join(".git")
                .join("maco")
                .join("state")
                .join(DECISION_STORE_STATE_NAMESPACE),
        )
        .expect("create malformed decision-store namespace");
        let queried = load_supervisor_plan_file_in_repo(&plan, &repo)
            .expect_err("malformed store must be visible on reload");
        assert!(
            is_store_query_failed(&queried),
            "autopilot reload must query open_existing: {queried:#}"
        );
    }

    #[test]
    fn cited_held_out_and_autopilot_refs_match_in_memory_resolved_record() {
        let reference = DecisionRef::new("api.transport")
            .expect("valid key")
            .with_expected_resolution("Use HTTP")
            .expect("valid resolution");
        check_decision_ref(&resolved_registry(), &reference)
            .expect("matching resolved record must admit the cited freeze and reload refs");
    }

    #[cfg(unix)]
    #[test]
    fn evidence_only_reaudit_live_path_passes_repo_for_cited_plan() {
        let (_temp, repo) = init_repo();
        let source_id = RunId::new("cited-reaudit-source").expect("source run id");
        write_finalized_cited_source(&repo, &source_id, &cited_assignment_plan_json());

        let missing_store = evidence_only_reaudit_plan_from_source(&repo, &source_id, "child-a")
            .expect_err("cited re-audit source without a store must fail closed");
        assert!(
            is_store_missing(&missing_store),
            "live re-audit path must fail closed as StoreMissing when the repo has no store: {missing_store:#}"
        );

        fs::create_dir_all(
            repo.join(".git")
                .join("maco")
                .join("state")
                .join(DECISION_STORE_STATE_NAMESPACE),
        )
        .expect("create malformed decision-store namespace");
        let queried = evidence_only_reaudit_plan_from_source(&repo, &source_id, "child-a")
            .expect_err("malformed store must be visible on the live re-audit path");
        assert!(
            is_store_query_failed(&queried),
            "live evidence_only_reaudit path must pass Some(repo): {queried:#}"
        );
    }
}

#[cfg(test)]
mod generated_design_decision_lifecycle_tests {
    use super::*;
    #[cfg(unix)]
    use crate::decision_claim::DecisionScope;
    #[cfg(unix)]
    use crate::decision_ref::{DecisionRef, DecisionRefError};
    #[cfg(unix)]
    use crate::decision_store::DecisionStore;
    #[cfg(unix)]
    use crate::llm::fake::FakeProvider;
    #[cfg(unix)]
    use crate::merge::check_merge_arbitration_decision_refs;
    #[cfg(unix)]
    use crate::planning::{ProviderPlanningConfig, ProviderTaskPlan, TaskAssignmentProposal};
    #[cfg(unix)]
    use std::fs;
    use std::path::PathBuf;

    const SHARED_DESIGN_SPEC: &str = concat!(
        "- Update client_send in src/client.rs. design-decision: api.transport: Which transport should the API use? = Use HTTP\n",
        "- Update server_recv in src/server.rs. design-decision: api.transport: Which transport should the API use? = Use HTTP\n",
        "- Update README.md with usage notes.\n",
    );

    #[cfg(unix)]
    fn disjoint_design_repo() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().expect("temporary repository");
        let repo = temp.path().join("repo");
        fs::create_dir_all(repo.join("src")).expect("src");
        fs::write(repo.join("src/client.rs"), "pub fn client_send() {}\n").expect("client");
        fs::write(repo.join("src/server.rs"), "pub fn server_recv() {}\n").expect("server");
        fs::write(repo.join("README.md"), "hello\n").expect("readme");
        git2::Repository::init(&repo).expect("initialize repository");
        (temp, repo)
    }

    #[cfg(unix)]
    fn shared_transport_ref() -> DecisionRef {
        DecisionRef::new("api.transport")
            .expect("valid key")
            .with_expected_resolution("Use HTTP")
            .expect("valid resolution")
    }

    fn generated_assignment(
        id: &str,
        phase: AssignmentPhase,
        path: &str,
        task: Option<&str>,
    ) -> OrchestratorAssignment {
        OrchestratorAssignment {
            assignment_shape: None,
            id: id.to_string(),
            phase,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: Some(AgentRole::ChildOrchestrator.authority_category()),
            selection_source: None,
            assigned_paths: vec![PathBuf::from(path)],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: task.map(str::to_string),
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }
    }

    fn generated_assignment_with_scope(
        id: &str,
        phase: AssignmentPhase,
        path: &str,
        task: Option<&str>,
        modules: &[&str],
    ) -> OrchestratorAssignment {
        let mut assignment = generated_assignment(id, phase, path, task);
        assignment.semantic_modules = modules.iter().map(|module| (*module).to_string()).collect();
        assignment
    }

    fn generated_schedule(ids: &[(&str, Option<&str>)]) -> Vec<AssignmentScheduleEntry> {
        ids.iter()
            .enumerate()
            .map(|(index, (id, parent))| AssignmentScheduleEntry {
                assignment_id: (*id).to_string(),
                parent_assignment_id: parent.map(str::to_string),
                depth: if parent.is_some() {
                    MIN_SUPERVISOR_DEPTH.saturating_add(1)
                } else {
                    MIN_SUPERVISOR_DEPTH
                },
                flattened_index: index,
            })
            .collect()
    }

    fn empty_declared_dependencies() -> BTreeMap<String, Vec<String>> {
        BTreeMap::new()
    }

    #[cfg(unix)]
    fn declared_dependencies(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(id, keys)| {
                (
                    (*id).to_string(),
                    keys.iter().map(|key| (*key).to_string()).collect(),
                )
            })
            .collect()
    }

    #[test]
    fn parse_generated_design_decisions_dedupes_and_refuses_inconsistent_text() {
        let parsed = parse_generated_design_decisions(SHARED_DESIGN_SPEC).expect("parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].question_key, "api.transport");
        assert_eq!(parsed[0].resolution, "Use HTTP");

        let error = parse_generated_design_decisions(concat!(
            "design-decision: api.transport: Which transport should the API use? = Use HTTP\n",
            "design-decision: api.transport: Which transport should the API use? = Use a local socket\n",
        ))
        .expect_err("inconsistent generated design text");
        assert!(
            error.to_string().contains("inconsistent"),
            "spec-level inconsistent resolutions must be refused: {error:#}"
        );
    }

    #[test]
    fn apply_generated_design_decisions_without_repo_blocks_dependents_and_creates_no_store() {
        let mut assignments = vec![
            generated_assignment(
                "client-planning",
                AssignmentPhase::Planning,
                "src/client.rs",
                Some("Read-only planning gate"),
            ),
            generated_assignment(
                "client",
                AssignmentPhase::Execution,
                "src/client.rs",
                Some("Update client_send using api.transport"),
            ),
            generated_assignment(
                "server-planning",
                AssignmentPhase::Planning,
                "src/server.rs",
                Some("Read-only planning gate"),
            ),
            generated_assignment(
                "server",
                AssignmentPhase::Execution,
                "src/server.rs",
                Some("Update server_recv using api.transport"),
            ),
            generated_assignment(
                "readme-planning",
                AssignmentPhase::Planning,
                "README.md",
                Some("Read-only planning gate"),
            ),
            generated_assignment(
                "readme",
                AssignmentPhase::Execution,
                "README.md",
                Some("Update README.md with usage notes"),
            ),
        ];
        let schedule = generated_schedule(&[
            ("client-planning", None),
            ("client", Some("client-planning")),
            ("server-planning", None),
            ("server", Some("server-planning")),
            ("readme-planning", None),
            ("readme", Some("readme-planning")),
        ]);
        let error = apply_generated_design_decisions(
            None,
            "",
            SHARED_DESIGN_SPEC,
            &mut assignments,
            &schedule,
            &empty_declared_dependencies(),
        )
        .expect_err("dependents require an authenticated DecisionStore");
        assert!(
            error.to_string().contains("no repository path"),
            "missing repo must fail closed before dependent dispatch: {error:#}"
        );
        assert!(assignments
            .iter()
            .all(|assignment| assignment.decision_refs.is_empty()));
        assert!(
            assignments
                .iter()
                .filter(|assignment| assignment.phase == AssignmentPhase::Execution
                    && assignment.id != "readme")
                .count()
                == 2
        );
    }

    #[test]
    fn apply_generated_design_decisions_without_markers_leaves_empty_refs() {
        let mut assignments = vec![generated_assignment(
            "readme",
            AssignmentPhase::Execution,
            "README.md",
            Some("Update README.md with usage notes"),
        )];
        let schedule = generated_schedule(&[("readme", None)]);
        apply_generated_design_decisions(
            None,
            "",
            "- Update README.md with usage notes.\n",
            &mut assignments,
            &schedule,
            &empty_declared_dependencies(),
        )
        .expect("ordinary work without design deps");
        assert!(assignments[0].decision_refs.is_empty());
    }

    #[test]
    fn generated_plan_document_round_trip_keeps_empty_refs_without_a_store() {
        let assignments = vec![
            generated_assignment(
                "readme-planning",
                AssignmentPhase::Planning,
                "README.md",
                Some("Read-only planning gate"),
            ),
            generated_assignment(
                "readme",
                AssignmentPhase::Execution,
                "README.md",
                Some("Update README.md with usage notes"),
            ),
        ];
        let schedule = generated_schedule(&[
            ("readme-planning", None),
            ("readme", Some("readme-planning")),
        ]);
        let captured_max_depth = schedule
            .iter()
            .map(|entry| entry.depth)
            .max()
            .unwrap_or(MIN_SUPERVISOR_DEPTH);
        let captured = serde_json::json!({
            "version": 1,
            "task": "ordinary generated plan",
            "max_depth": captured_max_depth,
            "max_child_assignments": assignments.len(),
            "assignments": assignments,
            "assignment_schedule": schedule,
        });
        let loaded = parse_supervisor_plan_with_consultant(&captured.to_string())
            .expect("empty-ref generated document must parse");
        assert!(loaded
            .plan
            .assignments
            .iter()
            .all(|assignment| assignment.decision_refs.is_empty()));
        assert_eq!(loaded.plan_metadata.assignment_schedule, schedule);
    }

    #[cfg(unix)]
    #[test]
    fn generated_plan_without_design_deps_keeps_empty_refs_and_creates_no_store() {
        let (_temp, repo) = disjoint_design_repo();
        let mut assignments = vec![generated_assignment(
            "readme",
            AssignmentPhase::Execution,
            "README.md",
            Some("Update README.md with usage notes"),
        )];
        let schedule = generated_schedule(&[("readme", None)]);
        apply_generated_design_decisions(
            Some(&repo),
            "",
            "- Update README.md with usage notes.\n",
            &mut assignments,
            &schedule,
            &empty_declared_dependencies(),
        )
        .expect("ordinary work without design deps");
        assert!(assignments[0].decision_refs.is_empty());
        assert!(DecisionStore::open_existing(&repo)
            .expect("read-only query")
            .is_none());
        assert!(
            !repo.join(".git").join("maco").exists(),
            "ordinary generated planning must not create decision-store state"
        );
    }

    #[cfg(unix)]
    fn disjoint_dependent_graph() -> (Vec<OrchestratorAssignment>, Vec<AssignmentScheduleEntry>) {
        (
            vec![
                generated_assignment(
                    "client-planning",
                    AssignmentPhase::Planning,
                    "src/client.rs",
                    Some("Read-only planning gate"),
                ),
                generated_assignment(
                    "client",
                    AssignmentPhase::Execution,
                    "src/client.rs",
                    Some("Update client_send using api.transport"),
                ),
                generated_assignment(
                    "server-planning",
                    AssignmentPhase::Planning,
                    "src/server.rs",
                    Some("Read-only planning gate"),
                ),
                generated_assignment(
                    "server",
                    AssignmentPhase::Execution,
                    "src/server.rs",
                    Some("Update server_recv using api.transport"),
                ),
                generated_assignment(
                    "readme-planning",
                    AssignmentPhase::Planning,
                    "README.md",
                    Some("Read-only planning gate"),
                ),
                generated_assignment(
                    "readme",
                    AssignmentPhase::Execution,
                    "README.md",
                    Some("Update README.md with usage notes"),
                ),
            ],
            generated_schedule(&[
                ("client-planning", None),
                ("client", Some("client-planning")),
                ("server-planning", None),
                ("server", Some("server-planning")),
                ("readme-planning", None),
                ("readme", Some("readme-planning")),
            ]),
        )
    }

    #[cfg(unix)]
    #[test]
    fn generated_plan_shared_design_decision_lifecycle_refuses_inconsistent_resolutions() {
        let (_temp, repo) = disjoint_design_repo();
        let (mut assignments, schedule) = disjoint_dependent_graph();
        apply_generated_design_decisions(
            Some(&repo),
            "",
            SHARED_DESIGN_SPEC,
            &mut assignments,
            &schedule,
            &empty_declared_dependencies(),
        )
        .expect("stamp dependents through the authenticated writer");

        let expected = shared_transport_ref();
        let client = assignments
            .iter()
            .find(|assignment| assignment.id == "client")
            .expect("client");
        let server = assignments
            .iter()
            .find(|assignment| assignment.id == "server")
            .expect("server");
        let readme = assignments
            .iter()
            .find(|assignment| assignment.id == "readme")
            .expect("readme");
        assert_eq!(
            client.decision_refs.as_slice(),
            std::slice::from_ref(&expected)
        );
        assert_eq!(
            server.decision_refs.as_slice(),
            std::slice::from_ref(&expected)
        );
        assert!(
            readme.decision_refs.is_empty(),
            "ordinary README assignment must remain empty-ref valid"
        );
        assert!(
            assignments
                .iter()
                .filter(|assignment| {
                    assignment.phase == AssignmentPhase::Planning
                        && assignment.decision_refs.is_empty()
                })
                .count()
                >= 2
        );

        let store = DecisionStore::open_existing(&repo)
            .expect("query store")
            .expect("generated planning must persist the authenticated decision");
        let registry = store.load_registry().expect("load");
        crate::decision_ref::check_decision_ref(&registry, &expected)
            .expect("stamped refs must match the persisted resolved record");

        let captured_max_depth = schedule
            .iter()
            .map(|entry| entry.depth)
            .max()
            .unwrap_or(MIN_SUPERVISOR_DEPTH);
        let captured = serde_json::json!({
            "version": 1,
            "task": "generated design-decision fixture",
            "max_depth": captured_max_depth,
            "max_child_assignments": assignments.len(),
            "assignments": assignments,
            "assignment_schedule": schedule,
        });
        parse_supervisor_plan_with_consultant_in_repo(&captured.to_string(), Some(&repo))
            .expect("run-artifact plan document must re-admit stamped refs");

        check_merge_arbitration_decision_refs(&repo, &[expected.clone(), expected.clone()])
            .expect("generated refs must reach merge arbitration checks");
        let stale = DecisionRef::new("api.transport")
            .expect("valid key")
            .with_expected_resolution("Use a local socket")
            .expect("valid stale resolution");
        let merge_error = check_merge_arbitration_decision_refs(&repo, &[stale])
            .expect_err("inconsistent merge citations must be refused before integration");
        assert!(
            merge_error.chain().any(|cause| cause
                .downcast_ref::<DecisionRefError>()
                .is_some_and(|error| matches!(error, DecisionRefError::StaleRef { .. })))
                || merge_error.to_string().contains("stale"),
            "merge must refuse stale/inconsistent resolutions: {merge_error:#}"
        );

        store
            .claim_open(
                "api.protocol",
                "Which protocol should overlapping API work use?",
                "planner-b",
            )
            .expect("second question can be claimed");
        let overlapping = store
            .resolve_claim(
                "api.protocol",
                "planner-b",
                "Use a local socket",
                DecisionScope::new(
                    ["api".to_string()],
                    Vec::<String>::new(),
                    Vec::<String>::new(),
                )
                .expect("scope"),
            )
            .expect_err("overlapping different resolution must not persist");
        assert!(
            format!("{overlapping:#}").contains("reconciliation_needed"),
            "inconsistent overlapping resolutions must be refused before integration: {overlapping:#}"
        );

        let mut leftover = vec![
            generated_assignment(
                "assignment-replan-01-001-planning",
                AssignmentPhase::Planning,
                "src/client.rs",
                Some("Read-only leftover planning gate"),
            ),
            generated_assignment(
                "assignment-replan-01-001",
                AssignmentPhase::Execution,
                "src/client.rs",
                Some("Update client_send using api.transport"),
            ),
            generated_assignment(
                "assignment-replan-01-002-planning",
                AssignmentPhase::Planning,
                "src/server.rs",
                Some("Read-only leftover planning gate"),
            ),
            generated_assignment(
                "assignment-replan-01-002",
                AssignmentPhase::Execution,
                "src/server.rs",
                Some("Update server_recv using api.transport"),
            ),
        ];
        let leftover_schedule = generated_schedule(&[
            ("assignment-replan-01-001-planning", None),
            (
                "assignment-replan-01-001",
                Some("assignment-replan-01-001-planning"),
            ),
            ("assignment-replan-01-002-planning", None),
            (
                "assignment-replan-01-002",
                Some("assignment-replan-01-002-planning"),
            ),
        ]);
        apply_generated_design_decisions(
            Some(&repo),
            "",
            SHARED_DESIGN_SPEC,
            &mut leftover,
            &leftover_schedule,
            &empty_declared_dependencies(),
        )
        .expect("leftover re-admission must reuse the resolved decision");
        assert_eq!(
            leftover
                .iter()
                .find(|assignment| assignment.id == "assignment-replan-01-001")
                .expect("leftover client")
                .decision_refs
                .as_slice(),
            std::slice::from_ref(&expected)
        );
        assert_eq!(
            leftover
                .iter()
                .find(|assignment| assignment.id == "assignment-replan-01-002")
                .expect("leftover server")
                .decision_refs
                .as_slice(),
            std::slice::from_ref(&expected)
        );
    }

    #[cfg(unix)]
    #[test]
    fn generated_recursive_planning_stamps_decision_refs_from_the_store() {
        let (_temp, repo) = disjoint_design_repo();
        let spec = concat!(
            "- Update client_send in src/client.rs using api.transport. design-decision: api.transport: Which transport should the API use? = Use HTTP\n",
            "- Update server_recv in src/server.rs using api.transport. design-decision: api.transport: Which transport should the API use? = Use HTTP\n",
        );
        let mut assignments = vec![
            generated_assignment(
                "parent",
                AssignmentPhase::Planning,
                "src/client.rs",
                Some("Coordinate client and server"),
            ),
            generated_assignment(
                "client",
                AssignmentPhase::Execution,
                "src/client.rs",
                Some("Update client_send using api.transport"),
            ),
            generated_assignment(
                "server",
                AssignmentPhase::Execution,
                "src/server.rs",
                Some("Update server_recv using api.transport"),
            ),
        ];
        let schedule = generated_schedule(&[
            ("parent", None),
            ("client", Some("parent")),
            ("server", Some("parent")),
        ]);
        apply_generated_design_decisions(
            Some(&repo),
            "",
            spec,
            &mut assignments,
            &schedule,
            &empty_declared_dependencies(),
        )
        .expect("recursive lowering stamps dependents from the store");
        let expected = shared_transport_ref();
        assert!(assignments
            .iter()
            .find(|assignment| assignment.id == "client")
            .expect("client")
            .decision_refs
            .contains(&expected));
        assert!(assignments
            .iter()
            .find(|assignment| assignment.id == "server")
            .expect("server")
            .decision_refs
            .contains(&expected));
        assert!(assignments
            .iter()
            .find(|assignment| assignment.id == "parent")
            .expect("parent")
            .decision_refs
            .is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn generated_plan_conflicting_open_ownership_blocks_dependent_dispatch() {
        let (_temp, repo) = disjoint_design_repo();
        let store = DecisionStore::open(&repo).expect("open");
        store
            .claim_open(
                "api.transport",
                "Which transport should the API use?",
                "foreign-planner",
            )
            .expect("pre-claim");
        let (mut assignments, schedule) = disjoint_dependent_graph();
        let error = apply_generated_design_decisions(
            Some(&repo),
            "",
            SHARED_DESIGN_SPEC,
            &mut assignments,
            &schedule,
            &empty_declared_dependencies(),
        )
        .expect_err("foreign open claim must block dependents");
        assert!(
            error.to_string().contains("already open")
                || format!("{error:#}").contains("foreign-planner")
                || format!("{error:#}").contains("blocked dependent dispatch"),
            "conflicting ownership must block generated dependent dispatch: {error:#}"
        );
    }

    const PARAPHRASED_TRANSPORT_SPEC: &str = concat!(
        "- Implement client transport in crate::client. design-decision: api.transport: Which shared wire protocol? = JSON over HTTP\n",
        "- Implement server transport in crate::server. design-decision: api.transport: Which shared wire protocol? = JSON over HTTP\n",
    );

    #[cfg(unix)]
    fn json_over_http_ref() -> DecisionRef {
        DecisionRef::new("api.transport")
            .expect("valid key")
            .with_expected_resolution("JSON over HTTP")
            .expect("valid resolution")
    }

    fn paraphrased_transport_graph() -> (Vec<OrchestratorAssignment>, Vec<AssignmentScheduleEntry>)
    {
        (
            vec![
                generated_assignment_with_scope(
                    "client",
                    AssignmentPhase::Execution,
                    "src/client.rs",
                    Some("Implement client transport"),
                    &["crate::client"],
                ),
                generated_assignment_with_scope(
                    "server",
                    AssignmentPhase::Execution,
                    "src/server.rs",
                    Some("Implement server transport"),
                    &["crate::server"],
                ),
            ],
            generated_schedule(&[("client", None), ("server", None)]),
        )
    }

    #[test]
    fn paraphrased_namespaced_assignments_without_declared_deps_are_rejected() {
        let (mut assignments, schedule) = paraphrased_transport_graph();
        let error = apply_generated_design_decisions(
            None,
            "",
            PARAPHRASED_TRANSPORT_SPEC,
            &mut assignments,
            &schedule,
            &empty_declared_dependencies(),
        )
        .expect_err("unmapped paraphrased dependents must not dispatch");
        assert!(
            error.to_string().contains("was not mapped")
                || error.to_string().contains("blocked until reconciled"),
            "silent skip is forbidden: {error:#}"
        );
        assert!(assignments
            .iter()
            .all(|assignment| assignment.decision_refs.is_empty()));
        assert!(assignments.iter().all(|assignment| {
            !assignment
                .task
                .as_deref()
                .unwrap_or("")
                .contains("api.transport")
        }));
    }

    #[cfg(unix)]
    #[test]
    fn paraphrased_namespaced_declared_deps_stamp_authenticated_decision_refs() {
        let (_temp, repo) = disjoint_design_repo();
        let (mut assignments, schedule) = paraphrased_transport_graph();
        apply_generated_design_decisions(
            Some(&repo),
            "",
            PARAPHRASED_TRANSPORT_SPEC,
            &mut assignments,
            &schedule,
            &declared_dependencies(&[
                ("client", &["api.transport"]),
                ("server", &["api.transport"]),
            ]),
        )
        .expect("declared paraphrased dependents must stamp");
        let expected = json_over_http_ref();
        assert_eq!(
            assignments[0].decision_refs.as_slice(),
            std::slice::from_ref(&expected)
        );
        assert_eq!(
            assignments[1].decision_refs.as_slice(),
            std::slice::from_ref(&expected)
        );
        let store = DecisionStore::open_existing(&repo)
            .expect("query store")
            .expect("declared mapping must persist the authenticated decision");
        let registry = store.load_registry().expect("load");
        crate::decision_ref::check_decision_ref(&registry, &expected)
            .expect("stamped refs must match the persisted resolved record");
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_declared_decision_dependency_stamps_paraphrased_children() {
        let (_temp, repo) = disjoint_design_repo();
        let mut assignments = vec![
            generated_assignment(
                "parent",
                AssignmentPhase::Planning,
                "src/client.rs",
                Some("Coordinate shared wire adapters"),
            ),
            generated_assignment_with_scope(
                "client",
                AssignmentPhase::Execution,
                "src/client.rs",
                Some("Implement client transport"),
                &["crate::client"],
            ),
            generated_assignment_with_scope(
                "server",
                AssignmentPhase::Execution,
                "src/server.rs",
                Some("Implement server transport"),
                &["crate::server"],
            ),
        ];
        let schedule = generated_schedule(&[
            ("parent", None),
            ("client", Some("parent")),
            ("server", Some("parent")),
        ]);
        apply_generated_design_decisions(
            Some(&repo),
            "",
            PARAPHRASED_TRANSPORT_SPEC,
            &mut assignments,
            &schedule,
            &declared_dependencies(&[("parent", &["api.transport"])]),
        )
        .expect("ancestor mapping must stamp execution children");
        let expected = json_over_http_ref();
        assert!(assignments
            .iter()
            .find(|assignment| assignment.id == "parent")
            .expect("parent")
            .decision_refs
            .is_empty());
        assert_eq!(
            assignments
                .iter()
                .find(|assignment| assignment.id == "client")
                .expect("client")
                .decision_refs
                .as_slice(),
            std::slice::from_ref(&expected)
        );
        assert_eq!(
            assignments
                .iter()
                .find(|assignment| assignment.id == "server")
                .expect("server")
                .decision_refs
                .as_slice(),
            std::slice::from_ref(&expected)
        );
    }

    #[cfg(unix)]
    #[test]
    fn generated_provider_path_stamps_paraphrased_dependents_and_refuses_contradictory_sibling() {
        skip_without_containment!();
        let (_temp, repo) = disjoint_design_repo();
        let spec = PARAPHRASED_TRANSPORT_SPEC;
        let config = ProviderPlanningConfig::new("generated-path", "planner-model");
        let mapped = ProviderTaskPlan {
            assignments: vec![
                TaskAssignmentProposal {
                    id: "client".to_string(),
                    task: "Implement client transport".to_string(),
                    fragment_ids: vec!["fragment-001".to_string()],
                    assigned_paths: vec![PathBuf::from("src/client.rs")],
                    semantic_symbols: Vec::new(),
                    semantic_modules: vec!["crate::client".to_string()],
                    decision_dependencies: vec!["api.transport".to_string()],
                },
                TaskAssignmentProposal {
                    id: "server".to_string(),
                    task: "Implement server transport".to_string(),
                    fragment_ids: vec!["fragment-002".to_string()],
                    assigned_paths: vec![PathBuf::from("src/server.rs")],
                    semantic_symbols: Vec::new(),
                    semantic_modules: vec!["crate::server".to_string()],
                    decision_dependencies: vec!["api.transport".to_string()],
                },
            ],
        };
        let mut provider = FakeProvider::new("fake-planner", "planner-model");
        provider
            .push_json_response("generated-path-proposal", &mapped)
            .expect("script mapped proposal");
        let session = crate::planning::propose_task_decomposition_with_provider(
            &repo,
            "",
            spec,
            &mut provider,
            &config,
        )
        .expect("generated proposal");
        let plan = supervisor_plan_from_task_planning_session_in_repo(&repo, "", spec, &session)
            .expect("normal planning path must stamp declared dependents");
        let expected = json_over_http_ref();
        let client = plan
            .assignments
            .iter()
            .find(|assignment| assignment.id == "client")
            .expect("client");
        let server = plan
            .assignments
            .iter()
            .find(|assignment| assignment.id == "server")
            .expect("server");
        assert_eq!(
            client.decision_refs.as_slice(),
            std::slice::from_ref(&expected)
        );
        assert_eq!(
            server.decision_refs.as_slice(),
            std::slice::from_ref(&expected)
        );
        assert!(!client
            .task
            .as_deref()
            .unwrap_or("")
            .contains("api.transport"));
        for leaf in [client, server] {
            assert_eq!(leaf.role, AgentRole::Worker);
            assert_eq!(
                leaf.role_category,
                Some(RoleCategory::NonDelegatingTerminalWorker)
            );
            assert!(leaf.worker_assignments.is_empty());
        }
        assert_eq!(client.semantic_modules, vec!["crate::client".to_string()]);
        assert_eq!(server.semantic_modules, vec!["crate::server".to_string()]);
        let store = DecisionStore::open_existing(&repo)
            .expect("query store")
            .expect("generated planning must persist the authenticated decision");
        let registry = store.load_registry().expect("load");
        crate::decision_ref::check_decision_ref(&registry, &expected)
            .expect("stamped refs must match the persisted resolved record");

        let contradictory = ProviderTaskPlan {
            assignments: vec![
                TaskAssignmentProposal {
                    id: "client-b".to_string(),
                    task: "Implement client transport".to_string(),
                    fragment_ids: vec!["fragment-001".to_string()],
                    assigned_paths: vec![PathBuf::from("src/client.rs")],
                    semantic_symbols: Vec::new(),
                    semantic_modules: vec!["crate::client".to_string()],
                    decision_dependencies: vec!["api.transport".to_string()],
                },
                TaskAssignmentProposal {
                    id: "server-b".to_string(),
                    task: "Implement server transport".to_string(),
                    fragment_ids: vec!["fragment-002".to_string()],
                    assigned_paths: vec![PathBuf::from("src/server.rs")],
                    semantic_symbols: Vec::new(),
                    semantic_modules: vec!["crate::server".to_string()],
                    decision_dependencies: vec!["api.transport".to_string()],
                },
            ],
        };
        let contradictory_spec = concat!(
            "- Implement client transport in crate::client. design-decision: api.transport: Which shared wire protocol? = gRPC\n",
            "- Implement server transport in crate::server. design-decision: api.transport: Which shared wire protocol? = gRPC\n",
        );
        let sibling_config = ProviderPlanningConfig::new("generated-path-sibling", "planner-model");
        provider
            .push_json_response("generated-path-sibling-proposal", &contradictory)
            .expect("script contradictory sibling");
        let sibling_session = crate::planning::propose_task_decomposition_with_provider(
            &repo,
            "",
            contradictory_spec,
            &mut provider,
            &sibling_config,
        )
        .expect("contradictory sibling proposal is representable");
        let sibling_error = supervisor_plan_from_task_planning_session_in_repo(
            &repo,
            "",
            contradictory_spec,
            &sibling_session,
        )
        .expect_err("contradictory sibling dispatch must be refused");
        assert!(
            format!("{sibling_error:#}").contains("inconsistent resolutions")
                || format!("{sibling_error:#}").contains("blocked dependent dispatch")
                || format!("{sibling_error:#}").contains("ResolutionMismatch"),
            "sibling dispatch must refuse a contradictory resolution: {sibling_error:#}"
        );
    }
}
