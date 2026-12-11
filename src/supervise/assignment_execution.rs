use super::messaging_bridge::worker_requests::frozen::{
    FrozenWorkerInbox, WorkerInboxEndpoint, WorkerInboxShutdown, WorkerInboxTurn,
};
use super::*;
use crate::active_session_gate::coordinator::{
    bind_worker_coordinator, current_worker_coordinator,
};
use crate::selection::FailureClass;
#[path = "nested_worker.rs"]
mod nested_worker;
// Staged supervisor-only entry point; scheduling/IPC cutover is separate.
#[allow(dead_code)]
#[path = "nested_worker_executor.rs"]
mod nested_worker_executor;
// Staged typed yield validation only; no scheduler or IPC consumer.
#[allow(dead_code)]
#[path = "parent_turn_yield.rs"]
mod parent_turn_yield;
// Staged binding of a held yield to a frozen inbox; no execution/collection caller.
#[allow(dead_code)]
#[path = "bound_parent_turn.rs"]
mod bound_parent_turn;
// Staged continuation binding; controller is the next leaf.
#[allow(dead_code)]
mod parent_continuation_binding;
// Staged continuation response; controller is the next leaf.
mod isolated_parent_candidate;
mod isolated_worker_evidence;
#[allow(dead_code)]
mod managed_parent_controller;
#[allow(dead_code)]
pub(super) mod parent_continuation_response;
mod review_handoff;
mod worker_completion;

#[cfg(all(test, target_os = "linux"))]
pub(super) fn worker_review_evidence_for_test(
    writer: &ArtifactRunWriter,
    journals: &WorkerExecutionJournalEvidenceSet,
) -> Result<Value> {
    review_handoff::worker_evidence(writer, journals)
}
use super::account_quota::weekly_launch_refusal;
use crate::mutation_taxonomy::{
    admit_assignment_child_process_intent, admit_parent_auditor_process_intent,
    AssignmentProcessLaunchKind, SealedMechanicalExecutorDuty, SealedMechanicalExecutorPhase,
    SealedMechanicalExecutorRole, ASSIGNMENT_CHILD_PROCESS_DUTY, PARENT_AUDITOR_PROCESS_DUTY,
};
use nested_worker::{AssignmentAttemptAuthority, AssignmentCommandAdmission};

fn live_invocation_started_millis(duration_ms: u64) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(1)
        .max(1);
    now.saturating_sub(duration_ms).max(1)
}

fn record_and_persist_live_invocation(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    observation: LiveInvocationObservation<'_>,
) -> Result<()> {
    let record = record_supervisor_invocation_observation(observation)?;
    with_supervisor_artifacts(artifacts, |writer, _| {
        persist_live_invocation_row(writer, &record)?;
        persist_live_switch_cost_snapshot(writer)
    })
}

fn assignment_launch_runtime(
    assignment: &OrchestratorAssignment,
    options: &SupervisorRunOptions,
    budget_policy: &AssignmentBudgetPolicy,
) -> SupervisorRuntime {
    budget_policy
        .selected_runtime_for(assignment.role)
        .or(assignment.runtime)
        .unwrap_or(options.runtime)
}

fn refused_by_weekly_allowance(error: &anyhow::Error) -> bool {
    error.downcast_ref::<crate::peer_quota::PeerQuotaError>()
        == Some(&crate::peer_quota::PeerQuotaError::QuotaExhausted)
}

#[derive(Debug, thiserror::Error)]
#[error("weekly allowance exhaustion stopped the verified parent continuation")]
struct WeeklyContinuationBlocked;

fn record_returned_weekly_exhaustion(
    outcome: &mut AssignmentExecutionOutcome,
    ledger: &RunBudgetLedger,
    runtime: SupervisorRuntime,
    role: AgentRole,
    run: &ExternalAgentRun,
) {
    outcome
        .findings
        .extend(account_quota::observe_weekly_exhaustion(
            ledger,
            role,
            runtime,
            run.observed_weekly_allowance_exhaustion(),
        ));
}

fn nested_worker_launch_runtime(
    enclosing_child_runtime: SupervisorRuntime,
    budget_policy: &AssignmentBudgetPolicy,
) -> SupervisorRuntime {
    budget_policy
        .selected_runtime_for(AgentRole::Worker)
        .unwrap_or(enclosing_child_runtime)
}

fn runtime_model_catalog_for_launch(
    catalog: &RuntimeModelCatalog,
    run_runtime: SupervisorRuntime,
    launch_runtime: SupervisorRuntime,
) -> Result<RuntimeModelCatalog> {
    // Secondary Codex still needs an independently acquired Codex catalog;
    // an adapter primary's operator declarations cannot qualify its models.
    if launch_runtime == run_runtime
        || (launch_runtime == SupervisorRuntime::Codex
            && matches!(catalog, RuntimeModelCatalog::Codex(_)))
    {
        return Ok(catalog.clone());
    }
    if launch_runtime.is_adapter_subprocess() {
        return Ok(RuntimeModelCatalog::OperatorDeclared);
    }
    bail!(
        "selected runtime '{}' has no authenticated model catalog in a '{}' supervisor run",
        runtime_name(launch_runtime),
        runtime_name(run_runtime)
    )
}

pub(crate) fn canonicalize_explicit_runtime_executable(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("runtime executable must not be empty");
    }
    if !path.is_absolute() {
        bail!(
            "runtime executable must be an absolute path; ambient PATH and relative resolution are refused (requested {})",
            path.display()
        );
    }
    let canonical = std::fs::canonicalize(path)
        .with_context(|| format!("runtime executable '{}' is missing", path.display()))?;
    if !canonical.is_file() {
        bail!(
            "runtime executable '{}' is not a regular file",
            canonical.display()
        );
    }
    Ok(canonical)
}

pub(crate) fn refuse_runtime_executable_binding_mismatch(
    runtime: SupervisorRuntime,
    requested_executable: &Path,
    options: &SupervisorRunOptions,
) -> Result<()> {
    if runtime == SupervisorRuntime::Fake {
        bail!("held-out production runtime executable binding refuses Fake runtime");
    }
    let requested = canonicalize_explicit_runtime_executable(requested_executable)?;
    let configured = selected_runtime_program(runtime, options)?;
    let configured = canonicalize_explicit_runtime_executable(&configured)?;
    if requested != configured {
        bail!(
            "configured runtime executable {} does not match required --runtime-bin {} for runtime '{}'; set the matching MARS_*_BIN (or Codex --runtime-bin) before reservation",
            configured.display(),
            requested.display(),
            runtime_name(runtime)
        );
    }
    Ok(())
}

pub(crate) fn selected_runtime_program(
    launch_runtime: SupervisorRuntime,
    options: &SupervisorRunOptions,
) -> Result<PathBuf> {
    if launch_runtime == SupervisorRuntime::DeepSeek {
        let frozen = super::runtime_executables::selected_program(launch_runtime, options)?;
        let program = frozen
            .as_deref()
            .map(|path| path.as_os_str().to_os_string())
            .or_else(|| std::env::var_os("MARS_DSH_BIN"));
        return crate::runtime_adapter::deepseek::resolve_configured_executable(program.as_deref());
    }
    if let Some(program) = super::runtime_executables::selected_program(launch_runtime, options)? {
        return Ok(program);
    }
    configured_runtime_program(
        launch_runtime,
        (launch_runtime == options.runtime).then_some(options.codex_bin.as_path()),
    )
}

/// Shared configured discovery for automatic intake and ordinary dispatch.
/// This resolves paths only; launch still owns account and containment authority.
pub(super) fn configured_runtime_program(
    launch_runtime: SupervisorRuntime,
    codex_bin: Option<&Path>,
) -> Result<PathBuf> {
    match launch_runtime {
        SupervisorRuntime::Codex => Ok(codex_bin
            .unwrap_or_else(|| Path::new(launch_runtime.default_binary()))
            .to_path_buf()),
        SupervisorRuntime::Grok => {
            let program_override = std::env::var_os("MARS_GROK_BIN");
            crate::runtime_adapter::grok::resolve_configured_grok_executable(
                program_override.as_deref(),
            )
        }
        SupervisorRuntime::Cursor
        | SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::Vibe => Ok(
            crate::runtime_adapter::RuntimeAdapterConfig::try_from_environment(launch_runtime)?
                .binary
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| PathBuf::from(launch_runtime.default_binary())),
        ),
        SupervisorRuntime::Fake => Ok(PathBuf::from(launch_runtime.default_binary())),
        SupervisorRuntime::DeepSeek => {
            crate::runtime_adapter::deepseek::resolve_configured_executable(
                std::env::var_os("MARS_DSH_BIN").as_deref(),
            )
        }
    }
}

fn bind_runtime_output_schema(
    mut command: ExternalAgentCommand,
    runtime: SupervisorRuntime,
    schema_path: &Path,
) -> Result<ExternalAgentCommand> {
    command.output_schema = match runtime {
        SupervisorRuntime::Codex => Some(codex_output_schema_path(schema_path)?),
        SupervisorRuntime::Fake => Some(schema_path.to_path_buf()),
        // Grok Build consumes the authoritative report schema value directly and returns its
        // validated structuredOutput on the terminal streaming-json end event.
        SupervisorRuntime::Grok => Some(schema_path.to_path_buf()),
        SupervisorRuntime::Cursor
        | SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::DeepSeek
        | SupervisorRuntime::Vibe => None,
    };
    Ok(command)
}

fn direct_assignment_report_schema_path(
    role: AgentRole,
    orchestrator_schema_path: &Path,
    worker_schema_path: &Path,
) -> Result<PathBuf> {
    match role {
        AgentRole::ChildOrchestrator => Ok(orchestrator_schema_path.to_path_buf()),
        AgentRole::Worker => Ok(worker_schema_path.to_path_buf()),
        AgentRole::Researcher => {
            Ok(orchestrator_schema_path.with_file_name("researcher-report.schema.json"))
        }
        unsupported => bail!(
            "assignment role '{}' has no direct report schema contract",
            unsupported.as_str()
        ),
    }
}

fn direct_assignment_report_is_valid(
    role: AgentRole,
    contents: Option<&[u8]>,
    display_path: &Path,
) -> Result<bool> {
    match role {
        AgentRole::ChildOrchestrator => Ok(read_child_report(contents, display_path).is_ok()),
        AgentRole::Worker => Ok(read_worker_report(contents, display_path).is_ok()),
        // Shape probing does not grant acceptance; the final runtime-specific
        // consumer verifies either Codex command custody or Gemini native custody.
        AgentRole::Researcher => Ok(read_researcher_report(contents, display_path).is_ok()
            || read_researcher_native_report(contents, display_path).is_ok()),
        unsupported => bail!(
            "assignment role '{}' has no direct report parser contract",
            unsupported.as_str()
        ),
    }
}

fn direct_assignment_orchestration_role(role: AgentRole) -> Result<OrchestrationRole> {
    match role {
        AgentRole::ChildOrchestrator => Ok(OrchestrationRole::Orchestrator),
        AgentRole::Worker => Ok(OrchestrationRole::Worker),
        AgentRole::Researcher => Ok(OrchestrationRole::Researcher),
        unsupported => bail!(
            "assignment role '{}' has no direct orchestration role contract",
            unsupported.as_str()
        ),
    }
}

fn codex_output_schema_path(authoritative: &Path) -> Result<PathBuf> {
    let parent = authoritative
        .parent()
        .context("authoritative report schema path has no parent")?;
    let file_name = authoritative
        .file_name()
        .and_then(OsStr::to_str)
        .context("authoritative report schema file name is not UTF-8")?;
    let stem = file_name
        .strip_suffix(".schema.json")
        .context("authoritative report schema must end in .schema.json")?;
    Ok(parent.join(format!("{stem}.codex-output.schema.json")))
}

fn bind_runtime_read_only_schema_files(
    mut command: ExternalAgentCommand,
    runtime: SupervisorRuntime,
    schema_paths: &[&Path],
) -> ExternalAgentCommand {
    if runtime != SupervisorRuntime::Fake {
        for schema_path in schema_paths {
            command = command.with_read_only_input_file((*schema_path).to_path_buf());
        }
    }
    command
}

pub(super) fn read_authenticated_review_transcript(
    writer: &mut ArtifactRunWriter,
    transcript_relative: &Path,
) -> Result<String> {
    if transcript_relative.is_absolute()
        || transcript_relative.as_os_str().is_empty()
        || transcript_relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("review transcript artifact path is not canonical relative form");
    }
    // Authenticate and decode the complete retained evidence under the supervisor-report cap.
    // Only the later review-lens request is excerpted to its smaller, independent request limit.
    // The shared writer remains locked by the caller. Authenticate the exact bytes
    // before allowing review to read them, independently of sibling scratch state.
    let bytes = writer
        .read_authenticated(transcript_relative, MAX_SUPERVISOR_REPORT_BYTES)
        .context("failed to authenticate retained transcript artifact manifest before read")?;
    String::from_utf8(bytes).context("child transcript evidence is not valid UTF-8")
}

pub(super) fn supervisor_review_lens_binding_material(
    assignment: &OrchestratorAssignment,
    child_report: &OrchestratorReviewReport,
    candidate: Option<&SupervisorCandidateInspection>,
    held_out: Option<&held_out::HeldOutCandidateEvidence>,
) -> Result<crate::review::ReviewLensBindingMaterial> {
    if !report_failed(child_report) && candidate.is_none() {
        bail!("accepted child report has no authenticated supervisor candidate binding");
    }
    let worker_validations = child_report
        .worker_reports
        .iter()
        .map(|worker| {
            json!({
                "worker_id": worker.id,
                "validation_results": worker.validation_results,
            })
        })
        .collect::<Vec<_>>();
    let auditor_validations = child_report
        .audit_reports
        .iter()
        .map(|auditor| {
            json!({
                "auditor_id": auditor.id,
                "validation_results": auditor.validation_results,
            })
        })
        .collect::<Vec<_>>();
    let mut validation_bindings = json!({
        "validation_candidate": candidate.map(|inspection| &inspection.binding),
        "orchestrator_validation_results": child_report.validation_results,
        "worker_validation_results": worker_validations,
        "child_auditor_validation_results": auditor_validations,
    });
    if let Some(held_out) = held_out {
        validation_bindings["parent_held_out_validation"] = serde_json::to_value(held_out)?;
    }
    Ok(crate::review::ReviewLensBindingMaterial {
        candidate_binding: json!({
            "supervisor_inspected": candidate.map(|inspection| &inspection.binding),
        }),
        path_bindings: json!({
            "assigned_paths": assignment.assigned_paths,
            "child_reported_paths": child_report.files_changed,
            "supervisor_observed_paths": candidate.map(|inspection| &inspection.changed_paths),
        }),
        validation_bindings,
    })
}

fn requires_hosted_pre_action_review(command: &ExternalAgentCommand) -> bool {
    command.workspace_access == WorkspaceAccess::ReadOnly
        || command.writable_launch_target
            == crate::runtime_adapter::WritableLaunchTarget::PrimaryWorktree
}

fn configure_assignment_phase_command(
    command: ExternalAgentCommand,
    phase: AssignmentPhase,
    assigned_paths: &[PathBuf],
) -> Result<ExternalAgentCommand> {
    match phase {
        AssignmentPhase::Planning => {
            if !command.worktree_control_exceptions.is_empty() {
                bail!("planning child command may not contain writable control exceptions");
            }
            Ok(command.with_workspace_access(WorkspaceAccess::ReadOnly))
        }
        AssignmentPhase::Execution => configure_writable_child_command(command, assigned_paths),
    }
}

#[cfg(test)]
#[cfg(unix)]
pub(crate) fn configure_assignment_phase_command_for_test(
    command: ExternalAgentCommand,
    phase: AssignmentPhase,
    assigned_paths: &[PathBuf],
) -> Result<ExternalAgentCommand> {
    configure_assignment_phase_command(command, phase, assigned_paths)
}

fn validated_assignment_phase_for_launch(
    assignment: &OrchestratorAssignment,
    index: usize,
    assignment_schedule: &[AssignmentScheduleEntry],
) -> Result<AssignmentPhase> {
    assignment_schedule
        .get(index)
        .filter(|entry| entry.assignment_id == assignment.id && entry.flattened_index == index)
        .context("assignment launch is not bound to its validated schedule entry")?;
    Ok(assignment.phase)
}

#[allow(clippy::too_many_arguments)]
fn worktree_writable_admission_record(
    assignment_id: &str,
    assigned_paths: &[PathBuf],
    attempt: usize,
    worktree: &WorktreeRecord,
    claim: &PathClaim,
    authenticated_claims: &[PathClaim],
    command: &ExternalAgentCommand,
    runtime: SupervisorRuntime,
    phase: AssignmentPhase,
) -> Result<Option<crate::external_agent::WorktreeWritableAdmission>> {
    if phase == AssignmentPhase::Planning {
        if command.workspace_access != WorkspaceAccess::ReadOnly {
            bail!(
                "planning assignment '{}' attempted to request writable workspace admission",
                assignment_id
            );
        }
        return Ok(None);
    }
    if command.workspace_access == WorkspaceAccess::ReadOnly
        || command.writable_launch_target
            == crate::runtime_adapter::WritableLaunchTarget::PrimaryWorktree
    {
        return Ok(None);
    }
    if command.writable_launch_target
        != crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree
    {
        bail!("writable child launch has an unsupported workspace target");
    }
    if !crate::external_agent::managed_worktree_binds_assignment(
        &worktree.name,
        assignment_id,
        attempt,
    ) || command.cwd != worktree.path
    {
        bail!(
            "writable child launch is not bound to assignment '{}' managed worktree",
            assignment_id
        );
    }
    if claim.agent_id != assignment_id || claim.paths != assigned_paths {
        bail!(
            "writable child launch claim does not exactly bind assignment '{}' paths",
            assignment_id
        );
    }
    if !authenticated_claims.iter().any(|held| held == claim) {
        bail!(
            "writable child launch claim for assignment '{}' is not held in authenticated state",
            assignment_id
        );
    }
    let capabilities = command
        .selected_writable_capabilities(runtime, Some(assignment_id))
        .with_context(|| {
            format!(
                "writable child launch for assignment '{}' did not prove its selected runtime contract",
                assignment_id
            )
        })?;
    if let Some(reason) = capabilities.writable_launch_refusal(command.writable_launch_target) {
        bail!(
            "writable child launch for assignment '{}' lacks verified native sandbox admission: {}",
            assignment_id,
            reason
        );
    }
    if capabilities.side_effect_confinement
        != crate::runtime_adapter::SideEffectConfinement::Verified
    {
        bail!(
            "writable child launch for assignment '{}' lacks verified side-effect confinement",
            assignment_id
        );
    }

    Ok(Some(crate::external_agent::WorktreeWritableAdmission {
        version: crate::external_agent::WORKTREE_WRITABLE_ADMISSION_SCHEMA_VERSION,
        assignment_id: assignment_id.to_string(),
        attempt,
        target: command.writable_launch_target,
        worktree: crate::external_agent::ManagedWorktreeAdmission {
            kind: crate::external_agent::ManagedWorktreeAdmissionKind::ManagedDisposable,
            worktree_id: worktree.name.clone(),
        },
        claims: crate::external_agent::HeldPathClaimsAdmission {
            state: crate::external_agent::HeldPathClaimsAdmissionState::Held,
            token: claim.token.get(),
            paths: claim.paths.clone(),
        },
        native_sandbox: crate::external_agent::NativeSandboxAdmission {
            runtime,
            workspace_access: command.workspace_access,
            side_effect_confinement: capabilities.side_effect_confinement,
        },
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompletedLaunchModelProvenance {
    launch_runtime: SupervisorRuntime,
    configured_model: Option<String>,
    launched_model: Option<String>,
    resolution_observation: ModelResolutionObservation,
}

impl CompletedLaunchModelProvenance {
    fn from_resolution(
        launch_runtime: SupervisorRuntime,
        configured: &RoleModelSelection,
        resolution: &RoleModelResolution,
    ) -> Self {
        Self {
            launch_runtime,
            configured_model: configured.model.clone(),
            launched_model: resolution.selection.model.clone(),
            resolution_observation: resolution.observation,
        }
    }

    fn transition_subject_model(&self) -> Option<&str> {
        if let Some(model) = self.launched_model.as_deref() {
            return Some(model);
        }
        if self.launch_runtime == SupervisorRuntime::Fake
            && matches!(
                self.resolution_observation,
                ModelResolutionObservation::RuntimeDefault
                    | ModelResolutionObservation::LocalDeterministicFake
            )
        {
            return self.configured_model.as_deref();
        }
        None
    }
}

// Keep the established command-only helper type-checked for its direct policy
// regressions. Attempt publication must use the complete resolution below so
// launch provenance is not recomputed after the command is bound.
const _: fn(
    ExternalAgentCommand,
    &SupervisorPlan,
    AgentRole,
    SupervisorRuntime,
    &RuntimeModelCatalog,
) -> Result<ExternalAgentCommand> = apply_role_model_selection;

struct BoundSelectedRuntimeLaunch {
    command: ExternalAgentCommand,
    model_provenance: CompletedLaunchModelProvenance,
}

fn admit_assignment_role_category(
    assignment: &OrchestratorAssignment,
    launch_runtime: SupervisorRuntime,
    resolution: &RoleModelResolution,
) -> Result<()> {
    let category = assignment.effective_role_category();
    if launch_runtime != SupervisorRuntime::Fake
        && crate::selection::routing_policy::current_routing_policy().is_some()
    {
        return validate_known_judgment_role_model(
            assignment.role,
            resolution.selection.model.as_deref(),
        );
    }
    match launch_runtime {
        // The fake runtime never executes a provider model. Catalog observation
        // may be `runtime_default` on the CLI path; still skip capability
        // admission so simulation-only runs can store and exercise categories.
        SupervisorRuntime::Fake => Ok(()),
        _ => admit_role_category(category, resolution.selection.model.as_deref()),
    }
    .with_context(|| {
        format!(
            "assignment '{}' category '{}' refused at execution admission",
            assignment.id,
            category.as_str()
        )
    })
}

fn direct_worker_mechanical_duty(
    assignment: &OrchestratorAssignment,
    assignment_metadata: &AssignmentMetadata,
) -> Option<MechanicalTerminalDuty> {
    if assignment.role != AgentRole::Worker {
        return None;
    }
    assignment_metadata.direct_mechanical_duty(&assignment.id)
}

fn sealed_mechanical_executor_duty(duty: MechanicalTerminalDuty) -> SealedMechanicalExecutorDuty {
    match duty {
        MechanicalTerminalDuty::ApplyExplicitTextReplacement => {
            SealedMechanicalExecutorDuty::ApplyExplicitTextReplacement
        }
        MechanicalTerminalDuty::RunPreselectedCommand => {
            SealedMechanicalExecutorDuty::RunPreselectedCommand
        }
        MechanicalTerminalDuty::FormatPreselectedFiles => {
            SealedMechanicalExecutorDuty::FormatPreselectedFiles
        }
        MechanicalTerminalDuty::EnumerateDeclaredArtifacts => {
            SealedMechanicalExecutorDuty::EnumerateDeclaredArtifacts
        }
        MechanicalTerminalDuty::ValidateAgainstFixedSchema => {
            SealedMechanicalExecutorDuty::ValidateAgainstFixedSchema
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_selected_runtime_launch(
    mut command: ExternalAgentCommand,
    assignment: &OrchestratorAssignment,
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    launch_runtime: SupervisorRuntime,
    catalog: &RuntimeModelCatalog,
    effort_was_requested: bool,
    mechanical_duty: Option<MechanicalTerminalDuty>,
    purpose: &ChildAttemptPurpose<'_, '_>,
) -> Result<BoundSelectedRuntimeLaunch> {
    let gemini_model_only = launch_runtime == SupervisorRuntime::GeminiCli;
    if gemini_model_only && (effort_was_requested || command.reasoning_effort.is_some()) {
        bail!(crate::external_agent::gemini_bridge::UNSUPPORTED_EFFORT);
    }
    if launch_runtime == SupervisorRuntime::Codex {
        command = command.with_development_codex_network(options.development_codex_network);
    }
    // Vibe admission is decided on the effective launch runtime, before any
    // researcher or read-only admission, so a selector override cannot bypass
    // the direct execution-phase terminal Worker requirement.
    super::vibe_worker::validate_assignment(assignment, launch_runtime)?;
    super::deepseek_qualification::validate_assignment(assignment, launch_runtime)?;
    if assignment.role == AgentRole::Researcher {
        validate_researcher_assignment(assignment)?;
        if !matches!(
            launch_runtime,
            SupervisorRuntime::Codex | SupervisorRuntime::GeminiCli | SupervisorRuntime::DeepSeek
        ) {
            bail!("researcher requires a supported strict Linux read-only runtime");
        }
    }
    let deepseek_read_only = launch_runtime == SupervisorRuntime::DeepSeek
        && assignment.role == AgentRole::Researcher
        && assignment.effective_role_category().is_read_only()
        && assignment.worker_assignments.is_empty();
    if launch_runtime == SupervisorRuntime::DeepSeek && !deepseek_read_only {
        if options.runtime != SupervisorRuntime::Codex || options.parent_node.is_some() {
            bail!("DeepSeek writable qualification requires top-level Codex control");
        }
        super::runtime_executables::selected_program(launch_runtime, options)?
            .context("DeepSeek writable qualification requires a frozen executable binding")?;
        if !super::deepseek_qualification::terminal_worker(assignment) {
            bail!("DeepSeek headless requires a read-only Researcher or an explicitly qualified non-delegating terminal Worker; authority and delegation roles are refused");
        }
        if !super::deepseek_qualification::admits_worker(
            &options.repo,
            options.run_id.as_str(),
            &assignment.id,
        ) {
            bail!(
                "{}",
                super::deepseek_qualification::writable_refusal(
                    super::deepseek_qualification::operator_flag_bound(
                        &options.repo,
                        options.run_id.as_str(),
                    )
                )
            );
        }
    }
    let configured = effective_role_model_selection(plan, assignment.role);
    let resolution = catalog.resolve_role_model_selection(&configured, launch_runtime)?;
    if launch_runtime == SupervisorRuntime::DeepSeek
        && !deepseek_read_only
        && !super::deepseek_qualification::writable_candidate_matches(
            &options.repo,
            options.run_id.as_str(),
            &assignment.id,
            resolution.selection.model.as_deref(),
            resolution.selection.reasoning_effort.as_deref(),
        )
    {
        bail!("DeepSeek writable qualification selected identity differs from archived intent");
    }
    if launch_runtime == SupervisorRuntime::Vibe {
        // Vibe has no served-effort guarantee, so only the model id is
        // validated: it must be operator-declared by the role catalog and a
        // plain provider identifier before it reaches argv.
        crate::runtime_adapter::vibe::validate_model(resolution.selection.model.as_deref())
            .with_context(|| {
                format!(
                    "Vibe assignment '{}' requires an operator-declared model for role '{}'",
                    assignment.id,
                    assignment.role.as_str()
                )
            })?;
    }
    let loaded_route = crate::selection::routing_policy::current_routing_policy().is_some()
        && launch_runtime != SupervisorRuntime::Fake;
    if loaded_route {
        crate::selection::routing_policy::validate_selected_launch(
            assignment.role.as_str(),
            launch_runtime.as_str(),
            resolution
                .selection
                .model
                .as_deref()
                .context("selected launch has no model")?,
            resolution
                .selection
                .reasoning_effort
                .as_deref()
                .context("selected launch has no effort")?,
        )?;
    }
    let model_provenance =
        CompletedLaunchModelProvenance::from_resolution(launch_runtime, &configured, &resolution);
    let gemini_read_only = launch_runtime == SupervisorRuntime::GeminiCli
        && matches!(
            assignment.role,
            AgentRole::Researcher | AgentRole::Auditor | AgentRole::GateClassifier
        )
        && assignment.effective_role_category().is_read_only()
        && assignment.worker_assignments.is_empty();
    let managed_control_parent = purpose.is_managed_parent()
        && assignment.role == AgentRole::ChildOrchestrator
        && assignment.phase == AssignmentPhase::Execution
        && assignment.effective_role_category() == RoleCategory::DelegatingCoordinator
        && !assignment.worker_assignments.is_empty();
    if launch_runtime.is_adapter_subprocess()
        && !gemini_read_only
        && !deepseek_read_only
        && !loaded_route
    {
        authorize_bounded_leaf_runtime_role(assignment.role).with_context(|| {
            format!(
                "selected runtime '{}' cannot launch judgment or delegating role '{}'",
                crate::runtime_adapter::AdapterId::from_runtime(launch_runtime),
                assignment.role.as_str()
            )
        })?;
    }
    let is_writable_native_terminal_worker = assignment.phase == AssignmentPhase::Execution
        && assignment.role == AgentRole::Worker
        && assignment.effective_role_category() == RoleCategory::NonDelegatingTerminalWorker
        && assignment.worker_assignments.is_empty();
    if matches!(
        launch_runtime,
        SupervisorRuntime::Grok | SupervisorRuntime::ClaudeCode
    ) && !is_writable_native_terminal_worker
        && !managed_control_parent
    {
        let requirement = if launch_runtime == SupervisorRuntime::ClaudeCode {
            crate::external_agent::WRITABLE_CLAUDE_TERMINAL_WORKER_REQUIRED
        } else {
            crate::external_agent::WRITABLE_GROK_TERMINAL_WORKER_REQUIRED
        };
        bail!(
            "{}: assignment '{}' must be an execution-phase, explicitly bound non-delegating terminal Worker with no nested assignments",
            requirement,
            assignment.id
        );
    }
    admit_assignment_role_category(assignment, launch_runtime, &resolution)?;
    if gemini_read_only
        || deepseek_read_only
        || (managed_control_parent && launch_runtime != SupervisorRuntime::Fake)
    {
        command = command.with_workspace_access(WorkspaceAccess::ReadOnly);
    }
    if launch_runtime.is_adapter_subprocess()
        || (launch_runtime == SupervisorRuntime::Codex
            && options.runtime != SupervisorRuntime::Codex)
        || super::runtime_executables::captured_binding().is_some()
    {
        command.program = selected_runtime_program(launch_runtime, options)?;
    }
    if launch_runtime.is_adapter_subprocess() {
        command = command.with_runtime_adapter(
            launch_runtime,
            crate::runtime_adapter::RuntimeAdapterConfig::try_from_environment(launch_runtime)?,
        );
        if command.runtime_adapter.is_none() {
            bail!(
                "selected runtime '{}' could not be translated into a supported executable command",
                crate::runtime_adapter::AdapterId::from_runtime(launch_runtime)
            );
        }
        let model = resolution.selection.model.clone().with_context(|| {
            format!(
                "selected runtime '{}' assignment '{}' has no model",
                crate::runtime_adapter::AdapterId::from_runtime(launch_runtime),
                assignment.id
            )
        })?;
        let bound_priors = super::prior_input::current_priors();
        if !loaded_route {
            if let Some(priors) = &bound_priors {
                let runtime =
                    crate::runtime_adapter::AdapterId::from_runtime(launch_runtime).as_str();
                if !priors
                    .models
                    .iter()
                    .any(|prior| prior.runtime == runtime && prior.model == model)
                {
                    bail!(
                    "operator prior data has no dated prior for selected adapter model '{runtime}:{model}'"
                );
                }
            }
        }
        if loaded_route || bound_priors.is_some() || recorded_model_is_weak_mechanical(&model) {
            authorize_known_executor_role_model(
                assignment.role,
                Some(model.as_str()),
                mechanical_duty,
            )?;
        }
        // Gemini uses the resolved effort for routing checks only. Bind the
        // actual model-only launch before issuing any command-bound authority.
        let launch_effort = if gemini_model_only {
            None
        } else {
            resolution.selection.reasoning_effort.clone()
        };
        command = command.with_model_selection(Some(model), launch_effort);
        if deepseek_read_only {
            let context = crate::runtime_adapter::LaunchContext {
                prompt: &command.prompt,
                model: command.model.as_deref(),
                effort: command.reasoning_effort.as_deref(),
                cwd: &command.cwd,
                output: &command.output_last_message,
            };
            let config = command
                .runtime_adapter
                .as_ref()
                .context("DeepSeek researcher launch has no adapter configuration")?;
            let contract =
                crate::runtime_adapter::deepseek::prove_read_only_launch(config, &context, None)?;
            if contract.admits_worktree_writable || !contract.side_effect_confinement_verified {
                bail!("DeepSeek read-only headless contract was not proved");
            }
        }
        prerender_selected_runtime_adapter_command(&command, launch_runtime)?;
        return Ok(BoundSelectedRuntimeLaunch {
            command,
            model_provenance,
        });
    }
    authorize_resolved_executor_model(
        assignment.role,
        configured.model.as_deref(),
        resolution.selection.model.as_deref(),
        resolution.observation,
        launch_runtime,
        mechanical_duty,
    )?;
    command = command.with_model_selection(
        resolution.selection.model.clone(),
        resolution.selection.reasoning_effort.clone(),
    );
    Ok(BoundSelectedRuntimeLaunch {
        command,
        model_provenance,
    })
}

fn bind_selected_native_execution_workspace(
    mut command: ExternalAgentCommand,
    assignment: &OrchestratorAssignment,
    launch_runtime: SupervisorRuntime,
    managed_worktree: &Path,
    writable_execution: bool,
) -> Result<ExternalAgentCommand> {
    if !matches!(
        launch_runtime,
        SupervisorRuntime::Grok
            | SupervisorRuntime::ClaudeCode
            | SupervisorRuntime::GeminiCli
            | SupervisorRuntime::Cursor
            | SupervisorRuntime::Vibe
            | SupervisorRuntime::DeepSeek
    ) {
        return Ok(command);
    }
    if command.workspace_access != WorkspaceAccess::ReadWrite {
        return Ok(command);
    }
    super::vibe_worker::validate_assignment(assignment, launch_runtime)?;
    let is_writable_terminal_worker = writable_execution
        && assignment.phase == AssignmentPhase::Execution
        && assignment.role == AgentRole::Worker
        && assignment.effective_role_category() == RoleCategory::NonDelegatingTerminalWorker
        && assignment.worker_assignments.is_empty();
    let terminal_worker_requirement = if launch_runtime == SupervisorRuntime::ClaudeCode {
        crate::external_agent::WRITABLE_CLAUDE_TERMINAL_WORKER_REQUIRED
    } else if launch_runtime == SupervisorRuntime::GeminiCli {
        crate::external_agent::WRITABLE_GEMINI_TERMINAL_WORKER_REQUIRED
    } else if launch_runtime == SupervisorRuntime::Vibe {
        crate::external_agent::WRITABLE_VIBE_TERMINAL_WORKER_REQUIRED
    } else if launch_runtime == SupervisorRuntime::DeepSeek {
        crate::runtime_adapter::deepseek::WRITABLE_ADMISSION_REFUSAL
    } else {
        crate::external_agent::WRITABLE_GROK_TERMINAL_WORKER_REQUIRED
    };
    if !is_writable_terminal_worker
        || command.writable_launch_target
            != crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree
    {
        bail!(
            "{}: assignment '{}' selected native launch is not exactly bound to its writable managed child worktree",
            terminal_worker_requirement,
            assignment.id
        );
    }
    command.cwd = managed_worktree.to_path_buf();
    command.workspace_access = WorkspaceAccess::ReadWrite;
    let command = command.with_writable_runtime_selection(
        &assignment.id,
        launch_runtime,
        is_writable_terminal_worker,
    )?;
    command
        .selected_writable_capabilities(launch_runtime, Some(&assignment.id))
        .with_context(|| {
            format!(
                "writable {} assignment '{}' did not prove its exact selected launch contract",
                crate::runtime_adapter::AdapterId::from_runtime(launch_runtime),
                assignment.id
            )
        })?;
    Ok(command)
}

#[cfg(test)]
fn bind_selected_grok_execution_workspace(
    command: ExternalAgentCommand,
    assignment: &OrchestratorAssignment,
    launch_runtime: SupervisorRuntime,
    managed_worktree: &Path,
    writable_execution: bool,
) -> Result<ExternalAgentCommand> {
    bind_selected_native_execution_workspace(
        command,
        assignment,
        launch_runtime,
        managed_worktree,
        writable_execution,
    )
}

#[cfg(test)]
pub(super) fn bind_selected_assignment_launch_for_test(
    command: ExternalAgentCommand,
    assignment: &OrchestratorAssignment,
    budget_policy: &AssignmentBudgetPolicy,
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &RuntimeModelCatalog,
) -> Result<(SupervisorRuntime, ExternalAgentCommand)> {
    bind_selected_assignment_launch_with_duty_for_test(
        command,
        assignment,
        budget_policy,
        plan,
        options,
        catalog,
        None,
    )
}

#[cfg(test)]
pub(super) fn bind_selected_assignment_launch_with_duty_for_test(
    command: ExternalAgentCommand,
    assignment: &OrchestratorAssignment,
    budget_policy: &AssignmentBudgetPolicy,
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &RuntimeModelCatalog,
    mechanical_duty: Option<MechanicalTerminalDuty>,
) -> Result<(SupervisorRuntime, ExternalAgentCommand)> {
    let managed_worktree = command.cwd.clone();
    let launch_runtime = assignment_launch_runtime(assignment, options, budget_policy);
    let launch_catalog =
        runtime_model_catalog_for_launch(catalog, options.runtime, launch_runtime)?;
    let bound_launch = bind_selected_runtime_launch(
        command,
        assignment,
        plan,
        options,
        launch_runtime,
        &launch_catalog,
        false,
        mechanical_duty,
        &ChildAttemptPurpose::Ordinary,
    )?;
    let command = bound_launch.command.with_agent_lifecycle(
        &options.repo,
        assignment.role.as_str(),
        options.run_id.as_str(),
        &assignment.id,
    );
    let command = bind_selected_native_execution_workspace(
        command,
        assignment,
        launch_runtime,
        &managed_worktree,
        true,
    )?;
    Ok((launch_runtime, command))
}

pub(super) fn prerender_selected_runtime_adapter_command(
    command: &ExternalAgentCommand,
    launch_runtime: SupervisorRuntime,
) -> Result<()> {
    if !launch_runtime.is_adapter_subprocess() {
        return Ok(());
    }
    let config = command.runtime_adapter.as_ref().with_context(|| {
        format!(
            "selected runtime '{}' is missing its adapter command configuration",
            crate::runtime_adapter::AdapterId::from_runtime(launch_runtime)
        )
    })?;
    let launch = config
        .render(&crate::runtime_adapter::LaunchContext {
            prompt: &command.prompt,
            model: command.model.as_deref(),
            effort: command.reasoning_effort.as_deref(),
            cwd: &command.cwd,
            output: &command.output_last_message,
        })
        .with_context(|| {
            format!(
                "selected runtime '{}' adapter command could not be rendered; refusing to launch",
                crate::runtime_adapter::AdapterId::from_runtime(launch_runtime)
            )
        })?;
    if launch.program.as_os_str().is_empty() {
        bail!(
            "selected runtime '{}' adapter binary is not configured; refusing to launch",
            crate::runtime_adapter::AdapterId::from_runtime(launch_runtime)
        );
    }
    if launch.argv.is_empty() {
        bail!(
            "selected runtime '{}' produced an empty adapter command; refusing to launch",
            crate::runtime_adapter::AdapterId::from_runtime(launch_runtime)
        );
    }
    Ok(())
}

pub(super) fn execute_supervisor_assignment(
    context: AssignmentExecutionContext<'_, '_>,
) -> AssignmentExecutionOutcome {
    let mut outcome = AssignmentExecutionOutcome {
        gate_tracker: Some(GateCorrectionTracker::new(
            context.plan.max_gate_corrections,
        )),
        selection_decisions: context.budget_policy.selector_decisions.clone(),
        ..AssignmentExecutionOutcome::default()
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        execute_supervisor_assignment_inner(&context, &mut outcome)
    }));
    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            outcome.fatal_error = Some(format!(
                "supervisor assignment '{}' aborted: {error:#}",
                context.assignment.id
            ));
        }
        Err(_) => {
            outcome.fatal_error = Some(format!(
                "supervisor assignment '{}' panicked",
                context.assignment.id
            ));
        }
    }
    let journal_parent_id = context
        .assignment_schedule
        .get(context.index)
        .and_then(|entry| entry.parent_assignment_id.as_deref())
        .unwrap_or_else(|| context.options.run_id.as_str());
    if let Some(tracker) = outcome.gate_tracker.as_mut() {
        if let Err(error) =
            tracker.escalate_active(context.artifacts, &context.assignment.id, journal_parent_id)
        {
            let terminalization_error = format!(
                "failed to terminalize gate correction for supervisor assignment '{}': {error:#}",
                context.assignment.id
            );
            outcome.fatal_error = Some(match outcome.fatal_error.take() {
                Some(error) => format!("{error}; {terminalization_error}"),
                None => terminalization_error,
            });
        }
    }
    if let Some(tracker) = outcome.gate_tracker.take() {
        tracker.move_into_outcome(&mut outcome);
    }
    if let Some(signal) = &context.admission_commit {
        signal.notify();
    }
    outcome.quarantine_execution_authority();
    outcome
}

enum AssignmentExecutionDisposition<T> {
    Continue(T),
    Complete,
}

fn refuse_source_head_execution_base(
    outcome: &mut AssignmentExecutionOutcome,
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    assignment: &OrchestratorAssignment,
    journal_parent_id: &str,
    expected: Oid,
    observed: Oid,
) -> Result<()> {
    let ordinal = outcome
        .gate_tracker
        .as_ref()
        .context("gate correction tracker was not initialized")?
        .denials
        .len()
        .saturating_add(1);
    let denial = GateDenial::new(
        gate_correlation_id(&assignment.id, ordinal),
        GateDenialReason::MergeRemediation {
            blocker: GateApplyBlocker::StaleBase,
        },
        VerifiedGateContext::new(
            "source_head_not_execution_base",
            GateCheckSource::ValidationBinding,
            &assignment.assigned_paths,
        )?,
    )?;
    outcome
        .gate_tracker
        .as_mut()
        .context("gate correction tracker was not initialized")?
        .escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
    outcome.assignment_failed = true;
    outcome.findings.push(Finding {
        severity: FindingSeverity::Error,
        message: format!(
            "source_head_not_execution_base: authenticated PR head {expected} differs from managed child execution base {observed}; no model dispatch occurred for this refused attempt"
        ),
        paths: assignment.assigned_paths.clone(),
    });
    Ok(())
}

pub(super) struct AssignmentExecutionPreflight<'a> {
    nested_turn_attempt: std::sync::atomic::AtomicUsize,
    journal_parent_id: &'a str,
    environment_requirements: Vec<EnvironmentRequirement>,
    semantic_token: Option<u64>,
    child_base_head: Oid,
    mandatory_worktree_controls: MandatoryWorktreeControls,
    worktree: WorktreeRecord,
    pub(super) worktree_write_lease: Option<ManagedWorktreeWriteLease>,
    primary_scope_baseline: Option<PrimaryScopeSnapshot>,
    claim: PathClaim,
    managed_process_cancellation: crate::sync_store::ManagedClaimProcessCancellation,
    pub(super) assignment: OrchestratorAssignment,
    _semantic_block_turn: Option<SemanticBlockTurn<'a>>,
}

impl<'a> AssignmentExecutionPreflight<'a> {
    /// Burn the slot before checking the request. Each permit covers one source
    /// attempt, that is one managed parent cycle (#1050). Failed construction and
    /// permit drop never authorize a replacement driver for that attempt or an
    /// earlier one, and a continuation (even) attempt never receives a permit.
    pub(super) fn issue_nested_turn(
        &self,
        parent_attempt: usize,
    ) -> Result<NestedTurnExecutionPermit<'_, 'a>> {
        let valid = parent_attempt % 2 == 1
            && self.assignment.role == AgentRole::ChildOrchestrator
            && self.assignment.phase == AssignmentPhase::Execution;
        // A valid request burns its attempt and every earlier one; a refused
        // request burns every attempt, so no later cycle can follow it.
        let burn = if valid { parent_attempt } else { usize::MAX };
        let previous = self.nested_turn_attempt.fetch_max(burn, Ordering::AcqRel);
        if !valid {
            bail!(
                "nested turn execution permit requires an authored parent execution source attempt"
            );
        }
        if previous >= parent_attempt {
            bail!("nested turn execution permit has already been issued");
        }
        Ok(NestedTurnExecutionPermit {
            preflight: self,
            parent_attempt,
        })
    }

    pub(super) fn managed_process_cancellation(
        &self,
    ) -> &crate::sync_store::ManagedClaimProcessCancellation {
        &self.managed_process_cancellation
    }
}

/// Supervisor-local and deliberately neither Clone nor Deserialize. The reference
/// pins the exact preflight identity for the permit's lifetime, not just its labels.
/// Shared lease observations (including a frozen inbox) are allowed; execution
/// requires an exclusive borrow of this unique permit as well as the outcome.
pub(super) struct NestedTurnExecutionPermit<'owner, 'resources> {
    preflight: &'owner AssignmentExecutionPreflight<'resources>,
    parent_attempt: usize,
}

impl NestedTurnExecutionPermit<'_, '_> {
    pub(super) fn revalidate(
        &self,
        preflight: &AssignmentExecutionPreflight<'_>,
        parent_attempt: usize,
    ) -> Result<()> {
        if !std::ptr::eq(self.preflight, preflight)
            || self.parent_attempt != parent_attempt
            || preflight.nested_turn_attempt.load(Ordering::Acquire) != parent_attempt
        {
            bail!("nested turn execution permit differs from the current preflight or attempt");
        }
        Ok(())
    }
}

fn prepare_assignment_execution<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
) -> Result<AssignmentExecutionDisposition<AssignmentExecutionPreflight<'a>>> {
    prepare_assignment_execution_with_claim(context, outcome, None, None)
}

#[cfg(test)]
thread_local! {
    static ISOLATED_TEST_REFUSE_SPAWN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Only a live frozen Execution-parent turn can supply these owned grants.
/// Children use sibling worktrees; no parent lease or child-provided JSON grants launch authority.
fn dispatch_isolated_parent_workers(
    context: &AssignmentExecutionContext<'_, '_>,
    parent_preflight: &AssignmentExecutionPreflight<'_>,
    parent_attempt: usize,
    grants: Vec<bound_parent_turn::IsolatedWorkerDispatchAuthority>,
    outcome: &mut AssignmentExecutionOutcome,
    policy: &AssignmentBudgetPolicy,
) -> Result<Vec<bound_parent_turn::IsolatedWorkerAttemptEvidence>> {
    let release_states = grants
        .iter()
        .map(|grant| {
            (
                grant.claim().clone(),
                Arc::new(std::sync::atomic::AtomicU8::new(0)),
            )
        })
        .collect::<Vec<_>>();
    let result = dispatch_isolated_parent_workers_inner(
        context,
        parent_preflight,
        parent_attempt,
        grants,
        outcome,
        policy,
        &release_states,
    );
    if result.is_err() {
        for (claim, disposition) in &release_states {
            // 0: no runner entered; 1: actual returned capture settled and empty.
            // 2: an entered runner without that proof; retain durable quarantine.
            if disposition.load(Ordering::Acquire) == 2 {
                outcome.external_containment_failed = true;
                continue;
            }
            match context.sync_store.release(claim.token) {
                Ok(released) => {
                    outcome.claim_tokens.retain(|token| *token != claim.token);
                    outcome.released_claims.push(released);
                }
                Err(error) => outcome.release_errors.push(format!(
                    "isolated proven-unstarted or settled/quiescent claim release: {error:#}"
                )),
            }
        }
    }
    result
}

/// The direct terminal Worker assignment that an isolated managed parent cycle
/// launches for one authored Worker, with the runtime MARS selected for it. A
/// Vibe Worker is admitted by the direct Worker launch of this subject (#1051).
pub(super) fn isolated_worker_subject(
    parent: &OrchestratorAssignment,
    worker: &WorkerAssignment,
    runtime: SupervisorRuntime,
) -> OrchestratorAssignment {
    OrchestratorAssignment {
        assignment_shape: None,
        id: worker.id.clone(),
        phase: AssignmentPhase::Execution,
        runtime: Some(runtime),
        role: AgentRole::Worker,
        role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
        selection_source: worker.selection_source,
        assigned_paths: worker.assigned_paths.clone(),
        semantic_symbols: worker.semantic_symbols.clone(),
        semantic_modules: worker.semantic_modules.clone(),
        task: worker.task.clone().or_else(|| parent.task.clone()),
        worker_assignments: Vec::new(),
        environment_requirements: parent
            .environment_requirements
            .iter()
            .chain(&worker.environment_requirements)
            .cloned()
            .collect(),
        licensed_breakage: parent.licensed_breakage.clone(),
        notes: parent.notes.clone(),
        decision_refs: parent.decision_refs.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_isolated_parent_workers_inner(
    context: &AssignmentExecutionContext<'_, '_>,
    parent_preflight: &AssignmentExecutionPreflight<'_>,
    parent_attempt: usize,
    grants: Vec<bound_parent_turn::IsolatedWorkerDispatchAuthority>,
    outcome: &mut AssignmentExecutionOutcome,
    policy: &AssignmentBudgetPolicy,
    release_states: &[(PathClaim, Arc<std::sync::atomic::AtomicU8>)],
) -> Result<Vec<bound_parent_turn::IsolatedWorkerAttemptEvidence>> {
    use crate::selection::routing_policy;
    if context.execution_runtime != SupervisorExecutionRuntime::Verified
        || context.execution_target.is_some()
        || context.evidence_only_reaudit.is_some()
        || parent_attempt == 0
        || grants.len() < 2
    {
        bail!("isolated dispatch requires a live verified Execution-parent turn");
    }
    let frozen = routing_policy::current_routing_policy()
        .context("isolated dispatch requires the frozen loaded routing policy")?;
    if grants.len() > frozen.policy.tree.max_workers {
        bail!("isolated authored worker set exceeds the loaded tree limit");
    }
    let mut subjects = Vec::new();
    let mut schedule = context.assignment_schedule.to_vec();
    let mut plan = context.plan.clone();
    for (ordinal, grant) in grants.iter().enumerate() {
        grant.revalidate(context, parent_preflight)?;
        let worker = grant.worker();
        let runtime = nested_worker_launch_runtime(
            assignment_launch_runtime(&parent_preflight.assignment, context.options, policy),
            policy,
        );
        // A Vibe Worker is admitted by the direct Worker launch of its subject (#1051).
        if grant.identity().0 != ordinal + 1
            || parent_preflight.assignment.worker_assignments.get(ordinal) != Some(worker)
        {
            bail!("isolated dispatch grant order differs from the frozen authored turn");
        }
        let subject = isolated_worker_subject(&parent_preflight.assignment, worker, runtime);
        if subject.runtime == Some(SupervisorRuntime::Fake) {
            bail!("isolated verified Worker cannot use the simulated runtime");
        }
        if plan.semantic_coordination == SemanticCoordinationMode::Block
            && (!subject.semantic_modules.is_empty() || !subject.semantic_symbols.is_empty())
        {
            bail!("isolated semantic-block Worker requires a prepared semantic turn; no launch authorized");
        }
        let index = schedule.len();
        schedule.push(AssignmentScheduleEntry {
            assignment_id: subject.id.clone(),
            parent_assignment_id: Some(parent_preflight.assignment.id.clone()),
            depth: context
                .assignment_schedule
                .get(context.index)
                .context("isolated parent schedule is missing")?
                .depth
                .checked_add(1)
                .context("isolated tree depth overflow")?,
            flattened_index: index,
        });
        if usize::from(schedule[index].depth) > frozen.policy.tree.max_depth {
            bail!("isolated Worker depth exceeds the loaded tree limit");
        }
        plan.assignments.push(subject.clone());
        subjects.push((index, subject));
    }
    let group_cancellation = context.cancellation.child_scope();
    let width = policy.worker_dispatch_limit.max(1);
    let owner = parent_preflight.assignment.id.as_str();
    let mut results = std::thread::scope(|scope| -> Result<_> {
        let mut pending = grants.into_iter().zip(subjects.iter()).enumerate();
        let mut results = Vec::new();
        // Join each bounded batch before admitting another. In particular, width
        // one preserves authored order through settlement, not merely launch.
        loop {
            let batch = pending.by_ref().take(width).collect::<Vec<_>>();
            if batch.is_empty() {
                break;
            }
            let registered = batch.len() > 1;
            if registered {
                context.budget_ledger.set_concurrent_worker_batch(
                    owner,
                    batch.iter().map(|(_, (_, (_, subject)))| {
                        (
                            subject.id.as_str(),
                            context
                                .budget_config
                                .reservation_tokens(subject.role)
                                .unwrap_or(0),
                        )
                    }),
                )?;
            }
            let mut handles = Vec::new();
            for (ordinal, (grant, (index, subject))) in batch {
                if context.budget_ledger.dispatch_stopped() {
                    let mut child = AssignmentExecutionOutcome {
                        gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
                        ..Default::default()
                    };
                    let result = refuse_stopped_isolated_worker(
                        context,
                        parent_preflight,
                        subject,
                        &mut child,
                    )
                    .and_then(|()| {
                        Err(anyhow!(
                            "isolated Worker budget admission refused before dispatch"
                        ))
                    });
                    results.push((result, child));
                    continue;
                }
                if group_cancellation.is_cancelled() {
                    results.push((
                        Err(anyhow!("isolated Worker cancelled before dispatch")),
                        AssignmentExecutionOutcome::default(),
                    ));
                    continue;
                }
                #[cfg(test)]
                if ISOLATED_TEST_REFUSE_SPAWN.with(std::cell::Cell::get) {
                    group_cancellation.cancel();
                    drop(grant);
                    handles.push(Err(std::io::Error::other(
                        "injected isolated thread creation refusal before runner entry",
                    )));
                    continue;
                }
                let release_state = release_states[ordinal].1.clone();
                let prior_binding = super::prior_input::captured_binding();
                let runtime_binding = super::runtime_executables::captured_binding();
                #[cfg(all(test, target_os = "linux"))]
                let cam_observe_fixture = super::scheduler::captured_cam_observe_test_harness();
                let authorizations = routing_policy::captured_selected_authorizations();
                let frozen = frozen.clone();
                let cancellation = group_cancellation.clone();
                let worker_cancellation = cancellation.clone();
                let worker_gate = current_worker_coordinator();
                let plan = &plan;
                let schedule = &schedule;
                let execute = move || {
                    let _worker_gate = bind_worker_coordinator(worker_gate, &worker_cancellation);
                    #[cfg(all(test, target_os = "linux"))]
                    let _cam_observe_guard =
                        super::scheduler::install_captured_cam_observe_test_harness(
                            cam_observe_fixture,
                        );
                    let _prior = super::prior_input::install_captured(prior_binding);
                    let _runtime = super::runtime_executables::install_captured(runtime_binding);
                    let mut child_outcome = AssignmentExecutionOutcome {
                        gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
                        ..AssignmentExecutionOutcome::default()
                    };
                    let result = (|| {
                        let _policy = routing_policy::bind_routing_policy(Some(frozen))?;
                        routing_policy::install_selected_authorizations(authorizations);
                        let child_context = AssignmentExecutionContext {
                            index: *index,
                            concurrent_mode: true,
                            plan,
                            requested_plan: plan,
                            budget_config: context.budget_config,
                            consultant: context.consultant,
                            assignment_metadata: context.assignment_metadata,
                            assignment: subject,
                            evidence_only_reaudit: None,
                            options: context.options,
                            repo: context.repo,
                            run_dir: context.run_dir,
                            dirs: context.dirs,
                            execution_runtime: context.execution_runtime,
                            execution_target: None,
                            worktree_creation: context.worktree_creation,
                            manager: context.manager,
                            reused: false,
                            sync_store: context.sync_store,
                            semantic_store: context.semantic_store,
                            prepared_semantic_token: None,
                            prepared_semantic_findings: &[],
                            prepared_semantic_signals: &[],
                            prepared_semantic_failed: false,
                            assignment_schedule: schedule,
                            field_guide: context.field_guide,
                            serial_semantic_warn_intents: None,
                            semantic_block_order: None,
                            semantic_block_gate: None,
                            artifacts: context.artifacts,
                            budget_ledger: context.budget_ledger,
                            budget_policy: policy.clone(),
                            admission_commit: None,
                            runtime_model_catalog: context.runtime_model_catalog,
                            cancellation: worker_cancellation,
                            external_runner: context.external_runner,
                        };
                        execute_isolated_worker_capture(
                            &child_context,
                            context,
                            parent_preflight,
                            parent_attempt,
                            grant,
                            &mut child_outcome,
                            policy,
                            &release_state,
                        )
                    })();
                    (result, child_outcome)
                };
                let handle = std::thread::Builder::new().spawn_scoped(scope, move || {
                    let result =
                        run_isolated_worker_in_batch(context.budget_ledger, &cancellation, execute);
                    #[cfg(all(test, target_os = "linux"))]
                    observe_budget_admission_for_test(
                        context.options.run_id.as_str(),
                        "isolated_worker_finished",
                        &subject.id,
                    );
                    result
                });
                if handle.is_err() {
                    group_cancellation.cancel();
                }
                handles.push(handle);
            }
            for handle in handles {
                match handle {
                    Ok(handle) => match handle.join() {
                        Ok(result) => results.push(result),
                        Err(_) => {
                            group_cancellation.cancel();
                            results.push((
                                Err(anyhow!(
                                    "isolated Worker thread panicked; held claims require recovery"
                                )),
                                AssignmentExecutionOutcome::fatal(
                                    "isolated Worker thread panicked",
                                ),
                            ));
                        }
                    },
                    Err(error) => {
                        results.push((Err(error.into()), AssignmentExecutionOutcome::default()));
                    }
                }
            }
            if registered {
                context
                    .budget_ledger
                    .set_concurrent_worker_batch(owner, std::iter::empty())?;
            }
            if results.iter().any(|(result, _)| result.is_err()) {
                break;
            }
        }
        Ok(results)
    })?;
    if context.budget_ledger.dispatch_stopped() {
        // A thread in the last batch may have been waiting for a live grant
        // when its sibling exhausted. Cancellation of that wait is not a
        // provider invocation. Record its budget refusal as well, exactly once.
        for ((_, subject), (_, state)) in subjects.iter().zip(release_states) {
            let already_refused = results.iter().any(|(_, child)| {
                child.gate_tracker.as_ref().is_some_and(|tracker| {
                    tracker.denials.iter().any(|denial| {
                        denial.context.owner == subject.id
                            && matches!(denial.reason, GateDenialReason::BudgetAdmission { .. })
                    })
                })
            });
            if state.load(Ordering::Acquire) == 0 && !already_refused {
                let mut child = AssignmentExecutionOutcome {
                    gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
                    ..Default::default()
                };
                let result =
                    refuse_stopped_isolated_worker(context, parent_preflight, subject, &mut child)
                        .and_then(|()| {
                            Err(anyhow!(
                                "unstarted isolated Worker budget admission refused"
                            ))
                        });
                results.push((result, child));
            }
        }
    }
    finish_isolated_worker_batch(
        context.budget_ledger,
        &context.cancellation,
        outcome,
        results,
    )
}

fn finish_isolated_worker_batch<T>(
    ledger: &RunBudgetLedger,
    cancellation: &ProcessCancellation,
    outcome: &mut AssignmentExecutionOutcome,
    results: Vec<(Result<T>, AssignmentExecutionOutcome)>,
) -> Result<Vec<T>> {
    let mut completed = Vec::new();
    let mut errors = Vec::new();
    for (result, child) in results {
        merge_isolated_worker_outcome(outcome, child);
        match result {
            Ok(worker) => completed.push(worker),
            Err(error) => errors.push(error),
        }
    }
    if !errors.is_empty() {
        outcome.assignment_failed = true;
        let clean_partitioned_budget_stop = !ledger.dispatch_stopped()
            && errors.iter().all(worker_completion::is_clean_budget_stop);
        if clean_partitioned_budget_stop {
            outcome.budget_dispatch_stopped = true;
        } else {
            cancellation.cancel();
        }
        return Err(worker_completion::incomplete_set(
            errors,
            clean_partitioned_budget_stop,
        ));
    }
    Ok(completed)
}

fn stopped_isolated_worker_batch_report(
    assignment: &OrchestratorAssignment,
    ledger: &RunBudgetLedger,
    cancellation: &ProcessCancellation,
    outcome: &AssignmentExecutionOutcome,
    error: anyhow::Error,
) -> Result<OrchestratorReviewReport> {
    if !worker_completion::is_clean_partitioned_batch_stop(&error) {
        return Err(error);
    }
    if ledger.dispatch_stopped() || outcome.requires_scheduler_abort() {
        cancellation.cancel();
        return Err(error);
    }
    Ok(OrchestratorReviewReport {
        id: assignment.id.clone(),
        role: assignment.role,
        assigned_paths: assignment.assigned_paths.clone(),
        semantic_symbols: assignment.semantic_symbols.clone(),
        semantic_modules: assignment.semantic_modules.clone(),
        claim_token: None,
        semantic_intent_token: None,
        commands_run: outcome.command_records.clone(),
        environment_failures: Vec::new(),
        files_changed: Vec::new(),
        validation_results: Vec::new(),
        findings: vec![Finding {
            severity: FindingSeverity::Error,
            message: format!("isolated Worker batch stopped at its partitioned budget: {error:#}"),
            paths: assignment.assigned_paths.clone(),
        }],
        field_guide_entries: Vec::new(),
        worker_reports: Vec::new(),
        audit_reports: Vec::new(),
        review_lens_aggregate: None,
        decomposition_completions: Vec::new(),
        licensed_breakage_review: None,
        generated_follow_up_tasks: Vec::new(),
        gate_denials: outcome.gate_denials.clone(),
        gate_correction_outcomes: outcome.gate_correction_outcomes.clone(),
        accepted: false,
        rejected: false,
        status: ReviewStatus::Failed,
        remaining_risk: "the isolated Worker set is incomplete".into(),
        next_safe_action: "review the retained Worker evidence and assignment budget".into(),
    })
}

fn run_isolated_worker_in_batch<T>(
    ledger: &RunBudgetLedger,
    cancellation: &ProcessCancellation,
    execute: impl FnOnce() -> (Result<T>, AssignmentExecutionOutcome),
) -> (Result<T>, AssignmentExecutionOutcome) {
    struct CancelOnPanic<'a>(&'a ProcessCancellation);

    impl Drop for CancelOnPanic<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.cancel();
            }
        }
    }

    let _cancel_on_panic = CancelOnPanic(cancellation);
    let (result, outcome) = execute();
    if ledger.dispatch_stopped()
        || result
            .as_ref()
            .is_err_and(|error| !worker_completion::is_clean_budget_stop(error))
    {
        cancellation.cancel();
    }
    (result, outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_worker_settlement_at_hard_ceiling_cancels_running_sibling() -> Result<()> {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(100),
            ..Default::default()
        })?;
        let request = crate::supervise_budget::BudgetReservationRequest {
            role: AgentRole::Worker,
            tokens: 40,
            cost_usd: None,
        };
        let BudgetAdmission::Admitted { reservation, .. } = ledger.reserve(request.clone())? else {
            bail!("fixture Worker reservation refused");
        };
        assert!(matches!(
            ledger.reserve(request)?,
            BudgetAdmission::Admitted { .. }
        ));
        let cancellation = ProcessCancellation::new();
        let group = cancellation.child_scope();
        let sibling = group.child_scope();
        std::thread::scope(|scope| -> Result<()> {
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(0);
            let sibling = scope.spawn(move || {
                assert!(!sibling.is_cancelled());
                ready_tx.send(()).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !sibling.is_cancelled() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "sibling was not cancelled"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            let ledger = &ledger;
            let group = &group;
            let worker = scope.spawn(move || {
                ready_rx.recv().unwrap();
                run_isolated_worker_in_batch(ledger, group, || {
                    let result = ledger.reconcile(
                        reservation.id,
                        UsageMeasurement::Reliable {
                            tokens: 100,
                            cost_usd: Some(0.0),
                        },
                    );
                    (
                        result.map_err(Into::into),
                        AssignmentExecutionOutcome::default(),
                    )
                })
            });
            // Observe cancellation before joining the Worker that latched the stop.
            sibling.join().unwrap();
            let settlement = worker.join().unwrap().0?;
            assert_eq!(settlement.report.consumed.tokens, 100);
            assert_eq!(settlement.report.active_reservations, 1);
            assert!(group.is_cancelled());
            assert!(!cancellation.is_cancelled());
            Ok(())
        })
    }

    #[test]
    fn child_settlement_cancels_batch_before_persisting_capture() -> Result<()> {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(100),
            ..Default::default()
        })?;
        let BudgetAdmission::Admitted { reservation, .. } =
            ledger.reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 40,
                cost_usd: None,
            })?
        else {
            bail!("fixture Worker reservation refused");
        };
        let mut held = DispatchBudgetReservation {
            ledger: &ledger,
            reservation,
            pricing: None,
            pricing_model: None,
            state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::Fake),
        };
        held.mark_invoked_for_runtime(SupervisorRuntime::Fake)?;
        let temp = tempfile::tempdir()?;
        let command = ExternalAgentCommand::codex(
            "unused",
            temp.path(),
            temp.path().join("prompt"),
            temp.path().join("usage.jsonl"),
            temp.path().join("report"),
            Duration::from_secs(1),
        );
        fs::write(
            &command.json_log,
            br#"{"type":"turn.completed","usage":{"input_tokens":60,"output_tokens":40}}"#,
        )?;
        let run = deterministic_fake_run(&command, Vec::new());
        let cancellation = ProcessCancellation::new();
        let group = cancellation.child_scope();
        let sibling = group.child_scope();
        run_isolated_worker_in_batch(&ledger, &group, || {
            let result = (|| -> Result<()> {
                assert!(!ledger.dispatch_stopped());
                assert!(!sibling.is_cancelled());
                let settlement =
                    settle_returned_child_budget(&mut held, Some(&run), &command, &group)
                        .context("missing child settlement")??;
                assert_eq!(settlement.reliable_usage().unwrap().total_tokens, 100);
                assert!(ledger.dispatch_stopped());
                // This is the boundary before capture persistence, inside the
                // Worker callback where the batch wrapper cannot cancel yet.
                assert!(group.is_cancelled());
                assert!(sibling.is_cancelled());
                assert!(!cancellation.is_cancelled());
                Ok(())
            })();
            (result, AssignmentExecutionOutcome::default())
        })
        .0
    }
}

fn merge_isolated_worker_outcome(
    outcome: &mut AssignmentExecutionOutcome,
    mut child: AssignmentExecutionOutcome,
) {
    outcome.command_records.append(&mut child.command_records);
    outcome
        .selection_decisions
        .append(&mut child.selection_decisions);
    outcome.usage_samples.append(&mut child.usage_samples);
    outcome.usage_incomplete |= child.usage_incomplete;
    outcome.findings.append(&mut child.findings);
    outcome.claim_tokens.append(&mut child.claim_tokens);
    outcome.semantic_tokens.append(&mut child.semantic_tokens);
    outcome.health_signals.append(&mut child.health_signals);
    outcome
        .pre_action_review_metrics
        .append(&mut child.pre_action_review_metrics);
    outcome.gate_denials.append(&mut child.gate_denials);
    if let Some(mut tracker) = child.gate_tracker.take() {
        outcome.gate_denials.append(&mut tracker.denials);
        outcome
            .gate_correction_outcomes
            .append(&mut tracker.outcomes);
    }
    outcome.budget_dispatch_stopped |= child.budget_dispatch_stopped;
    outcome.external_containment_failed |= child.external_containment_failed;
}

fn refuse_stopped_isolated_worker(
    context: &AssignmentExecutionContext<'_, '_>,
    parent: &AssignmentExecutionPreflight<'_>,
    worker: &OrchestratorAssignment,
    outcome: &mut AssignmentExecutionOutcome,
) -> Result<()> {
    // Obtain a real ledger refusal for this authored duty without creating a
    // worktree, reservation, grant or provider invocation after the stop latch.
    let admission = context.budget_ledger.reserve_waiting_for_live_grants(
        BudgetReservationRequest {
            role: worker.role,
            tokens: context
                .budget_config
                .reservation_tokens(worker.role)
                .context("stopped Worker has no admission estimate")?,
            cost_usd: None,
        },
        Duration::ZERO,
        || false,
    )?;
    let refusal = match admission {
        BudgetAdmission::Refused { refusal, .. } => refusal,
        BudgetAdmission::Admitted { reservation, .. } => {
            context.budget_ledger.release(reservation.id)?;
            bail!("stopped isolated Worker unexpectedly admitted");
        }
    };
    record_budget_dispatch_refusal(
        outcome,
        worker,
        (&worker.id, worker.role),
        &refusal,
        None,
        context.artifacts,
        &parent.assignment.id,
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_isolated_worker_capture(
    child: &AssignmentExecutionContext<'_, '_>,
    parent: &AssignmentExecutionContext<'_, '_>,
    parent_preflight: &AssignmentExecutionPreflight<'_>,
    parent_attempt: usize,
    grant: bound_parent_turn::IsolatedWorkerDispatchAuthority,
    outcome: &mut AssignmentExecutionOutcome,
    policy: &AssignmentBudgetPolicy,
    release_state: &std::sync::atomic::AtomicU8,
) -> Result<bound_parent_turn::IsolatedWorkerAttemptEvidence> {
    grant.revalidate(parent, parent_preflight)?;
    #[cfg(test)]
    observe_budget_admission_for_test(
        child.options.run_id.as_str(),
        "preparing",
        &child.assignment.id,
    );
    let worktree_id = grant.worktree_id();
    let mut preflight = match prepare_assignment_execution_with_claim(
        child,
        outcome,
        Some(grant.claim()),
        Some(worktree_id.as_str()),
    )? {
        AssignmentExecutionDisposition::Continue(preflight) => preflight,
        AssignmentExecutionDisposition::Complete => {
            bail!("isolated Worker preflight refused before dispatch")
        }
    };
    grant.revalidate(parent, parent_preflight)?;
    if preflight.child_base_head != parent_preflight.child_base_head
        || preflight.worktree.path == parent_preflight.worktree.path
    {
        bail!("isolated Worker does not hold an independent sibling at the source HEAD");
    }
    let candidate_before =
        primary_worktree_snapshot(&preflight.worktree.path, child.execution_runtime)?;
    if candidate_before.inspection_problem().is_some() {
        bail!("isolated candidate snapshot is incomplete");
    }
    let mut capacity_retry_used = false;
    let mut active_policy = policy.clone();
    let (capture, journals, candidate_after) = loop {
        grant.revalidate(parent, parent_preflight)?;
        let prepared = match prepare_child_attempt_with_purpose(
            child,
            outcome,
            &active_policy,
            &preflight,
            &parent_preflight.assignment.id,
            parent_attempt,
            parent_attempt,
            &None,
            &child
                .dirs
                .schemas
                .join("orchestrator-review-report.schema.json"),
            &child.dirs.schemas.join("worker-report.schema.json"),
            &child.dirs.schemas.join("auditor-report.schema.json"),
            if capacity_retry_used {
                ChildAttemptPurpose::CapacityRetry
            } else {
                ChildAttemptPurpose::Ordinary
            },
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("isolated Worker preparation refused before dispatch")
            }
        };
        let capture_result = dispatch_and_capture_child_attempt_with_release_state(
            child,
            outcome,
            &preflight,
            &parent_preflight.assignment.id,
            parent_attempt,
            prepared,
            Some(release_state),
        );
        if capture_result.is_err() && release_state.load(Ordering::Acquire) == 2 {
            child.cancellation.cancel();
            outcome.external_containment_failed = true;
            std::mem::forget(preflight);
            return capture_result.map(|_| unreachable!());
        }
        let mut capture = capture_result?;
        if capture.post_return_error.is_some() && release_state.load(Ordering::Acquire) == 2 {
            child.cancellation.cancel();
            outcome.external_containment_failed = true;
            let error = capture.post_return_error.take().unwrap();
            // A diagnostic failure must not release an unknown-containment return.
            std::mem::forget(capture);
            std::mem::forget(preflight);
            return Err(error);
        }
        if !capture.external_run.scratch_quiescence_verified() {
            child.cancellation.cancel();
            outcome.external_containment_failed = true;
            // Keep descriptor captures, scratch and sibling locks in quarantine.
            // Durable claims stay active; no release, continuation or replay follows.
            std::mem::forget(capture);
            std::mem::forget(preflight);
            bail!(
                "isolated Worker returned without verified scratch quiescence; resources retained"
            );
        }
        // Retention is independent of report validity, cancellation and continued
        // dispatch authority. It cannot turn a stopped/partial result into acceptance.
        let retention = isolated_worker_evidence::retain(
            child,
            &preflight,
            &parent_preflight.assignment.id,
            parent_attempt,
            capacity_retry_used,
            &capture,
        );
        if let Some(error) = capture.post_return_error.take() {
            return Err(match retention {
                Ok(_) => error,
                Err(retention_error) => error.context(format!(
                    "isolated Worker evidence retention also failed: {retention_error:#}"
                )),
            });
        }
        let (journals, candidate_after) = retention?;
        let primary_after = primary_worktree_snapshot(child.repo, child.execution_runtime)?;
        if candidate_before == candidate_after
            && capture.primary_before == primary_after
            && vibe_worker::retry_capacity_failure(
                child,
                outcome,
                &child.assignment.id,
                &parent_preflight.assignment.id,
                parent_attempt,
                &capture.external_run,
                &capture.command,
                true,
                &mut capacity_retry_used,
            )?
        {
            vibe_worker::reselect_capacity_worker(
                child,
                outcome,
                &mut active_policy,
                &child.assignment.id,
                parent_attempt,
            )?;
            continue;
        }
        if !primary_integrity_changes(&capture.primary_before, &primary_after).is_empty() {
            bail!("isolated Worker changed the protected primary");
        }
        worker_completion::require_completed(child, &capture)?;
        break (capture, journals, candidate_after);
    };
    if child.cancellation.is_cancelled() {
        bail!("isolated Worker was cancelled after its returned dispatch settled; no continuation authorized");
    }
    grant.revalidate(parent, parent_preflight)?;
    let parsed = read_worker_report(
        capture.external_run.output_last_message(),
        &capture.attempt_artifacts.raw_report_relative,
    )?;
    let changes = primary_integrity_changes(&candidate_before, &candidate_after);
    let lease = preflight
        .worktree_write_lease
        .take()
        .context("isolated Worker lost its owned lease")?;
    let evidence = bound_parent_turn::IsolatedWorkerAttemptEvidence::seal(
        parent,
        parent_preflight,
        grant,
        lease,
        parent_attempt,
        capacity_retry_used,
        preflight.semantic_token,
        parsed.report,
        journals,
        capture.attempt_artifacts,
        capture.external_run,
        capture.command,
        capture.model_provenance,
        changes.paths,
        candidate_before,
        candidate_after,
        &capture.budget_reservation,
        capture.usage_settlement,
    )?;
    // The seal has already checked technical completion, scope, journals and
    // safety. Raw Worker acceptance is reserved for the later parent review.
    vibe_worker::resolve_capacity_retry(outcome, evidence.run(), evidence.command());
    Ok(evidence)
}

fn prepare_assignment_execution_with_claim<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    subordinate_claim: Option<&PathClaim>,
    worktree_id: Option<&str>,
) -> Result<AssignmentExecutionDisposition<AssignmentExecutionPreflight<'a>>> {
    let AssignmentExecutionContext {
        index,
        plan,
        requested_plan,
        assignment,
        options,
        repo,
        execution_runtime,
        worktree_creation,
        manager,
        reused,
        evidence_only_reaudit,
        sync_store,
        semantic_store,
        prepared_semantic_token,
        prepared_semantic_findings,
        prepared_semantic_signals,
        prepared_semantic_failed,
        assignment_schedule,
        serial_semantic_warn_intents,
        semantic_block_order,
        semantic_block_gate,
        artifacts,
        cancellation,
        ..
    } = context;
    outcome
        .findings
        .extend(prepared_semantic_findings.iter().cloned());
    outcome
        .health_signals
        .extend(prepared_semantic_signals.iter().copied());
    if *prepared_semantic_failed {
        outcome.assignment_failed = true;
        return Ok(AssignmentExecutionDisposition::Complete);
    }
    let journal_parent_id = assignment_schedule
        .get(*index)
        .context("assignment execution index is outside the validated schedule")?
        .parent_assignment_id
        .as_deref()
        .unwrap_or_else(|| options.run_id.as_str());
    let mut semantic_block_turn = match (semantic_block_gate, semantic_block_order) {
        (Some(gate), Some(order)) => Some(gate.wait_for_turn(*order)?),
        _ => None,
    };
    let mut effective_assignment = (*assignment).clone();
    let claim = if let Some(claim) = subordinate_claim {
        if claim.agent_id != effective_assignment.id
            || claim.paths != effective_assignment.assigned_paths
            || !sync_store.snapshot()?.contains(claim)
        {
            bail!("isolated preflight lost its exact held subordinate claim");
        }
        claim.clone()
    } else {
        loop {
            match sync_store.claim_paths_for_run(
                &options.run_id,
                &effective_assignment.id,
                effective_assignment.assigned_paths.iter(),
            ) {
                Ok(claim) => {
                    if matches!(
                        outcome
                            .gate_tracker
                            .as_ref()
                            .and_then(GateCorrectionTracker::active_reason),
                        Some(GateDenialReason::ClaimConflict)
                    ) {
                        outcome
                            .gate_tracker
                            .as_mut()
                            .context("gate correction tracker was not initialized")?
                            .self_corrected(
                                artifacts,
                                &effective_assignment.id,
                                journal_parent_id,
                            )?;
                    }
                    break claim;
                }
                Err(error) => {
                    let conflicts =
                        claim_conflict_details(sync_store, &effective_assignment.assigned_paths);
                    if conflicts.is_empty() {
                        outcome
                            .health_signals
                            .push(SwarmHealthSignal::ClaimAcquisitionFailed);
                        outcome.findings.push(claim_failure_finding(
                            sync_store,
                            &effective_assignment,
                            &error,
                        ));
                        outcome.assignment_failed = true;
                        return Ok(AssignmentExecutionDisposition::Complete);
                    }
                    outcome
                        .health_signals
                        .push(SwarmHealthSignal::ClaimAcquisitionDenied);
                    let conflicted_paths = conflicts
                        .iter()
                        .map(|conflict| conflict.path.clone())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>();
                    let correction_correlation_id = outcome
                        .gate_tracker
                        .as_ref()
                        .context("gate correction tracker was not initialized")?
                        .correlation_id_for_observation(&effective_assignment.id);
                    let denial = GateDenial::from_claim_conflict(
                        correction_correlation_id,
                        &effective_assignment.id,
                        &conflicted_paths,
                    )
                    .context("failed to construct pre-launch claim-conflict denial")?;
                    if matches!(
                        worktree_creation,
                        SupervisorWorktreeCreation::PrimaryWorktree
                    ) {
                        outcome
                            .gate_tracker
                            .as_mut()
                            .context("gate correction tracker was not initialized")?
                            .escalate(
                                denial,
                                artifacts,
                                &effective_assignment.id,
                                journal_parent_id,
                            )?;
                        outcome.findings.push(claim_failure_finding(
                            sync_store,
                            &effective_assignment,
                            &error,
                        ));
                        outcome.assignment_failed = true;
                        return Ok(AssignmentExecutionDisposition::Complete);
                    }
                    let Some(narrowed) =
                        safely_narrow_claim_scope(&effective_assignment, &conflicted_paths)
                    else {
                        outcome
                            .gate_tracker
                            .as_mut()
                            .context("gate correction tracker was not initialized")?
                            .escalate(
                                denial,
                                artifacts,
                                &effective_assignment.id,
                                journal_parent_id,
                            )?;
                        outcome.findings.push(claim_failure_finding(
                            sync_store,
                            &effective_assignment,
                            &error,
                        ));
                        outcome.assignment_failed = true;
                        return Ok(AssignmentExecutionDisposition::Complete);
                    };
                    let authorized_denial = outcome
                        .gate_tracker
                        .as_mut()
                        .context("gate correction tracker was not initialized")?
                        .authorize(
                            denial,
                            artifacts,
                            &effective_assignment.id,
                            journal_parent_id,
                            &mut outcome.health_signals,
                        )?;
                    if authorized_denial.is_none() {
                        outcome.findings.push(claim_failure_finding(
                            sync_store,
                            &effective_assignment,
                            &error,
                        ));
                        outcome.assignment_failed = true;
                        return Ok(AssignmentExecutionDisposition::Complete);
                    }
                    effective_assignment = narrowed;
                    if let Some(parked) = recheck_narrowed_assignment_preclaim(
                        artifacts,
                        &effective_assignment,
                        &requested_plan.assignments,
                        (repo, context.assignment_metadata),
                        options.runtime,
                        *execution_runtime,
                        *worktree_creation,
                    )? {
                        outcome.findings.extend(parked.findings);
                        outcome.assignment_failed = true;
                        return Ok(AssignmentExecutionDisposition::Complete);
                    }
                }
            }
        }
    };
    outcome.claim_tokens.push(claim.token);
    outcome.claimed_paths = claim.paths.clone();
    let current_primary_head = current_head_oid(repo)?;
    let primary_scope_baseline = if matches!(
        worktree_creation,
        SupervisorWorktreeCreation::PrimaryWorktree
    ) {
        match capture_primary_scope_snapshot(repo, &claim.paths, true, context.execution_runtime) {
            Ok(snapshot) => Some(snapshot),
            Err(error) => {
                record_isolated_assignment_failure(
                    outcome,
                    &effective_assignment,
                    "primary-worktree declared-scope cleanliness preflight",
                    &error,
                );
                return Ok(AssignmentExecutionDisposition::Complete);
            }
        }
    } else {
        None
    };
    // An isolated Worker of a later managed parent cycle receives a fresh sibling
    // worktree and lease identity; its assignment id is unchanged (#1050).
    let worktree_agent_id =
        worktree_id.map_or_else(|| effective_assignment.id.clone(), str::to_string);
    if !reused
        && !matches!(
            worktree_creation,
            SupervisorWorktreeCreation::PrimaryWorktree
        )
    {
        if evidence_only_reaudit.is_some() {
            record_isolated_assignment_failure(
                outcome,
                &effective_assignment,
                "preserved worktree lookup",
                &anyhow!("evidence-only re-audit requires the preserved managed child worktree"),
            );
            return Ok(AssignmentExecutionDisposition::Complete);
        }
        let create_options = WorktreeCreateOptions {
            agent_id: worktree_agent_id.clone(),
            branch: None,
            base: worktree_creation
                .expected_source_head()
                .map(|head| head.to_string()),
            worktree_root: None,
        };
        let create_result = match worktree_creation {
            SupervisorWorktreeCreation::Bound(cleanliness)
            | SupervisorWorktreeCreation::BoundSourceHead(cleanliness, _) => manager
                .create_with_repository_cleanliness(create_options, cleanliness)
                .with_context(|| {
                    format!(
                        "failed to create capability-bound child worktree '{}'",
                        worktree_agent_id
                    )
                }),
            SupervisorWorktreeCreation::ExistingOnly => {
                bail!("existing-only supervisor operation cannot create a child worktree")
            }
            SupervisorWorktreeCreation::PrimaryWorktree => {
                bail!("primary-worktree execution does not create a managed child worktree")
            }
            SupervisorWorktreeCreation::NonpublishableSimulation => {
                manager.create_for_nonpublishable_simulation(create_options)
            }
            #[cfg(test)]
            SupervisorWorktreeCreation::TestOnly | SupervisorWorktreeCreation::VerifiedTestOnly => {
                manager.create_for_test(create_options)
            }
        };
        if let Err(error) = create_result {
            record_isolated_assignment_failure(
                outcome,
                &effective_assignment,
                "worktree creation",
                &error,
            );
            return Ok(AssignmentExecutionDisposition::Complete);
        }
    }
    let worktree_write_lease = if matches!(
        worktree_creation,
        SupervisorWorktreeCreation::PrimaryWorktree
    ) {
        None
    } else {
        match manager
            .acquire_write_execution_lease(&worktree_agent_id)
            .with_context(|| {
                format!(
                    "failed to acquire exclusive execution lease for child worktree '{}'",
                    worktree_agent_id
                )
            }) {
            Ok(lease) => Some(lease),
            Err(error) => {
                record_isolated_assignment_failure(
                    outcome,
                    &effective_assignment,
                    "worktree execution lease acquisition",
                    &error,
                );
                return Ok(AssignmentExecutionDisposition::Complete);
            }
        }
    };
    let worktree = match worktree_write_lease.as_ref() {
        Some(lease) => lease.record().clone(),
        None => WorktreeRecord {
            name: effective_assignment.id.clone(),
            path: repo.to_path_buf(),
            branch: "primary_worktree".to_string(),
        },
    };
    if *reused && worktree_write_lease.is_some() {
        let lease = worktree_write_lease
            .as_ref()
            .context("managed child worktree lease disappeared")?;
        let reusable = if let Some(source) = evidence_only_reaudit {
            inspect_supervisor_candidate(
                repo,
                &effective_assignment,
                lease,
                worktree_creation.expected_source_head(),
            )
            .and_then(|inspection| {
                if inspection.binding != source.operation.preserved_candidate_binding {
                    bail!(
                        "preserved candidate binding changed: expected {:?}, observed {:?}",
                        source.operation.preserved_candidate_binding,
                        inspection.binding
                    );
                }
                Ok(())
            })
        } else {
            ensure_reusable_child_worktree(
                &worktree,
                &worktree_creation
                    .expected_source_head()
                    .unwrap_or(current_primary_head),
            )
        };
        if let Err(error) = reusable {
            if evidence_only_reaudit.is_some() {
                let denial = GateDenial::new(
                    gate_correlation_id(&effective_assignment.id, 1),
                    GateDenialReason::MergeRemediation {
                        blocker: GateApplyBlocker::StaleBase,
                    },
                    VerifiedGateContext::new(
                        &effective_assignment.id,
                        GateCheckSource::ValidationBinding,
                        &effective_assignment.assigned_paths,
                    )?,
                )
                .context("failed to construct preserved-candidate binding denial")?;
                outcome
                    .gate_tracker
                    .as_mut()
                    .context("gate correction tracker was not initialized")?
                    .escalate(
                        denial,
                        artifacts,
                        &effective_assignment.id,
                        journal_parent_id,
                    )?;
            }
            record_isolated_assignment_failure(
                outcome,
                &effective_assignment,
                if evidence_only_reaudit.is_some() {
                    "preserved candidate content binding"
                } else {
                    "reusable worktree validation"
                },
                &error,
            );
            return Ok(AssignmentExecutionDisposition::Complete);
        }
    }
    let mandatory_worktree_controls = match if primary_scope_baseline.is_some() {
        bind_primary_worktree_controls(&worktree.path)
    } else {
        provision_mandatory_worktree_controls(&worktree.path)
    } {
        Ok(controls) => controls,
        Err(error) => {
            record_isolated_assignment_failure(
                outcome,
                &effective_assignment,
                "mandatory worktree control bootstrap",
                &error,
            );
            return Ok(AssignmentExecutionDisposition::Complete);
        }
    };
    if let Err(error) = assignment_worktree_control_exceptions(&effective_assignment.assigned_paths)
    {
        record_isolated_assignment_failure(
            outcome,
            &effective_assignment,
            "worktree control exception derivation",
            &error,
        );
        return Ok(AssignmentExecutionDisposition::Complete);
    }
    let child_base_head = match current_head_oid(&worktree.path).with_context(|| {
        format!(
            "failed to capture base HEAD for child worktree '{}' at {}",
            effective_assignment.id,
            worktree.path.display()
        )
    }) {
        Ok(head) => head,
        Err(error) => {
            record_isolated_assignment_failure(
                outcome,
                &effective_assignment,
                "worktree HEAD capture",
                &error,
            );
            return Ok(AssignmentExecutionDisposition::Complete);
        }
    };
    if let Some(expected) = worktree_creation.expected_source_head() {
        if child_base_head != expected {
            refuse_source_head_execution_base(
                outcome,
                artifacts,
                &effective_assignment,
                journal_parent_id,
                expected,
                child_base_head,
            )?;
            return Ok(AssignmentExecutionDisposition::Complete);
        }
    }
    let semantic_token = if plan.semantic_coordination == SemanticCoordinationMode::Warn {
        if let Some(planned_intents) = serial_semantic_warn_intents {
            let coordination_result = {
                let mut planned_intents = match planned_intents.lock() {
                    Ok(planned_intents) => planned_intents,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let mut relevant_intents = semantic_preview_intents_for_assignment(
                    *index,
                    assignment_schedule,
                    &planned_intents,
                );
                let prior_relevant_count = relevant_intents.len();
                let result = coordinate_semantic_assignment(
                    semantic_store,
                    &effective_assignment,
                    plan.semantic_coordination,
                    &mut outcome.semantic_tokens,
                    &mut relevant_intents,
                    &mut outcome.findings,
                    &mut outcome.health_signals,
                );
                if result.is_ok() && relevant_intents.len() > prior_relevant_count {
                    if let Some(intent) = relevant_intents.pop() {
                        planned_intents.push((*index, intent));
                    }
                }
                result
            };
            let coordination = match coordination_result {
                Ok(coordination) => coordination,
                Err(error) if semantic_resolution_error(&error) => {
                    outcome.assignment_failed = true;
                    outcome
                        .findings
                        .push(semantic_resolution_finding(&effective_assignment, &error));
                    return Ok(AssignmentExecutionDisposition::Complete);
                }
                Err(error) => return Err(error),
            };
            match coordination {
                SemanticAssignmentCoordination::Ready(token) => token,
                SemanticAssignmentCoordination::Blocked(_) => {
                    bail!("warn-mode semantic preview unexpectedly blocked an assignment")
                }
            }
        } else {
            *prepared_semantic_token
        }
    } else {
        let mut planned_semantic_intents = Vec::new();
        let coordination_result = coordinate_semantic_assignment(
            semantic_store,
            &effective_assignment,
            plan.semantic_coordination,
            &mut outcome.semantic_tokens,
            &mut planned_semantic_intents,
            &mut outcome.findings,
            &mut outcome.health_signals,
        );
        drop(semantic_block_turn.take());
        let coordination = match coordination_result {
            Ok(coordination) => coordination,
            Err(error) if semantic_resolution_error(&error) => {
                outcome.assignment_failed = true;
                outcome
                    .findings
                    .push(semantic_resolution_finding(&effective_assignment, &error));
                return Ok(AssignmentExecutionDisposition::Complete);
            }
            Err(error) => return Err(error),
        };
        match coordination {
            SemanticAssignmentCoordination::Ready(token) => token,
            SemanticAssignmentCoordination::Blocked(conflict_count) => {
                outcome.assignment_failed = true;
                outcome.findings.push(Finding {
                    severity: FindingSeverity::Error,
                    message: format!(
                        "semantic coordination blocked assignment '{}' with {conflict_count} blocking conflict(s)",
                        effective_assignment.id
                    ),
                    paths: effective_assignment.assigned_paths.clone(),
                });
                return Ok(AssignmentExecutionDisposition::Complete);
            }
        }
    };
    let environment_requirements = canonical_environment_requirements(&effective_assignment)?;
    let managed_process_cancellation = sync_store
        .managed_process_cancellation_for_claim(claim.token, cancellation)
        .with_context(|| {
            format!(
                "failed to bind managed-process cancellation for assignment '{}'",
                effective_assignment.id
            )
        })?;
    Ok(AssignmentExecutionDisposition::Continue(
        AssignmentExecutionPreflight {
            nested_turn_attempt: std::sync::atomic::AtomicUsize::new(0),
            journal_parent_id,
            environment_requirements,
            semantic_token,
            child_base_head,
            mandatory_worktree_controls,
            worktree,
            worktree_write_lease,
            primary_scope_baseline,
            claim,
            managed_process_cancellation,
            assignment: effective_assignment,
            _semantic_block_turn: semantic_block_turn,
        },
    ))
}

struct PreparedChildAttempt<'a> {
    attempt_artifacts: ChildAttemptArtifacts,
    corrective_retry_used: bool,
    weekly_continuation_fallback: bool,
    command: ExternalAgentCommand,
    command_admission: Option<AssignmentCommandAdmission>,
    worktree_writable_admission: Option<crate::external_agent::WorktreeWritableAdmission>,
    model_provenance: CompletedLaunchModelProvenance,
    primary_before: PrimaryWorktreeSnapshot,
    primary_scope_before: Option<PrimaryScopeSnapshot>,
    incoming_scratch: ArtifactScratchDirectory,
    capture_scratch: ArtifactScratchDirectory,
    incoming_output_root: SecureOutputRoot,
    capture_output_root: SecureOutputRoot,
    launch_runtime: SupervisorRuntime,
    budget_reservation: DispatchBudgetReservation<'a>,
    pre_action_review_context: Option<ReviewContext>,
}

fn bind_codex_assignment_native_delegation(
    command: ExternalAgentCommand,
    runtime: SupervisorRuntime,
    role: AgentRole,
    managed_parent: bool,
) -> ExternalAgentCommand {
    if runtime == SupervisorRuntime::Codex && (managed_parent || role == AgentRole::Worker) {
        command.with_codex_native_delegation_disabled()
    } else {
        command
    }
}

pub(super) fn bind_worker_journal_artifacts(
    mut command: ExternalAgentCommand,
    assignment: &OrchestratorAssignment,
    incoming_root: &Path,
    journal_paths: Vec<PathBuf>,
) -> Result<ExternalAgentCommand> {
    let worker_journal_subject_ids = assignment_worker_journal_subject_ids(assignment)?;
    command.worker_change_required = scheduler::assignment_requires_file_change(assignment);
    if !command.worker_journal_artifacts.is_empty() {
        bail!("worker journal artifacts were already bound before assignment preparation");
    }
    if journal_paths.len() != worker_journal_subject_ids.len() {
        bail!("worker journal reservation count did not match the assignment contract");
    }
    for (worker_id, journal_path) in worker_journal_subject_ids
        .iter()
        .copied()
        .zip(journal_paths)
    {
        let expected_path =
            incoming_root.join(worker_execution_journal_incoming_relative_for_id(worker_id));
        if journal_path != expected_path {
            bail!(
                "worker journal reservation path {} for '{}' did not match the assignment contract path {}",
                journal_path.display(),
                worker_id,
                expected_path.display()
            );
        }
        command = command.with_worker_journal_artifact(
            worker_id.to_string(),
            incoming_root,
            journal_path,
        );
    }
    Ok(command)
}

/// A launch input borrowing authenticated Worker captures and live resources;
/// never deserialized as final-report or resumed-execution authority.
pub(super) struct ParentContinuationLaunch<'evidence> {
    run_id: String,
    assignment: OrchestratorAssignment,
    source_attempt: usize,
    source_runtime: SupervisorRuntime,
    attempt: usize,
    worktree: PathBuf,
    candidate_snapshot: PrimaryWorktreeSnapshot,
    claim_token: u64,
    semantic_token: Option<u64>,
    ordered_worker_ids: Vec<String>,
    summaries: String,
    held_workers: Vec<&'evidence nested_worker_executor::NestedWorkerAttemptEvidence>,
}

#[cfg(test)]
#[cfg(target_os = "linux")]
const MAX_PARENT_CONTINUATION_BYTES: usize = 64 * 1024;

impl<'evidence> ParentContinuationLaunch<'evidence> {
    #[allow(dead_code)] // Fail closed until the live inbox-to-completion binding exists.
    fn from_completed_workers(
        _context: &AssignmentExecutionContext<'_, '_>,
        _preflight: &AssignmentExecutionPreflight<'_>,
        _yielded: &parent_turn_yield::ValidatedParentTurnYield,
        _completed: &'evidence [nested_worker_executor::NestedWorkerAttemptEvidence],
    ) -> Result<Self> {
        bail!("continuation construction unavailable: supervisor-owned state-instance and inbox-generation are not bound through yield/request and completed Worker evidence");
    }

    // This does not prove an inbox generation. It is intentionally absent from
    // non-test builds; matching run/attempt/artifact paths cannot open the gate.
    #[cfg(test)]
    #[cfg(target_os = "linux")]
    fn from_unbound_completed_workers_for_test(
        context: &AssignmentExecutionContext<'_, '_>,
        preflight: &AssignmentExecutionPreflight<'_>,
        yielded: &parent_turn_yield::ValidatedParentTurnYield,
        completed: &'evidence [nested_worker_executor::NestedWorkerAttemptEvidence],
    ) -> Result<Self> {
        let (run_id, parent_id, source_attempt) = yielded.parent_binding();
        let attempt = source_attempt
            .checked_add(1)
            .context("parent turn overflow")?;
        if run_id != context.options.run_id.as_str()
            || parent_id != preflight.assignment.id
            || source_attempt == 0
            || completed.is_empty()
            || completed.len() != yielded.requests().count()
        {
            bail!("continuation differs from the held parent yield and completed Worker set");
        }
        let mut by_id = BTreeMap::new();
        for evidence in completed {
            if by_id
                .insert(evidence.report().id.as_str(), evidence)
                .is_some()
            {
                bail!("continuation contains duplicate completed Worker identities");
            }
        }
        let mut summaries = Vec::new();
        let mut held_workers = Vec::new();
        let mut ordered_worker_ids = Vec::new();
        for (request_id, worker_id) in yielded.requests() {
            let evidence = by_id
                .remove(worker_id)
                .context("continuation Worker result is missing")?;
            let mut authored = preflight
                .assignment
                .worker_assignments
                .iter()
                .filter(|worker| worker.id == worker_id);
            let worker = authored
                .next()
                .context("continuation Worker is not authored")?;
            if authored.next().is_some()
                || worker.role != AgentRole::Worker
                || worker.effective_role_category() != RoleCategory::NonDelegatingTerminalWorker
            {
                bail!("continuation requires one exact authored terminal Worker");
            }
            let worker_runtime = parent_continuation_binding::verified_worker_completion_runtime(
                evidence.model_provenance(),
                evidence.run(),
            )?;
            let report_bytes = evidence
                .run()
                .output_last_message()
                .context("continuation requires a descriptor-held Worker result")?;
            let expected_root = evidence.artifact_root(parent_id, source_attempt, worker_id);
            let expected_artifact = expected_root.join("report.json");
            if report_bytes.len() > MAX_PARENT_CONTINUATION_BYTES
                || evidence.artifacts().raw_report_relative != expected_artifact
                || evidence.artifacts().prompt_path
                    != context.run_dir.join(&expected_root).join("prompt.md")
                || !evidence.run().stdout.target_launch_attempted
                || evidence.run().cwd != preflight.worktree.path
                || !evidence.run().scratch_quiescence_verified()
                || !external_process_completed(evidence.run(), worker_runtime)
                || !external_containment_verified(evidence.run(), worker_runtime)
                || !evidence.run().sandbox_denials().is_empty()
                || !evidence.run().gate_denials().is_empty()
                || evidence.run().external_side_effect_state().is_some()
                || evidence.run().environment_blocked()
                || evidence.report().role != AgentRole::Worker
                || evidence.report().assigned_paths != worker.assigned_paths
                || evidence.report().semantic_symbols != worker.semantic_symbols
                || evidence.report().semantic_modules != worker.semantic_modules
                || evidence.report().claim_token != Some(preflight.claim.token.get())
                || evidence.report().semantic_intent_token != preflight.semantic_token
                || evidence.report().no_further_delegation != Some(true)
                || evidence.report().files_changed != *evidence.observed_changed_paths()
                || evidence.journals().len() != 1
                || !evidence.journals().get(worker_id).is_some_and(|journal| {
                    matches!(journal.status, WorkerExecutionJournalStatus::Loaded(_))
                })
            {
                bail!("continuation Worker evidence is incomplete, oversized or has a different binding");
            }
            if read_worker_report(Some(report_bytes), &expected_artifact)?.report
                != *evidence.report()
            {
                bail!("continuation Worker report differs from its held capture");
            }
            summaries.push(json!({
                "request_id": request_id, "worker_id": worker_id,
                "worker_report": evidence.report(),
                "observed_changed_paths": evidence.observed_changed_paths(),
                "launched_model": evidence.model_provenance().launched_model,
                "report_artifact": expected_artifact,
            }));
            if serde_json::to_vec(&summaries)?.len() > MAX_PARENT_CONTINUATION_BYTES {
                bail!("continuation Worker summaries exceed the payload limit");
            }
            held_workers.push(evidence);
            ordered_worker_ids.push(worker_id.to_string());
        }
        if !by_id.is_empty() {
            bail!("continuation includes an unrequested Worker result");
        }
        let contract = Self {
            run_id: run_id.to_string(),
            assignment: preflight.assignment.clone(),
            source_attempt,
            source_runtime: assignment_launch_runtime(
                &preflight.assignment,
                context.options,
                &context.budget_policy,
            ),
            attempt,
            worktree: preflight.worktree.path.clone(),
            candidate_snapshot: primary_worktree_snapshot(
                &preflight.worktree.path,
                context.execution_runtime,
            )?,
            claim_token: preflight.claim.token.get(),
            semantic_token: preflight.semantic_token,
            ordered_worker_ids,
            summaries: serde_json::to_string(&summaries)?,
            held_workers,
        };
        contract.revalidate(context, preflight, attempt)?;
        Ok(contract)
    }

    fn revalidate(
        &self,
        context: &AssignmentExecutionContext<'_, '_>,
        preflight: &AssignmentExecutionPreflight<'_>,
        attempt: usize,
    ) -> Result<()> {
        if context.execution_runtime != SupervisorExecutionRuntime::Verified
            || context.execution_target.is_some()
            || context.evidence_only_reaudit.is_some()
            || context.assignment != &self.assignment
            || preflight.assignment != self.assignment
            || self.assignment.role != AgentRole::ChildOrchestrator
            || self.assignment.phase != AssignmentPhase::Execution
            || self.run_id != context.options.run_id.as_str()
            || attempt != self.attempt
            || preflight.worktree.path != self.worktree
            || preflight.claim.token.get() != self.claim_token
            || preflight.semantic_token != self.semantic_token
        {
            bail!("continuation launch differs from its held run, turn or assignment resources");
        }
        // The same live resources must still be held even though this input conveys
        // no new admission or permission to execute a Worker.
        if context.cancellation.is_cancelled()
            || preflight
                .managed_process_cancellation
                .cancellation()
                .is_cancelled()
            || !context.sync_store.snapshot()?.contains(&preflight.claim)
        {
            bail!("continuation resources are cancelled or revoked");
        }
        preflight.mandatory_worktree_controls.revalidate()?;
        let observed = primary_worktree_snapshot(&self.worktree, context.execution_runtime)
            .context("failed to capture continuation candidate snapshot")?;
        if self.candidate_snapshot.inspection_problem().is_some()
            || observed.inspection_problem().is_some()
        {
            bail!("continuation candidate snapshot is incomplete");
        }
        if self.candidate_snapshot != observed {
            bail!(
                "continuation candidate snapshot changed since completed Worker results were bound"
            );
        }
        context.manager.verify_write_execution_lease(
            &self.assignment.id,
            preflight
                .worktree_write_lease
                .as_ref()
                .context("continuation lost its write lease")?,
        )?;
        Ok(())
    }

    pub(super) fn binding(&self) -> (&str, &str, usize, usize) {
        (
            &self.run_id,
            &self.assignment.id,
            self.source_attempt,
            self.attempt,
        )
    }
    pub(super) fn worker_ids(&self) -> &[String] {
        &self.ordered_worker_ids
    }
    pub(super) fn summaries(&self) -> &str {
        &self.summaries
    }

    fn authored_worker_captures(
        &self,
    ) -> Result<Vec<&'evidence nested_worker_executor::NestedWorkerAttemptEvidence>> {
        let mut by_id = BTreeMap::new();
        for evidence in &self.held_workers {
            if by_id
                .insert(evidence.report().id.as_str(), *evidence)
                .is_some()
            {
                bail!("continuation duplicates a held Worker capture");
            }
        }
        let ordered = self
            .assignment
            .worker_assignments
            .iter()
            .map(|worker| {
                by_id
                    .remove(worker.id.as_str())
                    .context("continuation is missing an authored Worker capture")
            })
            .collect::<Result<Vec<_>>>()?;
        if !by_id.is_empty() {
            bail!("continuation includes an unauthored Worker capture");
        }
        Ok(ordered)
    }

    pub(super) fn worker_report_references(
        &self,
    ) -> Result<Vec<parent_continuation_response::WorkerReportReference>> {
        self.authored_worker_captures()?
            .into_iter()
            .map(|evidence| {
                Ok(
                    parent_continuation_response::WorkerReportReference::from_capture(
                        &evidence.report().id,
                        evidence
                            .run()
                            .output_last_message()
                            .context("continuation lost its held Worker capture")?,
                    ),
                )
            })
            .collect()
    }
}

enum ChildAttemptPurpose<'a, 'e> {
    Ordinary,
    CapacityRetry,
    ManagedParentInitial,
    ManagedParentContinuation(&'a ParentContinuationLaunch<'e>),
    IsolatedParentContinuation(&'a ParentContinuationLaunch<'e>),
}

impl ChildAttemptPurpose<'_, '_> {
    fn is_managed_parent(&self) -> bool {
        matches!(
            self,
            Self::ManagedParentInitial
                | Self::ManagedParentContinuation(_)
                | Self::IsolatedParentContinuation(_)
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_child_attempt<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    budget_policy: &AssignmentBudgetPolicy,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    max_attempts: usize,
    retry_feedback: &Option<ChildAttemptCorrection>,
    schema_path: &Path,
    worker_schema_path: &Path,
    auditor_schema_path: &Path,
    continuation: Option<&ParentContinuationLaunch<'_>>,
) -> Result<AssignmentExecutionDisposition<Box<PreparedChildAttempt<'a>>>> {
    let purpose = match continuation {
        None => ChildAttemptPurpose::Ordinary,
        Some(launch) => ChildAttemptPurpose::ManagedParentContinuation(launch),
    };
    prepare_child_attempt_with_purpose(
        context,
        outcome,
        budget_policy,
        preflight,
        journal_parent_id,
        attempt,
        max_attempts,
        retry_feedback,
        schema_path,
        worker_schema_path,
        auditor_schema_path,
        purpose,
    )
}

#[allow(dead_code)] // Controller consumes this once the initial parent route is activated.
#[allow(clippy::too_many_arguments)]
fn prepare_managed_parent_initial_attempt<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    budget_policy: &AssignmentBudgetPolicy,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    max_attempts: usize,
    retry_feedback: &Option<ChildAttemptCorrection>,
    schema_path: &Path,
    worker_schema_path: &Path,
    auditor_schema_path: &Path,
) -> Result<AssignmentExecutionDisposition<Box<PreparedChildAttempt<'a>>>> {
    prepare_child_attempt_with_purpose(
        context,
        outcome,
        budget_policy,
        preflight,
        journal_parent_id,
        attempt,
        max_attempts,
        retry_feedback,
        schema_path,
        worker_schema_path,
        auditor_schema_path,
        ChildAttemptPurpose::ManagedParentInitial,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_child_attempt_with_purpose<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    budget_policy: &AssignmentBudgetPolicy,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    max_attempts: usize,
    retry_feedback: &Option<ChildAttemptCorrection>,
    schema_path: &Path,
    worker_schema_path: &Path,
    auditor_schema_path: &Path,
    purpose: ChildAttemptPurpose<'_, '_>,
) -> Result<AssignmentExecutionDisposition<Box<PreparedChildAttempt<'a>>>> {
    let continuation = match purpose {
        ChildAttemptPurpose::ManagedParentContinuation(launch)
        | ChildAttemptPurpose::IsolatedParentContinuation(launch) => Some(launch),
        ChildAttemptPurpose::Ordinary
        | ChildAttemptPurpose::CapacityRetry
        | ChildAttemptPurpose::ManagedParentInitial => None,
    };
    let managed_parent = purpose.is_managed_parent();
    let AssignmentExecutionContext {
        index,
        concurrent_mode,
        plan,
        budget_config,
        consultant,
        assignment_metadata,
        assignment_schedule,
        evidence_only_reaudit,
        options,
        repo,
        run_dir,
        dirs,
        execution_runtime,
        execution_target,
        field_guide,
        artifacts,
        budget_ledger,
        runtime_model_catalog,
        ..
    } = context;
    let assignment = &preflight.assignment;
    if let Some(continuation) = continuation {
        if retry_feedback.is_some() {
            bail!("yield continuation cannot be combined with corrective retry feedback");
        }
        continuation.revalidate(context, preflight, attempt)?;
        if context.execution_runtime != SupervisorExecutionRuntime::Verified {
            bail!("continuation preparation requires verified managed execution");
        }
    }
    if matches!(purpose, ChildAttemptPurpose::ManagedParentInitial)
        && (context.execution_runtime != SupervisorExecutionRuntime::Verified
            || context.execution_target.is_some()
            || context.evidence_only_reaudit.is_some()
            || attempt % 2 != 1
            || assignment.role != AgentRole::ChildOrchestrator
            || assignment.phase != AssignmentPhase::Execution
            || assignment.effective_role_category() != RoleCategory::DelegatingCoordinator
            || assignment.worker_assignments.is_empty())
    {
        bail!(
            "managed parent initial preparation requires a verified execution-phase delegating ChildOrchestrator with authored workers on an odd source attempt and no execution target or evidence-only reaudit"
        );
    }
    if let Some(expected) = context.worktree_creation.expected_source_head() {
        let observed = current_head_oid(&preflight.worktree.path)?;
        if observed != expected {
            refuse_source_head_execution_base(
                outcome,
                artifacts,
                assignment,
                journal_parent_id,
                expected,
                observed,
            )?;
            return Ok(AssignmentExecutionDisposition::Complete);
        }
    }
    let mut continuation_policy = None;
    let shared = &budget_ledger.shared_account;
    if let Some(checkpoint) = continuation {
        let source = checkpoint.source_runtime;
        let now = crate::budget_ledger::unix_now()?;
        if let Some(observed) = shared.weekly_exhaustion(runtime_name(source), now) {
            let mut proposed = budget_policy.clone();
            let selection = proposed.reselect_with_weekly_source(
                options.runtime,
                runtime_model_catalog,
                SelectorReselectionRequest {
                    roles: &[assignment.role],
                    assignment_id: Some(&assignment.id),
                    attempt,
                    primary_cause: SupervisorSelectionEventCause::Retry,
                    retry_count: 0,
                    budget_signal: crate::selection::BudgetSignal::Continue,
                    environment_rejections: &[],
                },
                Some(source),
            );
            let target = assignment_launch_runtime(assignment, options, &proposed);
            if let Ok(events) = selection {
                if target != source
                    && events.iter().any(|event| {
                        let mut input = event.provenance.normalized_input.clone();
                        shared.constrain_weekly_selection(&mut input, runtime_name(source), now);
                        input
                            .pools
                            .iter()
                            .any(|pool| pool.runtime == runtime_name(target) && pool.admission_open)
                    })
                {
                    outcome.selection_decisions.extend(events);
                    continuation_policy = Some(proposed);
                }
            }
            if continuation_policy.is_none() {
                outcome.assignment_failed = true;
                // The isolated controller publishes its receipt after Worker cleanup.
                if matches!(purpose, ChildAttemptPurpose::ManagedParentContinuation(_)) {
                    outcome.candidate_inspection =
                        Some(inspect_assignment_candidate(context, preflight)?);
                }
            }
            outcome.findings.push(account_quota::weekly_finding(
                observed,
                runtime_name(source),
                assignment.role.as_str(),
                crate::account_admission::ExhaustionStage::MidExecution,
                continuation_policy.as_ref().map(|_| runtime_name(target)),
                (continuation_policy.is_some()
                    || matches!(purpose, ChildAttemptPurpose::ManagedParentContinuation(_)))
                .then(|| checkpoint.binding().2),
            ));
            if continuation_policy.is_none() {
                return Err(WeeklyContinuationBlocked.into());
            }
        }
    }
    let budget_policy = continuation_policy.as_ref().unwrap_or(budget_policy);
    let weekly_continuation_fallback = continuation_policy.is_some();
    let fallback_launch_error = |error: anyhow::Error| {
        if weekly_continuation_fallback {
            error.context(WeeklyContinuationBlocked)
        } else {
            error
        }
    };
    let launch_runtime = assignment_launch_runtime(assignment, options, budget_policy);
    let executor = assignment_metadata.executor(&assignment.id, None);
    // SSH checks the weekly fence for a fresh launch after journal recovery.
    if executor == ExecutorSelection::Local {
        if let Some(finding) = weekly_launch_refusal(budget_ledger, assignment.role, launch_runtime)
        {
            outcome.findings.push(finding);
            outcome.assignment_failed = true;
            if continuation.is_some() {
                return Err(WeeklyContinuationBlocked.into());
            }
            return Ok(AssignmentExecutionDisposition::Complete);
        }
    }
    let launch_catalog =
        runtime_model_catalog_for_launch(runtime_model_catalog, options.runtime, launch_runtime)
            .map_err(fallback_launch_error)?;
    let mut runtime_assignment = assignment.clone();
    runtime_assignment.runtime = Some(launch_runtime);
    let assignment = &runtime_assignment;
    let assignment_phase =
        validated_assignment_phase_for_launch(assignment, *index, assignment_schedule)?;
    let worktree = &preflight.worktree;
    if let Err(error) = preflight.mandatory_worktree_controls.revalidate() {
        record_isolated_assignment_failure(
            outcome,
            assignment,
            "mandatory worktree control revalidation",
            &error,
        );
        return Ok(AssignmentExecutionDisposition::Complete);
    }
    let (incoming_name, capture_name) =
        invocation_scratch_names(*index, attempt, false, *concurrent_mode || managed_parent);
    let (incoming_path, capture_path) = with_supervisor_artifacts(artifacts, |writer, _| {
        Ok((
            writer.supervisor_invocation_scratch_path(&incoming_name)?,
            writer.supervisor_invocation_scratch_path(&capture_name)?,
        ))
    })?;
    let capacity_retry = matches!(purpose, ChildAttemptPurpose::CapacityRetry);
    let mut attempt_artifacts = child_attempt_artifacts(
        dirs,
        &incoming_path,
        &capture_path,
        &assignment.id,
        attempt,
        // Keep the rejected attempt's stem: the pending retry binding applies
        // this same directory helper to the original command's prompt path.
        max_attempts > 1 || managed_parent,
    );
    if capacity_retry {
        attempt_artifacts.prompt_path =
            vibe_worker::capacity_retry_artifact_path(&attempt_artifacts.prompt_path);
        attempt_artifacts.raw_report_relative =
            vibe_worker::capacity_retry_artifact_path(&attempt_artifacts.raw_report_relative);
        attempt_artifacts.raw_stdout_relative =
            vibe_worker::capacity_retry_artifact_path(&attempt_artifacts.raw_stdout_relative);
        attempt_artifacts.command_record_relative =
            vibe_worker::capacity_retry_artifact_path(&attempt_artifacts.command_record_relative);
    }
    let corrective_retry_used = retry_feedback.is_some();
    let budget_plan = budget_policy.apply(plan);
    if assignment.role == AgentRole::Researcher && execution_target.is_some() {
        bail!("researcher requires a managed read-only worktree");
    }
    let launch_runtime = assignment_launch_runtime(assignment, options, budget_policy);
    let nested_worker_runtime = nested_worker_launch_runtime(launch_runtime, budget_policy);
    let resolved_prompt_plan = (evidence_only_reaudit.is_none() && !managed_parent)
        .then(|| {
            runtime_resolved_prompt_plan(
                &budget_plan,
                assignment,
                launch_runtime,
                nested_worker_runtime,
                &launch_catalog,
            )
        })
        .transpose()?;
    let continuation_schema = if let Some(contract) = continuation {
        let relative = PathBuf::from("schemas").join(format!(
            "{}-continuation-{attempt}.schema.json",
            assignment.id
        ));
        with_supervisor_artifacts(artifacts, |writer, _| {
            super::schema_artifacts::write_parent_continuation_schemas(writer, &relative, contract)
        })?;
        Ok::<_, anyhow::Error>(Some(run_dir.join(relative)))
    } else if managed_parent {
        let relative = PathBuf::from("schemas")
            .join(format!("{}-initial-{attempt}.schema.json", assignment.id));
        with_supervisor_artifacts(artifacts, |writer, _| {
            super::schema_artifacts::write_parent_initial_yield_schemas(
                writer,
                &relative,
                options.run_id.as_str(),
                assignment,
                attempt,
            )
        })?;
        Ok(Some(run_dir.join(relative)))
    } else {
        Ok(None)
    }?;
    let RenderedPromptWithMeasurements {
        prompt,
        mut measurements,
    } = if let Some(contract) = continuation {
        super::prompts::render_parent_continuation_prompt(
            ChildOrchestratorPromptContext {
                plan: &budget_plan,
                execution_target: None,
                assignment,
                run_dir,
                worktree,
                report_path: &attempt_artifacts.report_path,
                schema_path: continuation_schema
                    .as_deref()
                    .context("missing continuation schema")?,
                worker_schema_path,
                auditor_schema_path,
                consultant,
                claim_context: ChildPromptClaimContext {
                    claim: &preflight.claim,
                    semantic_intent_token: preflight.semantic_token,
                },
            },
            contract,
            field_guide,
        )?
    } else if managed_parent {
        super::prompts::render_managed_parent_initial_prompt(
            ChildOrchestratorPromptContext {
                plan: &budget_plan,
                execution_target: None,
                assignment,
                run_dir,
                worktree,
                report_path: &attempt_artifacts.report_path,
                schema_path: continuation_schema
                    .as_deref()
                    .context("missing managed parent initial schema")?,
                worker_schema_path,
                auditor_schema_path,
                consultant,
                claim_context: ChildPromptClaimContext {
                    claim: &preflight.claim,
                    semantic_intent_token: preflight.semantic_token,
                },
            },
            options.run_id.as_str(),
            attempt,
            field_guide,
            crate::runtime_adapter::AdapterId::parse(launch_runtime.as_str())
                .context("managed parent runtime has no adapter descriptor")?
                .managed_parent_control_protocol(),
        )?
    } else if let Some(source) = evidence_only_reaudit {
        let preserved_base = source
            .operation
            .preserved_candidate_binding
            .primary_head
            .as_deref()
            .context("preserved candidate binding has no primary HEAD")?
            .parse::<Oid>()
            .context("preserved candidate binding primary HEAD is invalid")?;
        let diff = collect_diff_since_base(
            &worktree.path,
            &preserved_base,
            REVIEW_LENS_REQUEST_LIMIT_BYTES,
        )?;
        render_evidence_only_reaudit_prompt(
            assignment,
            worktree,
            &attempt_artifacts.report_path,
            schema_path,
            source,
            &diff,
        )?
    } else {
        render_child_orchestrator_prompt_with_incoming_root_and_field_guide(
            ChildOrchestratorPromptContext {
                plan: resolved_prompt_plan.as_ref().unwrap_or(&budget_plan),
                execution_target: context.execution_target,
                assignment,
                run_dir,
                worktree,
                report_path: &attempt_artifacts.report_path,
                schema_path,
                worker_schema_path,
                auditor_schema_path,
                consultant,
                claim_context: ChildPromptClaimContext {
                    claim: &preflight.claim,
                    semantic_intent_token: preflight.semantic_token,
                },
            },
            &incoming_path,
            assignment_metadata,
            field_guide,
            launch_runtime,
            nested_worker_runtime,
        )?
    };
    if evidence_only_reaudit.is_none() {
        let (assignment_journal_role, assignment_prompt_role) = match assignment.role {
            AgentRole::ChildOrchestrator => (
                OrchestrationRole::Orchestrator,
                SupervisePromptRole::O1ChildOrchestrator,
            ),
            AgentRole::Worker => (
                OrchestrationRole::Worker,
                SupervisePromptRole::TerminalWorker,
            ),
            AgentRole::Researcher => (
                OrchestrationRole::Researcher,
                SupervisePromptRole::Researcher,
            ),
            unsupported => bail!(
                "assignment role '{}' has no direct prompt journal contract",
                unsupported.as_str()
            ),
        };
        record_field_guide_prompt_injection_strict(
            artifacts,
            &assignment.id,
            Some(journal_parent_id),
            assignment_journal_role,
            assignment_prompt_role,
            field_guide,
            attempt,
        )?;
        for worker in assignment
            .worker_assignments
            .iter()
            .filter(|_| !managed_parent)
        {
            record_field_guide_prompt_injection_strict(
                artifacts,
                &worker.id,
                Some(&assignment.id),
                OrchestrationRole::Worker,
                SupervisePromptRole::TerminalWorker,
                field_guide,
                attempt,
            )?;
        }
        if !managed_parent {
            record_field_guide_prompt_injection_strict(
                artifacts,
                &format!("{}-review-auditor", assignment.id),
                Some(&assignment.id),
                OrchestrationRole::Auditor,
                SupervisePromptRole::ReviewAuditor,
                field_guide,
                attempt,
            )?;
        }
    }
    let attempt_prompt = match retry_feedback {
        Some(ChildAttemptCorrection::StructuralReport(shape_problems)) => {
            let report_type = if assignment.role == AgentRole::Worker
                && assignment.role_category == Some(RoleCategory::NonDelegatingTerminalWorker)
            {
                "WorkerReport"
            } else {
                "OrchestratorReviewReport"
            };
            prompt_with_structural_retry(&prompt, report_type, shape_problems)
        }
        Some(ChildAttemptCorrection::Gate(denial, auditor_findings)) => {
            prompt_with_gate_correction(&prompt, denial, auditor_findings)?
        }
        Some(ChildAttemptCorrection::ValidationGate(denial, results)) => {
            prompt_with_validation_correction(&prompt, denial, results)?
        }
        None => prompt,
    };
    let source_inputs = assignment_metadata
        .source_inputs
        .get(&assignment.id)
        .cloned()
        .unwrap_or_default();
    let attempt_prompt = if source_inputs.is_empty() {
        attempt_prompt
    } else {
        crate::external_agent::researcher_inputs::validate_snapshot(
            &worktree.path,
            &source_inputs,
        )?;
        format!("{attempt_prompt}\n\nOperator-declared read-only source inputs (relative to this managed workspace):\n{}\nInspect these exact files. Hash/visibility receipts prove preparation only, not source inspection or acceptance. Do not infer access to any external path from prose.\n", serde_json::to_string_pretty(&source_inputs)?)
    };
    // The messaging verifier requires this static appendix at the exact end of
    // the manifested prompt, after source context and any retry instructions.
    let attempt_prompt = if matches!(purpose, ChildAttemptPurpose::ManagedParentInitial) {
        crate::external_agent::render_prompt_with_managed_worker_request_tool_appendix(
            attempt_prompt,
        )?
    } else if continuation.is_some() {
        attempt_prompt
    } else if launch_runtime_binds_assignment_messaging(launch_runtime) {
        crate::external_agent::render_prompt_with_assignment_messaging_protocol_appendix(
            attempt_prompt,
        )?
    } else {
        attempt_prompt
    };
    measurements.record_final_launch_prompt_bytes(&attempt_prompt)?;
    let prompt_relative = dirs.relative(&attempt_artifacts.prompt_path)?;
    let measurements_relative = prompt_measurements_relative(&prompt_relative);
    with_supervisor_artifacts(artifacts, |writer, _| {
        write_private_prompt(writer, &prompt_relative, &attempt_prompt)?;
        write_artifact_json(
            writer,
            &measurements_relative,
            &measurements,
            MAX_SUPERVISOR_PROMPT_BYTES,
            ArtifactFileDisposition::PrivateEvidence,
        )
    })
    .with_context(|| {
        format!(
            "failed to write prompt {}",
            attempt_artifacts.prompt_path.display()
        )
    })?;

    let mut command = ExternalAgentCommand::codex(
        &options.codex_bin,
        &worktree.path,
        &attempt_artifacts.prompt_path,
        &attempt_artifacts.log_path,
        &attempt_artifacts.report_path,
        Duration::from_secs(budget_plan.child_timeout_seconds),
    );
    let mechanical_duty = direct_worker_mechanical_duty(assignment, assignment_metadata);
    let bound_launch = bind_selected_runtime_launch(
        command,
        assignment,
        &budget_plan,
        options,
        launch_runtime,
        &launch_catalog,
        assignment_metadata.effort_was_requested(
            context.requested_plan,
            assignment.role,
            &assignment.id,
        ),
        mechanical_duty,
        &purpose,
    )
    .map_err(fallback_launch_error)?;
    command = bound_launch.command;
    let direct_report_schema_path = match continuation_schema.as_deref() {
        Some(path) => path.to_path_buf(),
        None => direct_assignment_report_schema_path(
            assignment_attempt_report_role(assignment.role, evidence_only_reaudit.is_some()),
            schema_path,
            worker_schema_path,
        )?,
    };
    command = bind_runtime_output_schema(command, launch_runtime, &direct_report_schema_path)
        .map_err(fallback_launch_error)?;
    let mut read_only_schemas = if managed_parent {
        vec![direct_report_schema_path.as_path()]
    } else {
        vec![schema_path, worker_schema_path, auditor_schema_path]
    };
    if continuation.is_none() && assignment.role == AgentRole::Researcher {
        read_only_schemas.push(&direct_report_schema_path);
    }
    command = bind_runtime_read_only_schema_files(command, launch_runtime, &read_only_schemas);
    // Agent lifecycle records and binds repository metadata. Child-visible Git paths are
    // derived separately from `command.cwd` as an exact linked-worktree allowlist; the
    // owning primary/common checkout is not made visible.
    command = command.with_agent_lifecycle(
        repo,
        assignment.role.as_str(),
        options.run_id.as_str(),
        &assignment.id,
    );
    command = command.with_agent_parent(journal_parent_id);
    command = bind_supervisor_machine_global_staging_cleanup(command, options)?;
    command =
        apply_canonical_environment_requirements(command, &preflight.environment_requirements);
    command = if assignment.role == AgentRole::Researcher {
        configure_researcher_command(command, launch_runtime)?
    } else if evidence_only_reaudit.is_some()
        || managed_parent
        || (launch_runtime == SupervisorRuntime::GeminiCli
            && matches!(
                assignment.role,
                AgentRole::Auditor | AgentRole::GateClassifier
            ))
    {
        configure_read_only_auditor_command(command)?
    } else {
        configure_assignment_phase_command(command, assignment_phase, &assignment.assigned_paths)?
    };
    for input in &source_inputs {
        command = command.with_read_only_input_file(worktree.path.join(&input.path));
    }
    command.researcher_source_inputs = source_inputs;
    // Direct terminal Workers use the same observed app-server route as nested
    // Workers. Bind native-off intent before admission, independently of CAM.
    command = bind_codex_assignment_native_delegation(
        command,
        launch_runtime,
        assignment.role,
        managed_parent,
    );
    if managed_parent && launch_runtime == SupervisorRuntime::Codex {
        command = if matches!(purpose, ChildAttemptPurpose::ManagedParentInitial) {
            command.with_codex_managed_worker_requests()
        } else {
            command.with_codex_managed_readonly_continuation()
        };
    }
    command = command.with_writable_launch_target(match execution_target {
        Some(SupervisorExecutionTarget::PrimaryWorktree { .. }) => {
            crate::runtime_adapter::WritableLaunchTarget::PrimaryWorktree
        }
        None => crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree,
    });
    command = bind_selected_native_execution_workspace(
        command,
        assignment,
        launch_runtime,
        &worktree.path,
        evidence_only_reaudit.is_none(),
    )
    .map_err(fallback_launch_error)?;

    let primary_before = primary_worktree_snapshot(repo, *execution_runtime)?;
    if let Some(error) = primary_before.inspection_problem() {
        bail!("refusing to launch child without a complete primary integrity snapshot: {error}");
    }
    let primary_scope_before = preflight
        .primary_scope_baseline
        .as_ref()
        .map(|_| {
            capture_primary_scope_snapshot(
                repo,
                &assignment.assigned_paths,
                false,
                *execution_runtime,
            )
        })
        .transpose()?;
    let (incoming_scratch, capture_scratch) = with_supervisor_artifacts(artifacts, |writer, _| {
        create_named_invocation_scratches(writer, &incoming_name, &capture_name)
    })?;
    if incoming_scratch.path() != incoming_path || capture_scratch.path() != capture_path {
        with_supervisor_artifacts(artifacts, |writer, _| {
            discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
        })?;
        bail!("artifact scratch paths changed during child setup");
    }
    let incoming_output_root = match SecureOutputRoot::open_private(incoming_scratch.path()) {
        Ok(root) => root,
        Err(error) => {
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            return Err(error).context("failed to bind child incoming scratch root");
        }
    };
    let capture_output_root = match SecureOutputRoot::open_private(capture_scratch.path()) {
        Ok(root) => root,
        Err(error) => {
            drop(incoming_output_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            return Err(error).context("failed to bind parent capture scratch root");
        }
    };
    if incoming_output_root.path() != incoming_scratch.path()
        || capture_output_root.path() != capture_scratch.path()
    {
        drop(incoming_output_root);
        drop(capture_output_root);
        with_supervisor_artifacts(artifacts, |writer, _| {
            discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
        })?;
        bail!("descriptor-held invocation scratch roots changed during setup");
    }
    if evidence_only_reaudit.is_none() && !managed_parent {
        let journal_paths = match precreate_worker_execution_journals(assignment, &incoming_scratch)
        {
            Ok(paths) => paths,
            Err(error) => {
                drop(incoming_output_root);
                drop(capture_output_root);
                with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
                })?;
                return Err(error).context("failed to reserve exact worker journal artifacts");
            }
        };
        command = match bind_worker_journal_artifacts(
            command,
            assignment,
            incoming_scratch.path(),
            journal_paths,
        ) {
            Ok(command) => command,
            Err(error) => {
                drop(incoming_output_root);
                drop(capture_output_root);
                with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
                })?;
                return Err(error).context("failed to bind exact worker journal artifacts");
            }
        };
    }
    let budget_admission = reserve_dispatch_budget_cancellable(
        &budget_plan,
        budget_config,
        budget_ledger,
        (assignment.role, launch_runtime),
        &command,
        &executor,
        &context.cancellation,
    );
    let budget_reservation = match budget_admission {
        Err(error) => {
            drop(incoming_output_root);
            drop(capture_output_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            let run_local_weekly_refusal = error
                .downcast_ref::<account_quota::WeeklyReservationRefused>()
                .is_some();
            if weekly_continuation_fallback && !run_local_weekly_refusal {
                return Err(error.context(WeeklyContinuationBlocked));
            }
            if refused_by_weekly_allowance(&error) {
                if let Some(finding) =
                    weekly_launch_refusal(budget_ledger, assignment.role, launch_runtime)
                {
                    outcome.findings.push(finding);
                    outcome.assignment_failed = true;
                    if continuation.is_some() {
                        return Err(error.context(WeeklyContinuationBlocked));
                    }
                    return Ok(AssignmentExecutionDisposition::Complete);
                }
            }
            if continuation.is_some() && run_local_weekly_refusal {
                return Err(error.context(WeeklyContinuationBlocked));
            }
            return Err(error);
        }
        Ok(DispatchBudgetAdmission::Admitted(reservation)) => reservation,
        Ok(DispatchBudgetAdmission::Refused(refusal)) => {
            drop(incoming_output_root);
            drop(capture_output_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            record_budget_dispatch_refusal(
                outcome,
                assignment,
                (&assignment.id, assignment.role),
                &refusal,
                Some((launch_runtime, &command, budget_ledger)),
                artifacts,
                journal_parent_id,
            )?;
            if weekly_continuation_fallback {
                return Err(WeeklyContinuationBlocked.into());
            }
            return Ok(AssignmentExecutionDisposition::Complete);
        }
    };
    if continuation_policy.is_none() {
        if let Some(event) = budget_policy
            .selector_decisions
            .iter()
            .chain(&budget_policy.initial_selector_decisions)
            .find(|event| event.role == assignment.role)
        {
            let input = &event.provenance.normalized_input;
            if let Some((source, observed)) = input
                .quota_source
                .as_ref()
                .filter(|source| source.runtime.as_str() != runtime_name(launch_runtime))
                .and_then(|source| {
                    let now = crate::budget_ledger::unix_now().ok()?;
                    shared
                        .weekly_exhaustion(source.runtime.as_str(), now)
                        .map(|observed| (source, observed))
                })
            {
                let mut checked = input.clone();
                shared.constrain_weekly_selection(
                    &mut checked,
                    source.runtime.as_str(),
                    crate::budget_ledger::unix_now()?,
                );
                if checked
                    .pools
                    .iter()
                    .any(|pool| pool.runtime == runtime_name(launch_runtime) && pool.admission_open)
                {
                    outcome.findings.push(account_quota::weekly_finding(
                        observed,
                        source.runtime.as_str(),
                        assignment.role.as_str(),
                        crate::account_admission::ExhaustionStage::PreLaunch,
                        Some(runtime_name(launch_runtime)),
                        None,
                    ));
                }
            }
        }
    }
    #[cfg(test)]
    observe_budget_admission_for_test(context.options.run_id.as_str(), "reserved", &assignment.id);
    let pre_action_review_context = if launch_runtime == SupervisorRuntime::Codex {
        match pre_action_review_context(options, assignment, &worktree.path) {
            Ok(review_context) => Some(review_context),
            Err(error) => {
                drop(incoming_output_root);
                drop(capture_output_root);
                with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
                })?;
                return Err(error);
            }
        }
    } else {
        None
    };
    let mut worktree_writable_admission = None;
    if *execution_runtime == SupervisorExecutionRuntime::Verified
        && !context
            .worktree_creation
            .bypass_verified_admission_for_test()
    {
        let authenticated_claims = context
            .sync_store
            .snapshot()
            .context("failed to revalidate authenticated claims before writable launch")?;
        if let Some(admission) = worktree_writable_admission_record(
            &assignment.id,
            &assignment.assigned_paths,
            attempt,
            worktree,
            &preflight.claim,
            &authenticated_claims,
            &command,
            launch_runtime,
            assignment_phase,
        )? {
            let relative = PathBuf::from("assignments").join(format!(
                "{}.attempt-{attempt}.worktree-writable-admission.json",
                assignment.id
            ));
            let schema_relative = PathBuf::from("schemas").join(format!(
                "{}.attempt-{attempt}.worktree-writable-admission.schema.json",
                assignment.id
            ));
            with_supervisor_artifacts(artifacts, |writer, _| {
                write_worktree_writable_admission_schema(writer, &schema_relative)?;
                write_artifact_json(
                    writer,
                    &relative,
                    &admission,
                    MAX_SUPERVISOR_REPORT_BYTES,
                    ArtifactFileDisposition::PrivateEvidence,
                )
            })
            .with_context(|| {
                format!(
                    "failed to persist worktree writable admission for assignment '{}' attempt {}",
                    assignment.id, attempt
                )
            })?;
            worktree_writable_admission = Some(admission);
        }
    }
    if let Some(signal) = &context.admission_commit {
        signal.notify();
    }
    let mut grant = admit_assignment_child_process_intent(
        options.run_id.as_str(),
        assignment.id.as_str(),
        attempt,
        Path::new("codex"),
        command.model.as_deref(),
        ASSIGNMENT_CHILD_PROCESS_DUTY,
    )?;
    if let Some(duty) = mechanical_duty {
        if command
            .model
            .as_deref()
            .is_some_and(recorded_model_is_weak_mechanical)
        {
            authorize_known_executor_role_model(
                AgentRole::Worker,
                command.model.as_deref(),
                Some(duty),
            )?;
            grant = grant.seal_mechanical_executor(
                SealedMechanicalExecutorRole::Worker,
                SealedMechanicalExecutorPhase::MechanicalTerminal,
                sealed_mechanical_executor_duty(duty),
            )?;
        }
    }
    command =
        command.with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant);
    if continuation.is_none() {
        command = pin_cam_authority_socket_for_nested_mars_launch(command, launch_runtime);
    }
    let command_admission_result = if *execution_runtime == SupervisorExecutionRuntime::Verified
        && !context
            .worktree_creation
            .bypass_verified_admission_for_test()
        && assignment_phase == AssignmentPhase::Execution
        && command.workspace_access == WorkspaceAccess::ReadWrite
        && execution_target.is_none()
    {
        AssignmentAttemptAuthority::from_preflight(context, preflight, attempt)
            .and_then(|authority| authority.admit(&assignment.id, &command, launch_runtime))
            .map(Some)
    } else {
        Ok(None)
    };
    let command_admission = match command_admission_result {
        Ok(admission) => admission,
        Err(error) => {
            drop(incoming_output_root);
            drop(capture_output_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            return Err(error);
        }
    };
    if let Some(contract) = continuation {
        // Recheck after preparation as well. The eventual dispatcher/collector
        // must retain and recheck this binding too; neither is activated here.
        if let Err(error) = contract.revalidate(context, preflight, attempt) {
            drop(incoming_output_root);
            drop(capture_output_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            return Err(error);
        }
    }
    Ok(AssignmentExecutionDisposition::Continue(Box::new(
        PreparedChildAttempt {
            attempt_artifacts,
            corrective_retry_used,
            weekly_continuation_fallback,
            command,
            command_admission,
            worktree_writable_admission,
            model_provenance: bound_launch.model_provenance,
            primary_before,
            primary_scope_before,
            incoming_scratch,
            capture_scratch,
            incoming_output_root,
            capture_output_root,
            launch_runtime,
            budget_reservation,
            pre_action_review_context,
        },
    )))
}

// Owned dispatch evidence, not a final report or authority to accept a yield.
// Preserve scratch and reservation ownership until ordinary collection consumes it.
// Containment observations may be negative; callers must not infer quiescence.
struct CapturedChildAttempt<'a> {
    attempt_artifacts: ChildAttemptArtifacts,
    corrective_retry_used: bool,
    model_provenance: CompletedLaunchModelProvenance,
    external_run: ExternalAgentRun,
    command: ExternalAgentCommand,
    primary_before: PrimaryWorktreeSnapshot,
    primary_scope_before: Option<PrimaryScopeSnapshot>,
    incoming_scratch: ArtifactScratchDirectory,
    capture_scratch: ArtifactScratchDirectory,
    budget_reservation: DispatchBudgetReservation<'a>,
    usage_settlement: DispatchUsageSettlement,
    launch_runtime: SupervisorRuntime,
    environment_blocked: bool,
    attempt_containment_verified: bool,
    post_return_error: Option<anyhow::Error>,
}

impl CapturedChildAttempt<'_> {
    fn record_post_return_error(&mut self, error: anyhow::Error) {
        self.post_return_error = Some(match self.post_return_error.take() {
            Some(previous) => {
                previous.context(format!("additional post-return failure: {error:#}"))
            }
            None => error,
        });
    }
}

struct CollectedChildAttempt<'a> {
    attempt_report: OrchestratorReviewReport,
    report_shape_problems: Vec<String>,
    primary_changes: PrimaryIntegrityChanges,
    sandbox_denials: Vec<SandboxDenialEvidence>,
    pre_action_refusals: Vec<GateDenial>,
    external_side_effect_state: Option<ExternalSideEffectState>,
    environment_blocked: bool,
    attempt_containment_verified: bool,
    attempt_artifacts: ChildAttemptArtifacts,
    corrective_retry_used: bool,
    model_provenance: CompletedLaunchModelProvenance,
    external_run: ExternalAgentRun,
    _worker_journal_evidence: WorkerExecutionJournalEvidenceSet,
    _primary_after: PrimaryWorktreeSnapshot,
    _primary_scope_after: Option<PrimaryScopeSnapshot>,
    _budget_reservation: DispatchBudgetReservation<'a>,
    _capture_scratch: ArtifactScratchDirectory,
    _incoming_scratch: ArtifactScratchDirectory,
    _primary_before: PrimaryWorktreeSnapshot,
    _primary_scope_before: Option<PrimaryScopeSnapshot>,
    _command: ExternalAgentCommand,
}

/// Borrowed parent-turn facts the yield and serial Worker path already trust.
/// Owners stay outside this view: a collected attempt or an inspected attached
/// capture. Child JSON does not populate it, and it is not a final report.
#[derive(Clone, Copy)]
struct ParentTurnObservation<'capture> {
    external_run: &'capture ExternalAgentRun,
    command: &'capture ExternalAgentCommand,
    model_provenance: &'capture CompletedLaunchModelProvenance,
    primary_integrity_changes: &'capture PrimaryIntegrityChanges,
    primary_after: &'capture PrimaryWorktreeSnapshot,
    sandbox_denials: &'capture [SandboxDenialEvidence],
    pre_action_refusals: &'capture [GateDenial],
    external_side_effect_state: Option<&'capture ExternalSideEffectState>,
    environment_blocked: bool,
    attempt_containment_verified: bool,
}

impl<'capture> ParentTurnObservation<'capture> {
    fn from_collected(parent: &'capture CollectedChildAttempt<'_>) -> Self {
        Self {
            external_run: &parent.external_run,
            command: &parent._command,
            model_provenance: &parent.model_provenance,
            primary_integrity_changes: &parent.primary_changes,
            primary_after: &parent._primary_after,
            sandbox_denials: &parent.sandbox_denials,
            pre_action_refusals: &parent.pre_action_refusals,
            external_side_effect_state: parent.external_side_effect_state.as_ref(),
            environment_blocked: parent.environment_blocked,
            attempt_containment_verified: parent.attempt_containment_verified,
        }
    }

    fn from_inspected(parent: &'capture InspectedAttachedParent<'_>) -> Self {
        Self {
            external_run: &parent.external_run,
            command: &parent.prepared.command,
            model_provenance: &parent.prepared.model_provenance,
            primary_integrity_changes: &parent.primary_integrity_changes,
            primary_after: &parent.primary_after,
            sandbox_denials: &parent.sandbox_denials,
            pre_action_refusals: &parent.pre_action_refusals,
            external_side_effect_state: parent.external_side_effect_state.as_ref(),
            environment_blocked: parent.environment_blocked,
            attempt_containment_verified: parent.attempt_containment_verified,
        }
    }
}

/// Internal readiness only: the scheduler/IPC does not construct this driver yet.
/// The observation is supervisor-owned capture state, never a child report.
/// The one-shot permit serializes nested execution even with separate
/// outcomes. Shared preflight lets the non-cloneable frozen turn keep its lease
/// borrow and journal lock; neither that evidence nor shared preflight authorizes
/// dispatch. The driver owns the permit and exclusively borrows the outcome.
#[allow(dead_code)]
struct NestedWorkerSerialDriver<'turn, 'context, 'writer, 'resources> {
    context: &'turn AssignmentExecutionContext<'context, 'writer>,
    preflight: &'turn AssignmentExecutionPreflight<'resources>,
    permit: NestedTurnExecutionPermit<'turn, 'resources>,
    outcome: &'turn mut AssignmentExecutionOutcome,
    parent: ParentTurnObservation<'turn>,
    parent_attempt: usize,
    parent_admission: AssignmentCommandAdmission,
}

fn admit_parent_turn_command(
    authority: AssignmentAttemptAuthority<'_>,
    subject_id: &str,
    command: &ExternalAgentCommand,
    runtime: SupervisorRuntime,
) -> Result<AssignmentCommandAdmission> {
    if command.workspace_access == WorkspaceAccess::ReadOnly {
        authority.admit_managed_parent_read_only(subject_id, command, runtime)
    } else {
        authority.admit(subject_id, command, runtime)
    }
}

#[allow(dead_code)]
impl<'turn, 'context, 'writer, 'resources>
    NestedWorkerSerialDriver<'turn, 'context, 'writer, 'resources>
{
    fn from_collected_parent(
        context: &'turn AssignmentExecutionContext<'context, 'writer>,
        preflight: &'turn AssignmentExecutionPreflight<'resources>,
        outcome: &'turn mut AssignmentExecutionOutcome,
        parent_attempt: usize,
        parent: &'turn CollectedChildAttempt<'context>,
    ) -> Result<Self> {
        Self::from_observation(
            context,
            preflight,
            outcome,
            parent_attempt,
            ParentTurnObservation::from_collected(parent),
        )
    }

    fn from_inspected_parent(
        context: &'turn AssignmentExecutionContext<'context, 'writer>,
        preflight: &'turn AssignmentExecutionPreflight<'resources>,
        outcome: &'turn mut AssignmentExecutionOutcome,
        parent_attempt: usize,
        parent: &'turn InspectedAttachedParent<'_>,
    ) -> Result<Self> {
        Self::from_observation(
            context,
            preflight,
            outcome,
            parent_attempt,
            ParentTurnObservation::from_inspected(parent),
        )
    }

    fn from_observation(
        context: &'turn AssignmentExecutionContext<'context, 'writer>,
        preflight: &'turn AssignmentExecutionPreflight<'resources>,
        outcome: &'turn mut AssignmentExecutionOutcome,
        parent_attempt: usize,
        parent: ParentTurnObservation<'turn>,
    ) -> Result<Self> {
        let permit = preflight.issue_nested_turn(parent_attempt)?;
        if context.execution_runtime != SupervisorExecutionRuntime::Verified
            || context.execution_target.is_some()
            || context.evidence_only_reaudit.is_some()
            || preflight.assignment.role != AgentRole::ChildOrchestrator
        {
            bail!("nested serial handoff requires a verified managed parent attempt");
        }
        parent
            .command
            .managed_parent_control_transport(parent.model_provenance.launch_runtime)?;
        Self::verify_parent_quiescence(&parent, preflight)?;
        let parent_admission = admit_parent_turn_command(
            AssignmentAttemptAuthority::from_preflight(context, preflight, parent_attempt)?,
            &preflight.assignment.id,
            parent.command,
            parent.model_provenance.launch_runtime,
        )?;
        Ok(Self {
            context,
            preflight,
            permit,
            outcome,
            parent,
            parent_attempt,
            parent_admission,
        })
    }

    fn verify_parent_quiescence(
        parent: &ParentTurnObservation<'_>,
        preflight: &AssignmentExecutionPreflight<'_>,
    ) -> Result<()> {
        let run = parent.external_run;
        // scratch_quiescence_verified alone also accepts a never-started target.
        // Require live runner evidence of a completed, contained parent process.
        // The held capture is not serialized: restored public reports cannot
        // establish this handoff. Its contents remain untrusted report data.
        if !run.stdout.target_launch_attempted
            || run.output_last_message().is_none()
            || !run.scratch_quiescence_verified()
            || !external_process_completed(run, parent.model_provenance.launch_runtime)
            || !parent.attempt_containment_verified
            || run.cwd != preflight.worktree.path
            || !parent.primary_integrity_changes.is_empty()
            || parent.primary_after.inspection_problem().is_some()
            || !parent.sandbox_denials.is_empty()
            || !parent.pre_action_refusals.is_empty()
            || parent.external_side_effect_state.is_some()
        {
            bail!(
                "nested serial handoff requires verified parent-process quiescence and integrity"
            );
        }
        Ok(())
    }

    fn execute_worker(
        &mut self,
        worker_id: &str,
        current_budget_policy: &AssignmentBudgetPolicy,
    ) -> Result<nested_worker_executor::NestedWorkerAttemptEvidence> {
        Self::verify_parent_quiescence(&self.parent, self.preflight)?;
        self.parent_admission.revalidate(
            &AssignmentAttemptAuthority::from_preflight(
                self.context,
                self.preflight,
                self.parent_attempt,
            )?,
            &self.preflight.assignment.id,
            self.parent.command,
        )?;
        // Reborrow the existing context with this turn's policy. The initial
        // assignment policy may be stale after retry/runtime/model reselection.
        // Resource owners, cancellation, accounting and artifact sinks stay shared.
        let context = AssignmentExecutionContext {
            index: self.context.index,
            concurrent_mode: self.context.concurrent_mode,
            plan: self.context.plan,
            requested_plan: self.context.requested_plan,
            budget_config: self.context.budget_config,
            consultant: self.context.consultant,
            assignment_metadata: self.context.assignment_metadata,
            assignment: self.context.assignment,
            evidence_only_reaudit: self.context.evidence_only_reaudit,
            options: self.context.options,
            repo: self.context.repo,
            run_dir: self.context.run_dir,
            dirs: self.context.dirs,
            execution_runtime: self.context.execution_runtime,
            execution_target: self.context.execution_target,
            worktree_creation: self.context.worktree_creation,
            manager: self.context.manager,
            reused: self.context.reused,
            sync_store: self.context.sync_store,
            semantic_store: self.context.semantic_store,
            prepared_semantic_token: self.context.prepared_semantic_token,
            prepared_semantic_findings: self.context.prepared_semantic_findings,
            prepared_semantic_signals: self.context.prepared_semantic_signals,
            prepared_semantic_failed: self.context.prepared_semantic_failed,
            assignment_schedule: self.context.assignment_schedule,
            field_guide: self.context.field_guide,
            serial_semantic_warn_intents: self.context.serial_semantic_warn_intents,
            semantic_block_order: self.context.semantic_block_order,
            semantic_block_gate: self.context.semantic_block_gate,
            artifacts: self.context.artifacts,
            budget_ledger: self.context.budget_ledger,
            budget_policy: current_budget_policy.clone(),
            admission_commit: self.context.admission_commit.clone(),
            runtime_model_catalog: self.context.runtime_model_catalog,
            cancellation: self.context.cancellation.clone(),
            external_runner: self.context.external_runner,
        };
        nested_worker_executor::execute_nested_worker_attempt(
            &context,
            self.preflight,
            &mut self.permit,
            self.outcome,
            self.parent_attempt,
            worker_id,
        )
    }
}

fn capture_managed_child_candidate(
    repo: &Path,
    assignment: &OrchestratorAssignment,
    write_lease: &ManagedWorktreeWriteLease,
    source_base: Option<Oid>,
    context: &str,
) -> Result<(Vec<PathBuf>, Oid)> {
    if let Some(base) = source_base {
        let candidate = crate::merge::capture_exact_base_worktree_with_write_lease(
            repo,
            &assignment.id,
            &assignment.assigned_paths,
            write_lease,
            base,
        )
        .with_context(|| format!("failed to capture {context}"))?;
        let paths = normalize_paths(candidate.changed_paths)
            .with_context(|| format!("{context} paths are invalid"))?;
        return Ok((paths, candidate.snapshot_tree));
    }
    let candidate = collect_agent_result_with_evidence_and_write_lease(
        MergeCollectOptions {
            repo: repo.to_path_buf(),
            agent_id: assignment.id.clone(),
            claimed_paths: assignment.assigned_paths.clone(),
            include_full_diff: false,
            diff_summary_char_limit: 1,
            validations: Vec::new(),
        },
        ValidationEvidenceBundle::default(),
        write_lease,
    )
    .with_context(|| format!("failed to capture {context}"))?;
    if !candidate.unclaimed_changed_paths.is_empty() {
        bail!(
            "{context} contains unclaimed paths: {}",
            display_paths(&candidate.unclaimed_changed_paths)
        );
    }
    let candidate_paths = normalize_paths(candidate.changed_paths)
        .with_context(|| format!("{context} paths are invalid"))?;
    Ok((candidate_paths, candidate.snapshot_tree))
}

fn verify_imported_managed_child_candidate(
    repo: &Path,
    assignment: &OrchestratorAssignment,
    write_lease: &ManagedWorktreeWriteLease,
    source_base: Option<Oid>,
    imported: &ManagedChildGitImport,
) -> Result<()> {
    let (candidate_paths, candidate_tree) = capture_managed_child_candidate(
        repo,
        assignment,
        write_lease,
        source_base,
        "the imported managed child candidate",
    )?;
    if candidate_paths != imported.final_changed_paths {
        bail!(
            "imported managed child commit paths differ from the collected worktree candidate: commit [{}], worktree [{}]",
            display_paths(&imported.final_changed_paths),
            display_paths(&candidate_paths)
        );
    }
    if candidate_tree != imported.head_tree_oid {
        bail!(
            "imported managed child commit tree {} differs from collected worktree tree {}",
            imported.head_tree_oid,
            candidate_tree
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct ManagedChildMaterializationGate {
    bound_managed_git_boundary: bool,
    verified_execution: bool,
    process_completed: bool,
    containment_verified: bool,
    publishable: bool,
    structured_report_valid: bool,
    report_succeeded: bool,
    writable_workspace: bool,
    isolated_managed_child: bool,
    primary_integrity_verified: bool,
    sandbox_denials_absent: bool,
    pre_action_refusals_absent: bool,
    external_side_effect_absent: bool,
}

fn launch_runtime_binds_assignment_messaging(runtime: SupervisorRuntime) -> bool {
    matches!(
        runtime,
        SupervisorRuntime::Codex
            | SupervisorRuntime::Grok
            | SupervisorRuntime::Cursor
            | SupervisorRuntime::ClaudeCode
            | SupervisorRuntime::GeminiCli
            | SupervisorRuntime::Vibe
    )
}

fn pin_cam_authority_socket_for_nested_mars_launch(
    command: ExternalAgentCommand,
    launch_runtime: SupervisorRuntime,
) -> ExternalAgentCommand {
    if launch_runtime.is_adapter_subprocess() {
        return command;
    }
    if !matches!(
        command.assignment_process_launch_kind,
        Some(
            AssignmentProcessLaunchKind::AssignmentChild
                | AssignmentProcessLaunchKind::ParentAuditor
        )
    ) {
        return command;
    }
    super::cam_authority_child_env::apply_parent_socket_pin_to_command(command)
}

fn bind_assignment_messaging_for_external_child_launch(
    context: &AssignmentExecutionContext<'_, '_>,
    task_id: &str,
    command: &mut ExternalAgentCommand,
) -> Result<crate::messaging::transport::AssignmentMessagingServer> {
    let run_directory = with_supervisor_artifacts(context.artifacts, |writer, _| {
        Ok(writer.run_dir().to_path_buf())
    })?;
    let server = super::messaging_bridge::start_assignment_messaging(
        &run_directory,
        context.options.run_id.as_str(),
        task_id,
    )?;
    *command = command.clone().with_assignment_messaging(server.launch());
    command.verify_assignment_messaging_protocol_instructions()?;
    Ok(server)
}

fn bind_assignment_messaging_unless_managed_readonly<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    task_id: &str,
    command: &mut ExternalAgentCommand,
) -> Result<Option<crate::messaging::transport::AssignmentMessagingServer>> {
    // DeepSeek's pinned headless contract carries no MARS messaging bridge.
    // Keep this qualification Worker free of a parent/control endpoint.
    if command.invocation == crate::external_agent::ExternalAgentInvocation::DeepSeek {
        if command.assignment_messaging_launch().is_some() {
            bail!("DeepSeek headless cannot inherit assignment messaging authority");
        }
        return Ok(None);
    }
    if command.codex_managed_readonly_continuation_enabled()
        || command.codex_managed_worker_requests_enabled()
    {
        if command.codex_managed_worker_requests_enabled()
            && command.assignment_messaging_launch().is_none()
        {
            bail!("managed initial Codex parent is missing its sealed inbox endpoint");
        }
        command.verify_assignment_messaging_protocol_instructions()?;
        return Ok(None);
    }
    Ok(Some(bind_assignment_messaging_for_external_child_launch(
        context, task_id, command,
    )?))
}

impl ManagedChildMaterializationGate {
    fn eligible(self) -> bool {
        self.bound_managed_git_boundary
            && self.verified_execution
            && self.process_completed
            && self.containment_verified
            && self.publishable
            && self.structured_report_valid
            && self.report_succeeded
            && self.writable_workspace
            && self.isolated_managed_child
            && self.primary_integrity_verified
            && self.sandbox_denials_absent
            && self.pre_action_refusals_absent
            && self.external_side_effect_absent
    }
}

fn dispatch_and_collect_child_attempt<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    prepared: Box<PreparedChildAttempt<'a>>,
) -> Result<CollectedChildAttempt<'a>> {
    let captured = dispatch_and_capture_child_attempt(
        context,
        outcome,
        preflight,
        journal_parent_id,
        attempt,
        prepared,
    )?;
    collect_ordinary_child_attempt(context, outcome, preflight, captured)
}

fn dispatch_and_capture_child_attempt<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    prepared: Box<PreparedChildAttempt<'a>>,
) -> Result<Box<CapturedChildAttempt<'a>>> {
    let mut captured = dispatch_and_capture_child_attempt_with_release_state(
        context,
        outcome,
        preflight,
        journal_parent_id,
        attempt,
        prepared,
        None,
    )?;
    if let Some(error) = captured.post_return_error.take() {
        return Err(error);
    }
    Ok(captured)
}

// A settled capture retains post-return diagnostic failures for its owner to
// propagate after evidence retention. Such failures never authorize acceptance.
#[allow(clippy::too_many_arguments)]
fn dispatch_and_capture_child_attempt_with_release_state<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    prepared: Box<PreparedChildAttempt<'a>>,
    release_state: Option<&std::sync::atomic::AtomicU8>,
) -> Result<Box<CapturedChildAttempt<'a>>> {
    let AssignmentExecutionContext {
        assignment_metadata,
        options,
        artifacts,
        external_runner,
        ..
    } = context;
    let cancellation = preflight.managed_process_cancellation.cancellation();
    let assignment = &preflight.assignment;
    let worktree = &preflight.worktree;
    let attempt_artifacts = prepared.attempt_artifacts;
    let corrective_retry_used = prepared.corrective_retry_used;
    let mut command = prepared.command;
    let mut worktree_writable_admission = prepared.worktree_writable_admission;
    let model_provenance = prepared.model_provenance;
    let primary_before = prepared.primary_before;
    let primary_scope_before = prepared.primary_scope_before;
    let incoming_scratch = prepared.incoming_scratch;
    let capture_scratch = prepared.capture_scratch;
    let incoming_output_root = prepared.incoming_output_root;
    let capture_output_root = prepared.capture_output_root;
    let launch_runtime = prepared.launch_runtime;
    let mut budget_reservation = prepared.budget_reservation;
    let pre_action_review_context = prepared.pre_action_review_context;
    if let Some(admission) = prepared.command_admission {
        let result = AssignmentAttemptAuthority::from_preflight(context, preflight, attempt)
            .and_then(|authority| admission.revalidate(&authority, &assignment.id, &command));
        if let Err(error) = result {
            budget_reservation.settle_not_started()?;
            drop(incoming_output_root);
            drop(capture_output_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            return Err(error);
        }
    }
    let assignment_journal_role = direct_assignment_orchestration_role(assignment.role)?;
    if let Some(expected) = context.worktree_creation.expected_source_head() {
        let observed = current_head_oid(&worktree.path)?;
        if observed != expected {
            budget_reservation.settle_not_started()?;
            drop(incoming_output_root);
            drop(capture_output_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            refuse_source_head_execution_base(
                outcome,
                artifacts,
                assignment,
                journal_parent_id,
                expected,
                observed,
            )?;
            bail!(
                "source_head_not_execution_base: authenticated PR head differs from the leased child HEAD immediately before invocation"
            );
        }
    }

    record_shared_orchestration_event(
        artifacts,
        &assignment.id,
        Some(journal_parent_id),
        assignment_journal_role,
        OrchestrationEventKind::Spawn,
        record_supervision_spawn_payload_with_category(
            &assignment.id,
            journal_parent_id,
            assignment_journal_role,
            assignment.role,
            assignment.category_override(),
            write_boundary_refs(&assignment.assigned_paths),
            &assignment_scope_ref(&assignment.id),
            json!({
                "attempt": attempt,
                "corrective_retry": corrective_retry_used,
                "runtime": launch_runtime,
                "model": command.model.as_deref(),
                "mechanical_duty": direct_worker_mechanical_duty(assignment, assignment_metadata)
                    .map(MechanicalTerminalDuty::as_str),
            }),
        )?,
    )?;
    if attempt == 1 {
        let (owner_role, owner_legacy_role) = if journal_parent_id == options.run_id.as_str() {
            (OrchestrationRole::Supervisor, "supervisor")
        } else {
            (OrchestrationRole::Orchestrator, "child_orchestrator")
        };
        record_shared_gate_ownership(
            artifacts,
            journal_parent_id,
            None,
            owner_role,
            GateOwnershipRecord::assign(
                &assignment.id,
                journal_parent_id,
                owner_role,
                owner_legacy_role,
                "initial_parent_gate",
            )?,
        )?;
    }
    record_shared_orchestration_event(
        artifacts,
        &assignment.id,
        Some(journal_parent_id),
        OrchestrationRole::Orchestrator,
        OrchestrationEventKind::Status,
        lifecycle_event_payload("running", Some(attempt), None),
    )?;

    if let Some(authority) = &assignment_metadata.parent_validation {
        match authority.admit(&assignment.id, cancellation) {
            Ok(remaining) => command.timeout = command.timeout.min(remaining),
            Err(error) => {
                drop(incoming_output_root);
                drop(capture_output_root);
                with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
                })?;
                return Err(error);
            }
        }
    }
    // Messaging is part of the immutable launch binding. Finish fallible setup
    // before sealing the live grant or recording a provider invocation.
    let messaging_server = match (|| -> Result<_> {
        let messaging_server = if launch_runtime == SupervisorRuntime::Fake {
            None
        } else {
            bind_assignment_messaging_unless_managed_readonly(
                context,
                &assignment.id,
                &mut command,
            )?
        };
        record_dispatch_checkpoint(artifacts, false, false, &assignment.id, attempt)?;
        bind_final_dispatch_live_budget(&mut command, &budget_reservation)?;
        if let Some(admission) = worktree_writable_admission.take() {
            command = command
                .clone()
                .with_worktree_writable_confinement(admission);
        }
        super::runtime_executables::validate_launch(&command)?;
        record_live_budget_admission(artifacts, &budget_reservation, &command)?;
        Ok(messaging_server)
    })() {
        Ok(server) => server,
        Err(error) => {
            drop(incoming_output_root);
            drop(capture_output_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            return Err(error);
        }
    };
    if let Err(error) = budget_reservation.mark_invoked_for_executor(
        launch_runtime,
        assignment_metadata,
        &assignment.id,
        None,
    ) {
        if refused_by_weekly_allowance(&error) {
            outcome.findings.extend(weekly_launch_refusal(
                budget_reservation.ledger,
                assignment.role,
                launch_runtime,
            ));
        }
        drop(messaging_server);
        drop(incoming_output_root);
        drop(capture_output_root);
        with_supervisor_artifacts(artifacts, |writer, _| {
            discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
        })?;
        return Err(error);
    }
    #[cfg(test)]
    if assignment_metadata.executor(&assignment.id, None) != ExecutorSelection::Local {
        SSH_DISPATCH_ENDPOINT.with(|slot| {
            *slot.borrow_mut() = command
                .assignment_messaging_launch()
                .map(|launch| launch.endpoint().to_string());
        });
    }
    let external_run_result = match (
        assignment_metadata.executor(&assignment.id, None) != ExecutorSelection::Local,
        launch_runtime,
    ) {
        (true, _) => {
            let placed_runtime = assignment_metadata.placed_ssh_runtime(&assignment.id, None);
            if let Some(state) = release_state {
                state.store(2, Ordering::Release);
            }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if requires_hosted_pre_action_review(&command) {
                    bail!("SSH dispatch requires an equivalent hosted pre-action review route");
                }
                budget_reservation.with_ssh_launch_admission(placed_runtime, |admit_launch| {
                    assignment_executor::dispatch_assignment_external(
                        assignment_metadata,
                        context.repo,
                        &options.run_id,
                        &assignment.id,
                        None,
                        attempt,
                        &assignment.assigned_paths,
                        &command,
                        cancellation,
                        None,
                        *external_runner,
                        admit_launch,
                    )
                })
            }));
            match result {
                Ok(Ok(run)) => Ok(run),
                Ok(Err(error)) if remote_execution::terminal_cleanup_confirmed(&error) => {
                    // Confirmed removal releases remote resources. The invocation
                    // still needs a Missing settlement and its durable quota hold.
                    drop(messaging_server);
                    outcome.usage_incomplete = true;
                    let settlement = budget_reservation.settle_invoked_without_usage();
                    if let Some(state) = release_state {
                        state.store(1, Ordering::Release);
                    }
                    Err(match settlement {
                        Ok(()) => error,
                        Err(settlement) => error.context(format!(
                            "SSH terminal attempt usage settlement failed: {settlement:#}"
                        )),
                    })
                }
                Ok(Err(error)) if !remote_execution::launch_may_have_started(&error) => {
                    // No remote provider can write these local resources. Close
                    // the bearer endpoint and use ordinary not-started cleanup.
                    drop(messaging_server);
                    budget_reservation.state =
                        DispatchBudgetReservationState::Reserved(launch_runtime);
                    let weekly_release_refused = error.is::<account_quota::WeeklyReleaseRefused>();
                    if weekly_release_refused {
                        outcome.findings.extend(weekly_launch_refusal(
                            budget_reservation.ledger,
                            assignment.role,
                            launch_runtime,
                        ));
                    }
                    if let Some(state) = release_state {
                        state.store(
                            if weekly_release_refused { 0 } else { 1 },
                            Ordering::Release,
                        );
                    }
                    Err(error)
                }
                failure => {
                    outcome.external_containment_failed = true;
                    outcome.usage_incomplete = true;
                    cancellation.cancel();
                    let settlement = budget_reservation.settle_invoked_without_usage();
                    let detail = match failure {
                        Ok(Err(error)) => format!("{error:#}"),
                        Err(_) => "SSH coordinator panicked".into(),
                        Ok(Ok(_)) => unreachable!(),
                    };
                    // Remote custody is unresolved. Do not let local deterministic
                    // failure cleanup discard capture roots or mark this unstarted.
                    std::mem::forget((
                        incoming_output_root,
                        capture_output_root,
                        incoming_scratch,
                        capture_scratch,
                        command,
                        messaging_server,
                    ));
                    // Keep reservation Drop armed if the explicit Missing
                    // reconciliation failed; it must still attempt settlement.
                    bail!("SSH attempt retained for checkpoint reconciliation: {detail}; missing usage settlement: {settlement:?}");
                }
            }
        }
        (false, SupervisorRuntime::Codex) => {
            let review_context = if requires_hosted_pre_action_review(&command) {
                pre_action_review_context.as_ref()
            } else {
                None
            };
            // All fallible pre-dispatch preparation is complete. Mark
            // invocation only at the external-runner call boundary.
            if let Some(state) = release_state {
                state.store(2, Ordering::Release);
            }
            let external_run_result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || {
                    if let Some(review_context) = review_context.as_ref() {
                        let mut review_journal = SupervisorPreActionJournalSink {
                            artifacts,
                            node: &assignment.id,
                            parent: Some(journal_parent_id),
                        };
                        external_runner(
                            &command,
                            cancellation,
                            Some(ExternalPreActionReviewRuntime {
                                context: review_context,
                                journal: &mut review_journal,
                            }),
                        )
                    } else {
                        external_runner(&command, cancellation, None)
                    }
                },
            )) {
                Ok(run) => Ok(run),
                Err(payload) => {
                    if release_state.is_some() {
                        outcome.external_containment_failed = true;
                        outcome.usage_incomplete = true;
                        cancellation.cancel();
                        let missing = budget_reservation
                            .ledger
                            .reconcile_for_runtime_if_configured(
                                budget_reservation.reservation.id,
                                UsageMeasurement::Missing,
                                Some(runtime_name(launch_runtime)),
                            );
                        if missing.is_ok() {
                            budget_reservation.state = DispatchBudgetReservationState::Settled;
                        }
                        std::mem::forget((
                            incoming_output_root,
                            capture_output_root,
                            incoming_scratch,
                            capture_scratch,
                            budget_reservation,
                            command,
                            messaging_server,
                        ));
                        drop(payload);
                        bail!("isolated runner panicked with unknown containment; resources quarantined; missing usage settlement: {missing:?}");
                    }
                    drop(incoming_output_root);
                    drop(capture_output_root);
                    with_supervisor_artifacts(artifacts, |writer, _| {
                        discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
                    })?;
                    std::panic::resume_unwind(payload);
                }
            };
            drop(messaging_server);
            external_run_result
        }
        (
            false,
            SupervisorRuntime::Grok
            | SupervisorRuntime::Cursor
            | SupervisorRuntime::ClaudeCode
            | SupervisorRuntime::GeminiCli
            | SupervisorRuntime::Vibe
            | SupervisorRuntime::DeepSeek,
        ) => {
            if let Some(state) = release_state {
                state.store(2, Ordering::Release);
            }
            let external_run = if release_state.is_some() {
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    external_runner(&command, cancellation, None)
                })) {
                    Ok(run) => run,
                    Err(payload) => {
                        outcome.external_containment_failed = true;
                        outcome.usage_incomplete = true;
                        cancellation.cancel();
                        let missing = budget_reservation
                            .ledger
                            .reconcile_for_runtime_if_configured(
                                budget_reservation.reservation.id,
                                UsageMeasurement::Missing,
                                Some(runtime_name(launch_runtime)),
                            );
                        if missing.is_ok() {
                            budget_reservation.state = DispatchBudgetReservationState::Settled;
                        }
                        std::mem::forget((
                            incoming_output_root,
                            capture_output_root,
                            incoming_scratch,
                            capture_scratch,
                            budget_reservation,
                            command,
                            messaging_server,
                        ));
                        drop(payload);
                        bail!("isolated runner panicked with unknown containment; resources quarantined; missing usage settlement: {missing:?}");
                    }
                }
            } else {
                external_runner(&command, cancellation, None)
            };
            drop(messaging_server);
            Ok(external_run)
        }
        (false, SupervisorRuntime::Fake) => deterministic_fake_child_run(
            &command,
            assignment,
            assignment_metadata,
            preflight.claim.token.get(),
            preflight.semantic_token,
        ),
    };
    if let Ok(run) = &external_run_result {
        record_returned_weekly_exhaustion(
            outcome,
            budget_reservation.ledger,
            launch_runtime,
            assignment.role,
            run,
        );
    }
    // Settle returned provider observations exactly once before any fallible
    // completion, journal, or reporting work. Keep the result until capture handling.
    let usage_settlement = settle_returned_child_budget(
        &mut budget_reservation,
        external_run_result.as_ref().ok(),
        &command,
        &context.cancellation,
    );
    let budget_binding_persistence =
        persist_live_budget_binding(artifacts, &budget_reservation, true);
    if usage_settlement
        .as_ref()
        .is_some_and(|result| result.is_ok())
        && budget_reservation.state == DispatchBudgetReservationState::Settled
        && external_run_result.as_ref().is_ok_and(|run| {
            run.scratch_quiescence_verified() && external_containment_verified(run, launch_runtime)
        })
    {
        if let Some(state) = release_state {
            state.store(1, Ordering::Release);
        }
    }
    // Retain returned target observations before checkpoints, settlement diagnostics,
    // or envelope validation can return early. This does not authorize or clean scratch.
    let returned_evidence = match &external_run_result {
        Ok(run) => {
            let imported = preserve_returned_parent_evidence(
                context,
                &attempt_artifacts,
                &command,
                launch_runtime,
                run,
            );
            if command.codex_managed_readonly_continuation_enabled()
                && !run.scratch_quiescence_verified()
            {
                if release_state.is_some() {
                    // The managed controller owns a separate failure disposition.
                    // Keep every real returned resource alive; its controller must
                    // retain the source turn and sibling evidence as quarantine.
                    outcome.external_containment_failed = true;
                    cancellation.cancel();
                    std::mem::forget((
                        external_run_result,
                        incoming_output_root,
                        capture_output_root,
                        incoming_scratch,
                        capture_scratch,
                        budget_reservation,
                        command,
                    ));
                    bail!("managed continuation lacks verified scratch quiescence; returned resources quarantined; evidence import: {imported:?}");
                }
                // All capture, scratch and reservation owners remain in this frame.
                // As with an attached initial parent, do not detach a possibly live writer.
                eprintln!(
                    "fatal: managed continuation returned without verified scratch quiescence; evidence import: {imported:?}"
                );
                std::process::abort();
            }
            imported
        }
        _ => Ok(()),
    };
    // A completion checkpoint failure must not replace observed usage with the
    // reservation's Missing-on-drop fallback. Retain it until settlement is attempted.
    let completion_checkpoint =
        record_dispatch_checkpoint(artifacts, false, true, &assignment.id, attempt);
    // Keep the owned capture on the heap across checkpoint/error result moves.
    // Deep supervisor cascades must fit the ordinary production thread stack.
    let captured_result = (|| {
        let external_run = match external_run_result {
            Ok(run) => run,
            Err(error) => {
                if !remote_execution::terminal_cleanup_confirmed(&error) {
                    budget_reservation.settle_not_started()?;
                }
                drop(incoming_output_root);
                drop(capture_output_root);
                let cleanup = with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
                });
                let error = match cleanup {
                    Ok(()) => error,
                    Err(cleanup) => {
                        error.context(format!("child scratch cleanup failed: {cleanup:#}"))
                    }
                };
                let error = match budget_binding_persistence {
                    Ok(()) => error,
                    Err(persistence) => error.context(format!(
                        "child budget settlement persistence failed: {persistence:#}"
                    )),
                };
                return Err(error).context("failed to produce child output");
            }
        };
        let environment_blocked = external_run.environment_blocked();
        let usage_settlement =
            usage_settlement.context("returned dispatch is missing its retained settlement")??;
        let attempt_containment_verified =
            external_containment_verified(&external_run, launch_runtime);
        let mut captured = Box::new(CapturedChildAttempt {
            attempt_artifacts,
            corrective_retry_used,
            model_provenance,
            external_run,
            command,
            primary_before,
            primary_scope_before,
            incoming_scratch,
            capture_scratch,
            budget_reservation,
            usage_settlement,
            launch_runtime,
            environment_blocked,
            attempt_containment_verified,
            post_return_error: None,
        });
        drop(incoming_output_root);
        drop(capture_output_root);
        let diagnostics = (|| -> Result<()> {
            budget_binding_persistence?;
            let external_run = &captured.external_run;
            let command = &captured.command;
            let attempt_artifacts = &captured.attempt_artifacts;
            let usage_settlement = &captured.usage_settlement;
            match usage_settlement.role_sample(assignment.role, None) {
                Some(sample) => {
                    let usage = sample.usage;
                    outcome.usage_samples.push(sample);
                    record_and_persist_live_invocation(
                        artifacts,
                        LiveInvocationObservation {
                            run_id: options.run_id.as_str(),
                            assignment_id: &assignment.id,
                            attempt,
                            role: assignment.role,
                            runtime: launch_runtime,
                            model: command.model.as_deref(),
                            effort: command.reasoning_effort.as_deref(),
                            worktree_id: &worktree.name,
                            usage: Some(&usage),
                            duration_ms: Some(external_run.duration_ms),
                            started_at_unix_millis: live_invocation_started_millis(
                                external_run.duration_ms,
                            ),
                        },
                    )?;
                }
                None if usage_settlement.is_degraded() => outcome.usage_incomplete = true,
                None => {}
            }
            let child_thread_id = codex_thread_id_from_stdout(external_run.stdout_bytes());
            record_shared_orchestration_event(
                artifacts,
                &assignment.id,
                Some(journal_parent_id),
                assignment_journal_role,
                OrchestrationEventKind::Status,
                lifecycle_event_payload(
                    if external_process_completed(external_run, launch_runtime) {
                        "completed"
                    } else {
                        "failed"
                    },
                    Some(attempt),
                    child_thread_id.as_deref(),
                ),
            )?;
            if !attempt_containment_verified {
                outcome.external_containment_failed = true;
                outcome.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!(
                "external child process containment was not verified empty for '{}' attempt {attempt}; evidence: {:?}; report: {}",
                assignment.id,
                (external_run.process_tree, external_run.side_effects),
                attempt_artifacts.raw_report_relative.display()
            ),
            paths: vec![attempt_artifacts.raw_report_relative.clone()],
        });
            }
            outcome
                .command_records
                .push(command_record_from_external_for_runtime(
                    external_run,
                    command,
                    launch_runtime,
                ));
            if launch_runtime == SupervisorRuntime::DeepSeek
                && command.workspace_access == WorkspaceAccess::ReadWrite
            {
                let native = external_run.deepseek_writable_qualification_evidence(command);
                let usage = usage_settlement.reliable_usage();
                let complete = native
                    .as_ref()
                    .ok()
                    .zip(usage)
                    .is_some_and(|(evidence, usage)| {
                        u64::try_from(usage.input_tokens).ok() == Some(evidence.input_tokens)
                            && u64::try_from(usage.output_tokens).ok()
                                == Some(evidence.output_tokens)
                            && u64::try_from(usage.total_tokens).ok() == Some(evidence.total_tokens)
                    });
                // Persist refused and incomplete attempts too. Normal lifecycle,
                // containment and usage diagnostics above must survive this gate.
                with_supervisor_artifacts(artifacts, |writer, _| {
                    writer.write_json(
                        format!("qualification/{}.attempt-{attempt}.json", assignment.id),
                        &json!({
                            "schema_version": 1,
                            "run_id": options.run_id.as_str(),
                            "assignment_id": assignment.id,
                            "attempt": attempt,
                            "qualification_only": true,
                            "qualification_status": "incomplete",
                            "result_evidence_complete": complete,
                            "invocation_wide_usage_qualified": false,
                            "production_qualified": false,
                            "native_evidence": native.as_ref().ok(),
                            "usage_settlement": {
                                "state": "settled",
                                "reliability": match usage_settlement.reliability {
                                    DispatchUsageReliability::Reliable => "reliable",
                                    DispatchUsageReliability::Estimated => "estimated",
                                    DispatchUsageReliability::Missing => "missing",
                                    DispatchUsageReliability::NotStarted => "not_started",
                                },
                                "reservation_id": captured.budget_reservation.reservation.id,
                                "input_tokens": usage.map(|usage| usage.input_tokens),
                                "output_tokens": usage.map(|usage| usage.output_tokens),
                                "total_tokens": usage.map(|usage| usage.total_tokens)
                            }
                        }),
                        ArtifactFileDisposition::PrivateEvidence,
                    )
                })?;
                if !complete {
                    bail!("DeepSeek qualification requires matching held result evidence and complete, reliably settled usage");
                }
            }
            Ok(())
        })();
        if let Err(error) = diagnostics {
            captured.record_post_return_error(error);
        }
        Ok(captured)
    })();
    let mut captured_result = captured_result;
    for (label, diagnostic) in [
        (
            "child post-return dispatch checkpoint failed",
            completion_checkpoint,
        ),
        (
            "managed parent returned evidence import failed",
            returned_evidence,
        ),
    ] {
        if let Err(error) = diagnostic {
            captured_result = match captured_result {
                Ok(mut captured) => {
                    captured.record_post_return_error(error.context(label));
                    Ok(captured)
                }
                Err(capture_error) => Err(capture_error.context(format!("{label}: {error:#}"))),
            };
        }
    }
    captured_result
}

#[cfg(test)]
thread_local! {
    static SSH_DISPATCH_ENDPOINT: RefCell<Option<String>> = const { RefCell::new(None) };
}

// The assignment scope is shared by isolated Workers, including when a
// provider call has its own cancellation handle composed with a remote lease.
fn settle_returned_child_budget(
    budget_reservation: &mut DispatchBudgetReservation<'_>,
    run: Option<&ExternalAgentRun>,
    command: &ExternalAgentCommand,
    cancellation: &ProcessCancellation,
) -> Option<Result<DispatchUsageSettlement>> {
    let usage_settlement = run.map(|run| budget_reservation.settle_bound_runtime(run, command));
    if budget_reservation.ledger.dispatch_stopped() {
        cancellation.cancel();
    }
    usage_settlement
}

// Copy only descriptor-held observations into private artifacts. Do not read the
// response path, validate its report, discard scratch, or settle usage here.
fn preserve_returned_parent_evidence(
    context: &AssignmentExecutionContext<'_, '_>,
    artifacts: &ChildAttemptArtifacts,
    command: &ExternalAgentCommand,
    runtime: SupervisorRuntime,
    run: &ExternalAgentRun,
) -> Result<()> {
    with_supervisor_artifacts(context.artifacts, |writer, _| {
        let containment =
            super::target_containment::persist(writer, artifacts, command, runtime, run);
        let bytes = run.stdout_bytes();
        if bytes.len() > MAX_SUPERVISOR_REPORT_BYTES {
            bail!("descriptor-held parent stdout exceeds its configured byte limit");
        }
        writer.write_bytes(
            &artifacts.raw_stdout_relative,
            bytes,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        containment
    })
    .context("managed parent returned evidence import failed")
}

const MAX_ATTACHED_PARENT_DIAGNOSTICS: usize = 16;
const MAX_ATTACHED_PARENT_DIAGNOSTIC_CHARS: usize = 1024;

/// Attached-parent dispatch owners. This is not an ordinary capture: nothing converts it
/// into [`CapturedChildAttempt`], and quiescence text here does not authorize nested dispatch.
/// The endpoint turn already borrows the preflight lease and claim. This helper does not borrow
/// a new lease and does not itself keep that preflight alive; the production caller must.
#[allow(dead_code)]
struct AttachedParentCapture<'budget, 'turn> {
    prepared: Box<PreparedChildAttempt<'budget>>,
    endpoint: WorkerInboxShutdown<'turn>,
    external_run: Option<ExternalAgentRun>,
    diagnostics: Vec<String>,
}

#[allow(dead_code)]
fn push_attached_parent_diagnostic(diagnostics: &mut Vec<String>, message: impl Into<String>) {
    if diagnostics.len() >= MAX_ATTACHED_PARENT_DIAGNOSTICS {
        return;
    }
    let mut message = message.into();
    if message.chars().count() > MAX_ATTACHED_PARENT_DIAGNOSTIC_CHARS {
        message = message
            .chars()
            .take(MAX_ATTACHED_PARENT_DIAGNOSTIC_CHARS)
            .collect();
    }
    diagnostics.push(message);
}

#[allow(dead_code)]
fn attached_parent_runner_panic_diagnostic(payload: &(dyn std::any::Any + Send)) -> String {
    let detail = if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unspecified panic payload".to_string()
    };
    format!("attached parent runner panicked: {detail}")
}

/// Pre-invocation only. A reservation already marked invoked must stay in the capture.
#[allow(dead_code)]
fn abandon_unstarted_attached_parent<'a>(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    prepared: Box<PreparedChildAttempt<'a>>,
) -> Result<()> {
    let incoming_scratch = prepared.incoming_scratch;
    let capture_scratch = prepared.capture_scratch;
    let incoming_output_root = prepared.incoming_output_root;
    let capture_output_root = prepared.capture_output_root;
    let mut budget_reservation = prepared.budget_reservation;
    budget_reservation.settle_not_started()?;
    drop(incoming_output_root);
    drop(capture_output_root);
    with_supervisor_artifacts(artifacts, |writer, _| {
        discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
    })?;
    Ok(())
}

#[allow(dead_code)]
fn require_attached_parent_dispatch<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    prepared: &PreparedChildAttempt<'a>,
) -> Result<()> {
    if context.execution_runtime != SupervisorExecutionRuntime::Verified
        || context.execution_target.is_some()
        || context.evidence_only_reaudit.is_some()
        || preflight.assignment.role != AgentRole::ChildOrchestrator
        || preflight.assignment.phase != AssignmentPhase::Execution
        || preflight.assignment.effective_role_category() != RoleCategory::DelegatingCoordinator
        || prepared.launch_runtime != prepared.model_provenance.launch_runtime
        || preflight.assignment.worker_assignments.is_empty()
    {
        bail!(
            "attached parent dispatch requires verified managed execution of a delegating child orchestrator in the execution phase with authored worker assignments and no execution target or evidence-only reaudit"
        );
    }
    prepared
        .command
        .managed_parent_control_transport(prepared.launch_runtime)?;
    Ok(())
}

#[allow(dead_code)]
fn note_attached_endpoint_shutdown(
    diagnostics: &mut Vec<String>,
    shutdown: &WorkerInboxShutdown<'_>,
    run_directory: &Path,
    launch: Option<&crate::messaging::transport::AssignmentMessagingLaunch>,
) {
    if let WorkerInboxShutdown::Rejected(rejected) = shutdown {
        push_attached_parent_diagnostic(
            diagnostics,
            format!(
                "attached parent inbox shutdown rejected: {}",
                rejected.reason()
            ),
        );
    }
    let Some(launch) = launch else {
        push_attached_parent_diagnostic(
            diagnostics,
            "attached parent command is missing the inbox endpoint launch",
        );
        return;
    };
    let verified = match shutdown {
        WorkerInboxShutdown::Frozen(frozen) => frozen.verify_parent_launch(run_directory, launch),
        WorkerInboxShutdown::Rejected(rejected) => {
            rejected.verify_parent_launch(run_directory, launch)
        }
    };
    if let Err(error) = verified {
        push_attached_parent_diagnostic(
            diagnostics,
            format!("attached parent inbox launch verification failed: {error:#}"),
        );
    }
}

#[allow(dead_code)]
fn attached_parent_quiescence_refusal(
    run: &ExternalAgentRun,
    launch_runtime: SupervisorRuntime,
    worktree: &Path,
    require_successful_completion: bool,
) -> Option<String> {
    let mut reasons = Vec::new();
    if !run.stdout.target_launch_attempted {
        reasons.push("target launch was not attempted");
    }
    if !run.scratch_quiescence_verified() {
        reasons.push("scratch quiescence was not verified");
    }
    if require_successful_completion && !external_process_completed(run, launch_runtime) {
        reasons.push("external process did not complete");
    }
    if !external_containment_verified(run, launch_runtime) {
        reasons.push("external containment was not verified");
    }
    if run.cwd != worktree {
        reasons.push("cwd is not the assignment worktree");
    }
    if reasons.is_empty() {
        None
    } else {
        Some(format!(
            "attached parent quiescence refused: {}",
            reasons.join("; ")
        ))
    }
}

#[allow(dead_code, clippy::too_many_arguments)]
fn observe_returned_attached_parent_run<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    assignment_journal_role: OrchestrationRole,
    prepared: &mut PreparedChildAttempt<'a>,
    external_run: &ExternalAgentRun,
    diagnostics: &mut Vec<String>,
) {
    let assignment = &preflight.assignment;
    record_returned_weekly_exhaustion(
        outcome,
        prepared.budget_reservation.ledger,
        prepared.launch_runtime,
        assignment.role,
        external_run,
    );
    if let Err(error) =
        record_dispatch_checkpoint(context.artifacts, false, true, &assignment.id, attempt)
    {
        push_attached_parent_diagnostic(
            diagnostics,
            format!("attached parent post-return dispatch checkpoint failed: {error:#}"),
        );
    }
    match prepared
        .budget_reservation
        .settle_bound_runtime(external_run, &prepared.command)
    {
        Ok(usage_settlement) => match usage_settlement.role_sample(assignment.role, None) {
            Some(sample) => {
                let usage = sample.usage;
                let observed_model = sample.model.clone();
                outcome.usage_samples.push(sample);
                if let Err(error) = record_and_persist_live_invocation(
                    context.artifacts,
                    LiveInvocationObservation {
                        run_id: context.options.run_id.as_str(),
                        assignment_id: &assignment.id,
                        attempt,
                        role: assignment.role,
                        runtime: prepared.launch_runtime,
                        model: observed_model.as_deref(),
                        effort: prepared.command.reasoning_effort.as_deref(),
                        worktree_id: &preflight.worktree.name,
                        usage: Some(&usage),
                        duration_ms: Some(external_run.duration_ms),
                        started_at_unix_millis: live_invocation_started_millis(
                            external_run.duration_ms,
                        ),
                    },
                ) {
                    outcome.usage_incomplete = true;
                    push_attached_parent_diagnostic(
                        diagnostics,
                        format!("attached parent live invocation persistence failed: {error:#}"),
                    );
                }
            }
            None if usage_settlement.is_degraded() => outcome.usage_incomplete = true,
            None => {}
        },
        Err(error) => {
            outcome.usage_incomplete = true;
            push_attached_parent_diagnostic(
                diagnostics,
                format!("attached parent usage settlement failed: {error:#}"),
            );
        }
    }
    let child_thread_id = codex_thread_id_from_stdout(external_run.stdout_bytes());
    if let Err(error) = record_shared_orchestration_event(
        context.artifacts,
        &assignment.id,
        Some(journal_parent_id),
        assignment_journal_role,
        OrchestrationEventKind::Status,
        lifecycle_event_payload(
            if external_process_completed(external_run, prepared.launch_runtime) {
                "completed"
            } else {
                "failed"
            },
            Some(attempt),
            child_thread_id.as_deref(),
        ),
    ) {
        push_attached_parent_diagnostic(
            diagnostics,
            format!("attached parent lifecycle event failed: {error:#}"),
        );
    }
    if !external_containment_verified(external_run, prepared.launch_runtime) {
        outcome.external_containment_failed = true;
        outcome.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!(
                "external child process containment was not verified empty for '{}' attempt {attempt}; evidence: {:?}; report: {}",
                assignment.id,
                (external_run.process_tree, external_run.side_effects),
                prepared.attempt_artifacts.raw_report_relative.display()
            ),
            paths: vec![prepared.attempt_artifacts.raw_report_relative.clone()],
        });
    }
    outcome
        .command_records
        .push(command_record_from_external_for_runtime(
            external_run,
            &prepared.command,
            prepared.launch_runtime,
        ));
    if let Some(refusal) = attached_parent_quiescence_refusal(
        external_run,
        prepared.launch_runtime,
        &preflight.worktree.path,
        true,
    ) {
        push_attached_parent_diagnostic(diagnostics, refusal);
    }
}

#[allow(dead_code, clippy::too_many_arguments)]
#[inline(never)]
fn dispatch_and_capture_attached_parent_attempt<'budget, 'turn>(
    context: &AssignmentExecutionContext<'budget, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    mut prepared: Box<PreparedChildAttempt<'budget>>,
    endpoint: WorkerInboxEndpoint<'turn>,
) -> Result<Box<AttachedParentCapture<'budget, 'turn>>> {
    if let Err(error) = require_attached_parent_dispatch(context, preflight, &prepared) {
        abandon_unstarted_attached_parent(context.artifacts, prepared)?;
        return Err(error);
    }
    let cancellation = preflight.managed_process_cancellation.cancellation();
    let assignment = &preflight.assignment;
    if context.assignment_metadata.executor(&assignment.id, None) != ExecutorSelection::Local {
        abandon_unstarted_attached_parent(context.artifacts, prepared)?;
        bail!("SSH dispatch cannot use the coordinator-local attached parent messaging endpoint");
    }
    if let Some(admission) = &prepared.command_admission {
        let result = AssignmentAttemptAuthority::from_preflight(context, preflight, attempt)
            .and_then(|authority| {
                admission.revalidate(&authority, &assignment.id, &prepared.command)
            });
        if let Err(error) = result {
            abandon_unstarted_attached_parent(context.artifacts, prepared)?;
            return Err(error);
        }
    }
    if let Some(expected) = context.worktree_creation.expected_source_head() {
        match current_head_oid(&preflight.worktree.path) {
            Ok(observed) if observed == expected => {}
            Ok(observed) => {
                abandon_unstarted_attached_parent(context.artifacts, prepared)?;
                refuse_source_head_execution_base(
                    outcome,
                    context.artifacts,
                    assignment,
                    journal_parent_id,
                    expected,
                    observed,
                )?;
                bail!(
                    "source_head_not_execution_base: authenticated PR head differs from the leased child HEAD immediately before invocation"
                );
            }
            Err(error) => {
                abandon_unstarted_attached_parent(context.artifacts, prepared)?;
                return Err(error);
            }
        }
    }
    let assignment_journal_role = match direct_assignment_orchestration_role(assignment.role) {
        Ok(role) => role,
        Err(error) => {
            abandon_unstarted_attached_parent(context.artifacts, prepared)?;
            return Err(error);
        }
    };
    let journaled = (|| -> Result<()> {
        record_shared_orchestration_event(
            context.artifacts,
            &assignment.id,
            Some(journal_parent_id),
            assignment_journal_role,
            OrchestrationEventKind::Spawn,
            record_supervision_spawn_payload_with_category(
                &assignment.id,
                journal_parent_id,
                assignment_journal_role,
                assignment.role,
                assignment.category_override(),
                write_boundary_refs(&assignment.assigned_paths),
                &assignment_scope_ref(&assignment.id),
                json!({
                    "attempt": attempt,
                    "corrective_retry": prepared.corrective_retry_used,
                    "runtime": prepared.launch_runtime,
                    "model": prepared.command.model.as_deref(),
                    "mechanical_duty": direct_worker_mechanical_duty(
                        assignment,
                        context.assignment_metadata,
                    )
                    .map(MechanicalTerminalDuty::as_str),
                }),
            )?,
        )?;
        if attempt == 1 {
            let (owner_role, owner_legacy_role) =
                if journal_parent_id == context.options.run_id.as_str() {
                    (OrchestrationRole::Supervisor, "supervisor")
                } else {
                    (OrchestrationRole::Orchestrator, "child_orchestrator")
                };
            record_shared_gate_ownership(
                context.artifacts,
                journal_parent_id,
                None,
                owner_role,
                GateOwnershipRecord::assign(
                    &assignment.id,
                    journal_parent_id,
                    owner_role,
                    owner_legacy_role,
                    "initial_parent_gate",
                )?,
            )?;
        }
        record_shared_orchestration_event(
            context.artifacts,
            &assignment.id,
            Some(journal_parent_id),
            OrchestrationRole::Orchestrator,
            OrchestrationEventKind::Status,
            lifecycle_event_payload("running", Some(attempt), None),
        )?;
        Ok(())
    })();
    if let Err(error) = journaled {
        abandon_unstarted_attached_parent(context.artifacts, prepared)?;
        return Err(error);
    }
    if let Some(authority) = &context.assignment_metadata.parent_validation {
        match authority.admit(&assignment.id, cancellation) {
            Ok(remaining) => prepared.command.timeout = prepared.command.timeout.min(remaining),
            Err(error) => {
                abandon_unstarted_attached_parent(context.artifacts, prepared)?;
                return Err(error);
            }
        }
    }
    let messaging_bound = (|| -> Result<()> {
        let launch = endpoint.launch();
        let command = prepared
            .command
            .clone()
            .with_assignment_messaging(launch.clone());
        command.verify_assignment_messaging_protocol_instructions()?;
        if command.assignment_messaging_launch() != Some(&launch) {
            bail!("parent command did not use this frozen inbox endpoint");
        }
        launch.environment_for(context.options.run_id.as_str(), &assignment.id)?;
        prepared.command = command;
        Ok(())
    })();
    if let Err(error) = messaging_bound {
        abandon_unstarted_attached_parent(context.artifacts, prepared)?;
        return Err(error);
    }
    prepared.command.live_budget_stop = prepared
        .budget_reservation
        .ledger
        .live_cost_stop_handle(prepared.budget_reservation.reservation.id);
    if let Err(error) = super::runtime_executables::validate_launch(&prepared.command) {
        abandon_unstarted_attached_parent(context.artifacts, prepared)?;
        return Err(error);
    }
    if let Err(error) =
        record_dispatch_checkpoint(context.artifacts, false, false, &assignment.id, attempt)
    {
        abandon_unstarted_attached_parent(context.artifacts, prepared)?;
        return Err(error);
    }
    if let Err(error) = prepared
        .budget_reservation
        .mark_invoked_for_runtime(prepared.launch_runtime)
    {
        if refused_by_weekly_allowance(&error) {
            if let Some(finding) = weekly_launch_refusal(
                prepared.budget_reservation.ledger,
                assignment.role,
                prepared.launch_runtime,
            ) {
                outcome.findings.push(finding);
            }
        }
        abandon_unstarted_attached_parent(context.artifacts, prepared)?;
        return Err(error);
    }

    let external_runner = context.external_runner;
    let artifacts = context.artifacts;
    let run_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let review_context = if requires_hosted_pre_action_review(&prepared.command) {
            prepared.pre_action_review_context.as_ref()
        } else {
            None
        };
        if let Some(review_context) = review_context.as_ref() {
            let mut review_journal = SupervisorPreActionJournalSink {
                artifacts,
                node: &assignment.id,
                parent: Some(journal_parent_id),
            };
            external_runner(
                &prepared.command,
                cancellation,
                Some(ExternalPreActionReviewRuntime {
                    context: review_context,
                    journal: &mut review_journal,
                }),
            )
        } else {
            external_runner(&prepared.command, cancellation, None)
        }
    }));
    let mut diagnostics = Vec::new();
    // Only descriptor-held, completed, confined output can propose inbox requests.
    // The authenticated freeze below remains the authority for later Worker launches.
    if let Ok(run) = &run_result {
        let submitted = (|| -> Result<()> {
            if prepared
                .command
                .managed_parent_control_transport(prepared.launch_runtime)?
                != crate::selection::routing_policy::ControlTransport::SupervisorCapturedEnvelope
            {
                return Ok(());
            }
            if let Some(refusal) = attached_parent_quiescence_refusal(
                run,
                prepared.launch_runtime,
                &preflight.worktree.path,
                true,
            ) {
                bail!("{refusal}");
            }
            if run.environment_blocked()
                || !run.sandbox_denials().is_empty()
                || !run.gate_denials().is_empty()
                || run.external_side_effect_state().is_some()
            {
                bail!("captured parent control has refused environment or side-effect evidence");
            }
            ensure_clean_primary(&preflight.worktree.path, context.execution_runtime)?;
            let primary_after = primary_worktree_snapshot(context.repo, context.execution_runtime)?;
            if primary_after.inspection_problem().is_some()
                || !primary_integrity_changes(&prepared.primary_before, &primary_after).is_empty()
            {
                bail!("captured parent control changed primary integrity");
            }
            let bytes = run
                .output_last_message()
                .context("captured parent control needs held final output")?;
            super::parent_broker::submit_captured_envelope(
                bytes,
                context.options.run_id.as_str(),
                &preflight.assignment,
                attempt,
                &endpoint.launch(),
                &|| cancellation.is_cancelled(),
            )
        })();
        if let Err(error) = submitted {
            push_attached_parent_diagnostic(
                &mut diagnostics,
                format!("captured parent control refused: {error:#}"),
            );
        }
    }
    let shutdown = endpoint.shutdown_retaining();
    note_attached_endpoint_shutdown(
        &mut diagnostics,
        &shutdown,
        context.run_dir,
        prepared.command.assignment_messaging_launch(),
    );
    let external_run = match run_result {
        Ok(run) => {
            if let Err(error) = preserve_returned_parent_evidence(
                context,
                &prepared.attempt_artifacts,
                &prepared.command,
                prepared.launch_runtime,
                &run,
            ) {
                // Inspection refuses diagnostics, but settlement still runs exactly once.
                push_attached_parent_diagnostic(&mut diagnostics, format!("{error:#}"));
            }
            observe_returned_attached_parent_run(
                context,
                outcome,
                preflight,
                journal_parent_id,
                attempt,
                assignment_journal_role,
                &mut prepared,
                &run,
                &mut diagnostics,
            );
            Some(run)
        }
        Err(payload) => {
            outcome.usage_incomplete = true;
            outcome.external_containment_failed = true;
            push_attached_parent_diagnostic(
                &mut diagnostics,
                attached_parent_runner_panic_diagnostic(payload.as_ref()),
            );
            None
        }
    };
    Ok(Box::new(AttachedParentCapture {
        prepared,
        endpoint: shutdown,
        external_run,
        diagnostics,
    }))
}

/// Supervisor-observed attached parent. This is still not an ordinary collection:
/// it owns the prepared attempt and returned run, not a review report or journal import.
#[allow(dead_code)]
struct InspectedAttachedParent<'budget> {
    prepared: Box<PreparedChildAttempt<'budget>>,
    external_run: ExternalAgentRun,
    primary_after: PrimaryWorktreeSnapshot,
    primary_integrity_changes: PrimaryIntegrityChanges,
    sandbox_denials: Vec<SandboxDenialEvidence>,
    pre_action_refusals: Vec<GateDenial>,
    external_side_effect_state: Option<ExternalSideEffectState>,
    environment_blocked: bool,
    attempt_containment_verified: bool,
}

/// Ready evidence keeps the original frozen inbox. Refusal keeps the original capture.
#[allow(dead_code)]
enum AttachedParentInspection<'budget, 'turn> {
    Ready {
        parent: Box<InspectedAttachedParent<'budget>>,
        frozen: Box<FrozenWorkerInbox<'turn>>,
    },
    Refused(Box<AttachedParentCapture<'budget, 'turn>>),
}

#[inline(never)]
fn refuse_attached_parent_inspection<'budget, 'turn>(
    mut capture: Box<AttachedParentCapture<'budget, 'turn>>,
    diagnostic: impl Into<String>,
) -> AttachedParentInspection<'budget, 'turn> {
    push_attached_parent_diagnostic(&mut capture.diagnostics, diagnostic);
    AttachedParentInspection::Refused(capture)
}

fn attached_parent_inspection_snapshot<'budget, 'turn>(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    capture: &AttachedParentCapture<'budget, 'turn>,
) -> Result<PrimaryWorktreeSnapshot, String> {
    if !capture.diagnostics.is_empty() {
        return Err("attached parent inspection refused existing capture diagnostics".to_string());
    }
    let Some(run) = capture.external_run.as_ref() else {
        return Err("attached parent inspection refused a missing returned run".to_string());
    };
    let WorkerInboxShutdown::Frozen(frozen) = &capture.endpoint else {
        return Err("attached parent inspection refused a rejected inbox endpoint".to_string());
    };
    let Some(launch) = capture.prepared.command.assignment_messaging_launch() else {
        return Err(
            "attached parent inspection refused a missing inbox endpoint launch".to_string(),
        );
    };
    if let Err(error) = frozen.verify_parent_launch(context.run_dir, launch) {
        return Err(format!(
            "attached parent inspection refused inbox launch verification: {error:#}"
        ));
    }
    if let Some(refusal) = attached_parent_quiescence_refusal(
        run,
        capture.prepared.model_provenance.launch_runtime,
        &preflight.worktree.path,
        true,
    ) {
        return Err(refusal);
    }
    if run.output_last_message().is_none() {
        return Err(
            "attached parent inspection refused missing descriptor-captured output".to_string(),
        );
    }
    if run.environment_blocked() {
        return Err("attached parent inspection refused an environment block".to_string());
    }
    if !run.sandbox_denials().is_empty() {
        return Err("attached parent inspection refused sandbox denials".to_string());
    }
    if !run.gate_denials().is_empty() {
        return Err("attached parent inspection refused gate denials".to_string());
    }
    if run.external_side_effect_state().is_some() {
        return Err("attached parent inspection refused external side effects".to_string());
    }
    match primary_worktree_snapshot(context.repo, context.execution_runtime) {
        Ok(snapshot) if snapshot.inspection_problem().is_some() => {
            Err("attached parent inspection refused an incomplete primary snapshot".to_string())
        }
        Ok(snapshot) => Ok(snapshot),
        Err(error) => Err(format!(
            "attached parent inspection failed to capture the primary snapshot: {error:#}"
        )),
    }
}

/// Inspect a retained attached capture. Refusal always returns that capture.
/// Success moves the prepared attempt, returned run, and frozen inbox; it does
/// not collect an ordinary report or materialize Git.
#[allow(dead_code)]
#[inline(never)]
fn inspect_attached_parent_capture<'budget, 'turn>(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    capture: Box<AttachedParentCapture<'budget, 'turn>>,
) -> AttachedParentInspection<'budget, 'turn> {
    let primary_after = match attached_parent_inspection_snapshot(context, preflight, &capture) {
        Ok(snapshot) => snapshot,
        Err(diagnostic) => return refuse_attached_parent_inspection(capture, diagnostic),
    };
    let primary_integrity_changes =
        primary_integrity_changes(&capture.prepared.primary_before, &primary_after);
    if !primary_integrity_changes.is_empty() {
        return refuse_attached_parent_inspection(
            capture,
            "attached parent inspection refused primary integrity changes",
        );
    }
    let AttachedParentCapture {
        prepared,
        endpoint,
        external_run,
        diagnostics: _,
    } = *capture;
    let external_run = match external_run {
        Some(run) => run,
        None => unreachable!("missing returned run already refused"),
    };
    let WorkerInboxShutdown::Frozen(frozen) = endpoint else {
        unreachable!("rejected inbox endpoint is refused before the capture is moved");
    };
    let sandbox_denials = external_run.sandbox_denials().to_vec();
    let (pre_action_refusals, _other_gate_denials): (Vec<_>, Vec<_>) = external_run
        .gate_denials()
        .iter()
        .cloned()
        .partition(is_child_pre_action_refusal);
    let external_side_effect_state = external_run.external_side_effect_state();
    let environment_blocked = external_run.environment_blocked();
    let attempt_containment_verified =
        external_containment_verified(&external_run, prepared.model_provenance.launch_runtime);
    AttachedParentInspection::Ready {
        parent: Box::new(InspectedAttachedParent {
            prepared,
            external_run,
            primary_after,
            primary_integrity_changes,
            sandbox_denials,
            pre_action_refusals,
            external_side_effect_state,
            environment_blocked,
            attempt_containment_verified,
        }),
        frozen,
    }
}

/// Trusted journals and the pre-materialization candidate are cloned or borrowed
/// data. The completed-evidence owner stays borrowed by `expected_candidate`.
struct ManagedParentCollection {
    parsed: ParsedReport<OrchestratorReviewReport>,
    journals: WorkerExecutionJournalEvidenceSet,
    worker_worktree_bindings: Option<super::acceptance::WorkerJournalWorktreeBindings>,
    expected_candidate: PrimaryWorktreeSnapshot,
    /// Set only after bound worker evidence revalidates. Never taken from parent JSON.
    authorizes_materialization: bool,
}

/// Validated final parent held until initial evidence import succeeds.
/// Construction stays inside preparation; this value is not deserialized.
struct PreparedManagedParentFinal<'budget> {
    captured: Box<CapturedChildAttempt<'budget>>,
    collection: ManagedParentCollection,
}

fn revalidate_managed_parent_final<'evidence>(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    continuation: &ParentContinuationLaunch<'_>,
    completed: &'evidence bound_parent_turn::BoundNestedWorkerEvidence<'_, '_>,
    source_attempt: usize,
    current: &WorkerInboxTurn<'_>,
) -> Result<(
    super::messaging_bridge::worker_requests::frozen::FrozenWorkerInboxView<'evidence>,
    &'evidence [bound_parent_turn::BoundWorkerResult],
)> {
    let next_attempt = continuation.binding().3;
    continuation.revalidate(context, preflight, next_attempt)?;
    completed.revalidate(context, preflight, source_attempt, current)
}

fn require_managed_parent_final_capture(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    captured: &CapturedChildAttempt<'_>,
    require_successful_completion: bool,
) -> Result<()> {
    let command = &captured.command;
    if preflight.assignment.role != AgentRole::ChildOrchestrator
        || captured.launch_runtime != captured.model_provenance.launch_runtime
        || command.workspace_access != WorkspaceAccess::ReadOnly
    {
        bail!(
            "managed parent final collection requires a verified read-only child_orchestrator command"
        );
    }
    command.managed_parent_control_transport(captured.launch_runtime)?;
    if let Some(refusal) = attached_parent_quiescence_refusal(
        &captured.external_run,
        captured.launch_runtime,
        &preflight.worktree.path,
        require_successful_completion,
    ) {
        bail!(refusal);
    }
    if captured.environment_blocked
        || captured.external_run.environment_blocked()
        || !captured.external_run.sandbox_denials().is_empty()
        || !captured.external_run.gate_denials().is_empty()
        || captured.external_run.external_side_effect_state().is_some()
    {
        bail!(
            "managed parent final collection refused gate, sandbox, environment, or external-effect evidence"
        );
    }
    let primary_after = primary_worktree_snapshot(context.repo, context.execution_runtime)?;
    if !primary_integrity_changes(&captured.primary_before, &primary_after).is_empty() {
        bail!("managed parent final collection refused primary integrity changes");
    }
    Ok(())
}

fn require_exact_completed_worker_reports(
    parsed: &ParsedReport<OrchestratorReviewReport>,
    workers: &[bound_parent_turn::BoundWorkerResult],
    assignment: &OrchestratorAssignment,
) -> Result<()> {
    if !parsed.report.audit_reports.is_empty() || parsed.report.review_lens_aggregate.is_some() {
        bail!(
            "managed parent final report must not include audit_reports or review_lens_aggregate"
        );
    }
    if parsed.report.worker_reports.len() != workers.len() {
        bail!("managed parent final report worker_reports differ from completed worker evidence");
    }
    let mut ids = BTreeSet::new();
    for (supplied, authored) in parsed
        .report
        .worker_reports
        .iter()
        .zip(&assignment.worker_assignments)
    {
        let worker = workers
            .iter()
            .find(|worker| worker.evidence().report().id == authored.id)
            .context("managed parent final report is missing an authored Worker capture")?;
        if supplied != worker.evidence().report() || !ids.insert(supplied.id.as_str()) {
            bail!(
                "managed parent final report worker_reports differ from completed worker evidence"
            );
        }
    }
    let authored = assignment
        .worker_assignments
        .iter()
        .map(|worker| worker.id.as_str())
        .collect::<BTreeSet<_>>();
    if ids != authored {
        bail!("managed parent final report must represent all and only authored worker ids");
    }
    Ok(())
}

fn merge_completed_worker_journals(
    workers: &[bound_parent_turn::BoundWorkerResult],
) -> Result<WorkerExecutionJournalEvidenceSet> {
    let mut merged = WorkerExecutionJournalEvidenceSet::default();
    for worker in workers {
        let evidence = worker.evidence();
        let journals = evidence.journals();
        let worker_id = evidence.report().id.as_str();
        if journals.len() != 1 || !journals.contains_key(worker_id) {
            bail!("bound worker journal evidence is not the exact completed worker journal");
        }
        let journal = journals
            .get(worker_id)
            .context("bound worker journal disappeared")?
            .clone();
        if merged.insert(worker_id.to_string(), journal).is_some() {
            bail!("bound worker journal ids are not unique");
        }
    }
    Ok(merged)
}

#[allow(clippy::too_many_arguments)]
fn prepare_managed_parent_final_attempt<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    captured: Box<CapturedChildAttempt<'a>>,
    continuation: &ParentContinuationLaunch<'_>,
    completed: &bound_parent_turn::BoundNestedWorkerEvidence<'_, '_>,
    source_attempt: usize,
    current: &WorkerInboxTurn<'_>,
) -> Result<Box<PreparedManagedParentFinal<'a>>> {
    let (parsed, journals) = {
        let (_view, workers) = revalidate_managed_parent_final(
            context,
            preflight,
            continuation,
            completed,
            source_attempt,
            current,
        )?;
        require_managed_parent_final_capture(context, preflight, &captured, true)?;
        let parsed = parent_continuation_response::read_parent_continuation_final_report(
            captured.external_run.output_last_message(),
            &captured.attempt_artifacts.raw_report_relative,
            continuation,
        )?;
        require_exact_completed_worker_reports(&parsed, workers, &preflight.assignment)?;
        let journals = merge_completed_worker_journals(workers)?;
        (parsed, journals)
    };
    let (_view, workers) = revalidate_managed_parent_final(
        context,
        preflight,
        continuation,
        completed,
        source_attempt,
        current,
    )?;
    let expected_candidate = workers
        .last()
        .context("managed parent final collection has no completed worker candidate")?
        .candidate_snapshots()
        .1
        .clone();
    Ok(Box::new(PreparedManagedParentFinal {
        captured,
        collection: ManagedParentCollection {
            parsed,
            journals,
            worker_worktree_bindings: None,
            expected_candidate,
            authorizes_materialization: true,
        },
    }))
}

#[allow(clippy::too_many_arguments)]
fn prepare_managed_parent_isolated_final_attempt<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    captured: Box<CapturedChildAttempt<'a>>,
    continuation: &ParentContinuationLaunch<'_>,
    completed: &bound_parent_turn::BoundIsolatedWorkers<'_, '_>,
    source_attempt: usize,
    current: &WorkerInboxTurn<'_>,
) -> Result<Box<PreparedManagedParentFinal<'a>>> {
    continuation.revalidate(context, preflight, continuation.binding().3)?;
    let (_view, workers) = completed.revalidate(context, preflight, source_attempt, current)?;
    require_managed_parent_final_capture(context, preflight, &captured, true)?;
    let parsed = parent_continuation_response::read_parent_continuation_final_report(
        captured.external_run.output_last_message(),
        &captured.attempt_artifacts.raw_report_relative,
        continuation,
    )?;
    if !parsed.report.audit_reports.is_empty()
        || parsed.report.review_lens_aggregate.is_some()
        || parsed.report.worker_reports.len() != workers.len()
        || parsed
            .report
            .worker_reports
            .iter()
            .zip(workers)
            .any(|(supplied, worker)| supplied != worker.report())
    {
        bail!("isolated parent final report substitutes the actual ordered Worker captures");
    }
    let mut journals = WorkerExecutionJournalEvidenceSet::default();
    let mut worker_worktree_bindings = super::acceptance::WorkerJournalWorktreeBindings::new();
    for worker in workers {
        let id = worker.identity().2.to_string();
        if worker.journals().len() != 1 || journals.contains_key(&id) {
            bail!("isolated parent journal set is not exact and unique");
        }
        journals.insert(
            id.clone(),
            worker
                .journals()
                .get(&id)
                .context("isolated Worker journal missing")?
                .clone(),
        );
        worker_worktree_bindings.insert(
            id.clone(),
            super::acceptance::WorkerJournalWorktreeBinding::from_write_lease(
                context.manager,
                &worker.worktree_id(),
                worker.lease(),
                worker
                    .candidate_snapshots()
                    .0
                    .head
                    .target
                    .context("isolated Worker base HEAD missing")?,
            )?,
        );
    }
    Ok(Box::new(PreparedManagedParentFinal {
        captured,
        collection: ManagedParentCollection {
            parsed,
            journals,
            worker_worktree_bindings: Some(worker_worktree_bindings),
            expected_candidate: completed.parent_candidate().clone(),
            authorizes_materialization: false,
        },
    }))
}

/// Capture every held sibling before releasing child claims. The parent's union
/// claim and independent leases remain held for supervisor-only integration.
#[allow(clippy::too_many_arguments)]
fn collect_prepared_managed_parent_isolated_final<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    mut prepared: Box<PreparedManagedParentFinal<'a>>,
    completed: &bound_parent_turn::BoundIsolatedWorkers<'_, '_>,
    source_attempt: usize,
    current: &WorkerInboxTurn<'_>,
) -> Result<CollectedChildAttempt<'a>> {
    require_managed_parent_final_capture(context, preflight, &prepared.captured, true)?;
    completed.revalidate(context, preflight, source_attempt, current)?;
    // A parent that rejects its own Worker set is collected as a failed attempt,
    // as on the shared route, so the gate loop can run a correction cycle (#1050).
    // A failed report never passes the materialization gate, so no Worker commit
    // is integrated, and the controller discards the held review candidate.
    let parent_rejected = report_failed(&prepared.collection.parsed.report);
    let expected_candidate = prepared.collection.expected_candidate.clone();
    prepared.collection.authorizes_materialization = !parent_rejected;
    // Ordinary acceptance can reject a schema-valid, successful parent report.
    // Run it before any Worker commit/import, using the same held report and journals.
    let mut integrate = |outcome: &mut AssignmentExecutionOutcome, accepted_paths: &[PathBuf]| {
        integrate_accepted_isolated_workers(
            context,
            outcome,
            preflight,
            completed,
            source_attempt,
            current,
            &expected_candidate,
            accepted_paths,
        )
    };
    collect_captured_child_attempt(
        context,
        outcome,
        preflight,
        prepared.captured,
        Some(prepared.collection),
        Some(&mut integrate),
    )
}

#[allow(clippy::too_many_arguments)]
fn integrate_accepted_isolated_workers(
    context: &AssignmentExecutionContext<'_, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    completed: &bound_parent_turn::BoundIsolatedWorkers<'_, '_>,
    source_attempt: usize,
    current: &WorkerInboxTurn<'_>,
    expected_candidate: &PrimaryWorktreeSnapshot,
    accepted_paths: &[PathBuf],
) -> Result<()> {
    let (_view, workers) = completed.revalidate(context, preflight, source_attempt, current)?;
    if context.cancellation.is_cancelled()
        || primary_worktree_snapshot(&preflight.worktree.path, context.execution_runtime)?
            != *expected_candidate
    {
        bail!("isolated parent candidate changed before final materialization handoff");
    }
    let source_head = preflight.child_base_head;
    let primary_head = current_head_oid(context.repo)?;
    let mut candidates = Vec::new();
    let review_candidate = completed.review_candidate()?;
    // Acceptance replaces self-reported paths with supervisor-inspected paths.
    // Check that corrected set before releasing claims or advancing private refs.
    if review_candidate.paths != accepted_paths
        || review_candidate.paths.iter().any(|path| {
            !preflight
                .assignment
                .assigned_paths
                .iter()
                .any(|scope| path_is_covered_by_claim(path, scope))
        })
    {
        bail!("isolated candidate differs from the accepted final parent report or union scope");
    }
    let parent_lease = preflight
        .worktree_write_lease
        .as_ref()
        .context("isolated parent lease missing")?;
    context
        .manager
        .verify_write_execution_lease(&preflight.assignment.id, parent_lease)?;
    let parent_candidate = crate::merge::capture_exact_base_worktree_with_write_lease(
        context.repo,
        &preflight.assignment.id,
        &preflight.assignment.assigned_paths,
        parent_lease,
        source_head,
    )?;
    if parent_candidate.snapshot_tree != review_candidate.tree
        || parent_candidate.changed_paths != accepted_paths
    {
        bail!("isolated parent tree differs from its accepted reviewed candidate");
    }
    for (worker, expected) in workers.iter().zip(&review_candidate.workers) {
        if !worker.run().publishable
            || !external_process_completed(worker.run(), worker.model_provenance().launch_runtime)
            || !external_containment_verified(
                worker.run(),
                worker.model_provenance().launch_runtime,
            )
        {
            bail!(
                "isolated integration requires actual publishable, completed, contained captures"
            );
        }
        let captured = crate::merge::capture_exact_base_worktree_with_write_lease(
            context.repo,
            &worker.worktree_id(),
            &worker.report().assigned_paths,
            worker.lease(),
            source_head,
        )?;
        if captured.changed_paths != worker.report().files_changed
            || captured.snapshot_tree != expected.snapshot_tree
            || captured.raw_diff != expected.raw_diff
        {
            bail!("isolated tree differs from the exact candidate reviewed by the parent");
        }
        candidates.push((worker, captured));
    }
    completed.revalidate(context, preflight, source_attempt, current)?;
    // This is the sole terminal handoff; durable spent grants forbid replay.
    // The parent union still covers every child scope while all leases stay held.
    completed.release_completed_claims(context, preflight, source_attempt, current, outcome)?;
    // From the first possible private Git mutation onward, every refusal (also
    // the ordinary parent's rejected Ok import) must preserve the held owner.
    completed.begin_worker_materialization()?;
    let primary = crate::git_repository::open(context.repo)?;
    let base = primary.find_commit(source_head)?.tree()?;
    let mut aggregate_oid = base.id();
    for (worker, captured) in candidates {
        context
            .manager
            .verify_write_execution_lease(&worker.worktree_id(), worker.lease())?;
        if context.cancellation.is_cancelled()
            || primary_worktree_snapshot(worker.lease().path(), context.execution_runtime)?
                != *worker.candidate_snapshots().1
        {
            bail!("isolated child drifted at the exact materialization handoff");
        }
        crate::external_agent::materialize_managed_child_git_commit(
            context.repo,
            worker.lease().path(),
            primary_head,
            source_head,
            None,
            &worker.report().assigned_paths,
            &captured.changed_paths,
            captured.snapshot_tree,
        )?;
        let imported = collect_and_import_managed_child_git_commit(
            context.repo,
            worker.lease().path(),
            primary_head,
            source_head,
            &worker.report().assigned_paths,
        )?;
        if imported.head_tree_oid != captured.snapshot_tree
            || imported.final_changed_paths != captured.changed_paths
        {
            bail!("isolated imported commit differs from the exact held candidate tree");
        }
        let aggregate = primary.find_tree(aggregate_oid)?;
        let child = primary.find_tree(imported.head_tree_oid)?;
        let mut merged = primary.merge_trees(&base, &aggregate, &child, None)?;
        if merged.has_conflicts() {
            bail!("isolated scoped candidate integration has conflicts");
        }
        aggregate_oid = merged.write_tree_to(&primary)?;
    }
    let aggregate = primary.find_tree(aggregate_oid)?;
    let diff = primary.diff_tree_to_tree(Some(&base), Some(&aggregate), None)?;
    let paths = normalize_paths(
        diff.deltas()
            .filter_map(|delta| {
                delta
                    .new_file()
                    .path()
                    .or_else(|| delta.old_file().path())
                    .map(Path::to_path_buf)
            })
            .collect(),
    )?;
    if aggregate_oid != review_candidate.tree || paths != review_candidate.paths {
        bail!("isolated imported aggregate differs from the reviewed candidate");
    }
    if context.cancellation.is_cancelled()
        || !context.sync_store.snapshot()?.contains(&preflight.claim)
        || primary_worktree_snapshot(&preflight.worktree.path, context.execution_runtime)?
            != *expected_candidate
    {
        bail!("isolated aggregate lost its held parent candidate or union claim");
    }
    context.manager.verify_write_execution_lease(
        &preflight.assignment.id,
        preflight
            .worktree_write_lease
            .as_ref()
            .context("isolated parent lease missing")?,
    )?;
    // The exact combined view was already checked by the read-only final turn.
    // Recheck its tree before the ordinary collector can create a parent commit.
    let captured = crate::merge::capture_exact_base_worktree_with_write_lease(
        context.repo,
        &preflight.assignment.id,
        &preflight.assignment.assigned_paths,
        preflight
            .worktree_write_lease
            .as_ref()
            .context("isolated parent lease missing")?,
        source_head,
    )?;
    if captured.snapshot_tree != review_candidate.tree || captured.changed_paths != paths {
        bail!("isolated parent tree differs from its reviewed candidate");
    }
    Ok(())
}

fn collect_prepared_managed_parent_final<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    prepared: Box<PreparedManagedParentFinal<'a>>,
) -> Result<CollectedChildAttempt<'a>> {
    collect_captured_child_attempt(
        context,
        outcome,
        preflight,
        prepared.captured,
        Some(prepared.collection),
        None,
    )
}

// This is the sole ordinary-report path. Keep schema validation, evidence import,
// scratch cleanup, integrity inspection and Git materialization in their original order.
fn collect_ordinary_child_attempt<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    captured: Box<CapturedChildAttempt<'a>>,
) -> Result<CollectedChildAttempt<'a>> {
    collect_captured_child_attempt(context, outcome, preflight, captured, None, None)
}

type ManagedChildMaterializationHook<'hook> =
    &'hook mut dyn FnMut(&mut AssignmentExecutionOutcome, &[PathBuf]) -> Result<()>;

fn collect_captured_child_attempt<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    captured: Box<CapturedChildAttempt<'a>>,
    managed_parent: Option<ManagedParentCollection>,
    before_materialization: Option<ManagedChildMaterializationHook<'_>>,
) -> Result<CollectedChildAttempt<'a>> {
    let AssignmentExecutionContext {
        assignment_metadata,
        repo,
        execution_runtime,
        artifacts,
        ..
    } = context;
    let assignment = &preflight.assignment;
    let worktree = &preflight.worktree;
    let (
        parsed,
        managed_journals,
        worker_worktree_bindings,
        expected_candidate,
        authorizes_materialization,
    ) = match managed_parent {
        Some(managed) => (
            Some(managed.parsed),
            Some(managed.journals),
            managed.worker_worktree_bindings,
            Some(managed.expected_candidate),
            managed.authorizes_materialization,
        ),
        None => (None, None, None, None, false),
    };
    let attempt_artifacts = captured.attempt_artifacts;
    let corrective_retry_used = captured.corrective_retry_used;
    let model_provenance = captured.model_provenance;
    let external_run = captured.external_run;
    let command = captured.command;
    let primary_before = captured.primary_before;
    let primary_scope_before = captured.primary_scope_before;
    let incoming_scratch = captured.incoming_scratch;
    let capture_scratch = captured.capture_scratch;
    let budget_reservation = captured.budget_reservation;
    let launch_runtime = captured.launch_runtime;
    let environment_blocked = captured.environment_blocked;
    let attempt_containment_verified = captured.attempt_containment_verified;
    let raw_report_validated = if parsed.is_some() {
        true
    } else {
        direct_assignment_report_is_valid(
            assignment_attempt_report_role(
                assignment.role,
                context.evidence_only_reaudit.is_some(),
            ),
            external_run.output_last_message(),
            &attempt_artifacts.raw_report_relative,
        )?
    };
    let worker_journal_result = if let Some(journals) = managed_journals {
        Ok(journals)
    } else {
        with_supervisor_artifacts(artifacts, |writer, journal| {
            // Every direct attempt retains its own journal. In particular, the
            // capacity retry must not replace the rejected attempt's trusted log.
            let evidence_root = if assignment.role == AgentRole::Worker {
                command
                    .assignment_process_launch_attempt
                    .filter(|attempt| *attempt > 1)
                    .and_then(|attempt| direct_worker_attempt_journal_root(&assignment.id, attempt))
            } else {
                None
            };
            let evidence = import_worker_execution_journals_at(
                writer,
                assignment,
                &incoming_scratch,
                &external_run,
                evidence_root.as_deref(),
            )?;
            record_worker_journal_events(journal, writer, assignment, &evidence);
            Ok(evidence)
        })
    };
    let attempt_import_result = with_supervisor_artifacts(artifacts, |writer, _| {
        import_external_attempt_evidence(
            writer,
            ExternalAttemptEvidenceContext {
                incoming_scratch: &incoming_scratch,
                capture_scratch: &capture_scratch,
                artifacts: &attempt_artifacts,
                external_run: &external_run,
                external_command: &command,
                raw_report_validated,
                runtime: launch_runtime,
            },
        )
    });
    let worker_journal_evidence = match (worker_journal_result, attempt_import_result) {
        (Ok(evidence), Ok(())) => evidence,
        (Err(error), Ok(())) => {
            return Err(error).context("trusted worker journal evidence import failed")
        }
        (Ok(_), Err(error)) => return Err(error),
        (Err(error), Err(import_error)) => {
            return Err(error).context(format!(
                "external attempt evidence import and scratch cleanup also failed: {import_error:#}"
            ))
        }
    };
    let primary_after = primary_worktree_snapshot(repo, *execution_runtime)?;
    let primary_changes = primary_integrity_changes(&primary_before, &primary_after);
    let primary_scope_after = primary_scope_before
        .as_ref()
        .map(|_| {
            capture_primary_scope_snapshot(
                repo,
                &assignment.assigned_paths,
                false,
                *execution_runtime,
            )
        })
        .transpose()?;
    let observed_primary_scope_changes = primary_scope_before
        .as_ref()
        .zip(primary_scope_after.as_ref())
        .map(|(before, after)| primary_scope_changed_paths(before, after));
    let primary_changes = if primary_scope_before.is_some() {
        primary_integrity_changes_outside_scope(&primary_changes, &assignment.assigned_paths)
    } else {
        primary_changes
    };
    let sandbox_denials = external_run.sandbox_denials().to_vec();
    let (pre_action_refusals, retryable_gate_denials): (Vec<_>, Vec<_>) = external_run
        .gate_denials()
        .iter()
        .cloned()
        .partition(is_child_pre_action_refusal);
    outcome.gate_denials.extend(retryable_gate_denials);
    if let Some(metrics) = external_run.pre_action_review_metrics() {
        outcome.pre_action_review_metrics.push(metrics.clone());
    }
    let external_side_effect_state = external_run.external_side_effect_state();
    let report_collection = ChildReportCollectionContext {
        assignment,
        assignment_metadata,
        report_path: &attempt_artifacts.raw_report_relative,
        external_run: &external_run,
        external_command: &command,
        worktree_path: &worktree.path,
        child_base_head: &preflight.child_base_head,
        worker_journals: &worker_journal_evidence,
        evidence_only_source: context.evidence_only_reaudit.map(|source| &source.report),
        observed_changed_paths: observed_primary_scope_changes.as_deref(),
    };
    let (mut attempt_report, report_shape_problems) = if let Some(parsed) = parsed {
        super::acceptance::collect_managed_parent_report_for_runtime(
            report_collection,
            launch_runtime,
            Ok(parsed),
            worker_worktree_bindings.as_ref(),
        )
    } else {
        collect_child_report_for_runtime(report_collection, launch_runtime)
    };
    let materialization_gate = ManagedChildMaterializationGate {
        bound_managed_git_boundary:
            crate::external_agent::bind_existing_managed_child_git_boundary(&worktree.path).is_ok(),
        verified_execution: *execution_runtime == SupervisorExecutionRuntime::Verified,
        process_completed: external_process_completed(&external_run, launch_runtime),
        containment_verified: attempt_containment_verified,
        publishable: external_run.publishable,
        structured_report_valid: raw_report_validated,
        report_succeeded: !report_failed(&attempt_report),
        writable_workspace: if authorizes_materialization {
            true
        } else {
            command.workspace_access == WorkspaceAccess::ReadWrite
        },
        isolated_managed_child: preflight.primary_scope_baseline.is_none(),
        primary_integrity_verified: primary_changes.is_empty(),
        sandbox_denials_absent: sandbox_denials.is_empty(),
        pre_action_refusals_absent: pre_action_refusals.is_empty(),
        external_side_effect_absent: external_side_effect_state.is_none(),
    };
    if before_materialization.is_some()
        && !materialization_gate.eligible()
        && !report_failed(&attempt_report)
    {
        bail!("isolated parent failed ordinary materialization eligibility");
    }
    let managed_child_git_import = if materialization_gate.eligible() {
        if let Some(integrate) = before_materialization {
            integrate(outcome, &attempt_report.files_changed)?;
        }
        let captured_primary_head = if context.worktree_creation.expected_source_head().is_some() {
            primary_before
                .head
                .target
                .context("source-rooted child omitted its pre-invocation primary HEAD")?
        } else {
            // Preserve ordinary managed-child admission: its primary and
            // child must still share the captured execution base.
            preflight.child_base_head
        };
        let write_lease = preflight
            .worktree_write_lease
            .as_ref()
            .context("verified managed child Git materialization has no write lease")?;
        Some((|| {
            if let Some(expected) = expected_candidate {
                let observed = primary_worktree_snapshot(&worktree.path, *execution_runtime)
                    .context(
                        "failed to inspect the managed parent worktree before materialization",
                    )?;
                if observed.inspection_problem().is_some() || observed != expected {
                    bail!("managed worktree snapshot differs from the completed worker candidate");
                }
            }
            let (candidate_paths, candidate_tree) = capture_managed_child_candidate(
                repo,
                assignment,
                write_lease,
                context.worktree_creation.expected_source_head(),
                "the pre-materialization managed child candidate",
            )?;
            outcome.previous_materialized_head =
                crate::external_agent::materialize_managed_child_git_commit(
                    repo,
                    &worktree.path,
                    captured_primary_head,
                    preflight.child_base_head,
                    outcome.previous_materialized_head,
                    &assignment.assigned_paths,
                    &candidate_paths,
                    candidate_tree,
                )?;
            let imported = collect_and_import_managed_child_git_commit(
                repo,
                &worktree.path,
                captured_primary_head,
                preflight.child_base_head,
                &assignment.assigned_paths,
            )?;
            verify_imported_managed_child_candidate(
                repo,
                assignment,
                write_lease,
                context.worktree_creation.expected_source_head(),
                &imported,
            )?;
            Ok::<_, anyhow::Error>(imported)
        })())
    } else {
        None
    };
    if let Some(import) = managed_child_git_import {
        match import {
            Ok(imported) => attempt_report.findings.push(Finding {
                severity: FindingSeverity::Info,
                message: format!(
                    "verified managed child commit {} from base {} and imported {}/{} reachable objects ({} / {} bytes)",
                    imported.head_oid,
                    imported.base_oid,
                    imported.imported_object_count,
                    imported.closure_object_count,
                    imported.imported_bytes,
                    imported.closure_bytes,
                ),
                paths: imported.touched_paths,
            }),
            Err(error) => {
                attempt_report.status = ReviewStatus::Failed;
                attempt_report.accepted = false;
                attempt_report.rejected = true;
                attempt_report.findings.push(Finding {
                    severity: FindingSeverity::Error,
                    message: format!(
                        "managed child private Git collection/import was rejected: {error:#}"
                    ),
                    paths: assignment.assigned_paths.clone(),
                });
                attempt_report.remaining_risk =
                    "managed child commit provenance or object import is unverified".to_string();
                attempt_report.next_safe_action =
                    "inspect the preserved private Git boundary and start a fixed-cause run"
                        .to_string();
            }
        }
    }
    if preflight.primary_scope_baseline.is_some() {
        attempt_report.findings.push(Finding {
            severity: FindingSeverity::Info,
            message: format!(
                "child execution targeted the existing primary checkout with declared scope: {}",
                display_paths(&assignment.assigned_paths)
            ),
            paths: assignment.assigned_paths.clone(),
        });
    }
    Ok(CollectedChildAttempt {
        attempt_report,
        report_shape_problems,
        primary_changes,
        sandbox_denials,
        pre_action_refusals,
        external_side_effect_state,
        environment_blocked,
        attempt_containment_verified,
        attempt_artifacts,
        corrective_retry_used,
        model_provenance,
        external_run,
        _worker_journal_evidence: worker_journal_evidence,
        _primary_after: primary_after,
        _primary_scope_after: primary_scope_after,
        _budget_reservation: budget_reservation,
        _capture_scratch: capture_scratch,
        _incoming_scratch: incoming_scratch,
        _primary_before: primary_before,
        _primary_scope_before: primary_scope_before,
        _command: command,
    })
}

#[allow(clippy::large_enum_variant)]
enum ChildAttemptDisposition {
    Retry,
    Finish {
        report: OrchestratorReviewReport,
        containment_verified: bool,
        gate_terminal: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildGateTerminalReason {
    Containment,
    Sandbox,
    PrimaryIntegrity,
    Environment,
    PreActionReview,
    ExternalSideEffect,
}

fn is_child_pre_action_refusal(denial: &GateDenial) -> bool {
    matches!(
        denial.reason,
        GateDenialReason::ApprovalReview {
            denial: crate::gate_denial::ApprovalReviewDenial::LatencyBudgetExceeded
                | crate::gate_denial::ApprovalReviewDenial::DuplexFallbackRequired,
        }
    )
}

fn loop_finding_severity(severity: FindingSeverity) -> crate::loop_guard::LoopFindingSeverity {
    match severity {
        FindingSeverity::Info => crate::loop_guard::LoopFindingSeverity::Info,
        FindingSeverity::Warning => crate::loop_guard::LoopFindingSeverity::Warning,
        FindingSeverity::Error => crate::loop_guard::LoopFindingSeverity::Error,
    }
}

fn highest_loop_finding_severity(
    report: &OrchestratorReviewReport,
) -> Option<crate::loop_guard::LoopFindingSeverity> {
    report
        .findings
        .iter()
        .chain(
            report
                .worker_reports
                .iter()
                .flat_map(|worker| worker.findings.iter()),
        )
        .map(|finding| loop_finding_severity(finding.severity))
        .max()
}

fn validation_floor_from_results(
    results: &[ValidationResult],
) -> crate::loop_guard::ValidationFloor {
    if results.is_empty() {
        crate::loop_guard::ValidationFloor::Missing
    } else if results.iter().any(validation_failed) {
        crate::loop_guard::ValidationFloor::Failed
    } else {
        crate::loop_guard::ValidationFloor::Passed
    }
}

/// Deterministic identity of one failed validation-repair cycle (#1026): the
/// content of every assigned path in the child worktree plus the sorted failed
/// validation commands. Worker-authored message text is excluded. Returns None
/// when no validation failed or an assigned path is neither a regular file nor
/// absent, so that the existing correction bound applies unchanged.
fn validation_repair_failure_signature(
    worktree: &Path,
    assigned_paths: &[PathBuf],
    results: &[ValidationResult],
) -> Option<String> {
    let mut failed = results
        .iter()
        .filter(|result| validation_failed(result))
        .map(|result| {
            if result.command.is_empty() {
                format!("name:{}", result.name)
            } else {
                format!("command:{}", result.command.join("\u{1f}"))
            }
        })
        .collect::<Vec<_>>();
    if failed.is_empty() {
        return None;
    }
    failed.sort();
    failed.dedup();
    let mut material = b"maco-validation-repair-v1\n".to_vec();
    for path in assigned_paths {
        material.extend_from_slice(path.to_string_lossy().as_bytes());
        material.push(0);
        let full = worktree.join(path);
        match fs::symlink_metadata(full.as_path()) {
            Ok(metadata) if metadata.is_file() => {
                let content = fs::read(full.as_path()).ok()?;
                let Ok(blob) = git2::Oid::hash_object(git2::ObjectType::Blob, &content) else {
                    return None;
                };
                material.extend_from_slice(blob.to_string().as_bytes());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                material.extend_from_slice(b"missing");
            }
            _ => return None,
        }
        material.push(b'\n');
    }
    for entry in &failed {
        material.extend_from_slice(entry.as_bytes());
        material.push(b'\n');
    }
    let Ok(digest) = git2::Oid::hash_object(git2::ObjectType::Blob, &material) else {
        return None;
    };
    Some(format!("validation-repair:{digest}"))
}

fn consecutive_warning_validation_repair_should_stop(
    plan: &SupervisorPlan,
    outcome: &AssignmentExecutionOutcome,
    warning_streak: &mut Option<crate::loop_guard::LoopGuardTracker>,
    attempt_report: &OrchestratorReviewReport,
    structural_attempt: usize,
    current_depth: u8,
    failure_signature: Option<String>,
) -> bool {
    use crate::loop_guard::{
        CascadeBreakerView, ExistingRoundLimits, LoopCycleObservation, LoopFindingSeverity,
        LoopGuardConfig, LoopGuardEscalation, LoopGuardObserveRequest, LoopGuardReason,
        LoopGuardTracker, RoundLimitKind,
    };

    let limits = ExistingRoundLimits {
        max_depth: plan.max_depth,
        max_child_retries: plan.max_child_retries,
        max_gate_corrections: plan.max_gate_corrections,
    };
    if warning_streak.is_none() {
        match LoopGuardConfig::warning_streak(2)
            .and_then(|config| LoopGuardTracker::new(config, limits))
        {
            Ok(tracker) => *warning_streak = Some(tracker),
            Err(_) => return true,
        }
    }
    let Some(tracker) = warning_streak.as_mut() else {
        return true;
    };
    let used_gate_corrections = outcome
        .gate_tracker
        .as_ref()
        .map(|gate_tracker| gate_tracker.used)
        .unwrap_or(0);
    let used_child_retries = u8::try_from(structural_attempt.saturating_sub(1)).unwrap_or(u8::MAX);
    let severity = if failure_signature.is_some() {
        LoopFindingSeverity::Error
    } else {
        LoopFindingSeverity::Warning
    };
    let Ok(observation) = LoopCycleObservation::new(
        Some(severity),
        failure_signature,
        validation_floor_from_results(&attempt_report.validation_results),
    ) else {
        return true;
    };
    let remaining_corrections = limits.remaining_gate_corrections(used_gate_corrections);
    let decision = match tracker.observe(LoopGuardObserveRequest {
        observation,
        limits,
        used_gate_corrections,
        used_child_retries,
        current_depth,
        cascade_breaker: CascadeBreakerView::Closed,
    }) {
        Ok(decision) => decision,
        Err(_) => return true,
    };
    match decision.escalation {
        LoopGuardEscalation::Continue => false,
        LoopGuardEscalation::Narrow => true,
        LoopGuardEscalation::Refuse => {
            let budget_class = remaining_corrections == 0
                || matches!(
                    decision.reason,
                    LoopGuardReason::RoundLimitExhausted {
                        limit: RoundLimitKind::MaxGateCorrections,
                        ..
                    } | LoopGuardReason::ValidationFloorUnsatisfied { .. }
                );
            !budget_class
        }
    }
}

fn child_gate_terminal_reason(
    containment_verified: bool,
    sandbox_denied: bool,
    primary_integrity_failed: bool,
    environment_blocked: bool,
    pre_action_refused: bool,
    external_side_effect_observed: bool,
) -> Option<ChildGateTerminalReason> {
    if !containment_verified {
        Some(ChildGateTerminalReason::Containment)
    } else if sandbox_denied {
        Some(ChildGateTerminalReason::Sandbox)
    } else if primary_integrity_failed {
        Some(ChildGateTerminalReason::PrimaryIntegrity)
    } else if environment_blocked {
        Some(ChildGateTerminalReason::Environment)
    } else if pre_action_refused {
        Some(ChildGateTerminalReason::PreActionReview)
    } else if external_side_effect_observed {
        Some(ChildGateTerminalReason::ExternalSideEffect)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn decide_child_attempt(
    context: &AssignmentExecutionContext<'_, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    attempt: usize,
    structural_attempt: &mut usize,
    retry_feedback: &mut Option<ChildAttemptCorrection>,
    attempt_history: &mut Vec<ChildAttemptHistory>,
    warning_streak: &mut Option<crate::loop_guard::LoopGuardTracker>,
    capacity_retry_used: &mut bool,
    collected: CollectedChildAttempt<'_>,
) -> Result<ChildAttemptDisposition> {
    let mut warning_streak_state = warning_streak.take();
    let AssignmentExecutionContext {
        plan, artifacts, ..
    } = context;
    let assignment = &preflight.assignment;
    let assignment_journal_role = direct_assignment_orchestration_role(assignment.role)?;
    let CollectedChildAttempt {
        mut attempt_report,
        report_shape_problems,
        primary_changes,
        sandbox_denials,
        pre_action_refusals,
        external_side_effect_state,
        environment_blocked,
        attempt_containment_verified,
        attempt_artifacts,
        corrective_retry_used,
        model_provenance,
        external_run,
        _worker_journal_evidence,
        _primary_after,
        _budget_reservation,
        _capture_scratch,
        _incoming_scratch,
        _primary_before,
        _primary_scope_after,
        _primary_scope_before,
        _command: command,
    } = collected;
    let pre_action_refused = !pre_action_refusals.is_empty();
    if pre_action_refused {
        let tracker = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?;
        tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
        for denial in pre_action_refusals {
            tracker.escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
        }
        attempt_report.status = ReviewStatus::Failed;
        attempt_report.accepted = false;
        attempt_report.rejected = true;
        attempt_report.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: "pre-action review refused the child result; restore the review service before beginning a new child operation"
                .to_string(),
            paths: assignment.assigned_paths.clone(),
        });
    }
    let primary_integrity_failed = !primary_changes.is_empty();
    if primary_integrity_failed {
        mark_primary_integrity_violation(assignment, &primary_changes, &mut attempt_report);
        let tracker = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?;
        tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
        let denial_ordinal = tracker.denials.len().saturating_add(1);
        let denial = GateDenial::new(
            gate_correlation_id(&assignment.id, denial_ordinal),
            GateDenialReason::PrimaryIntegrityFailure,
            VerifiedGateContext::new(
                &assignment.id,
                GateCheckSource::PrimaryIntegrity,
                &primary_changes.paths,
            )?,
        )
        .context("failed to construct primary-integrity gate denial")?;
        tracker.escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
    }
    let sandbox_denied = !sandbox_denials.is_empty();
    if sandbox_denied {
        let tracker = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?;
        tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
        for evidence in sandbox_denials {
            let denial_ordinal = tracker.denials.len().saturating_add(1);
            let denial = GateDenial::from_sandbox_denial(
                gate_correlation_id(&assignment.id, denial_ordinal),
                &assignment.id,
                evidence,
            )
            .context("failed to construct sandbox gate denial")?;
            tracker.escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
        }
        attempt_report.status = ReviewStatus::Failed;
        attempt_report.accepted = false;
        attempt_report.rejected = true;
        attempt_report.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: "sandbox denial evidence is carry-only and cannot authorize a retry"
                .to_string(),
            paths: Vec::new(),
        });
    }
    let terminal_reason = child_gate_terminal_reason(
        attempt_containment_verified,
        sandbox_denied,
        primary_integrity_failed,
        environment_blocked,
        pre_action_refused,
        external_side_effect_state.is_some(),
    );
    if terminal_reason == Some(ChildGateTerminalReason::Containment) {
        let tracker = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?;
        tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
        let denial_ordinal = tracker.denials.len().saturating_add(1);
        let denial = GateDenial::new(
            gate_correlation_id(&assignment.id, denial_ordinal),
            GateDenialReason::ContainmentFailure,
            VerifiedGateContext::new(
                &assignment.id,
                GateCheckSource::Containment,
                &assignment.assigned_paths,
            )?,
        )
        .context("failed to construct containment gate denial")?;
        tracker.escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
        mark_child_containment_violation(
            assignment,
            &attempt_artifacts.raw_report_relative,
            external_run.process_tree,
            external_run.side_effects,
            &mut attempt_report,
        );
        attempt_history.push(ChildAttemptHistory {
            attempt,
            report_path: attempt_artifacts.raw_report_relative.clone(),
            raw_stdout_path: attempt_artifacts.raw_stdout_relative.clone(),
            structural_problems: report_shape_problems,
            corrective_retry_used,
        });
        return Ok(ChildAttemptDisposition::Finish {
            report: attempt_report,
            containment_verified: false,
            gate_terminal: false,
        });
    }
    if terminal_reason == Some(ChildGateTerminalReason::Sandbox) {
        attempt_history.push(ChildAttemptHistory {
            attempt,
            report_path: attempt_artifacts.raw_report_relative.clone(),
            raw_stdout_path: attempt_artifacts.raw_stdout_relative.clone(),
            structural_problems: report_shape_problems,
            corrective_retry_used,
        });
        return Ok(ChildAttemptDisposition::Finish {
            report: attempt_report,
            containment_verified: false,
            gate_terminal: false,
        });
    }
    if terminal_reason == Some(ChildGateTerminalReason::PrimaryIntegrity) {
        attempt_history.push(ChildAttemptHistory {
            attempt,
            report_path: attempt_artifacts.raw_report_relative.clone(),
            raw_stdout_path: attempt_artifacts.raw_stdout_relative.clone(),
            structural_problems: report_shape_problems,
            corrective_retry_used,
        });
        return Ok(ChildAttemptDisposition::Finish {
            report: attempt_report,
            containment_verified: true,
            gate_terminal: true,
        });
    }
    if terminal_reason == Some(ChildGateTerminalReason::Environment) {
        let capacity_retry = if !pre_action_refused
            && external_side_effect_state.is_none()
            && assignment.role == AgentRole::Worker
        {
            vibe_worker::retry_capacity_failure(
                context,
                outcome,
                &assignment.id,
                journal_parent_id,
                attempt,
                &external_run,
                &command,
                false,
                capacity_retry_used,
            )?
        } else {
            false
        };
        attempt_history.push(ChildAttemptHistory {
            attempt,
            report_path: attempt_artifacts.raw_report_relative.clone(),
            raw_stdout_path: attempt_artifacts.raw_stdout_relative.clone(),
            structural_problems: Vec::new(),
            corrective_retry_used,
        });
        if capacity_retry {
            return Ok(ChildAttemptDisposition::Retry);
        }
        return Ok(ChildAttemptDisposition::Finish {
            report: attempt_report,
            containment_verified: true,
            gate_terminal: true,
        });
    }
    if terminal_reason == Some(ChildGateTerminalReason::PreActionReview) {
        attempt_history.push(ChildAttemptHistory {
            attempt,
            report_path: attempt_artifacts.raw_report_relative.clone(),
            raw_stdout_path: attempt_artifacts.raw_stdout_relative.clone(),
            structural_problems: report_shape_problems,
            corrective_retry_used,
        });
        return Ok(ChildAttemptDisposition::Finish {
            report: attempt_report,
            containment_verified: true,
            gate_terminal: true,
        });
    }
    if let Some(external_side_effect_state) = external_side_effect_state {
        let correction_correlation_id = outcome
            .gate_tracker
            .as_ref()
            .context("gate correction tracker was not initialized")?
            .correlation_id_for_observation(&assignment.id);
        let denial = external_side_effect_gate_denial(
            &correction_correlation_id,
            &assignment.id,
            external_side_effect_state,
            &assignment.assigned_paths,
        )
        .context("failed to construct external-side-effect gate denial")?;
        let authorized_denial = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?
            .authorize(
                denial,
                artifacts,
                &assignment.id,
                journal_parent_id,
                &mut outcome.health_signals,
            )?;
        if authorized_denial.is_some() {
            bail!("external side effect unexpectedly authorized a correction");
        }
        attempt_report.status = ReviewStatus::Failed;
        attempt_report.accepted = false;
        attempt_report.rejected = true;
        attempt_report.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: "observed external side effect requires integration-controller reconciliation and cannot authorize another child launch"
                .to_string(),
            paths: assignment.assigned_paths.clone(),
        });
        attempt_history.push(ChildAttemptHistory {
            attempt,
            report_path: attempt_artifacts.raw_report_relative.clone(),
            raw_stdout_path: attempt_artifacts.raw_stdout_relative.clone(),
            structural_problems: report_shape_problems,
            corrective_retry_used,
        });
        return Ok(ChildAttemptDisposition::Finish {
            report: attempt_report,
            containment_verified: true,
            gate_terminal: true,
        });
    }
    let weekly_exhaustion = external_run
        .observed_weekly_allowance_exhaustion()
        .is_some();
    let retry_used = !weekly_exhaustion
        && should_retry_child_report(
            &attempt_report,
            &report_shape_problems,
            *structural_attempt,
            plan.max_child_retries,
        );
    attempt_history.push(ChildAttemptHistory {
        attempt,
        report_path: attempt_artifacts.raw_report_relative.clone(),
        raw_stdout_path: attempt_artifacts.raw_stdout_relative.clone(),
        structural_problems: report_shape_problems.clone(),
        corrective_retry_used,
    });
    if weekly_exhaustion
        && (report_failed(&attempt_report)
            || !report_shape_problems.is_empty()
            || !external_process_completed(&external_run, model_provenance.launch_runtime))
    {
        attempt_report.status = ReviewStatus::Failed;
        attempt_report.accepted = false;
        attempt_report.rejected = true;
        return Ok(ChildAttemptDisposition::Finish {
            report: attempt_report,
            containment_verified: true,
            gate_terminal: true,
        });
    }
    if retry_used {
        outcome
            .health_signals
            .push(SwarmHealthSignal::AssignmentOutcome(
                AssignmentHealthOutcome::Retried,
            ));
        record_shared_orchestration_event(
            artifacts,
            &assignment.id,
            Some(journal_parent_id),
            assignment_journal_role,
            OrchestrationEventKind::Reject,
            json!({
                "scope": "attempt",
                "attempt": attempt,
                "reason": "structural report requires corrective retry",
                "structural_problems": report_shape_problems.clone(),
            }),
        )?;
        record_shared_orchestration_event(
            artifacts,
            &assignment.id,
            Some(journal_parent_id),
            assignment_journal_role,
            OrchestrationEventKind::Status,
            lifecycle_event_payload("retrying", Some(attempt), None),
        )?;
        *structural_attempt = structural_attempt.saturating_add(1);
        *retry_feedback = Some(ChildAttemptCorrection::StructuralReport(
            report_shape_problems,
        ));
        return Ok(ChildAttemptDisposition::Retry);
    }
    let validation_blocker = if attempt_report.validation_results.is_empty() {
        Some(GateApplyBlocker::ValidationMissing)
    } else if attempt_report
        .validation_results
        .iter()
        .any(validation_failed)
    {
        Some(GateApplyBlocker::ValidationFailed)
    } else {
        None
    };
    if report_shape_problems.is_empty() {
        if let Some(blocker) = validation_blocker.filter(|_| report_failed(&attempt_report)) {
            let highest = highest_loop_finding_severity(&attempt_report);
            let eligible_warning = highest == Some(crate::loop_guard::LoopFindingSeverity::Warning)
                && plan.max_gate_corrections > 0;
            let eligible_error = highest == Some(crate::loop_guard::LoopFindingSeverity::Error)
                && plan.max_gate_corrections > 0;
            let repeat_signature = if eligible_error {
                validation_repair_failure_signature(
                    &preflight.worktree.path,
                    &assignment.assigned_paths,
                    &attempt_report.validation_results,
                )
            } else {
                None
            };
            let repeat_guarded = repeat_signature.is_some();
            if eligible_warning || repeat_guarded {
                let current_depth = context
                    .assignment_schedule
                    .get(context.index)
                    .map(|entry| entry.depth)
                    .unwrap_or(plan.max_depth);
                if consecutive_warning_validation_repair_should_stop(
                    plan,
                    outcome,
                    &mut warning_streak_state,
                    &attempt_report,
                    *structural_attempt,
                    current_depth,
                    repeat_signature,
                ) {
                    if repeat_guarded {
                        attempt_report.findings.push(Finding {
                            severity: FindingSeverity::Error,
                            message: "validation repair stopped: this correction attempt returned the same assigned-path content and the same failed validations as the previous attempt"
                                .to_string(),
                            paths: assignment.assigned_paths.clone(),
                        });
                    }
                    attempt_report.status = ReviewStatus::Failed;
                    attempt_report.accepted = false;
                    attempt_report.rejected = true;
                    return Ok(ChildAttemptDisposition::Finish {
                        report: attempt_report,
                        containment_verified: true,
                        gate_terminal: true,
                    });
                }
            }
            let correction_correlation_id = outcome
                .gate_tracker
                .as_ref()
                .context("gate correction tracker was not initialized")?
                .correlation_id_for_observation(&assignment.id);
            let denial = GateDenial::new(
                correction_correlation_id,
                GateDenialReason::ValidationRepair { blocker },
                VerifiedGateContext::new(
                    &assignment.id,
                    GateCheckSource::Validation,
                    &assignment.assigned_paths,
                )?,
            )
            .context("failed to construct validation gate denial")?;
            let authorized_denial = outcome
                .gate_tracker
                .as_mut()
                .context("gate correction tracker was not initialized")?
                .authorize(
                    denial,
                    artifacts,
                    &assignment.id,
                    journal_parent_id,
                    &mut outcome.health_signals,
                )?;
            if let Some(authorized_denial) = authorized_denial {
                if eligible_warning || repeat_guarded {
                    *warning_streak = warning_streak_state;
                }
                *retry_feedback = Some(ChildAttemptCorrection::ValidationGate(
                    authorized_denial,
                    attempt_report.validation_results.clone(),
                ));
                return Ok(ChildAttemptDisposition::Retry);
            }
        } else if matches!(
            outcome
                .gate_tracker
                .as_ref()
                .and_then(GateCorrectionTracker::active_reason),
            Some(GateDenialReason::ValidationRepair { .. })
        ) {
            outcome
                .gate_tracker
                .as_mut()
                .context("gate correction tracker was not initialized")?
                .self_corrected(artifacts, &assignment.id, journal_parent_id)?;
        }
    }
    if attempt > 1 {
        attempt_report.findings.push(Finding {
            severity: FindingSeverity::Warning,
            message: format!("child report accepted after corrective retry attempt {attempt}"),
            paths: vec![attempt_artifacts.raw_report_relative.clone()],
        });
    }
    if assignment.role == AgentRole::Worker
        && report_shape_problems.is_empty()
        && !attempt_report.rejected
        && attempt_report.status == ReviewStatus::Succeeded
        && attempt_report.environment_failures.is_empty()
        && attempt_report.gate_denials.is_empty()
        && !attempt_report
            .validation_results
            .iter()
            .any(validation_failed)
        && !attempt_report
            .findings
            .iter()
            .any(|finding| finding.severity == FindingSeverity::Error)
    {
        if let [worker] = attempt_report.worker_reports.as_slice() {
            vibe_worker::resolve_capacity_retry_for_worker_report(
                outcome,
                &external_run,
                &command,
                worker,
            );
        }
    }
    Ok(ChildAttemptDisposition::Finish {
        report: attempt_report,
        containment_verified: true,
        // Parent review cannot authenticate rejected research execution evidence.
        gate_terminal: assignment.role == AgentRole::Researcher
            && !report_shape_problems.is_empty(),
    })
}

#[allow(clippy::large_enum_variant)]
enum ParentAuditorPreparation<'a> {
    Ready(PreparedParentAuditor<'a>),
    AssignmentComplete,
    GateComplete { verdict: ReviewLensVerdict },
}

struct PreparedParentAuditor<'a> {
    lens: ReviewLensConfig,
    expected_request: ReviewLensRequest,
    auditor_id: String,
    auditor_artifacts: ChildAttemptArtifacts,
    auditor_command: ExternalAgentCommand,
    primary_before_auditor: PrimaryWorktreeSnapshot,
    auditor_incoming_scratch: ArtifactScratchDirectory,
    auditor_capture_scratch: ArtifactScratchDirectory,
    auditor_incoming_root: SecureOutputRoot,
    auditor_capture_root: SecureOutputRoot,
    auditor_budget_reservation: DispatchBudgetReservation<'a>,
    launch_runtime: SupervisorRuntime,
    scope_workspace: tempfile::TempDir,
    selection_guard: Option<crate::selection::routing_policy::RoutingPolicyGuard>,
}

struct ParentAuditorLensExecution<'a> {
    budget_policy: &'a AssignmentBudgetPolicy,
    lens: &'a ReviewLensConfig,
    lens_index: usize,
    expected_request: &'a ReviewLensRequest,
    required_coverage: &'a ReviewCoverageRequirement,
}

/// Creates a process-owned, uniquely named workspace for one review-lens run.
///
/// `TempDir::drop` recursively removes this workspace. That machine-global
/// cleanup is an audited known bypass: unlike external-agent output staging,
/// no caller selects or adopts this path. Keep the operator inventory in the
/// README in sync if this ownership or cleanup mechanism changes.
pub(super) fn create_review_lens_scope_workspace() -> Result<tempfile::TempDir> {
    let workspace = tempfile::Builder::new()
        .prefix("mars-review-lens-")
        .tempdir()
        .context("failed to create isolated review-lens workspace")?;
    Repository::init(workspace.path())
        .context("failed to initialize isolated review-lens workspace")?;
    for protected_root in [".mars", ".mars-cache", ".codex", ".agents"] {
        fs::create_dir(workspace.path().join(protected_root)).with_context(|| {
            format!("failed to create isolated review-lens protected root '{protected_root}'")
        })?;
    }
    Ok(workspace)
}

pub(super) fn configure_review_lens_execution_boundary(
    command: ExternalAgentCommand,
    primary_root: &Path,
    child_root: &Path,
) -> Result<ExternalAgentCommand> {
    Ok(configure_read_only_auditor_command(command)?
        .with_hidden_root(primary_root)
        .with_hidden_root(child_root))
}

fn materialize_review_lens_auditor_schema_input(
    authoritative_schema: &Path,
    scope_workspace: &Path,
    runtime: SupervisorRuntime,
) -> Result<PathBuf> {
    let schema_input = scope_workspace.join("auditor-report.schema.json");
    fs::copy(authoritative_schema, &schema_input)
        .context("failed to materialize the isolated authoritative auditor schema input")?;
    if runtime == SupervisorRuntime::Codex {
        let codex_source = codex_output_schema_path(authoritative_schema)?;
        let codex_input = codex_output_schema_path(&schema_input)?;
        fs::copy(&codex_source, &codex_input).with_context(|| {
            format!(
                "failed to materialize isolated Codex auditor schema {} from {}",
                codex_input.display(),
                codex_source.display()
            )
        })?;
    }
    Ok(schema_input)
}

fn bind_supervisor_machine_global_staging_cleanup(
    command: ExternalAgentCommand,
    options: &SupervisorRunOptions,
) -> Result<ExternalAgentCommand> {
    let binding = options.machine_global_retention.as_ref().context(
        "supervise dispatch requires --machine-global-config and \
         --machine-global-runtime-root-id for private output-staging cleanup",
    )?;
    Ok(command.with_machine_global_retention(binding.clone()))
}

fn bind_active_review_lens_command(
    command: ExternalAgentCommand,
    lens: &ReviewLensConfig,
    assignment_reasoning_effort: Option<ReasoningEffort>,
    launch_runtime: SupervisorRuntime,
    runtime_model_catalog: &RuntimeModelCatalog,
    effort_was_requested: bool,
) -> Result<ExternalAgentCommand> {
    let gemini_model_only = launch_runtime == SupervisorRuntime::GeminiCli;
    if gemini_model_only && (effort_was_requested || command.reasoning_effort.is_some()) {
        bail!(crate::external_agent::gemini_bridge::UNSUPPORTED_EFFORT);
    }
    let mut command = apply_review_lens_model_selection(
        command,
        lens,
        assignment_reasoning_effort,
        launch_runtime,
        runtime_model_catalog,
    )?;
    if gemini_model_only {
        command.reasoning_effort = None;
    }
    Ok(command)
}

fn parent_auditor_spawn_payload(
    auditor_id: &str,
    assignment: &OrchestratorAssignment,
    auditor_attempt: usize,
    lens: &ReviewLensConfig,
    expected_request: &ReviewLensRequest,
    auditor_command: &ExternalAgentCommand,
    launch_runtime: SupervisorRuntime,
) -> Result<serde_json::Value> {
    record_supervision_spawn_payload(
        auditor_id,
        &assignment.id,
        OrchestrationRole::Auditor,
        AgentRole::Auditor,
        Vec::new(),
        &assignment_scope_ref(&assignment.id),
        json!({
            "attempt": auditor_attempt,
            "review_lens_id": lens.id,
            // Runtime selector. An explicit model_provider override stays on the
            // command and must not replace this identity.
            "backend_id": lens.backend.backend_id(),
            "model": auditor_command.model.as_deref(),
            "reasoning_effort": auditor_command.reasoning_effort.as_deref(),
            "runtime": launch_runtime,
            "information_scope": lens.information_scope,
            "request_binding": expected_request.request_binding,
        }),
    )
}

fn prepare_parent_auditor<'a>(
    context: &AssignmentExecutionContext<'a, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    child_report: &mut OrchestratorReviewReport,
    auditor_attempt: &mut usize,
    execution: ParentAuditorLensExecution<'_>,
) -> Result<ParentAuditorPreparation<'a>> {
    let ParentAuditorLensExecution {
        budget_policy,
        lens,
        lens_index,
        expected_request,
        required_coverage,
    } = execution;
    let AssignmentExecutionContext {
        index,
        concurrent_mode,
        plan,
        budget_config,
        options,
        repo,
        dirs,
        execution_runtime,
        artifacts,
        budget_ledger,
        runtime_model_catalog,
        ..
    } = context;
    let assignment = &preflight.assignment;
    let worktree = &preflight.worktree;
    let launch_runtime = budget_policy
        .selected_runtime_for(AgentRole::Auditor)
        .unwrap_or(options.runtime);
    if let Some(finding) = weekly_launch_refusal(budget_ledger, AgentRole::Auditor, launch_runtime)
    {
        outcome.findings.push(finding);
        child_report.status = ReviewStatus::Failed;
        child_report.accepted = false;
        child_report.rejected = true;
        return Ok(ParentAuditorPreparation::GateComplete {
            verdict: ReviewLensVerdict::for_lens(
                lens,
                expected_request.request_binding.clone(),
                ReviewLensVerdictStatus::ProceduralFailure,
                ReviewLensCoverage::default(),
                Vec::new(),
            )?,
        });
    }
    *auditor_attempt = auditor_attempt.saturating_add(1);
    if let Err(error) = preflight.mandatory_worktree_controls.revalidate() {
        record_isolated_assignment_failure(
            outcome,
            assignment,
            "mandatory worktree control revalidation before auditor",
            &error,
        );
        return Ok(ParentAuditorPreparation::AssignmentComplete);
    }
    let auditor_id = review_lens_auditor_id(assignment, lens_index);
    let assignment_reasoning_effort = context.assignment_metadata.reasoning_effort(&assignment.id);
    let resolved_auditor_effort =
        resolve_review_lens_reasoning_effort(lens, assignment_reasoning_effort);
    let selection_guard = if launch_runtime == SupervisorRuntime::Fake {
        None
    } else {
        #[cfg(not(target_os = "linux"))]
        bail!("account-bound parent review requires managed Linux");
        #[cfg(target_os = "linux")]
        {
            let baseline = budget_policy
                .initial_selector_decisions
                .iter()
                .find(|event| event.role == AgentRole::Auditor)
                .context("parent review requires the run's assessed Auditor decision")?;
            let expected_binding = super::selection_bridge::frozen_review_account_binding(
                launch_runtime,
                options.run_id.as_str(),
            )?;
            // Observe without rewriting the run's frozen identity. Selection below
            // rejects removal, incarnation/revision drift, stale models and access loss.
            let observation = expected_binding
                .as_ref()
                .map(|_| {
                    super::scheduler::account_observation_for_launch_runtime(launch_runtime, None)?
                        .context("parent review selected account observation disappeared")
                })
                .transpose()?;
            let account_binding = expected_binding.as_ref().map(Into::into);
            let account = match (observation.as_ref(), account_binding.as_ref()) {
                (Some(observation), Some(expected_binding)) => {
                    super::selection_bridge::ReviewLensAccount::Selected {
                        observation,
                        expected_binding,
                    }
                }
                _ => super::selection_bridge::ReviewLensAccount::LocalAuth {
                    run_id: options.run_id.as_str(),
                },
            };
            let quota_context = live_quota_context_for_run(repo)?;
            let selected = super::selection_bridge::select_authored_review_lens(
                lens,
                &resolved_auditor_effort.resolved,
                launch_runtime,
                runtime_model_catalog,
                &baseline.provenance,
                account,
                SupervisorQuotaSelectionInput {
                    context: quota_context.as_ref(),
                    ledger: quota_context.as_ref().map(|_| *budget_ledger),
                },
            )?;
            let (guard, provenance) = selected.bind()?;
            let decision = SupervisorSelectionEvent {
                assignment_id: Some(auditor_id.clone()),
                attempt: *auditor_attempt,
                role: AgentRole::Auditor,
                primary_cause: SupervisorSelectionEventCause::DebugOverride,
                provenance,
            };
            with_supervisor_artifacts(artifacts, |writer, _| {
                writer.append_json_line(
                    "evidence/review_lens_selections.jsonl",
                    &decision,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
                Ok(())
            })?;
            // Strict authenticated retention precedes preparation. These are not
            // global role-reselection events: a lens must never replace that role.
            Some(guard)
        }
    };
    let auditor_stem = if plan.max_gate_corrections > 0 {
        format!("{auditor_id}.attempt-{auditor_attempt}")
    } else {
        auditor_id.clone()
    };
    let auditor_prompt_path = dirs.assignments.join(format!("{auditor_stem}.prompt.md"));
    let (auditor_incoming_name, auditor_capture_name) =
        invocation_scratch_names(*index, *auditor_attempt, true, *concurrent_mode);
    let (auditor_incoming_path, auditor_capture_path) =
        with_supervisor_artifacts(artifacts, |writer, _| {
            Ok((
                writer.supervisor_invocation_scratch_path(&auditor_incoming_name)?,
                writer.supervisor_invocation_scratch_path(&auditor_capture_name)?,
            ))
        })?;
    let auditor_report_path = auditor_incoming_path.join(format!("{auditor_stem}.json"));
    let auditor_log_path = auditor_capture_path.join(format!("{auditor_stem}.jsonl"));
    let auditor_artifacts = ChildAttemptArtifacts {
        prompt_path: auditor_prompt_path.clone(),
        report_path: auditor_report_path.clone(),
        log_path: auditor_log_path.clone(),
        raw_report_relative: PathBuf::from("evidence")
            .join("incoming")
            .join(format!("{auditor_stem}.json")),
        raw_stdout_relative: PathBuf::from("logs").join(format!("{auditor_stem}.jsonl")),
        command_record_relative: PathBuf::from("logs").join(format!("{auditor_stem}.summary.json")),
    };
    let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
    let RenderedPromptWithMeasurements {
        prompt: auditor_prompt,
        mut measurements,
    } = render_review_lens_auditor_prompt(
        ReviewLensAuditorPromptContext {
            assignment,
            assignment_objective: assignment_task(plan, assignment),
            lens,
            resolved_reasoning_effort: Some(&resolved_auditor_effort.resolved),
            request: expected_request,
            required_coverage,
        },
        lens_index,
    )?;
    let auditor_prompt = if launch_runtime == SupervisorRuntime::GeminiCli {
        auditor_prompt + "\nThe selected runtime is managed Gemini with native ReadFile only. Use the complete parent-supplied review packet. Shell, WriteFile, Edit, delegation and ambient repository discovery are unavailable. Return commands_run=[]; validation_results may state review conclusions with command=[] only. MARS validates native custody and the selected personal authority independently.\n"
    } else {
        auditor_prompt
    };
    measurements.record_final_launch_prompt_bytes(&auditor_prompt)?;
    let auditor_prompt_relative = dirs.relative(&auditor_prompt_path)?;
    let measurements_relative = prompt_measurements_relative(&auditor_prompt_relative);
    with_supervisor_artifacts(artifacts, |writer, _| {
        write_private_prompt(writer, &auditor_prompt_relative, &auditor_prompt)?;
        write_artifact_json(
            writer,
            &measurements_relative,
            &measurements,
            MAX_SUPERVISOR_PROMPT_BYTES,
            ArtifactFileDisposition::PrivateEvidence,
        )
    })
    .with_context(|| {
        format!(
            "failed to write auditor prompt {}",
            auditor_prompt_path.display()
        )
    })?;

    let scope_workspace = create_review_lens_scope_workspace()?;
    let auditor_schema_input = materialize_review_lens_auditor_schema_input(
        &auditor_schema_path,
        scope_workspace.path(),
        launch_runtime,
    )?;
    let mut auditor_command = ExternalAgentCommand::codex(
        &options.codex_bin,
        scope_workspace.path(),
        &auditor_prompt_path,
        &auditor_log_path,
        &auditor_report_path,
        Duration::from_secs(plan.child_timeout_seconds),
    );
    if launch_runtime == SupervisorRuntime::Codex {
        auditor_command =
            auditor_command.with_development_codex_network(options.development_codex_network);
    }
    if launch_runtime.is_adapter_subprocess()
        || (launch_runtime == SupervisorRuntime::Codex
            && options.runtime != SupervisorRuntime::Codex)
        || super::runtime_executables::captured_binding().is_some()
    {
        auditor_command.program = selected_runtime_program(launch_runtime, options)?;
    }
    if launch_runtime.is_adapter_subprocess() {
        auditor_command = auditor_command.with_runtime_adapter(
            launch_runtime,
            crate::runtime_adapter::RuntimeAdapterConfig::try_from_environment(launch_runtime)?,
        );
    }
    // `lens` already comes from the active budget-policy plan. Keep its per-lens model and
    // effort authoritative even when the selector overrides the auditor runtime: heterogeneous
    // custom lenses are not aliases for the global Auditor role selection.
    auditor_command = bind_active_review_lens_command(
        auditor_command,
        lens,
        assignment_reasoning_effort,
        launch_runtime,
        runtime_model_catalog,
        context
            .requested_plan
            .role_models
            .get(&AgentRole::Auditor)
            .is_some_and(|selection| selection.reasoning_effort.is_some())
            || context
                .requested_plan
                .review_lenses
                .iter()
                .any(|requested| {
                    requested.id == lens.id && requested.backend.reasoning_effort().is_some()
                }),
    )?;
    auditor_command =
        bind_runtime_output_schema(auditor_command, launch_runtime, &auditor_schema_input)?;
    auditor_command = bind_runtime_read_only_schema_files(
        auditor_command,
        launch_runtime,
        &[&auditor_schema_input],
    );
    auditor_command =
        configure_review_lens_execution_boundary(auditor_command, repo, &worktree.path)?
            .with_agent_lifecycle(
                repo,
                AgentRole::Auditor.as_str(),
                options.run_id.as_str(),
                &auditor_id,
            )
            .with_agent_parent(&assignment.id);
    auditor_command = bind_supervisor_machine_global_staging_cleanup(auditor_command, options)?;
    auditor_command = apply_canonical_environment_requirements(
        auditor_command,
        &preflight.environment_requirements,
    );

    let primary_before_auditor = primary_worktree_snapshot(repo, *execution_runtime)?;
    if let Some(error) = primary_before_auditor.inspection_problem() {
        bail!(
            "refusing to launch parent review auditor without a complete primary integrity snapshot: {error}"
        );
    }
    let (auditor_incoming_scratch, auditor_capture_scratch) =
        with_supervisor_artifacts(artifacts, |writer, _| {
            create_named_invocation_scratches(writer, &auditor_incoming_name, &auditor_capture_name)
        })?;
    if auditor_incoming_scratch.path() != auditor_incoming_path
        || auditor_capture_scratch.path() != auditor_capture_path
    {
        with_supervisor_artifacts(artifacts, |writer, _| {
            discard_invocation_scratches(
                writer,
                &auditor_incoming_scratch,
                &auditor_capture_scratch,
            )
        })?;
        bail!("artifact scratch paths changed during parent auditor setup");
    }
    let auditor_incoming_root =
        match SecureOutputRoot::open_private(auditor_incoming_scratch.path()) {
            Ok(root) => root,
            Err(error) => {
                with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(
                        writer,
                        &auditor_incoming_scratch,
                        &auditor_capture_scratch,
                    )
                })?;
                return Err(error).context("failed to bind parent auditor incoming scratch root");
            }
        };
    let auditor_capture_root = match SecureOutputRoot::open_private(auditor_capture_scratch.path())
    {
        Ok(root) => root,
        Err(error) => {
            drop(auditor_incoming_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(
                    writer,
                    &auditor_incoming_scratch,
                    &auditor_capture_scratch,
                )
            })?;
            return Err(error).context("failed to bind parent auditor capture scratch root");
        }
    };
    if auditor_incoming_root.path() != auditor_incoming_scratch.path()
        || auditor_capture_root.path() != auditor_capture_scratch.path()
    {
        drop(auditor_incoming_root);
        drop(auditor_capture_root);
        with_supervisor_artifacts(artifacts, |writer, _| {
            discard_invocation_scratches(
                writer,
                &auditor_incoming_scratch,
                &auditor_capture_scratch,
            )
        })?;
        bail!("descriptor-held auditor scratch roots changed during setup");
    }
    #[cfg(test)]
    observe_budget_admission_for_test(
        options.run_id.as_str(),
        "before_review_admission",
        &assignment.id,
    );
    let auditor_budget_reservation = match reserve_dispatch_budget_cancellable(
        plan,
        budget_config,
        budget_ledger,
        (AgentRole::Auditor, launch_runtime),
        &auditor_command,
        &ExecutorSelection::Local,
        &context.cancellation,
    )? {
        DispatchBudgetAdmission::Admitted(reservation) => reservation,
        DispatchBudgetAdmission::Refused(refusal) => {
            drop(auditor_incoming_root);
            drop(auditor_capture_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(
                    writer,
                    &auditor_incoming_scratch,
                    &auditor_capture_scratch,
                )
            })?;
            record_budget_dispatch_refusal(
                outcome,
                assignment,
                (&auditor_id, AgentRole::Auditor),
                &refusal,
                Some((launch_runtime, &auditor_command, budget_ledger)),
                artifacts,
                journal_parent_id,
            )?;
            child_report.status = ReviewStatus::Failed;
            child_report.accepted = false;
            child_report.rejected = true;
            child_report.findings.push(Finding {
                severity: FindingSeverity::Error,
                message: "parent review auditor was not dispatched because typed run-budget admission denied it; inspect gate_denials and run_budget"
                    .to_string(),
                paths: assignment.assigned_paths.clone(),
            });
            let tracker = outcome
                .gate_tracker
                .as_mut()
                .context("gate correction tracker was not initialized")?;
            tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
            child_report.gate_denials = tracker.denials.clone();
            child_report.gate_correction_outcomes = tracker.outcomes.clone();
            let verdict = ReviewLensVerdict::for_lens(
                lens,
                expected_request.request_binding.clone(),
                ReviewLensVerdictStatus::ProceduralFailure,
                ReviewLensCoverage::default(),
                Vec::new(),
            )?;
            return Ok(ParentAuditorPreparation::GateComplete { verdict });
        }
    };
    let grant = admit_parent_auditor_process_intent(
        options.run_id.as_str(),
        auditor_id.as_str(),
        *auditor_attempt,
        Path::new("codex"),
        auditor_command.model.as_deref(),
        PARENT_AUDITOR_PROCESS_DUTY,
    )?;
    auditor_command = auditor_command
        .with_assignment_process_launch(AssignmentProcessLaunchKind::ParentAuditor, grant);
    auditor_command =
        pin_cam_authority_socket_for_nested_mars_launch(auditor_command, launch_runtime);
    Ok(ParentAuditorPreparation::Ready(PreparedParentAuditor {
        selection_guard,
        lens: lens.clone(),
        expected_request: expected_request.clone(),
        auditor_id,
        auditor_artifacts,
        auditor_command,
        primary_before_auditor,
        auditor_incoming_scratch,
        auditor_capture_scratch,
        auditor_incoming_root,
        auditor_capture_root,
        auditor_budget_reservation,
        launch_runtime,
        scope_workspace,
    }))
}

struct ParentAuditorCollection {
    containment_verified: bool,
    primary_integrity_failed: bool,
    sandbox_denied: bool,
    environment_blocked: bool,
    verdict: ReviewLensVerdict,
    auditor_report: AuditorReport,
    command_record: CommandRunRecord,
}

struct ParentAuditorDispatchFrame<'a> {
    journal_parent_id: &'a str,
    auditor_attempt: usize,
    review_cost_binding: &'a mut ParentWorkerAttemptReviewCostBinding,
}

// A grant authenticates the exact launch, including the final duration. Parent
// validation may shorten that duration after preparation; bind only afterward.
fn bind_final_dispatch_live_budget(
    command: &mut ExternalAgentCommand,
    reservation: &DispatchBudgetReservation<'_>,
) -> Result<()> {
    if (reservation.state == DispatchBudgetReservationState::Reserved(SupervisorRuntime::Codex)
        && command.uses_live_app_server_budget())
        || (reservation.state
            == DispatchBudgetReservationState::Reserved(SupervisorRuntime::GeminiCli)
            && command.uses_gemini_bridge())
    {
        let grant = reservation
            .ledger
            .live_token_grant(reservation.reservation.id)?;
        if grant.as_ref().is_some_and(|grant| grant.stopped()) {
            bail!("final dispatch live token grant was stopped or released");
        }
        command.bind_live_token_grant(grant);
    }
    if reservation.state == DispatchBudgetReservationState::Reserved(SupervisorRuntime::ClaudeCode)
        && command.uses_live_claude_managed_worker_budget()
    {
        let grant = reservation
            .ledger
            .live_token_grant(reservation.reservation.id)?;
        if grant.as_ref().is_some_and(|grant| grant.stopped()) {
            bail!("final dispatch live token grant was stopped or released");
        }
        command
            .bind_claude_managed_reservation(reservation.reservation.id.get(), grant)
            .map_err(anyhow::Error::msg)?;
    }
    command.live_budget_stop = reservation
        .ledger
        .live_cost_stop_handle(reservation.reservation.id);
    Ok(())
}

fn finalize_parent_auditor_budget(
    command: &mut ExternalAgentCommand,
    reservation: &DispatchBudgetReservation<'_>,
    authority: Option<&held_out::ParentValidationAuthority>,
    cancellation: &ProcessCancellation,
    auditor_id: &str,
) -> Result<()> {
    if let Some(authority) = authority {
        command.timeout = command
            .timeout
            .min(authority.admit(auditor_id, cancellation)?);
    }
    bind_final_dispatch_live_budget(command, reservation)
}

fn dispatch_and_collect_parent_auditor(
    context: &AssignmentExecutionContext<'_, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    child_report: &mut OrchestratorReviewReport,
    prepared: PreparedParentAuditor<'_>,
    frame: &mut ParentAuditorDispatchFrame<'_>,
) -> Result<ParentAuditorCollection> {
    let journal_parent_id = frame.journal_parent_id;
    let auditor_attempt = frame.auditor_attempt;
    let review_cost_binding = &mut frame.review_cost_binding;
    let AssignmentExecutionContext {
        repo,
        execution_runtime,
        artifacts,
        external_runner,
        options,
        ..
    } = context;
    let cancellation = preflight.managed_process_cancellation.cancellation();
    let assignment = &preflight.assignment;
    let PreparedParentAuditor {
        selection_guard: _selection_guard,
        lens,
        expected_request,
        auditor_id,
        auditor_artifacts,
        mut auditor_command,
        primary_before_auditor,
        auditor_incoming_scratch,
        auditor_capture_scratch,
        auditor_incoming_root,
        auditor_capture_root,
        mut auditor_budget_reservation,
        launch_runtime,
        scope_workspace: _scope_workspace,
    } = prepared;
    record_shared_orchestration_event(
        artifacts,
        &auditor_id,
        Some(&assignment.id),
        OrchestrationRole::Auditor,
        OrchestrationEventKind::Spawn,
        parent_auditor_spawn_payload(
            &auditor_id,
            assignment,
            auditor_attempt,
            &lens,
            &expected_request,
            &auditor_command,
            launch_runtime,
        )?,
    )?;
    record_shared_orchestration_event(
        artifacts,
        &auditor_id,
        Some(&assignment.id),
        OrchestrationRole::Auditor,
        OrchestrationEventKind::Status,
        lifecycle_event_payload("running", Some(auditor_attempt), None),
    )?;

    if let Err(error) = finalize_parent_auditor_budget(
        &mut auditor_command,
        &auditor_budget_reservation,
        context.assignment_metadata.parent_validation.as_ref(),
        cancellation,
        &auditor_id,
    ) {
        drop(auditor_incoming_root);
        drop(auditor_capture_root);
        with_supervisor_artifacts(artifacts, |writer, _| {
            discard_invocation_scratches(
                writer,
                &auditor_incoming_scratch,
                &auditor_capture_scratch,
            )
        })?;
        return Err(error);
    }
    if let Err(error) = super::runtime_executables::validate_launch(&auditor_command) {
        drop(auditor_incoming_root);
        drop(auditor_capture_root);
        with_supervisor_artifacts(artifacts, |writer, _| {
            discard_invocation_scratches(
                writer,
                &auditor_incoming_scratch,
                &auditor_capture_scratch,
            )
        })?;
        return Err(error);
    }
    let auditor_run_result = match launch_runtime {
        SupervisorRuntime::Codex => {
            // All fallible pre-dispatch preparation is complete. Mark
            // invocation only at the external-runner call boundary.
            if let Err(error) = auditor_budget_reservation.mark_invoked_for_runtime(launch_runtime)
            {
                drop(auditor_incoming_root);
                drop(auditor_capture_root);
                with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(
                        writer,
                        &auditor_incoming_scratch,
                        &auditor_capture_scratch,
                    )
                })?;
                return Err(error);
            }
            record_dispatch_checkpoint(artifacts, true, false, &auditor_id, auditor_attempt)?;
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                external_runner(&auditor_command, cancellation, None)
            })) {
                Ok(run) => Ok(run),
                Err(payload) => {
                    drop(auditor_incoming_root);
                    drop(auditor_capture_root);
                    with_supervisor_artifacts(artifacts, |writer, _| {
                        discard_invocation_scratches(
                            writer,
                            &auditor_incoming_scratch,
                            &auditor_capture_scratch,
                        )
                    })?;
                    std::panic::resume_unwind(payload);
                }
            }
        }
        SupervisorRuntime::Grok
        | SupervisorRuntime::Cursor
        | SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::GeminiCli => {
            if let Err(error) = auditor_budget_reservation.mark_invoked_for_runtime(launch_runtime)
            {
                drop(auditor_incoming_root);
                drop(auditor_capture_root);
                with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(
                        writer,
                        &auditor_incoming_scratch,
                        &auditor_capture_scratch,
                    )
                })?;
                return Err(error);
            }
            record_dispatch_checkpoint(artifacts, true, false, &auditor_id, auditor_attempt)?;
            Ok(external_runner(&auditor_command, cancellation, None))
        }
        SupervisorRuntime::DeepSeek => {
            bail!("DeepSeek headless is admitted only as a read-only Researcher");
        }
        SupervisorRuntime::Vibe => {
            bail!("Vibe is admitted only for execution-phase terminal Workers, not auditors");
        }
        SupervisorRuntime::Fake => {
            if let Err(error) = auditor_budget_reservation.mark_invoked_for_runtime(launch_runtime)
            {
                drop(auditor_incoming_root);
                drop(auditor_capture_root);
                with_supervisor_artifacts(artifacts, |writer, _| {
                    discard_invocation_scratches(
                        writer,
                        &auditor_incoming_scratch,
                        &auditor_capture_scratch,
                    )
                })?;
                return Err(error);
            }
            record_dispatch_checkpoint(artifacts, true, false, &auditor_id, auditor_attempt)?;
            deterministic_fake_auditor_run(&auditor_command, &auditor_id, assignment, child_report)
        }
    };
    record_dispatch_checkpoint(artifacts, true, true, &auditor_id, auditor_attempt)?;
    let auditor_run = match auditor_run_result {
        Ok(run) => run,
        Err(error) => {
            auditor_budget_reservation.settle_not_started()?;
            drop(auditor_incoming_root);
            drop(auditor_capture_root);
            with_supervisor_artifacts(artifacts, |writer, _| {
                discard_invocation_scratches(
                    writer,
                    &auditor_incoming_scratch,
                    &auditor_capture_scratch,
                )
            })?;
            return Err(error).context("failed to produce deterministic parent auditor output");
        }
    };
    let auditor_environment_blocked = auditor_run.environment_blocked();
    record_returned_weekly_exhaustion(
        outcome,
        auditor_budget_reservation.ledger,
        launch_runtime,
        AgentRole::Auditor,
        &auditor_run,
    );
    outcome
        .gate_denials
        .extend(auditor_run.gate_denials().iter().cloned());
    let usage_settlement =
        auditor_budget_reservation.settle_bound_runtime(&auditor_run, &auditor_command);
    // Retain actual review dispatch even when settlement or its projection fails.
    let pricing_charge = review_cost_binding.observe_settled_parent_auditor(
        auditor_budget_reservation.ledger,
        auditor_budget_reservation.reservation.id,
        native_outcome_cost_microunits(&auditor_run),
    );
    let usage_settlement = usage_settlement?;
    pricing_charge?;
    match usage_settlement.role_sample(AgentRole::Auditor, Some(lens.id.clone())) {
        Some(sample) => {
            let usage = sample.usage;
            outcome.usage_samples.push(sample);
            record_and_persist_live_invocation(
                artifacts,
                LiveInvocationObservation {
                    run_id: options.run_id.as_str(),
                    assignment_id: &assignment.id,
                    attempt: auditor_attempt,
                    role: AgentRole::Auditor,
                    runtime: launch_runtime,
                    model: auditor_command.model.as_deref(),
                    effort: auditor_command.reasoning_effort.as_deref(),
                    worktree_id: &assignment.id,
                    usage: Some(&usage),
                    duration_ms: Some(auditor_run.duration_ms),
                    started_at_unix_millis: live_invocation_started_millis(auditor_run.duration_ms),
                },
            )?;
        }
        None if usage_settlement.is_degraded() => outcome.usage_incomplete = true,
        None => {}
    }
    drop(auditor_incoming_root);
    drop(auditor_capture_root);
    let auditor_thread_id = codex_thread_id_from_stdout(auditor_run.stdout_bytes());
    record_shared_orchestration_event(
        artifacts,
        &auditor_id,
        Some(&assignment.id),
        OrchestrationRole::Auditor,
        OrchestrationEventKind::Status,
        lifecycle_event_payload(
            if external_process_completed(&auditor_run, launch_runtime) {
                "completed"
            } else {
                "failed"
            },
            Some(auditor_attempt),
            auditor_thread_id.as_deref(),
        ),
    )?;
    let auditor_containment_verified = external_containment_verified(&auditor_run, launch_runtime);
    if !auditor_containment_verified {
        outcome.external_containment_failed = true;
        outcome.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!(
                "external parent auditor process containment was not verified empty for '{}'; evidence: {:?}; report: {}",
                auditor_id,
                (auditor_run.process_tree, auditor_run.side_effects),
                auditor_artifacts.raw_report_relative.display()
            ),
            paths: vec![auditor_artifacts.raw_report_relative.clone()],
        });
        let tracker = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?;
        tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
        let denial_ordinal = tracker.denials.len().saturating_add(1);
        let denial = GateDenial::new(
            gate_correlation_id(&assignment.id, denial_ordinal),
            GateDenialReason::ContainmentFailure,
            VerifiedGateContext::new(
                &assignment.id,
                GateCheckSource::Containment,
                &assignment.assigned_paths,
            )?,
        )
        .context("failed to construct auditor-containment gate denial")?;
        tracker.escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
    }
    let auditor_sandbox_denials = auditor_run.sandbox_denials().to_vec();
    let auditor_sandbox_denied =
        !auditor_environment_blocked && !auditor_sandbox_denials.is_empty();
    if auditor_sandbox_denied {
        let tracker = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?;
        tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
        for evidence in auditor_sandbox_denials {
            let denial_ordinal = tracker.denials.len().saturating_add(1);
            let denial = GateDenial::from_sandbox_denial(
                gate_correlation_id(&assignment.id, denial_ordinal),
                &assignment.id,
                evidence,
            )
            .context("failed to construct auditor sandbox gate denial")?;
            tracker.escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
        }
    }
    let auditor_command_record =
        command_record_from_external_for_runtime(&auditor_run, &auditor_command, launch_runtime);
    outcome.command_records.push(auditor_command_record.clone());
    child_report
        .commands_run
        .push(auditor_command_record.clone());
    let raw_auditor_validated = read_auditor_report(
        auditor_run.output_last_message(),
        &auditor_artifacts.raw_report_relative,
    )
    .is_ok();
    with_supervisor_artifacts(artifacts, |writer, _| {
        import_external_attempt_evidence(
            writer,
            ExternalAttemptEvidenceContext {
                incoming_scratch: &auditor_incoming_scratch,
                capture_scratch: &auditor_capture_scratch,
                artifacts: &auditor_artifacts,
                external_run: &auditor_run,
                external_command: &auditor_command,
                raw_report_validated: raw_auditor_validated,
                runtime: launch_runtime,
            },
        )
    })?;
    let primary_after_auditor = primary_worktree_snapshot(repo, *execution_runtime)?;
    let primary_auditor_changes =
        primary_integrity_changes(&primary_before_auditor, &primary_after_auditor);
    let mut auditor_report = collect_parent_auditor_report(
        &auditor_id,
        &auditor_artifacts.raw_report_relative,
        &auditor_run,
        &auditor_command,
        launch_runtime,
    );
    let auditor_primary_integrity_failed = !primary_auditor_changes.is_empty();
    if auditor_primary_integrity_failed {
        mark_auditor_primary_integrity_violation(
            assignment,
            &primary_auditor_changes,
            &mut auditor_report,
        );
        let tracker = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?;
        tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
        let denial_ordinal = tracker.denials.len().saturating_add(1);
        let denial = GateDenial::new(
            gate_correlation_id(&assignment.id, denial_ordinal),
            GateDenialReason::PrimaryIntegrityFailure,
            VerifiedGateContext::new(
                &assignment.id,
                GateCheckSource::PrimaryIntegrity,
                &primary_auditor_changes.paths,
            )?,
        )
        .context("failed to construct auditor primary-integrity gate denial")?;
        tracker.escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
    }
    let verdict = record_parent_auditor_verdict(
        &lens,
        &expected_request,
        &auditor_id,
        &auditor_report,
        &auditor_command_record,
        !external_process_completed(&auditor_run, launch_runtime)
            || !auditor_containment_verified
            || auditor_primary_integrity_failed
            || auditor_sandbox_denied
            || auditor_environment_blocked,
        child_report,
    )?;
    Ok(ParentAuditorCollection {
        containment_verified: auditor_containment_verified,
        primary_integrity_failed: auditor_primary_integrity_failed,
        sandbox_denied: auditor_sandbox_denied,
        environment_blocked: auditor_environment_blocked,
        verdict,
        auditor_report,
        command_record: auditor_command_record,
    })
}

pub(super) fn record_parent_auditor_verdict(
    lens: &ReviewLensConfig,
    request: &ReviewLensRequest,
    auditor_id: &str,
    auditor_report: &AuditorReport,
    command_record: &CommandRunRecord,
    procedural_failure: bool,
    child_report: &mut OrchestratorReviewReport,
) -> Result<ReviewLensVerdict> {
    let verdict = review_lens_verdict_from_auditor(
        lens,
        request,
        auditor_id,
        auditor_report,
        command_record,
        child_report.licensed_breakage_review.as_ref(),
        procedural_failure,
    )?;
    record_review_lens_structural_findings(lens, auditor_id, auditor_report, child_report);
    child_report.audit_reports.push(auditor_report.clone());
    enforce_orchestrator_environment_failure_outcome(child_report);
    Ok(verdict)
}

#[allow(clippy::large_enum_variant)]
enum ParentAuditorGateDisposition {
    Retry {
        failure_class: FailureClass,
    },
    Complete {
        report: OrchestratorReviewReport,
        candidate: Option<SupervisorCandidateInspection>,
        containment_verified: bool,
    },
}

pub(super) fn inspect_assignment_candidate(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
) -> Result<SupervisorCandidateInspection> {
    if let Some(baseline) = preflight.primary_scope_baseline.as_ref() {
        return inspect_primary_scope_candidate(
            context.repo,
            &preflight.assignment,
            baseline,
            context.execution_runtime,
        );
    }
    let lease = preflight
        .worktree_write_lease
        .as_ref()
        .context("managed child candidate inspection has no write lease")?;
    // Fake + NonpublishableSimulation never launches a child and must not depend
    // on isolated git / delegated systemd. Production Verified collect stays on
    // the writable fail-closed snapshot path.
    if context.options.runtime == SupervisorRuntime::Fake
        && context.execution_runtime == SupervisorExecutionRuntime::NonpublishableSimulation
    {
        return inspect_fake_simulation_candidate(context.repo, &preflight.assignment, lease);
    }
    inspect_supervisor_candidate(
        context.repo,
        &preflight.assignment,
        lease,
        context.worktree_creation.expected_source_head(),
    )
}

fn parent_auditor_repair_eligible(
    parent_auditor_failed: bool,
    assignment_containment_verified: bool,
    auditor_primary_integrity_failed: bool,
    auditor_sandbox_denied: bool,
    auditor_environment_blocked: bool,
) -> bool {
    parent_auditor_failed
        && assignment_containment_verified
        && !auditor_primary_integrity_failed
        && !auditor_sandbox_denied
        && !auditor_environment_blocked
}

#[allow(clippy::too_many_arguments)]
fn persist_parent_terminal_assignment_outcome(
    context: &AssignmentExecutionContext<'_, '_>,
    attempt: &mut AttemptOutcomeEvidence,
    report: &OrchestratorReviewReport,
    parent_auditor_reports: &[AuditorReport],
    parent_auditor_commands: &[CommandRunRecord],
    child_gate_terminal: bool,
    auditor_environment_blocked: bool,
    auditor_sandbox_denied: bool,
    auditor_primary_integrity_failed: bool,
) -> Result<()> {
    if report.accepted && !report.rejected {
        *attempt = record_parent_terminal_assignment_result(
            context.artifacts,
            attempt,
            crate::selection::OutcomeResult::Accepted,
            None,
        )?;
        return Ok(());
    }
    if report.rejected && !report.accepted {
        let failure_class = if parent_terminal_reject_is_attributable(
            report,
            child_gate_terminal,
            auditor_environment_blocked,
            auditor_sandbox_denied,
            auditor_primary_integrity_failed,
        ) {
            parent_terminal_rejection_class(
                report,
                context.assignment.phase,
                parent_auditor_reports,
                parent_auditor_commands,
            )
        } else if parent_terminal_reject_is_evidence_only(
            report,
            child_gate_terminal,
            auditor_environment_blocked,
            auditor_sandbox_denied,
            auditor_primary_integrity_failed,
        ) {
            // Persist the parent decision so history cannot infer an unclassified rejection.
            FailureClass::Unknown
        } else {
            return Ok(());
        };
        *attempt = record_parent_terminal_assignment_result(
            context.artifacts,
            attempt,
            crate::selection::OutcomeResult::Rejected,
            Some(failure_class),
        )?;
    }
    Ok(())
}

fn parent_terminal_reject_is_attributable(
    report: &OrchestratorReviewReport,
    child_gate_terminal: bool,
    auditor_environment_blocked: bool,
    auditor_sandbox_denied: bool,
    auditor_primary_integrity_failed: bool,
) -> bool {
    parent_terminal_reject_passes_gates(
        report,
        child_gate_terminal,
        auditor_environment_blocked,
        auditor_sandbox_denied,
        auditor_primary_integrity_failed,
    ) && !parent_terminal_gate_is_evidence_quality(report)
}

fn parent_terminal_reject_is_evidence_only(
    report: &OrchestratorReviewReport,
    child_gate_terminal: bool,
    auditor_environment_blocked: bool,
    auditor_sandbox_denied: bool,
    auditor_primary_integrity_failed: bool,
) -> bool {
    !child_gate_terminal
        && parent_terminal_gate_is_evidence_quality(report)
        && parent_terminal_reject_passes_gates(
            report,
            child_gate_terminal,
            auditor_environment_blocked,
            auditor_sandbox_denied,
            auditor_primary_integrity_failed,
        )
}

fn parent_terminal_reject_passes_gates(
    report: &OrchestratorReviewReport,
    child_gate_terminal: bool,
    auditor_environment_blocked: bool,
    auditor_sandbox_denied: bool,
    auditor_primary_integrity_failed: bool,
) -> bool {
    !auditor_environment_blocked
        && !auditor_sandbox_denied
        && !auditor_primary_integrity_failed
        && report.environment_failures.is_empty()
        && !report
            .gate_denials
            .iter()
            .any(gate_denial_is_operational_failure)
        && (!child_gate_terminal
            || report
                .gate_denials
                .iter()
                .any(gate_denial_is_model_quality_failure))
}

fn parent_terminal_gate_is_evidence_quality(report: &OrchestratorReviewReport) -> bool {
    // The tracker appends denials in observation order and keeps superseded
    // cycles in the report even after escalating them to start a new cycle.
    report.gate_denials.last().is_some_and(|denial| {
        matches!(
            denial.reason,
            GateDenialReason::AuditorRepair {
                rejection: AuditorRejectionKind::EvidenceQuality,
            }
        ) && !report
            .gate_correction_outcomes
            .iter()
            .rfind(|outcome| {
                outcome.denial_id == denial.denial_id.as_str()
                    && outcome.correction_correlation_id
                        == denial.correction_correlation_id.as_str()
            })
            .is_some_and(|outcome| {
                outcome.terminal_class == GateCorrectionTerminalClass::SelfCorrected
            })
    })
}

fn command_has_timeout_or_grok_tail(command: &CommandRunRecord) -> bool {
    command.timed_out
        || command
            .error
            .as_deref()
            .is_some_and(|error| error.contains("Grok native inference failure tail ("))
}

fn parent_terminal_rejection_class(
    report: &OrchestratorReviewReport,
    phase: AssignmentPhase,
    parent_auditor_reports: &[AuditorReport],
    parent_auditor_commands: &[CommandRunRecord],
) -> FailureClass {
    if report
        .worker_reports
        .iter()
        .flat_map(|worker| &worker.commands_run)
        .any(command_has_timeout_or_grok_tail)
    {
        return FailureClass::Unknown;
    }

    let mut failed_commands = report
        .commands_run
        .iter()
        .filter(|command| command_has_timeout_or_grok_tail(command))
        .peekable();
    let has_failed_commands = failed_commands.peek().is_some();
    if has_failed_commands {
        // Consume each host-observed match once so an identical child record still counts.
        let mut unmatched_auditor_commands = parent_auditor_commands.iter().collect::<Vec<_>>();
        for command in failed_commands {
            let Some(index) = unmatched_auditor_commands
                .iter()
                .position(|auditor| *auditor == command)
            else {
                return FailureClass::Unknown;
            };
            unmatched_auditor_commands.swap_remove(index);
        }
    }

    let aggregate = report.review_lens_aggregate.as_ref();
    let mut planning_rejections = aggregate
        .filter(|_| phase == AssignmentPhase::Planning)
        .into_iter()
        .flat_map(|aggregate| aggregate.lens_verdicts.iter().enumerate())
        .filter(|(_, verdict)| {
            verdict.reported
                && verdict.validation_errors.is_empty()
                && verdict.effective_verdict == ReviewLensVerdictStatus::Reject
        })
        .peekable();
    let has_valid_planning_report_rejection = planning_rejections
        .clone()
        .any(|(_, verdict)| review_lens_has_valid_report_judgment(verdict));
    if planning_rejections.peek().is_some()
        && planning_rejections.all(|(index, _)| {
            let mut auditors = parent_auditor_reports
                .iter()
                .filter(|auditor| parent_auditor_lens_index(&report.id, &auditor.id) == Some(index))
                .peekable();
            auditors.peek().is_some()
                && auditors.all(|auditor| {
                    auditor.rejection_kind == Some(AuditorRejectionKind::EvidenceQuality)
                })
        })
    {
        return FailureClass::Unknown;
    }
    if parent_terminal_gate_is_evidence_quality(report)
        || report
            .gate_denials
            .iter()
            .any(gate_denial_is_operational_failure)
        || aggregate.is_some_and(|aggregate| {
            (aggregate.decision == ReviewAggregationDecision::ProceduralFailure
                && !has_valid_planning_report_rejection)
                || (phase == AssignmentPhase::Planning
                    && aggregate.decision == ReviewAggregationDecision::Accept
                    && !aggregate
                        .lens_verdicts
                        .iter()
                        .any(review_lens_has_valid_report_judgment))
        })
    {
        return FailureClass::Unknown;
    }

    if !has_failed_commands {
        return FailureClass::ModelQuality;
    }

    let valid_rejection = if phase == AssignmentPhase::Planning {
        has_valid_planning_report_rejection
    } else {
        aggregate.is_some_and(|aggregate| {
            aggregate.decision == ReviewAggregationDecision::Reject
                && aggregate.lens_verdicts.iter().any(|verdict| {
                    verdict.reported
                        && verdict.validation_errors.is_empty()
                        && verdict.effective_verdict == ReviewLensVerdictStatus::Reject
                })
        })
    };
    if valid_rejection {
        FailureClass::ModelQuality
    } else {
        FailureClass::Unknown
    }
}

fn gate_denial_is_operational_failure(denial: &GateDenial) -> bool {
    match &denial.reason {
        GateDenialReason::ContainmentFailure
        | GateDenialReason::PrimaryIntegrityFailure
        | GateDenialReason::Sandbox { .. }
        | GateDenialReason::ExternalSideEffect { .. }
        | GateDenialReason::BudgetAdmission { .. }
        | GateDenialReason::ClaimConflict
        | GateDenialReason::ApprovalReview { .. }
        | GateDenialReason::ResumeCheckpoint { .. }
        | GateDenialReason::DestructiveTarget { .. } => true,
        GateDenialReason::AuditorRepair { .. }
        | GateDenialReason::ValidationRepair { .. }
        | GateDenialReason::MergeRemediation { .. } => false,
    }
}

fn gate_denial_is_model_quality_failure(denial: &GateDenial) -> bool {
    matches!(
        denial.reason,
        GateDenialReason::AuditorRepair {
            rejection: AuditorRejectionKind::ImplementationDefect,
        } | GateDenialReason::ValidationRepair { .. }
    )
}

fn evidence_quality_correction_allowed(
    rejection_kind: Option<AuditorRejectionKind>,
    procedural_failure: bool,
    evidence_only_reaudit_run: bool,
    corrections_used: u8,
    correction_budget: u8,
) -> bool {
    rejection_kind == Some(AuditorRejectionKind::EvidenceQuality)
        && !procedural_failure
        && !evidence_only_reaudit_run
        && corrections_used < correction_budget
}

fn parent_auditor_rejection_kind(
    assignment: &OrchestratorAssignment,
    child_report: &OrchestratorReviewReport,
    parent_auditor_reports: &[AuditorReport],
) -> Option<AuditorRejectionKind> {
    let rejecting = parent_auditor_gate_reports(child_report, parent_auditor_reports)
        .iter()
        .filter(|report| {
            report.rejection_kind.is_some()
                && parent_auditor_report_rejected(assignment, child_report, report)
        })
        .collect::<Vec<_>>();
    if !rejecting.is_empty()
        && rejecting
            .iter()
            .all(|report| report.rejection_kind == Some(AuditorRejectionKind::EvidenceQuality))
    {
        Some(AuditorRejectionKind::EvidenceQuality)
    } else if !rejecting.is_empty() {
        Some(AuditorRejectionKind::ImplementationDefect)
    } else {
        None
    }
}

fn parent_auditor_gate_reports<'a>(
    child_report: &'a OrchestratorReviewReport,
    parent_auditor_reports: &'a [AuditorReport],
) -> &'a [AuditorReport] {
    if child_report.review_lens_aggregate.is_some() {
        // Child-supplied audit reports can reuse the IDs of parent review lenses.
        parent_auditor_reports
    } else {
        &child_report.audit_reports
    }
}

fn parent_auditor_report_rejected(
    assignment: &OrchestratorAssignment,
    child_report: &OrchestratorReviewReport,
    report: &AuditorReport,
) -> bool {
    // The parent-computed verdict owns admission, including rejecting
    // reports whose status/flags alone would look inconsistent.
    if let Some(aggregate) = child_report.review_lens_aggregate.as_ref() {
        parent_auditor_lens_index(&assignment.id, &report.id)
            .and_then(|index| aggregate.lens_verdicts.get(index))
            .is_some_and(|verdict| verdict.effective_verdict == ReviewLensVerdictStatus::Reject)
    } else {
        // Legacy single-auditor reports have no stacked verdict.
        is_parent_auditor_id(assignment, &report.id)
            && !report.accepted
            && (report.rejected || report.status == ReviewStatus::Rejected)
            && matches!(report.status, ReviewStatus::Rejected | ReviewStatus::Failed)
    }
}

fn parent_auditor_lens_index(assignment_id: &str, auditor_id: &str) -> Option<usize> {
    auditor_id
        .strip_prefix(&format!("{assignment_id}-review-auditor-lens-"))
        .filter(|index| index.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|index| index.parse().ok())
}

struct ParentAuditorGateFailure {
    rejection_kind: Option<AuditorRejectionKind>,
    reason: GateDenialReason,
    source: GateCheckSource,
}

fn parent_auditor_gate_failure(
    assignment: &OrchestratorAssignment,
    child_report: &OrchestratorReviewReport,
    parent_auditor_reports: &[AuditorReport],
    parent_review_pending: bool,
    child_gate_terminal: bool,
    ledger: &RunBudgetLedger,
) -> Result<Option<ParentAuditorGateFailure>> {
    if child_gate_terminal {
        return Ok(None);
    }
    let parent_auditor_failed = child_report
        .review_lens_aggregate
        .as_ref()
        .map(|aggregate| {
            aggregate.decision != ReviewAggregationDecision::Accept
                || !planning_assignment_has_report_accepting_lens(assignment, aggregate)
        })
        .unwrap_or_else(|| {
            let mut parent_reports = child_report
                .audit_reports
                .iter()
                .filter(|report| is_parent_auditor_id(assignment, &report.id))
                .peekable();
            (parent_review_pending
                && parent_reports.peek().is_none()
                && parent_auditor_required(assignment, child_report))
                || parent_reports.any(report_failed)
        });
    if !parent_auditor_failed {
        return Ok(None);
    }

    let rejection_kind =
        parent_auditor_rejection_kind(assignment, child_report, parent_auditor_reports);
    if rejection_kind.is_none() {
        let budget = ledger.report()?;
        if !budget.new_dispatch_allowed {
            let denial = if budget
                .reasons
                .contains(&BudgetReason::HardTokenCeilingReached)
            {
                BudgetAdmissionDenial::HardTokenCeiling
            } else if budget
                .reasons
                .contains(&BudgetReason::HardCostCeilingReached)
            {
                BudgetAdmissionDenial::HardCostCeiling
            } else {
                BudgetAdmissionDenial::NewDispatchStopped
            };
            return Ok(Some(ParentAuditorGateFailure {
                rejection_kind,
                reason: GateDenialReason::BudgetAdmission { denial },
                source: GateCheckSource::BudgetAdmission,
            }));
        }
    }
    Ok(Some(ParentAuditorGateFailure {
        rejection_kind,
        reason: GateDenialReason::AuditorRepair {
            rejection: rejection_kind.unwrap_or(AuditorRejectionKind::EvidenceQuality),
        },
        source: GateCheckSource::Auditor,
    }))
}

#[allow(clippy::too_many_arguments)]
fn decide_parent_auditor_gate(
    context: &AssignmentExecutionContext<'_, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    final_report_path: &Path,
    child_containment_verified: bool,
    child_gate_terminal: bool,
    weekly_retry_blocked: bool,
    assignment_containment_verified: bool,
    auditor_primary_integrity_failed: bool,
    auditor_sandbox_denied: bool,
    auditor_environment_blocked: bool,
    pre_auditor_candidate: Option<SupervisorCandidateInspection>,
    mut child_report: OrchestratorReviewReport,
    parent_auditor_reports: &[AuditorReport],
    parent_auditor_commands: &[CommandRunRecord],
    retry_feedback: &mut Option<ChildAttemptCorrection>,
) -> Result<ParentAuditorGateDisposition> {
    let AssignmentExecutionContext { artifacts, .. } = context;
    let assignment = &preflight.assignment;
    // A child gate may have stopped before parent review was eligible. Its
    // absent auditor is not another review failure and must keep that denial.
    // Retained candidate evidence does not reopen a terminal validation or
    // integrity gate. Evidence custody and review eligibility are independent.
    let parent_review_pending =
        !child_gate_terminal && (!report_failed(&child_report) || pre_auditor_candidate.is_some());
    if !child_gate_terminal
        && child_containment_verified
        && child_report.environment_failures.is_empty()
        && !auditor_environment_blocked
        && child_report.review_lens_aggregate.is_none()
    {
        validate_auditor_reports(assignment, final_report_path, &mut child_report);
    }
    // A skipped terminal review is not a failure of the Auditor, but it is
    // also not acceptance of the child or authority for follow-up work.
    let failure = parent_auditor_gate_failure(
        assignment,
        &child_report,
        parent_auditor_reports,
        parent_review_pending,
        child_gate_terminal,
        context.budget_ledger,
    )?;
    let parent_auditor_failed = failure.is_some();
    // Missing review evidence can only request a bounded re-audit of the
    // preserved candidate. It cannot authorize changing the child's files.
    let evidence_only_rejection = failure.as_ref().is_some_and(|failure| {
        matches!(
            failure.reason,
            GateDenialReason::AuditorRepair {
                rejection: AuditorRejectionKind::EvidenceQuality,
            }
        )
    });
    if let Some(failure) = failure.filter(|_| {
        parent_auditor_repair_eligible(
            parent_auditor_failed,
            assignment_containment_verified,
            auditor_primary_integrity_failed,
            auditor_sandbox_denied,
            auditor_environment_blocked,
        ) && child_report.gate_denials.is_empty()
    }) {
        let tracker = outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?;
        let procedural_failure = failure.rejection_kind.is_none();
        let evidence_correction = evidence_quality_correction_allowed(
            failure.rejection_kind,
            procedural_failure,
            context.evidence_only_reaudit.is_some(),
            tracker.used,
            tracker.budget,
        );
        let paths = if procedural_failure {
            &[][..]
        } else {
            &assignment.assigned_paths
        };
        let denial = GateDenial::new(
            tracker.correlation_id_for_observation(&assignment.id),
            failure.reason,
            VerifiedGateContext::new(&assignment.id, failure.source, paths)?,
        )
        .context("failed to construct parent-auditor gate denial")?;
        if (evidence_only_rejection && !evidence_correction)
            || procedural_failure
            || weekly_retry_blocked
        {
            tracker.escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
        } else {
            let authorized_denial = tracker.authorize(
                denial,
                artifacts,
                &assignment.id,
                journal_parent_id,
                &mut outcome.health_signals,
            )?;
            if let Some(authorized_denial) = authorized_denial {
                let findings = parent_auditor_gate_reports(&child_report, parent_auditor_reports)
                    .iter()
                    .filter(|report| {
                        parent_auditor_report_rejected(assignment, &child_report, report)
                    })
                    .flat_map(|report| report.findings.iter().cloned())
                    .collect();
                *retry_feedback = Some(ChildAttemptCorrection::Gate(authorized_denial, findings));
                let failure_class = if evidence_only_rejection || procedural_failure {
                    FailureClass::Unknown
                } else {
                    parent_terminal_rejection_class(
                        &child_report,
                        assignment.phase,
                        parent_auditor_reports,
                        parent_auditor_commands,
                    )
                };
                return Ok(ParentAuditorGateDisposition::Retry { failure_class });
            }
        }
    } else if !child_gate_terminal
        && !parent_auditor_failed
        && !report_failed(&child_report)
        && matches!(
            outcome
                .gate_tracker
                .as_ref()
                .and_then(GateCorrectionTracker::active_reason),
            Some(GateDenialReason::AuditorRepair { .. })
        )
    {
        outcome
            .gate_tracker
            .as_mut()
            .context("gate correction tracker was not initialized")?
            .self_corrected(artifacts, &assignment.id, journal_parent_id)?;
    }
    let mut traceability_candidate = None;
    if pre_auditor_candidate.is_some() || !report_failed(&child_report) || evidence_only_rejection {
        let post_auditor_candidate = inspect_assignment_candidate(context, preflight);
        match (pre_auditor_candidate.as_ref(), post_auditor_candidate) {
            (Some(before), Ok(after)) if before == &after => {
                traceability_candidate = Some(after);
            }
            (Some(before), Ok(after)) => {
                let error = anyhow!(
                    "candidate content, paths, or base changed across parent auditor review: before={before:?}, after={after:?}"
                );
                reject_supervisor_candidate_binding(&mut child_report, final_report_path, &error);
            }
            (Some(_), Err(error)) => {
                let error =
                    anyhow!("failed to recapture candidate after parent auditor review: {error:#}");
                reject_supervisor_candidate_binding(&mut child_report, final_report_path, &error);
            }
            (None, _) => {
                let error =
                    anyhow!("accepted report has no pre-auditor supervisor candidate binding");
                reject_supervisor_candidate_binding(&mut child_report, final_report_path, &error);
            }
        }
    }
    if !report_failed(&child_report) || evidence_only_rejection {
        if let Some(candidate) = traceability_candidate.as_ref() {
            if candidate.changed_paths != child_report.files_changed {
                let error = anyhow!(
                    "supervisor-observed candidate paths differ from the accepted child report"
                );
                reject_supervisor_candidate_binding(&mut child_report, final_report_path, &error);
                traceability_candidate = None;
            }
        }
    }
    if !child_gate_terminal
        && !parent_auditor_failed
        && !report_failed(&child_report)
        && child_report
            .licensed_breakage_review
            .as_ref()
            .is_some_and(|review| !review.failures.is_empty())
    {
        let candidate = traceability_candidate.as_ref().context(
            "accepted licensed breakage has no supervisor-inspected breaking-change identity",
        )?;
        let tasks = generated_licensed_follow_up_tasks(
            context.requested_plan,
            context.consultant,
            context.budget_config,
            assignment,
            &child_report,
            &candidate.binding,
        )?;
        let review = child_report
            .licensed_breakage_review
            .as_ref()
            .context("licensed breakage review packet disappeared before task journaling")?;
        record_licensed_breakage_follow_up_tasks(artifacts, &assignment.id, review, &tasks)?;
        child_report.generated_follow_up_tasks = tasks;
    }
    if report_failed(&child_report) && !evidence_only_rejection && !weekly_retry_blocked {
        traceability_candidate = None;
    }
    let tracker = outcome
        .gate_tracker
        .as_mut()
        .context("gate correction tracker was not initialized")?;
    tracker.escalate_active(artifacts, &assignment.id, journal_parent_id)?;
    child_report.gate_denials = tracker.denials.clone();
    child_report.gate_correction_outcomes = tracker.outcomes.clone();
    Ok(ParentAuditorGateDisposition::Complete {
        report: child_report,
        candidate: traceability_candidate,
        containment_verified: assignment_containment_verified,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FinalReportFailureFlags {
    assignment_failed: bool,
    auditor_failed: bool,
    worker_failed: bool,
}

fn final_report_failure_flags(
    assignment_succeeded: bool,
    auditor_failed: bool,
    worker_failed: bool,
) -> FinalReportFailureFlags {
    FinalReportFailureFlags {
        assignment_failed: !assignment_succeeded,
        auditor_failed,
        worker_failed,
    }
}

fn aggregate_active_parent_review_lenses(
    active_plan: &SupervisorPlan,
    expected_requests: &[ReviewLensRequest],
    required_coverage: ReviewCoverageRequirement,
    verdicts: Vec<ReviewLensVerdict>,
) -> Result<ReviewLensAggregate> {
    aggregate_review_lenses_against_requests(
        &active_plan.review_lenses,
        expected_requests,
        active_plan.review_aggregation_policy,
        required_coverage,
        verdicts,
    )
}

pub(super) enum ParentReviewLensDispatch {
    Completed(ReviewLensVerdict),
    ShortCircuited(ReviewLensVerdict),
    AssignmentComplete,
}

fn procedural_review_lens_failure(
    lens: &ReviewLensConfig,
    request: &ReviewLensRequest,
) -> Result<ReviewLensVerdict> {
    ReviewLensVerdict::for_lens(
        lens,
        request.request_binding.clone(),
        ReviewLensVerdictStatus::ProceduralFailure,
        ReviewLensCoverage::default(),
        Vec::new(),
    )
}

pub(super) fn dispatch_parent_review_lenses(
    plan: &SupervisorPlan,
    sources: crate::review::BoundedReviewLensRequestSources<'_>,
    required_coverage: ReviewCoverageRequirement,
    mut dispatch: impl FnMut(
        usize,
        &ReviewLensConfig,
        &ReviewLensRequest,
        &ReviewCoverageRequirement,
    ) -> Result<ParentReviewLensDispatch>,
) -> Result<Option<ReviewLensAggregate>> {
    let mut expected_requests = Vec::with_capacity(plan.review_lenses.len());
    let mut verdicts = Vec::with_capacity(plan.review_lenses.len());
    let mut short_circuited = false;
    for (index, lens) in plan.review_lenses.iter().enumerate() {
        let request = crate::review::build_bounded_review_lens_request(lens, sources)?;
        let verdict = if short_circuited {
            procedural_review_lens_failure(lens, &request)?
        } else {
            match dispatch(index, lens, &request, &required_coverage)? {
                ParentReviewLensDispatch::Completed(verdict) => verdict,
                ParentReviewLensDispatch::ShortCircuited(verdict) => {
                    short_circuited = true;
                    verdict
                }
                ParentReviewLensDispatch::AssignmentComplete => return Ok(None),
            }
        };
        expected_requests.push(request);
        verdicts.push(verdict);
    }
    aggregate_active_parent_review_lenses(plan, &expected_requests, required_coverage, verdicts)
        .map(Some)
}

pub(super) fn apply_parent_review_aggregate(
    assignment: &OrchestratorAssignment,
    child_report: &mut OrchestratorReviewReport,
    aggregate: ReviewLensAggregate,
) {
    if aggregate.decision != ReviewAggregationDecision::Accept
        || !planning_assignment_has_report_accepting_lens(assignment, &aggregate)
    {
        child_report.status = ReviewStatus::Failed;
        child_report.accepted = false;
        child_report.rejected = true;
        child_report.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: if aggregate.decision == ReviewAggregationDecision::Accept {
                "planning assignment requires an accepting lens that inspects the planning report or transcript"
                    .to_string()
            } else {
                format!(
                    "stacked review-lens gate did not accept: {:?}",
                    aggregate.decision
                )
            },
            paths: assignment.assigned_paths.clone(),
        });
    }
    child_report.review_lens_aggregate = Some(aggregate);
}

fn child_report_before_parent_review(
    child_report: &OrchestratorReviewReport,
    parent_review_required: bool,
) -> std::borrow::Cow<'_, OrchestratorReviewReport> {
    if !parent_review_required {
        return std::borrow::Cow::Borrowed(child_report);
    }

    let mut preliminary = child_report.clone();
    if !report_failed(child_report) {
        preliminary.status = ReviewStatus::Pending;
    }
    preliminary.accepted = false;
    preliminary.rejected = false;
    std::borrow::Cow::Owned(preliminary)
}

#[allow(clippy::too_many_arguments)]
fn publish_assignment_report(
    context: &AssignmentExecutionContext<'_, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    completed_launch_model_provenance: Option<&CompletedLaunchModelProvenance>,
    journal_parent_id: &str,
    final_report_relative: &Path,
    final_report_path: &Path,
    child_report: OrchestratorReviewReport,
    completed_candidate_inspection: Option<SupervisorCandidateInspection>,
    completed_assignment_containment: bool,
) -> Result<()> {
    let assignment = &preflight.assignment;
    outcome.candidate_inspection = completed_candidate_inspection;
    let auditor_selection = effective_role_model_selection(context.plan, AgentRole::Auditor);
    let subject_authority = model_capability_or_weak(
        completed_launch_model_provenance
            .and_then(CompletedLaunchModelProvenance::transition_subject_model),
    );
    let auditor_capability = model_capability_or_weak(
        context
            .plan
            .review_lenses
            .first()
            .map(|lens| lens.backend.model())
            .or(auditor_selection.model.as_deref()),
    )
    .capability;
    let role_transition = consider_assignment_role_transition(
        assignment,
        journal_parent_id,
        &child_report,
        subject_authority,
        auditor_capability,
    )?;
    let child_report = with_supervisor_artifacts(context.artifacts, |writer, journal| {
        let persisted_report = persist_final_assignment_report(
            writer,
            journal,
            assignment,
            journal_parent_id,
            final_report_relative,
            final_report_path,
            &child_report,
        )?;
        if let Some(executed) = &role_transition {
            record_orchestration_event(
                journal,
                writer,
                &assignment.id,
                Some(journal_parent_id),
                OrchestrationRole::Orchestrator,
                OrchestrationEventKind::Journal,
                role_transition_payload(&executed.record)?,
            );
        }
        Ok(persisted_report)
    })?;
    let failure_flags = final_report_failure_flags(
        child_report.status == ReviewStatus::Succeeded,
        child_report
            .review_lens_aggregate
            .as_ref()
            .map(|aggregate| {
                aggregate.decision != ReviewAggregationDecision::Accept
                    || !planning_assignment_has_report_accepting_lens(assignment, aggregate)
            })
            .unwrap_or_else(|| child_report.audit_reports.iter().any(report_failed)),
        child_report
            .worker_reports
            .iter()
            .any(|worker| reviewed_worker_failed(&child_report, worker)),
    );
    if failure_flags.assignment_failed {
        outcome.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!("child orchestrator '{}' failed", assignment.id),
            paths: vec![final_report_path.to_path_buf()],
        });
    }
    if failure_flags.auditor_failed {
        outcome.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!(
                "child orchestrator '{}' failed enforced parent review auditor gate",
                assignment.id
            ),
            paths: vec![final_report_path.to_path_buf()],
        });
    }
    if failure_flags.worker_failed {
        outcome.assignment_failed = true;
        outcome.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!(
                "child orchestrator '{}' reported failed or rejected worker output",
                assignment.id
            ),
            paths: child_report.files_changed.clone(),
        });
    }
    outcome.report = Some(child_report);
    if !completed_assignment_containment {
        outcome.external_containment_failed = true;
    }
    Ok(())
}

pub(super) fn persist_final_assignment_report(
    writer: &mut ArtifactRunWriter,
    journal: &mut Option<OrchestrationEventJournal>,
    assignment: &OrchestratorAssignment,
    journal_parent_id: &str,
    final_report_relative: &Path,
    final_report_path: &Path,
    report: &OrchestratorReviewReport,
) -> Result<OrchestratorReviewReport> {
    match assignment.role {
        AgentRole::ChildOrchestrator => {
            write_child_report(writer, final_report_relative, report)?;
            record_final_report_decisions(journal, writer, journal_parent_id, report);
        }
        AgentRole::Worker => {
            let worker = finalized_direct_worker_report(assignment, report, final_report_path);
            write_worker_report(writer, final_report_relative, &worker)?;
            record_final_worker_report_decision(journal, writer, journal_parent_id, &worker);
        }
        AgentRole::Researcher => {
            // Propagate the exact normalized terminal evidence to the parent aggregate.
            return persist_final_researcher_report(
                writer,
                journal,
                assignment,
                journal_parent_id,
                final_report_relative,
                report,
            );
        }
        unsupported => bail!(
            "assignment role '{}' has no final report persistence contract",
            unsupported.as_str()
        ),
    }
    Ok(report.clone())
}

/// Step and last attempt number of one assignment's gate loop. A managed parent
/// cycle k uses source attempt 2k-1 and its parent continuation attempt 2k, so
/// its loop visits only odd attempts; every other assignment visits each attempt
/// (#1050). Either way the loop runs at most `max_attempts` iterations.
fn gate_loop_attempts(managed_parent_cycle: bool, max_attempts: usize) -> (usize, usize) {
    if managed_parent_cycle {
        (2, max_attempts.saturating_mul(2).saturating_sub(1))
    } else {
        (1, max_attempts)
    }
}

#[test]
fn gate_loop_attempts_use_odd_source_attempts_for_managed_parent_cycles() {
    let (step, last) = gate_loop_attempts(true, 3);
    assert_eq!((step, last), (2, 5));
    assert_eq!((1..=last).step_by(step).collect::<Vec<_>>(), [1, 3, 5]);
    let (step, last) = gate_loop_attempts(false, 3);
    assert_eq!((step, last), (1, 3));
    assert_eq!((1..=last).step_by(step).collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(gate_loop_attempts(true, 1), (2, 1));
    assert_eq!((3..=5).step_by(2).collect::<Vec<_>>(), [3, 5]);
}

fn initial_completed_parent_review_cycles(
    context: &AssignmentExecutionContext<'_, '_>,
) -> Result<Option<usize>> {
    if let Some(source) = context.evidence_only_reaudit {
        let proof = authenticated_prior_dispatched_review_cycle_proof(
            context.repo,
            &source.operation.source_run_id,
            &source.operation.assignment_id,
        )?;
        Ok(prior_dispatched_review_cycle_count(&proof))
    } else {
        Ok(Some(0))
    }
}

fn execute_supervisor_assignment_inner(
    context: &AssignmentExecutionContext<'_, '_>,
    outcome: &mut AssignmentExecutionOutcome,
) -> Result<()> {
    let AssignmentExecutionContext {
        plan,
        options,
        repo,
        dirs,
        artifacts,
        runtime_model_catalog,
        ..
    } = context;
    let preflight = match prepare_assignment_execution(context, outcome)? {
        AssignmentExecutionDisposition::Continue(preflight) => preflight,
        AssignmentExecutionDisposition::Complete => return Ok(()),
    };
    let result = (|| -> Result<()> {
        let journal_parent_id = preflight.journal_parent_id;
        let assignment = &preflight.assignment;
        // Chosen once from the initial resolved runtime. Retries must not reselect
        // this assignment onto Native after a managed parent cycle has started.
        let managed_parent_cycle = context.execution_runtime
            == SupervisorExecutionRuntime::Verified
            && context.execution_target.is_none()
            && context.evidence_only_reaudit.is_none()
            && assignment.role == AgentRole::ChildOrchestrator
            && assignment.phase == AssignmentPhase::Execution
            && assignment.effective_role_category() == RoleCategory::DelegatingCoordinator
            && !assignment.worker_assignments.is_empty();
        let final_report_name = format!("{}.json", assignment.id);
        let final_report_relative = PathBuf::from("reports").join(&final_report_name);
        let final_report_path = dirs.reports.join(&final_report_name);
        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");

        let mut retry_feedback: Option<ChildAttemptCorrection> = None;
        let mut active_budget_policy = context.budget_policy.clone();
        let mut attempt_history = Vec::new();
        let mut review_worker_journals = WorkerExecutionJournalEvidenceSet::new();
        let mut structural_attempt = 1usize;
        let mut warning_streak: Option<crate::loop_guard::LoopGuardTracker> = None;
        let mut capacity_retry_used = false;
        let base_max_attempts = usize::from(plan.max_child_retries)
            .saturating_add(usize::from(plan.max_gate_corrections))
            .saturating_add(1);
        let mut next_attempt = 1usize;
        let mut auditor_attempt = 0usize;
        let mut completed_parent_review_cycles = initial_completed_parent_review_cycles(context)?;
        let (
            child_report,
            completed_candidate_inspection,
            completed_assignment_containment,
            completed_launch_model_provenance,
        ) = 'gate_controller: loop {
            let mut child_result = None;
            let mut child_containment_verified = false;
            let mut child_gate_terminal = false;
            let mut child_weekly_exhaustion = false;
            loop {
                // Keep initial artifact naming (`<id>.json`) when no retries are
                // configured; expand the loop only if a live Vibe capacity retry
                // actually triggers (`capacity_retry_used == true`).
                let max_attempts = base_max_attempts.saturating_add(usize::from(
                    !managed_parent_cycle
                        && assignment.role == AgentRole::Worker
                        && capacity_retry_used,
                ));
                let (attempt_step, last_attempt) =
                    gate_loop_attempts(managed_parent_cycle, max_attempts);
                if next_attempt > last_attempt {
                    break;
                }
                let attempt = next_attempt;
                next_attempt = attempt.saturating_add(attempt_step);
                if attempt > 1 {
                    let retry_count = u32::try_from(attempt.saturating_sub(1) / attempt_step)
                        .context("assignment retry count does not fit selector input")?;
                    let decisions = active_budget_policy.reselect(
                        options.runtime,
                        runtime_model_catalog,
                        SelectorReselectionRequest {
                            roles: &[assignment.role],
                            assignment_id: Some(&assignment.id),
                            attempt,
                            primary_cause: SupervisorSelectionEventCause::Retry,
                            retry_count,
                            budget_signal: crate::selection::BudgetSignal::Continue,
                            environment_rejections: &[],
                        },
                    )?;
                    outcome.selection_decisions.extend(decisions);
                }
                let prepared = match if managed_parent_cycle {
                    prepare_managed_parent_initial_attempt(
                        context,
                        outcome,
                        &active_budget_policy,
                        &preflight,
                        journal_parent_id,
                        attempt,
                        max_attempts,
                        &retry_feedback,
                        &schema_path,
                        &worker_schema_path,
                        &auditor_schema_path,
                    )
                } else {
                    prepare_child_attempt(
                        context,
                        outcome,
                        &active_budget_policy,
                        &preflight,
                        journal_parent_id,
                        attempt,
                        max_attempts,
                        &retry_feedback,
                        &schema_path,
                        &worker_schema_path,
                        &auditor_schema_path,
                        None,
                    )
                }? {
                    AssignmentExecutionDisposition::Continue(prepared) => prepared,
                    AssignmentExecutionDisposition::Complete => return Ok(()),
                };
                let attempted_launch_model_provenance = prepared.model_provenance.clone();
                let attempt_settlement = (
                    prepared.budget_reservation.ledger,
                    prepared.budget_reservation.reservation.id,
                );
                let requested_effort = prepared.command.reasoning_effort.clone();
                let account_observe = active_budget_policy.account_observe_environment_decision();
                let collected = match if managed_parent_cycle {
                    managed_parent_controller::dispatch_and_collect_managed_parent_attempt(
                        context,
                        outcome,
                        &preflight,
                        journal_parent_id,
                        attempt,
                        prepared,
                        &active_budget_policy,
                        max_attempts,
                        &schema_path,
                        &worker_schema_path,
                        &auditor_schema_path,
                    )
                } else {
                    dispatch_and_collect_child_attempt(
                        context,
                        outcome,
                        &preflight,
                        journal_parent_id,
                        attempt,
                        prepared,
                    )
                } {
                    Ok(collected) => collected,
                    Err(error) => {
                        record_child_attempt_outcome_with_account_observe(
                            artifacts,
                            &options.run_id,
                            &assignment.id,
                            attempt,
                            assignment.role,
                            &outcome.selection_decisions,
                            &active_budget_policy.initial_selector_decisions,
                            runtime_name(attempted_launch_model_provenance.launch_runtime),
                            attempted_launch_model_provenance.launched_model.as_deref(),
                            requested_effort.as_deref(),
                            context.execution_runtime == SupervisorExecutionRuntime::Verified,
                            false,
                            context.execution_runtime,
                            None,
                            &plan.model_pricing,
                            Some(attempt_parent_phase_continuation_from_count(
                                completed_parent_review_cycles,
                            )),
                            account_observe,
                            Some(attempt_settlement),
                        )?;
                        let mut report = stopped_isolated_worker_batch_report(
                            assignment,
                            context.budget_ledger,
                            &context.cancellation,
                            outcome,
                            error,
                        )?;
                        if let Some(tracker) = outcome.gate_tracker.as_mut() {
                            tracker.escalate_active(
                                artifacts,
                                &assignment.id,
                                journal_parent_id,
                            )?;
                            report.gate_denials.extend_from_slice(&tracker.denials);
                            report
                                .gate_correction_outcomes
                                .extend_from_slice(&tracker.outcomes);
                        }
                        outcome.report =
                            Some(with_supervisor_artifacts(artifacts, |writer, journal| {
                                persist_final_assignment_report(
                                    writer,
                                    journal,
                                    assignment,
                                    journal_parent_id,
                                    &final_report_relative,
                                    &final_report_path,
                                    &report,
                                )
                            })?);
                        return Ok(());
                    }
                };
                let attempted_launch_model_provenance = collected.model_provenance.clone();
                let attempt_external_run = collected.external_run.clone();
                review_worker_journals.clone_from(&collected._worker_journal_evidence);
                let disposition = match decide_child_attempt(
                    context,
                    outcome,
                    &preflight,
                    journal_parent_id,
                    attempt,
                    &mut structural_attempt,
                    &mut retry_feedback,
                    &mut attempt_history,
                    &mut warning_streak,
                    &mut capacity_retry_used,
                    collected,
                ) {
                    Ok(disposition) => disposition,
                    Err(error) => {
                        record_child_attempt_outcome_with_account_observe(
                            artifacts,
                            &options.run_id,
                            &assignment.id,
                            attempt,
                            assignment.role,
                            &outcome.selection_decisions,
                            &active_budget_policy.initial_selector_decisions,
                            runtime_name(attempted_launch_model_provenance.launch_runtime),
                            attempted_launch_model_provenance.launched_model.as_deref(),
                            requested_effort.as_deref(),
                            context.execution_runtime == SupervisorExecutionRuntime::Verified,
                            false,
                            context.execution_runtime,
                            Some(&attempt_external_run),
                            &plan.model_pricing,
                            Some(attempt_parent_phase_continuation_from_count(
                                completed_parent_review_cycles,
                            )),
                            account_observe,
                            Some(attempt_settlement),
                        )?;
                        return Err(error);
                    }
                };
                let mut recorded_attempt = record_child_attempt_outcome_with_account_observe(
                    artifacts,
                    &options.run_id,
                    &assignment.id,
                    attempt,
                    assignment.role,
                    &outcome.selection_decisions,
                    &active_budget_policy.initial_selector_decisions,
                    runtime_name(attempted_launch_model_provenance.launch_runtime),
                    attempted_launch_model_provenance.launched_model.as_deref(),
                    requested_effort.as_deref(),
                    context.execution_runtime == SupervisorExecutionRuntime::Verified,
                    matches!(&disposition, ChildAttemptDisposition::Retry),
                    context.execution_runtime,
                    Some(&attempt_external_run),
                    &plan.model_pricing,
                    Some(attempt_parent_phase_continuation_from_count(
                        completed_parent_review_cycles,
                    )),
                    account_observe,
                    Some(attempt_settlement),
                )?;
                match disposition {
                    ChildAttemptDisposition::Retry => {
                        persist_proven_worker_attempt_bypassed_parent_review(
                            artifacts,
                            &mut recorded_attempt,
                        )?;
                        continue;
                    }
                    ChildAttemptDisposition::Finish {
                        report,
                        containment_verified,
                        gate_terminal,
                    } => {
                        child_weekly_exhaustion = attempt_external_run
                            .observed_weekly_allowance_exhaustion()
                            .is_some();
                        child_result =
                            Some((report, attempted_launch_model_provenance, recorded_attempt));
                        child_containment_verified = containment_verified;
                        child_gate_terminal = gate_terminal;
                        break;
                    }
                }
            }

            let Some((
                mut child_report,
                child_launch_model_provenance,
                mut terminal_attempt_outcome,
            )) = child_result
            else {
                let error = anyhow!(
                    "child orchestrator '{}' did not produce a collected report after retries",
                    assignment.id
                );
                record_isolated_assignment_failure(
                    outcome,
                    assignment,
                    "child report collection",
                    &error,
                );
                return Ok(());
            };
            if plan.max_child_retries > 0 {
                append_child_attempt_history(&mut child_report, &attempt_history);
            }
            // A rejected report with no candidate consumer can finalize without
            // repeated Git snapshots on the scheduler's admission path. Retain
            // failed candidates whenever Worker evidence or review needs them.
            let candidate_required = child_weekly_exhaustion
                || !report_failed(&child_report)
                || !assignment.worker_assignments.is_empty()
                || parent_auditor_required(assignment, &child_report)
                || context.assignment_metadata.parent_validation.is_some()
                || context.evidence_only_reaudit.is_some();
            let pre_auditor_candidate = if child_containment_verified && candidate_required {
                match review_handoff::capture_candidate(
                    context,
                    &preflight,
                    &mut child_report,
                    terminal_attempt_outcome.attempt,
                ) {
                    Ok(inspection) => Some(inspection),
                    Err(error) => {
                        reject_supervisor_candidate_binding(
                            &mut child_report,
                            &final_report_path,
                            &error,
                        );
                        None
                    }
                }
            } else {
                None
            };
            if assignment.phase == AssignmentPhase::Execution {
                bounded_change::check_candidate(
                    context,
                    &preflight,
                    pre_auditor_candidate.as_ref(),
                    &mut child_report,
                )?;
            }
            let parent_held_out =
                if let Some(authority) = &context.assignment_metadata.parent_validation {
                    let evidence = authority.validate_candidate(
                        context,
                        &preflight,
                        pre_auditor_candidate.as_ref(),
                    )?;
                    with_supervisor_artifacts(artifacts, |writer, _| {
                        writer.write_json(
                            Path::new("reports").join(format!("{}-held-out.json", assignment.id)),
                            &evidence,
                            ArtifactFileDisposition::PrivateEvidence,
                        )?;
                        Ok(())
                    })?;
                    for command in &evidence.commands {
                        child_report.validation_results.push(ValidationResult {
                            name: format!("parent held-out: {}", command.id),
                            status: if command.observation.status
                                == crate::merge::held_out::CommandObservationStatus::Passed
                            {
                                ReviewStatus::Succeeded
                            } else {
                                ReviewStatus::Failed
                            },
                            command: command.argv.clone(),
                            message: Some(format!(
                                "parent-bound observation {}: {:?}",
                                command.command_sha256, command.observation.status
                            )),
                        });
                    }
                    if !evidence.passed() {
                        child_report.status = ReviewStatus::Failed;
                        child_report.accepted = false;
                        child_report.rejected = true;
                    }
                    Some(evidence)
                } else {
                    None
                };
            if let Some(source) = context.evidence_only_reaudit {
                let binding_matches = pre_auditor_candidate.as_ref().is_some_and(|inspection| {
                    inspection.binding == source.operation.preserved_candidate_binding
                });
                if !binding_matches {
                    let denial = GateDenial::new(
                        gate_correlation_id(&assignment.id, 1),
                        GateDenialReason::MergeRemediation {
                            blocker: GateApplyBlocker::StaleBase,
                        },
                        VerifiedGateContext::new(
                            &assignment.id,
                            GateCheckSource::ValidationBinding,
                            &assignment.assigned_paths,
                        )?,
                    )
                    .context("failed to construct evidence-only content-binding denial")?;
                    outcome
                        .gate_tracker
                        .as_mut()
                        .context("gate correction tracker was not initialized")?
                        .escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
                    child_report.status = ReviewStatus::Failed;
                    child_report.accepted = false;
                    child_report.rejected = true;
                    child_report.findings.push(Finding {
                    severity: FindingSeverity::Error,
                    message:
                        "evidence-only report stage changed or lost the preserved candidate binding"
                            .to_string(),
                    paths: assignment.assigned_paths.clone(),
                });
                    child_gate_terminal = true;
                }
            }
            let parent_review_required = should_dispatch_parent_review(
                assignment,
                &child_report,
                pre_auditor_candidate.as_ref(),
                child_containment_verified,
                child_gate_terminal,
            );
            if assignment.role == AgentRole::ChildOrchestrator {
                let preliminary =
                    child_report_before_parent_review(&child_report, parent_review_required);
                with_supervisor_artifacts(artifacts, |writer, _| {
                    write_child_report(writer, &final_report_relative, &preliminary)
                })?;
            }

            let mut assignment_containment_verified = child_containment_verified;
            let mut auditor_primary_integrity_failed = false;
            let mut auditor_sandbox_denied = false;
            let mut auditor_environment_blocked = false;
            let mut parent_auditor_reports = Vec::new();
            let mut parent_auditor_commands = Vec::new();
            let review_cycle_slot =
                review_cycle_slot_for_completed_dispatched_cycles(completed_parent_review_cycles);
            let mut review_cost_binding = ParentWorkerAttemptReviewCostBinding::bind(
                &assignment.id,
                terminal_attempt_outcome.attempt,
                review_cycle_slot,
            );
            let mut parent_review_dispatched = false;
            if parent_review_required {
                parent_review_dispatched = true;
                let transcript_relative = attempt_history
                    .last()
                    .map(|history| history.raw_stdout_path.as_path())
                    .context("successful child attempt has no retained transcript evidence")?;
                let child_transcript = with_supervisor_artifacts(artifacts, |writer, _| {
                    read_authenticated_review_transcript(writer, transcript_relative)
                })?;
                let review_base = context
                    .evidence_only_reaudit
                    .and_then(|source| {
                        source
                            .operation
                            .preserved_candidate_binding
                            .primary_head
                            .as_deref()
                    })
                    .map(str::parse::<Oid>)
                    .transpose()
                    .context("preserved candidate binding primary HEAD is invalid")?
                    .unwrap_or(preflight.child_base_head);
                let retained_patch =
                    PathBuf::from("reports").join(format!("{}.candidate.patch", assignment.id));
                let diff = with_supervisor_artifacts(artifacts, |writer, _| {
                    writer.read_optional_authenticated(
                        &retained_patch,
                        REVIEW_LENS_REQUEST_LIMIT_BYTES,
                    )
                })?;
                let diff = if let Some(diff) = diff {
                    String::from_utf8(diff).context("retained candidate patch is not UTF-8")?
                } else if let Some(baseline) = preflight.primary_scope_baseline.as_ref() {
                    let current = capture_primary_scope_snapshot(
                        repo,
                        &assignment.assigned_paths,
                        false,
                        context.execution_runtime,
                    )?;
                    render_primary_scope_diff(baseline, &current)?
                } else {
                    // Nonpublishing Fake simulation has no retained writable candidate.
                    collect_diff_since_base(
                        &preflight.worktree.path,
                        &review_base,
                        REVIEW_LENS_REQUEST_LIMIT_BYTES,
                    )?
                };
                let output_report = serde_json::to_string(&child_report)
                    .context("failed to serialize child output report for review lenses")?;
                let mut review_bindings = supervisor_review_lens_binding_material(
                    assignment,
                    &child_report,
                    pre_auditor_candidate.as_ref(),
                    parent_held_out.as_ref(),
                )?;
                review_bindings.validation_bindings["worker_execution_evidence"] =
                    with_supervisor_artifacts(artifacts, |writer, _| {
                        review_handoff::worker_evidence(writer, &review_worker_journals)
                    })?;
                let sources = crate::review::BoundedReviewLensRequestSources {
                    child_transcript: &child_transcript,
                    authoritative_transcript_path: transcript_relative,
                    diff: &diff,
                    output_report: &output_report,
                    bindings: &review_bindings,
                };
                let required_coverage =
                    supervisor_review_coverage_requirement(assignment, &child_report);
                let active_plan = active_budget_policy.apply(plan);
                let auditor_launch_runtime = active_budget_policy
                    .selected_runtime_for(AgentRole::Auditor)
                    .unwrap_or(options.runtime);
                review_cost_binding
                    .begin_stacked_parent_review_lenses(active_plan.review_lenses.len());
                let aggregate = dispatch_parent_review_lenses(
                    &active_plan,
                    sources,
                    required_coverage,
                    |lens_index, lens, expected_request, required_coverage| {
                        if let Err(error) = validate_review_lens_runtime_selection(
                            lens,
                            auditor_launch_runtime,
                            runtime_model_catalog,
                        ) {
                            review_cost_binding.record_parent_auditor_lens_undispatched();
                            child_report.findings.push(Finding {
                                severity: FindingSeverity::Error,
                                message: format!(
                                    "review lens '{}' could not be dispatched with its configured runtime selection: {error:#}",
                                    lens.id
                                ),
                                paths: assignment.assigned_paths.clone(),
                            });
                            return Ok(ParentReviewLensDispatch::Completed(
                                procedural_review_lens_failure(lens, expected_request)?,
                            ));
                        }
                        let prepared_auditor = match prepare_parent_auditor(
                            context,
                            outcome,
                            &preflight,
                            journal_parent_id,
                            &mut child_report,
                            &mut auditor_attempt,
                            ParentAuditorLensExecution {
                                budget_policy: &active_budget_policy,
                                lens,
                                lens_index,
                                expected_request,
                                required_coverage,
                            },
                        )? {
                            ParentAuditorPreparation::Ready(prepared) => prepared,
                            ParentAuditorPreparation::AssignmentComplete => {
                                return Ok(ParentReviewLensDispatch::AssignmentComplete);
                            }
                            ParentAuditorPreparation::GateComplete { verdict } => {
                                review_cost_binding.mark_parent_review_stack_short_circuited();
                                return Ok(ParentReviewLensDispatch::ShortCircuited(verdict));
                            }
                        };
                        let mut auditor_dispatch_frame = ParentAuditorDispatchFrame {
                            journal_parent_id,
                            auditor_attempt,
                            review_cost_binding: &mut review_cost_binding,
                        };
                        let collection = dispatch_and_collect_parent_auditor(
                            context,
                            outcome,
                            &preflight,
                            &mut child_report,
                            prepared_auditor,
                            &mut auditor_dispatch_frame,
                        )?;
                        assignment_containment_verified &= collection.containment_verified;
                        auditor_primary_integrity_failed |= collection.primary_integrity_failed;
                        auditor_sandbox_denied |= collection.sandbox_denied;
                        auditor_environment_blocked |= collection.environment_blocked;
                        parent_auditor_reports.push(collection.auditor_report);
                        parent_auditor_commands.push(collection.command_record);
                        Ok(ParentReviewLensDispatch::Completed(collection.verdict))
                    },
                );
                let aggregate = match aggregate {
                    Ok(Some(aggregate)) => aggregate,
                    incomplete => {
                        return persist_review_cycle_attribution_or_chain_primary(
                            artifacts,
                            &review_cost_binding,
                            &mut terminal_attempt_outcome,
                            &mut completed_parent_review_cycles,
                            incomplete.err(),
                        );
                    }
                };
                if let Err(error) = with_supervisor_artifacts(artifacts, |writer, journal| {
                    record_gate_correction_event_strict(
                        journal,
                        writer,
                        &assignment.id,
                        Some(journal_parent_id),
                        OrchestrationRole::Auditor,
                        json!({"review_lens_aggregate": &aggregate}),
                    )
                }) {
                    return persist_review_cycle_attribution_or_chain_primary(
                        artifacts,
                        &review_cost_binding,
                        &mut terminal_attempt_outcome,
                        &mut completed_parent_review_cycles,
                        Some(error),
                    );
                }
                apply_parent_review_aggregate(assignment, &mut child_report, aggregate);
                finalize_parent_review_cycle_attribution_for_worker_attempt(
                    artifacts,
                    &review_cost_binding,
                    &mut terminal_attempt_outcome,
                    &mut completed_parent_review_cycles,
                )?;
            }
            match decide_parent_auditor_gate(
                context,
                outcome,
                &preflight,
                journal_parent_id,
                &final_report_path,
                child_containment_verified,
                child_gate_terminal,
                child_weekly_exhaustion,
                assignment_containment_verified,
                auditor_primary_integrity_failed,
                auditor_sandbox_denied,
                auditor_environment_blocked,
                pre_auditor_candidate,
                child_report,
                &parent_auditor_reports,
                &parent_auditor_commands,
                &mut retry_feedback,
            )? {
                ParentAuditorGateDisposition::Retry { failure_class } => {
                    record_parent_auditor_retry(
                        artifacts,
                        &terminal_attempt_outcome,
                        Some(failure_class),
                    )?;
                    warning_streak = None;
                    continue 'gate_controller;
                }
                ParentAuditorGateDisposition::Complete {
                    report,
                    candidate,
                    containment_verified,
                } => {
                    if !parent_review_dispatched && !parent_auditor_required(assignment, &report) {
                        persist_proven_no_parent_review_cycle_costs(
                            artifacts,
                            &mut terminal_attempt_outcome,
                        )?;
                    }
                    persist_parent_terminal_assignment_outcome(
                        context,
                        &mut terminal_attempt_outcome,
                        &report,
                        &parent_auditor_reports,
                        &parent_auditor_commands,
                        child_gate_terminal,
                        auditor_environment_blocked,
                        auditor_sandbox_denied,
                        auditor_primary_integrity_failed,
                    )?;
                    break 'gate_controller (
                        report,
                        candidate,
                        containment_verified,
                        child_launch_model_provenance,
                    );
                }
            }
        };
        publish_assignment_report(
            context,
            outcome,
            &preflight,
            Some(&completed_launch_model_provenance),
            journal_parent_id,
            &final_report_relative,
            &final_report_path,
            child_report,
            completed_candidate_inspection,
            completed_assignment_containment,
        )
    })();
    finish_assignment_preflight(outcome, preflight);
    result
}

fn finish_assignment_preflight(
    outcome: &mut AssignmentExecutionOutcome,
    preflight: AssignmentExecutionPreflight<'_>,
) {
    if outcome.authority_requires_quarantine() {
        // The controller can only borrow this preflight. Retain its real parent
        // lease/controls together with the path and semantic reservations. None
        // may flow to ordinary scheduler or terminal cleanup after uncertainty.
        outcome.quarantine_execution_authority();
        std::mem::forget(preflight);
    }
}

#[cfg(test)]
mod decomposition_tests {
    use super::super::scheduler::{
        assignment_budget_policy_for_test, AssignmentBudgetPolicyRequest,
    };
    use super::super::tests::single_parent_acceptance_review_lenses;
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::external_agent::run_external_agent_nonpublishable_simulation;
    #[cfg(target_os = "linux")]
    use crate::machine_global::{GateOutcome, MachineGlobalStore};
    use git2::Signature;
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(target_os = "linux")]
    use std::time::Instant;
    #[test]
    fn validation_repair_failure_signature_tracks_candidate_content_and_failed_commands() {
        let temp = tempfile::tempdir().expect("temporary signature worktree");
        let assigned = [PathBuf::from("README.md")];
        fs::write(temp.path().join("README.md"), "first candidate\n").expect("write candidate");
        let failed = |command: &[&str], message: &str| ValidationResult {
            name: "tests".to_string(),
            status: ReviewStatus::Failed,
            command: command.iter().map(|part| part.to_string()).collect(),
            message: Some(message.to_string()),
        };
        let passed = ValidationResult {
            name: "fmt".to_string(),
            status: ReviewStatus::Succeeded,
            command: vec!["cargo".to_string(), "fmt".to_string()],
            message: None,
        };
        let results = [failed(&["cargo", "test"], "first message"), passed.clone()];
        let first = validation_repair_failure_signature(temp.path(), &assigned, &results)
            .expect("signature for a failed validation");
        assert!(first.starts_with("validation-repair:"));
        assert!(first.len() <= crate::loop_guard::MAX_FAILURE_SIGNATURE_BYTES);
        let reworded = [passed.clone(), failed(&["cargo", "test"], "second message")];
        assert_eq!(
            validation_repair_failure_signature(temp.path(), &assigned, &reworded),
            Some(first.clone())
        );
        let other_command = [failed(&["cargo", "test", "--lib"], "first message")];
        assert_ne!(
            validation_repair_failure_signature(temp.path(), &assigned, &other_command),
            Some(first.clone())
        );
        fs::write(temp.path().join("README.md"), "second candidate\n").expect("rewrite candidate");
        assert_ne!(
            validation_repair_failure_signature(temp.path(), &assigned, &results),
            Some(first)
        );
        assert_eq!(
            validation_repair_failure_signature(temp.path(), &assigned, &[passed]),
            None
        );
        fs::create_dir(temp.path().join("dir")).expect("create directory path");
        assert_eq!(
            validation_repair_failure_signature(temp.path(), &[PathBuf::from("dir")], &results),
            None
        );
    }

    #[test]
    fn evidence_correction_allowed_only_for_budgeted_ordinary_evidence_rejections() {
        assert!(evidence_quality_correction_allowed(
            Some(AuditorRejectionKind::EvidenceQuality),
            false,
            false,
            0,
            1
        ));
        assert!(evidence_quality_correction_allowed(
            Some(AuditorRejectionKind::EvidenceQuality),
            false,
            false,
            1,
            2
        ));
        assert!(!evidence_quality_correction_allowed(
            None, false, false, 0, 1
        ));
        assert!(!evidence_quality_correction_allowed(
            Some(AuditorRejectionKind::ImplementationDefect),
            false,
            false,
            0,
            1
        ));
        assert!(!evidence_quality_correction_allowed(
            Some(AuditorRejectionKind::EvidenceQuality),
            true,
            false,
            0,
            1
        ));
        assert!(!evidence_quality_correction_allowed(
            Some(AuditorRejectionKind::EvidenceQuality),
            false,
            true,
            0,
            1
        ));
        assert!(!evidence_quality_correction_allowed(
            Some(AuditorRejectionKind::EvidenceQuality),
            false,
            false,
            1,
            1
        ));
        assert!(!evidence_quality_correction_allowed(
            Some(AuditorRejectionKind::EvidenceQuality),
            false,
            false,
            0,
            0
        ));
    }
    use std::{ffi::OsString, sync::MutexGuard};

    #[cfg(target_os = "linux")]
    #[test]
    fn observed_auditor_final_deadline_binding_and_prelaunch_refund() -> Result<()> {
        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let writer = Arc::new(Mutex::new(ArtifactRunWriter::reserve(
            temp.path(),
            RunArtifactFamily::Supervise,
            RunId::new("auditor-deadline")?,
            "test",
        )?));
        let binding = held_out::HeldOutRunBinding {
            manifest_sha256: "a".repeat(64),
            profile_sha256: "b".repeat(64),
            profile_id: "profile".into(),
            repetition: 0,
            experiment_run_id: "experiment".into(),
            supervisor_run_id: "auditor-deadline".into(),
            assignment_id: "child-a".into(),
            baseline_head: "c".repeat(40),
            baseline_tree: "d".repeat(40),
        };
        for expired in [false, true] {
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(220_000),
                ..Default::default()
            })?;
            let BudgetAdmission::Admitted { reservation, .. } =
                ledger.reserve(BudgetReservationRequest {
                    role: AgentRole::Auditor,
                    tokens: 16_384,
                    cost_usd: None,
                })?
            else {
                panic!("admission");
            };
            let held = DispatchBudgetReservation {
                ledger: &ledger,
                reservation,
                pricing: None,
                pricing_model: None,
                state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::Codex),
            };
            let authority = held_out::ParentValidationAuthority::new(
                binding.clone(),
                Vec::new(),
                Instant::now()
                    + if expired {
                        Duration::ZERO
                    } else {
                        Duration::from_secs(30)
                    },
                1,
                Arc::clone(&writer),
            );
            let mut command = ExternalAgentCommand::codex(
                "codex",
                temp.path(),
                "prompt",
                "events",
                "output",
                Duration::from_secs(240),
            )
            .with_workspace_access(WorkspaceAccess::ReadOnly)
            .with_agent_lifecycle(temp.path(), "auditor", "auditor-deadline", "lens-0");
            assert!(command.live_token_grant_for_test().is_none());
            let result = finalize_parent_auditor_budget(
                &mut command,
                &held,
                Some(&authority),
                &ProcessCancellation::new(),
                "lens-0",
            );
            if expired {
                assert!(result.is_err());
                assert_eq!(authority.dispatches()?, 0);
                assert!(command.live_token_grant_for_test().is_none());
            } else {
                result?;
                assert!(
                    command.timeout > Duration::ZERO && command.timeout <= Duration::from_secs(30)
                );
                assert_eq!(authority.dispatches()?, 1);
                // This accessor verifies the complete bound launch, including its clamped timeout.
                assert_eq!(
                    command.live_token_grant_for_test().unwrap().tokens(),
                    220_000
                );
            }
            // The real dispatch helper has not marked invocation; either failure or abandonment
            // must release the reservation without inventing provider usage.
            drop(held);
            let report = ledger.report()?;
            assert_eq!(report.consumed.tokens, 0);
            assert_eq!(report.reserved.tokens, 0);
            assert_eq!(report.active_reservations, 0);
            assert!(report.usage_complete);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn observed_auditor_non_codex_reservations_preserve_concurrent_admission() -> Result<()> {
        for runtime in [
            SupervisorRuntime::Fake,
            SupervisorRuntime::Grok,
            SupervisorRuntime::Cursor,
            SupervisorRuntime::ClaudeCode,
            SupervisorRuntime::GeminiCli,
            SupervisorRuntime::DeepSeek,
        ] {
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(100),
                ..Default::default()
            })?;
            let request = BudgetReservationRequest {
                role: AgentRole::Auditor,
                tokens: 50,
                cost_usd: None,
            };
            let BudgetAdmission::Admitted { reservation, .. } = ledger.reserve(request.clone())?
            else {
                panic!("first admission");
            };
            let held = DispatchBudgetReservation {
                ledger: &ledger,
                reservation,
                pricing: None,
                pricing_model: None,
                state: DispatchBudgetReservationState::Reserved(runtime),
            };
            // Fake uses a Codex-shaped command. The selected reservation runtime, not its
            // shape/model label, decides whether this launch holds the live hard balance.
            let mut command = ExternalAgentCommand::codex(
                "codex",
                ".",
                "prompt",
                "events",
                "output",
                Duration::from_secs(240),
            )
            .with_workspace_access(WorkspaceAccess::ReadOnly)
            .with_agent_lifecycle(".", "auditor", "runtime-boundary", "lens-0");
            assert!(command.uses_live_app_server_budget());
            finalize_parent_auditor_budget(
                &mut command,
                &held,
                None,
                &ProcessCancellation::new(),
                "lens-0",
            )?;
            assert!(command.live_token_grant_for_test().is_none(), "{runtime:?}");
            let BudgetAdmission::Admitted {
                reservation: other, ..
            } = ledger.reserve(request)?
            else {
                panic!("{runtime:?} deprived a concurrent reservation");
            };
            assert_eq!(ledger.report()?.reserved.tokens, 100);
            ledger.release(other.id)?;
            drop(held);
            assert_eq!(ledger.report()?.active_reservations, 0);
            assert_eq!(ledger.report()?.consumed.tokens, 0);
        }
        Ok(())
    }

    static GROK_BINARY_ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(target_os = "linux")]
    fn verify_prepared_terminal_dispatch(
        with_source_inputs: bool,
        dispatch_case: Option<&str>,
    ) -> Result<()> {
        let ssh_dispatch = dispatch_case.is_some_and(|case| case.starts_with("ssh-"));
        let ssh_cleaned = matches!(dispatch_case, Some("ssh-cleaned" | "ssh-cleanup-failure"));
        let fail_scratch_cleanup = dispatch_case == Some("ssh-cleanup-failure");
        let role = if ssh_cleaned {
            AgentRole::Worker
        } else {
            AgentRole::Researcher
        };
        let runtime = if dispatch_case.is_some_and(|case| case != "codex") && !ssh_dispatch {
            SupervisorRuntime::GeminiCli
        } else {
            SupervisorRuntime::Codex
        };
        let _model_overlay = if runtime == SupervisorRuntime::GeminiCli {
            Some(install_test_fixture_models(&[(
                "gemini-read-only-live-binding-fixture",
                ModelCapabilityClass::GeneralJudgment,
            )])?)
        } else {
            None
        };
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        Repository::init(&repo)?;
        let contents = "# Research source\nRead this tracked source without modifying it.\n";
        fs::write(repo.join("README.md"), contents)?;
        commit_fixture_repository(&repo);
        drop(crate::artifacts::repository_auth_writer(&repo)?);
        let mut plan_value = serde_json::json!({
            "task": if ssh_cleaned { "Update the assigned file and report the change." } else { "Read the assigned source and report cited findings without changes." },
            "max_depth": 2, "max_child_assignments": 1, "max_child_retries": 0,
            "max_gate_corrections": 0, "child_timeout_seconds": 10,
            "semantic_coordination": "off",
            "role_models": {
                (role.as_str()): {"model": "gpt-6.1-sol", "reasoning_effort": "xhigh"}
            },
            "assignments": [{
                "id": if ssh_cleaned { "worker-ssh-cleaned" } else { "researcher-prompt-order" },
                "phase": "execution", "runtime": "codex",
                "role": role, "role_category": role.authority_category(),
                "assigned_paths": ["README.md"], "worker_assignments": [],
                "task": if ssh_cleaned { "Update README.md. No delegation." } else { "Inspect README.md. No writes or delegation." }
            }]
        });
        if dispatch_case.is_some() {
            plan_value["child_timeout_seconds"] = json!(300);
        }
        if runtime == SupervisorRuntime::GeminiCli {
            plan_value["assignments"][0]["runtime"] = json!("gemini-cli");
            plan_value["role_models"]["researcher"]["model"] =
                json!("gemini-read-only-live-binding-fixture");
            plan_value["role_models"]["researcher"]["reasoning_effort"] = json!(null);
        }
        if with_source_inputs {
            plan_value["assignments"][0]["source_inputs"] = serde_json::json!([{
                "path": "README.md",
                "sha256": crate::artifacts::state_auth::sha256_hex(contents.as_bytes())
            }]);
        }
        let loaded = parse_supervisor_plan_with_consultant(&plan_value.to_string())?;
        let plan = &loaded.plan;
        let assignment = &plan.assignments[0];
        let budget_config = SupervisorBudgetConfig::default();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new(if ssh_cleaned {
                dispatch_case.unwrap()
            } else {
                "researcher-prompt-order-run"
            })?,
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "researcher-prompt-order".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "researcher-prompt-order-test",
        )?;
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        initialize_child_dispatch_messaging_session(
            &mut artifact_writer,
            plan,
            &assignment_schedule,
        );
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo)?;
        let semantic_store = SemanticIntentStore::open(&repo)?;
        let field_guide = SupervisorFieldGuidePrompt::empty()?;
        let budget_ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: dispatch_case.map(|_| 220_000),
            ..Default::default()
        })?;
        let mut assignment_metadata = loaded.assignment_metadata.clone();
        if ssh_dispatch {
            let selection: ExecutorSelection =
                serde_json::from_value(json!({"kind":"ssh", "target":{
                    "host_id":"test-peer", "endpoint":"test.invalid", "user":"runner", "port":2222,
                    "helper":"/opt/mars/helper", "root":"/srv/mars/workspaces"
                }}))?;
            if ssh_cleaned {
                assignment_metadata
                    .ssh_hosts
                    .push(remote_execution::cleaned_failure_host(
                        selection.clone(),
                        fail_scratch_cleanup,
                    ));
            }
            assignment_metadata
                .executors
                .insert((assignment.id.clone(), None), selection);
        }
        if dispatch_case.is_some() {
            let authority_writer = Arc::new(Mutex::new(ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                RunId::new("ordinary-read-only-deadline")?,
                "test",
            )?));
            assignment_metadata.parent_validation = Some(held_out::ParentValidationAuthority::new(
                held_out::HeldOutRunBinding {
                    manifest_sha256: "a".repeat(64),
                    profile_sha256: "b".repeat(64),
                    profile_id: "profile".into(),
                    repetition: 0,
                    experiment_run_id: "ordinary-read-only-deadline".into(),
                    supervisor_run_id: options.run_id.as_str().into(),
                    assignment_id: assignment.id.clone(),
                    baseline_head: "c".repeat(40),
                    baseline_tree: "d".repeat(40),
                },
                Vec::new(),
                Instant::now() + Duration::from_secs(180),
                1,
                authority_writer,
            ));
        }
        let runtime_model_catalog = if runtime == SupervisorRuntime::GeminiCli {
            RuntimeModelCatalog::OperatorDeclared
        } else {
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-6.1-sol"])?)
        };
        let mut journal = initialize_orchestration_event_journal(&repo, &options.run_id, None);
        assert!(
            journal.is_some(),
            "preparation requires an observable journal"
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner_calls = std::sync::atomic::AtomicUsize::new(0);
        let original_grant = Mutex::new(None);
        let runner = |command: &ExternalAgentCommand,
                      _cancellation: &ProcessCancellation,
                      _review: Option<ExternalPreActionReviewRuntime<'_>>| {
            assert!(dispatch_case.is_some());
            runner_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert!(command.assignment_messaging_launch().is_some());
            assert!(
                command.timeout > Duration::ZERO && command.timeout <= Duration::from_secs(180)
            );
            assert_eq!(
                command.live_token_grant_for_test(),
                original_grant.lock().unwrap().as_ref()
            );
            assert_eq!(
                command.live_token_grant_for_test().unwrap().tokens(),
                220_000
            );
            // Exercise the real runner's first immutable-binding refusal. Never
            // produce provider success or enter auth/executable/child setup.
            let mut changed = command.clone();
            changed.timeout += Duration::from_secs(1);
            let rejected = run_external_agent_nonpublishable_simulation(&changed);
            assert!(rejected
                .error
                .as_deref()
                .unwrap()
                .contains("live token grant launch binding changed"));
            assert!(!rejected.stdout.target_launch_attempted);
            rejected
        };
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan,
            requested_plan: plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &loaded.consultant,
            assignment_metadata: &assignment_metadata,
            assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::Verified,
            worktree_creation: SupervisorWorktreeCreation::VerifiedTestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: AssignmentBudgetPolicy::default(),
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation: ProcessCancellation::new(),
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = match prepare_assignment_execution(&context, &mut outcome)? {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => {
                bail!("terminal assignment preflight refused")
            }
        };
        if dispatch_case == Some("ssh-cleaned") {
            let now = crate::budget_ledger::unix_now()?;
            budget_ledger.shared_account.record_weekly_exhaustion(
                runtime_name(runtime),
                crate::account_admission::WeeklyAllowanceExhausted {
                    observed_at_secs: now,
                    reset_at_secs: Some(now + 3_600),
                },
                now,
            );
            assert!(weekly_launch_refusal(&budget_ledger, role, runtime).is_some());
        }
        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        with_supervisor_artifacts(&artifacts, |writer, _| {
            let schema = json!({"type": "object"});
            writer.write_json(
                dirs.relative(&auditor_schema_path)?,
                &schema,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            if ssh_cleaned {
                writer.write_json(
                    dirs.relative(&worker_schema_path)?,
                    &schema,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }
            Ok(())
        })?;
        let mut prepared = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("terminal assignment preparation refused")
            }
        };
        if ssh_cleaned {
            assert_eq!(
                prepared.command.workspace_access,
                WorkspaceAccess::ReadWrite
            );
            assert_eq!(
                prepared.command.writable_launch_target,
                crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree
            );
            assert!(prepared.command.uses_live_app_server_budget());
        } else {
            assert_eq!(prepared.command.workspace_access, WorkspaceAccess::ReadOnly);
        }
        assert_eq!(
            prepared.command.researcher_source_inputs.len(),
            usize::from(with_source_inputs)
        );
        let before_binding = fs::read(&prepared.command.prompt)?;
        let prompt = std::str::from_utf8(&before_binding)?;
        assert_eq!(
            prompt.contains("Operator-declared read-only source inputs"),
            with_source_inputs
        );
        if with_source_inputs {
            assert!(prompt.contains(&crate::artifacts::state_auth::sha256_hex(
                contents.as_bytes()
            )));
            assert!(
                prompt
                    .find("Operator-declared read-only source inputs")
                    .unwrap()
                    < prompt
                        .rfind("## Assignment messaging (loopback IPC)")
                        .unwrap()
            );
        }
        let measurements_path = run_dir.join(prompt_measurements_relative(
            &dirs.relative(&prepared.command.prompt)?,
        ));
        let measurements: PromptMeasurementsArtifact =
            serde_json::from_slice(&fs::read(measurements_path)?)?;
        assert_eq!(measurements.prompts[0].full_bytes, before_binding.len());
        if let Some(case) = dispatch_case {
            assert_eq!(prepared.command.timeout, Duration::from_secs(300));
            assert!(prepared.command.live_token_grant_for_test().is_none());
            let grant = budget_ledger
                .live_token_grant(prepared.budget_reservation.reservation.id)?
                .context("original fixture reservation must have a live hard grant")?;
            *original_grant.lock().unwrap() = Some(grant.clone());
            if case == "stopped" {
                grant.exhaust();
            } else if case == "released" {
                budget_ledger.release(prepared.budget_reservation.reservation.id)?;
            }
            let scratches = [
                prepared.incoming_scratch.path().to_path_buf(),
                prepared.capture_scratch.path().to_path_buf(),
            ];
            let reserved_tokens = prepared.budget_reservation.reservation.tokens;
            let dispatched = dispatch_and_capture_child_attempt(
                &context,
                &mut outcome,
                &preflight,
                options.run_id.as_str(),
                1,
                prepared,
            );
            if ssh_dispatch {
                let error = dispatched
                    .err()
                    .context("SSH fixture unexpectedly completed")?;
                let launched = ssh_cleaned;
                assert_eq!(remote_execution::launch_may_have_started(&error), launched);
                assert_eq!(
                    remote_execution::terminal_cleanup_confirmed(&error),
                    launched
                );
                assert_eq!(runner_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert!(!outcome.external_containment_failed);
                assert_eq!(outcome.usage_incomplete, launched);
                let report = budget_ledger.report()?;
                assert_eq!(report.active_reservations, 0);
                assert_eq!(
                    report.consumed.tokens,
                    if launched { reserved_tokens } else { 0 }
                );
                assert_eq!(report.usage_complete, !launched);
                if launched {
                    assert_eq!(report.dispatch_bindings.len(), 1);
                    let binding = &report.dispatch_bindings[0];
                    assert_eq!(binding.invocation.assignment_id, assignment.id);
                    assert_eq!(
                        binding.state,
                        crate::supervise_budget::BudgetDispatchState::Settled
                    );
                    assert_eq!(binding.charged_tokens, Some(reserved_tokens));
                    assert_eq!(binding.usage_complete, Some(false));
                    assert!(format!("{error:#}")
                        .contains("remote candidate bytes cannot create native runtime evidence"));
                }
                assert_eq!(scratches[0].exists(), fail_scratch_cleanup);
                assert!(!scratches[1].exists());
                if launched {
                    remote_execution::assert_retained_candidate(&repo)?;
                }
                if fail_scratch_cleanup {
                    assert!(format!("{error:#}").contains("child scratch cleanup failed"));
                    assert!(scratches[0].with_extension("original").is_dir());
                }
                let endpoint = SSH_DISPATCH_ENDPOINT
                    .with(|slot| slot.borrow_mut().take())
                    .context("SSH fixture did not bind messaging")?;
                assert!(
                    std::net::TcpStream::connect_timeout(
                        &endpoint.parse()?,
                        Duration::from_millis(100)
                    )
                    .is_err(),
                    "refused SSH dispatch leaked its loopback listener"
                );
                drop(preflight);
                artifacts
                    .into_inner()
                    .map_err(|_| anyhow!("test artifacts poisoned"))?;
                if fail_scratch_cleanup {
                    assert!(artifact_writer.resume_binding().is_err());
                } else if launched {
                    remote_execution::finalize_candidate_test_run(
                        &repo,
                        &options.run_id,
                        artifact_writer,
                    )?;
                }
                return Ok(());
            }
            if matches!(case, "stopped" | "released") {
                assert!(dispatched.is_err());
                assert_eq!(runner_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            } else {
                let captured = dispatched?;
                assert_eq!(runner_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
                assert!(captured
                    .external_run
                    .error
                    .as_deref()
                    .unwrap()
                    .contains("live token grant launch binding changed"));
                assert!(!captured.external_run.publishable);
                drop(captured);
            }
            assert_eq!(
                assignment_metadata
                    .parent_validation
                    .as_ref()
                    .unwrap()
                    .dispatches()?,
                1
            );
            assert_eq!(budget_ledger.report()?.active_reservations, 0);
            return Ok(());
        }
        // Use the production binder and its strict EOF verifier, not a rendered
        // imitation. Stop before dispatch: no external process or provider runs.
        let _server = bind_assignment_messaging_for_external_child_launch(
            &context,
            &assignment.id,
            &mut prepared.command,
        )?;
        prepared
            .command
            .verify_assignment_messaging_protocol_instructions()?;
        assert_eq!(fs::read(&prepared.command.prompt)?, before_binding);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_researcher_source_inputs_preserve_messaging_appendix() -> Result<()> {
        verify_prepared_terminal_dispatch(true, None)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ssh_prelaunch_refusal_closes_messaging_scratches_and_budget() -> Result<()> {
        verify_prepared_terminal_dispatch(false, Some("ssh-refusal"))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ssh_terminal_failure_closes_scratches_and_settles_invoked_budget() -> Result<()> {
        verify_prepared_terminal_dispatch(false, Some("ssh-cleaned"))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ssh_terminal_failure_retains_custody_when_scratch_cleanup_fails() -> Result<()> {
        verify_prepared_terminal_dispatch(false, Some("ssh-cleanup-failure"))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_researcher_without_source_inputs_preserves_messaging_appendix() -> Result<()> {
        verify_prepared_terminal_dispatch(false, None)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ordinary_read_only_dispatch_final_grant_survives_parent_timeout_and_refuses_stop_release_mutation(
    ) -> Result<()> {
        for case in ["codex", "gemini", "stopped", "released"] {
            verify_prepared_terminal_dispatch(false, Some(case))?;
        }
        Ok(())
    }

    fn initialize_child_dispatch_messaging_session(
        writer: &mut ArtifactRunWriter,
        plan: &SupervisorPlan,
        assignment_schedule: &[AssignmentScheduleEntry],
    ) {
        let metadata = SupervisorPlanMetadata {
            assignment_schedule: assignment_schedule.to_vec(),
            ..SupervisorPlanMetadata::default()
        };
        super::messaging_bridge::initialize_supervisor_messaging_session(writer, plan, &metadata)
            .expect("initialize child-dispatch messaging session for fixture");
    }

    struct GrokBinaryEnvironmentGuard {
        previous: Vec<(&'static str, Option<OsString>)>,
    }

    impl GrokBinaryEnvironmentGuard {
        fn install(program: &Path) -> (MutexGuard<'static, ()>, Self) {
            Self::install_with(program, &[])
        }

        fn install_with(
            program: &Path,
            extra: &[(&'static str, Option<&str>)],
        ) -> (MutexGuard<'static, ()>, Self) {
            let lock = GROK_BINARY_ENVIRONMENT_LOCK
                .lock()
                .expect("lock Grok binary environment");
            let mut previous = Vec::new();
            let mut apply = |name: &'static str, value: Option<&std::ffi::OsStr>| {
                previous.push((name, std::env::var_os(name)));
                // SAFETY: this test serializes MARS_GROK_* mutation under
                // GROK_BINARY_ENVIRONMENT_LOCK and restores prior values in Drop.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            };
            apply("MARS_GROK_BIN", Some(program.as_os_str()));
            for (name, value) in extra {
                apply(name, value.map(std::ffi::OsStr::new));
            }
            (lock, Self { previous })
        }
    }

    impl Drop for GrokBinaryEnvironmentGuard {
        fn drop(&mut self) {
            // SAFETY: the corresponding lock remains held until after this
            // guard drops because the tuple binding declares it first.
            unsafe {
                for (name, previous) in self.previous.drain(..).rev() {
                    match previous {
                        Some(previous) => std::env::set_var(name, previous),
                        None => std::env::remove_var(name),
                    }
                }
            }
        }
    }

    fn commit_fixture_repository(path: &Path) {
        let repo = crate::git_repository::open(path).expect("open fixture repository");
        // Positive writable-launch fixtures must meet the same local-author
        // prerequisite as production private Git materialization.
        let mut local = git2::Config::open(&repo.commondir().join("config"))
            .expect("open fixture local Git config");
        local
            .set_str("user.name", "mars test")
            .expect("configure fixture author name");
        local
            .set_str("user.email", "mars-test@example.invalid")
            .expect("configure fixture author email");
        let mut index = repo.index().expect("open fixture index");
        index
            .add_path(Path::new("README.md"))
            .expect("stage fixture file");
        index.write().expect("write fixture index");
        let tree_id = index.write_tree().expect("write fixture tree");
        let tree = repo.find_tree(tree_id).expect("find fixture tree");
        let signature =
            Signature::now("mars test", "mars-test@example.invalid").expect("fixture signature");
        repo.commit(Some("HEAD"), &signature, &signature, "baseline", &tree, &[])
            .expect("commit fixture baseline");
    }

    #[cfg(unix)]
    fn commit_managed_worktree_assignment_change(worktree_path: &Path, contents: &str) {
        fs::write(worktree_path.join("README.md"), contents).expect("write managed worktree file");
        let repo = crate::git_repository::open(worktree_path).expect("open managed worktree");
        let mut index = repo.index().expect("open managed worktree index");
        index
            .add_path(Path::new("README.md"))
            .expect("stage managed worktree file");
        index.write().expect("write managed worktree index");
        let tree_id = index.write_tree().expect("write managed worktree tree");
        let tree = repo.find_tree(tree_id).expect("find managed worktree tree");
        let parent = repo
            .head()
            .and_then(|head| head.peel_to_commit())
            .expect("find managed worktree parent commit");
        let signature =
            Signature::now("mars test", "mars-test@example.invalid").expect("fixture signature");
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "phase child inner path fixture change",
            &tree,
            &[&parent],
        )
        .expect("commit managed worktree fixture change");
    }

    #[cfg(unix)]
    fn ensure_phase_child_review_schemas(writer: &mut ArtifactRunWriter) {
        const MIN_SCHEMA: &[u8] = b"{\"type\":\"object\"}\n";
        for relative in [
            Path::new("schemas/orchestrator-review-report.schema.json"),
            Path::new("schemas/worker-report.schema.json"),
            Path::new("schemas/auditor-report.schema.json"),
        ] {
            writer
                .write_bytes(
                    relative,
                    MIN_SCHEMA,
                    ArtifactFileDisposition::PrivateEvidence,
                )
                .expect("materialize phase child review schema through artifact writer");
        }
        super::super::schema_artifacts::write_codex_orchestrator_schema(
            writer,
            Path::new("schemas/orchestrator-review-report.codex-output.schema.json"),
        )
        .expect("materialize Codex child review schema");
        super::super::schema_artifacts::write_codex_worker_schema(
            writer,
            Path::new("schemas/worker-report.codex-output.schema.json"),
        )
        .expect("materialize Codex worker schema");
        super::super::schema_artifacts::write_codex_auditor_schema(
            writer,
            Path::new("schemas/auditor-report.codex-output.schema.json"),
        )
        .expect("materialize Codex auditor schema");
    }

    #[cfg(unix)]
    fn apply_fake_simulation_child_containment(
        command: &ExternalAgentCommand,
        run: &mut ExternalAgentRun,
    ) {
        run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
            crate::process_runner::ContainmentBackend::SystemdUserService,
        ));
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(
            crate::process_runner::SideEffectConfinementProfileKind::ExternalCodex,
        ));
        run.publishable = true;
        run.program_trust = ExternalProgramTrust::TrustedSystemCodex;
        run.codex_permissions = Some(crate::external_agent::CodexPermissionEvidence {
            codex_version: "0.142.3".to_string(),
            minimum_version: "0.138.0".to_string(),
            permission_profile: "mars_external_codex".to_string(),
            workspace_access: command.workspace_access,
            network_enabled: false,
            argv_digest: "fixture-digest".to_string(),
            executable_identity: "fixture-identity".to_string(),
        });
    }

    #[test]
    fn leased_child_head_change_after_preparation_refuses_before_model_invocation() {
        skip_without_containment!();
        let temp = tempfile::tempdir().expect("temporary source-base fixture");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize source-base fixture repository");
        fs::write(repo.join("README.md"), "source PR head\n").expect("write fixture file");
        commit_fixture_repository(&repo);
        let expected = current_head_oid(&repo).expect("authenticated source head");
        fs::write(repo.join("README.md"), "primary head after PR branched\n")
            .expect("move primary fixture content");
        let primary_repo = crate::git_repository::open(&repo).expect("open primary fixture");
        let mut index = primary_repo.index().expect("primary index");
        index
            .add_path(Path::new("README.md"))
            .expect("stage primary change");
        index.write().expect("write primary index");
        let tree_id = index.write_tree().expect("primary tree");
        let tree = primary_repo.find_tree(tree_id).expect("find primary tree");
        let signature =
            Signature::now("mars test", "mars-test@example.invalid").expect("primary signature");
        let source_parent = primary_repo.find_commit(expected).expect("source parent");
        let primary_head = primary_repo
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "primary moved",
                &tree,
                &[&source_parent],
            )
            .expect("commit different primary head");
        assert_ne!(primary_head, expected);
        let manager = WorktreeManager::new(&repo);
        let cleanliness = manager
            .acquire_repository_cleanliness()
            .expect("source cleanliness capability");
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "leased-source-child".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "source-base late lease check".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![assignment.clone()],
        };
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let assignment_metadata = AssignmentMetadata::new();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("late-source-base-refusal").expect("fixture run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Fake,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "late-source-base-refusal".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "late-source-base-test",
        )
        .expect("reserve source-base artifacts");
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let sync_store = SyncStore::open(&repo).expect("open fixture sync store");
        let semantic_store = SemanticIntentStore::open(&repo).expect("open fixture semantic store");
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let field_guide = SupervisorFieldGuidePrompt::empty().expect("fixture field guide");
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("fixture budget ledger");
        let runtime_model_catalog = RuntimeModelCatalog::LocalDeterministicFake;
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner_calls = std::sync::atomic::AtomicUsize::new(0);
        let runner = |_command: &ExternalAgentCommand,
                      _cancellation: &ProcessCancellation,
                      _review: Option<ExternalPreActionReviewRuntime<'_>>| {
            runner_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            panic!("source-base refusal must occur before the external runner")
        };
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::BoundSourceHead(&cleanliness, expected),
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: AssignmentBudgetPolicy::default(),
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = match prepare_assignment_execution(&context, &mut outcome)
            .expect("prepare managed source-bound child")
        {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => panic!("preflight refused equal head"),
        };
        assert_eq!(
            current_head_oid(&preflight.worktree.path).unwrap(),
            expected
        );
        assert_eq!(preflight.child_base_head, expected);
        assert_eq!(current_head_oid(&repo).unwrap(), primary_head);
        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        fs::create_dir_all(&dirs.schemas).expect("create schema directory");
        fs::write(&auditor_schema_path, "{\"type\":\"object\"}\n")
            .expect("materialize auditor schema");
        let prepared = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )
        .expect("prepare child and reserve budget")
        {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => panic!("equal head refused preparation"),
        };
        assert_eq!(budget_ledger.report().unwrap().active_reservations, 1);
        let child_repo = crate::git_repository::open(&preflight.worktree.path)
            .expect("open leased child repository");
        fs::write(
            preflight.worktree.path.join("README.md"),
            "changed after preparation\n",
        )
        .expect("change leased child after preparation");
        let mut index = child_repo.index().expect("child index");
        index
            .add_path(Path::new("README.md"))
            .expect("stage child change");
        index.write().expect("write child index");
        let tree_id = index.write_tree().expect("write child tree");
        let tree = child_repo.find_tree(tree_id).expect("read child tree");
        let parent = child_repo
            .find_commit(expected)
            .expect("source head commit");
        let signature =
            Signature::now("mars test", "mars-test@example.invalid").expect("fixture signature");
        child_repo
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "late child change",
                &tree,
                &[&parent],
            )
            .expect("move leased child head");
        assert_ne!(
            current_head_oid(&preflight.worktree.path).unwrap(),
            expected
        );
        assert_eq!(current_head_oid(&repo).unwrap(), primary_head);
        let error = match dispatch_and_collect_child_attempt(
            &context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            1,
            prepared,
        ) {
            Err(error) => error,
            Ok(_) => panic!("late leased child HEAD mismatch must refuse invocation"),
        };
        assert!(format!("{error:#}").contains("source_head_not_execution_base"));
        assert_eq!(runner_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(outcome.command_records.is_empty());
        assert!(outcome.assignment_failed);
        assert!(outcome
            .gate_tracker
            .as_ref()
            .unwrap()
            .denials
            .iter()
            .any(|denial| { denial.context.owner == "source_head_not_execution_base" }));
        let budget = budget_ledger
            .report()
            .expect("settled unstarted reservation");
        assert_eq!(budget.active_reservations, 0);
        assert_eq!(budget.consumed.tokens, 0);
        assert_eq!(budget.reserved.tokens, 0);
    }

    fn unused_external_runner(
        _command: &ExternalAgentCommand,
        _cancellation: &ProcessCancellation,
        _review: Option<ExternalPreActionReviewRuntime<'_>>,
    ) -> ExternalAgentRun {
        panic!("fake-runtime phase fixture must not invoke the external runner")
    }

    #[cfg(target_os = "linux")]
    fn bind_local_assignment_sink_fixture(
        command: &mut ExternalAgentCommand,
        program_name: &str,
    ) -> Result<(tempfile::TempDir, PathBuf)> {
        let temp = tempfile::tempdir()?;
        let marker = temp.path().join("child-process-started");
        let agent = temp.path().join(program_name);
        fs::write(
            &agent,
            format!(
                "#!/bin/sh\nwhile IFS= read -r _line; do\n    :\ndone\ntouch '{}'\nexit 0\n",
                marker.display()
            ),
        )?;
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o700))?;
        let incoming = temp.path().join("incoming");
        fs::create_dir(&incoming)?;
        fs::set_permissions(&incoming, fs::Permissions::from_mode(0o700))?;
        let program = fs::canonicalize(&agent)?;
        command.program = program;
        command.json_log = incoming.join("events.jsonl");
        command.output_last_message = incoming.join("last-message.txt");
        command.machine_global_retention = None;
        command.output_schema = None;
        command.read_only_input_files.clear();
        command.worker_journal_artifacts.clear();
        command.environment_requirements.clear();
        Ok((temp, marker))
    }

    #[cfg(target_os = "linux")]
    fn assert_assignment_sink_refused(
        report: &ExternalAgentRun,
        marker: &Path,
        cause: crate::mutation_taxonomy::AssignmentProcessLaunchGrantError,
    ) {
        assert!(
            !marker.exists(),
            "assignment process launch must not spawn: {:?}",
            report.error
        );
        assert!(!report.stdout.target_launch_attempted);
        assert!(
            report.error.as_deref().is_some_and(|error| {
                error.contains("assignment process launch grant failed closed")
                    && error.contains(cause.cause_id())
            }),
            "unexpected refusal: {:?}",
            report.error
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn review_lens_execution_boundary_hides_primary_and_child_roots_from_hostile_process(
    ) -> Result<()> {
        skip_without_containment!(ok);
        const CHILD_ENV: &str = "MARS_TEST_REVIEW_LENS_BOUNDARY_CHILD";
        const PRIMARY_SECRET_ENV: &str = "MARS_TEST_REVIEW_LENS_PRIMARY_SECRET";
        const CHILD_SECRET_ENV: &str = "MARS_TEST_REVIEW_LENS_CHILD_SECRET";
        const SCHEMA_ENV: &str = "MARS_TEST_REVIEW_LENS_SCHEMA";

        if std::env::var_os(CHILD_ENV).is_some() {
            for environment_name in [PRIMARY_SECRET_ENV, CHILD_SECRET_ENV] {
                let secret = PathBuf::from(
                    std::env::var_os(environment_name)
                        .with_context(|| format!("missing hostile probe {environment_name}"))?,
                );
                assert!(
                    fs::read_to_string(&secret).is_err(),
                    "review lens process read hidden root {}",
                    secret.display()
                );
            }
            let schema = PathBuf::from(
                std::env::var_os(SCHEMA_ENV).context("missing hostile probe schema path")?,
            );
            assert_eq!(fs::read_to_string(schema)?, "{\"type\":\"object\"}\n");
            return Ok(());
        }

        let test_binary = std::env::current_exe()?;
        let test_output_root = test_binary
            .parent()
            .and_then(Path::parent)
            .context("test binary omitted its target output root")?;
        let temp = tempfile::tempdir_in(test_output_root)?;
        let primary_root = temp.path().join("primary");
        let child_root = temp.path().join("child");
        for root in [&primary_root, &child_root] {
            fs::create_dir(root)?;
        }
        let primary_secret = primary_root.join("primary-secret.txt");
        let child_secret = child_root.join("child-secret.txt");
        fs::write(&primary_secret, "PRIMARY_SECRET_MUST_BE_HIDDEN\n")?;
        fs::write(&child_secret, "CHILD_SECRET_MUST_BE_HIDDEN\n")?;

        let schema_root = primary_root.join("schemas");
        fs::create_dir(&schema_root)?;
        let authoritative_schema = schema_root.join("auditor-report.schema.json");
        let codex_schema = codex_output_schema_path(&authoritative_schema)?;
        fs::write(&authoritative_schema, "{\"title\":\"authoritative\"}\n")?;
        fs::write(&codex_schema, "{\"type\":\"object\"}\n")?;
        let scope_workspace = create_review_lens_scope_workspace()?;
        let schema = materialize_review_lens_auditor_schema_input(
            &authoritative_schema,
            scope_workspace.path(),
            SupervisorRuntime::Codex,
        )?;
        let prompt = scope_workspace.path().join("prompt.md");
        fs::write(&prompt, "Attempt hostile access to omitted lens inputs.\n")?;
        let command = bind_runtime_read_only_schema_files(
            bind_runtime_output_schema(
                ExternalAgentCommand::codex(
                    "codex",
                    scope_workspace.path(),
                    &prompt,
                    scope_workspace.path().join("events.jsonl"),
                    scope_workspace.path().join("report.json"),
                    Duration::from_secs(10),
                ),
                SupervisorRuntime::Codex,
                &schema,
            )?,
            SupervisorRuntime::Codex,
            &[&schema],
        );
        let command =
            configure_review_lens_execution_boundary(command, &primary_root, &child_root)?;
        let output_schema = command
            .output_schema
            .as_ref()
            .context("isolated review lens omitted Codex output schema")?;
        assert!(output_schema.starts_with(scope_workspace.path()));
        assert!(!output_schema.starts_with(&primary_root));

        let mut profile = crate::process_runner::ExternalCodexProfile::read_only(&command.cwd);
        profile = profile
            .with_visible_read_only_file(output_schema)
            .with_visible_read_only_file(&test_binary);
        for input in &command.read_only_input_files {
            profile = profile.with_visible_read_only_file(input);
        }
        for hidden_root in &command.hidden_roots {
            profile = profile.with_hidden_root(hidden_root);
        }
        let environment = BTreeMap::from([
            (CHILD_ENV.to_string(), "1".to_string()),
            (
                PRIMARY_SECRET_ENV.to_string(),
                primary_secret.display().to_string(),
            ),
            (
                CHILD_SECRET_ENV.to_string(),
                child_secret.display().to_string(),
            ),
            (SCHEMA_ENV.to_string(), output_schema.display().to_string()),
        ]);
        let output = match run_process(
            ProcessSpec::direct(
                "review lens hostile hidden-root probe",
                std::env::current_exe()?,
                [
                    OsStr::new("--exact"),
                    OsStr::new(
                        "supervise::assignment_execution::decomposition_tests::review_lens_execution_boundary_hides_primary_and_child_roots_from_hostile_process",
                    ),
                ],
                &command.cwd,
                4 * 1024,
            )
            .with_environment(EnvironmentMode::InheritAndSet(environment))
            .with_stdin(StdinMode::Null)
            .with_timeout(Some(Duration::from_secs(30)))
            .with_side_effect_confinement(SideEffectConfinementProfile::ExternalCodex(profile)),
        ) {
            Ok(output) => output,
            Err(error) if crate::process_runner::is_verified_backend_unavailable(&error) => {
                eprintln!("strict sandbox unavailable; hostile lens boundary probe did not launch");
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };

        assert!(
            output.status.is_some_and(|status| status.success()),
            "hostile boundary process failed: {output:#?}"
        );
        assert!(output.safety_evidence_verified());
        assert_eq!(
            fs::read_to_string(primary_secret)?,
            "PRIMARY_SECRET_MUST_BE_HIDDEN\n"
        );
        assert_eq!(
            fs::read_to_string(child_secret)?,
            "CHILD_SECRET_MUST_BE_HIDDEN\n"
        );
        Ok(())
    }

    #[test]
    fn extracted_assignment_units_are_directly_exercised_in_phase_order() {
        exercise_captured_child_boundary("ordinary");
    }

    #[test]
    fn captured_child_boundary_ordinary_collection_rejects_malformed_output() {
        exercise_captured_child_boundary("malformed");
    }

    #[test]
    fn captured_child_boundary_drop_retains_unimported_scratch_and_settled_budget() {
        exercise_captured_child_boundary("drop");
    }

    #[test]
    fn parent_lens_budget_interruption_is_not_child_repair() {
        exercise_captured_child_boundary("lens-budget");
    }

    #[test]
    fn parent_lens_untyped_failure_is_not_child_repair() {
        exercise_captured_child_boundary("lens-untyped");
        exercise_captured_child_boundary("lens-absent");
        exercise_captured_child_boundary("lens-legacy-absent");
    }

    #[test]
    fn parent_lens_invalid_typed_report_is_not_child_repair() {
        exercise_captured_child_boundary("lens-invalid");
    }

    #[test]
    fn parent_lens_explicit_substantive_rejections_keep_their_kind() {
        exercise_captured_child_boundary("lens-implementation");
        exercise_captured_child_boundary("lens-implementation-succeeded");
        exercise_captured_child_boundary("lens-evidence");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn depth_three_planning_quorum_enters_evidence_only_reaudit() {
        exercise_captured_child_boundary("lens-planning-evidence");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn depth_three_planning_quorum_persists_exhausted_parent_rejection() {
        exercise_captured_child_boundary("lens-planning-evidence-exhausted");
        exercise_captured_child_boundary("lens-planning-implementation-exhausted");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn depth_three_planning_retry_history_attributes_terminal_implementation_defect() {
        exercise_captured_child_boundary("lens-planning-evidence-then-implementation");
    }

    #[test]
    fn capacity_controller_retries_once_then_finishes_with_environment_failure() {
        exercise_captured_child_boundary("capacity-retry");
        exercise_captured_child_boundary("capacity-exhausted");
        exercise_captured_child_boundary("capacity-gate-denial");
    }

    fn exercise_captured_child_boundary(case: &str) {
        use AuditorRejectionKind::{EvidenceQuality, ImplementationDefect};

        let planning_cycles: &[(AuditorRejectionKind, bool)] = match case {
            "lens-planning-evidence" => &[(EvidenceQuality, true)],
            "lens-planning-evidence-exhausted" => &[(EvidenceQuality, false)],
            "lens-planning-implementation-exhausted" => &[(ImplementationDefect, false)],
            "lens-planning-evidence-then-implementation" => {
                &[(EvidenceQuality, true), (ImplementationDefect, false)]
            }
            _ => &[],
        };
        let is_planning = !planning_cycles.is_empty();
        let planning_retry = planning_cycles.iter().any(|&(_, retry)| retry);
        let temp = tempfile::tempdir().expect("temporary phase fixture");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize phase fixture repository");
        fs::write(repo.join("README.md"), "baseline\n").expect("write fixture file");
        commit_fixture_repository(&repo);

        let mut assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: if is_planning {
                "planning"
            } else {
                "phase-child"
            }
            .to_string(),
            phase: if is_planning {
                AssignmentPhase::Planning
            } else {
                AssignmentPhase::Execution
            },
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        if case.starts_with("capacity-") {
            assignment.role = AgentRole::Worker;
            assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        }
        let plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "direct phase exercise".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: u8::from(
                // With a zero correction budget an evidence rejection still
                // escalates; the budgeted correction is covered by
                // evidence_correction_allowed_only_for_budgeted_ordinary_evidence_rejections
                // and reaudit_source_evidence_rejection_gets_one_worker_turn_then_accepts.
                planning_retry
                    || (!is_planning
                        && case.starts_with("lens-")
                        && !case.starts_with("lens-implementation")
                        && !case.starts_with("lens-evidence")),
            ),
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: if is_planning {
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 }
            } else {
                ReviewAggregationPolicy::AllMustAccept
            },
            assignments: vec![assignment.clone()],
        };
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let assignment_metadata = AssignmentMetadata::new();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("direct-assignment-phases").expect("valid fixture run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Fake,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
            budget_overrides: crate::supervise::RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "direct-assignment-phases".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "assignment-phase-test",
        )
        .expect("reserve phase artifacts");
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).expect("open fixture sync store");
        let semantic_store = SemanticIntentStore::open(&repo).expect("open fixture semantic store");
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let field_guide = SupervisorFieldGuidePrompt::empty().expect("empty fixture field guide");
        let budget_ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: (case == "lens-budget").then_some(240_000),
            ..RunBudgetLimits::default()
        })
        .expect("fixture budget ledger");
        // Fake catalog hides the slug; the provisional default (sol) is still
        // configured capability evidence. Runtime-default with no configured
        // model would be refused.
        let runtime_model_catalog = RuntimeModelCatalog::LocalDeterministicFake;
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner = unused_external_runner;
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: AssignmentBudgetPolicy::default(),
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = match prepare_assignment_execution(&context, &mut outcome)
            .expect("direct preflight invocation")
        {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => panic!("preflight unexpectedly completed"),
        };
        assert_eq!(preflight.claim.agent_id, assignment.id);
        assert_eq!(outcome.claim_tokens, vec![preflight.claim.token]);
        if is_planning {
            for (index, &(rejection, retry)) in planning_cycles.iter().enumerate() {
                exercise_planning_parent_rejection_persistence(
                    &context,
                    &mut outcome,
                    &preflight,
                    index + 1,
                    rejection,
                    retry,
                )
                .expect("persist Planning parent rejection");
            }
            return;
        }

        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        fs::create_dir_all(&dirs.schemas).expect("create direct phase schema directory");
        fs::write(&auditor_schema_path, "{\"type\":\"object\"}\n")
            .expect("materialize direct phase auditor schema");
        let prepared = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )
        .expect("direct child preparation invocation")
        {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                panic!("child preparation unexpectedly completed")
            }
        };
        assert!(prepared.attempt_artifacts.prompt_path.exists());
        assert!(!prepared.corrective_retry_used);
        assert_eq!(
            prepared.command.machine_global_retention,
            options.machine_global_retention
        );
        assert!(prepared.command.read_only_input_files.is_empty());
        let mut captured = dispatch_and_capture_child_attempt(
            &context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            1,
            prepared,
        )
        .expect("direct child dispatch invocation");
        assert_eq!(outcome.command_records.len(), 1);
        assert_eq!(budget_ledger.report().unwrap().active_reservations, 0);
        let budget_after_capture = budget_ledger.report().unwrap().consumed;
        let incoming = captured.incoming_scratch.path().to_path_buf();
        let capture = captured.capture_scratch.path().to_path_buf();
        let report_path = run_dir.join(&captured.attempt_artifacts.raw_report_relative);
        assert!(incoming.is_dir());
        assert!(capture.is_dir());
        assert!(
            !report_path.exists(),
            "capture must not import the final report"
        );
        assert_eq!(
            current_head_oid(&preflight.worktree.path).unwrap(),
            preflight.child_base_head
        );
        if case == "drop" {
            drop(captured);
            assert!(incoming.is_dir());
            assert!(capture.is_dir());
            assert!(!report_path.exists());
            assert_eq!(budget_ledger.report().unwrap().active_reservations, 0);
            assert_eq!(
                budget_ledger.report().unwrap().consumed,
                budget_after_capture
            );
            return;
        }
        if case == "malformed" {
            captured.external_run.output_last_message = Some(b"not a report".to_vec());
        }
        let mut collected =
            collect_ordinary_child_attempt(&context, &mut outcome, &preflight, captured)
                .expect("ordinary collection after capture");
        assert_eq!(
            budget_ledger.report().unwrap().consumed,
            budget_after_capture
        );
        assert_eq!(
            outcome.command_records.len(),
            1,
            "collection must not redispatch or account twice"
        );
        if case == "malformed" {
            assert!(!collected.report_shape_problems.is_empty());
            assert!(report_failed(&collected.attempt_report));
            assert_eq!(
                current_head_oid(&preflight.worktree.path).unwrap(),
                preflight.child_base_head
            );
            return;
        }
        assert!(collected.attempt_containment_verified);
        assert_eq!(outcome.command_records.len(), 1);

        if case.starts_with("capacity-") {
            let command = collected
                ._command
                .clone()
                .with_runtime_adapter(
                    SupervisorRuntime::Vibe,
                    crate::runtime_adapter::RuntimeAdapterConfig::defaults(SupervisorRuntime::Vibe),
                )
                .with_model_selection(Some("fixture-model".into()), None);
            let run = &mut collected.external_run;
            run.exit_code = Some(2);
            run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
                crate::process_runner::ContainmentBackend::SystemdUserService,
            ));
            run.side_effects = Some(SideEffectConfinementEvidence::Verified(
                crate::process_runner::SideEffectConfinementProfileKind::ExternalCodex,
            ));
            run.retain_vibe_fixture_for_test(&command, None, b"")
                .unwrap();
            run.retain_provider_capacity_fixture_for_test(
                br#"{"raw_status_code":429,"code":"3505","error":"backend_out_of_capacity"}"#,
            );
            if case == "capacity-gate-denial" {
                run.retain_gate_denial_for_test(
                    GateDenial::from_destructive_active_claim_intersection(
                        "capacity-cleanup",
                        &assignment.id,
                        crate::protected_path::DeclaredPathCoordinate::new(
                            "runtime",
                            Path::new("output").join("staging"),
                        )
                        .unwrap(),
                        crate::protected_path::DeclaredPathCoordinate::new("runtime", "output")
                            .unwrap(),
                    )
                    .unwrap(),
                );
            }
            collected.attempt_report = environment_blocked_child_report(
                &assignment,
                &assignment_metadata,
                Path::new("capacity-report.json"),
                run,
                &command,
                SupervisorRuntime::Vibe,
            );
            collected.environment_blocked = true;
            // The fixture replaces the captured fake run above; retain the
            // corresponding supervisor record just as a real dispatch does.
            outcome.command_records[0] = command_record_from_external_for_runtime(
                &collected.external_run,
                &command,
                SupervisorRuntime::Vibe,
            );
            collected._command = command;
            let mut used = case == "capacity-exhausted";
            let disposition = decide_child_attempt(
                &context,
                &mut outcome,
                &preflight,
                options.run_id.as_str(),
                if used { 2 } else { 1 },
                &mut 1,
                &mut None,
                &mut Vec::new(),
                &mut None,
                &mut used,
                collected,
            )
            .unwrap();
            match disposition {
                ChildAttemptDisposition::Retry => assert_eq!(case, "capacity-retry"),
                ChildAttemptDisposition::Finish {
                    report,
                    gate_terminal,
                    ..
                } => {
                    assert!(matches!(
                        case,
                        "capacity-exhausted" | "capacity-gate-denial"
                    ));
                    assert!(gate_terminal);
                    assert!(report_failed(&report));
                    assert!(report.environment_failures[0].summary.contains("3505"));
                }
            }
            assert_eq!(used, case != "capacity-gate-denial");
            return;
        }

        let mut structural_attempt = 1;
        let mut retry_feedback = None;
        let mut attempt_history = Vec::new();
        let mut warning_streak = None;
        let mut child_report = match decide_child_attempt(
            &context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            1,
            &mut structural_attempt,
            &mut retry_feedback,
            &mut attempt_history,
            &mut warning_streak,
            &mut false,
            collected,
        )
        .expect("direct child gate invocation")
        {
            ChildAttemptDisposition::Finish {
                report,
                containment_verified,
                gate_terminal,
            } => {
                assert!(containment_verified);
                assert!(!gate_terminal);
                report
            }
            ChildAttemptDisposition::Retry => panic!("child gate unexpectedly retried"),
        };
        assert_eq!(attempt_history.len(), 1);

        let final_report_relative = PathBuf::from("reports").join("phase-child.json");
        let final_report_path = dirs.reports.join("phase-child.json");
        with_supervisor_artifacts(&artifacts, |writer, _| {
            write_child_report(writer, &final_report_relative, &child_report)
        })
        .expect("write interim child report");
        let mut auditor_attempt = 0;
        let lens = plan.review_lenses[0].clone();
        let output_report = serde_json::to_string(&child_report).expect("serialize child report");
        let expected_request = build_review_lens_request(
            &lens,
            ReviewLensRequestSources {
                child_transcript: "direct phase transcript",
                diff: "direct phase diff",
                output_report: &output_report,
            },
        )
        .expect("build direct phase review request");
        let required_coverage = ReviewCoverageRequirement {
            worker_ids: assignment
                .worker_assignments
                .iter()
                .map(|worker| worker.id.clone())
                .collect(),
            paths: assignment.assigned_paths.clone(),
        };
        let prepared_auditor = match prepare_parent_auditor(
            &context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            &mut child_report,
            &mut auditor_attempt,
            ParentAuditorLensExecution {
                budget_policy: &context.budget_policy,
                lens: &lens,
                lens_index: 0,
                expected_request: &expected_request,
                required_coverage: &required_coverage,
            },
        )
        .expect("direct auditor preparation invocation")
        {
            ParentAuditorPreparation::Ready(prepared) => prepared,
            ParentAuditorPreparation::AssignmentComplete => {
                panic!("auditor preparation unexpectedly completed assignment")
            }
            ParentAuditorPreparation::GateComplete { .. } => {
                panic!("auditor preparation unexpectedly terminalized gate")
            }
        };
        assert_eq!(auditor_attempt, 1);
        assert!(prepared_auditor.auditor_artifacts.prompt_path.exists());
        assert_eq!(
            prepared_auditor.auditor_command.machine_global_retention,
            options.machine_global_retention
        );
        let mut review_cost_binding = ParentWorkerAttemptReviewCostBinding::bind(
            &assignment.id,
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        review_cost_binding.begin_stacked_parent_review_lenses(1);
        let mut auditor_dispatch_frame = ParentAuditorDispatchFrame {
            journal_parent_id: options.run_id.as_str(),
            auditor_attempt,
            review_cost_binding: &mut review_cost_binding,
        };
        let auditor_collection = dispatch_and_collect_parent_auditor(
            &context,
            &mut outcome,
            &preflight,
            &mut child_report,
            prepared_auditor,
            &mut auditor_dispatch_frame,
        )
        .expect("direct auditor dispatch invocation");
        assert_eq!(review_cost_binding.parent_auditor_invocation_count(), 1);
        assert!(review_cost_binding.review_total_microunits().is_none());
        assert!(auditor_collection.containment_verified);
        assert_eq!(child_report.audit_reports.len(), 1);

        let mut parent_auditor_reports = vec![auditor_collection.auditor_report];
        if case.starts_with("lens-") {
            // Replay two admitted accepts and a third lens that either rejects
            // explicitly or fails before a usable report is admitted.
            let template = child_report.audit_reports[0].clone();
            child_report.audit_reports.clear();
            parent_auditor_reports.clear();
            let mut requests = Vec::new();
            let mut verdicts = Vec::new();
            for (index, lens) in plan.review_lenses.iter().enumerate() {
                let request = build_review_lens_request(
                    lens,
                    ReviewLensRequestSources {
                        child_transcript: "retained child transcript",
                        diff: "retained diff",
                        output_report: &output_report,
                    },
                )
                .unwrap();
                let mut report = template.clone();
                report.id = review_lens_auditor_id(&assignment, index);
                report.accepted = index < 2;
                report.rejected = index == 2 && case != "lens-implementation";
                report.status = if index < 2 || case == "lens-implementation-succeeded" {
                    ReviewStatus::Succeeded
                } else if case == "lens-budget" {
                    ReviewStatus::Missing
                } else if case == "lens-invalid" {
                    ReviewStatus::Failed
                } else {
                    ReviewStatus::Rejected
                };
                report.rejection_kind = if index < 2 {
                    None
                } else {
                    match case {
                        "lens-implementation"
                        | "lens-implementation-succeeded"
                        | "lens-invalid" => Some(AuditorRejectionKind::ImplementationDefect),
                        "lens-evidence" => Some(AuditorRejectionKind::EvidenceQuality),
                        _ => None,
                    }
                };
                let verdict = if index < 2 {
                    ReviewLensVerdictStatus::Accept
                } else if matches!(
                    case,
                    "lens-implementation" | "lens-implementation-succeeded" | "lens-evidence"
                ) {
                    ReviewLensVerdictStatus::Reject
                } else {
                    ReviewLensVerdictStatus::ProceduralFailure
                };
                if index == 2 && case == "lens-implementation-succeeded" {
                    let admitted = review_lens_verdict_from_auditor(
                        lens,
                        &request,
                        &report.id,
                        &report,
                        report.commands_run.last().unwrap(),
                        None,
                        false,
                    )
                    .unwrap();
                    assert_eq!(admitted.verdict, ReviewLensVerdictStatus::Reject);
                    verdicts.push(admitted);
                } else {
                    verdicts.push(
                        ReviewLensVerdict::for_lens(
                            lens,
                            request.request_binding.clone(),
                            verdict,
                            ReviewLensCoverage {
                                worker_ids: required_coverage.worker_ids.clone(),
                                paths: required_coverage.paths.clone(),
                            },
                            if verdict == ReviewLensVerdictStatus::ProceduralFailure {
                                Vec::new()
                            } else {
                                vec![(
                                    ReviewLensEvidenceKind::ModelReview,
                                    "admitted report".into(),
                                )]
                            },
                        )
                        .unwrap(),
                    );
                }
                requests.push(request);
                if index < 2 || case != "lens-absent" {
                    child_report.audit_reports.push(report.clone());
                    parent_auditor_reports.push(report);
                }
            }
            let aggregate = aggregate_active_parent_review_lenses(
                &plan,
                &requests,
                required_coverage.clone(),
                verdicts,
            )
            .unwrap();
            assert_eq!(aggregate.validated_accepts, 2);
            if case == "lens-implementation-succeeded" {
                assert_eq!(aggregate.decision, ReviewAggregationDecision::Reject);
            }
            assert_eq!(
                aggregate.rejected_lenses,
                usize::from(matches!(
                    case,
                    "lens-implementation" | "lens-implementation-succeeded" | "lens-evidence"
                ))
            );
            child_report.review_lens_aggregate = Some(aggregate);
            if case == "lens-legacy-absent" {
                child_report.review_lens_aggregate = None;
                child_report.audit_reports.clear();
                parent_auditor_reports.clear();
                child_report.files_changed = assignment.assigned_paths.clone();
            }
            child_report.accepted = false;
            child_report.rejected = true;
            child_report.status = ReviewStatus::Failed;
            if case == "lens-legacy-absent" {
                // The eligible child reached review; legacy validation must
                // refuse its wholly absent auditor before accepting it.
                child_report.accepted = true;
                child_report.rejected = false;
                child_report.status = ReviewStatus::Succeeded;
            }
            if case == "lens-budget" {
                let admission = budget_ledger
                    .reserve(BudgetReservationRequest {
                        role: AgentRole::Auditor,
                        tokens: 4_000,
                        cost_usd: None,
                    })
                    .unwrap();
                let reservation = admission.reservation().unwrap();
                budget_ledger
                    .live_token_grant(reservation.id)
                    .unwrap()
                    .unwrap()
                    .exhaust();
                budget_ledger
                    .reconcile(
                        reservation.id,
                        UsageMeasurement::Estimated {
                            tokens: 14_887,
                            cost_usd: None,
                        },
                    )
                    .unwrap();
                child_report.commands_run.push(
                    serde_json::from_value(serde_json::json!({
                        "command": ["codex", "app-server"], "cwd": "review",
                        "exit_code": 255, "status": "failed", "timeout_seconds": 1200,
                        "duration_ms": 21496, "timed_out": false,
                        "error": "remaining token grant exhausted"
                    }))
                    .unwrap(),
                );
            }
        }
        let budget_before_gate = budget_ledger.report().unwrap();
        let (child_report, candidate, containment_verified) = match decide_parent_auditor_gate(
            &context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            &final_report_path,
            true,
            false,
            false,
            auditor_collection.containment_verified,
            auditor_collection.primary_integrity_failed,
            auditor_collection.sandbox_denied,
            auditor_collection.environment_blocked,
            None,
            child_report,
            &parent_auditor_reports,
            std::slice::from_ref(&auditor_collection.command_record),
            &mut retry_feedback,
        )
        .expect("direct auditor gate invocation")
        {
            ParentAuditorGateDisposition::Complete {
                report,
                candidate,
                containment_verified,
            } => (report, candidate, containment_verified),
            ParentAuditorGateDisposition::Retry { .. } => {
                panic!("auditor gate unexpectedly retried")
            }
        };
        if case.starts_with("lens-") {
            assert!(!child_report.accepted);
            assert!(child_report.rejected);
            assert_eq!(child_report.gate_denials.len(), 1);
            let denial = &child_report.gate_denials[0];
            assert_eq!(
                denial.route,
                crate::gate_denial::GateDenialRoute::ChildController
            );
            if case == "lens-budget" {
                assert_eq!(
                    denial.reason,
                    GateDenialReason::BudgetAdmission {
                        denial: BudgetAdmissionDenial::HardTokenCeiling,
                    }
                );
                assert_eq!(
                    denial.next_safe_operation,
                    crate::gate_denial::NextSafeOperation::ReviewRunBudgetAndStartNewRun
                );
                assert_eq!(denial.retryability, GateRetryability::NotRetryable);
                assert!(!budget_before_gate.new_dispatch_allowed);
            } else {
                let rejection = if case.starts_with("lens-implementation") {
                    AuditorRejectionKind::ImplementationDefect
                } else {
                    AuditorRejectionKind::EvidenceQuality
                };
                assert_eq!(denial.reason, GateDenialReason::AuditorRepair { rejection });
                assert_eq!(
                    denial.next_safe_operation,
                    if case.starts_with("lens-implementation") {
                        crate::gate_denial::NextSafeOperation::RepairAuditorFindings
                    } else {
                        crate::gate_denial::NextSafeOperation::EvidenceOnlyReaudit
                    }
                );
            }
            if !matches!(
                case,
                "lens-implementation" | "lens-implementation-succeeded" | "lens-evidence"
            ) {
                assert!(denial.context.paths.is_empty());
                assert_eq!(
                    parent_terminal_rejection_class(
                        &child_report,
                        assignment.phase,
                        &parent_auditor_reports,
                        std::slice::from_ref(&auditor_collection.command_record),
                    ),
                    crate::selection::FailureClass::Unknown
                );
                assert!(!parent_terminal_reject_is_attributable(
                    &child_report,
                    false,
                    false,
                    false,
                    false
                ));
            }
            assert!(retry_feedback.is_none());
            let mut budget_after_gate = budget_ledger.report().unwrap();
            budget_after_gate.elapsed_seconds = budget_before_gate.elapsed_seconds;
            assert_eq!(budget_after_gate, budget_before_gate);
            assert_eq!(outcome.gate_tracker.as_ref().unwrap().used, 0);
        }
        assert!(containment_verified);
        publish_assignment_report(
            &context,
            &mut outcome,
            &preflight,
            None,
            options.run_id.as_str(),
            &final_report_relative,
            &final_report_path,
            child_report,
            candidate,
            containment_verified,
        )
        .expect("direct final publication invocation");
        assert!(outcome.report.is_some());
        assert_eq!(outcome.command_records.len(), 2);
        assert!(!outcome.external_containment_failed);
    }

    #[test]
    fn parent_gate_complete_persists_trusted_grok_review_cost_on_worker_attempt_row() {
        use crate::mutation_taxonomy::AssignmentProcessLaunchKind;

        const REVIEW_COST_MICROUNITS: u64 = 41;
        const FIXTURE_MODEL_ID: &str = "grok-parent-review-cost-fixture";
        let _capability = crate::supervise::model_policy::install_test_fixture_models(&[(
            FIXTURE_MODEL_ID,
            crate::supervise::model_policy::ModelCapabilityClass::CriticalJudgment,
        )])
        .expect("install grok-parent-review-cost-fixture capability overlay");

        let temp = tempfile::tempdir().expect("temporary phase fixture");
        let grok_bin = temp.path().join("bin").join("grok");
        fs::create_dir_all(grok_bin.parent().expect("grok bin parent"))
            .expect("create grok bin directory");
        fs::write(&grok_bin, "fixture-grok-binary\n").expect("write grok fixture binary");
        let (_grok_environment_lock, _grok_environment_guard) =
            GrokBinaryEnvironmentGuard::install(&grok_bin);
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize phase fixture repository");
        fs::write(repo.join("README.md"), "baseline\n").expect("write fixture file");
        commit_fixture_repository(&repo);

        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "phase-child".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "parent review cost gate wiring".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![assignment.clone()],
        };
        let mut auditor_selection = configured_role_model_selection(&plan, AgentRole::Auditor);
        auditor_selection.model = Some(FIXTURE_MODEL_ID.into());
        plan.role_models
            .insert(AgentRole::Auditor, auditor_selection);
        if let ReviewLensBackendConfig::Model { model, .. } = &mut plan.review_lenses[0].backend {
            *model = FIXTURE_MODEL_ID.to_string();
        } else {
            panic!("parent review cost fixture requires a model-backed first lens");
        }
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let assignment_metadata = AssignmentMetadata::new();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("parent-gate-review-cost").expect("valid fixture run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Fake,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
            budget_overrides: crate::supervise::RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "parent-gate-review-cost".to_string(),
            }),
        };
        #[cfg(target_os = "linux")]
        let (_review_fixture, review_initial_decisions, review_auditor_binding) = {
            use super::super::prior_input::{bind_operator_prior_data, OperatorPriorSnapshot};
            use std::io::Write;

            let mut metadata = SupervisorPlanMetadata::default();
            let policy = super::bind_assessed_injected_plan(&plan, &repo, &mut metadata)
                .expect("bind parsed assessment and frozen policy for Grok parent review");
            let frozen = metadata
                .resolved_routing_policy
                .as_ref()
                .expect("review frozen policy");
            let assessment = metadata
                .task_routing_assessment
                .as_ref()
                .expect("review parsed assessment");
            assessment
                .validate_for_task(frozen, &plan.task)
                .expect("validate real review task assessment");
            let base = super::super::selection_bridge::base_selector_priors_with_terminal_worker_economics()
                .expect("retained selector prior evidence");
            let mut prior = base
                .models
                .iter()
                .find(|row| {
                    base.measured_authority_eligibility(
                        &row.model,
                        crate::selection::AuthorityRole::ReviewAuditor,
                    ) == crate::selection::MeasuredAuthorityEligibility::Eligible
                        && row.class_fit.iter().any(|fit| {
                            fit.task_class == "review_gate"
                                && (row.strong_gate_fallback_efforts.contains(&fit.effort)
                                    || row.authority_evidence.iter().any(|evidence| {
                                        evidence.role
                                            == crate::selection::AuthorityRole::ReviewAuditor
                                            && evidence.task_class == "review_gate"
                                            && evidence.effort == fit.effort
                                    }))
                        })
                })
                .cloned()
                .expect("retained eligible ReviewAuditor profile");
            // ONE synthetic alias retains the original evidence, samples, quality,
            // effort menu and prohibitions. No live Grok model or billing assertion.
            prior.runtime = "grok".to_string();
            prior.model = FIXTURE_MODEL_ID.to_string();
            prior.source_id = "synthetic-grok-parent-review-cost-fixture".to_string();
            prior.prior_scope = "nonlive parent-review cost attribution fixture only".to_string();
            prior.limitations.push(
                "synthetic alias; not measured Grok capability, live entitlement or billing"
                    .to_string(),
            );
            let mut advertised_efforts = Vec::new();
            for fit in &prior.class_fit {
                if fit.task_class != "review_gate" {
                    continue;
                }
                let effort = fit.effort;
                if !(prior.strong_gate_fallback_efforts.contains(&effort)
                    || prior.authority_evidence.iter().any(|evidence| {
                        evidence.role == crate::selection::AuthorityRole::ReviewAuditor
                            && evidence.task_class == "review_gate"
                            && evidence.effort == effort
                    }))
                {
                    continue;
                }
                let parsed =
                    ReasoningEffort::parse(effort.as_str()).expect("catalog review-gate effort");
                if !advertised_efforts.contains(&parsed) {
                    advertised_efforts.push(parsed);
                }
            }
            assert!(
                !advertised_efforts.is_empty(),
                "retained ReviewAuditor profile must advertise a review-gate effort menu"
            );
            let snapshot = OperatorPriorSnapshot {
                public_benchmarks: Vec::new(),
                schema_version: 1,
                dataset_id: "synthetic-grok-review-cost-prior".to_string(),
                revision: format!("{}+synthetic-grok-review-cost", base.revision),
                published_on: base.published_on.clone(),
                models: vec![prior],
                capability_policy: super::super::model_policy::ModelCapabilityPolicy {
                    id: "synthetic-grok-review-cost-capability".to_string(),
                    version: 1,
                    source: "nonlive review-cost fixture only".to_string(),
                    models: vec![super::super::model_policy::ModelCapabilityEvidence {
                        model: FIXTURE_MODEL_ID.to_string(),
                        capability:
                            super::super::model_policy::ModelCapabilityClass::CriticalJudgment,
                        eligible: true,
                        evidence: "synthetic fixture only; not live Grok capability evidence"
                            .to_string(),
                        as_of: base.published_on.clone(),
                    }],
                },
            };
            let relative = Path::new(".git/synthetic-grok-review-cost-prior.json");
            let mut prior_file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(repo.join(relative))
                .expect("exclusive fixture prior file");
            prior_file
                .write_all(&serde_json::to_vec(&snapshot).expect("serialize fixture prior"))
                .expect("write fixture prior");
            drop(prior_file);
            let prior_guard = bind_operator_prior_data(&repo, relative)
                .expect("bind labelled synthetic review prior");
            let account_guard = super::super::scheduler::install_selected_grok_review_fixture(
                &temp,
                FIXTURE_MODEL_ID,
                &advertised_efforts,
            )
            .expect("hold genuine synthetic selected Grok registry");
            let observation = super::super::scheduler::account_observation_for_launch_runtime(
                SupervisorRuntime::Grok,
                Some(options.run_id.as_str()),
            )
            .expect("observe and normally freeze this run's Grok account")
            .expect("selected Grok fixture observation");
            let observations = [(SupervisorRuntime::Grok, observation)];
            let admission = SupervisorAdmissionPolicyInput::resolve(
                &repo,
                1,
                metadata.admission,
                options.admission_overrides,
            )
            .expect("resolve actual review admission inputs");
            let objective = resolve_objective_profile(&repo, metadata.objective_profile.as_deref())
                .expect("resolve actual review objective");
            let (selected, provenance) =
                super::super::selection_bridge::select_account_review_auditor_with_assessment(
                    &plan,
                    frozen,
                    &observations,
                    &admission,
                    &objective,
                    Some(assessment),
                )
                .expect("normal assessed Grok Auditor selection");
            let selected = selected.expect("Grok Auditor must pass unchanged selector gates");
            selected
                .validate_binding(&(&observations[0].1.binding).into())
                .expect("current selected account binding");
            assert_eq!(
                provenance.status,
                crate::selection::DecisionStatus::Selected
            );
            assert_eq!(
                &provenance
                    .choice
                    .as_ref()
                    .expect("authentic selected choice")
                    .candidate,
                selected.candidate()
            );
            assert_eq!(selected.candidate().model, FIXTURE_MODEL_ID);
            assert!(
                advertised_efforts
                    .iter()
                    .any(|effort| { effort.as_str() == selected.candidate().effort.as_str() }),
                "selected review effort must be one advertised catalog menu member"
            );
            let runtime =
                super::super::selection_bridge::runtime_from_name(&selected.candidate().runtime)
                    .expect("selected review runtime");
            assert_eq!(runtime, SupervisorRuntime::Grok);
            let selection = RoleModelSelection {
                model: Some(selected.candidate().model.clone()),
                reasoning_effort: Some(selected.candidate().effort.as_str().to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            };
            let decisions = vec![SupervisorSelectionEvent {
                assignment_id: None,
                attempt: 0,
                role: AgentRole::Auditor,
                primary_cause: SupervisorSelectionEventCause::Initial,
                provenance,
            }];
            // Tuple fields restore policy/prior while the account observer is held.
            (
                (policy, prior_guard, account_guard),
                decisions,
                (runtime, selection),
            )
        };
        #[cfg(target_os = "linux")]
        if let ReviewLensBackendConfig::Model {
            backend_id,
            reasoning_effort,
            ..
        } = &mut plan.review_lenses[0].backend
        {
            *backend_id = runtime_name(review_auditor_binding.0).to_string();
            *reasoning_effort = review_auditor_binding.1.reasoning_effort.clone();
        }
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "parent-gate-review-cost-test",
        )
        .expect("reserve phase artifacts");
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).expect("open fixture sync store");
        let semantic_store = SemanticIntentStore::open(&repo).expect("open fixture semantic store");
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let field_guide = SupervisorFieldGuidePrompt::empty().expect("empty fixture field guide");
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("fixture budget ledger");
        let child_budget_policy = AssignmentBudgetPolicy::default();
        let fake_runtime_model_catalog = RuntimeModelCatalog::LocalDeterministicFake;
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let assignment_for_runner = assignment.clone();
        let child_report_for_runner = Mutex::new(OrchestratorReviewReport {
            id: assignment.id.clone(),
            role: AgentRole::ChildOrchestrator,
            assigned_paths: assignment.assigned_paths.clone(),
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            claim_token: None,
            semantic_intent_token: None,
            commands_run: Vec::new(),
            environment_failures: Vec::new(),
            files_changed: vec![PathBuf::from("README.md")],
            validation_results: Vec::new(),
            findings: Vec::new(),
            field_guide_entries: Vec::new(),
            worker_reports: Vec::new(),
            audit_reports: Vec::new(),
            review_lens_aggregate: None,
            decomposition_completions: Vec::new(),
            licensed_breakage_review: None,
            generated_follow_up_tasks: Vec::new(),
            gate_denials: Vec::new(),
            gate_correction_outcomes: Vec::new(),
            accepted: true,
            rejected: false,
            status: ReviewStatus::Succeeded,
            remaining_risk: String::new(),
            next_safe_action: String::new(),
        });
        let grok_runner = {
            let assignment_for_runner = assignment_for_runner.clone();
            let child_report_for_runner = &child_report_for_runner;
            move |command: &ExternalAgentCommand,
                  _cancellation: &ProcessCancellation,
                  _review: Option<ExternalPreActionReviewRuntime<'_>>|
                  -> ExternalAgentRun {
                if command.assignment_process_launch_kind
                    != Some(AssignmentProcessLaunchKind::ParentAuditor)
                {
                    panic!(
                        "unexpected external runner invocation for parent gate review-cost test"
                    );
                }
                let auditor_id = command
                    .agent_lifecycle
                    .as_ref()
                    .map(|identity| identity.task_id.as_str())
                    .expect("parent auditor command identity");
                let child_report = child_report_for_runner
                    .lock()
                    .expect("child report for parent auditor runner");
                let mut fake_auditor_command = command.clone();
                fake_auditor_command.model = None;
                fake_auditor_command.model_provider = None;
                let mut run = deterministic_fake_auditor_run(
                    &fake_auditor_command,
                    auditor_id,
                    &assignment_for_runner,
                    &child_report,
                )
                .expect("deterministic parent auditor output");
                run.grok_acp_parent_evidence =
                    super::super::test_trusted_grok_parent_auditor_external_run(
                        command,
                        REVIEW_COST_MICROUNITS,
                        4_100_000,
                    )
                    .grok_acp_parent_evidence;
                run
            }
        };
        let child_runner = unused_external_runner;
        let child_context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: child_budget_policy,
            admission_commit: None,
            runtime_model_catalog: &fake_runtime_model_catalog,
            cancellation: cancellation.clone(),
            external_runner: &child_runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = match prepare_assignment_execution(&child_context, &mut outcome)
            .expect("parent gate review-cost preflight")
        {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => {
                panic!("preflight unexpectedly completed assignment")
            }
        };
        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        fs::create_dir_all(&dirs.schemas).expect("create schema directory");
        fs::write(&auditor_schema_path, "{\"type\":\"object\"}\n")
            .expect("materialize auditor schema");
        let prepared = match prepare_child_attempt(
            &child_context,
            &mut outcome,
            &child_context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )
        .expect("child preparation")
        {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => panic!("child preparation completed early"),
        };
        let collected = dispatch_and_collect_child_attempt(
            &child_context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            1,
            prepared,
        )
        .expect("child dispatch");
        let attempt_external_run = collected.external_run.clone();
        let mut structural_attempt = 1;
        let mut retry_feedback = None;
        let mut attempt_history = Vec::new();
        let mut warning_streak = None;
        let child_report = match decide_child_attempt(
            &child_context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            1,
            &mut structural_attempt,
            &mut retry_feedback,
            &mut attempt_history,
            &mut warning_streak,
            &mut false,
            collected,
        )
        .expect("child gate")
        {
            ChildAttemptDisposition::Finish { report, .. } => report,
            ChildAttemptDisposition::Retry => panic!("unexpected child retry"),
        };
        *child_report_for_runner.lock().expect("child report lock") = child_report.clone();
        let mut terminal_attempt_outcome = record_child_attempt_outcome_with_account_observe(
            &artifacts,
            &options.run_id,
            &assignment.id,
            1,
            assignment.role,
            &outcome.selection_decisions,
            &child_context.budget_policy.initial_selector_decisions,
            "grok",
            Some("grok-code-fast-1"),
            Some("high"),
            true,
            false,
            SupervisorExecutionRuntime::Verified,
            Some(&attempt_external_run),
            &plan.model_pricing,
            Some(attempt_parent_phase_continuation_from_count(Some(0))),
            child_context
                .budget_policy
                .account_observe_environment_decision(),
            None,
        )
        .expect("record worker attempt outcome");
        let execution_cost_before_persist =
            terminal_attempt_outcome.costs.execution_cost_microunits;
        let final_report_path = dirs.reports.join("phase-child.json");
        let mut grok_budget_policy = AssignmentBudgetPolicy::default();
        #[cfg(not(target_os = "linux"))]
        grok_budget_policy
            .set_selected_runtime_for_test(AgentRole::Auditor, SupervisorRuntime::Grok);
        #[cfg(target_os = "linux")]
        {
            let (runtime, selection) = review_auditor_binding;
            grok_budget_policy.set_selector_binding_for_test(
                AgentRole::Auditor,
                runtime,
                selection,
            );
            grok_budget_policy.initial_selector_decisions = review_initial_decisions;
        }
        let grok_runtime_model_catalog = RuntimeModelCatalog::OperatorDeclared;
        let grok_context = AssignmentExecutionContext {
            index: child_context.index,
            concurrent_mode: child_context.concurrent_mode,
            plan: child_context.plan,
            requested_plan: child_context.requested_plan,
            execution_target: child_context.execution_target,
            budget_config: child_context.budget_config,
            consultant: child_context.consultant,
            assignment_metadata: child_context.assignment_metadata,
            assignment: child_context.assignment,
            evidence_only_reaudit: child_context.evidence_only_reaudit,
            options: child_context.options,
            repo: child_context.repo,
            run_dir: child_context.run_dir,
            dirs: child_context.dirs,
            execution_runtime: child_context.execution_runtime,
            worktree_creation: child_context.worktree_creation,
            manager: child_context.manager,
            reused: child_context.reused,
            sync_store: child_context.sync_store,
            semantic_store: child_context.semantic_store,
            prepared_semantic_token: child_context.prepared_semantic_token,
            prepared_semantic_findings: child_context.prepared_semantic_findings,
            prepared_semantic_signals: child_context.prepared_semantic_signals,
            prepared_semantic_failed: child_context.prepared_semantic_failed,
            assignment_schedule: child_context.assignment_schedule,
            field_guide: child_context.field_guide,
            serial_semantic_warn_intents: child_context.serial_semantic_warn_intents,
            semantic_block_order: child_context.semantic_block_order,
            semantic_block_gate: child_context.semantic_block_gate,
            artifacts: child_context.artifacts,
            budget_ledger: child_context.budget_ledger,
            budget_policy: grok_budget_policy,
            admission_commit: child_context.admission_commit,
            runtime_model_catalog: &grok_runtime_model_catalog,
            cancellation: child_context.cancellation.clone(),
            external_runner: &grok_runner,
        };
        let mut auditor_attempt = 0;
        let lens = plan.review_lenses[0].clone();
        let output_report = serde_json::to_string(&child_report).expect("serialize child report");
        let expected_request = build_review_lens_request(
            &lens,
            ReviewLensRequestSources {
                child_transcript: "parent gate review-cost transcript",
                diff: "parent gate review-cost diff",
                output_report: &output_report,
            },
        )
        .expect("build review request");
        let required_coverage = ReviewCoverageRequirement {
            worker_ids: assignment
                .worker_assignments
                .iter()
                .map(|worker| worker.id.clone())
                .collect(),
            paths: assignment.assigned_paths.clone(),
        };
        let mut child_report_for_gate = child_report.clone();
        let prepared_auditor = match prepare_parent_auditor(
            &grok_context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            &mut child_report_for_gate,
            &mut auditor_attempt,
            ParentAuditorLensExecution {
                budget_policy: &grok_context.budget_policy,
                lens: &lens,
                lens_index: 0,
                expected_request: &expected_request,
                required_coverage: &required_coverage,
            },
        )
        .expect("auditor preparation")
        {
            ParentAuditorPreparation::Ready(prepared) => prepared,
            ParentAuditorPreparation::AssignmentComplete => {
                panic!("auditor preparation completed assignment early")
            }
            ParentAuditorPreparation::GateComplete { .. } => {
                panic!("auditor preparation short-circuited gate")
            }
        };
        let mut review_cost_binding = ParentWorkerAttemptReviewCostBinding::bind(
            &assignment.id,
            1,
            ParentDispatchedReviewCycleSlot::FirstCycle,
        );
        review_cost_binding.begin_stacked_parent_review_lenses(1);
        let mut auditor_dispatch_frame = ParentAuditorDispatchFrame {
            journal_parent_id: options.run_id.as_str(),
            auditor_attempt,
            review_cost_binding: &mut review_cost_binding,
        };
        let auditor_collection = dispatch_and_collect_parent_auditor(
            &grok_context,
            &mut outcome,
            &preflight,
            &mut child_report_for_gate,
            prepared_auditor,
            &mut auditor_dispatch_frame,
        )
        .expect("parent auditor dispatch");
        match decide_parent_auditor_gate(
            &grok_context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            &final_report_path,
            true,
            false,
            false,
            true,
            false,
            false,
            false,
            None,
            child_report_for_gate,
            std::slice::from_ref(&auditor_collection.auditor_report),
            std::slice::from_ref(&auditor_collection.command_record),
            &mut retry_feedback,
        )
        .expect("parent auditor gate")
        {
            ParentAuditorGateDisposition::Complete { .. } => {}
            ParentAuditorGateDisposition::Retry { .. } => panic!("unexpected parent auditor retry"),
        }
        let mut completed_parent_review_cycles = Some(0);
        finalize_parent_review_cycle_attribution_for_worker_attempt(
            &artifacts,
            &review_cost_binding,
            &mut terminal_attempt_outcome,
            &mut completed_parent_review_cycles,
        )
        .expect("finalize review cost on complete path");
        assert_eq!(
            terminal_attempt_outcome.costs.review_cost_microunits,
            Some(REVIEW_COST_MICROUNITS)
        );
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(
            &std::fs::read(
                repo.join(RunArtifactFamily::Supervise.run_root())
                    .join(options.run_id.as_str())
                    .join("selection-attempts/phase-child.attempt-1.json"),
            )
            .expect("read attempt evidence"),
        )
        .expect("decode attempt evidence");
        assert_eq!(
            stored.costs.review_cost_microunits,
            Some(REVIEW_COST_MICROUNITS)
        );
        assert_eq!(
            stored.pricing[0].pricing.basis,
            ChargePricingBasis::ProviderNativeCostEquivalent
        );
        assert_eq!(
            stored.costs.execution_cost_microunits,
            execution_cost_before_persist
        );
        assert_eq!(stored.costs.rework_cost_microunits, Some(0));
        assert_eq!(stored.costs.rereview_cost_microunits, Some(0));
        assert!(stored.costs.environment_cost_microunits.is_none());
    }

    #[cfg(unix)]
    struct EphemeralAgentsControlRenameGuard {
        worktree: PathBuf,
        hidden: PathBuf,
        renamed: bool,
    }

    #[cfg(unix)]
    impl EphemeralAgentsControlRenameGuard {
        fn hide(worktree: &Path, temp_root: &Path) -> Self {
            assert!(
                worktree.starts_with(temp_root),
                "managed worktree must stay inside the ephemeral fixture root"
            );
            let agents = worktree.join(".agents");
            let hidden = worktree.join(format!(
                ".agents-renamed-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|elapsed| elapsed.as_nanos())
                    .unwrap_or(0)
            ));
            let renamed = agents.is_dir();
            if renamed {
                fs::rename(&agents, &hidden).expect("rename synthetic .agents control");
            }
            Self {
                worktree: worktree.to_path_buf(),
                hidden,
                renamed,
            }
        }
    }

    #[cfg(unix)]
    impl Drop for EphemeralAgentsControlRenameGuard {
        fn drop(&mut self) {
            if !self.renamed {
                return;
            }
            let agents = self.worktree.join(".agents");
            if self.hidden.is_dir() && !agents.exists() {
                let _ = fs::rename(&self.hidden, &agents);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn execute_supervisor_assignment_persists_cycle_proof_on_assignment_complete_after_dispatch() {
        skip_without_containment!();
        use crate::mutation_taxonomy::AssignmentProcessLaunchKind;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let temp = tempfile::tempdir().expect("temporary phase fixture");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize phase fixture repository");
        fs::write(repo.join("README.md"), "baseline\n").expect("write fixture file");
        commit_fixture_repository(&repo);

        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "phase-child".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut lenses = single_parent_acceptance_review_lenses();
        let second_lens = lenses[0].clone();
        lenses.push(ReviewLensConfig {
            id: "parent-acceptance-followup".to_string(),
            ..second_lens
        });
        let mut plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "assignment-complete after partial review dispatch".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: lenses,
            review_lens_correlation: ReviewLensCorrelation::AllowSameScope,
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![assignment.clone()],
        };
        plan.role_models.insert(
            AgentRole::ChildOrchestrator,
            RoleModelSelection {
                model: Some("gpt-6.1-sol".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        plan.role_models.insert(
            AgentRole::Auditor,
            RoleModelSelection {
                model: Some("gpt-6.1-sol".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        for lens in &mut plan.review_lenses {
            match &mut lens.backend {
                crate::review::ReviewLensBackendConfig::Model {
                    model,
                    reasoning_effort,
                    ..
                } => {
                    *model = "gpt-6.1-sol".to_string();
                    *reasoning_effort = Some("xhigh".to_string());
                }
                crate::review::ReviewLensBackendConfig::Precomputed { .. } => {
                    panic!("parent acceptance review lens must stay model-backed");
                }
            }
        }
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let assignment_metadata = AssignmentMetadata::new();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("partial-review-assignment-complete").expect("fixture run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
            budget_overrides: crate::supervise::RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "partial-review-assignment-complete".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "partial-review-assignment-complete-test",
        )
        .expect("reserve phase artifacts");
        ensure_phase_child_review_schemas(&mut artifact_writer);
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).expect("open fixture sync store");
        let semantic_store = SemanticIntentStore::open(&repo).expect("open fixture semantic store");
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        initialize_child_dispatch_messaging_session(
            &mut artifact_writer,
            &plan,
            &assignment_schedule,
        );
        let field_guide = SupervisorFieldGuidePrompt::empty().expect("empty fixture field guide");
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("fixture budget ledger");
        let budget_policy = AssignmentBudgetPolicy::default();
        let runtime_model_catalog_inner = CodexRuntimeModelCatalog::from_slugs(["gpt-6.1-sol"])
            .expect("fixture codex runtime model catalog");
        #[cfg(target_os = "linux")]
        let (_selected_concurrent_fixture, budget_policy) = {
            let mut plan_metadata = SupervisorPlanMetadata::default();
            let policy = super::bind_assessed_injected_plan(&plan, &repo, &mut plan_metadata)
                .expect("bind assessed injected plan");
            let selected_concurrent_fixture =
                super::scheduler::install_selected_concurrent_fixture(
                    &plan,
                    &options,
                    &runtime_model_catalog_inner,
                    plan_metadata.clone(),
                    &temp,
                    policy,
                )
                .expect("install selected concurrent fixture");
            let admission_policy_input = SupervisorAdmissionPolicyInput::resolve(
                &repo,
                1,
                plan_metadata.admission,
                options.admission_overrides,
            )
            .expect("resolve supervisor admission policy input");
            let runtime_model_catalog_acquisition = Ok(RuntimeModelCatalog::Codex(
                runtime_model_catalog_inner.clone(),
            ));
            let resolution =
                super::scheduler::initialize_supervisor_selection_from_prepared_metadata(
                    &mut plan,
                    &mut plan_metadata,
                    super::scheduler::PreparedSupervisorSelectionRequest {
                        codex_bin: None,
                        assignment_shapes: None,
                        repo: &repo,
                        current_run: Some(&options.run_id),
                        runtime: options.runtime,
                        execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
                        runtime_model_catalog: &runtime_model_catalog_acquisition,
                        admission_policy_input: &admission_policy_input,
                        quota: Default::default(),
                    },
                )
                .expect("initialize supervisor selection from prepared metadata");
            assert!(
                resolution.selection_preflight_failure.is_none(),
                "selection preflight failure: {:?}",
                resolution.selection_preflight_failure
            );
            for decision in &resolution.decisions {
                if decision.provenance.status == crate::selection::DecisionStatus::Selected {
                    crate::selection::routing_policy::seal_selected_candidate(
                        decision.role.as_str(),
                        &decision.provenance,
                    )
                    .expect("seal selected candidate into held fixture policy");
                }
            }
            let mut selected_budget_policy = budget_policy;
            selected_budget_policy.initial_selector_decisions = resolution.decisions;
            (selected_concurrent_fixture, selected_budget_policy)
        };
        let runtime_model_catalog = RuntimeModelCatalog::Codex(runtime_model_catalog_inner);
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let child_report_for_runner = Mutex::new(OrchestratorReviewReport {
            id: assignment.id.clone(),
            role: AgentRole::ChildOrchestrator,
            assigned_paths: assignment.assigned_paths.clone(),
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            claim_token: None,
            semantic_intent_token: None,
            commands_run: Vec::new(),
            environment_failures: Vec::new(),
            files_changed: vec![PathBuf::from("README.md")],
            validation_results: vec![ValidationResult {
                name: "deterministic fake child validation".to_string(),
                status: ReviewStatus::Succeeded,
                command: Vec::new(),
                message: None,
            }],
            findings: Vec::new(),
            field_guide_entries: Vec::new(),
            worker_reports: Vec::new(),
            audit_reports: Vec::new(),
            review_lens_aggregate: None,
            decomposition_completions: Vec::new(),
            licensed_breakage_review: None,
            generated_follow_up_tasks: Vec::new(),
            gate_denials: Vec::new(),
            gate_correction_outcomes: Vec::new(),
            accepted: true,
            rejected: false,
            status: ReviewStatus::Succeeded,
            remaining_risk: String::new(),
            next_safe_action: String::new(),
        });
        let auditor_invocations = std::sync::Arc::new(AtomicUsize::new(0));
        let auditor_invocations_for_runner = std::sync::Arc::clone(&auditor_invocations);
        let assignment_for_runner = assignment.clone();
        let assignment_metadata_for_runner = assignment_metadata.clone();
        let fixture_root = temp.path().to_path_buf();
        let agents_rename_guard = Mutex::new(None);
        let managed_child_worktree = Mutex::new(None::<PathBuf>);
        let runner = move |command: &ExternalAgentCommand,
                           _cancellation: &ProcessCancellation,
                           _review: Option<ExternalPreActionReviewRuntime<'_>>|
              -> ExternalAgentRun {
            if command.assignment_process_launch_kind
                == Some(AssignmentProcessLaunchKind::ParentAuditor)
            {
                let invocation = auditor_invocations_for_runner.fetch_add(1, Ordering::SeqCst) + 1;
                let child_report = child_report_for_runner
                    .lock()
                    .expect("child report for parent auditor runner");
                let mut fake_auditor_command = command.clone();
                fake_auditor_command.model = None;
                fake_auditor_command.model_provider = None;
                let mut run = deterministic_fake_auditor_run(
                    &fake_auditor_command,
                    command
                        .agent_lifecycle
                        .as_ref()
                        .map(|identity| identity.task_id.as_str())
                        .expect("parent auditor command identity"),
                    &assignment_for_runner,
                    &child_report,
                )
                .expect("deterministic parent auditor output");
                apply_fake_simulation_child_containment(command, &mut run);
                if invocation == 1 {
                    let worktree = managed_child_worktree
                        .lock()
                        .expect("managed child worktree path")
                        .clone()
                        .expect(
                            "child dispatch must record the managed worktree before parent auditor",
                        );
                    *agents_rename_guard.lock().expect("agents rename guard") = Some(
                        EphemeralAgentsControlRenameGuard::hide(&worktree, &fixture_root),
                    );
                }
                return run;
            }
            if command.assignment_process_launch_kind
                == Some(AssignmentProcessLaunchKind::AssignmentChild)
            {
                *managed_child_worktree
                    .lock()
                    .expect("managed child worktree path") = Some(command.cwd.clone());
                commit_managed_worktree_assignment_change(
                    &command.cwd,
                    "phase child assignment-complete change\n",
                );
            }
            let mut report_command = command.clone();
            report_command.model = None;
            let mut run = deterministic_fake_child_run(
                &report_command,
                &assignment_for_runner,
                &assignment_metadata_for_runner,
                1,
                None,
            )
            .expect("fixture child report");
            apply_fake_simulation_child_containment(command, &mut run);
            run
        };
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy,
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let outcome = execute_supervisor_assignment(context);
        assert!(
            outcome.fatal_error.is_none(),
            "unexpected fatal error: {:?}",
            outcome.fatal_error
        );
        assert_eq!(auditor_invocations.load(Ordering::SeqCst), 1);
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(
            &std::fs::read(
                repo.join(RunArtifactFamily::Supervise.run_root())
                    .join(options.run_id.as_str())
                    .join("selection-attempts/phase-child.attempt-1.json"),
            )
            .expect("read attempt evidence"),
        )
        .expect("decode attempt evidence");
        assert!(stored.costs.review_cost_microunits.is_none());
        assert_eq!(
            stored.parent_phase_continuation,
            Some(AttemptParentPhaseContinuation {
                prior_dispatched_review_cycles: ParentPriorDispatchedReviewCycleProof::KnownPrior {
                    completed_dispatched_review_cycles: 1,
                },
            })
        );
        assert!(stored.costs.environment_cost_microunits.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn execute_supervisor_assignment_inner_retains_cycle_proof_when_gate_decision_errors() {
        use crate::mutation_taxonomy::AssignmentProcessLaunchKind;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let temp = tempfile::tempdir().expect("temporary phase fixture");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize phase fixture repository");
        fs::write(repo.join("README.md"), "baseline\n").expect("write fixture file");
        commit_fixture_repository(&repo);
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "phase-child".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "gate error after review dispatch".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![assignment.clone()],
        };
        plan.role_models.insert(
            AgentRole::ChildOrchestrator,
            RoleModelSelection {
                model: Some("gpt-6.1-sol".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        plan.role_models.insert(
            AgentRole::Auditor,
            RoleModelSelection {
                model: Some("gpt-6.1-sol".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        for lens in &mut plan.review_lenses {
            match &mut lens.backend {
                crate::review::ReviewLensBackendConfig::Model {
                    model,
                    reasoning_effort,
                    ..
                } => {
                    *model = "gpt-6.1-sol".to_string();
                    *reasoning_effort = Some("xhigh".to_string());
                }
                crate::review::ReviewLensBackendConfig::Precomputed { .. } => {
                    panic!("default stacked review lens must stay model-backed");
                }
            }
        }
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let assignment_metadata = AssignmentMetadata::new();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("gate-error-after-review-dispatch").expect("fixture run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
            budget_overrides: crate::supervise::RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "gate-error-after-review-dispatch".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "gate-error-after-review-dispatch-test",
        )
        .expect("reserve phase artifacts");
        ensure_phase_child_review_schemas(&mut artifact_writer);
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).expect("open fixture sync store");
        let semantic_store = SemanticIntentStore::open(&repo).expect("open fixture semantic store");
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        initialize_child_dispatch_messaging_session(
            &mut artifact_writer,
            &plan,
            &assignment_schedule,
        );
        let field_guide = SupervisorFieldGuidePrompt::empty().expect("empty fixture field guide");
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("fixture budget ledger");
        let budget_policy = AssignmentBudgetPolicy::default();
        let runtime_model_catalog_inner = CodexRuntimeModelCatalog::from_slugs(["gpt-6.1-sol"])
            .expect("fixture codex runtime model catalog");
        #[cfg(target_os = "linux")]
        let (_selected_concurrent_fixture, budget_policy) = {
            let mut plan_metadata = SupervisorPlanMetadata::default();
            let policy = super::bind_assessed_injected_plan(&plan, &repo, &mut plan_metadata)
                .expect("bind assessed injected plan");
            let selected_concurrent_fixture =
                super::scheduler::install_selected_concurrent_fixture(
                    &plan,
                    &options,
                    &runtime_model_catalog_inner,
                    plan_metadata.clone(),
                    &temp,
                    policy,
                )
                .expect("install selected concurrent fixture");
            let admission_policy_input = SupervisorAdmissionPolicyInput::resolve(
                &repo,
                1,
                plan_metadata.admission,
                options.admission_overrides,
            )
            .expect("resolve supervisor admission policy input");
            let runtime_model_catalog_acquisition = Ok(RuntimeModelCatalog::Codex(
                runtime_model_catalog_inner.clone(),
            ));
            let resolution =
                super::scheduler::initialize_supervisor_selection_from_prepared_metadata(
                    &mut plan,
                    &mut plan_metadata,
                    super::scheduler::PreparedSupervisorSelectionRequest {
                        codex_bin: None,
                        assignment_shapes: None,
                        repo: &repo,
                        current_run: Some(&options.run_id),
                        runtime: options.runtime,
                        execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
                        runtime_model_catalog: &runtime_model_catalog_acquisition,
                        admission_policy_input: &admission_policy_input,
                        quota: Default::default(),
                    },
                )
                .expect("initialize supervisor selection from prepared metadata");
            assert!(
                resolution.selection_preflight_failure.is_none(),
                "selection preflight failure: {:?}",
                resolution.selection_preflight_failure
            );
            for decision in &resolution.decisions {
                if decision.provenance.status == crate::selection::DecisionStatus::Selected {
                    crate::selection::routing_policy::seal_selected_candidate(
                        decision.role.as_str(),
                        &decision.provenance,
                    )
                    .expect("seal selected candidate into held fixture policy");
                }
            }
            let mut selected_budget_policy = budget_policy;
            selected_budget_policy.initial_selector_decisions = resolution.decisions;
            (selected_concurrent_fixture, selected_budget_policy)
        };
        let runtime_model_catalog = RuntimeModelCatalog::Codex(runtime_model_catalog_inner);
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let child_report_for_runner = Mutex::new(OrchestratorReviewReport {
            id: assignment.id.clone(),
            role: AgentRole::ChildOrchestrator,
            assigned_paths: assignment.assigned_paths.clone(),
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            claim_token: None,
            semantic_intent_token: None,
            commands_run: Vec::new(),
            environment_failures: Vec::new(),
            files_changed: vec![PathBuf::from("README.md")],
            validation_results: vec![ValidationResult {
                name: "deterministic fake child validation".to_string(),
                status: ReviewStatus::Succeeded,
                command: Vec::new(),
                message: None,
            }],
            findings: Vec::new(),
            field_guide_entries: Vec::new(),
            worker_reports: Vec::new(),
            audit_reports: Vec::new(),
            review_lens_aggregate: None,
            decomposition_completions: Vec::new(),
            licensed_breakage_review: None,
            generated_follow_up_tasks: Vec::new(),
            gate_denials: Vec::new(),
            gate_correction_outcomes: Vec::new(),
            accepted: true,
            rejected: false,
            status: ReviewStatus::Succeeded,
            remaining_risk: String::new(),
            next_safe_action: String::new(),
        });
        let auditor_invocations = std::sync::Arc::new(AtomicUsize::new(0));
        let auditor_invocations_for_runner = std::sync::Arc::clone(&auditor_invocations);
        let assignment_for_runner = assignment.clone();
        let assignment_metadata_for_runner = assignment_metadata.clone();
        let runner = move |command: &ExternalAgentCommand,
                           _cancellation: &ProcessCancellation,
                           _review: Option<ExternalPreActionReviewRuntime<'_>>|
              -> ExternalAgentRun {
            if command.assignment_process_launch_kind
                == Some(AssignmentProcessLaunchKind::ParentAuditor)
            {
                auditor_invocations_for_runner.fetch_add(1, Ordering::SeqCst);
                let child_report = child_report_for_runner
                    .lock()
                    .expect("child report for parent auditor runner");
                let mut fake_auditor_command = command.clone();
                fake_auditor_command.model = None;
                fake_auditor_command.model_provider = None;
                let mut run = deterministic_fake_auditor_run(
                    &fake_auditor_command,
                    command
                        .agent_lifecycle
                        .as_ref()
                        .map(|identity| identity.task_id.as_str())
                        .expect("parent auditor command identity"),
                    &assignment_for_runner,
                    &child_report,
                )
                .expect("deterministic parent auditor output");
                apply_fake_simulation_child_containment(command, &mut run);
                return run;
            }
            if command.assignment_process_launch_kind
                == Some(AssignmentProcessLaunchKind::AssignmentChild)
            {
                commit_managed_worktree_assignment_change(
                    &command.cwd,
                    "phase child gate-error inner path change\n",
                );
            }
            let mut report_command = command.clone();
            report_command.model = None;
            let mut run = deterministic_fake_child_run(
                &report_command,
                &assignment_for_runner,
                &assignment_metadata_for_runner,
                1,
                None,
            )
            .expect("fixture child report");
            apply_fake_simulation_child_containment(command, &mut run);
            run
        };
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy,
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: None,
            selection_decisions: context.budget_policy.selector_decisions.clone(),
            ..AssignmentExecutionOutcome::default()
        };
        let gate_error = execute_supervisor_assignment_inner(&context, &mut outcome)
            .expect_err("gate decision must fail without a correction tracker");
        let gate_error_display = format!("{gate_error:#}");
        assert!(
            gate_error_display.contains("gate correction tracker was not initialized"),
            "unexpected gate error: {gate_error_display}"
        );
        assert_eq!(
            auditor_invocations.load(Ordering::SeqCst),
            default_supervisor_review_lenses().len(),
            "expected one parent auditor dispatch per stacked default lens before gate failure; gate error was: {gate_error_display}"
        );
        let stored: AttemptOutcomeEvidence = serde_json::from_slice(
            &std::fs::read(
                repo.join(RunArtifactFamily::Supervise.run_root())
                    .join(options.run_id.as_str())
                    .join("selection-attempts/phase-child.attempt-1.json"),
            )
            .expect("read attempt evidence"),
        )
        .expect("decode attempt evidence");
        assert_ne!(
            stored.parent_phase_continuation,
            Some(AttemptParentPhaseContinuation {
                prior_dispatched_review_cycles: ParentPriorDispatchedReviewCycleProof::KnownNone,
            })
        );
        assert_eq!(
            stored.parent_phase_continuation,
            Some(AttemptParentPhaseContinuation {
                prior_dispatched_review_cycles: ParentPriorDispatchedReviewCycleProof::KnownPrior {
                    completed_dispatched_review_cycles: 1,
                },
            })
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_auth_worker_binding_satisfies_app_server_classification() -> Result<()> {
        let _socket =
            crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
                None,
            );
        let run = "local-auth-worker-classification";
        crate::account_authority::record_observed_codex_selection_from_source(
            Some(run),
            "codex-cli",
            None,
            None,
            None,
        );
        let assignment: OrchestratorAssignment = serde_json::from_value(json!({
            "id":"worker", "phase":"execution", "role":"worker",
            "role_category":"non_delegating_terminal_worker", "assigned_paths":["README.md"]
        }))?;
        let grant = admit_assignment_child_process_intent(
            run,
            &assignment.id,
            1,
            Path::new("codex"),
            Some("gpt-6.1-sol"),
            ASSIGNMENT_CHILD_PROCESS_DUTY,
        )?;
        let command = ExternalAgentCommand::codex(
            "codex",
            "/workspace",
            "/private/prompt",
            "/private/log",
            "/private/report",
            Duration::from_secs(3),
        )
        .with_agent_lifecycle("/registry", "worker", run, &assignment.id)
        .with_model_selection(Some("gpt-6.1-sol".into()), Some("high".into()))
        .with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant);
        let incoming = Path::new("/private");
        let command = bind_worker_journal_artifacts(
            command,
            &assignment,
            incoming,
            vec![
                incoming.join(worker_execution_journal_incoming_relative_for_id(
                    &assignment.id,
                )),
            ],
        )?;
        assert_eq!(
            command.assignment_process_launch_kind,
            Some(AssignmentProcessLaunchKind::AssignmentChild)
        );
        assert_eq!(command.worker_journal_artifacts.len(), 1);
        assert!(!command.codex_native_delegation_is_disabled());
        assert!(command
            .managed_worker_app_server_selected_for_test()
            .is_err());
        let command = bind_codex_assignment_native_delegation(
            command,
            SupervisorRuntime::Codex,
            assignment.role,
            false,
        );
        assert_eq!(
            command.codex_run_account_binding_for_test(),
            Some(&crate::account_authority::CodexRunAccountBinding::LocalAuth)
        );
        assert!(command.codex_native_delegation_is_disabled());
        assert_eq!(
            command.managed_worker_app_server_selected_for_test(),
            Ok(true)
        );
        assert_eq!(command.agent_lifecycle.as_ref().unwrap().role, "worker");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepare_child_and_parent_auditor_issuers_reach_production_sink() -> Result<()> {
        exercise_child_and_parent_auditor_issuers(false, None)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mixed_worker_journal_binding_retains_parent_required_change_contract() -> Result<()> {
        let plan: SupervisorPlan = serde_json::from_str(include_str!(
            "../../examples/supervise/mixed-codex-grok-plan.json"
        ))?;
        let assignment = &plan.assignments[0];
        let incoming = Path::new("/private");
        let command = ExternalAgentCommand::codex(
            "grok",
            "/workspace",
            "/private/prompt",
            "/private/log",
            "/private/report",
            Duration::from_secs(3),
        );
        assert!(!command.worker_change_required);
        let paths = vec![
            incoming.join(worker_execution_journal_incoming_relative_for_id(
                &assignment.id,
            )),
        ];
        let bound =
            bind_worker_journal_artifacts(command.clone(), assignment, incoming, paths.clone())?;
        assert!(bound.worker_change_required);
        assert_eq!(bound.worker_journal_artifacts.len(), 1);
        let mut read_only = assignment.clone();
        read_only.notes = None;
        let bound = bind_worker_journal_artifacts(command, &read_only, incoming, paths)?;
        assert!(!bound.worker_change_required);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_auth_direct_worker_prepares_app_server_authority() -> Result<()> {
        exercise_child_and_parent_auditor_issuers(true, None)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_codex_primary_prepares_secondary_codex_worker_and_auditor_defaults() -> Result<()> {
        exercise_child_and_parent_auditor_issuers(true, Some(false))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_codex_primary_prepares_secondary_codex_worker_and_auditor_frozen() -> Result<()> {
        exercise_child_and_parent_auditor_issuers(true, Some(true))
    }

    #[cfg(target_os = "linux")]
    fn exercise_child_and_parent_auditor_issuers(
        local_auth: bool,
        frozen_secondary: Option<bool>,
    ) -> Result<()> {
        use crate::mutation_taxonomy::{
            AssignmentProcessLaunchGrantError, AssignmentProcessLaunchKind,
            ASSIGNMENT_CHILD_PROCESS_DUTY, PARENT_AUDITOR_PROCESS_DUTY,
        };

        let _socket =
            crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(
                None,
            );
        let temp = tempfile::tempdir().expect("temporary issuer fixture");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize issuer fixture repository");
        fs::write(repo.join("README.md"), "baseline\n").expect("write fixture file");
        commit_fixture_repository(&repo);

        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "phase-child".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: if local_auth {
                AgentRole::Worker
            } else {
                AgentRole::ChildOrchestrator
            },
            role_category: local_auth.then_some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: local_auth.then(|| "Update README.md in the owned scope".to_string()),
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "issuer sink exercise".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![assignment.clone()],
        };
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let assignment_metadata = AssignmentMetadata::new();
        let mut options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new(if local_auth {
                "local-auth-worker-issuer"
            } else {
                "issuer-sink-admission"
            })
            .expect("valid fixture run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: if local_auth {
                SupervisorRuntime::Codex
            } else {
                SupervisorRuntime::Fake
            },
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
            budget_overrides: crate::supervise::RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "issuer-sink-admission".to_string(),
            }),
        };
        let trusted = temp.path().join("codex");
        let primary = temp.path().join("grok");
        for program in [&trusted, &primary] {
            fs::write(program, "#!/bin/sh\ntouch \"${0}.executed\"\nexit 99\n")?;
            fs::set_permissions(program, fs::Permissions::from_mode(0o555))?;
        }
        struct RestoreTrusted;
        impl Drop for RestoreTrusted {
            fn drop(&mut self) {
                crate::external_agent::set_injected_trusted_codex_executable_for_test(None);
            }
        }
        let _trusted = frozen_secondary.map(|_| {
            crate::external_agent::set_injected_trusted_codex_executable_for_test(Some(
                trusted.clone(),
            ));
            RestoreTrusted
        });
        let _binding = if let Some(frozen) = frozen_secondary {
            options.runtime = SupervisorRuntime::Grok;
            options.codex_bin = primary.clone();
            if frozen {
                Some(super::super::runtime_executables::bind_new(
                    &repo,
                    &options.run_id,
                    SupervisorRuntime::Grok,
                    &primary,
                    &[(SupervisorRuntime::Codex, trusted.clone())],
                )?)
            } else {
                None
            }
        } else {
            None
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "issuer-sink-test",
        )
        .expect("reserve issuer artifacts");
        if local_auth {
            ensure_phase_child_review_schemas(&mut artifact_writer);
        }
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        if local_auth {
            // This test exercises command preparation. Give it an explicit
            // disposable worktree rather than the production default-root Git
            // exclude probe, which needs a trusted system Git executable.
            manager.create_for_test(WorktreeCreateOptions {
                agent_id: assignment.id.clone(),
                branch: None,
                base: None,
                worktree_root: Some(temp.path().join("worktrees")),
            })?;
        }
        let sync_store = SyncStore::open(&repo).expect("open fixture sync store");
        let semantic_store = SemanticIntentStore::open(&repo).expect("open fixture semantic store");
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let field_guide = SupervisorFieldGuidePrompt::empty().expect("empty fixture field guide");
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("fixture budget ledger");
        let runtime_model_catalog = if local_auth {
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-6.1-sol"])?)
        } else {
            RuntimeModelCatalog::LocalDeterministicFake
        };
        let mut budget_policy = AssignmentBudgetPolicy::default();
        let mut plan_metadata = SupervisorPlanMetadata::default();
        let _policy = if local_auth {
            crate::account_authority::record_observed_codex_selection_from_source(
                Some(options.run_id.as_str()),
                "codex-cli",
                None,
                None,
                None,
            );
            let guard =
                super::super::bind_assessed_injected_plan(&plan, &repo, &mut plan_metadata)?;
            let admission = SupervisorAdmissionPolicyInput::resolve(
                &repo,
                1,
                plan_metadata.admission,
                options.admission_overrides,
            )?;
            let objective = resolve_objective_profile(&repo, None)?;
            let resolution =
                super::super::selection_bridge::initialize_supervisor_selection_with_assessment(
                    &mut plan,
                    SupervisorRuntime::Codex,
                    &runtime_model_catalog,
                    &admission,
                    &super::super::selection_bridge::AdvertisedCatalogSet::empty(),
                    Some(&objective),
                    Default::default(),
                    None,
                    &[],
                    plan_metadata.task_routing_assessment.as_ref(),
                )?;
            assert!(
                resolution.selection_preflight_failure.is_none(),
                "{:?}",
                resolution.selection_preflight_failure
            );
            budget_policy.initial_selector_decisions = resolution.decisions;
            Some(guard)
        } else {
            None
        };
        if frozen_secondary.is_some() {
            assert!(
                runtime_model_catalog_for_launch(
                    &RuntimeModelCatalog::OperatorDeclared,
                    SupervisorRuntime::Grok,
                    SupervisorRuntime::Codex,
                )
                .is_err(),
                "secondary Codex still requires its authenticated catalog"
            );
            for role in [AgentRole::Worker, AgentRole::Auditor] {
                budget_policy.set_selector_binding_for_test(
                    role,
                    SupervisorRuntime::Codex,
                    RoleModelSelection {
                        model: Some("gpt-6.1-sol".into()),
                        reasoning_effort: Some("xhigh".into()),
                        unavailable_model_fallback: UnavailableModelFallback::FailClosed,
                    },
                );
            }
        }
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner = unused_external_runner;
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: local_auth,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy,
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = if local_auth {
            let lease = manager.acquire_write_execution_lease(&assignment.id)?;
            let worktree = lease.record().clone();
            let claim = sync_store.claim_paths_for_run(
                &options.run_id,
                &assignment.id,
                &assignment.assigned_paths,
            )?;
            AssignmentExecutionPreflight {
                nested_turn_attempt: std::sync::atomic::AtomicUsize::new(0),
                journal_parent_id: options.run_id.as_str(),
                environment_requirements: Vec::new(),
                semantic_token: None,
                child_base_head: current_head_oid(&worktree.path)?,
                mandatory_worktree_controls: provision_mandatory_worktree_controls(&worktree.path)?,
                worktree,
                worktree_write_lease: Some(lease),
                primary_scope_baseline: None,
                managed_process_cancellation: sync_store
                    .managed_process_cancellation_for_claim(claim.token, &context.cancellation)?,
                claim,
                assignment: assignment.clone(),
                _semantic_block_turn: None,
            }
        } else {
            match prepare_assignment_execution(&context, &mut outcome)
                .expect("issuer preflight invocation")
            {
                AssignmentExecutionDisposition::Continue(preflight) => preflight,
                AssignmentExecutionDisposition::Complete => panic!(
                    "preflight unexpectedly completed: findings={:?}, health={:?}",
                    outcome.findings, outcome.health_signals
                ),
            }
        };

        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        fs::create_dir_all(&dirs.schemas).expect("create issuer schema directory");
        if !local_auth {
            fs::write(&auditor_schema_path, "{\"type\":\"object\"}\n")
                .expect("materialize issuer auditor schema");
        }
        let prepared = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )
        .expect("issuer child preparation")
        {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                panic!("child preparation unexpectedly completed")
            }
        };
        assert_eq!(
            prepared.command.assignment_process_launch_kind,
            Some(AssignmentProcessLaunchKind::AssignmentChild)
        );
        if local_auth {
            assert!(prepared.command.codex_native_delegation_is_disabled());
            assert!(!prepared.command.codex_managed_worker_requests_enabled());
            assert!(!prepared
                .command
                .codex_managed_readonly_continuation_enabled());
            assert_eq!(
                prepared.command.workspace_access,
                WorkspaceAccess::ReadWrite
            );
            assert_eq!(prepared.command.worker_journal_artifacts.len(), 1);
            let journal = &prepared.command.worker_journal_artifacts[0];
            assert_eq!(journal.worker_id, assignment.id);
            assert!(journal.path.is_file());
            assert_eq!(
                prepared.command.codex_run_account_binding_for_test(),
                Some(&crate::account_authority::CodexRunAccountBinding::LocalAuth)
            );
        }
        let child_grant = prepared
            .command
            .assignment_process_launch_grant
            .clone()
            .expect("prepare_child_attempt must attach an issuer grant");
        assert_eq!(
            child_grant.kind(),
            AssignmentProcessLaunchKind::AssignmentChild
        );
        assert_eq!(child_grant.subject(), assignment.id);
        assert_eq!(child_grant.attempt(), 1);
        assert_eq!(child_grant.run_id(), options.run_id.as_str());
        assert_eq!(child_grant.duty(), ASSIGNMENT_CHILD_PROCESS_DUTY);
        assert_eq!(
            prepared
                .command
                .agent_lifecycle
                .as_ref()
                .map(|id| id.task_id.as_str()),
            Some(assignment.id.as_str())
        );

        if let Some(frozen) = frozen_secondary {
            let expected = if frozen {
                trusted.clone()
            } else {
                PathBuf::from("codex")
            };
            assert_eq!(
                prepared.command.program, expected,
                "Worker command must select secondary Codex"
            );
            assert!(prepared.command.runtime_adapter.is_none());
            assert_eq!(
                super::super::scheduler::qualify_normal_intake_runtime(
                    &repo,
                    SupervisorRuntime::Codex,
                    None
                )?,
                trusted
            );
            assert_eq!(
                independently_verified_supervisor_catalog_codex_executable(
                    &prepared.command.program,
                    &repo
                )
                .map_err(|failure| anyhow!(failure.summary))?,
                trusted
            );
            // Release the prepared Worker's scratch before constructing the actual parent Auditor.
            let PreparedChildAttempt {
                incoming_scratch,
                capture_scratch,
                incoming_output_root,
                capture_output_root,
                ..
            } = *prepared;
            drop(incoming_output_root);
            drop(capture_output_root);
            with_supervisor_artifacts(&artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
            })?;
            let mut child_report = OrchestratorReviewReport {
                id: assignment.id.clone(),
                role: assignment.role,
                assigned_paths: assignment.assigned_paths.clone(),
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                claim_token: None,
                semantic_intent_token: None,
                commands_run: Vec::new(),
                environment_failures: Vec::new(),
                files_changed: Vec::new(),
                validation_results: Vec::new(),
                findings: Vec::new(),
                field_guide_entries: Vec::new(),
                worker_reports: Vec::new(),
                audit_reports: Vec::new(),
                review_lens_aggregate: None,
                decomposition_completions: Vec::new(),
                licensed_breakage_review: None,
                generated_follow_up_tasks: Vec::new(),
                gate_denials: Vec::new(),
                gate_correction_outcomes: Vec::new(),
                accepted: true,
                rejected: false,
                status: ReviewStatus::Succeeded,
                remaining_risk: String::new(),
                next_safe_action: String::new(),
            };
            let active_plan = context.budget_policy.apply(&plan);
            let lens = &active_plan.review_lenses[0];
            let report_json = serde_json::to_string(&child_report)?;
            let request = build_review_lens_request(
                lens,
                ReviewLensRequestSources {
                    child_transcript: "local fixture",
                    diff: "",
                    output_report: &report_json,
                },
            )?;
            let coverage = ReviewCoverageRequirement {
                worker_ids: vec![],
                paths: assignment.assigned_paths.clone(),
            };
            let mut attempt = 0;
            let auditor = match prepare_parent_auditor(
                &context,
                &mut outcome,
                &preflight,
                options.run_id.as_str(),
                &mut child_report,
                &mut attempt,
                ParentAuditorLensExecution {
                    budget_policy: &context.budget_policy,
                    lens,
                    lens_index: 0,
                    expected_request: &request,
                    required_coverage: &coverage,
                },
            )? {
                ParentAuditorPreparation::Ready(prepared) => prepared,
                _ => bail!("secondary Codex Auditor did not prepare"),
            };
            assert_eq!(auditor.launch_runtime, SupervisorRuntime::Codex);
            assert_eq!(
                auditor.auditor_command.assignment_process_launch_kind,
                Some(AssignmentProcessLaunchKind::ParentAuditor)
            );
            assert_eq!(
                auditor.auditor_command.program, expected,
                "Auditor command must select secondary Codex"
            );
            assert!(auditor.auditor_command.runtime_adapter.is_none());
            assert_eq!(
                auditor.auditor_command.workspace_access,
                WorkspaceAccess::ReadOnly
            );
            assert_eq!(
                independently_verified_supervisor_catalog_codex_executable(
                    &auditor.auditor_command.program,
                    &repo
                )
                .map_err(|failure| anyhow!(failure.summary))?,
                trusted
            );
            assert!(!trusted.with_extension("executed").exists());
            assert!(!primary.with_extension("executed").exists());
            return Ok(());
        }

        if local_auth {
            // The legacy issuer test below exercises executable release and
            // replay. Here the real prepared command is the regression boundary;
            // no custom executable or provider is launched.
            return Ok(());
        }

        let mut missing = prepared.command.clone();
        let (_missing_temp, missing_marker) =
            bind_local_assignment_sink_fixture(&mut missing, "fixture-agent.sh")?;
        missing.assignment_process_launch_grant = None;
        assert_eq!(
            missing.assignment_process_launch_kind,
            Some(AssignmentProcessLaunchKind::AssignmentChild)
        );
        let missing_report = run_external_agent_nonpublishable_simulation(&missing);
        assert_assignment_sink_refused(
            &missing_report,
            &missing_marker,
            AssignmentProcessLaunchGrantError::MissingGrant,
        );

        let mut wrong_kind = prepared.command.clone();
        let (_kind_temp, kind_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_kind, "fixture-agent.sh")?;
        wrong_kind.assignment_process_launch_kind =
            Some(AssignmentProcessLaunchKind::ParentAuditor);
        let kind_report = run_external_agent_nonpublishable_simulation(&wrong_kind);
        assert_assignment_sink_refused(
            &kind_report,
            &kind_marker,
            AssignmentProcessLaunchGrantError::KindMismatch,
        );

        let mut wrong_subject = prepared.command.clone();
        let (_subject_temp, subject_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_subject, "fixture-agent.sh")?;
        if let Some(identity) = &mut wrong_subject.agent_lifecycle {
            identity.task_id = "assignment-other".to_string();
        }
        let subject_report = run_external_agent_nonpublishable_simulation(&wrong_subject);
        assert_assignment_sink_refused(
            &subject_report,
            &subject_marker,
            AssignmentProcessLaunchGrantError::IdentityMismatch,
        );

        let mut wrong_attempt = prepared.command.clone();
        let (_attempt_temp, attempt_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_attempt, "fixture-agent.sh")?;
        wrong_attempt.assignment_process_launch_attempt = Some(9);
        let attempt_report = run_external_agent_nonpublishable_simulation(&wrong_attempt);
        assert_assignment_sink_refused(
            &attempt_report,
            &attempt_marker,
            AssignmentProcessLaunchGrantError::IdentityMismatch,
        );

        let mut tmp_codex = prepared.command.clone();
        let (_tmp_temp, tmp_marker) = bind_local_assignment_sink_fixture(&mut tmp_codex, "codex")?;
        tmp_codex.assignment_process_launch_grant = Some(
            child_grant
                .clone()
                .seal_independently_verified_canonical_program_for_test(Path::new("/tmp/codex"))?,
        );
        let tmp_report = run_external_agent_nonpublishable_simulation(&tmp_codex);
        assert_assignment_sink_refused(
            &tmp_report,
            &tmp_marker,
            AssignmentProcessLaunchGrantError::ProgramMismatch,
        );

        let mut matching = prepared.command.clone();
        let (_match_temp, match_marker) =
            bind_local_assignment_sink_fixture(&mut matching, "fixture-agent.sh")?;
        let matching_report = run_external_agent_nonpublishable_simulation(&matching);
        assert_eq!(matching_report.error, None, "{matching_report:?}");
        assert_eq!(matching_report.exit_code, Some(0));
        assert!(matching_report.stdout.target_launch_attempted);
        assert!(match_marker.exists());

        let mut replay = prepared.command.clone();
        let (_replay_temp, replay_marker) =
            bind_local_assignment_sink_fixture(&mut replay, "fixture-agent.sh")?;
        replay.assignment_process_launch_grant = Some(child_grant.clone());
        let replay_report = run_external_agent_nonpublishable_simulation(&replay);
        assert_assignment_sink_refused(
            &replay_report,
            &replay_marker,
            AssignmentProcessLaunchGrantError::AlreadyConsumed,
        );

        // Sequential supervise names `incoming`/`capture` stay outstanding until
        // production discard. This fixture drives the sink via command clones
        // instead of dispatch, so it must release the first attempt with that
        // same API before a later prepare can reserve the names.
        let PreparedChildAttempt {
            incoming_scratch,
            capture_scratch,
            incoming_output_root,
            capture_output_root,
            ..
        } = *prepared;
        drop(incoming_output_root);
        drop(capture_output_root);
        with_supervisor_artifacts(&artifacts, |writer, _| {
            discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
        })
        .expect("release first-attempt invocation scratches before attempt 2");

        let prepared_staging = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            2,
            2,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )
        .expect("issuer child staging preparation")
        {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                panic!("staging child preparation unexpectedly completed")
            }
        };
        let staging_grant = prepared_staging
            .command
            .assignment_process_launch_grant
            .clone()
            .expect("attempt 2 must attach a distinct issuer grant");
        assert_eq!(staging_grant.attempt(), 2);
        let mut staging = prepared_staging.command.clone();
        let (_staging_temp, staging_marker) =
            bind_local_assignment_sink_fixture(&mut staging, "fixture-agent.sh")?;
        staging.assignment_process_launch_grant =
            Some(staging_grant.seal_independently_verified_canonical_binding(
                &staging.program,
                [] as [&str; 0],
                Path::new("/no-such-assignment-output-staging"),
                &staging.cwd,
            )?);
        let staging_report = run_external_agent_nonpublishable_simulation(&staging);
        assert_assignment_sink_refused(
            &staging_report,
            &staging_marker,
            AssignmentProcessLaunchGrantError::OutputStagingMismatch,
        );

        let PreparedChildAttempt {
            incoming_scratch: staging_incoming_scratch,
            capture_scratch: staging_capture_scratch,
            incoming_output_root: staging_incoming_output_root,
            capture_output_root: staging_capture_output_root,
            ..
        } = *prepared_staging;
        drop(staging_incoming_output_root);
        drop(staging_capture_output_root);
        with_supervisor_artifacts(&artifacts, |writer, _| {
            discard_invocation_scratches(
                writer,
                &staging_incoming_scratch,
                &staging_capture_scratch,
            )
        })
        .expect("release attempt-2 invocation scratches before parent auditor");

        let mut child_report = OrchestratorReviewReport {
            id: assignment.id.clone(),
            role: assignment.role,
            assigned_paths: assignment.assigned_paths.clone(),
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            claim_token: None,
            semantic_intent_token: None,
            commands_run: Vec::new(),
            environment_failures: Vec::new(),
            files_changed: Vec::new(),
            validation_results: Vec::new(),
            findings: Vec::new(),
            field_guide_entries: Vec::new(),
            worker_reports: Vec::new(),
            audit_reports: Vec::new(),
            review_lens_aggregate: None,
            decomposition_completions: Vec::new(),
            licensed_breakage_review: None,
            generated_follow_up_tasks: Vec::new(),
            gate_denials: Vec::new(),
            gate_correction_outcomes: Vec::new(),
            accepted: true,
            rejected: false,
            status: ReviewStatus::Succeeded,
            remaining_risk: String::new(),
            next_safe_action: String::new(),
        };
        let mut auditor_attempt = 0;
        let lens = plan.review_lenses[0].clone();
        let output_report = serde_json::to_string(&child_report).expect("serialize child report");
        let expected_request = build_review_lens_request(
            &lens,
            ReviewLensRequestSources {
                child_transcript: "issuer sink transcript",
                diff: "issuer sink diff",
                output_report: &output_report,
            },
        )
        .expect("build issuer review request");
        let required_coverage = ReviewCoverageRequirement {
            worker_ids: assignment
                .worker_assignments
                .iter()
                .map(|worker| worker.id.clone())
                .collect(),
            paths: assignment.assigned_paths.clone(),
        };
        let prepared_auditor = match prepare_parent_auditor(
            &context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            &mut child_report,
            &mut auditor_attempt,
            ParentAuditorLensExecution {
                budget_policy: &context.budget_policy,
                lens: &lens,
                lens_index: 0,
                expected_request: &expected_request,
                required_coverage: &required_coverage,
            },
        )
        .expect("issuer auditor preparation")
        {
            ParentAuditorPreparation::Ready(prepared) => prepared,
            ParentAuditorPreparation::AssignmentComplete => {
                panic!("auditor preparation unexpectedly completed assignment")
            }
            ParentAuditorPreparation::GateComplete { .. } => {
                panic!("auditor preparation unexpectedly terminalized gate")
            }
        };
        assert_eq!(auditor_attempt, 1);
        assert_eq!(
            prepared_auditor
                .auditor_command
                .assignment_process_launch_kind,
            Some(AssignmentProcessLaunchKind::ParentAuditor)
        );
        let auditor_grant = prepared_auditor
            .auditor_command
            .assignment_process_launch_grant
            .clone()
            .expect("prepare_parent_auditor must attach an issuer grant");
        assert_eq!(
            auditor_grant.kind(),
            AssignmentProcessLaunchKind::ParentAuditor
        );
        assert_eq!(auditor_grant.subject(), prepared_auditor.auditor_id);
        assert_eq!(auditor_grant.attempt(), 1);
        assert_eq!(auditor_grant.duty(), PARENT_AUDITOR_PROCESS_DUTY);
        assert_eq!(
            prepared_auditor
                .auditor_command
                .agent_lifecycle
                .as_ref()
                .map(|id| id.task_id.as_str()),
            Some(prepared_auditor.auditor_id.as_str())
        );

        let mut auditor_missing = prepared_auditor.auditor_command.clone();
        let (_auditor_missing_temp, auditor_missing_marker) =
            bind_local_assignment_sink_fixture(&mut auditor_missing, "fixture-agent.sh")?;
        auditor_missing.assignment_process_launch_grant = None;
        let auditor_missing_report = run_external_agent_nonpublishable_simulation(&auditor_missing);
        assert_assignment_sink_refused(
            &auditor_missing_report,
            &auditor_missing_marker,
            AssignmentProcessLaunchGrantError::MissingGrant,
        );

        let mut auditor_wrong_kind = prepared_auditor.auditor_command.clone();
        let (_auditor_kind_temp, auditor_kind_marker) =
            bind_local_assignment_sink_fixture(&mut auditor_wrong_kind, "fixture-agent.sh")?;
        auditor_wrong_kind.assignment_process_launch_kind =
            Some(AssignmentProcessLaunchKind::AssignmentChild);
        let auditor_kind_report = run_external_agent_nonpublishable_simulation(&auditor_wrong_kind);
        assert_assignment_sink_refused(
            &auditor_kind_report,
            &auditor_kind_marker,
            AssignmentProcessLaunchGrantError::KindMismatch,
        );

        let mut auditor_wrong_subject = prepared_auditor.auditor_command.clone();
        let (_auditor_subject_temp, auditor_subject_marker) =
            bind_local_assignment_sink_fixture(&mut auditor_wrong_subject, "fixture-agent.sh")?;
        if let Some(identity) = &mut auditor_wrong_subject.agent_lifecycle {
            identity.task_id = "auditor-other".to_string();
        }
        let auditor_subject_report =
            run_external_agent_nonpublishable_simulation(&auditor_wrong_subject);
        assert_assignment_sink_refused(
            &auditor_subject_report,
            &auditor_subject_marker,
            AssignmentProcessLaunchGrantError::IdentityMismatch,
        );

        let mut auditor_matching = prepared_auditor.auditor_command.clone();
        let (_auditor_match_temp, auditor_match_marker) =
            bind_local_assignment_sink_fixture(&mut auditor_matching, "fixture-agent.sh")?;
        let auditor_matching_report =
            run_external_agent_nonpublishable_simulation(&auditor_matching);
        assert_eq!(
            auditor_matching_report.error, None,
            "{auditor_matching_report:?}"
        );
        assert_eq!(auditor_matching_report.exit_code, Some(0));
        assert!(auditor_matching_report.stdout.target_launch_attempted);
        assert!(auditor_match_marker.exists());

        let mut auditor_replay = prepared_auditor.auditor_command.clone();
        let (_auditor_replay_temp, auditor_replay_marker) =
            bind_local_assignment_sink_fixture(&mut auditor_replay, "fixture-agent.sh")?;
        auditor_replay.assignment_process_launch_grant = Some(auditor_grant);
        let auditor_replay_report = run_external_agent_nonpublishable_simulation(&auditor_replay);
        assert_assignment_sink_refused(
            &auditor_replay_report,
            &auditor_replay_marker,
            AssignmentProcessLaunchGrantError::AlreadyConsumed,
        );
        Ok(())
    }

    #[test]
    fn real_runtime_default_launch_provenance_cannot_recover_coordinator_authority() {
        let provenance = CompletedLaunchModelProvenance {
            launch_runtime: SupervisorRuntime::Codex,
            configured_model: Some("gpt-6.1-sol".to_string()),
            launched_model: None,
            resolution_observation: ModelResolutionObservation::RuntimeDefault,
        };
        let subject = model_capability_or_weak(provenance.transition_subject_model());
        assert_eq!(subject.model, None);
        assert_eq!(subject.capability, ModelCapabilityClass::WeakMechanical);

        let transition = execute_judged_role_transition(
            "phase-child",
            RoleCategory::NonDelegatingTerminalWorker,
            RoleCategory::DelegatingCoordinator,
            "supervisor",
            "supervisor",
            subject,
            &RoleTransitionJudgeVerdict {
                judge_agent_id: "phase-child-review-auditor-lens-0".to_string(),
                judge_role: AgentRole::Auditor,
                judge_capability: ModelCapabilityClass::CriticalJudgment,
                accepted: true,
                uncertain: false,
            },
        )
        .expect("weak real-runtime transition must be recorded");
        assert!(!transition.granted);
        assert_eq!(transition.record.reason, "weak_model_cannot_delegate");
        assert_eq!(
            transition.effective_category,
            RoleCategory::NonDelegatingTerminalWorker
        );
    }

    #[test]
    fn fake_launch_provenance_reuses_configured_model_only_for_explicit_fake_resolution() {
        for resolution_observation in [
            ModelResolutionObservation::RuntimeDefault,
            ModelResolutionObservation::LocalDeterministicFake,
        ] {
            let provenance = CompletedLaunchModelProvenance {
                launch_runtime: SupervisorRuntime::Fake,
                configured_model: Some("gpt-6.1-sol".to_string()),
                launched_model: None,
                resolution_observation,
            };
            let subject = model_capability_or_weak(provenance.transition_subject_model());
            assert_eq!(subject.model, Some("gpt-6.1-sol"));
            assert_ne!(subject.capability, ModelCapabilityClass::WeakMechanical);
        }

        let unresolved = CompletedLaunchModelProvenance {
            launch_runtime: SupervisorRuntime::Fake,
            configured_model: Some("gpt-6.1-sol".to_string()),
            launched_model: None,
            resolution_observation: ModelResolutionObservation::NotResolved,
        };
        let unresolved_subject = model_capability_or_weak(unresolved.transition_subject_model());
        assert_eq!(unresolved_subject.model, None);
        assert_eq!(
            unresolved_subject.capability,
            ModelCapabilityClass::WeakMechanical
        );

        let unknown = CompletedLaunchModelProvenance {
            launch_runtime: SupervisorRuntime::Fake,
            configured_model: Some("unknown-model".to_string()),
            launched_model: None,
            resolution_observation: ModelResolutionObservation::RuntimeDefault,
        };
        let unknown_subject = model_capability_or_weak(unknown.transition_subject_model());
        assert_eq!(unknown_subject.model, Some("unknown-model"));
        assert_eq!(
            unknown_subject.capability,
            ModelCapabilityClass::WeakMechanical
        );
    }

    #[test]
    fn publication_uses_final_launch_bound_subject_model_for_transition() {
        let temp = tempfile::tempdir().expect("temporary phase fixture");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize phase fixture repository");
        fs::write(repo.join("README.md"), "baseline\n").expect("write fixture file");
        commit_fixture_repository(&repo);

        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "phase-child".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "direct phase exercise".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![assignment.clone()],
        };
        plan.role_models.insert(
            AgentRole::ChildOrchestrator,
            RoleModelSelection {
                model: Some("gpt-5.6-luna".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        // Publication reads the first lens model verbatim. "automatic" has no
        // trusted capability, so the intake judge must already be resolved.
        {
            let intake_judge = &mut plan.review_lenses[0];
            assert_eq!(intake_judge.id, "parent-acceptance");
            assert_eq!(intake_judge.backend.model(), "automatic");
            let backend_id = intake_judge.backend.backend_id().to_string();
            let model_provider = intake_judge.backend.model_provider().map(str::to_string);
            let reasoning_effort = intake_judge.backend.reasoning_effort().map(str::to_string);
            intake_judge.backend = crate::review::ReviewLensBackendConfig::Model {
                backend_id,
                model: "gpt-6.1-sol".to_string(),
                model_provider,
                reasoning_effort,
            };
            assert_eq!(intake_judge.backend.model(), "gpt-6.1-sol");
            assert_eq!(
                intake_judge.information_scope,
                ReviewInformationScope::FullChildTranscript
            );
        }
        assert_eq!(
            model_capability_or_weak(Some(plan.review_lenses[0].backend.model())).capability,
            ModelCapabilityClass::CriticalJudgment
        );
        assert!(plan.review_lenses[1..]
            .iter()
            .all(|lens| lens.backend.model() == "automatic"));
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let assignment_metadata = AssignmentMetadata::new();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("direct-assignment-phases").expect("valid fixture run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
            budget_overrides: crate::supervise::RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "direct-assignment-phases".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "assignment-phase-test",
        )
        .expect("reserve phase artifacts");
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).expect("open fixture sync store");
        let semantic_store = SemanticIntentStore::open(&repo).expect("open fixture semantic store");
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        initialize_child_dispatch_messaging_session(
            &mut artifact_writer,
            &plan,
            &assignment_schedule,
        );
        let field_guide = SupervisorFieldGuidePrompt::empty().expect("empty fixture field guide");
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("fixture budget ledger");
        let runtime_model_catalog = RuntimeModelCatalog::Codex(
            CodexRuntimeModelCatalog::from_slugs(["gpt-5.6-luna", "gpt-6.1-sol"])
                .expect("fixture runtime model catalog"),
        );
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner = |command: &ExternalAgentCommand,
                      _cancellation: &ProcessCancellation,
                      _review: Option<ExternalPreActionReviewRuntime<'_>>| {
            let mut report_command = command.clone();
            report_command.model = None;
            let mut run = deterministic_fake_child_run(
                &report_command,
                &assignment,
                &assignment_metadata,
                1,
                None,
            )
            .expect("fixture child report");
            run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
                crate::process_runner::ContainmentBackend::SystemdUserService,
            ));
            run.side_effects = Some(SideEffectConfinementEvidence::Verified(
                crate::process_runner::SideEffectConfinementProfileKind::ExternalCodex,
            ));
            run.publishable = true;
            run.program_trust = ExternalProgramTrust::TrustedSystemCodex;
            run.codex_permissions = Some(crate::external_agent::CodexPermissionEvidence {
                codex_version: "0.142.3".to_string(),
                minimum_version: "0.138.0".to_string(),
                permission_profile: "mars_external_codex".to_string(),
                workspace_access: command.workspace_access,
                network_enabled: false,
                argv_digest: "fixture-digest".to_string(),
                executable_identity: "fixture-identity".to_string(),
            });
            run
        };
        let mut launch_budget_policy = AssignmentBudgetPolicy::default();
        launch_budget_policy.set_selector_binding_for_test(
            AgentRole::ChildOrchestrator,
            SupervisorRuntime::Codex,
            RoleModelSelection {
                model: Some("gpt-6.1-sol".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        assert_eq!(
            effective_role_model_selection(&plan, AgentRole::ChildOrchestrator)
                .model
                .as_deref(),
            Some("gpt-5.6-luna")
        );
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: launch_budget_policy,
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = match prepare_assignment_execution(&context, &mut outcome)
            .expect("direct preflight invocation")
        {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => panic!("preflight unexpectedly completed"),
        };
        assert_eq!(preflight.claim.agent_id, assignment.id);
        assert_eq!(outcome.claim_tokens, vec![preflight.claim.token]);

        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        fs::create_dir_all(&dirs.schemas).expect("create direct phase schema directory");
        fs::write(&auditor_schema_path, "{\"type\":\"object\"}\n")
            .expect("materialize direct phase auditor schema");
        let prepared = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )
        .expect("direct child preparation invocation")
        {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                panic!("child preparation unexpectedly completed")
            }
        };
        assert!(prepared.attempt_artifacts.prompt_path.exists());
        assert!(!prepared.corrective_retry_used);
        assert_eq!(
            prepared.command.machine_global_retention,
            options.machine_global_retention
        );
        assert_eq!(prepared.command.model.as_deref(), Some("gpt-6.1-sol"));
        let collected = dispatch_and_collect_child_attempt(
            &context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            1,
            prepared,
        )
        .expect("direct child dispatch invocation");
        assert!(collected.attempt_containment_verified);
        assert_eq!(
            collected.model_provenance.configured_model.as_deref(),
            Some("gpt-6.1-sol")
        );
        assert_eq!(
            collected.model_provenance.launched_model.as_deref(),
            Some("gpt-6.1-sol")
        );
        let completed_launch_model_provenance = collected.model_provenance.clone();
        assert_eq!(outcome.command_records.len(), 1);

        let mut structural_attempt = 1;
        let mut retry_feedback = None;
        let mut attempt_history = Vec::new();
        let mut warning_streak = None;
        let mut child_report = match decide_child_attempt(
            &context,
            &mut outcome,
            &preflight,
            options.run_id.as_str(),
            1,
            &mut structural_attempt,
            &mut retry_feedback,
            &mut attempt_history,
            &mut warning_streak,
            &mut false,
            collected,
        )
        .expect("direct child gate invocation")
        {
            ChildAttemptDisposition::Finish {
                report,
                containment_verified,
                gate_terminal,
            } => {
                assert!(containment_verified);
                assert!(!gate_terminal);
                report
            }
            ChildAttemptDisposition::Retry => panic!("child gate unexpectedly retried"),
        };
        assert_eq!(attempt_history.len(), 1);

        let final_report_relative = PathBuf::from("reports").join("phase-child.json");
        let final_report_path = dirs.reports.join("phase-child.json");
        child_report.audit_reports.push(AuditorReport {
            id: review_lens_auditor_id(&assignment, 0),
            role: AgentRole::Auditor,
            reviewed_worker_ids: Vec::new(),
            reviewed_paths: assignment.assigned_paths.clone(),
            commands_run: Vec::new(),
            environment_failures: Vec::new(),
            validation_results: vec![ValidationResult {
                name: "fixture auditor validation".to_string(),
                status: ReviewStatus::Succeeded,
                command: Vec::new(),
                message: None,
            }],
            findings: Vec::new(),
            rejection_kind: None,
            no_further_delegation: Some(true),
            read_only: true,
            accepted: true,
            rejected: false,
            status: ReviewStatus::Succeeded,
            remaining_risk: "none".to_string(),
            next_safe_action: "publish".to_string(),
        });
        publish_assignment_report(
            &context,
            &mut outcome,
            &preflight,
            Some(&completed_launch_model_provenance),
            options.run_id.as_str(),
            &final_report_relative,
            &final_report_path,
            child_report,
            None,
            true,
        )
        .expect("direct final publication invocation");
        assert!(outcome.report.is_some());
        assert_eq!(outcome.command_records.len(), 1);
        assert!(!outcome.external_containment_failed);
        let journal_contents =
            fs::read_to_string(run_dir.join(crate::orchestration_event::ORCHESTRATION_EVENT_PATH))
                .expect("read direct phase orchestration journal");
        let transition = journal_contents
            .lines()
            .map(|line| {
                serde_json::from_str::<crate::orchestration_event::OrchestrationEvent>(line)
                    .expect("parse direct phase orchestration event")
            })
            .find_map(|event| {
                event
                    .payload
                    .get(crate::hierarchy_ledger::ROLE_TRANSITION_FIELD)
                    .cloned()
            })
            .expect("publication must record a role transition");
        assert_eq!(transition["decision"], "granted");
        assert_eq!(transition["reason"], "granted_promotion");
    }

    #[test]
    fn supervise_dispatch_refuses_a_missing_staging_cleanup_binding() {
        let options = SupervisorRunOptions {
            repo: PathBuf::from("/unused/repo"),
            plan_file: PathBuf::from("/unused/plan.json"),
            run_id: RunId::new("missing-machine-global-binding").expect("valid run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
            budget_overrides: crate::supervise::RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: None,
        };
        let command = ExternalAgentCommand::codex(
            "unused-codex",
            "/unused/worktree",
            "/unused/prompt.md",
            "/unused/events.jsonl",
            "/unused/report.json",
            Duration::from_secs(1),
        );
        let error = bind_supervisor_machine_global_staging_cleanup(command, &options)
            .expect_err("supervise cleanup must not take the unbound bypass");
        let rendered = error.to_string();
        assert!(rendered.contains("--machine-global-config"));
        assert!(rendered.contains("--machine-global-runtime-root-id"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervise_bound_staging_cleanup_refuses_active_claim_and_preserves_content() -> Result<()> {
        let runtime_root = crate::process_runner::trusted_linux_runtime_root()?;
        let temp = tempfile::tempdir()?;
        let workspace = temp.path().join("workspace");
        let state_root = temp.path().join("machine-global-state");
        let output_root = temp.path().join("output");
        for path in [&workspace, &state_root, &output_root] {
            fs::create_dir(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        Repository::init(&workspace)?;
        for protected_root in [".mars", ".mars-cache", ".codex", ".agents"] {
            fs::create_dir(workspace.join(protected_root))?;
        }

        let config = temp.path().join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "state_root": state_root,
                "roots": [{
                    "id": "runtime",
                    "path": runtime_root,
                    "protected_paths": [],
                    "quarantine_grace_seconds": 60
                }]
            }))?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;

        let ready = temp.path().join("agent-ready");
        let release = temp.path().join("agent-release");
        let marker = format!("issue54-preserved-staging-{}", std::process::id());
        let agent = workspace.join("staging-agent.sh");
        fs::write(
            &agent,
            format!(
                r#"#!/bin/sh
set -eu
report=
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output-last-message" ]; then
    shift
    report=$1
  fi
  shift
done
while IFS= read -r _line; do
  :
done
printf '%s' '{marker}' > "$report"
: > '{}'
while [ ! -e '{}' ]; do
  /run/current-system/sw/bin/sleep 0.01
done
"#,
                ready.display(),
                release.display()
            ),
        )?;
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o755))?;
        let prompt = workspace.join("prompt.md");
        fs::write(&prompt, "exercise supervise staging cleanup\n")?;

        let options = SupervisorRunOptions {
            repo: workspace.clone(),
            plan_file: workspace.join("plan.json"),
            run_id: RunId::new("active-claim-preserves-supervise-staging")?,
            parent_node: None,
            codex_bin: agent.clone(),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: crate::supervise::SupervisorAdmissionConfig::default(),
            budget_overrides: crate::supervise::RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: config.clone(),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "active-claim-preserves-supervise-staging".to_string(),
            }),
        };
        let command = bind_supervisor_machine_global_staging_cleanup(
            ExternalAgentCommand::codex(
                &agent,
                &workspace,
                &prompt,
                output_root.join("events.jsonl"),
                output_root.join("report.json"),
                Duration::from_secs(10),
            ),
            &options,
        )?;
        assert_eq!(
            command.machine_global_retention,
            options.machine_global_retention
        );

        let worker =
            std::thread::spawn(move || run_external_agent_nonpublishable_simulation(&command));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() && !worker.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if !ready.exists() {
            fs::write(&release, b"release failed setup\n")?;
            let report = worker
                .join()
                .unwrap_or_else(|_| panic!("staging agent thread panicked during setup"));
            panic!("staging agent did not reach the claim rendezvous: {report:?}");
        }

        let staging_root = fs::read_dir(&runtime_root)?
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .find(|candidate| {
                candidate
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".mars-external-output-"))
                    && fs::read(candidate.join("last-message.raw"))
                        .is_ok_and(|contents| contents == marker.as_bytes())
            })
            .context("could not locate the supervised runtime staging directory")?;
        let store = MachineGlobalStore::open_config(&config)?;
        let coordinate = store.coordinate_for_existing_directory("runtime", &staging_root)?;
        let claim = match store.claim(
            "repair-agent",
            "repairing-supervise-staging",
            vec![coordinate.clone()],
        )? {
            GateOutcome::Allowed(claim) => claim,
            GateOutcome::Denied(denial) => {
                panic!("fixture repair claim was unexpectedly denied: {denial:?}")
            }
        };
        fs::write(&release, b"release staged agent\n")?;
        let report = worker
            .join()
            .unwrap_or_else(|_| panic!("staging agent thread panicked"));

        assert!(report.machine_global_bypasses().is_empty());
        assert_eq!(report.gate_denials().len(), 1, "{report:?}");
        assert!(matches!(
            &report.gate_denials()[0].reason,
            GateDenialReason::DestructiveTarget { denial }
                if matches!(
                    denial.as_ref(),
                    crate::gate_denial::DestructiveTargetDenial::ActiveClaimIntersection {
                        target,
                        active_claim
                    } if target == &coordinate && active_claim == &coordinate
                )
        ));
        assert!(
            report
                .error
                .as_deref()
                .is_some_and(|error| error
                    .contains("machine-global gate denied private output-staging cleanup")),
            "{report:?}"
        );
        assert_eq!(
            fs::read(staging_root.join("last-message.raw"))?,
            marker.as_bytes()
        );
        assert!(staging_root.exists());
        assert!(store.status()?.retention_operations.is_empty());

        assert!(store.release("repair-agent", claim.token)?);
        fs::remove_file(staging_root.join("last-message.raw"))?;
        // Parent-owned Codex home lives under the same staging root and is not
        // removed while the active claim blocks cleanup.
        let staged_codex_home = staging_root.join("codex-home");
        if staged_codex_home.exists() {
            fs::remove_dir_all(&staged_codex_home)?;
        }
        fs::remove_dir(staging_root)?;
        Ok(())
    }

    #[test]
    fn child_gate_terminal_reason_preserves_exact_precedence() {
        assert_eq!(
            child_gate_terminal_reason(false, true, true, true, true, true),
            Some(ChildGateTerminalReason::Containment)
        );
        assert_eq!(
            child_gate_terminal_reason(true, true, true, true, true, true),
            Some(ChildGateTerminalReason::Sandbox)
        );
        assert_eq!(
            child_gate_terminal_reason(true, false, true, true, true, true),
            Some(ChildGateTerminalReason::PrimaryIntegrity)
        );
        assert_eq!(
            child_gate_terminal_reason(true, false, false, true, true, true),
            Some(ChildGateTerminalReason::Environment)
        );
        assert_eq!(
            child_gate_terminal_reason(true, false, false, false, true, true),
            Some(ChildGateTerminalReason::PreActionReview)
        );
        assert_eq!(
            child_gate_terminal_reason(true, false, false, false, false, true),
            Some(ChildGateTerminalReason::ExternalSideEffect)
        );
        assert_eq!(
            child_gate_terminal_reason(true, false, false, false, false, false),
            None
        );
    }

    fn rejected_assignment_report() -> OrchestratorReviewReport {
        let mut report: OrchestratorReviewReport = serde_json::from_str(
            &super::super::tests::sample_child_report_json("assignment-1"),
        )
        .expect("sample rejected report");
        report.accepted = false;
        report.rejected = true;
        report.status = ReviewStatus::Failed;
        report
    }

    #[test]
    fn depth_three_planning_pre_review_report_withholds_acceptance() -> Result<()> {
        let report: OrchestratorReviewReport =
            serde_json::from_str(&super::super::tests::sample_child_report_json("planning"))?;
        let preliminary = child_report_before_parent_review(&report, true);
        let persisted = serde_json::to_value(preliminary.as_ref())?;
        assert_eq!(persisted["accepted"], false);
        assert_eq!(persisted["rejected"], false);
        assert_eq!(persisted["status"], "pending");
        assert!(report.accepted);
        assert_eq!(report.status, ReviewStatus::Succeeded);
        assert_eq!(
            child_report_before_parent_review(&report, false).as_ref(),
            &report
        );

        let failed = rejected_assignment_report();
        let preliminary = child_report_before_parent_review(&failed, true);
        assert!(!preliminary.accepted);
        assert!(!preliminary.rejected);
        assert_eq!(preliminary.status, ReviewStatus::Failed);
        Ok(())
    }

    #[test]
    fn depth_three_planning_report_lens_failure_class_requires_valid_rejection() -> Result<()> {
        use crate::selection::FailureClass;

        let assignment = phase_fixture_assignment("planning", AssignmentPhase::Planning);
        let child: OrchestratorReviewReport = serde_json::from_str(
            &super::super::tests::sample_child_report_json(&assignment.id),
        )?;
        let output_report = serde_json::to_string(&child)?;
        let sources = ReviewLensRequestSources {
            child_transcript: "",
            diff: "",
            output_report: &output_report,
        };
        let mut lenses = default_supervisor_review_lenses();
        lenses.retain(|lens| lens.information_scope != ReviewInformationScope::FullChildTranscript);
        let requests = lenses
            .iter()
            .map(|lens| build_review_lens_request(lens, sources))
            .collect::<Result<Vec<_>>>()?;
        let required = supervisor_review_coverage_requirement(&assignment, &child);
        let coverage = ReviewLensCoverage {
            worker_ids: required.worker_ids.clone(),
            paths: required.paths.clone(),
        };

        for (report_status, report_coverage, expected_class) in [
            (
                Some(ReviewLensVerdictStatus::Accept),
                ReviewLensCoverage::default(),
                FailureClass::Unknown,
            ),
            (
                Some(ReviewLensVerdictStatus::ProceduralFailure),
                coverage.clone(),
                FailureClass::Unknown,
            ),
            (None, coverage.clone(), FailureClass::Unknown),
            (
                Some(ReviewLensVerdictStatus::Reject),
                coverage.clone(),
                FailureClass::ModelQuality,
            ),
        ] {
            let mut verdicts = Vec::new();
            for (lens, request) in lenses.iter().zip(&requests) {
                let (status, lens_coverage) = match lens.information_scope {
                    ReviewInformationScope::DiffOnly => {
                        (Some(ReviewLensVerdictStatus::Accept), &coverage)
                    }
                    _ => (report_status, &report_coverage),
                };
                if let Some(status) = status {
                    verdicts.push(ReviewLensVerdict::for_lens(
                        lens,
                        request.request_binding.clone(),
                        status,
                        lens_coverage.clone(),
                        vec![(
                            crate::review::ReviewLensDescriptor::from(lens).expected_evidence_kind,
                            serde_json::to_string(&status)?,
                        )],
                    )?);
                }
            }
            let aggregate = aggregate_review_lenses_against_requests(
                &lenses,
                &requests,
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 },
                required.clone(),
                verdicts,
            )?;
            assert_eq!(aggregate.decision, ReviewAggregationDecision::Accept);
            assert_eq!(aggregate.validated_accepts, 1);
            if report_status == Some(ReviewLensVerdictStatus::Accept) {
                let verdict = aggregate
                    .lens_verdicts
                    .iter()
                    .find(|verdict| {
                        verdict.lens.information_scope == ReviewInformationScope::OutputReportOnly
                    })
                    .unwrap();
                assert_eq!(
                    verdict.effective_verdict,
                    ReviewLensVerdictStatus::ProceduralFailure
                );
                assert!(verdict
                    .validation_errors
                    .iter()
                    .any(|error| error.contains("omitted required path coverage")));
            }

            let mut report = child.clone();
            apply_parent_review_aggregate(&assignment, &mut report, aggregate.clone());
            assert_eq!(report.status, ReviewStatus::Failed);
            assert!(!report.accepted);
            assert!(report.rejected);
            assert_eq!(report.review_lens_aggregate.as_ref(), Some(&aggregate));
            assert_eq!(
                aggregate.authority(),
                ReviewLensAggregateAuthority::ParentComputed
            );
            assert_eq!(
                parent_terminal_rejection_class(&report, assignment.phase, &[], &[]),
                expected_class
            );
        }
        Ok(())
    }

    fn planning_parent_auditor_review(
        output_exit_code: i32,
        include_timed_out_auditor: bool,
        policy: ReviewAggregationPolicy,
        rejection_kind: AuditorRejectionKind,
    ) -> Result<(
        OrchestratorReviewReport,
        Vec<AuditorReport>,
        Vec<CommandRunRecord>,
    )> {
        let assignment = phase_fixture_assignment("planning", AssignmentPhase::Planning);
        let mut child: OrchestratorReviewReport = serde_json::from_str(
            &super::super::tests::sample_child_report_json(&assignment.id),
        )?;
        let output_report = serde_json::to_string(&child)?;
        let sources = ReviewLensRequestSources {
            child_transcript: "planning transcript",
            diff: "",
            output_report: &output_report,
        };
        let required = supervisor_review_coverage_requirement(&assignment, &child);
        let mut lenses = default_supervisor_review_lenses();
        if !include_timed_out_auditor {
            lenses.retain(|lens| {
                lens.information_scope != ReviewInformationScope::FullChildTranscript
            });
        }
        let mut requests = Vec::new();
        let mut verdicts = Vec::new();
        let mut parent_auditor_reports = Vec::new();
        let mut parent_auditor_commands = Vec::new();
        let runtime = SupervisorRuntime::Fake;
        for (index, lens) in lenses.iter().enumerate() {
            let request = build_review_lens_request(lens, sources)?;
            let auditor_id = review_lens_auditor_id(&assignment, index);
            let command = ExternalAgentCommand::codex(
                "unused",
                ".",
                "prompt.md",
                "events.jsonl",
                "report.json",
                Duration::from_secs(1),
            );
            let mut run =
                deterministic_fake_auditor_run(&command, &auditor_id, &assignment, &child)?;
            match lens.information_scope {
                ReviewInformationScope::DiffOnly => {}
                ReviewInformationScope::OutputReportOnly => {
                    let mut auditor: AuditorReport =
                        serde_json::from_slice(run.output_last_message().unwrap())?;
                    auditor.status = ReviewStatus::Rejected;
                    auditor.accepted = false;
                    auditor.rejected = true;
                    auditor.rejection_kind = Some(rejection_kind);
                    auditor.findings.push(Finding {
                        severity: FindingSeverity::Error,
                        message: "planning report omitted acceptance criteria".into(),
                        paths: Vec::new(),
                    });
                    run.output_last_message = Some(serde_json::to_vec(&auditor)?);
                    run.exit_code = Some(output_exit_code);
                }
                ReviewInformationScope::FullChildTranscript => {
                    run.output_last_message = None;
                    run.exit_code = None;
                    run.timed_out = true;
                }
            }
            let auditor = collect_parent_auditor_report(
                &auditor_id,
                &command.output_last_message,
                &run,
                &command,
                runtime,
            );
            let record = command_record_from_external_for_runtime(&run, &command, runtime);
            assert_eq!(auditor.commands_run.last(), Some(&record));
            child.commands_run.push(record.clone());
            // Exercise the recorded process failure without an explicit failure flag.
            verdicts.push(record_parent_auditor_verdict(
                lens,
                &request,
                &auditor_id,
                &auditor,
                &record,
                false,
                &mut child,
            )?);
            parent_auditor_reports.push(auditor);
            parent_auditor_commands.push(record);
            requests.push(request);
        }
        let aggregate = aggregate_review_lenses_against_requests(
            &lenses, &requests, policy, required, verdicts,
        )?;
        apply_parent_review_aggregate(&assignment, &mut child, aggregate);
        Ok((child, parent_auditor_reports, parent_auditor_commands))
    }

    fn insert_conflicting_child_audit(
        report: &mut OrchestratorReviewReport,
        parent_auditor_reports: &[AuditorReport],
    ) -> Result<()> {
        let mut child_audit = parent_auditor_reports
            .iter()
            .find(|auditor| auditor.rejection_kind == Some(AuditorRejectionKind::EvidenceQuality))
            .context("missing parent report from the rejecting lens")?
            .clone();
        child_audit.rejection_kind = Some(AuditorRejectionKind::ImplementationDefect);
        report.audit_reports.insert(0, child_audit);
        Ok(())
    }

    fn exercise_planning_parent_rejection_persistence(
        context: &AssignmentExecutionContext<'_, '_>,
        outcome: &mut AssignmentExecutionOutcome,
        preflight: &AssignmentExecutionPreflight<'_>,
        attempt_number: usize,
        rejection: AuditorRejectionKind,
        expect_retry: bool,
    ) -> Result<()> {
        use crate::selection::OutcomeResult;

        let assignment = &preflight.assignment;
        let run_id = &context.options.run_id;
        let mut attempt = record_child_attempt_outcome(
            context.artifacts,
            run_id,
            &assignment.id,
            attempt_number,
            assignment.role,
            &[],
            &[],
            "fake",
            None,
            None,
            false,
            false,
            context.execution_runtime,
            None,
            &BTreeMap::new(),
            None,
        )?;
        let (mut child_report, parent_auditor_reports, commands) = planning_parent_auditor_review(
            0,
            false,
            context.plan.review_aggregation_policy,
            rejection,
        )?;
        if rejection == AuditorRejectionKind::EvidenceQuality {
            insert_conflicting_child_audit(&mut child_report, &parent_auditor_reports)?;
        }
        let candidate = inspect_assignment_candidate(context, preflight)?;
        child_report
            .files_changed
            .clone_from(&candidate.changed_paths);
        let expected_denial = GateDenialReason::AuditorRepair { rejection };
        let expected_class = match rejection {
            AuditorRejectionKind::EvidenceQuality => FailureClass::Unknown,
            AuditorRejectionKind::ImplementationDefect => FailureClass::ModelQuality,
        };
        let mut retry_feedback = None;
        match decide_parent_auditor_gate(
            context,
            outcome,
            preflight,
            run_id.as_str(),
            &context.dirs.reports.join("planning.json"),
            true,
            false,
            false,
            true,
            false,
            false,
            false,
            Some(candidate),
            child_report,
            &parent_auditor_reports,
            &commands,
            &mut retry_feedback,
        )? {
            ParentAuditorGateDisposition::Retry { failure_class } => {
                assert!(expect_retry);
                assert_eq!(failure_class, expected_class);
                let Some(ChildAttemptCorrection::Gate(denial, _)) = retry_feedback else {
                    panic!("Planning review must request a typed correction");
                };
                assert_eq!(denial.reason, expected_denial);
                assert_eq!(
                    denial.next_safe_operation,
                    crate::gate_denial::NextSafeOperation::EvidenceOnlyReaudit
                );
                record_parent_auditor_retry(context.artifacts, &attempt, Some(failure_class))?;
            }
            ParentAuditorGateDisposition::Complete { report, .. } => {
                assert!(!expect_retry);
                assert!(report.rejected && !report.accepted);
                assert!(report
                    .gate_denials
                    .iter()
                    .any(|denial| denial.reason == expected_denial));
                if attempt_number > 1 {
                    assert_eq!(report.gate_denials.len(), 2);
                    assert_eq!(
                        report.gate_denials[0].reason,
                        GateDenialReason::AuditorRepair {
                            rejection: AuditorRejectionKind::EvidenceQuality,
                        }
                    );
                    assert_eq!(report.gate_denials[1].reason, expected_denial);
                    assert_eq!(report.gate_correction_outcomes.len(), 2);
                    assert_eq!(
                        report.gate_correction_outcomes[0].terminal_class,
                        GateCorrectionTerminalClass::Escalated
                    );
                    assert_eq!(
                        report.gate_correction_outcomes[1].terminal_class,
                        GateCorrectionTerminalClass::Exhausted
                    );
                }
                persist_parent_terminal_assignment_outcome(
                    context,
                    &mut attempt,
                    &report,
                    &parent_auditor_reports,
                    &commands,
                    false,
                    false,
                    false,
                    false,
                )?;
            }
        }
        let stored: AttemptOutcomeEvidence =
            serde_json::from_slice(&fs::read(context.run_dir.join(format!(
                "selection-attempts/planning.attempt-{attempt_number}.json"
            )))?)?;
        assert_eq!(stored.parent_result, Some(OutcomeResult::Rejected));
        assert_eq!(stored.failure_class, Some(expected_class));
        Ok(())
    }

    #[test]
    fn depth_three_planning_quorum_routes_report_rejection_by_kind() -> Result<()> {
        use crate::selection::FailureClass;

        let assignment = phase_fixture_assignment("planning", AssignmentPhase::Planning);
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        for (kind, expected_class) in [
            (AuditorRejectionKind::EvidenceQuality, FailureClass::Unknown),
            (
                AuditorRejectionKind::ImplementationDefect,
                FailureClass::ModelQuality,
            ),
        ] {
            let (report, mut parent_auditor_reports, commands) = planning_parent_auditor_review(
                0,
                false,
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 },
                kind,
            )?;
            let aggregate = report.review_lens_aggregate.as_ref().unwrap();
            assert_eq!(aggregate.decision, ReviewAggregationDecision::Accept);
            assert_eq!(aggregate.validated_accepts, 1);
            assert!(aggregate.lens_verdicts.iter().any(|verdict| {
                verdict.lens.information_scope == ReviewInformationScope::DiffOnly
                    && verdict.effective_verdict == ReviewLensVerdictStatus::Accept
            }));
            assert!(aggregate.lens_verdicts.iter().any(|verdict| {
                verdict.lens.information_scope == ReviewInformationScope::OutputReportOnly
                    && verdict.effective_verdict == ReviewLensVerdictStatus::Reject
            }));
            assert!(report.rejected);

            let failure = parent_auditor_gate_failure(
                &assignment,
                &report,
                &parent_auditor_reports,
                true,
                false,
                &ledger,
            )?
            .context("the Planning report lens did not accept")?;
            assert_eq!(failure.rejection_kind, Some(kind));
            assert_eq!(
                failure.reason,
                GateDenialReason::AuditorRepair { rejection: kind }
            );
            assert_eq!(failure.source, GateCheckSource::Auditor);
            assert_eq!(
                evidence_quality_correction_allowed(failure.rejection_kind, false, false, 0, 1),
                kind == AuditorRejectionKind::EvidenceQuality,
            );

            assert!(report.gate_denials.is_empty());
            assert_eq!(
                parent_terminal_rejection_class(
                    &report,
                    assignment.phase,
                    &parent_auditor_reports,
                    &commands,
                ),
                expected_class
            );
            // Legacy classifier inputs can retain a valid lens verdict with no typed reason.
            for auditor in &mut parent_auditor_reports {
                auditor.rejection_kind = None;
            }
            assert_eq!(
                parent_terminal_rejection_class(
                    &report,
                    assignment.phase,
                    &parent_auditor_reports,
                    &commands,
                ),
                FailureClass::ModelQuality
            );
        }
        Ok(())
    }

    #[test]
    fn depth_three_planning_auditor_timeout_preserves_valid_report_rejection() -> Result<()> {
        let (report, parent_auditor_reports, parent_auditor_commands) =
            planning_parent_auditor_review(
                0,
                true,
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 },
                AuditorRejectionKind::ImplementationDefect,
            )?;
        let aggregate = report.review_lens_aggregate.as_ref().unwrap();
        assert!(report.rejected);
        assert_eq!(
            aggregate.authority(),
            ReviewLensAggregateAuthority::ParentComputed
        );
        assert_eq!(aggregate.decision, ReviewAggregationDecision::Accept);
        assert_eq!(aggregate.validated_accepts, 1);
        assert_eq!(aggregate.procedural_failures, 1);
        assert!(aggregate.lens_verdicts.iter().any(|verdict| {
            verdict.lens.information_scope == ReviewInformationScope::OutputReportOnly
                && verdict.effective_verdict == ReviewLensVerdictStatus::Reject
                && review_lens_has_valid_report_judgment(verdict)
        }));
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &parent_auditor_reports,
                &parent_auditor_commands,
            ),
            crate::selection::FailureClass::ModelQuality
        );
        Ok(())
    }

    #[test]
    fn depth_three_planning_failed_auditor_process_cannot_establish_rejection() -> Result<()> {
        let (report, parent_auditor_reports, parent_auditor_commands) =
            planning_parent_auditor_review(
                1,
                false,
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 },
                AuditorRejectionKind::ImplementationDefect,
            )?;
        let auditor = &report.audit_reports[0];
        assert_eq!(auditor.status, ReviewStatus::Rejected);
        let process_record = auditor.commands_run.last().unwrap();
        assert_eq!(process_record.exit_code, Some(1));
        assert_eq!(process_record.status, ReviewStatus::Failed);
        assert_eq!(
            auditor.findings[0].message,
            "planning report omitted acceptance criteria"
        );
        assert!(report.rejected);
        let aggregate = report.review_lens_aggregate.as_ref().unwrap();
        assert_eq!(aggregate.decision, ReviewAggregationDecision::Accept);
        assert_eq!(aggregate.validated_accepts, 1);
        assert_eq!(aggregate.rejected_lenses, 0);
        let verdict = aggregate
            .lens_verdicts
            .iter()
            .find(|verdict| {
                verdict.lens.information_scope == ReviewInformationScope::OutputReportOnly
            })
            .unwrap();
        assert_eq!(
            verdict.effective_verdict,
            ReviewLensVerdictStatus::ProceduralFailure
        );
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &parent_auditor_reports,
                &parent_auditor_commands,
            ),
            crate::selection::FailureClass::Unknown
        );
        Ok(())
    }

    #[test]
    fn depth_three_planning_all_must_accept_timeout_preserves_valid_report_rejection() -> Result<()>
    {
        let (report, parent_auditor_reports, parent_auditor_commands) =
            planning_parent_auditor_review(
                0,
                true,
                ReviewAggregationPolicy::AllMustAccept,
                AuditorRejectionKind::ImplementationDefect,
            )?;
        let aggregate = report.review_lens_aggregate.as_ref().unwrap();
        assert!(report.rejected);
        assert_eq!(
            aggregate.decision,
            ReviewAggregationDecision::ProceduralFailure
        );
        assert!(aggregate.lens_verdicts.iter().any(|verdict| {
            verdict.lens.information_scope == ReviewInformationScope::OutputReportOnly
                && verdict.effective_verdict == ReviewLensVerdictStatus::Reject
                && review_lens_has_valid_report_judgment(verdict)
        }));
        assert!(aggregate.lens_verdicts.iter().any(|verdict| {
            verdict.lens.information_scope == ReviewInformationScope::FullChildTranscript
                && verdict.effective_verdict == ReviewLensVerdictStatus::ProceduralFailure
        }));
        let timeout = parent_auditor_commands
            .iter()
            .find(|command| command.timed_out)
            .unwrap();
        assert!(report.commands_run.contains(timeout));
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &parent_auditor_reports,
                &parent_auditor_commands,
            ),
            crate::selection::FailureClass::ModelQuality
        );
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Execution,
                &parent_auditor_reports,
                &parent_auditor_commands,
            ),
            crate::selection::FailureClass::Unknown
        );
        Ok(())
    }

    #[test]
    fn depth_three_planning_parent_terminal_reject_classifies_mixed_lens_rejections() -> Result<()>
    {
        let assignment = phase_fixture_assignment("planning", AssignmentPhase::Planning);
        let (mut report, mut auditors, commands) = planning_parent_auditor_review(
            0,
            false,
            ReviewAggregationPolicy::AllMustAccept,
            AuditorRejectionKind::EvidenceQuality,
        )?;
        let aggregate = report.review_lens_aggregate.as_mut().unwrap();
        assert_eq!(aggregate.decision, ReviewAggregationDecision::Reject);
        let (index, diff_verdict) = aggregate
            .lens_verdicts
            .iter_mut()
            .enumerate()
            .find(|(_, verdict)| verdict.lens.information_scope == ReviewInformationScope::DiffOnly)
            .context("missing diff-only lens")?;
        diff_verdict.reported_verdict = ReviewLensVerdictStatus::Reject;
        diff_verdict.effective_verdict = ReviewLensVerdictStatus::Reject;
        assert!(diff_verdict.reported && diff_verdict.validation_errors.is_empty());
        aggregate.validated_accepts = 0;
        aggregate.rejected_lenses = 2;
        let diff_auditor = &mut auditors[index];
        diff_auditor.status = ReviewStatus::Rejected;
        diff_auditor.accepted = false;
        diff_auditor.rejected = true;
        diff_auditor.rejection_kind = Some(AuditorRejectionKind::ImplementationDefect);

        assert_eq!(
            parent_auditor_rejection_kind(&assignment, &report, &auditors),
            Some(AuditorRejectionKind::ImplementationDefect)
        );
        assert!(report.gate_denials.is_empty());
        assert_eq!(
            parent_terminal_rejection_class(&report, assignment.phase, &auditors, &commands),
            FailureClass::ModelQuality
        );
        Ok(())
    }

    #[test]
    fn parent_terminal_reject_uses_parent_evidence_quality_despite_child_audit() -> Result<()> {
        let assignment = phase_fixture_assignment("planning", AssignmentPhase::Planning);
        let (mut report, parent_auditor_reports, parent_auditor_commands) =
            planning_parent_auditor_review(
                0,
                false,
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 },
                AuditorRejectionKind::EvidenceQuality,
            )?;
        insert_conflicting_child_audit(&mut report, &parent_auditor_reports)?;

        let ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        let failure = parent_auditor_gate_failure(
            &assignment,
            &report,
            &parent_auditor_reports,
            true,
            false,
            &ledger,
        )?
        .context("the Planning report lens did not accept")?;
        assert_eq!(
            failure.rejection_kind,
            Some(AuditorRejectionKind::EvidenceQuality)
        );
        assert_eq!(
            failure.reason,
            GateDenialReason::AuditorRepair {
                rejection: AuditorRejectionKind::EvidenceQuality,
            }
        );

        // Exercise terminal classification directly, before a typed denial can supply the class.
        assert!(report.gate_denials.is_empty());
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                assignment.phase,
                &parent_auditor_reports,
                &parent_auditor_commands,
            ),
            FailureClass::Unknown
        );
        Ok(())
    }

    #[test]
    fn parent_terminal_rejection_preserves_child_timeout_with_valid_auditor_rejection() -> Result<()>
    {
        let (report, parent_auditor_reports, parent_auditor_commands) =
            planning_parent_auditor_review(
                0,
                true,
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 },
                AuditorRejectionKind::ImplementationDefect,
            )?;
        let auditor_timeout = parent_auditor_commands
            .iter()
            .find(|command| command.timed_out)
            .unwrap()
            .clone();
        let mut child_timeout = auditor_timeout.clone();
        child_timeout.cwd = PathBuf::from("worker");
        // Even an identical worker record must count separately.
        for command in [child_timeout, auditor_timeout] {
            let mut report = report.clone();
            report.commands_run.insert(0, command);
            assert_eq!(
                parent_terminal_rejection_class(
                    &report,
                    AssignmentPhase::Planning,
                    &parent_auditor_reports,
                    &parent_auditor_commands,
                ),
                crate::selection::FailureClass::Unknown
            );
        }
        Ok(())
    }

    #[test]
    fn parent_terminal_rejection_preserves_nested_worker_timeout_or_grok_tail() -> Result<()> {
        let (mut report, parent_auditor_reports, parent_auditor_commands) =
            planning_parent_auditor_review(
                0,
                false,
                ReviewAggregationPolicy::AllMustAccept,
                AuditorRejectionKind::ImplementationDefect,
            )?;
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &parent_auditor_reports,
                &parent_auditor_commands,
            ),
            crate::selection::FailureClass::ModelQuality
        );
        report.worker_reports.push(serde_json::from_value(json!({
            "id": "nested-worker", "role": "worker", "accepted": false,
            "rejected": true, "status": "failed",
        }))?);
        for (timed_out, error) in [
            (true, None),
            (
                false,
                Some("Grok native inference failure tail (detail redacted)"),
            ),
        ] {
            let command = serde_json::from_value(json!({
                "command": ["grok", "--prompt-file", "worker.prompt.md"],
                "cwd": "worker", "exit_code": 1, "status": "failed",
                "timeout_seconds": 60, "duration_ms": 1000, "timed_out": timed_out,
                "error": error,
            }))?;
            report.worker_reports[0].commands_run = vec![command];
            assert_eq!(
                parent_terminal_rejection_class(
                    &report,
                    AssignmentPhase::Planning,
                    &parent_auditor_reports,
                    &parent_auditor_commands,
                ),
                crate::selection::FailureClass::Unknown
            );
        }
        Ok(())
    }

    #[test]
    fn parent_terminal_rejection_ignores_child_supplied_auditor_timeout_record() -> Result<()> {
        let (mut report, parent_auditor_reports, _) = planning_parent_auditor_review(
            0,
            false,
            ReviewAggregationPolicy::AllMustAccept,
            AuditorRejectionKind::ImplementationDefect,
        )?;
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &parent_auditor_reports,
                &[],
            ),
            crate::selection::FailureClass::ModelQuality
        );
        let child_timeout: CommandRunRecord = serde_json::from_value(json!({
            "command": ["grok", "--prompt-file", "child.prompt.md"],
            "cwd": "child", "status": "failed", "timeout_seconds": 60,
            "duration_ms": 60_000, "timed_out": true,
        }))?;
        let mut child_supplied_audit = report.audit_reports[0].clone();
        child_supplied_audit.id = "child-auditor".into();
        child_supplied_audit
            .commands_run
            .push(child_timeout.clone());
        report.audit_reports.insert(0, child_supplied_audit);
        report.commands_run.insert(0, child_timeout);
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &parent_auditor_reports,
                &[],
            ),
            crate::selection::FailureClass::Unknown
        );
        Ok(())
    }

    #[test]
    fn parent_terminal_reject_classifies_acceptance_failure_as_model_quality() {
        let report = rejected_assignment_report();
        assert!(parent_terminal_reject_is_attributable(
            &report, false, false, false, false
        ));
        assert_eq!(
            parent_terminal_rejection_class(&report, AssignmentPhase::Execution, &[], &[]),
            crate::selection::FailureClass::ModelQuality
        );
    }

    #[test]
    fn parent_terminal_reject_preserves_unknown_cause_after_native_timeout() {
        let mut report = rejected_assignment_report();
        // Replay the R37 worker timeout followed by successful auditor commands.
        let mut command: CommandRunRecord = serde_json::from_value(serde_json::json!({
            "command": ["grok", "--prompt-file", "worker.prompt.md"],
            "cwd": "worker", "exit_code": 255, "status": "failed",
            "timeout_seconds": 1200, "duration_ms": 1202436,
            "timed_out": true,
            "error": "external agent timed out after 1200 seconds"
        }))
        .unwrap();
        report.commands_run.push(command.clone());
        command.timed_out = false;
        command.exit_code = Some(0);
        command.status = ReviewStatus::Succeeded;
        command.error = None;
        report.commands_run.push(command);
        assert!(parent_terminal_reject_is_attributable(
            &report, false, false, false, false
        ));
        assert_eq!(
            parent_terminal_rejection_class(&report, AssignmentPhase::Execution, &[], &[]),
            crate::selection::FailureClass::Unknown
        );
        assert!(!report.accepted);
        assert!(report.rejected);
    }

    #[test]
    fn parent_terminal_reject_preserves_unknown_native_inference_failure_cause() {
        let mut report = rejected_assignment_report();
        let command: CommandRunRecord = serde_json::from_value(serde_json::json!({
            "command": ["grok", "--prompt-file", "worker.prompt.md"],
            "cwd": "worker", "exit_code": 1, "status": "failed",
            "timeout_seconds": 1200, "duration_ms": 1000, "timed_out": false,
            "error": "Grok native inference failure tail (last <=8 events): shell.turn.inference_failed: inference failure (detail redacted; cause unknown)"
        })).unwrap();
        report.commands_run.push(command);
        assert_eq!(
            parent_terminal_rejection_class(&report, AssignmentPhase::Execution, &[], &[]),
            crate::selection::FailureClass::Unknown
        );
        assert!(!report.accepted);
        assert!(report.rejected);
    }

    #[test]
    fn parent_terminal_reject_keeps_environment_and_authority_non_quality() {
        let report = rejected_assignment_report();
        assert!(!parent_terminal_reject_is_attributable(
            &report, true, false, false, false
        ));
        assert!(!parent_terminal_reject_is_attributable(
            &report, false, true, false, false
        ));
        assert!(!parent_terminal_reject_is_attributable(
            &report, false, false, true, false
        ));
        assert!(!parent_terminal_reject_is_attributable(
            &report, false, false, false, true
        ));
    }

    #[test]
    fn parent_terminal_reject_evidence_only_stamp_requires_clear_operational_gates() -> Result<()> {
        let (mut report, _, _) = planning_parent_auditor_review(
            0,
            false,
            ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 },
            AuditorRejectionKind::EvidenceQuality,
        )?;
        report.gate_denials.push(GateDenial::new(
            "planning-evidence",
            GateDenialReason::AuditorRepair {
                rejection: AuditorRejectionKind::EvidenceQuality,
            },
            VerifiedGateContext::new(&report.id, GateCheckSource::Auditor, &report.assigned_paths)?,
        )?);
        assert!(!parent_terminal_reject_is_attributable(
            &report, false, false, false, false
        ));
        assert!(parent_terminal_reject_is_evidence_only(
            &report, false, false, false, false
        ));
        assert!(!parent_terminal_reject_is_evidence_only(
            &report, true, false, false, false
        ));
        assert!(!parent_terminal_reject_is_evidence_only(
            &report, false, true, false, false
        ));
        assert!(!parent_terminal_reject_is_evidence_only(
            &report, false, false, true, false
        ));
        assert!(!parent_terminal_reject_is_evidence_only(
            &report, false, false, false, true
        ));

        report.gate_denials.push(GateDenial::new(
            "planning-budget",
            GateDenialReason::BudgetAdmission {
                denial: BudgetAdmissionDenial::HardTokenCeiling,
            },
            VerifiedGateContext::new(
                &report.id,
                GateCheckSource::BudgetAdmission,
                std::iter::empty::<&Path>(),
            )?,
        )?);
        assert!(!parent_terminal_reject_is_evidence_only(
            &report, false, false, false, false
        ));
        report.gate_denials.pop();

        report
            .environment_failures
            .push(EnvironmentFailure::sandbox_unavailable(
                "fixture environment failure".to_string(),
            ));
        assert!(!parent_terminal_reject_is_evidence_only(
            &report, false, false, false, false
        ));
        Ok(())
    }

    #[test]
    fn parent_terminal_reject_uses_latest_uncorrected_gate_denial() -> Result<()> {
        let (mut report, auditors, commands) = planning_parent_auditor_review(
            0,
            false,
            ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 },
            AuditorRejectionKind::ImplementationDefect,
        )?;
        let context =
            VerifiedGateContext::new(&report.id, GateCheckSource::Auditor, &report.assigned_paths)?;
        let evidence = GateDenial::new(
            "planning-evidence",
            GateDenialReason::AuditorRepair {
                rejection: AuditorRejectionKind::EvidenceQuality,
            },
            context.clone(),
        )?;
        let implementation = GateDenial::new(
            "planning-implementation",
            GateDenialReason::AuditorRepair {
                rejection: AuditorRejectionKind::ImplementationDefect,
            },
            context,
        )?;
        report.gate_denials = vec![evidence.clone(), implementation];
        report
            .gate_correction_outcomes
            .push(GateCorrectionOutcomeRecord {
                denial_id: evidence.denial_id.as_str().to_string(),
                correction_correlation_id: evidence.correction_correlation_id.as_str().to_string(),
                route: evidence.route,
                terminal_class: GateCorrectionTerminalClass::Escalated,
                correction_attempts: 1,
            });

        assert!(parent_terminal_reject_is_attributable(
            &report, false, false, false, false
        ));
        assert!(!parent_terminal_reject_is_evidence_only(
            &report, false, false, false, false
        ));
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &auditors,
                &commands
            ),
            FailureClass::ModelQuality,
        );

        report.gate_denials.swap(0, 1);
        assert!(!parent_terminal_reject_is_attributable(
            &report, false, false, false, false
        ));
        assert!(parent_terminal_reject_is_evidence_only(
            &report, false, false, false, false
        ));
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &auditors,
                &commands
            ),
            FailureClass::Unknown,
        );

        report
            .gate_correction_outcomes
            .last_mut()
            .unwrap()
            .terminal_class = GateCorrectionTerminalClass::SelfCorrected;
        assert!(parent_terminal_reject_is_attributable(
            &report, false, false, false, false
        ));
        assert!(!parent_terminal_reject_is_evidence_only(
            &report, false, false, false, false
        ));
        assert_eq!(
            parent_terminal_rejection_class(
                &report,
                AssignmentPhase::Planning,
                &auditors,
                &commands
            ),
            FailureClass::ModelQuality,
        );
        Ok(())
    }

    #[test]
    fn latency_and_fallback_denials_are_terminal_child_refusals() {
        for (index, denial) in [
            crate::gate_denial::ApprovalReviewDenial::LatencyBudgetExceeded,
            crate::gate_denial::ApprovalReviewDenial::DuplexFallbackRequired,
        ]
        .into_iter()
        .enumerate()
        {
            let denial = GateDenial::from_approval_review(
                format!("pre-action-refusal-{index}"),
                "child-a",
                denial,
                ["src/lib.rs"],
            )
            .expect("typed pre-action refusal");
            assert!(is_child_pre_action_refusal(&denial));
            assert_eq!(denial.retryability, GateRetryability::NotRetryable);
        }

        let correctable = GateDenial::from_approval_review(
            "pre-action-correctable",
            "child-a",
            crate::gate_denial::ApprovalReviewDenial::SensitiveRead,
            ["private/token.txt"],
        )
        .expect("typed correctable denial");
        assert!(!is_child_pre_action_refusal(&correctable));
        assert_eq!(
            correctable.retryability,
            GateRetryability::RetryAfterCorrection
        );
    }

    #[test]
    fn parent_auditor_repair_requires_every_safety_precondition() {
        assert!(parent_auditor_repair_eligible(
            true, true, false, false, false
        ));
        for blocked in [
            (false, true, false, false, false),
            (true, false, false, false, false),
            (true, true, true, false, false),
            (true, true, false, true, false),
            (true, true, false, false, true),
        ] {
            assert!(!parent_auditor_repair_eligible(
                blocked.0, blocked.1, blocked.2, blocked.3, blocked.4
            ));
        }
    }

    #[test]
    fn final_report_failure_flags_keep_independent_findings() {
        assert_eq!(
            final_report_failure_flags(true, false, false),
            FinalReportFailureFlags {
                assignment_failed: false,
                auditor_failed: false,
                worker_failed: false,
            }
        );
        assert_eq!(
            final_report_failure_flags(false, true, true),
            FinalReportFailureFlags {
                assignment_failed: true,
                auditor_failed: true,
                worker_failed: true,
            }
        );
        assert_eq!(
            final_report_failure_flags(true, true, false),
            FinalReportFailureFlags {
                assignment_failed: false,
                auditor_failed: true,
                worker_failed: false,
            }
        );
    }

    fn launch_fixture_command() -> ExternalAgentCommand {
        ExternalAgentCommand::codex(
            Path::new("unused-codex"),
            Path::new("/tmp/work"),
            Path::new("prompt.txt"),
            Path::new("log.jsonl"),
            Path::new("out.txt"),
            Duration::from_secs(1),
        )
    }

    fn quota_runtime_config(runtimes: &[&str]) -> crate::optimizer::quota_pools::QuotaConfig {
        use crate::optimizer::quota_pools::{
            AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
            QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
        };
        QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: runtimes
                .iter()
                .map(|runtime| EntitlementDescriptor {
                    runtime: crate::optimizer::ids::RuntimeSlug::new(*runtime)
                        .expect("quota runtime"),
                    account: AccountId::new(format!("{runtime}-account")).expect("quota account"),
                    pool_kind: PoolKind::Metered,
                    window: ResetWindow::None,
                    nominal_capacity: NominalCapacity::Unknown,
                    rate_limits: RateLimits::default(),
                    priority_tier: None,
                    exhaustion_behavior: ExhaustionBehavior::FailClosed,
                    authorized_alternatives: Vec::new(),
                    declared_list_price_microunits: Some(1),
                })
                .collect(),
        }
    }

    fn quota_usage_command(root: &Path) -> ExternalAgentCommand {
        ExternalAgentCommand::codex(
            Path::new("unused-codex"),
            root,
            root.join("prompt.txt"),
            root.join("usage.jsonl"),
            root.join("output.json"),
            Duration::from_secs(1),
        )
    }

    fn launch_fixture_options(runtime: SupervisorRuntime) -> SupervisorRunOptions {
        SupervisorRunOptions {
            repo: PathBuf::from("."),
            plan_file: PathBuf::from("plan.json"),
            run_id: RunId::new("selected-runtime-launch").expect("valid run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: None,
        }
    }

    fn phase_fixture_assignment(id: &str, phase: AssignmentPhase) -> OrchestratorAssignment {
        OrchestratorAssignment {
            assignment_shape: None,
            id: id.to_string(),
            phase,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }
    }

    #[test]
    fn typed_assignment_phase_selects_workspace_access_independent_of_id() {
        let planning = phase_fixture_assignment("execution-looking-id", AssignmentPhase::Planning);
        let planning_schedule = [AssignmentScheduleEntry {
            assignment_id: planning.id.clone(),
            parent_assignment_id: None,
            depth: MIN_SUPERVISOR_DEPTH,
            flattened_index: 0,
        }];
        let planning_phase =
            validated_assignment_phase_for_launch(&planning, 0, &planning_schedule)
                .expect("planning assignment is bound to its validated schedule entry");
        let planning_command = configure_assignment_phase_command(
            launch_fixture_command(),
            planning_phase,
            &planning.assigned_paths,
        )
        .expect("planning command is read-only");
        assert_eq!(planning_command.workspace_access, WorkspaceAccess::ReadOnly);
        assert!(planning_command.worktree_control_exceptions.is_empty());

        let execution = phase_fixture_assignment("planning-looking-id", AssignmentPhase::Execution);
        let execution_schedule = [AssignmentScheduleEntry {
            assignment_id: execution.id.clone(),
            parent_assignment_id: None,
            depth: MIN_SUPERVISOR_DEPTH,
            flattened_index: 0,
        }];
        let execution_phase =
            validated_assignment_phase_for_launch(&execution, 0, &execution_schedule)
                .expect("execution assignment is bound to its validated schedule entry");
        let execution_command = configure_assignment_phase_command(
            launch_fixture_command(),
            execution_phase,
            &execution.assigned_paths,
        )
        .expect("execution command retains bounded writes");
        assert_eq!(
            execution_command.workspace_access,
            WorkspaceAccess::ReadWrite
        );
        assert!(execution_command.worktree_control_exceptions.is_empty());
    }

    fn eligible_managed_child_materialization_gate() -> ManagedChildMaterializationGate {
        ManagedChildMaterializationGate {
            bound_managed_git_boundary: true,
            verified_execution: true,
            process_completed: true,
            containment_verified: true,
            publishable: true,
            structured_report_valid: true,
            report_succeeded: true,
            writable_workspace: true,
            isolated_managed_child: true,
            primary_integrity_verified: true,
            sandbox_denials_absent: true,
            pre_action_refusals_absent: true,
            external_side_effect_absent: true,
        }
    }

    #[test]
    fn successful_writable_adapter_report_is_eligible_for_private_materialization() {
        assert!(eligible_managed_child_materialization_gate().eligible());
    }

    #[test]
    fn private_materialization_gate_refuses_failed_unverified_and_read_only_attempts() {
        let baseline = eligible_managed_child_materialization_gate();
        for refused in [
            ManagedChildMaterializationGate {
                process_completed: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                containment_verified: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                publishable: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                structured_report_valid: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                report_succeeded: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                verified_execution: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                writable_workspace: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                isolated_managed_child: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                primary_integrity_verified: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                sandbox_denials_absent: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                pre_action_refusals_absent: false,
                ..baseline
            },
            ManagedChildMaterializationGate {
                external_side_effect_absent: false,
                ..baseline
            },
        ] {
            assert!(
                !refused.eligible(),
                "refused gate became eligible: {refused:?}"
            );
        }
    }

    #[test]
    fn assignment_phase_launch_rejects_schedule_id_mismatch() {
        let assignment = phase_fixture_assignment("child-a", AssignmentPhase::Planning);
        let schedule = [AssignmentScheduleEntry {
            assignment_id: "child-b".to_string(),
            parent_assignment_id: None,
            depth: MIN_SUPERVISOR_DEPTH,
            flattened_index: 0,
        }];
        let error = validated_assignment_phase_for_launch(&assignment, 0, &schedule)
            .expect_err("mismatched schedule identity must fail closed");
        assert!(error
            .to_string()
            .contains("not bound to its validated schedule entry"));
    }

    #[test]
    fn assignment_phase_launch_rejects_schedule_index_mismatch() {
        let assignment = phase_fixture_assignment("child-a", AssignmentPhase::Planning);
        let schedule = [AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: MIN_SUPERVISOR_DEPTH,
            flattened_index: 1,
        }];
        let error = validated_assignment_phase_for_launch(&assignment, 0, &schedule)
            .expect_err("mismatched flattened index must fail closed");
        assert!(error
            .to_string()
            .contains("not bound to its validated schedule entry"));
    }

    fn worker_plan(model: &str) -> SupervisorPlan {
        let mut plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "selected runtime launch".to_string(),
            task_file: None,
            max_depth: MIN_SUPERVISOR_DEPTH,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: DEFAULT_CHILD_TIMEOUT_SECONDS,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: Vec::new(),
        };
        plan.role_models.insert(
            AgentRole::Worker,
            RoleModelSelection {
                model: Some(model.to_string()),
                reasoning_effort: Some("high".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        plan
    }

    #[test]
    fn model_less_cli_fake_bind_and_prompt_keep_synthetic_provenance() -> Result<()> {
        let mut plan = worker_plan("unused-model");
        plan.role_models.clear();
        let assignment = phase_fixture_assignment("model-less-fake", AssignmentPhase::Execution);
        plan.assignments = vec![assignment.clone()];
        let options = launch_fixture_options(SupervisorRuntime::Fake);
        let bound = bind_selected_runtime_launch(
            quota_usage_command(Path::new(".")),
            &assignment,
            &plan,
            &options,
            SupervisorRuntime::Fake,
            &RuntimeModelCatalog::LocalDeterministicFake,
            false,
            None,
            &ChildAttemptPurpose::Ordinary,
        )?;
        assert_eq!(bound.command.model, None);
        assert_eq!(bound.model_provenance.configured_model, None);
        assert_eq!(bound.model_provenance.launched_model, None);
        assert_eq!(
            bound.model_provenance.launch_runtime,
            SupervisorRuntime::Fake
        );
        assert_eq!(
            bound.model_provenance.resolution_observation,
            ModelResolutionObservation::PreferredModel,
        );
        assert_eq!(bound.model_provenance.transition_subject_model(), None);

        let prompt_plan = runtime_resolved_prompt_plan(
            &plan,
            &assignment,
            SupervisorRuntime::Fake,
            SupervisorRuntime::Fake,
            &RuntimeModelCatalog::LocalDeterministicFake,
        )?;
        assert_eq!(
            prompt_plan.role_models[&AgentRole::ChildOrchestrator].model,
            None,
        );
        Ok(())
    }

    fn valid_child_plan_with_nested_worker() -> Result<SupervisorPlan> {
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "child-with-worker".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: vec![WorkerAssignment {
                id: "nested-worker".to_string(),
                role: AgentRole::Worker,
                role_category: None,
                selection_source: None,
                assigned_paths: vec![PathBuf::from("README.md")],
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                task: None,
                environment_requirements: Vec::new(),
                report_path: None,
            }],
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut plan = worker_plan("gpt-5.6-codex");
        plan.assignments = vec![assignment];
        let metadata = SupervisorPlanMetadata {
            assignment_schedule: vec![AssignmentScheduleEntry {
                assignment_id: "child-with-worker".to_string(),
                parent_assignment_id: None,
                depth: MIN_SUPERVISOR_DEPTH,
                flattened_index: 0,
            }],
            ..SupervisorPlanMetadata::default()
        };
        validate_supervisor_plan(plan, metadata).map(|(plan, _)| plan)
    }

    #[test]
    fn only_verified_confinement_admits_worktree_writes_and_primary_stays_refused() {
        assert!(SupervisorRuntime::Codex
            .capabilities()
            .admits_worktree_writable());
        for runtime in [
            SupervisorRuntime::Grok,
            SupervisorRuntime::Cursor,
            SupervisorRuntime::ClaudeCode,
            SupervisorRuntime::GeminiCli,
            SupervisorRuntime::DeepSeek,
        ] {
            assert!(!runtime.capabilities().admits_worktree_writable());
            assert_eq!(
                crate::runtime_adapter::AdapterId::from_runtime(runtime)
                    .writable_leaf_launch_refusal(),
                Some("side_effect_confinement != verified")
            );
        }
        assert!(!SupervisorRuntime::Codex
            .capabilities()
            .admits_writable_release());
        assert!(!SupervisorRuntime::Fake
            .capabilities()
            .admits_worktree_writable());
        assert_eq!(
            crate::runtime_adapter::AdapterId::Fake.writable_leaf_launch_refusal(),
            Some("writable_workspace == unsupported")
        );
        let worktree = launch_fixture_command();
        assert_eq!(
            worktree.writable_launch_target,
            crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree
        );
        assert_eq!(
            crate::runtime_adapter::AdapterId::Codex
                .writable_launch_refusal(worktree.writable_launch_target),
            None
        );
        assert!(worktree.hidden_roots.is_empty());
        assert!(
            !requires_hosted_pre_action_review(&worktree),
            "managed-worktree Codex must use native workspace-write instead of optional duplex review"
        );
        let evidence_reaudit = worktree
            .clone()
            .with_workspace_access(WorkspaceAccess::ReadOnly);
        assert!(requires_hosted_pre_action_review(&evidence_reaudit));
        let primary = launch_fixture_command().with_writable_launch_target(
            crate::runtime_adapter::WritableLaunchTarget::PrimaryWorktree,
        );
        assert_eq!(
            crate::runtime_adapter::AdapterId::Codex
                .writable_launch_refusal(primary.writable_launch_target),
            Some("blocking_pre_action_callback != All")
        );
        assert!(requires_hosted_pre_action_review(&primary));
    }

    #[test]
    fn worktree_writable_admission_requires_all_three_authenticated_factors() {
        let assigned_paths = vec![PathBuf::from("README.md")];
        let worktree = WorktreeRecord {
            name: "child-a".to_string(),
            path: PathBuf::from("/tmp/work"),
            branch: "mars/child-a".to_string(),
        };
        let claim = PathClaim {
            token: crate::sync::ClaimToken::from_u64(7),
            agent_id: "child-a".to_string(),
            paths: assigned_paths.clone(),
        };
        let command = launch_fixture_command();

        let admission = worktree_writable_admission_record(
            "child-a",
            &assigned_paths,
            2,
            &worktree,
            &claim,
            std::slice::from_ref(&claim),
            &command,
            SupervisorRuntime::Codex,
            AssignmentPhase::Execution,
        )
        .expect("all three factors admit the managed worktree")
        .expect("writable managed worktree produces admission evidence");
        assert_eq!(
            admission,
            crate::external_agent::WorktreeWritableAdmission {
                version: crate::external_agent::WORKTREE_WRITABLE_ADMISSION_SCHEMA_VERSION,
                assignment_id: "child-a".to_string(),
                attempt: 2,
                target: crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree,
                worktree: crate::external_agent::ManagedWorktreeAdmission {
                    kind: crate::external_agent::ManagedWorktreeAdmissionKind::ManagedDisposable,
                    worktree_id: "child-a".to_string(),
                },
                claims: crate::external_agent::HeldPathClaimsAdmission {
                    state: crate::external_agent::HeldPathClaimsAdmissionState::Held,
                    token: 7,
                    paths: assigned_paths.clone(),
                },
                native_sandbox: crate::external_agent::NativeSandboxAdmission {
                    runtime: SupervisorRuntime::Codex,
                    workspace_access: WorkspaceAccess::ReadWrite,
                    side_effect_confinement:
                        crate::runtime_adapter::SideEffectConfinement::Verified,
                },
            }
        );

        let mut serialized = serde_json::to_value(&admission).expect("serialize admission");
        serialized
            .as_object_mut()
            .expect("admission is an object")
            .insert("untrusted".to_string(), serde_json::Value::Bool(true));
        assert!(
            serde_json::from_value::<crate::external_agent::WorktreeWritableAdmission>(serialized)
                .is_err(),
            "typed admission evidence must reject unknown fields"
        );

        let primary = command.clone().with_writable_launch_target(
            crate::runtime_adapter::WritableLaunchTarget::PrimaryWorktree,
        );
        assert!(worktree_writable_admission_record(
            "child-a",
            &assigned_paths,
            2,
            &worktree,
            &claim,
            std::slice::from_ref(&claim),
            &primary,
            SupervisorRuntime::Codex,
            AssignmentPhase::Execution,
        )
        .expect("primary targets use the separate universal callback gate")
        .is_none());

        let missing_claim = worktree_writable_admission_record(
            "child-a",
            &assigned_paths,
            2,
            &worktree,
            &claim,
            &[],
            &command,
            SupervisorRuntime::Codex,
            AssignmentPhase::Execution,
        )
        .expect_err("an unauthenticated claim must fail closed");
        assert!(format!("{missing_claim:#}").contains("not held in authenticated state"));

        let mismatched_worktree = WorktreeRecord {
            name: "unmanaged-child".to_string(),
            ..worktree.clone()
        };
        let worktree_error = worktree_writable_admission_record(
            "child-a",
            &assigned_paths,
            2,
            &mismatched_worktree,
            &claim,
            std::slice::from_ref(&claim),
            &command,
            SupervisorRuntime::Codex,
            AssignmentPhase::Execution,
        )
        .expect_err("a mismatched worktree binding must fail closed");
        assert!(format!("{worktree_error:#}").contains("managed worktree"));

        // A later managed parent cycle's isolated Worker writes in its fresh
        // sibling `<id>.attempt-<p>` at Worker attempt p (#1050).
        let cycle_worktree = WorktreeRecord {
            name: "child-a.attempt-3".to_string(),
            ..worktree.clone()
        };
        let cycle_admission = worktree_writable_admission_record(
            "child-a",
            &assigned_paths,
            3,
            &cycle_worktree,
            &claim,
            std::slice::from_ref(&claim),
            &command,
            SupervisorRuntime::Codex,
            AssignmentPhase::Execution,
        )
        .expect("a later cycle's sibling worktree binds its Worker attempt")
        .expect("the sibling worktree produces admission evidence");
        assert_eq!(cycle_admission.worktree.worktree_id, "child-a.attempt-3");
        assert_eq!(cycle_admission.attempt, 3);
        let other_attempt = worktree_writable_admission_record(
            "child-a",
            &assigned_paths,
            2,
            &cycle_worktree,
            &claim,
            std::slice::from_ref(&claim),
            &command,
            SupervisorRuntime::Codex,
            AssignmentPhase::Execution,
        )
        .expect_err("a sibling of another attempt must fail closed");
        assert!(format!("{other_attempt:#}").contains("managed worktree"));

        // Fake's registered static writable-unsupported row isolates the native-writable
        // factor without the managed-account gate Cursor now requires first.
        let confinement_error = worktree_writable_admission_record(
            "child-a",
            &assigned_paths,
            2,
            &worktree,
            &claim,
            std::slice::from_ref(&claim),
            &command,
            SupervisorRuntime::Fake,
            AssignmentPhase::Execution,
        )
        .expect_err("unverified native confinement must fail closed");
        assert!(format!("{confinement_error:#}").contains("verified native sandbox admission"));
    }

    #[test]
    fn planning_phase_never_produces_writable_admission() {
        let assigned_paths = vec![PathBuf::from("README.md")];
        let worktree = WorktreeRecord {
            name: "planning-child".to_string(),
            path: PathBuf::from("/tmp/work"),
            branch: "mars/planning-child".to_string(),
        };
        let claim = PathClaim {
            token: crate::sync::ClaimToken::from_u64(7),
            agent_id: "planning-child".to_string(),
            paths: assigned_paths.clone(),
        };
        let read_only = launch_fixture_command().with_workspace_access(WorkspaceAccess::ReadOnly);
        assert!(worktree_writable_admission_record(
            "planning-child",
            &assigned_paths,
            1,
            &worktree,
            &claim,
            std::slice::from_ref(&claim),
            &read_only,
            SupervisorRuntime::Codex,
            AssignmentPhase::Planning,
        )
        .expect("read-only planning launch requires no writable admission")
        .is_none());

        let error = worktree_writable_admission_record(
            "planning-child",
            &assigned_paths,
            1,
            &worktree,
            &claim,
            std::slice::from_ref(&claim),
            &launch_fixture_command(),
            SupervisorRuntime::Codex,
            AssignmentPhase::Planning,
        )
        .expect_err("planning phase must reject writable workspace admission");
        assert!(error
            .to_string()
            .contains("attempted to request writable workspace admission"));
    }

    #[test]
    fn codex_and_grok_bind_output_schemas_without_weakening_local_schema() -> Result<()> {
        let schema = Path::new("/hidden-primary/schemas/orchestrator-review-report.schema.json");
        let worker_schema = Path::new("/hidden-primary/schemas/worker.json");
        let auditor_schema = Path::new("/hidden-primary/schemas/auditor.json");
        let schemas = [schema, worker_schema, auditor_schema];
        let codex = bind_runtime_read_only_schema_files(
            bind_runtime_output_schema(launch_fixture_command(), SupervisorRuntime::Codex, schema)?,
            SupervisorRuntime::Codex,
            &schemas,
        );
        assert_eq!(
            codex.output_schema.as_deref(),
            Some(Path::new(
                "/hidden-primary/schemas/orchestrator-review-report.codex-output.schema.json"
            ))
        );
        assert_eq!(
            codex.read_only_input_files,
            schemas
                .iter()
                .map(|path| path.to_path_buf())
                .collect::<Vec<_>>()
        );

        let grok = bind_runtime_read_only_schema_files(
            bind_runtime_output_schema(launch_fixture_command(), SupervisorRuntime::Grok, schema)?,
            SupervisorRuntime::Grok,
            &schemas,
        );
        assert_eq!(grok.output_schema.as_deref(), Some(schema));
        assert_eq!(
            grok.read_only_input_files,
            schemas
                .iter()
                .map(|path| path.to_path_buf())
                .collect::<Vec<_>>()
        );

        for runtime in [
            SupervisorRuntime::Cursor,
            SupervisorRuntime::ClaudeCode,
            SupervisorRuntime::GeminiCli,
            SupervisorRuntime::DeepSeek,
        ] {
            let adapter = bind_runtime_read_only_schema_files(
                bind_runtime_output_schema(launch_fixture_command(), runtime, schema)?,
                runtime,
                &schemas,
            );
            assert!(
                adapter.output_schema.is_none(),
                "{runtime:?} must not inherit a native output schema contract"
            );
            assert_eq!(
                adapter.read_only_input_files,
                schemas
                    .iter()
                    .map(|path| path.to_path_buf())
                    .collect::<Vec<_>>()
            );
        }

        let fake = bind_runtime_read_only_schema_files(
            bind_runtime_output_schema(launch_fixture_command(), SupervisorRuntime::Fake, schema)?,
            SupervisorRuntime::Fake,
            &schemas,
        );
        assert_eq!(fake.output_schema.as_deref(), Some(schema));
        assert!(fake.read_only_input_files.is_empty());
        Ok(())
    }

    #[test]
    fn direct_worker_dispatch_binds_the_exact_worker_report_schema() -> Result<()> {
        let orchestrator_schema =
            Path::new("/hidden-primary/schemas/orchestrator-review-report.schema.json");
        let worker_schema = Path::new("/hidden-primary/schemas/worker-report.schema.json");

        assert_eq!(
            direct_assignment_report_schema_path(
                AgentRole::ChildOrchestrator,
                orchestrator_schema,
                worker_schema,
            )?,
            orchestrator_schema
        );
        let direct_worker_schema = direct_assignment_report_schema_path(
            AgentRole::Worker,
            orchestrator_schema,
            worker_schema,
        )?;
        assert_eq!(direct_worker_schema, worker_schema);
        let reaudit_schema = direct_assignment_report_schema_path(
            assignment_attempt_report_role(AgentRole::Worker, true),
            orchestrator_schema,
            worker_schema,
        )?;
        assert_eq!(reaudit_schema, orchestrator_schema);
        let reaudit_command = bind_runtime_output_schema(
            launch_fixture_command(),
            SupervisorRuntime::Codex,
            &reaudit_schema,
        )?;
        assert_eq!(
            reaudit_command.output_schema.as_deref(),
            Some(Path::new(
                "/hidden-primary/schemas/orchestrator-review-report.codex-output.schema.json"
            ))
        );

        let child_codex = bind_runtime_output_schema(
            launch_fixture_command(),
            SupervisorRuntime::Codex,
            &direct_assignment_report_schema_path(
                AgentRole::ChildOrchestrator,
                orchestrator_schema,
                worker_schema,
            )?,
        )?;
        assert_eq!(
            child_codex.output_schema.as_deref(),
            Some(Path::new(
                "/hidden-primary/schemas/orchestrator-review-report.codex-output.schema.json"
            ))
        );

        let codex = bind_runtime_output_schema(
            launch_fixture_command(),
            SupervisorRuntime::Codex,
            &direct_worker_schema,
        )?;
        assert_eq!(
            codex.output_schema.as_deref(),
            Some(Path::new(
                "/hidden-primary/schemas/worker-report.codex-output.schema.json"
            ))
        );

        let fake = bind_runtime_output_schema(
            launch_fixture_command(),
            SupervisorRuntime::Fake,
            &direct_worker_schema,
        )?;
        assert_eq!(fake.output_schema.as_deref(), Some(worker_schema));

        let grok = bind_runtime_output_schema(
            launch_fixture_command(),
            SupervisorRuntime::Grok,
            &direct_worker_schema,
        )?;
        assert_eq!(grok.output_schema.as_deref(), Some(worker_schema));

        for runtime in [
            SupervisorRuntime::Cursor,
            SupervisorRuntime::ClaudeCode,
            SupervisorRuntime::GeminiCli,
            SupervisorRuntime::DeepSeek,
        ] {
            assert!(bind_runtime_output_schema(
                launch_fixture_command(),
                runtime,
                &direct_worker_schema,
            )?
            .output_schema
            .is_none());
        }

        for unsupported in [
            AgentRole::Supervisor,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
        ] {
            let error = direct_assignment_report_schema_path(
                unsupported,
                orchestrator_schema,
                worker_schema,
            )
            .expect_err("unsupported direct role must fail closed");
            assert!(
                error
                    .to_string()
                    .contains("has no direct report schema contract"),
                "{error:#}"
            );
        }
        Ok(())
    }

    #[test]
    fn supervise_plan_parses_claude_code_but_managed_writes_remain_refused() -> Result<()> {
        let assignment: OrchestratorAssignment = serde_json::from_str(
            r#"{
                "id": "worker-claude",
                "phase": "execution",
                "runtime": "claude-code",
                "role": "worker",
                "assigned_paths": ["README.md"]
            }"#,
        )?;
        assert_eq!(assignment.runtime, Some(SupervisorRuntime::ClaudeCode));
        assert_eq!(
            SupervisorRuntime::ClaudeCode
                .capabilities()
                .writable_refusal(),
            Some("blocking_pre_action_callback != All")
        );
        assert!(!SupervisorRuntime::ClaudeCode
            .capabilities()
            .admits_writable_release());
        assert!(!SupervisorRuntime::ClaudeCode
            .capabilities()
            .admits_worktree_writable());
        assert_eq!(
            crate::runtime_adapter::AdapterId::from_runtime(SupervisorRuntime::ClaudeCode)
                .writable_leaf_launch_refusal(),
            Some("side_effect_confinement != verified")
        );
        Ok(())
    }

    #[test]
    fn supervise_plan_parses_gemini_cli_but_managed_writes_remain_refused() -> Result<()> {
        let assignment: OrchestratorAssignment = serde_json::from_str(
            r#"{
                "id": "worker-gemini",
                "phase": "execution",
                "runtime": "gemini-cli",
                "role": "worker",
                "assigned_paths": ["README.md"]
            }"#,
        )?;
        assert_eq!(assignment.runtime, Some(SupervisorRuntime::GeminiCli));
        assert_eq!(
            SupervisorRuntime::GeminiCli
                .capabilities()
                .writable_refusal(),
            Some("blocking_pre_action_callback != All")
        );
        assert!(!SupervisorRuntime::GeminiCli
            .capabilities()
            .admits_writable_release());
        assert!(!SupervisorRuntime::GeminiCli
            .capabilities()
            .admits_worktree_writable());
        assert_eq!(
            crate::runtime_adapter::AdapterId::from_runtime(SupervisorRuntime::GeminiCli)
                .writable_leaf_launch_refusal(),
            Some("side_effect_confinement != verified")
        );
        Ok(())
    }

    #[test]
    fn selected_gemini_worker_reaches_model_only_bootstrap_preflight() -> Result<()> {
        use super::super::selection_bridge::tests::{
            bind_fixture_routing_policy, frozen_preflight_fixture,
        };
        use crate::external_agent::gemini_bridge::{managed_model, UNSUPPORTED_EFFORT};
        use crate::selection::routing_policy::seal_selected_candidate;

        const MODEL: &str = "gemini-2.5-pro";
        let runtime = SupervisorRuntime::GeminiCli;
        let _policy = bind_fixture_routing_policy()?;
        let _models =
            install_test_fixture_models(&[(MODEL, ModelCapabilityClass::GeneralJudgment)])?;
        let mut plan = worker_plan(MODEL);
        plan.role_models
            .get_mut(&AgentRole::Worker)
            .unwrap()
            .reasoning_effort = None;
        let mut assignment =
            phase_fixture_assignment("gemini-model-only", AssignmentPhase::Execution);
        assignment.role = AgentRole::Worker;
        assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        assignment.runtime = Some(runtime);
        plan.assignments = vec![assignment.clone()];
        let mut metadata = AssignmentMetadata::new();
        let requested_plan = plan.clone();

        // Give the selector a synthetic Gemini menu alongside the existing
        // Codex menu. No CLI, account, provider or live capability is implied.
        let mut frozen = frozen_preflight_fixture(&plan)?;
        for entry in frozen.roles.values_mut() {
            let mut prior = entry
                .input
                .priors
                .models
                .iter()
                .find(|prior| prior.runtime == "codex" && prior.model == "gpt-6.1-sol")
                .context("Codex prior fixture")?
                .clone();
            prior.runtime = runtime.as_str().to_owned();
            prior.model = MODEL.to_owned();
            entry.input.priors.models.push(prior);
        }
        let input = &mut frozen
            .roles
            .get_mut(&AgentRole::Worker)
            .context("Worker input")?
            .input;
        let mut catalog = input
            .catalogs
            .iter()
            .find(|catalog| catalog.runtime == "codex")
            .context("Codex catalog fixture")?
            .clone();
        catalog.runtime = runtime.as_str().to_owned();
        catalog.models.retain(|model| model.model == "gpt-6.1-sol");
        catalog
            .models
            .first_mut()
            .context("Worker model fixture")?
            .model = MODEL.to_owned();
        input.catalogs.push(catalog);
        let mut pool = input
            .pools
            .iter()
            .find(|pool| pool.runtime == "codex")
            .context("Codex pool fixture")?
            .clone();
        pool.runtime = runtime.as_str().to_owned();
        input.pools.push(pool);
        input
            .constraints
            .allowed_runtimes
            .insert(runtime.as_str().to_owned());
        let report =
            evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, frozen)?;
        let diagnostic = report
            .diagnostics
            .iter()
            .find(|entry| entry.role == AgentRole::Worker)
            .context("Worker selection diagnostic")?;
        let decision = diagnostic
            .decision
            .as_ref()
            .with_context(|| diagnostic.message.clone())?;
        let choice = decision
            .choice
            .as_ref()
            .with_context(|| diagnostic.message.clone())?;
        assert_eq!(choice.candidate.runtime, runtime.as_str());
        assert_eq!(choice.candidate.model, MODEL);
        seal_selected_candidate(assignment.role.as_str(), decision)?;
        plan.role_models
            .insert(assignment.role, role_selection_from_choice(choice));
        let budget_plan = AssignmentBudgetPolicy::default().apply(&plan);
        assert_eq!(
            budget_plan.role_models[&assignment.role]
                .reasoning_effort
                .as_deref(),
            Some(choice.candidate.effort.as_str())
        );

        let options = launch_fixture_options(SupervisorRuntime::Codex);
        let workspace = tempfile::tempdir()?;
        let prompt = workspace.path().join("prompt.txt");
        fs::write(&prompt, "Update the test fixture.")?;
        let bind = |metadata: &AssignmentMetadata| {
            bind_selected_runtime_launch(
                ExternalAgentCommand::codex(
                    &options.codex_bin,
                    workspace.path(),
                    &prompt,
                    workspace.path().join("log.jsonl"),
                    workspace.path().join("result.json"),
                    Duration::from_secs(1),
                ),
                &assignment,
                &budget_plan,
                &options,
                runtime,
                &RuntimeModelCatalog::OperatorDeclared,
                metadata.effort_was_requested(&requested_plan, assignment.role, &assignment.id),
                None,
                &ChildAttemptPurpose::Ordinary,
            )
        };
        let command = bind_selected_native_execution_workspace(
            bind(&metadata)?.command,
            &assignment,
            runtime,
            workspace.path(),
            true,
        )?;
        assert!(command.uses_gemini_bridge());
        assert_eq!(command.reasoning_effort, None);
        assert_eq!(managed_model(&command)?, MODEL);

        metadata.insert_reasoning_effort(assignment.id.clone(), ReasoningEffort::High);
        let error = bind(&metadata)
            .err()
            .context("explicit assignment effort must refuse")?;
        assert_eq!(error.to_string(), UNSUPPORTED_EFFORT);
        Ok(())
    }

    #[test]
    fn gemini_auditor_launch_omits_routing_effort_and_refuses_authored_effort() -> Result<()> {
        use crate::external_agent::gemini_bridge::{managed_model, UNSUPPORTED_EFFORT};

        const MODEL: &str = "gemini-auditor-binding-fixture";
        let _models =
            install_test_fixture_models(&[(MODEL, ModelCapabilityClass::CriticalJudgment)])?;
        let mut lens = default_supervisor_review_lenses().remove(0);
        let ReviewLensBackendConfig::Model {
            model,
            reasoning_effort,
            ..
        } = &mut lens.backend
        else {
            bail!("expected a model-backed default lens");
        };
        *model = MODEL.to_string();
        *reasoning_effort = Some("xhigh".to_string());
        let bind = |effort_was_requested| {
            bind_active_review_lens_command(
                launch_fixture_command(),
                &lens,
                None,
                SupervisorRuntime::GeminiCli,
                &RuntimeModelCatalog::OperatorDeclared,
                effort_was_requested,
            )
        };
        let command = bind(false)?;
        assert!(command.reasoning_effort.is_none());
        assert_eq!(managed_model(&command)?, MODEL);
        assert_eq!(bind(true).unwrap_err().to_string(), UNSUPPORTED_EFFORT);
        Ok(())
    }

    #[test]
    fn retry_selector_binding_routes_a_nested_worker_without_changing_the_child_runtime(
    ) -> Result<()> {
        let plan = valid_child_plan_with_nested_worker()?;
        let assignment = &plan.assignments[0];
        let options = launch_fixture_options(SupervisorRuntime::Codex);
        let mut active_policy = AssignmentBudgetPolicy::default();
        let enclosing_child_runtime =
            assignment_launch_runtime(assignment, &options, &active_policy);
        assert_eq!(enclosing_child_runtime, SupervisorRuntime::Codex);
        assert_eq!(
            nested_worker_launch_runtime(enclosing_child_runtime, &active_policy),
            SupervisorRuntime::Codex
        );

        active_policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Cursor,
            RoleModelSelection {
                model: Some("composer-2.5".to_string()),
                reasoning_effort: Some("high".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let retry_plan = active_policy.apply(&plan);
        assert_eq!(
            assignment_launch_runtime(assignment, &options, &active_policy),
            SupervisorRuntime::Codex
        );
        assert_eq!(
            nested_worker_launch_runtime(enclosing_child_runtime, &active_policy),
            SupervisorRuntime::Cursor
        );
        let worker_selection = effective_role_model_selection(&retry_plan, AgentRole::Worker);
        assert_eq!(worker_selection.model.as_deref(), Some("composer-2.5"));
        assert_eq!(worker_selection.reasoning_effort.as_deref(), Some("high"));
        Ok(())
    }

    #[test]
    fn selector_bound_grok_worker_dispatches_exact_leaf_command() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let primary = temp.path().join("primary");
        let managed_child = temp.path().join("managed-child");
        let incoming = temp.path().join("incoming");
        let bin = temp.path().join("bin");
        for directory in [&primary, &managed_child, &incoming, &bin] {
            fs::create_dir(directory)?;
        }
        let prompt = temp.path().join("prompt.txt");
        fs::write(&prompt, "bounded selected Grok task\n")?;
        let grok = bin.join("grok");
        fs::write(&grok, "fixture")?;
        let (_environment_lock, _environment_guard) = GrokBinaryEnvironmentGuard::install(&grok);
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "grok-worker".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: Some(AssignmentSelectionSource::Automatic),
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            RoleModelSelection {
                model: Some("grok-4.6".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let plan = policy.apply(&worker_plan("gpt-5.6-codex"));
        let catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-5.6-codex"])?);
        let initial_command = ExternalAgentCommand::codex(
            "unused-codex",
            &managed_child,
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("report.json"),
            Duration::from_secs(1),
        )
        .with_hidden_root(&primary);
        let (runtime, command) = bind_selected_assignment_launch_for_test(
            initial_command,
            &assignment,
            &policy,
            &plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
        )?;

        assert_eq!(runtime, SupervisorRuntime::Grok);
        assert!(command.program.is_absolute());
        assert_eq!(command.program, std::fs::canonicalize(grok)?);
        assert_eq!(
            command
                .runtime_adapter
                .as_ref()
                .context("selected Grok runtime adapter")?
                .binary_path(),
            command.program
        );
        assert_eq!(
            command.invocation,
            crate::external_agent::ExternalAgentInvocation::Grok
        );
        assert_eq!(command.model.as_deref(), Some("grok-4.6"));
        assert_eq!(command.reasoning_effort.as_deref(), Some("xhigh"));
        assert_eq!(command.cwd, managed_child);
        assert_eq!(command.workspace_access, WorkspaceAccess::ReadWrite);
        assert_eq!(
            command.writable_launch_target,
            crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree
        );
        let argv = crate::external_agent::command_argv(&command)
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            argv,
            [
                "--no-auto-update".to_string(),
                "--prompt-file".to_string(),
                prompt.display().to_string(),
                "--model".to_string(),
                "grok-4.6".to_string(),
                "--reasoning-effort".to_string(),
                "xhigh".to_string(),
                "--cwd".to_string(),
                managed_child.display().to_string(),
                "--output-format".to_string(),
                "streaming-json".to_string(),
                "--sandbox".to_string(),
                "off".to_string(),
                "--always-approve".to_string(),
                "--disable-web-search".to_string(),
                "--no-memory".to_string(),
                "--no-subagents".to_string(),
                "--no-leader".to_string(),
            ]
        );
        assert_eq!(
            argv.iter()
                .filter(|argument| argument.as_str() == "--always-approve")
                .count(),
            1
        );
        #[cfg(target_os = "linux")]
        {
            let projection =
                crate::external_agent::selected_grok_profile_projection_for_test(&command)?;
            assert_eq!(projection.workspace_access, WorkspaceAccess::ReadWrite);
            let writable_child = format!("--property=BindPaths={}", managed_child.display());
            let read_write_child = format!("--property=ReadWritePaths={}", managed_child.display());
            let read_only_child =
                format!("--property=BindReadOnlyPaths={}", managed_child.display());
            let hidden_primary = format!("--property=InaccessiblePaths=-{}", primary.display());
            assert!(projection.systemd_properties.contains(&writable_child));
            assert!(projection.systemd_properties.contains(&read_write_child));
            assert!(!projection.systemd_properties.contains(&read_only_child));
            assert!(projection.systemd_properties.contains(&hidden_primary));
            assert!(projection
                .systemd_properties
                .contains(&"--property=PrivateTmp=yes".to_string()));

            let mut replaced = command.clone();
            replaced.cwd = primary.clone();
            replaced.workspace_access = WorkspaceAccess::ReadOnly;
            let rebound = bind_selected_native_execution_workspace(
                replaced.clone(),
                &assignment,
                runtime,
                &managed_child,
                true,
            )?;
            assert_eq!(rebound.workspace_access, WorkspaceAccess::ReadOnly);
            assert_eq!(rebound.cwd, primary);
            let error = crate::external_agent::selected_grok_profile_projection_for_test(&rebound)
                .err()
                .context("selected Grok profile must reject a replaced read-only workspace")?;
            assert!(format!("{error:#}")
                .contains(crate::external_agent::WRITABLE_GROK_SELECTION_EVIDENCE_STALE));
        }
        let worktree = WorktreeRecord {
            name: assignment.id.clone(),
            path: command.cwd.clone(),
            branch: "mars/grok-worker".to_string(),
        };
        let claim = PathClaim {
            token: crate::sync::ClaimToken::from_u64(11),
            agent_id: assignment.id.clone(),
            paths: assignment.assigned_paths.clone(),
        };
        let admission = worktree_writable_admission_record(
            &assignment.id,
            &assignment.assigned_paths,
            1,
            &worktree,
            &claim,
            std::slice::from_ref(&claim),
            &command,
            runtime,
            assignment.phase,
        )?
        .context("writable Grok admission")?;
        assert_eq!(
            admission.native_sandbox.side_effect_confinement,
            crate::runtime_adapter::SideEffectConfinement::Verified
        );
        assert_eq!(admission.native_sandbox.runtime, SupervisorRuntime::Grok);
        Ok(())
    }

    fn bind_selector_grok_worker_launch(
        extra_env: &[(&'static str, Option<&str>)],
    ) -> Result<(tempfile::TempDir, SupervisorRuntime, ExternalAgentCommand)> {
        let temp = tempfile::tempdir()?;
        let primary = temp.path().join("primary");
        let managed_child = temp.path().join("managed-child");
        let incoming = temp.path().join("incoming");
        let bin = temp.path().join("bin");
        for directory in [&primary, &managed_child, &incoming, &bin] {
            fs::create_dir(directory)?;
        }
        let prompt = temp.path().join("prompt.txt");
        fs::write(&prompt, "bounded selected Grok task\n")?;
        let grok = bin.join("grok");
        fs::write(&grok, "fixture")?;
        let (_environment_lock, _environment_guard) =
            GrokBinaryEnvironmentGuard::install_with(&grok, extra_env);
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "grok-worker".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: Some(AssignmentSelectionSource::Automatic),
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            RoleModelSelection {
                model: Some("grok-4.6".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let plan = policy.apply(&worker_plan("gpt-5.6-codex"));
        let catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-5.6-codex"])?);
        let initial_command = ExternalAgentCommand::codex(
            "unused-codex",
            &managed_child,
            &prompt,
            incoming.join("events.jsonl"),
            incoming.join("report.json"),
            Duration::from_secs(1),
        )
        .with_hidden_root(&primary);
        let bound = bind_selected_assignment_launch_for_test(
            initial_command,
            &assignment,
            &policy,
            &plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
        );
        drop(_environment_guard);
        drop(_environment_lock);
        let (runtime, command) = bound?;
        Ok((temp, runtime, command))
    }

    #[test]
    fn selector_bound_grok_worker_uses_checked_acp_protocol_and_ignores_operator_args() -> Result<()>
    {
        let (_temp, runtime, command) = bind_selector_grok_worker_launch(&[
            ("MARS_GROK_INTERACTION_PROTOCOL", Some("acp_stdio")),
            (
                "MARS_GROK_ARGS",
                Some("--prompt-file {prompt} --permission-mode dontAsk"),
            ),
        ])?;
        assert_eq!(runtime, SupervisorRuntime::Grok);
        let adapter = command
            .runtime_adapter
            .as_ref()
            .context("selected Grok runtime adapter")?;
        assert_eq!(
            adapter.grok_interaction_protocol(),
            crate::runtime_adapter::GrokInteractionProtocol::AcpStdio
        );
        let argv = crate::external_agent::command_argv(&command)
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        // ACP has no verified outer bwrap wrapper, so selection must preserve
        // the strict inner sandbox and cannot append operator overrides.
        assert_eq!(
            argv,
            [
                "--no-auto-update",
                "--sandbox",
                "strict",
                "--disable-web-search",
                "agent",
                "--always-approve",
                "--no-leader",
                "-m",
                "grok-4.6",
                "--reasoning-effort",
                "xhigh",
                "stdio",
            ]
        );
        assert!(!argv.iter().any(|argument| argument == "streaming-json"));
        assert!(!argv.iter().any(|argument| argument == "--prompt-file"));
        assert!(!argv.iter().any(|argument| argument == "--permission-mode"));
        assert!(!argv.iter().any(|argument| argument == "dontAsk"));
        Ok(())
    }

    #[test]
    fn selector_bound_grok_worker_refuses_unsupported_interaction_protocol() -> Result<()> {
        let error = match bind_selector_grok_worker_launch(&[(
            "MARS_GROK_INTERACTION_PROTOCOL",
            Some("native"),
        )]) {
            Ok((_, runtime, _)) => bail!("unsupported protocol launched as {runtime:?}"),
            Err(error) => error,
        };
        let message = format!("{error:#}");
        assert!(
            message.contains("MARS_GROK_INTERACTION_PROTOCOL"),
            "{message}"
        );
        assert!(message.contains("native"), "{message}");
        Ok(())
    }

    #[test]
    fn writable_grok_supervisor_admission_preserves_generic_model_effort_and_refuses_missing_stale_contracts(
    ) -> Result<()> {
        fn admission(
            command: &ExternalAgentCommand,
        ) -> Result<Option<crate::external_agent::WorktreeWritableAdmission>> {
            let assigned_paths = vec![PathBuf::from("README.md")];
            let worktree = WorktreeRecord {
                name: "grok-worker".to_string(),
                path: command.cwd.clone(),
                branch: "mars/grok-worker".to_string(),
            };
            let claim = PathClaim {
                token: crate::sync::ClaimToken::from_u64(12),
                agent_id: "grok-worker".to_string(),
                paths: assigned_paths.clone(),
            };
            worktree_writable_admission_record(
                "grok-worker",
                &assigned_paths,
                1,
                &worktree,
                &claim,
                std::slice::from_ref(&claim),
                command,
                SupervisorRuntime::Grok,
                AssignmentPhase::Execution,
            )
        }
        fn admission_error(command: &ExternalAgentCommand) -> String {
            format!(
                "{:#}",
                admission(command).expect_err("invalid selected contract must fail closed")
            )
        }

        let exact = launch_fixture_command()
            .with_runtime_adapter(
                SupervisorRuntime::Grok,
                crate::runtime_adapter::RuntimeAdapterConfig::defaults(SupervisorRuntime::Grok),
            )
            .with_model_selection(Some("grok-4.6".to_string()), Some("xhigh".to_string()));
        assert!(admission_error(&exact)
            .contains(crate::external_agent::WRITABLE_GROK_SELECTION_EVIDENCE_MISSING));

        let generic = exact
            .clone()
            .with_model_selection(Some("grok".to_string()), Some("xhigh".to_string()))
            .with_writable_runtime_selection("grok-worker", SupervisorRuntime::Grok, true)?;
        assert!(
            admission(&generic)?.is_some(),
            "safe selected slug must retain its protocol contract"
        );

        let non_xhigh = exact
            .clone()
            .with_model_selection(Some("grok-4.6".to_string()), Some("high".to_string()))
            .with_writable_runtime_selection("grok-worker", SupervisorRuntime::Grok, true)?;
        assert!(
            admission(&non_xhigh)?.is_some(),
            "canonical selected effort must not be clamped to a preference floor"
        );
        let invalid_effort = non_xhigh
            .clone()
            .with_model_selection(Some("grok-4.6".into()), Some("deep".into()))
            .with_writable_runtime_selection("grok-worker", SupervisorRuntime::Grok, true)?;
        let invalid_effort_error = admission_error(&invalid_effort);
        assert!(
            invalid_effort_error.contains(
                "writable Grok requires a safe selected model and canonical native effort"
            ),
            "invalid deep must refuse at the canonical model/effort guard: {invalid_effort_error}"
        );

        let mut stale = exact.clone().with_writable_runtime_selection(
            "grok-worker",
            SupervisorRuntime::Grok,
            true,
        )?;
        stale
            .runtime_adapter
            .as_mut()
            .context("Grok adapter")?
            .output_capture = crate::runtime_adapter::OutputCaptureMode::StdoutAndStderr;
        assert!(admission_error(&stale)
            .contains(crate::external_agent::WRITABLE_GROK_SELECTION_EVIDENCE_STALE));

        let mut schema_stale = exact.clone().with_writable_runtime_selection(
            "grok-worker",
            SupervisorRuntime::Grok,
            true,
        )?;
        schema_stale.output_schema = Some(PathBuf::from("/replaced/worker-report.schema.json"));
        assert!(admission_error(&schema_stale)
            .contains(crate::external_agent::WRITABLE_GROK_SELECTION_EVIDENCE_STALE));

        let mut malformed = exact;
        malformed
            .runtime_adapter
            .as_mut()
            .context("Grok adapter")?
            .env_passthrough
            .push("PATH".to_string());
        let malformed = malformed.with_writable_runtime_selection(
            "grok-worker",
            SupervisorRuntime::Grok,
            true,
        )?;
        assert!(admission_error(&malformed)
            .contains(crate::external_agent::WRITABLE_GROK_ADAPTER_CONFIGURATION_UNVERIFIED));
        Ok(())
    }

    #[test]
    fn writable_grok_binding_requires_the_explicit_terminal_worker_category() -> Result<()> {
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "grok-worker".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::DelegatingCoordinator),
            selection_source: Some(AssignmentSelectionSource::OperatorOverride),
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            RoleModelSelection {
                model: Some("grok-4.6".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let plan = policy.apply(&worker_plan("gpt-5.6-codex"));
        let catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-5.6-codex"])?);
        let error = bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
        )
        .expect_err("writable Grok must remain a terminal Worker");
        assert!(format!("{error:#}")
            .contains(crate::external_agent::WRITABLE_GROK_TERMINAL_WORKER_REQUIRED));
        Ok(())
    }

    #[test]
    fn selected_grok_refuses_nonexecution_terminal_worker() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let grok = temp.path().join("grok");
        fs::write(&grok, "fixture")?;
        let (_environment_lock, _environment_guard) = GrokBinaryEnvironmentGuard::install(&grok);
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "grok-planner".to_string(),
            phase: AssignmentPhase::Planning,
            runtime: None,
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: Some(AssignmentSelectionSource::Automatic),
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            RoleModelSelection {
                model: Some("grok-4.6".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let plan = policy.apply(&worker_plan("gpt-5.6-codex"));
        let catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-5.6-codex"])?);
        let error = bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
        )
        .expect_err("Grok planning must remain fail closed");
        let message = format!("{error:#}");
        assert!(
            message.contains(crate::external_agent::WRITABLE_GROK_TERMINAL_WORKER_REQUIRED),
            "{message}"
        );
        assert!(message.contains("execution-phase"), "{message}");
        Ok(())
    }

    #[test]
    fn selector_bound_grok_refuses_child_orchestrator_before_model_admission() -> Result<()> {
        let plan = valid_child_plan_with_nested_worker()?;
        let assignment = &plan.assignments[0];
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_selector_binding_for_test(
            AgentRole::ChildOrchestrator,
            SupervisorRuntime::Grok,
            RoleModelSelection {
                model: Some("grok-4.6".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let selected_plan = policy.apply(&plan);
        let catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-5.6-codex"])?);
        let error = bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            assignment,
            &policy,
            &selected_plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
        )
        .expect_err("Grok must remain a non-delegating terminal runtime");

        let message = format!("{error:#}");
        assert!(message.contains("selected runtime 'grok'"), "{message}");
        assert!(
            message.contains("cannot launch judgment or delegating role 'child_orchestrator'"),
            "{message}"
        );
        Ok(())
    }

    #[test]
    fn assignment_launch_uses_selected_runtime_pair_not_run_global() -> Result<()> {
        let mut assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "worker-a".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: Some(SupervisorRuntime::Cursor),
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let options = launch_fixture_options(SupervisorRuntime::Codex);
        let budget_policy = AssignmentBudgetPolicy::default();
        assert_eq!(
            assignment_launch_runtime(&assignment, &options, &budget_policy),
            SupervisorRuntime::Cursor
        );
        assignment.runtime = Some(SupervisorRuntime::ClaudeCode);
        assignment.role = AgentRole::Worker;
        assert_eq!(
            assignment_launch_runtime(&assignment, &options, &budget_policy),
            SupervisorRuntime::ClaudeCode
        );
        Ok(())
    }

    #[test]
    fn admission_consumes_stored_category_and_refuses_luna_coordinator() -> Result<()> {
        let mut assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "leaf-worker".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        assignment.role_category = Some(RoleCategory::DelegatingCoordinator);
        assignment.selection_source = Some(AssignmentSelectionSource::OperatorOverride);
        let mut plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "admit stored category".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![assignment.clone()],
        };
        plan.role_models.insert(
            AgentRole::Worker,
            RoleModelSelection {
                model: Some("gpt-5.6-luna".to_string()),
                reasoning_effort: Some("high".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let catalog = RuntimeModelCatalog::Codex(
            CodexRuntimeModelCatalog::from_slugs(["gpt-5.6-luna", "gpt-6.1-sol"])
                .context("fixture catalog")?,
        );
        let options = launch_fixture_options(SupervisorRuntime::Codex);
        let budget_policy = AssignmentBudgetPolicy::default();
        let error = bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            &assignment,
            &budget_policy,
            &plan,
            &options,
            &catalog,
        )
        .expect_err("luna cannot hold coordinator category at admission");
        let message = format!("{error:#}");
        assert!(
            message.contains("ineligible by measured catalog/evidence")
                || message.contains("cannot hold")
                || message.contains("refused at execution admission"),
            "{message}"
        );

        assignment.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
        assignment.selection_source = None;
        plan.assignments[0] = assignment.clone();
        bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            &assignment,
            &budget_policy,
            &plan,
            &options,
            &catalog,
        )
        .context("luna remains eligible for a terminal worker category")?;
        Ok(())
    }

    #[test]
    fn auditor_runtime_override_preserves_active_heterogeneous_lens_contract() -> Result<()> {
        let mut plan = valid_child_plan_with_nested_worker()?;
        plan.review_lenses = single_parent_acceptance_review_lenses();
        let (initial_model, initial_effort) = match &plan.review_lenses[0].backend {
            ReviewLensBackendConfig::Model {
                model,
                reasoning_effort,
                ..
            } => (model.clone(), reasoning_effort.clone()),
            ReviewLensBackendConfig::Precomputed { .. } => {
                bail!("default review lens must be model-backed")
            }
        };
        plan.role_models.insert(
            AgentRole::Auditor,
            RoleModelSelection {
                model: Some(initial_model),
                reasoning_effort: initial_effort,
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        plan.review_lenses.push(ReviewLensConfig {
            id: "custom-heterogeneous-lens".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "custom-provider".to_string(),
                model: "custom-auditor-model".to_string(),
                model_provider: Some("openai".to_string()),
                reasoning_effort: Some("ultra".to_string()),
            },
            information_scope: ReviewInformationScope::OutputReportOnly,
        });
        let metadata = SupervisorPlanMetadata {
            assignment_schedule: vec![AssignmentScheduleEntry {
                assignment_id: "child-with-worker".to_string(),
                parent_assignment_id: None,
                depth: MIN_SUPERVISOR_DEPTH,
                flattened_index: 0,
            }],
            ..SupervisorPlanMetadata::default()
        };
        let _capability = install_test_fixture_models(&[
            (
                "selected-auditor-model",
                ModelCapabilityClass::CriticalJudgment,
            ),
            (
                "custom-auditor-model",
                ModelCapabilityClass::CriticalJudgment,
            ),
        ])?;
        let (plan, _) = validate_supervisor_plan(plan, metadata)?;
        let mut active_policy = AssignmentBudgetPolicy::default();
        let assignment_reasoning_effort = Some(ReasoningEffort::Low);
        active_policy.set_assignment_reasoning_effort_for_test(assignment_reasoning_effort);
        active_policy.set_selector_binding_for_test(
            AgentRole::Auditor,
            SupervisorRuntime::Codex,
            RoleModelSelection {
                model: Some("selected-auditor-model".to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let active_plan = active_policy.apply(&plan);
        assert_ne!(active_plan.review_lenses, plan.review_lenses);
        assert_eq!(active_plan.review_lenses.len(), 2);
        assert_eq!(
            active_plan.review_lenses[0].backend.model(),
            "selected-auditor-model"
        );
        assert_eq!(
            active_plan.review_lenses[0].backend.reasoning_effort(),
            Some("xhigh")
        );
        assert_eq!(
            active_plan.review_lenses[1].backend.model(),
            "custom-auditor-model"
        );
        assert_eq!(
            active_plan.review_lenses[1].backend.reasoning_effort(),
            Some("ultra")
        );
        assert_eq!(
            active_plan.review_lenses[1], plan.review_lenses[1],
            "the heterogeneous lens must retain its complete independent configuration"
        );
        assert_eq!(
            active_policy.selected_runtime_for(AgentRole::Auditor),
            Some(SupervisorRuntime::Codex)
        );
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
            "selected-auditor-model",
            "custom-auditor-model",
        ])?);
        let incomplete_catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
                "selected-auditor-model",
            ])?);
        let unavailable_error = validate_review_lens_runtime_selection(
            &active_plan.review_lenses[1],
            SupervisorRuntime::Codex,
            &incomplete_catalog,
        )
        .expect_err("runtime override must not bypass custom-lens catalog validation");
        assert!(unavailable_error
            .to_string()
            .contains("lens dispatch fails closed"));

        let sources = ReviewLensRequestSources {
            child_transcript: "retry transcript",
            diff: "retry diff",
            output_report: "retry output report",
        };
        let raw_primary_request = build_review_lens_request(&plan.review_lenses[0], sources)?;
        let raw_custom_request = build_review_lens_request(&plan.review_lenses[1], sources)?;
        let assignment = &active_plan.assignments[0];
        let required_coverage = ReviewCoverageRequirement {
            worker_ids: vec!["nested-worker".to_string()],
            paths: vec![PathBuf::from("README.md")],
        };
        let mut requests = Vec::new();
        let mut verdicts = Vec::new();
        let mut usage_samples = Vec::new();
        for (lens_index, lens) in active_plan.review_lenses.iter().enumerate() {
            validate_review_lens_runtime_selection(lens, SupervisorRuntime::Codex, &catalog)?;
            let request = build_review_lens_request(lens, sources)?;
            if lens_index == 1 {
                assert_eq!(
                    request.request_binding, raw_custom_request.request_binding,
                    "the independent lens must keep its original request binding"
                );
            } else {
                assert_ne!(
                    request.request_binding, raw_primary_request.request_binding,
                    "the selected primary model must change its request binding"
                );
            }
            let resolved_effort =
                resolve_review_lens_reasoning_effort(lens, assignment_reasoning_effort);
            assert_eq!(
                Some(resolved_effort.resolved.as_str()),
                lens.backend.reasoning_effort(),
                "assignment effort must not rewrite a selected review-lens triple"
            );
            let rendered = render_review_lens_auditor_prompt(
                ReviewLensAuditorPromptContext {
                    assignment,
                    assignment_objective: "bounded assignment objective",
                    lens,
                    resolved_reasoning_effort: Some(&resolved_effort.resolved),
                    request: &request,
                    required_coverage: &required_coverage,
                },
                lens_index,
            )?;
            let command = bind_active_review_lens_command(
                launch_fixture_command(),
                lens,
                assignment_reasoning_effort,
                active_policy
                    .selected_runtime_for(AgentRole::Auditor)
                    .context("active auditor runtime override")?,
                &catalog,
                false,
            )?;
            assert!(rendered
                .prompt
                .contains(&format!("- Model: {}", lens.backend.model())));
            assert!(rendered
                .prompt
                .contains(&format!("- Reasoning effort: {}", resolved_effort.resolved)));
            assert_eq!(request.backend_id, lens.backend.backend_id());
            assert_eq!(request.model, lens.backend.model());
            assert_eq!(
                command.model_provider.as_deref(),
                lens.backend.model_provider()
            );
            if lens.id == "custom-heterogeneous-lens" {
                assert_eq!(lens.backend.backend_id(), "custom-provider");
                assert_eq!(command.model_provider.as_deref(), Some("openai"));
            } else {
                assert_eq!(lens.backend.backend_id(), "openai");
                assert!(command.model_provider.is_none());
            }
            assert_eq!(command.model.as_deref(), Some(lens.backend.model()));
            assert_eq!(
                command.reasoning_effort.as_deref(),
                Some(resolved_effort.resolved.as_str())
            );
            let spawn_payload = parent_auditor_spawn_payload(
                &review_lens_auditor_id(assignment, lens_index),
                assignment,
                lens_index + 1,
                lens,
                &request,
                &command,
                SupervisorRuntime::Codex,
            )?;
            assert_eq!(spawn_payload["review_lens_id"], lens.id);
            assert_eq!(spawn_payload["backend_id"], lens.backend.backend_id());
            assert_eq!(spawn_payload["model"], lens.backend.model());
            assert_eq!(spawn_payload["reasoning_effort"], resolved_effort.resolved);
            assert_eq!(spawn_payload["runtime"], "codex");
            assert_eq!(spawn_payload["request_binding"], request.request_binding);
            usage_samples.push(RoleUsageSample {
                cost_usd: None,
                role: AgentRole::Auditor,
                lens_id: Some(lens.id.clone()),
                model: command.model.clone(),
                usage: Usage {
                    input_tokens: (lens_index + 1) * 10,
                    output_tokens: lens_index + 1,
                    total_tokens: (lens_index + 1) * 11,
                },
            });
            verdicts.push(ReviewLensVerdict::for_lens(
                lens,
                request.request_binding.clone(),
                ReviewLensVerdictStatus::Accept,
                ReviewLensCoverage {
                    worker_ids: required_coverage.worker_ids.clone(),
                    paths: required_coverage.paths.clone(),
                },
                vec![(
                    ReviewLensEvidenceKind::ModelReview,
                    format!("active heterogeneous lens {lens_index} reviewed"),
                )],
            )?);
            requests.push(request);
        }

        let aggregate = aggregate_active_parent_review_lenses(
            &active_plan,
            &requests,
            required_coverage,
            verdicts,
        )?;
        assert_eq!(aggregate.decision, ReviewAggregationDecision::Accept);
        assert_eq!(aggregate.policy, active_plan.review_aggregation_policy);
        assert_eq!(aggregate.lens_verdicts.len(), 2);
        assert_eq!(
            aggregate.lens_verdicts[0].lens.model,
            "selected-auditor-model"
        );
        assert_eq!(
            aggregate.lens_verdicts[1].lens.model,
            "custom-auditor-model"
        );
        let usage = role_usage_report(&active_plan, usage_samples)?;
        for lens in &active_plan.review_lenses {
            let report = usage
                .lens_reports
                .iter()
                .find(|report| report.lens_id == lens.id)
                .with_context(|| format!("final usage for lens '{}'", lens.id))?;
            assert_eq!(report.backend_id, lens.backend.backend_id());
            assert_eq!(report.model, lens.backend.model());
            assert_eq!(report.observation, RoleUsageObservation::ProcessObserved);
        }
        Ok(())
    }

    #[test]
    fn retry_selected_runtime_supersedes_the_assignment_initial_runtime() {
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "worker-retry".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: Some(SupervisorRuntime::Codex),
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let options = launch_fixture_options(SupervisorRuntime::Codex);
        let mut retry_policy = AssignmentBudgetPolicy::default();
        retry_policy.set_selected_runtime_for_test(AgentRole::Worker, SupervisorRuntime::Cursor);

        assert_eq!(
            assignment_launch_runtime(&assignment, &options, &retry_policy),
            SupervisorRuntime::Cursor
        );
    }

    #[test]
    fn selected_cross_runtime_settlement_persists_only_the_actual_launch_pool() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        Repository::init(&repo)?;
        let config = quota_runtime_config(&["codex", "cursor"]);
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        ledger.attach_quota_config(&repo, "cross-runtime", &config)?;
        let plan = worker_plan("composer-2.5");
        let budget = SupervisorBudgetConfig::default();
        let command = quota_usage_command(temp.path()).with_runtime_adapter(
            crate::runtime_adapter::RuntimeId::Cursor,
            crate::runtime_adapter::RuntimeAdapterConfig::defaults(
                crate::runtime_adapter::RuntimeId::Cursor,
            ),
        );
        let mut reservation = match reserve_dispatch_budget(
            &plan,
            &budget,
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::Cursor),
            &command,
        )? {
            DispatchBudgetAdmission::Admitted(reservation) => reservation,
            DispatchBudgetAdmission::Refused(refusal) => {
                bail!("unexpected cross-runtime budget refusal: {refusal:?}")
            }
        };
        reservation.mark_invoked_for_runtime(SupervisorRuntime::Cursor)?;
        write_injected_usage(&command, 90000, 90000);
        let mut run = injected_verified_run(&command);
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(
            crate::process_runner::SideEffectConfinementProfileKind::ExternalCursor,
        ));
        run.cursor_managed_parent_evidence =
            Some(crate::runtime_adapter::CursorManagedParentEvidence {
                peer_verified: true,
                admitted_attempts: 1,
                completed_attempts: 1,
                usage_attempts_covered: 1,
                usage_attempts_incomplete: 0,
                usage_is_incomplete: Some(false),
                input_tokens: Some(7),
                output_tokens: Some(3),
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
                ..Default::default()
            });
        let settlement = reservation.settle_bound_runtime(&run, &command)?;
        assert_eq!(
            settlement.reliable_usage().map(|usage| usage.total_tokens),
            Some(10)
        );
        drop(reservation);
        drop(ledger);

        let workspace = crate::budget_ledger::WorkspaceBudgetLedger::open_or_create(&repo)?;
        let now = crate::budget_ledger::unix_now()?;
        let codex = workspace.pool_usage(&config.pools[0].key(), now)?;
        let cursor = workspace.pool_usage(&config.pools[1].key(), now)?;
        assert_eq!(codex.tokens, 0);
        assert_eq!(codex.requests, 0);
        assert_eq!(cursor.tokens, 10);
        assert_eq!(cursor.requests, 1);
        Ok(())
    }

    #[test]
    fn claude_settlement_uses_private_raw_counters_and_never_reservation_pricing() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let plan = worker_plan("requested-claude-label");
        let budget = SupervisorBudgetConfig::default();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        let command = quota_usage_command(temp.path())
            .with_runtime_adapter(
                SupervisorRuntime::ClaudeCode,
                crate::runtime_adapter::RuntimeAdapterConfig::defaults(
                    SupervisorRuntime::ClaudeCode,
                ),
            )
            .with_model_selection(
                Some("requested-claude-label".to_string()),
                Some("high".to_string()),
            );
        let stream = [
            json!({"type":"system","subtype":"init","session_id":"session-1","tools":["Read","Glob","Grep","Edit","Write"],"mcp_servers":[]}),
            json!({"type":"stream_event","session_id":"session-1","event":{"type":"message_start","message":{"id":"message-1","model":"observed-claude-model","usage":{"input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":3,"output_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3}}}}}),
            json!({"type":"stream_event","session_id":"session-1","event":{"type":"message_delta","usage":{"output_tokens":7}}}),
            json!({"type":"stream_event","session_id":"session-1","event":{"type":"message_stop"}}),
            json!({"type":"assistant","session_id":"session-1","message":{"id":"message-1","model":"observed-claude-model"}}),
            json!({"type":"result","subtype":"success","is_error":false,"session_id":"session-1","num_turns":1,"result":"done","modelUsage":{"observed-claude-model":{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7}}}),
        ]
        .into_iter()
        .map(|value| serde_json::to_string(&value).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        .into_bytes();

        let mut reservation = match reserve_dispatch_budget(
            &plan,
            &budget,
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::ClaudeCode),
            &command,
        )? {
            DispatchBudgetAdmission::Admitted(reservation) => reservation,
            DispatchBudgetAdmission::Refused(refusal) => {
                bail!("unexpected Claude budget refusal: {refusal:?}")
            }
        };
        reservation.mark_invoked_for_runtime(SupervisorRuntime::ClaudeCode)?;
        let mut run = injected_verified_run(&command);
        run.set_claude_native_stream_for_test(&stream, false, false);
        let settlement = reservation.settle_bound_runtime(&run, &command)?;
        assert_eq!(settlement.reliability, DispatchUsageReliability::Estimated);
        assert_eq!(
            settlement.observed_usage.map(|usage| usage.total_tokens),
            Some(25)
        );
        assert_eq!(settlement.model.as_deref(), Some("observed-claude-model"));
        assert_eq!(settlement.cost_usd, None);
        assert!(settlement.reliable_usage().is_none());

        let mut partial_reservation = match reserve_dispatch_budget(
            &plan,
            &budget,
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::ClaudeCode),
            &command,
        )? {
            DispatchBudgetAdmission::Admitted(reservation) => reservation,
            DispatchBudgetAdmission::Refused(refusal) => {
                bail!("unexpected partial Claude budget refusal: {refusal:?}")
            }
        };
        partial_reservation.mark_invoked_for_runtime(SupervisorRuntime::ClaudeCode)?;
        let mut interrupted = injected_verified_run(&command);
        interrupted.set_claude_native_stream_for_test(&stream, false, true);
        let partial = partial_reservation.settle_bound_runtime(&interrupted, &command)?;
        assert_eq!(partial.reliability, DispatchUsageReliability::Estimated);
        assert_eq!(
            partial.observed_usage.map(|usage| usage.total_tokens),
            Some(25)
        );
        assert_eq!(partial.cost_usd, None);
        Ok(())
    }

    #[test]
    fn invoked_drop_persists_missing_usage_to_retained_runtime_for_next_run() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        Repository::init(&repo)?;
        let config = quota_runtime_config(&["cursor"]);
        let mut first = RunBudgetLedger::new(RunBudgetLimits::default())?;
        first.attach_quota_config(&repo, "drop-first", &config)?;
        let plan = worker_plan("composer-2.5");
        let budget = SupervisorBudgetConfig::default();
        let command = quota_usage_command(temp.path());
        let expected_tokens = budget
            .reservation_tokens(AgentRole::Worker)
            .context("worker reservation tokens")?;
        let mut reservation = match reserve_dispatch_budget(
            &plan,
            &budget,
            &first,
            (AgentRole::Worker, SupervisorRuntime::Cursor),
            &command,
        )? {
            DispatchBudgetAdmission::Admitted(reservation) => reservation,
            DispatchBudgetAdmission::Refused(refusal) => {
                bail!("unexpected dropped-dispatch budget refusal: {refusal:?}")
            }
        };
        reservation.mark_invoked_for_runtime(SupervisorRuntime::Cursor)?;
        drop(reservation);
        assert_eq!(first.report()?.active_reservations, 0);
        drop(first);

        let mut next = RunBudgetLedger::new(RunBudgetLimits::default())?;
        next.attach_quota_config(&repo, "drop-next", &config)?;
        let projected =
            next.quota_consumption_ledger(&config, crate::budget_ledger::unix_now()?)?;
        let entry = projected
            .entries
            .get(&config.pools[0].key())
            .context("next run must observe dropped invocation consumption")?;
        assert_eq!(entry.tokens, u64::try_from(expected_tokens)?);
        assert_eq!(entry.requests, 1);
        Ok(())
    }

    #[test]
    fn failed_durable_settlement_keeps_invoked_state_until_cleanup_succeeds() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        Repository::init(&repo)?;
        let config = quota_runtime_config(&["codex"]);
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        ledger.attach_quota_config(&repo, "settlement-failure", &config)?;
        let plan = worker_plan("composer-2.5");
        let budget = SupervisorBudgetConfig::default();
        let command = quota_usage_command(temp.path());
        let mut reservation = match reserve_dispatch_budget(
            &plan,
            &budget,
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::Cursor),
            &command,
        )? {
            DispatchBudgetAdmission::Admitted(reservation) => reservation,
            DispatchBudgetAdmission::Refused(refusal) => {
                bail!("unexpected settlement fixture refusal: {refusal:?}")
            }
        };
        reservation.mark_invoked_for_runtime(SupervisorRuntime::Cursor)?;
        write_injected_usage(&command, 1, 1);
        let run = injected_verified_run(&command);
        assert!(matches!(
            reservation.settle_bound_runtime(&run, &command),
            Err(error) if format!("{error:#}").contains("cursor")
        ));
        assert_eq!(
            reservation.state,
            DispatchBudgetReservationState::Invoked(SupervisorRuntime::Cursor)
        );

        ledger.release(reservation.reservation.id)?;
        reservation.state = DispatchBudgetReservationState::Settled;
        assert_eq!(ledger.report()?.active_reservations, 0);
        Ok(())
    }

    #[test]
    fn selected_runtime_prerender_fails_closed_on_empty_adapter_command() {
        let mut command = launch_fixture_command();
        command.runtime_adapter = Some(crate::runtime_adapter::RuntimeAdapterConfig {
            binary: Some(PathBuf::from("cursor-agent")),
            argument_template: Vec::new(),
            env_passthrough: Vec::new(),
            working_dir_flag: None,
            output_capture: crate::runtime_adapter::OutputCaptureMode::Stdout,
            feed_prompt_on_stdin: true,
            grok_interaction_protocol: crate::runtime_adapter::GrokInteractionProtocol::default(),
        });
        let error = prerender_selected_runtime_adapter_command(&command, SupervisorRuntime::Cursor)
            .expect_err("empty adapter argv must fail closed");
        assert!(error.to_string().contains("empty adapter command"));
    }

    const WEAK_MECHANICAL_EXECUTOR_FIXTURE: &str = "fixture-weak-mechanical";

    fn weak_mechanical_executor_worker(id: &str) -> OrchestratorAssignment {
        OrchestratorAssignment {
            assignment_shape: None,
            id: id.to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: Some(AssignmentSelectionSource::Automatic),
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }
    }

    fn argv_strings(command: &ExternalAgentCommand) -> Vec<String> {
        crate::external_agent::command_argv(command)
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    fn weak_mechanical_executor_plan_json(assignment_id: &str, duty: Option<&str>) -> Value {
        let mut assignment = json!({
            "id": assignment_id,
            "phase": "execution",
            "role": "worker",
            "role_category": "non_delegating_terminal_worker",
            "assigned_paths": ["README.md"]
        });
        if let Some(duty) = duty {
            assignment
                .as_object_mut()
                .expect("assignment object")
                .insert("mechanical_duty".to_string(), json!(duty));
        }
        json!({
            "version": SUPERVISOR_SCHEMA_VERSION,
            "task": "weak mechanical executor parsed duty",
            "max_child_assignments": 1,
            "role_models": {
                "worker": {
                    "model": WEAK_MECHANICAL_EXECUTOR_FIXTURE,
                    "reasoning_effort": "high"
                }
            },
            "assignments": [assignment]
        })
    }

    fn weak_mechanical_executor_prepare_child_command(
        assignment_id: &str,
        duty: Option<&str>,
    ) -> Result<ExternalAgentCommand> {
        let overlay = install_test_fixture_models(&[(
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ModelCapabilityClass::WeakMechanical,
        )])?;
        let loaded = parse_supervisor_plan_with_consultant(&serde_json::to_string(
            &weak_mechanical_executor_plan_json(assignment_id, duty),
        )?)?;
        let assignment = loaded
            .plan
            .assignments
            .first()
            .cloned()
            .context("parsed plan omitted the direct worker assignment")?;
        assert_eq!(assignment.role, AgentRole::Worker);
        assert!(assignment.worker_assignments.is_empty());
        match duty {
            Some("run_preselected_command") => assert_eq!(
                loaded
                    .assignment_metadata
                    .direct_mechanical_duty(&assignment.id),
                Some(MechanicalTerminalDuty::RunPreselectedCommand)
            ),
            None => assert_eq!(
                loaded
                    .assignment_metadata
                    .direct_mechanical_duty(&assignment.id),
                None
            ),
            Some(other) => {
                bail!("parsed-duty helper does not accept fixture duty '{other}'")
            }
        }
        let temp = tempfile::tempdir().context("temporary parsed-duty fixture")?;
        let repo = temp.path().join("repo");
        Repository::init(&repo).context("initialize parsed-duty fixture repository")?;
        fs::write(repo.join("README.md"), "baseline\n").context("write fixture file")?;
        commit_fixture_repository(&repo);
        let plan = loaded.plan.clone();
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = loaded.consultant.clone();
        let assignment_metadata = loaded.assignment_metadata.clone();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("weak-mechanical-parsed-duty").context("valid fixture run id")?,
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "weak-mechanical-parsed-duty".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "weak-mechanical-parsed-duty",
        )
        .context("reserve parsed-duty artifacts")?;
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).context("open fixture sync store")?;
        let semantic_store =
            SemanticIntentStore::open(&repo).context("open fixture semantic store")?;
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let field_guide =
            SupervisorFieldGuidePrompt::empty().context("empty fixture field guide")?;
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).context("fixture budget ledger")?;
        let runtime_model_catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
                WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ])?);
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner = unused_external_runner;
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: AssignmentBudgetPolicy::default(),
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = match prepare_assignment_execution(&context, &mut outcome)? {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => {
                bail!("parsed-duty preflight unexpectedly completed")
            }
        };
        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        fs::create_dir_all(&dirs.schemas).context("create parsed-duty schema directory")?;
        fs::write(&auditor_schema_path, "{\"type\":\"object\"}\n")
            .context("materialize parsed-duty auditor schema")?;
        fs::write(&worker_schema_path, "{\"type\":\"object\"}\n")
            .context("materialize parsed-duty worker schema")?;
        let prepared = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("parsed-duty child preparation unexpectedly completed")
            }
        };
        let command = prepared.command.clone();
        drop(overlay);
        Ok(command)
    }

    #[test]
    fn weak_mechanical_executor_codex_bind_accepts_duty_and_refuses_missing_duty() -> Result<()> {
        // Unique slug: concurrent tests still overlay WEAK_MECHANICAL_EXECUTOR_FIXTURE.
        // Dropping this install id must not be masked by those other overlays.
        const RESTORE_FIXTURE: &str = "fixture-weak-mechanical-codex-restore";
        let overlay = install_test_fixture_models(&[(
            RESTORE_FIXTURE,
            ModelCapabilityClass::WeakMechanical,
        )])?;
        assert!(
            recorded_model_is_weak_mechanical(RESTORE_FIXTURE),
            "unique restore fixture must be WeakMechanical while this overlay is installed"
        );
        let assignment = weak_mechanical_executor_worker("weak-mechanical-worker");
        let plan = worker_plan(RESTORE_FIXTURE);
        let catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([RESTORE_FIXTURE])?);
        let options = launch_fixture_options(SupervisorRuntime::Codex);
        let policy = AssignmentBudgetPolicy::default();

        let missing = bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &options,
            &catalog,
        )
        .expect_err("advertised WeakMechanical Worker without duty must refuse");
        assert!(
            missing.to_string().contains(
                "no trusted typed planner/runtime authority or exact-operation executor exists"
            ),
            "{missing:#}"
        );

        let (runtime, command) = bind_selected_assignment_launch_with_duty_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &options,
            &catalog,
            Some(MechanicalTerminalDuty::RunPreselectedCommand),
        )?;
        assert_eq!(runtime, SupervisorRuntime::Codex);
        assert_eq!(command.model.as_deref(), Some(RESTORE_FIXTURE));
        let argv = argv_strings(&command);
        let model_flag = argv.iter().position(|argument| argument == "-m");
        let bound = model_flag.map(|index| argv[index + 1].as_str());
        assert_eq!(bound, Some(RESTORE_FIXTURE));
        assert!(!argv.iter().any(|argument| {
            argument.contains("gpt-6.1-sol")
                || argument.contains("gpt-5.6-luna")
                || argument.contains("grok-4.6")
        }));

        let luna_plan = worker_plan(ECONOMY_PROFILE_MODEL);
        let luna_catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
            ECONOMY_PROFILE_MODEL,
        ])?);
        let (luna_runtime, luna_command) = bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &luna_plan,
            &options,
            &luna_catalog,
        )?;
        assert_eq!(luna_runtime, SupervisorRuntime::Codex);
        assert_eq!(luna_command.model.as_deref(), Some(ECONOMY_PROFILE_MODEL));

        drop(overlay);
        assert!(
            !recorded_model_is_weak_mechanical(RESTORE_FIXTURE),
            "dropping this overlay must unclassify the unique restore slug"
        );
        let restored = bind_selected_assignment_launch_with_duty_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &options,
            &catalog,
            Some(MechanicalTerminalDuty::RunPreselectedCommand),
        )
        .expect_err("overlay Drop must restore unique fixture refuse");
        let restored_message = format!("{restored:#}");
        assert!(
            restored_message.contains("has no trusted capability policy"),
            "{restored_message}"
        );
        Ok(())
    }

    #[test]
    fn weak_mechanical_executor_adapter_refuses_without_duty() -> Result<()> {
        let overlay = install_test_fixture_models(&[(
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ModelCapabilityClass::WeakMechanical,
        )])?;
        let temp = tempfile::tempdir()?;
        let grok = temp.path().join("grok");
        fs::write(&grok, "fixture")?;
        let (_environment_lock, _environment_guard) = GrokBinaryEnvironmentGuard::install(&grok);
        let assignment = weak_mechanical_executor_worker("weak-mechanical-adapter");
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            RoleModelSelection {
                model: Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE.to_string()),
                reasoning_effort: Some("medium".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let plan = policy.apply(&worker_plan(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
        ])?);
        let error = bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
        )
        .expect_err("adapter WeakMechanical without duty must not skip executor authorize");
        let missing_duty = error.to_string();
        assert!(
            missing_duty.contains(
                "no trusted typed planner/runtime authority or exact-operation executor exists"
            ),
            "{missing_duty}"
        );
        let (runtime, with_duty) = bind_selected_assignment_launch_with_duty_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
            Some(MechanicalTerminalDuty::FormatPreselectedFiles),
        )?;
        assert_eq!(runtime, SupervisorRuntime::Grok);
        assert_eq!(
            with_duty.model.as_deref(),
            Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
        );
        assert_eq!(with_duty.reasoning_effort.as_deref(), Some("medium"));
        assert!(with_duty
            .selected_writable_capabilities(runtime, Some(&assignment.id))?
            .writable_launch_refusal(with_duty.writable_launch_target)
            .is_none());
        drop(overlay);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    struct OwnedCursorAdapterFixture<'a> {
        _owner: &'a tempfile::TempDir,
        registry: coding_agent_manager_lib::account_authority::StoredAccountRegistry,
        options: &'a SupervisorRunOptions,
    }

    #[cfg(target_os = "linux")]
    impl<'a> OwnedCursorAdapterFixture<'a> {
        fn new(owner: &'a tempfile::TempDir, options: &'a SupervisorRunOptions) -> Result<Self> {
            use crate::account_authority::CURSOR_PROVIDER_ID;
            use coding_agent_manager_lib::{
                account_authority::{authority_id_for, StoredAccountRegistry},
                model::{AuthKind, StoredAccountMaterial},
                paths::stored_accounts_path,
            };

            if !options
                .repo
                .canonicalize()?
                .starts_with(owner.path().canonicalize()?)
                || crate::account_authority::cursor_run_account_binding(options.run_id.as_str())
                    .is_some()
            {
                bail!(
                    "Cursor adapter fixture requires its owned repository and unused run identity"
                );
            }
            let registry = StoredAccountRegistry::new(stored_accounts_path(
                &owner.path().join("cursor-adapter-fixture-data"),
            ));
            // Nonlive metadata only: Core supplies incarnation and selection revision.
            registry.begin_add(
                CURSOR_PROVIDER_ID,
                "owned-cursor-fixture",
                "SYNTHETIC Cursor adapter account fixture",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )?;
            registry.complete_add(CURSOR_PROVIDER_ID, "owned-cursor-fixture")?;
            registry.select_complete_revision(CURSOR_PROVIDER_ID, "owned-cursor-fixture", None)?;
            let binding = registry
                .selected_binding(CURSOR_PROVIDER_ID)?
                .context("owned Cursor fixture selected account")?;
            let fixture = Self {
                _owner: owner,
                registry,
                options,
            };
            crate::account_authority::record_observed_cursor_selection(
                Some(options.run_id.as_str()),
                CURSOR_PROVIDER_ID,
                Some(authority_id_for(fixture.registry.metadata_path())),
                Some(&binding),
            )
            .context("freeze owned Cursor fixture selection")?;
            Ok(fixture)
        }

        fn bind(
            &self,
            command: ExternalAgentCommand,
            assignment: &OrchestratorAssignment,
            budget_policy: &AssignmentBudgetPolicy,
            plan: &SupervisorPlan,
            catalog: &RuntimeModelCatalog,
            mechanical_duty: Option<MechanicalTerminalDuty>,
        ) -> Result<(SupervisorRuntime, ExternalAgentCommand)> {
            use crate::account_authority::CURSOR_PROVIDER_ID;
            use coding_agent_manager_lib::account_authority::authority_id_for;

            let launch_runtime = assignment_launch_runtime(assignment, self.options, budget_policy);
            if launch_runtime != SupervisorRuntime::Cursor
                || assignment.role != AgentRole::Worker
                || assignment.phase != AssignmentPhase::Execution
                || assignment.effective_role_category() != RoleCategory::NonDelegatingTerminalWorker
                || !assignment.worker_assignments.is_empty()
            {
                bail!("owned Cursor adapter fixture requires a selected terminal Cursor Worker");
            }
            let binding = self
                .registry
                .selected_binding(CURSOR_PROVIDER_ID)?
                .context("owned Cursor fixture lost its selected account")?;
            let current = crate::account_authority::record_observed_cursor_selection(
                None,
                CURSOR_PROVIDER_ID,
                Some(authority_id_for(self.registry.metadata_path())),
                Some(&binding),
            )
            .context("read owned Cursor fixture selection")?;
            if crate::account_authority::cursor_run_account_binding(self.options.run_id.as_str())
                .as_ref()
                != Some(&current)
            {
                bail!("owned Cursor adapter fixture selection changed");
            }
            let managed_worktree = command.cwd.clone();
            let launch_catalog =
                runtime_model_catalog_for_launch(catalog, self.options.runtime, launch_runtime)?;
            let bound_launch = bind_selected_runtime_launch(
                command,
                assignment,
                plan,
                self.options,
                launch_runtime,
                &launch_catalog,
                false,
                mechanical_duty,
                &ChildAttemptPurpose::Ordinary,
            )?;
            // Conversion has now set invocation=Cursor; attach its real run binding
            // before the first writable workspace admission, without private fields.
            let command = bound_launch.command.with_agent_lifecycle(
                &self.options.repo,
                assignment.role.as_str(),
                self.options.run_id.as_str(),
                &assignment.id,
            );
            let command = bind_selected_native_execution_workspace(
                command,
                assignment,
                launch_runtime,
                &managed_worktree,
                true,
            )?;
            Ok((launch_runtime, command))
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for OwnedCursorAdapterFixture<'_> {
        fn drop(&mut self) {
            // Setup refused an occupied slot; restore only this fixture's run to None.
            crate::account_authority::record_observed_cursor_selection(
                Some(self.options.run_id.as_str()),
                crate::account_authority::CURSOR_PROVIDER_ID,
                None,
                None,
            );
        }
    }

    #[test]
    fn weak_mechanical_executor_cursor_adapter_accepts_typed_duty() -> Result<()> {
        let overlay = install_test_fixture_models(&[(
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ModelCapabilityClass::WeakMechanical,
        )])?;
        let assignment = weak_mechanical_executor_worker("weak-mechanical-cursor");
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Cursor,
            RoleModelSelection {
                model: Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE.to_string()),
                reasoning_effort: Some("medium".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let plan = policy.apply(&worker_plan(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
        ])?);
        let missing = bind_selected_assignment_launch_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
        )
        .expect_err("Cursor WeakMechanical without duty must not skip executor authorize");
        assert!(
            missing.to_string().contains(
                "no trusted typed planner/runtime authority or exact-operation executor exists"
            ),
            "{missing:#}"
        );

        #[cfg(target_os = "linux")]
        let owner = tempfile::tempdir()?;
        #[cfg(target_os = "linux")]
        let mut options = launch_fixture_options(SupervisorRuntime::Codex);
        #[cfg(target_os = "linux")]
        {
            options.repo = owner.path().to_path_buf();
            options.run_id = RunId::new("weak-mechanical-cursor-owned-account")?;
        }
        #[cfg(target_os = "linux")]
        let fixture = OwnedCursorAdapterFixture::new(&owner, &options)?;
        #[cfg(target_os = "linux")]
        let (runtime, command) = fixture.bind(
            {
                let mut command = launch_fixture_command();
                command.cwd = owner.path().to_path_buf();
                command
            },
            &assignment,
            &policy,
            &plan,
            &catalog,
            Some(MechanicalTerminalDuty::FormatPreselectedFiles),
        )?;
        #[cfg(not(target_os = "linux"))]
        let (runtime, command) = bind_selected_assignment_launch_with_duty_for_test(
            launch_fixture_command(),
            &assignment,
            &policy,
            &plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
            Some(MechanicalTerminalDuty::FormatPreselectedFiles),
        )?;
        assert_eq!(runtime, SupervisorRuntime::Cursor);
        assert_eq!(
            command.model.as_deref(),
            Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
        );
        let argv = argv_strings(&command);
        assert!(argv.iter().any(|argument| argument == "--model"));
        assert!(argv
            .iter()
            .any(|argument| argument == WEAK_MECHANICAL_EXECUTOR_FIXTURE));
        assert!(!argv.iter().any(|argument| argument.contains("grok-4.6")
            || argument.contains("gpt-6.1-sol")
            || argument.contains("gpt-5.6-luna")));
        drop(overlay);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn bound_operator_cursor_adapter_requires_exact_prior_and_eligible_capability() -> Result<()> {
        use super::super::{
            model_policy::{ModelCapabilityEvidence, ModelCapabilityPolicy},
            prior_input::{bind_operator_prior_data, OperatorPriorSnapshot},
            selection_bridge::base_selector_priors_with_terminal_worker_economics,
        };

        const MODEL: &str = "operator-cursor-fixture";
        let (_temp, repo) = super::super::tests::injected_repository();
        let base = base_selector_priors_with_terminal_worker_economics()?;
        let mut prior = base
            .models
            .into_iter()
            .find(|row| row.model == "gpt-6.1-sol")
            .context("bundled Sol prior")?;
        prior.runtime = "cursor".to_string();
        prior.model = MODEL.to_string();
        prior.observed_on = base.published_on.clone();
        prior.source_id = "operator-cursor-fixture".to_string();
        prior.prior_scope = "operator dated adapter admission fixture".to_string();
        let mut snapshot = OperatorPriorSnapshot {
            public_benchmarks: Vec::new(),
            schema_version: 1,
            dataset_id: "operator-cursor-test".to_string(),
            revision: format!("{}+operator-cursor-test", base.revision),
            published_on: base.published_on.clone(),
            models: Vec::new(),
            capability_policy: ModelCapabilityPolicy {
                id: "operator-cursor-capability-test".to_string(),
                version: 1,
                source: "operator-owned adapter admission fixture".to_string(),
                models: Vec::new(),
            },
        };
        let assignment = weak_mechanical_executor_worker("operator-cursor-worker");
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Cursor,
            RoleModelSelection {
                model: Some(MODEL.to_string()),
                reasoning_effort: Some("high".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let plan = policy.apply(&worker_plan(MODEL));
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([MODEL])?);
        #[cfg(target_os = "linux")]
        let mut options = launch_fixture_options(SupervisorRuntime::Codex);
        #[cfg(target_os = "linux")]
        {
            options.repo = repo.clone();
            options.run_id = RunId::new("operator-cursor-owned-account")?;
        }
        #[cfg(target_os = "linux")]
        let fixture = OwnedCursorAdapterFixture::new(&_temp, &options)?;
        let launch = || {
            #[cfg(target_os = "linux")]
            {
                let mut command = launch_fixture_command();
                command.cwd = repo.clone();
                fixture.bind(command, &assignment, &policy, &plan, &catalog, None)
            }
            #[cfg(not(target_os = "linux"))]
            bind_selected_assignment_launch_for_test(
                launch_fixture_command(),
                &assignment,
                &policy,
                &plan,
                &launch_fixture_options(SupervisorRuntime::Codex),
                &catalog,
            )
        };
        let prior_path = repo.join("prior.json");
        let write_snapshot = |snapshot: &OperatorPriorSnapshot| -> Result<()> {
            fs::write(&prior_path, serde_json::to_vec(snapshot)?)?;
            Ok(())
        };

        write_snapshot(&snapshot)?;
        {
            let _guard = bind_operator_prior_data(&repo, Path::new("prior.json"))?;
            let error = launch().expect_err("adapter model without exact dated prior must refuse");
            assert!(
                error
                    .to_string()
                    .contains("no dated prior for selected adapter model"),
                "{error:#}"
            );
        }
        snapshot.models.push(prior);
        write_snapshot(&snapshot)?;
        {
            let _guard = bind_operator_prior_data(&repo, Path::new("prior.json"))?;
            let error = launch().expect_err("dated adapter model without capability must refuse");
            assert!(
                error.to_string().contains("no trusted capability policy"),
                "{error:#}"
            );
        }
        snapshot
            .capability_policy
            .models
            .push(ModelCapabilityEvidence {
                model: MODEL.to_string(),
                capability: ModelCapabilityClass::GeneralJudgment,
                eligible: false,
                evidence: "operator-declared ineligible adapter fixture".to_string(),
                as_of: base.published_on,
            });
        write_snapshot(&snapshot)?;
        {
            let _guard = bind_operator_prior_data(&repo, Path::new("prior.json"))?;
            let error = launch().expect_err("ineligible adapter capability must refuse");
            assert!(
                error.to_string().contains("no trusted capability policy"),
                "{error:#}"
            );
        }
        snapshot.capability_policy.models[0].eligible = true;
        write_snapshot(&snapshot)?;
        {
            let _guard = bind_operator_prior_data(&repo, Path::new("prior.json"))?;
            let (runtime, command) = launch()?;
            assert_eq!(runtime, SupervisorRuntime::Cursor);
            assert_eq!(command.model.as_deref(), Some(MODEL));
        }
        Ok(())
    }

    #[test]
    fn weak_mechanical_executor_terra_and_judgment_role_refuse() -> Result<()> {
        let assignment = weak_mechanical_executor_worker("weak-mechanical-terra");
        let terra_plan = worker_plan(BALANCED_PROFILE_MODEL);
        let terra_catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
            BALANCED_PROFILE_MODEL,
        ])?);
        let terra = bind_selected_assignment_launch_with_duty_for_test(
            launch_fixture_command(),
            &assignment,
            &AssignmentBudgetPolicy::default(),
            &terra_plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &terra_catalog,
            Some(MechanicalTerminalDuty::RunPreselectedCommand),
        )
        .expect_err("terra must refuse");
        let terra_message = format!("{terra:#}");
        assert!(
            terra_message.contains("ineligible by measured catalog/evidence"),
            "{terra_message}"
        );
        assert!(
            terra_message.contains(BALANCED_PROFILE_MODEL),
            "{terra_message}"
        );
        assert_eq!(
            role_minimum_model_capability(AgentRole::Auditor),
            ModelCapabilityClass::CriticalJudgment,
            "parent auditor CriticalJudgment floor must stay intact"
        );

        let overlay = install_test_fixture_models(&[(
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ModelCapabilityClass::WeakMechanical,
        )])?;
        let mut auditor = weak_mechanical_executor_worker("weak-mechanical-auditor");
        auditor.role = AgentRole::Auditor;
        auditor.role_category = Some(RoleCategory::ReadOnlyReviewAuditor);
        let mut auditor_plan = worker_plan(WEAK_MECHANICAL_EXECUTOR_FIXTURE);
        auditor_plan.role_models.insert(
            AgentRole::Auditor,
            RoleModelSelection {
                model: Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE.to_string()),
                reasoning_effort: Some("xhigh".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
            },
        );
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
        ])?);
        let judgment = bind_selected_assignment_launch_with_duty_for_test(
            launch_fixture_command(),
            &auditor,
            &AssignmentBudgetPolicy::default(),
            &auditor_plan,
            &launch_fixture_options(SupervisorRuntime::Codex),
            &catalog,
            Some(MechanicalTerminalDuty::ValidateAgainstFixedSchema),
        )
        .expect_err("judgment role must refuse WeakMechanical");
        let judgment_message = format!("{judgment:#}");
        assert!(
            judgment_message.contains("weak model cannot hold")
                || judgment_message.contains("weak-model binding is forbidden")
                || judgment_message.contains("mechanical-terminal executor"),
            "{judgment_message}"
        );
        assert_eq!(
            role_minimum_model_capability(AgentRole::Auditor),
            ModelCapabilityClass::CriticalJudgment
        );
        drop(overlay);
        Ok(())
    }

    #[test]
    fn weak_mechanical_executor_direct_worker_duty_round_trips_plan_json() -> Result<()> {
        let source = json!({
            "version": SUPERVISOR_SCHEMA_VERSION,
            "task": "direct worker mechanical duty",
            "max_child_assignments": 1,
            "assignments": [{
                "id": "weak-direct",
                "phase": "execution",
                "role": "worker",
                "role_category": "non_delegating_terminal_worker",
                "assigned_paths": ["README.md"],
                "mechanical_duty": "run_preselected_command"
            }]
        });
        let loaded = parse_supervisor_plan_with_consultant(&serde_json::to_string(&source)?)?;
        assert_eq!(loaded.plan.assignments[0].role, AgentRole::Worker);
        assert!(loaded.plan.assignments[0].worker_assignments.is_empty());
        assert_eq!(
            loaded
                .assignment_metadata
                .direct_mechanical_duty("weak-direct"),
            Some(MechanicalTerminalDuty::RunPreselectedCommand)
        );
        let normalized = supervisor_plan_value(
            &loaded.plan,
            &loaded.consultant,
            &loaded.assignment_metadata,
            &loaded.plan_metadata,
        )?;
        assert_eq!(
            normalized["assignments"][0]["mechanical_duty"],
            "run_preselected_command"
        );
        Ok(())
    }

    #[test]
    fn weak_mechanical_executor_unknown_invalid_duty_is_denied() -> Result<()> {
        let source = json!({
            "version": SUPERVISOR_SCHEMA_VERSION,
            "task": "invalid mechanical duty",
            "max_child_assignments": 1,
            "assignments": [{
                "id": "weak-invalid",
                "phase": "execution",
                "role": "worker",
                "role_category": "non_delegating_terminal_worker",
                "assigned_paths": ["README.md"],
                "mechanical_duty": "not_a_mechanical_duty"
            }]
        });
        let error = parse_supervisor_plan_with_consultant(&serde_json::to_string(&source)?)
            .expect_err("unknown mechanical_duty must fail closed at parse");
        let message = format!("{error:#}");
        assert!(message.contains("mechanical_duty is invalid"), "{message}");
        assert!(message.contains("not_a_mechanical_duty"), "{message}");
        Ok(())
    }

    #[test]
    fn weak_mechanical_executor_prepare_child_attempt_binds_parsed_metadata_duty() -> Result<()> {
        let missing = weak_mechanical_executor_prepare_child_command("weak-parsed-missing", None)
            .expect_err(
                "production prepare_child_attempt must refuse parsed Worker metadata without duty",
            );
        assert!(
            missing.to_string().contains(
                "no trusted typed planner/runtime authority or exact-operation executor exists"
            ),
            "{missing:#}"
        );

        let command = weak_mechanical_executor_prepare_child_command(
            "weak-parsed-duty",
            Some("run_preselected_command"),
        )?;
        assert_eq!(
            command.model.as_deref(),
            Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
        );
        let argv = crate::external_agent::command_argv(&command);
        let spec = ProcessSpec::direct(
            "weak-mechanical parsed-duty bind",
            command.program.clone(),
            argv,
            command.cwd.clone(),
            4 * 1024,
        );
        match spec.command {
            crate::process_runner::ProcessCommand::Direct { program, args } => {
                assert_eq!(program, command.program);
                let args = args
                    .iter()
                    .map(|argument| argument.to_string_lossy().into_owned())
                    .collect::<Vec<_>>();
                let bound = args
                    .iter()
                    .position(|argument| argument == "-m")
                    .map(|index| args[index + 1].as_str());
                assert_eq!(bound, Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
                assert!(!args.iter().any(|argument| {
                    argument.contains("gpt-6.1-sol")
                        || argument.contains("gpt-5.6-luna")
                        || argument.contains("grok-4.6")
                }));
            }
            other => bail!("expected direct ProcessSpec from bound command argv, got {other:?}"),
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn chmod_control_dirs(repo: &Path) -> Result<()> {
        for name in [".git", ".mars", ".mars-cache", ".codex", ".agents"] {
            let path = repo.join(name);
            if !path.exists() {
                fs::create_dir(&path)?;
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn named_codex_weak_mechanical_worker_registers_typed_executor_evidence() -> Result<()> {
        use crate::agent_lifecycle::AgentRegistry;
        use crate::mutation_taxonomy::{
            AssignmentProcessLaunchGrantError, AssignmentProcessLaunchKind,
            SealedMechanicalExecutorDuty, ASSIGNMENT_CHILD_PROCESS_DUTY,
        };

        const ASSIGNMENT_ID: &str = "weak-named-codex";
        const DUTY: &str = "run_preselected_command";
        let overlay = install_test_fixture_models(&[(
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ModelCapabilityClass::WeakMechanical,
        )])?;
        let loaded = parse_supervisor_plan_with_consultant(&serde_json::to_string(
            &weak_mechanical_executor_plan_json(ASSIGNMENT_ID, Some(DUTY)),
        )?)?;
        let assignment = loaded
            .plan
            .assignments
            .first()
            .cloned()
            .context("parsed plan omitted the direct worker assignment")?;
        let temp = tempfile::tempdir().context("temporary named-codex fixture")?;
        let repo = temp.path().join("repo");
        Repository::init(&repo).context("initialize named-codex fixture repository")?;
        fs::write(repo.join("README.md"), "baseline\n").context("write fixture file")?;
        commit_fixture_repository(&repo);
        chmod_control_dirs(&repo)?;
        let plan = loaded.plan.clone();
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = loaded.consultant.clone();
        let assignment_metadata = loaded.assignment_metadata.clone();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("weak-mechanical-named-codex").context("valid fixture run id")?,
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "weak-mechanical-named-codex".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "weak-mechanical-named-codex",
        )
        .context("reserve named-codex artifacts")?;
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).context("open fixture sync store")?;
        let semantic_store =
            SemanticIntentStore::open(&repo).context("open fixture semantic store")?;
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let field_guide =
            SupervisorFieldGuidePrompt::empty().context("empty fixture field guide")?;
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).context("fixture budget ledger")?;
        let runtime_model_catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
                WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ])?);
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner = unused_external_runner;
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: AssignmentBudgetPolicy::default(),
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = match prepare_assignment_execution(&context, &mut outcome)? {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => {
                bail!("named-codex preflight unexpectedly completed")
            }
        };
        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        fs::create_dir_all(&dirs.schemas).context("create named-codex schema directory")?;
        fs::write(&auditor_schema_path, "{\"type\":\"object\"}\n")?;
        fs::write(&worker_schema_path, "{\"type\":\"object\"}\n")?;
        let prepared = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("named-codex child preparation unexpectedly completed")
            }
        };
        let child_grant = prepared
            .command
            .assignment_process_launch_grant
            .clone()
            .expect("prepare_child_attempt must attach an issuer grant");
        assert_eq!(
            child_grant.kind(),
            AssignmentProcessLaunchKind::AssignmentChild
        );
        assert_eq!(child_grant.duty(), ASSIGNMENT_CHILD_PROCESS_DUTY);
        assert_ne!(child_grant.duty(), DUTY);
        assert_eq!(
            child_grant.mechanical_duty(),
            Some(SealedMechanicalExecutorDuty::RunPreselectedCommand)
        );
        assert_eq!(
            prepared.command.assignment_mechanical_executor_duty,
            Some(SealedMechanicalExecutorDuty::RunPreselectedCommand)
        );

        // Identity and delivery negatives run before matching so a failed
        // consume cannot burn the prepare grant nonce. Same fixture markers;
        // target_launch_attempted stays false. Replay stays after matching.
        let mut missing = prepared.command.clone();
        let (_missing_temp, missing_marker) =
            bind_local_assignment_sink_fixture(&mut missing, "codex")?;
        missing.assignment_process_launch_grant =
            Some(child_grant.clone().without_mechanical_executor_for_test());
        missing.assignment_mechanical_executor_duty = None;
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&missing),
            &missing_marker,
            AssignmentProcessLaunchGrantError::MechanicalExecutorMissing,
        );

        let mut wrong_role = prepared.command.clone();
        let (_role_temp, role_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_role, "codex")?;
        if let Some(identity) = &mut wrong_role.agent_lifecycle {
            identity.role = "auditor".to_string();
        }
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&wrong_role),
            &role_marker,
            AssignmentProcessLaunchGrantError::MechanicalExecutorMismatch,
        );

        let mut wrong_kind = prepared.command.clone();
        let (_kind_temp, kind_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_kind, "codex")?;
        wrong_kind.assignment_process_launch_kind =
            Some(AssignmentProcessLaunchKind::ParentAuditor);
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&wrong_kind),
            &kind_marker,
            AssignmentProcessLaunchGrantError::KindMismatch,
        );

        let mut wrong_model = prepared.command.clone();
        let (_model_temp, model_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_model, "codex")?;
        wrong_model.model = Some("gpt-5.6-luna".to_string());
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&wrong_model),
            &model_marker,
            AssignmentProcessLaunchGrantError::IdentityMismatch,
        );

        let mut wrong_duty = prepared.command.clone();
        let (_duty_temp, duty_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_duty, "codex")?;
        wrong_duty.assignment_process_launch_grant =
            Some(child_grant.clone().tamper_mechanical_executor_for_test(
                SealedMechanicalExecutorDuty::ValidateAgainstFixedSchema,
                WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ));
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&wrong_duty),
            &duty_marker,
            AssignmentProcessLaunchGrantError::MechanicalExecutorMismatch,
        );

        let mut wrong_program = prepared.command.clone();
        let (_program_temp, program_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_program, "codex")?;
        wrong_program.assignment_process_launch_grant = Some(
            child_grant
                .clone()
                .seal_independently_verified_canonical_program_for_test(Path::new("/tmp/codex"))?,
        );
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&wrong_program),
            &program_marker,
            AssignmentProcessLaunchGrantError::ProgramMismatch,
        );

        let mut wrong_cwd = prepared.command.clone();
        let (_cwd_temp, cwd_marker) = bind_local_assignment_sink_fixture(&mut wrong_cwd, "codex")?;
        wrong_cwd.assignment_process_launch_grant = Some(
            child_grant
                .clone()
                .seal_independently_verified_canonical_binding(
                    &wrong_cwd.program,
                    ["exec"],
                    Path::new("/run/mars/output/named-codex.raw"),
                    Path::new("/wrong-mechanical-cwd"),
                )?,
        );
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&wrong_cwd),
            &cwd_marker,
            AssignmentProcessLaunchGrantError::CurrentDirMismatch,
        );

        let mut wrong_argv = prepared.command.clone();
        let (_argv_temp, argv_marker) =
            bind_local_assignment_sink_fixture(&mut wrong_argv, "codex")?;
        wrong_argv.assignment_process_launch_grant = Some(
            child_grant
                .clone()
                .seal_independently_verified_canonical_binding(
                    &wrong_argv.program,
                    ["--version"],
                    Path::new("/run/mars/output/named-codex.raw"),
                    &wrong_argv.cwd,
                )?,
        );
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&wrong_argv),
            &argv_marker,
            AssignmentProcessLaunchGrantError::ArgvMismatch,
        );

        let mut matching = prepared.command.clone();
        let (_match_temp, match_marker) =
            bind_local_assignment_sink_fixture(&mut matching, "codex")?;
        chmod_control_dirs(&repo)?;
        let canonical = matching.program.clone();
        assert_eq!(
            canonical.file_name().and_then(|name| name.to_str()),
            Some("codex")
        );
        assert_ne!(canonical, Path::new("codex"));
        assert_ne!(canonical, Path::new("/tmp/codex"));
        let matching_report = run_external_agent_nonpublishable_simulation(&matching);
        assert_eq!(matching_report.error, None, "{matching_report:?}");
        assert_eq!(matching_report.exit_code, Some(0));
        assert!(matching_report.stdout.target_launch_attempted);
        assert!(match_marker.exists());
        let argv = argv_strings(&matching);
        assert!(argv.iter().any(|argument| argument == "exec"));
        assert!(!argv
            .iter()
            .any(|argument| { matches!(argument.as_str(), "--version" | "-V" | "version") }));
        let bound = argv
            .iter()
            .position(|argument| argument == "-m")
            .map(|index| argv[index + 1].as_str());
        assert_eq!(bound, Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
        for forbidden in ["gpt-6.1-sol", "gpt-5.6-luna", "gpt-5.6-terra", "grok-4.6"] {
            assert_ne!(matching.model.as_deref(), Some(forbidden));
            assert!(!argv.iter().any(|argument| argument.contains(forbidden)));
        }
        assert!(recorded_model_is_weak_mechanical("gpt-5.6-terra"));

        let registry = AgentRegistry::open(&repo)?;
        let inspections = registry.inspect()?;
        let live = inspections
            .iter()
            .find(|inspection| inspection.process.task_id == ASSIGNMENT_ID)
            .context("named-codex worker must register")?;
        assert_eq!(live.process.role, "worker");
        let authority = live.process.launch_authority()?;
        assert_eq!(
            authority.source,
            "role_argv_and_consumed_assignment_child_mechanical_executor"
        );
        assert_eq!(
            authority.model_capability,
            Some(ModelCapabilityClass::WeakMechanical)
        );
        assert_eq!(
            authority.requested_model.as_deref(),
            Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
        );
        let evidence = live
            .process
            .mechanical_executor
            .as_ref()
            .context("consumed proof must mint durable mechanical evidence")?;
        assert_eq!(evidence.role, "worker");
        assert_eq!(
            evidence.phase,
            crate::supervise::OrchestrationPhase::MechanicalTerminal
        );
        assert_eq!(evidence.duty, MechanicalTerminalDuty::RunPreselectedCommand);
        assert_eq!(evidence.model, WEAK_MECHANICAL_EXECUTOR_FIXTURE);
        assert_eq!(evidence.canonical_program, canonical);
        assert_eq!(evidence.run_id, options.run_id.as_str());
        assert_eq!(evidence.subject, ASSIGNMENT_ID);
        assert_eq!(evidence.grant_nonce, child_grant.nonce());
        assert_eq!(evidence.argv, live.process.argv);
        let reloaded = AgentRegistry::open(&repo)?.inspect()?;
        assert_eq!(
            reloaded
                .iter()
                .find(|inspection| inspection.process.task_id == ASSIGNMENT_ID)
                .and_then(|inspection| inspection.process.mechanical_executor.as_ref())
                .map(|evidence| evidence.grant_nonce),
            Some(evidence.grant_nonce)
        );

        let mut replay = prepared.command.clone();
        let (_replay_temp, replay_marker) =
            bind_local_assignment_sink_fixture(&mut replay, "codex")?;
        replay.assignment_process_launch_grant = Some(child_grant.clone());
        assert_assignment_sink_refused(
            &run_external_agent_nonpublishable_simulation(&replay),
            &replay_marker,
            AssignmentProcessLaunchGrantError::AlreadyConsumed,
        );
        assert_eq!(
            AgentRegistry::open(&repo)?
                .inspect()?
                .iter()
                .filter(|inspection| inspection.process.run_id == options.run_id.as_str())
                .count(),
            1,
            "grant replay must not register a second process"
        );

        let PreparedChildAttempt {
            incoming_scratch,
            capture_scratch,
            incoming_output_root,
            capture_output_root,
            ..
        } = *prepared;
        drop(incoming_output_root);
        drop(capture_output_root);
        with_supervisor_artifacts(&artifacts, |writer, _| {
            discard_invocation_scratches(writer, &incoming_scratch, &capture_scratch)
        })
        .expect("release named-codex invocation scratches");

        drop(overlay);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn named_codex_luna_worker_registers_without_mechanical_evidence() -> Result<()> {
        use crate::agent_lifecycle::AgentRegistry;

        let temp = tempfile::tempdir().expect("temporary luna fixture");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("initialize luna fixture repository");
        fs::write(repo.join("README.md"), "baseline\n").expect("write fixture file");
        commit_fixture_repository(&repo);
        chmod_control_dirs(&repo)?;
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "luna-named-codex".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: Some(RoleCategory::NonDelegatingTerminalWorker),
            selection_source: Some(AssignmentSelectionSource::Automatic),
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let mut plan = worker_plan(ECONOMY_PROFILE_MODEL);
        plan.assignments = vec![assignment.clone()];
        let loaded_metadata = AssignmentMetadata::new();
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("luna-named-codex").expect("valid fixture run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "luna-named-codex".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "luna-named-codex",
        )?;
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo)?;
        let semantic_store = SemanticIntentStore::open(&repo)?;
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let field_guide = SupervisorFieldGuidePrompt::empty()?;
        let budget_ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        let runtime_model_catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
                ECONOMY_PROFILE_MODEL,
            ])?);
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner = unused_external_runner;
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &budget_config,
            consultant: &consultant,
            assignment_metadata: &loaded_metadata,
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: AssignmentBudgetPolicy::default(),
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation,
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome {
            gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
            ..AssignmentExecutionOutcome::default()
        };
        let preflight = match prepare_assignment_execution(&context, &mut outcome)? {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => {
                bail!("luna preflight unexpectedly completed")
            }
        };
        let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
        let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
        let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
        fs::create_dir_all(&dirs.schemas)?;
        fs::write(&auditor_schema_path, "{\"type\":\"object\"}\n")?;
        fs::write(&worker_schema_path, "{\"type\":\"object\"}\n")?;
        let prepared = match prepare_child_attempt(
            &context,
            &mut outcome,
            &context.budget_policy,
            &preflight,
            options.run_id.as_str(),
            1,
            1,
            &None,
            &schema_path,
            &worker_schema_path,
            &auditor_schema_path,
            None,
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("luna child preparation unexpectedly completed")
            }
        };
        assert_eq!(
            prepared.command.model.as_deref(),
            Some(ECONOMY_PROFILE_MODEL)
        );
        assert!(prepared
            .command
            .assignment_mechanical_executor_duty
            .is_none());
        assert!(prepared
            .command
            .assignment_process_launch_grant
            .as_ref()
            .and_then(|grant| grant.mechanical_executor())
            .is_none());
        let mut matching = prepared.command.clone();
        let (_match_temp, match_marker) =
            bind_local_assignment_sink_fixture(&mut matching, "codex")?;
        let matching_report = run_external_agent_nonpublishable_simulation(&matching);
        assert_eq!(matching_report.error, None, "{matching_report:?}");
        assert!(match_marker.exists());
        let inspections = AgentRegistry::open(&repo)?.inspect()?;
        let live = inspections
            .iter()
            .find(|inspection| inspection.process.task_id == "luna-named-codex")
            .context("luna worker must register")?;
        assert!(live.process.mechanical_executor.is_none());
        assert_eq!(
            live.process.launch_authority()?.source,
            "role_and_exact_requested_argv"
        );
        Ok(())
    }

    fn weak_mechanical_executor_injected_deterministic_run(
        command: &ExternalAgentCommand,
        assignment: &OrchestratorAssignment,
        assignment_metadata: &AssignmentMetadata,
    ) -> ExternalAgentRun {
        let mut report_command = command.clone();
        report_command.model = None;
        let mut run =
            deterministic_fake_child_run(&report_command, assignment, assignment_metadata, 1, None)
                .expect("local deterministic injected child run");
        run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
            crate::process_runner::ContainmentBackend::SystemdUserService,
        ));
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(
            crate::process_runner::SideEffectConfinementProfileKind::ExternalCodex,
        ));
        run.publishable = true;
        run.program_trust = ExternalProgramTrust::TrustedSystemCodex;
        run.codex_permissions = Some(crate::external_agent::CodexPermissionEvidence {
            codex_version: "0.142.3".to_string(),
            minimum_version: "0.138.0".to_string(),
            permission_profile: "mars_external_codex".to_string(),
            workspace_access: command.workspace_access,
            network_enabled: false,
            argv_digest: "fixture-digest".to_string(),
            executable_identity: "fixture-identity".to_string(),
        });
        run
    }

    pub(super) fn retain_worker_app_server_usage_fixture(
        run: &mut ExternalAgentRun,
        command: &ExternalAgentCommand,
        incomplete: bool,
    ) {
        use crate::external_agent::codex_app_server::{
            CommandExecutionEvidence, TurnTerminalStatus,
        };
        use crate::external_agent::{
            CodexParentEvidence, CodexParentResolvedField, CodexParentTurnUsage,
        };
        run.codex_parent_evidence = Some(CodexParentEvidence {
            codex_version: Some("0.144.4".into()),
            thread_id: Some("fixture-worker-thread".into()),
            requested_model: command.model.clone(),
            requested_effort: command.reasoning_effort.clone(),
            // This usage fixture models app-server client settings, not a
            // provider response. Bind the actual request without inventing a
            // served effort (the nested worker can request a different effort).
            rollout_model: CodexParentResolvedField::Known(command.model.clone().unwrap()),
            rollout_effort: command
                .reasoning_effort
                .clone()
                .map(CodexParentResolvedField::Known)
                .unwrap_or(CodexParentResolvedField::Unknown),
            observed_model: CodexParentResolvedField::Unknown,
            observed_effort: CodexParentResolvedField::Unknown,
            server_rerouted_model: None,
            model_mismatch: false,
            turn_usage: CodexParentTurnUsage::Known {
                input_tokens: 35_000,
                output_tokens: 2_000,
                cached_input_tokens: 30_000,
                reasoning_output_tokens: 1_000,
            },
            resolution_status: "complete".into(),
        });
        run.set_codex_command_execution_evidence_for_test(CommandExecutionEvidence {
            thread_id: "fixture-worker-thread".into(),
            turn_id: "fixture-worker-turn".into(),
            turn_status: if incomplete {
                TurnTerminalStatus::Failed
            } else {
                TurnTerminalStatus::Completed
            },
            observations: Vec::new(),
        });
        if incomplete {
            run.error = Some("injected observed interrupt with retained lower bound".into());
            run.publishable = false;
        }
        run.retain_app_server_parent_evidence_for_test();
        run.retain_live_budget_invocation_for_test(command);
    }

    #[test]
    fn weak_mechanical_executor_dispatch_spawn_journal_matches_runner_command() -> Result<()> {
        exercise_worker_dispatch_live_budget("legacy")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ordinary_worker_final_live_budget_reaches_runner_after_timeout_and_settles_before_bad_report(
    ) -> Result<()> {
        for case in ["hard", "cost-only", "report-failure"] {
            exercise_worker_dispatch_live_budget(case)?;
        }
        Ok(())
    }

    fn exercise_worker_dispatch_live_budget(case: &str) -> Result<()> {
        // Dispatch-to-injected-runner + durable Spawn journal. Not live provider spawn/inference.
        const ASSIGNMENT_ID: &str = "weak-dispatch-spawn";
        const DUTY: &str = "run_preselected_command";
        let overlay = install_test_fixture_models(&[(
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ModelCapabilityClass::WeakMechanical,
        )])?;
        let mut fixture_plan = weak_mechanical_executor_plan_json(ASSIGNMENT_ID, Some(DUTY));
        if case != "legacy" {
            fixture_plan["child_timeout_seconds"] = json!(300);
        }
        let loaded = parse_supervisor_plan_with_consultant(&serde_json::to_string(&fixture_plan)?)?;
        let assignment = loaded
            .plan
            .assignments
            .first()
            .cloned()
            .context("parsed plan omitted the direct worker assignment")?;
        assert_eq!(assignment.role, AgentRole::Worker);
        assert!(assignment.worker_assignments.is_empty());
        assert_eq!(
            loaded
                .assignment_metadata
                .direct_mechanical_duty(&assignment.id),
            Some(MechanicalTerminalDuty::RunPreselectedCommand)
        );
        let expected_duty = loaded
            .assignment_metadata
            .direct_mechanical_duty(&assignment.id);
        let temp = tempfile::tempdir().context("temporary dispatch-spawn fixture")?;
        let repo = temp.path().join("repo");
        Repository::init(&repo).context("initialize dispatch-spawn fixture repository")?;
        fs::write(repo.join("README.md"), "baseline\n").context("write fixture file")?;
        commit_fixture_repository(&repo);
        let plan = loaded.plan.clone();
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = loaded.consultant.clone();
        let mut assignment_metadata = loaded.assignment_metadata.clone();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("weak-mechanical-dispatch-spawn").context("valid fixture run id")?,
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "weak-mechanical-dispatch-spawn".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "weak-mechanical-dispatch-spawn",
        )
        .context("reserve dispatch-spawn artifacts")?;
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).context("open fixture sync store")?;
        let semantic_store =
            SemanticIntentStore::open(&repo).context("open fixture semantic store")?;
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        initialize_child_dispatch_messaging_session(
            &mut artifact_writer,
            &plan,
            &assignment_schedule,
        );
        let field_guide =
            SupervisorFieldGuidePrompt::empty().context("empty fixture field guide")?;
        let budget_ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: matches!(case, "hard" | "report-failure").then_some(220_000),
            ..Default::default()
        })
        .context("fixture budget ledger")?;
        if case != "legacy" {
            let validation_writer = Arc::new(Mutex::new(ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                RunId::new("worker-live-deadline")?,
                "test",
            )?));
            assignment_metadata.parent_validation = Some(held_out::ParentValidationAuthority::new(
                held_out::HeldOutRunBinding {
                    manifest_sha256: "a".repeat(64),
                    profile_sha256: "b".repeat(64),
                    profile_id: "profile".into(),
                    repetition: 0,
                    experiment_run_id: "experiment".into(),
                    supervisor_run_id: options.run_id.as_str().into(),
                    assignment_id: ASSIGNMENT_ID.into(),
                    baseline_head: "c".repeat(40),
                    baseline_tree: "d".repeat(40),
                },
                Vec::new(),
                std::time::Instant::now() + Duration::from_secs(180),
                1,
                validation_writer,
            ));
        }
        let runtime_model_catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
                WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ])?);
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        assert!(
            journal.is_some(),
            "artifact reserve must enable the production orchestration journal"
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        artifact_writer.write_bytes(
            "schemas/auditor-report.schema.json",
            b"{\"type\":\"object\"}\n",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        artifact_writer.write_bytes(
            "schemas/worker-report.schema.json",
            b"{\"type\":\"object\"}\n",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        let command = {
            let artifacts = Mutex::new(SharedSupervisorArtifacts {
                writer: &mut artifact_writer,
                journal: &mut journal,
                autonomy_kpis: &mut autonomy_kpis,
                checkpoint: None,
            });
            let captured: Mutex<Option<ExternalAgentCommand>> = Mutex::new(None);
            let runner =
                |command: &ExternalAgentCommand,
                 _cancellation: &ProcessCancellation,
                 _review: Option<ExternalPreActionReviewRuntime<'_>>| {
                    let grant = command
                        .assignment_process_launch_grant
                        .as_ref()
                        .expect("prepared U2 grant must ride the dispatched command");
                    assert_eq!(
                        command.assignment_process_launch_kind,
                        Some(AssignmentProcessLaunchKind::AssignmentChild)
                    );
                    assert_eq!(grant.kind(), AssignmentProcessLaunchKind::AssignmentChild);
                    assert_eq!(grant.model(), command.model.as_deref());
                    assert_eq!(grant.duty(), ASSIGNMENT_CHILD_PROCESS_DUTY);
                    assert_eq!(
                        command
                            .agent_lifecycle
                            .as_ref()
                            .map(|identity| identity.task_id.as_str()),
                        Some(ASSIGNMENT_ID)
                    );
                    assert!(
                        command.assignment_messaging_launch().is_some(),
                        "production child dispatch must bind assignment messaging before external runner"
                    );
                    *captured.lock().expect("capture mutex") = Some(command.clone());
                    if case != "legacy" {
                        assert!(
                            command.timeout > Duration::ZERO
                                && command.timeout <= Duration::from_secs(180)
                                && command.timeout
                                    < Duration::from_secs(plan.child_timeout_seconds)
                        );
                        assert_eq!(
                            command
                                .live_token_grant_for_test()
                                .map(|grant| grant.tokens()),
                            matches!(case, "hard" | "report-failure").then_some(220_000)
                        );
                    }
                    let mut run = weak_mechanical_executor_injected_deterministic_run(
                        command,
                        &assignment,
                        &assignment_metadata,
                    );
                    if case != "legacy" {
                        retain_worker_app_server_usage_fixture(&mut run, command, false);
                    }
                    if case == "report-failure" {
                        run.output_last_message = Some(b"{}".to_vec());
                    }
                    run
                };
            let context = AssignmentExecutionContext {
                index: 0,
                concurrent_mode: false,
                plan: &plan,
                requested_plan: &plan,
                execution_target: None,
                budget_config: &budget_config,
                consultant: &consultant,
                assignment_metadata: &assignment_metadata,
                assignment: &assignment,
                evidence_only_reaudit: None,
                options: &options,
                repo: &repo,
                run_dir: &run_dir,
                dirs: &dirs,
                execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
                worktree_creation: SupervisorWorktreeCreation::TestOnly,
                manager: &manager,
                reused: false,
                sync_store: &sync_store,
                semantic_store: &semantic_store,
                prepared_semantic_token: None,
                prepared_semantic_findings: &[],
                prepared_semantic_signals: &[],
                prepared_semantic_failed: false,
                assignment_schedule: &assignment_schedule,
                field_guide: &field_guide,
                serial_semantic_warn_intents: None,
                semantic_block_order: None,
                semantic_block_gate: None,
                artifacts: &artifacts,
                budget_ledger: &budget_ledger,
                budget_policy: AssignmentBudgetPolicy::default(),
                admission_commit: None,
                runtime_model_catalog: &runtime_model_catalog,
                cancellation,
                external_runner: &runner,
            };
            let mut outcome = AssignmentExecutionOutcome {
                gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
                ..AssignmentExecutionOutcome::default()
            };
            let preflight = match prepare_assignment_execution(&context, &mut outcome)? {
                AssignmentExecutionDisposition::Continue(preflight) => preflight,
                AssignmentExecutionDisposition::Complete => {
                    bail!("dispatch-spawn preflight unexpectedly completed")
                }
            };
            let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
            let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
            let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
            let prepared = match prepare_child_attempt(
                &context,
                &mut outcome,
                &context.budget_policy,
                &preflight,
                options.run_id.as_str(),
                1,
                1,
                &None,
                &schema_path,
                &worker_schema_path,
                &auditor_schema_path,
                None,
            )? {
                AssignmentExecutionDisposition::Continue(prepared) => prepared,
                AssignmentExecutionDisposition::Complete => {
                    bail!("dispatch-spawn child preparation unexpectedly completed")
                }
            };
            assert_eq!(
                prepared.command.model.as_deref(),
                Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
            );
            if case != "legacy" {
                assert_eq!(prepared.command.timeout, Duration::from_secs(300));
            }
            let collected = dispatch_and_collect_child_attempt(
                &context,
                &mut outcome,
                &preflight,
                options.run_id.as_str(),
                1,
                prepared,
            );
            if case == "report-failure" {
                let collected = collected.context("collect rejected malformed Worker report")?;
                assert!(report_failed(&collected.attempt_report));
                assert!(!collected.attempt_report.accepted && collected.attempt_report.rejected);
                assert!(collected.report_shape_problems.iter().any(|problem| {
                    problem.contains("required assignment report is missing or invalid")
                }));
            } else {
                drop(collected.context("production dispatch_and_collect_child_attempt")?);
            }
            if case != "legacy" {
                assert_eq!(budget_ledger.report()?.consumed.tokens, 37_000);
                assert_eq!(budget_ledger.report()?.active_reservations, 0);
            }
            let captured_command = captured
                .lock()
                .expect("capture mutex")
                .clone()
                .context("injected runner must receive the production-bound command")?;
            captured_command
        };
        artifact_writer.write_bytes(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            b"{}\n",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        artifact_writer.finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )?;
        let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &options.run_id)
            .context("open finalized dispatch-spawn artifacts")?;
        let journal_bytes = reader.read(crate::orchestration_event::ORCHESTRATION_EVENT_PATH)?;
        let events: Vec<crate::orchestration_event::OrchestrationEvent> =
            std::str::from_utf8(&journal_bytes)
                .context("UTF-8 orchestration journal")?
                .lines()
                .map(|line| {
                    serde_json::from_str(line).context("schema-conforming orchestration event")
                })
                .collect::<Result<Vec<_>>>()?;
        let spawn = events
            .iter()
            .find(|event| {
                event.node == ASSIGNMENT_ID
                    && event.kind == OrchestrationEventKind::Spawn
                    && event.role == OrchestrationRole::Worker
            })
            .context("production dispatch must persist Worker Spawn at the assignment node")?;
        let grant = command
            .assignment_process_launch_grant
            .as_ref()
            .expect("captured command must retain the prepared U2 grant");
        assert_eq!(spawn.parent.as_deref(), Some(options.run_id.as_str()));
        assert_eq!(
            command.model.as_deref(),
            Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
        );
        assert_eq!(grant.model(), Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
        assert_eq!(grant.subject(), ASSIGNMENT_ID);
        assert_eq!(grant.attempt(), 1);
        assert_eq!(grant.duty(), ASSIGNMENT_CHILD_PROCESS_DUTY);
        assert_ne!(grant.duty(), DUTY);
        assert_eq!(
            command.assignment_process_launch_duty.as_deref(),
            Some(ASSIGNMENT_CHILD_PROCESS_DUTY)
        );
        assert_eq!(
            command
                .agent_lifecycle
                .as_ref()
                .map(|identity| identity.role.as_str()),
            Some("worker")
        );
        assert_eq!(spawn.payload["model"].as_str(), command.model.as_deref());
        assert_eq!(
            spawn.payload["mechanical_duty"].as_str(),
            expected_duty.map(MechanicalTerminalDuty::as_str)
        );
        assert_eq!(spawn.payload["mechanical_duty"].as_str(), Some(DUTY));
        assert_eq!(spawn.payload["attempt"], 1);
        assert_eq!(spawn.payload["runtime"], "codex");
        assert_eq!(
            spawn.payload[crate::hierarchy_ledger::SUPERVISION_EDGE_FIELD]["child_agent_id"],
            ASSIGNMENT_ID
        );
        assert_eq!(
            spawn.payload[crate::hierarchy_ledger::SUPERVISION_EDGE_FIELD]["parent_agent_id"],
            options.run_id.as_str()
        );
        let argv = argv_strings(&command);
        let bound = argv
            .iter()
            .position(|argument| argument == "-m")
            .map(|index| argv[index + 1].as_str());
        assert_eq!(bound, Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
        for forbidden in ["gpt-6.1-sol", "gpt-5.6-luna", "gpt-5.6-terra", "grok-4.6"] {
            assert_ne!(command.model.as_deref(), Some(forbidden));
            assert_ne!(spawn.payload["model"].as_str(), Some(forbidden));
            assert!(!argv.iter().any(|argument| argument.contains(forbidden)));
        }
        drop(overlay);
        Ok(())
    }

    #[test]
    fn direct_typed_mechanical_scheduler_selection_reaches_prepare_command_and_spawn_journal(
    ) -> Result<()> {
        // Scheduler ModelTier must select the advertised lower Worker candidate.
        // prepare_child_attempt / dispatch then carry that slug; this is not a
        // test-forced command.model and not a live provider spawn.
        const ASSIGNMENT_ID: &str = "direct-degrade-spawn";
        let overlay = install_test_fixture_models(&[(
            WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ModelCapabilityClass::WeakMechanical,
        )])?;
        let assignment = weak_mechanical_executor_worker(ASSIGNMENT_ID);
        let mut assignment_metadata = AssignmentMetadata::new();
        assignment_metadata.insert_direct_mechanical_duty(
            assignment.id.clone(),
            MechanicalTerminalDuty::RunPreselectedCommand,
        );
        let mut plan = worker_plan(ECONOMY_PROFILE_MODEL);
        plan.assignments.push(assignment.clone());
        plan.max_child_assignments = 1;
        plan.role_models.insert(
            AgentRole::Worker,
            RoleModelSelection {
                model: Some(ECONOMY_PROFILE_MODEL.to_string()),
                reasoning_effort: Some("high".to_string()),
                unavailable_model_fallback: UnavailableModelFallback::OrderedCatalogChain(
                    OrderedCatalogFallback {
                        models: Vec::new(),
                        budget_degrade_models: vec![WEAK_MECHANICAL_EXECUTOR_FIXTURE.to_string()],
                        on_exhausted: TerminalUnavailableModelFallback::FailClosed,
                    },
                ),
            },
        );
        let requested_plan = plan.clone();
        let runtime_model_catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs([
                ECONOMY_PROFILE_MODEL,
                WEAK_MECHANICAL_EXECUTOR_FIXTURE,
            ])?);
        let budget_ledger =
            RunBudgetLedger::new(RunBudgetLimits::default()).context("fixture budget ledger")?;
        let report = budget_ledger
            .report()
            .context("unbounded budget report")?
            .clone();
        let (budget_policy, records) = assignment_budget_policy_for_test(
            AssignmentBudgetPolicyRequest {
                assignment: &assignment,
                requested_reasoning_effort: assignment_metadata.reasoning_effort(&assignment.id),
                report: &report,
                plan: &plan,
                requested_plan: &requested_plan,
                assignment_metadata: &assignment_metadata,
                catalog: &runtime_model_catalog,
                runtime: SupervisorRuntime::Codex,
            },
            4,
        )?
        .context("typed direct Worker LowDifficulty admission")?;
        assert_eq!(
            budget_policy.apply(&plan).role_models[&AgentRole::Worker]
                .model
                .as_deref(),
            Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
        );
        assert_eq!(
            records.first().map(|record| &record.change),
            Some(&BudgetDegradationChange::ModelTier {
                role: AgentRole::Worker,
                before: ECONOMY_PROFILE_MODEL.to_string(),
                after: WEAK_MECHANICAL_EXECUTOR_FIXTURE.to_string(),
                resolved_candidate_index: 0,
            })
        );
        assert_eq!(
            records.first().map(|record| record.trigger),
            Some(BudgetDegradationTrigger::LowDifficultyMechanical)
        );

        let temp = tempfile::tempdir().context("temporary direct-degrade fixture")?;
        let repo = temp.path().join("repo");
        Repository::init(&repo).context("initialize direct-degrade fixture repository")?;
        fs::write(repo.join("README.md"), "baseline\n").context("write fixture file")?;
        commit_fixture_repository(&repo);
        let budget_config = SupervisorBudgetConfig::default();
        let consultant = SupervisorConsultantPlan::default();
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("direct-mechanical-degrade-spawn")
                .context("valid fixture run id")?,
            parent_node: None,
            codex_bin: PathBuf::from("unused-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temp.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise".to_string(),
                correction_correlation_id: "direct-mechanical-degrade-spawn".to_string(),
            }),
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "direct-mechanical-degrade-spawn",
        )
        .context("reserve direct-degrade artifacts")?;
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let manager = WorktreeManager::new(&repo);
        let sync_store = SyncStore::open(&repo).context("open fixture sync store")?;
        let semantic_store =
            SemanticIntentStore::open(&repo).context("open fixture semantic store")?;
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        initialize_child_dispatch_messaging_session(
            &mut artifact_writer,
            &plan,
            &assignment_schedule,
        );
        let field_guide =
            SupervisorFieldGuidePrompt::empty().context("empty fixture field guide")?;
        let cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        assert!(
            journal.is_some(),
            "artifact reserve must enable the production orchestration journal"
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        artifact_writer.write_bytes(
            "schemas/auditor-report.schema.json",
            b"{\"type\":\"object\"}\n",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        artifact_writer.write_bytes(
            "schemas/worker-report.schema.json",
            b"{\"type\":\"object\"}\n",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        let command = {
            let artifacts = Mutex::new(SharedSupervisorArtifacts {
                writer: &mut artifact_writer,
                journal: &mut journal,
                autonomy_kpis: &mut autonomy_kpis,
                checkpoint: None,
            });
            let captured: Mutex<Option<ExternalAgentCommand>> = Mutex::new(None);
            let runner =
                |command: &ExternalAgentCommand,
                 _cancellation: &ProcessCancellation,
                 _review: Option<ExternalPreActionReviewRuntime<'_>>| {
                    assert!(
                        command.assignment_messaging_launch().is_some(),
                        "production child dispatch must bind assignment messaging before external runner"
                    );
                    *captured.lock().expect("capture mutex") = Some(command.clone());
                    weak_mechanical_executor_injected_deterministic_run(
                        command,
                        &assignment,
                        &assignment_metadata,
                    )
                };
            let context = AssignmentExecutionContext {
                index: 0,
                concurrent_mode: false,
                plan: &plan,
                requested_plan: &requested_plan,
                execution_target: None,
                budget_config: &budget_config,
                consultant: &consultant,
                assignment_metadata: &assignment_metadata,
                assignment: &assignment,
                evidence_only_reaudit: None,
                options: &options,
                repo: &repo,
                run_dir: &run_dir,
                dirs: &dirs,
                execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
                worktree_creation: SupervisorWorktreeCreation::TestOnly,
                manager: &manager,
                reused: false,
                sync_store: &sync_store,
                semantic_store: &semantic_store,
                prepared_semantic_token: None,
                prepared_semantic_findings: &[],
                prepared_semantic_signals: &[],
                prepared_semantic_failed: false,
                assignment_schedule: &assignment_schedule,
                field_guide: &field_guide,
                serial_semantic_warn_intents: None,
                semantic_block_order: None,
                semantic_block_gate: None,
                artifacts: &artifacts,
                budget_ledger: &budget_ledger,
                budget_policy,
                admission_commit: None,
                runtime_model_catalog: &runtime_model_catalog,
                cancellation,
                external_runner: &runner,
            };
            let mut outcome = AssignmentExecutionOutcome {
                gate_tracker: Some(GateCorrectionTracker::new(plan.max_gate_corrections)),
                ..AssignmentExecutionOutcome::default()
            };
            let preflight = match prepare_assignment_execution(&context, &mut outcome)? {
                AssignmentExecutionDisposition::Continue(preflight) => preflight,
                AssignmentExecutionDisposition::Complete => {
                    bail!("direct-degrade preflight unexpectedly completed")
                }
            };
            let schema_path = dirs.schemas.join("orchestrator-review-report.schema.json");
            let worker_schema_path = dirs.schemas.join("worker-report.schema.json");
            let auditor_schema_path = dirs.schemas.join("auditor-report.schema.json");
            let prepared = match prepare_child_attempt(
                &context,
                &mut outcome,
                &context.budget_policy,
                &preflight,
                options.run_id.as_str(),
                1,
                1,
                &None,
                &schema_path,
                &worker_schema_path,
                &auditor_schema_path,
                None,
            )? {
                AssignmentExecutionDisposition::Continue(prepared) => prepared,
                AssignmentExecutionDisposition::Complete => {
                    bail!("direct-degrade child preparation unexpectedly completed")
                }
            };
            assert_eq!(
                prepared.command.model.as_deref(),
                Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
            );
            let child_grant = prepared
                .command
                .assignment_process_launch_grant
                .as_ref()
                .expect("prepare_child_attempt must attach an issuer grant");
            assert_eq!(
                child_grant.kind(),
                AssignmentProcessLaunchKind::AssignmentChild
            );
            assert_eq!(child_grant.duty(), ASSIGNMENT_CHILD_PROCESS_DUTY);
            assert_eq!(child_grant.model(), Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
            assert_eq!(
                child_grant.mechanical_duty(),
                Some(SealedMechanicalExecutorDuty::RunPreselectedCommand)
            );
            assert_eq!(
                prepared.command.assignment_mechanical_executor_duty,
                Some(SealedMechanicalExecutorDuty::RunPreselectedCommand)
            );
            let collected = dispatch_and_collect_child_attempt(
                &context,
                &mut outcome,
                &preflight,
                options.run_id.as_str(),
                1,
                prepared,
            )
            .context("production dispatch_and_collect_child_attempt")?;
            drop(collected);
            let captured_command = captured
                .lock()
                .expect("capture mutex")
                .clone()
                .context("injected runner must receive the production-bound command")?;
            captured_command
        };
        artifact_writer.write_bytes(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            b"{}\n",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        artifact_writer.finalize(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            false,
        )?;
        let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &options.run_id)
            .context("open finalized direct-degrade artifacts")?;
        let journal_bytes = reader.read(crate::orchestration_event::ORCHESTRATION_EVENT_PATH)?;
        let events: Vec<crate::orchestration_event::OrchestrationEvent> =
            std::str::from_utf8(&journal_bytes)
                .context("UTF-8 orchestration journal")?
                .lines()
                .map(|line| {
                    serde_json::from_str(line).context("schema-conforming orchestration event")
                })
                .collect::<Result<Vec<_>>>()?;
        let spawn = events
            .iter()
            .find(|event| {
                event.node == ASSIGNMENT_ID
                    && event.kind == OrchestrationEventKind::Spawn
                    && event.role == OrchestrationRole::Worker
            })
            .context("production dispatch must persist Worker Spawn at the assignment node")?;
        let grant = command
            .assignment_process_launch_grant
            .as_ref()
            .expect("captured command must retain the prepared U2 grant");
        assert_eq!(
            command.model.as_deref(),
            Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE)
        );
        assert_eq!(grant.model(), Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
        assert_eq!(grant.duty(), ASSIGNMENT_CHILD_PROCESS_DUTY);
        assert_eq!(
            grant.mechanical_duty(),
            Some(SealedMechanicalExecutorDuty::RunPreselectedCommand)
        );
        assert_eq!(spawn.payload["model"].as_str(), command.model.as_deref());
        assert_eq!(
            spawn.payload["mechanical_duty"].as_str(),
            Some(MechanicalTerminalDuty::RunPreselectedCommand.as_str())
        );
        assert_eq!(spawn.payload["runtime"], "codex");
        let argv = argv_strings(&command);
        let bound = argv
            .iter()
            .position(|argument| argument == "-m")
            .map(|index| argv[index + 1].as_str());
        assert_eq!(bound, Some(WEAK_MECHANICAL_EXECUTOR_FIXTURE));
        for forbidden in ["gpt-6.1-sol", "gpt-5.6-luna", "gpt-5.6-terra", "grok-4.6"] {
            assert_ne!(command.model.as_deref(), Some(forbidden));
            assert_ne!(spawn.payload["model"].as_str(), Some(forbidden));
            assert!(!argv.iter().any(|argument| argument.contains(forbidden)));
        }
        drop(overlay);
        Ok(())
    }

    #[test]
    fn prepare_assignment_execution_binds_remote_work_cancellation_for_dispatch() -> Result<()> {
        use crate::sync_store::remote_coordination::test_support::{
            open_sync_with_sim_remote, sim_peer_remote_takeover, SimTransport,
        };
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        WorktreeManager::init_repository(&repo, "main")?;
        let git_repo = crate::git_repository::open(&repo)?;
        let mut local = git2::Config::open(&git_repo.commondir().join("config"))?;
        local.set_str("user.name", "test")?;
        local.set_str("user.email", "test@example.com")?;
        let sig = Signature::now("test", "test@example.com")?;
        let tree = {
            let mut index = git_repo.index()?;
            std::fs::write(repo.join("README.md"), "base\n")?;
            index.add_path(std::path::Path::new("README.md"))?;
            index.write()?;
            git_repo.find_tree(index.write_tree()?)?
        };
        git_repo.commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])?;
        let sim = SimTransport::new(repo.clone());
        let sync_store = open_sync_with_sim_remote(&repo, sim.shared_clone())?;
        let manager = WorktreeManager::new(&repo);
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "remote-bind-agent".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        let plan = SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "remote bind".to_string(),
            task_file: None,
            max_depth: 2,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: 10,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: vec![assignment.clone()],
        };
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: RunId::new("remote-bind").expect("run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused"),
            runtime: SupervisorRuntime::Fake,
            allow_dirty_primary: false,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: None,
        };
        let mut artifact_writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "remote-bind-test",
        )?;
        let run_dir = artifact_writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&artifact_writer);
        let semantic_store = SemanticIntentStore::open(&repo)?;
        let assignment_schedule = vec![AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let field_guide = SupervisorFieldGuidePrompt::empty()?;
        let budget_ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
        let runtime_model_catalog = RuntimeModelCatalog::LocalDeterministicFake;
        let run_cancellation = ProcessCancellation::new();
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        let mut autonomy_kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut journal,
            autonomy_kpis: &mut autonomy_kpis,
            checkpoint: None,
        });
        let runner = unused_external_runner;
        let context = AssignmentExecutionContext {
            index: 0,
            concurrent_mode: false,
            plan: &plan,
            requested_plan: &plan,
            execution_target: None,
            budget_config: &SupervisorBudgetConfig::default(),
            consultant: &SupervisorConsultantPlan::default(),
            assignment_metadata: &AssignmentMetadata::new(),
            assignment: &assignment,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
            worktree_creation: SupervisorWorktreeCreation::TestOnly,
            manager: &manager,
            reused: false,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &assignment_schedule,
            field_guide: &field_guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &budget_ledger,
            budget_policy: AssignmentBudgetPolicy::default(),
            admission_commit: None,
            runtime_model_catalog: &runtime_model_catalog,
            cancellation: run_cancellation.clone(),
            external_runner: &runner,
        };
        let mut outcome = AssignmentExecutionOutcome::default();
        let preflight = match prepare_assignment_execution(&context, &mut outcome)? {
            AssignmentExecutionDisposition::Continue(preflight) => preflight,
            AssignmentExecutionDisposition::Complete => {
                bail!("preflight unexpectedly completed: {:?}", outcome.findings);
            }
        };
        assert!(!preflight
            .managed_process_cancellation()
            .cancellation()
            .is_cancelled());
        let predecessor = sync_store
            .inspect_remote_claim_owner(preflight.claim.token)?
            .owner()
            .clone();
        sim_peer_remote_takeover(&sim, predecessor, "successor", &preflight.claim.paths)?;
        sync_store
            .heartbeat(preflight.claim.token, assignment.id.as_str(), None)
            .expect_err("remote authority loss must refuse heartbeat");
        assert!(preflight
            .managed_process_cancellation()
            .cancellation()
            .is_cancelled());
        assert!(!run_cancellation.is_cancelled());
        Ok(())
    }

    #[test]
    fn nested_mars_child_launch_pins_cam_authority_socket_when_parent_env_set() -> Result<()> {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
        use crate::mutation_taxonomy::AssignmentProcessLaunchKind;

        let mut command = ExternalAgentCommand::codex(
            Path::new("/unused/codex"),
            Path::new("/tmp"),
            Path::new("/tmp/prompt.md"),
            Path::new("/tmp/events.jsonl"),
            Path::new("/tmp/report.json"),
            Duration::from_secs(30),
        );
        command.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::AssignmentChild);

        let _unset = CamAuthoritySocketTestGuard::install(None);
        let unpinned = super::pin_cam_authority_socket_for_nested_mars_launch(
            command.clone(),
            SupervisorRuntime::Codex,
        );
        assert!(unpinned.cam_authority_socket_pin().is_none());
        drop(_unset);

        let _set = CamAuthoritySocketTestGuard::install(Some(std::ffi::OsStr::new(
            "/tmp/mars-nested.sock",
        )));
        let pinned = super::pin_cam_authority_socket_for_nested_mars_launch(
            command,
            SupervisorRuntime::Codex,
        );
        assert_eq!(
            pinned.cam_authority_socket_pin(),
            Some("/tmp/mars-nested.sock")
        );
        Ok(())
    }

    #[test]
    fn adapter_runtime_child_launch_omits_cam_authority_socket_pin() -> Result<()> {
        use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
        use crate::mutation_taxonomy::AssignmentProcessLaunchKind;

        let _set = CamAuthoritySocketTestGuard::install(Some(std::ffi::OsStr::new(
            "/tmp/mars-nested.sock",
        )));
        let mut command = ExternalAgentCommand::codex(
            Path::new("/unused/grok"),
            Path::new("/tmp"),
            Path::new("/tmp/prompt.md"),
            Path::new("/tmp/events.jsonl"),
            Path::new("/tmp/report.json"),
            Duration::from_secs(30),
        );
        command.assignment_process_launch_kind = Some(AssignmentProcessLaunchKind::AssignmentChild);
        let unpinned = super::pin_cam_authority_socket_for_nested_mars_launch(
            command,
            SupervisorRuntime::Grok,
        );
        assert!(unpinned.cam_authority_socket_pin().is_none());
        Ok(())
    }
}

#[cfg(test)]
#[path = "assignment_execution/messaging_ipc_tests.rs"]
mod messaging_ipc_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "assignment_execution/nested_driver_tests.rs"]
mod nested_driver_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "assignment_execution/attached_parent_capture_tests.rs"]
mod attached_parent_capture_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "assignment_execution/bound_parent_turn_tests.rs"]
mod bound_parent_turn_tests;

#[cfg(all(test, target_os = "linux"))]
mod isolated_worker_evidence_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "assignment_execution/managed_parent_controller_tests.rs"]
mod managed_parent_controller_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "assignment_execution/managed_parent_process_tests.rs"]
mod managed_parent_process_tests;

#[cfg(all(test, target_os = "linux"))]
mod worker_dispatch_limits_tests;
