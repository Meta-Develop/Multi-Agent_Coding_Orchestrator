//! Serial, supervisor-owned execution of one authored terminal Worker. The parent
//! retains its write lease, claim, cancellation and recovery boundary throughout.
//! There is deliberately no wire request, scheduler or report-driven entry point.

use super::*;

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    // The injected runner supplies the typed notice without a provider session.
    static TEST_WEEKLY_EXHAUSTION: std::cell::Cell<Option<crate::account_admission::WeeklyAllowanceExhausted>> =
        const { std::cell::Cell::new(None) };
}

/// Evidence for the enclosing parent's gate, never an accepted/materialized change.
#[cfg_attr(test, derive(Clone))]
pub(super) struct NestedWorkerAttemptEvidence {
    report: WorkerReport,
    journals: WorkerExecutionJournalEvidenceSet,
    artifacts: ChildAttemptArtifacts,
    run: ExternalAgentRun,
    observed_changed_paths: Vec<PathBuf>,
    model_provenance: CompletedLaunchModelProvenance,
    capacity_retry: bool,
    // Exact snapshots used below for scope and report validation; never recaptured.
    candidate_before: PrimaryWorktreeSnapshot,
    candidate_after: PrimaryWorktreeSnapshot,
}

impl NestedWorkerAttemptEvidence {
    /// Private supervisor producer for the separate isolated route. Its caller
    /// seals the live request, independent lease, claim and actual settlement.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_isolated_parts(
        report: WorkerReport,
        journals: WorkerExecutionJournalEvidenceSet,
        artifacts: ChildAttemptArtifacts,
        run: ExternalAgentRun,
        observed_changed_paths: Vec<PathBuf>,
        model_provenance: CompletedLaunchModelProvenance,
        candidate_before: PrimaryWorktreeSnapshot,
        candidate_after: PrimaryWorktreeSnapshot,
    ) -> Self {
        Self {
            report,
            journals,
            artifacts,
            run,
            observed_changed_paths,
            model_provenance,
            capacity_retry: false,
            candidate_before,
            candidate_after,
        }
    }

    pub(super) fn report(&self) -> &WorkerReport {
        &self.report
    }
    pub(super) fn journals(&self) -> &WorkerExecutionJournalEvidenceSet {
        &self.journals
    }
    pub(super) fn artifacts(&self) -> &ChildAttemptArtifacts {
        &self.artifacts
    }
    pub(super) fn run(&self) -> &ExternalAgentRun {
        &self.run
    }
    pub(super) fn observed_changed_paths(&self) -> &Vec<PathBuf> {
        &self.observed_changed_paths
    }
    pub(super) fn model_provenance(&self) -> &CompletedLaunchModelProvenance {
        &self.model_provenance
    }
    pub(super) fn artifact_root(
        &self,
        parent_id: &str,
        parent_attempt: usize,
        worker_id: &str,
    ) -> PathBuf {
        nested_artifact_root(parent_id, parent_attempt, worker_id, self.capacity_retry)
    }
    pub(super) fn candidate_snapshots(
        &self,
    ) -> (&PrimaryWorktreeSnapshot, &PrimaryWorktreeSnapshot) {
        (&self.candidate_before, &self.candidate_after)
    }
}

// Deliberate corruptions for the existing negative continuation tests only.
// Production consumers receive shared references and cannot rewrite evidence.
#[cfg(test)]
pub(super) fn corrupt_continuation_evidence_for_test(
    completed: &mut [NestedWorkerAttemptEvidence],
    case: &str,
    max_bytes: usize,
) -> Result<()> {
    match case {
        "continuation-duplicate" => completed[1].report.id = "worker".into(),
        "continuation-forged-id" => completed[1].report.id = "outside".into(),
        "continuation-forged-summary" => completed[0].report.remaining_risk = "substituted".into(),
        "continuation-wrong-attempt-artifact" => {
            completed[0].artifacts.raw_report_relative =
                "nested/parent/attempt-99/worker/report.json".into()
        }
        "continuation-missing-journal" => completed[0].journals.clear(),
        "continuation-restored" => {
            completed[0].run = serde_json::from_value(serde_json::to_value(&completed[0].run)?)?
        }
        "continuation-oversize" => {
            completed[0].report.remaining_risk = "x".repeat(max_bytes);
            completed[0].run.output_last_message = Some(serde_json::to_vec(&completed[0].report)?);
        }
        _ => {}
    }
    Ok(())
}

fn terminal_subject(
    parent: &OrchestratorAssignment,
    worker_id: &str,
) -> Result<OrchestratorAssignment> {
    if parent.role != AgentRole::ChildOrchestrator || parent.phase != AssignmentPhase::Execution {
        bail!("nested execution requires an execution-phase ChildOrchestrator");
    }
    let mut workers = parent
        .worker_assignments
        .iter()
        .filter(|w| w.id == worker_id);
    let worker = workers
        .next()
        .context("nested worker is not authored under this parent")?;
    if workers.next().is_some()
        || worker.id == parent.id
        || worker.role != AgentRole::Worker
        || worker.effective_role_category() != RoleCategory::NonDelegatingTerminalWorker
    {
        bail!("nested execution requires one exact authored terminal Worker");
    }
    // This projection is for existing terminal prompt/model/journal helpers only.
    // It must never be used to acquire or identify a worktree or a path claim.
    Ok(OrchestratorAssignment {
        assignment_shape: None,
        id: worker.id.clone(),
        phase: AssignmentPhase::Execution,
        runtime: None,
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
    })
}

struct NestedArtifactLayout {
    root: PathBuf,
    incoming: PathBuf,
    capture: PathBuf,
}

fn nested_artifact_root(
    parent_id: &str,
    attempt: usize,
    worker_id: &str,
    capacity_retry: bool,
) -> PathBuf {
    let root = PathBuf::from("nested")
        .join(parent_id)
        .join(format!("attempt-{attempt}"))
        .join(worker_id);
    if capacity_retry {
        root.join("capacity-retry-1")
    } else {
        root
    }
}

impl NestedArtifactLayout {
    fn new(parent: &str, worker: &str, attempt: usize, scratch_index: usize) -> Result<Self> {
        if attempt == 0
            || normalize_agent_id(parent)? != parent
            || normalize_agent_id(worker)? != worker
        {
            bail!("nested artifact identity must be canonical and attempt nonzero");
        }
        // Persistent evidence uses distinct components. Scratch ordinals are allocated
        // beyond all top-level assignments, using the existing authenticated grammar.
        let identity = PathBuf::from(parent)
            .join(format!("attempt-{attempt}"))
            .join(worker);
        let (incoming, capture) = invocation_scratch_names(scratch_index, attempt, false, true);
        Ok(Self {
            root: PathBuf::from("nested").join(&identity),
            incoming,
            capture,
        })
    }

    fn artifacts(&self, run_dir: &Path, incoming: &Path, capture: &Path) -> ChildAttemptArtifacts {
        ChildAttemptArtifacts {
            prompt_path: run_dir.join(&self.root).join("prompt.md"),
            report_path: incoming.join("report.json"),
            log_path: capture.join("events.jsonl"),
            raw_report_relative: self.root.join("report.json"),
            raw_stdout_relative: self.root.join("stdout.jsonl"),
            command_record_relative: self.root.join("command.json"),
        }
    }
}

fn nested_scratch_index(
    plan: &SupervisorPlan,
    parent_index: usize,
    parent: &str,
    worker: &str,
) -> Result<usize> {
    let assignment = plan
        .assignments
        .get(parent_index)
        .filter(|a| a.id == parent)
        .context("nested worker parent index does not match the current plan")?;
    let ordinal = assignment
        .worker_assignments
        .iter()
        .position(|w| w.id == worker)
        .context("nested worker is not present in the current plan")?;
    plan.assignments[..parent_index]
        .iter()
        .try_fold(plan.assignments.len(), |offset, a| {
            offset
                .checked_add(a.worker_assignments.len())
                .context("nested scratch ordinal overflow")
        })?
        .checked_add(ordinal)
        .context("nested scratch ordinal overflow")
}

fn validate_report_binding(
    report: &WorkerReport,
    subject: &OrchestratorAssignment,
    claim: &PathClaim,
    semantic_token: Option<u64>,
) -> Result<()> {
    if report.id != subject.id
        || report.role != AgentRole::Worker
        || report.assigned_paths != subject.assigned_paths
        || report.semantic_symbols != subject.semantic_symbols
        || report.semantic_modules != subject.semantic_modules
        || report.claim_token != Some(claim.token.get())
        || report.semantic_intent_token != semantic_token
        || report.no_further_delegation != Some(true)
        || report.assignment_kind != AssignmentKind::Ordinary
        || report.target_path.is_some()
        || normalize_paths(report.files_changed.clone())? != report.files_changed
        || report.files_changed.iter().any(|path| {
            !subject
                .assigned_paths
                .iter()
                .any(|scope| path_is_covered_by_claim(path, scope))
        })
    {
        bail!("nested worker report does not match the admitted terminal subject and parent resources");
    }
    Ok(())
}

/// One execution per worker per enclosing attempt. The exclusive permit borrow
/// serializes nested execution while frozen evidence shares the preflight lease.
/// A distinct outcome cannot bypass that one-shot permit. Its caller must
/// already own the enclosing assignment's started checkpoint; nested attempts do
/// not create a second top-level dispatch or an independently resumable assignment.
pub(super) fn execute_nested_worker_attempt(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    permit: &mut NestedTurnExecutionPermit<'_, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    parent_attempt: usize,
    worker_id: &str,
) -> Result<NestedWorkerAttemptEvidence> {
    let mut capacity_retry_used = false;
    let mut policy = context.budget_policy.clone();
    loop {
        if let Some(evidence) = execute_nested_worker_dispatch(
            context,
            preflight,
            permit,
            outcome,
            parent_attempt,
            worker_id,
            &mut capacity_retry_used,
            &policy,
        )? {
            return Ok(evidence);
        }
        vibe_worker::reselect_capacity_worker(
            context,
            outcome,
            &mut policy,
            worker_id,
            parent_attempt.saturating_add(1),
        )?;
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_nested_worker_dispatch(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    permit: &mut NestedTurnExecutionPermit<'_, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    parent_attempt: usize,
    worker_id: &str,
    capacity_retry_used: &mut bool,
    policy: &AssignmentBudgetPolicy,
) -> Result<Option<NestedWorkerAttemptEvidence>> {
    permit.revalidate(preflight, parent_attempt)?;
    if context.execution_runtime != SupervisorExecutionRuntime::Verified
        || context.execution_target.is_some()
        || context.evidence_only_reaudit.is_some()
    {
        bail!("nested execution requires verified managed parent execution");
    }
    let mut subject = terminal_subject(&preflight.assignment, worker_id)?;
    let worker = preflight
        .assignment
        .worker_assignments
        .iter()
        .find(|w| w.id == worker_id)
        .unwrap();
    let metadata =
        worker_assignment_metadata(context.assignment_metadata, &preflight.assignment, worker);
    if metadata.kind != AssignmentKind::Ordinary || metadata.target_path.is_some() {
        bail!("nested executor does not yet support decomposition workers");
    }
    let runtime = nested_worker_launch_runtime(
        assignment_launch_runtime(&preflight.assignment, context.options, policy),
        policy,
    );
    // A Vibe Worker launches through the same contained terminal Worker runner as a
    // direct unit; bind_selected_runtime_launch applies the Vibe admission (#1051).
    if runtime == SupervisorRuntime::Fake {
        bail!("nested executor requires a real managed launch path");
    }
    subject.runtime = Some(runtime);
    let scratch_index = nested_scratch_index(
        context.plan,
        context.index,
        &preflight.assignment.id,
        worker_id,
    )?;
    let mut layout = NestedArtifactLayout::new(
        &preflight.assignment.id,
        worker_id,
        parent_attempt,
        scratch_index,
    )?;
    if *capacity_retry_used {
        // The turn/permit identity stays fixed; only the retained attempt
        // evidence is distinct. The prior dispatch already removed its scratch.
        layout.root =
            nested_artifact_root(&preflight.assignment.id, parent_attempt, worker_id, true);
    }
    let (incoming_path, capture_path) =
        with_supervisor_artifacts(context.artifacts, |writer, _| {
            Ok((
                writer.supervisor_invocation_scratch_path(&layout.incoming)?,
                writer.supervisor_invocation_scratch_path(&layout.capture)?,
            ))
        })?;
    let artifacts = layout.artifacts(context.run_dir, &incoming_path, &capture_path);
    let budget_plan = policy.apply(context.plan);
    let catalog = runtime_model_catalog_for_launch(
        context.runtime_model_catalog,
        context.options.runtime,
        runtime,
    )?;
    let prompt_plan =
        runtime_resolved_prompt_plan(&budget_plan, &subject, runtime, runtime, &catalog)?;
    let schema = context.dirs.schemas.join("worker-report.schema.json");
    let child_schema = context
        .dirs
        .schemas
        .join("orchestrator-review-report.schema.json");
    let auditor_schema = context.dirs.schemas.join("auditor-report.schema.json");
    let requirements = canonical_environment_requirements(&subject)?;
    let mut projected_metadata = AssignmentMetadata::new();
    if let Some(duty) = metadata.mechanical_duty {
        projected_metadata.insert_direct_mechanical_duty(subject.id.clone(), duty);
    }
    let rendered = render_child_orchestrator_prompt_with_incoming_root_and_field_guide(
        ChildOrchestratorPromptContext {
            plan: &prompt_plan,
            execution_target: None,
            assignment: &subject,
            run_dir: context.run_dir,
            worktree: &preflight.worktree,
            report_path: &artifacts.report_path,
            schema_path: &child_schema,
            worker_schema_path: &schema,
            auditor_schema_path: &auditor_schema,
            consultant: context.consultant,
            claim_context: ChildPromptClaimContext {
                claim: &preflight.claim,
                semantic_intent_token: preflight.semantic_token,
            },
        },
        &incoming_path,
        &projected_metadata,
        context.field_guide,
        runtime,
        runtime,
    )?;
    let command = ExternalAgentCommand::codex(
        &context.options.codex_bin,
        &preflight.worktree.path,
        &artifacts.prompt_path,
        &artifacts.log_path,
        &artifacts.report_path,
        Duration::from_secs(budget_plan.child_timeout_seconds),
    );
    let bound = bind_selected_runtime_launch(
        command,
        &subject,
        &budget_plan,
        context.options,
        runtime,
        &catalog,
        context.assignment_metadata.effort_was_requested(
            context.requested_plan,
            subject.role,
            &preflight.assignment.id,
        ),
        metadata.mechanical_duty,
        &ChildAttemptPurpose::Ordinary,
    )?;
    let mut command = bind_runtime_output_schema(bound.command, runtime, &schema)?;
    command = bind_runtime_read_only_schema_files(command, runtime, &[&schema]);
    command = bind_codex_assignment_native_delegation(command, runtime, subject.role, false);
    command = command
        .with_agent_lifecycle(
            context.repo,
            "worker",
            context.options.run_id.as_str(),
            worker_id,
        )
        .with_agent_parent(&preflight.assignment.id);
    command = bind_supervisor_machine_global_staging_cleanup(command, context.options)?;
    command = apply_canonical_environment_requirements(command, &requirements);
    command = configure_assignment_phase_command(
        command,
        AssignmentPhase::Execution,
        &subject.assigned_paths,
    )?;
    command = bind_selected_native_execution_workspace(
        command,
        &subject,
        runtime,
        &preflight.worktree.path,
        true,
    )?;
    let mut grant = admit_assignment_child_process_intent(
        context.options.run_id.as_str(),
        worker_id,
        parent_attempt,
        Path::new("codex"),
        command.model.as_deref(),
        ASSIGNMENT_CHILD_PROCESS_DUTY,
    )?;
    if let Some(duty) = metadata.mechanical_duty {
        if command
            .model
            .as_deref()
            .is_some_and(recorded_model_is_weak_mechanical)
        {
            grant = grant.seal_mechanical_executor(
                SealedMechanicalExecutorRole::Worker,
                SealedMechanicalExecutorPhase::MechanicalTerminal,
                sealed_mechanical_executor_duty(duty),
            )?;
        }
    }
    command =
        command.with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant);
    // No messaging capability or child JSON participates in this launch authority.
    let authority = AssignmentAttemptAuthority::from_preflight(context, preflight, parent_attempt)?;
    authority.admit(worker_id, &command, runtime)?;
    preflight.mandatory_worktree_controls.revalidate()?;
    let primary_before = primary_worktree_snapshot(context.repo, context.execution_runtime)?;
    if let Some(error) = primary_before.inspection_problem() {
        bail!("nested launch requires a complete primary integrity snapshot: {error}");
    }
    let review = pre_action_review_context(context.options, &subject, &preflight.worktree.path)?;
    let (incoming, capture) = with_supervisor_artifacts(context.artifacts, |writer, _| {
        if writer.run_dir() != context.run_dir {
            bail!("nested artifact run directory mismatch");
        }
        let marker = layout.root.join("reserved.json");
        match fs::symlink_metadata(writer.run_dir().join(&marker)) {
            Ok(_) => bail!("nested worker attempt has already been reserved"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        write_artifact_json(
            writer,
            &marker,
            &json!({"parent": preflight.assignment.id, "worker": worker_id, "attempt": parent_attempt}),
            MAX_SUPERVISOR_REPORT_BYTES,
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        write_private_prompt(writer, &layout.root.join("prompt.md"), &rendered.prompt)?;
        create_named_invocation_scratches(writer, &layout.incoming, &layout.capture)
    })?;
    let mut invoked = false;
    let mut spawned = false;
    let mut safety_verified = false;
    let mut quiescence_verified = false;
    let mut result = (|| -> Result<Option<NestedWorkerAttemptEvidence>> {
        if incoming.path() != incoming_path || capture.path() != capture_path {
            bail!("nested invocation scratch paths changed during reservation");
        }
        let incoming_root = SecureOutputRoot::open_private(incoming.path())?;
        let capture_root = SecureOutputRoot::open_private(capture.path())?;
        command = bind_worker_journal_artifacts(
            command.clone(),
            &subject,
            incoming.path(),
            precreate_worker_execution_journals(&subject, &incoming)?,
        )?;
        let cancellation = preflight.managed_process_cancellation.cancellation();
        if let Some(validation) = &context.assignment_metadata.parent_validation {
            command.timeout = command
                .timeout
                .min(validation.admit(&preflight.assignment.id, cancellation)?);
        }
        let placed_runtime = context
            .assignment_metadata
            .placed_ssh_runtime(&preflight.assignment.id, Some(worker_id));
        let mut reservation = match reserve_dispatch_budget_cancellable(
            &budget_plan,
            context.budget_config,
            context.budget_ledger,
            (AgentRole::Worker, runtime),
            &command,
            &context
                .assignment_metadata
                .executor(&preflight.assignment.id, Some(worker_id)),
            &ProcessCancellation::default(),
        )? {
            DispatchBudgetAdmission::Admitted(reservation) => reservation,
            DispatchBudgetAdmission::Refused(refusal) => {
                if matches!(refusal, BudgetAdmissionRefusal::MissingCostEstimate) {
                    bail!(
                        "nested worker budget refused: {}",
                        operator_pricing::missing_cost_estimate_guidance(
                            runtime,
                            &command,
                            context.budget_ledger,
                        )
                    );
                }
                bail!("nested worker budget refused: {refusal:?}")
            }
        };
        // Whole-command admission must capture the final immutable live grant.
        bind_final_dispatch_live_budget(&mut command, &reservation)?;
        if runtime == SupervisorRuntime::Grok {
            command = authority.seal_nested_grok_worktree_confinement(
                preflight,
                permit,
                worker_id,
                command.clone(),
            )?;
        }
        let admission = authority.admit(worker_id, &command, runtime)?;
        record_shared_orchestration_event(
            context.artifacts,
            worker_id,
            Some(&preflight.assignment.id),
            OrchestrationRole::Worker,
            OrchestrationEventKind::Spawn,
            record_supervision_spawn_payload_with_category(
                worker_id,
                &preflight.assignment.id,
                OrchestrationRole::Worker,
                AgentRole::Worker,
                subject.category_override(),
                write_boundary_refs(&subject.assigned_paths),
                &assignment_scope_ref(worker_id),
                json!({"attempt": parent_attempt, "runtime": runtime, "model": command.model, "resource_owner": preflight.assignment.id}),
            )?,
        )?;
        spawned = true;
        preflight.mandatory_worktree_controls.revalidate()?;
        if let Some(expected) = context.worktree_creation.expected_source_head() {
            if current_head_oid(&preflight.worktree.path)? != expected {
                bail!("nested parent worktree no longer has the admitted source HEAD");
            }
        }
        let worker_before =
            primary_worktree_snapshot(&preflight.worktree.path, context.execution_runtime)?;
        if let Some(error) = worker_before.inspection_problem() {
            bail!("nested launch requires a complete worker worktree snapshot: {error}");
        }
        admission.revalidate(&authority, worker_id, &command)?;
        permit.revalidate(preflight, parent_attempt)?;
        super::runtime_executables::validate_launch(&command)?;
        record_live_budget_admission(context.artifacts, &reservation, &command)?;
        reservation.mark_invoked_for_executor(
            runtime,
            context.assignment_metadata,
            &preflight.assignment.id,
            Some(worker_id),
        )?;
        invoked = true;
        let mut review_journal = SupervisorPreActionJournalSink {
            artifacts: context.artifacts,
            node: worker_id,
            parent: Some(&preflight.assignment.id),
        };
        let run = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            reservation.with_ssh_launch_admission(placed_runtime, |admit_launch| {
                assignment_executor::dispatch_assignment_external(
                    context.assignment_metadata,
                    context.repo,
                    &context.options.run_id,
                    &preflight.assignment.id,
                    Some(worker_id),
                    parent_attempt,
                    &subject.assigned_paths,
                    &command,
                    cancellation,
                    requires_hosted_pre_action_review(&command).then_some(
                        ExternalPreActionReviewRuntime {
                            context: &review,
                            journal: &mut review_journal,
                        },
                    ),
                    context.external_runner,
                    admit_launch,
                )
            })
        })) {
            Ok(Err(error)) if remote_execution::terminal_cleanup_confirmed(&error) => {
                quiescence_verified = true;
                outcome.usage_incomplete = true;
                let settlement = reservation.settle_invoked_without_usage();
                let persistence =
                    persist_live_budget_binding(context.artifacts, &reservation, true);
                drop(incoming_root);
                drop(capture_root);
                let cleanup = with_supervisor_artifacts(context.artifacts, |writer, _| {
                    discard_invocation_scratches(writer, &incoming, &capture)
                });
                if let Err(failure) = settlement.and(persistence).and(cleanup) {
                    return Err(error.context(format!("nested SSH completion: {failure:#}")));
                }
                let primary_unchanged = primary_worktree_snapshot(
                    context.repo,
                    context.execution_runtime,
                )
                .is_ok_and(|primary_after| {
                    primary_after.inspection_problem().is_none()
                        && primary_integrity_changes(&primary_before, &primary_after).is_empty()
                });
                safety_verified = primary_unchanged
                    && admission
                        .revalidate(&authority, worker_id, &command)
                        .is_ok()
                    && primary_worktree_snapshot(
                        &preflight.worktree.path,
                        context.execution_runtime,
                    )
                    .is_ok_and(|worker_after| {
                        worker_after.inspection_problem().is_none()
                            && primary_integrity_changes_outside_scope(
                                &primary_integrity_changes(&worker_before, &worker_after),
                                &subject.assigned_paths,
                            )
                            .is_empty()
                    });
                return Err(error);
            }
            Ok(Err(error)) if !remote_execution::launch_may_have_started(&error) => {
                invoked = false;
                reservation.state = DispatchBudgetReservationState::Reserved(runtime);
                reservation.settle_not_started()?;
                return Err(error);
            }
            Ok(run) => run?,
            Err(_) => bail!(
                "nested worker runner panicked; scratches retained because quiescence is unknown"
            ),
        };
        // No early return after invocation until accounting and evidence cleanup have
        // both been attempted. Unknown quiescence retains both private scratch roots.
        let observation = run.observed_weekly_allowance_exhaustion();
        #[cfg(all(test, target_os = "linux"))]
        let observation = observation.or(TEST_WEEKLY_EXHAUSTION.with(std::cell::Cell::take));
        outcome
            .findings
            .extend(account_quota::observe_weekly_exhaustion(
                context.budget_ledger,
                subject.role,
                runtime,
                observation,
            ));
        quiescence_verified = run.scratch_quiescence_verified();
        let settlement = reservation.settle_bound_runtime(&run, &command);
        let budget_binding_persistence =
            persist_live_budget_binding(context.artifacts, &reservation, true);
        let report = read_worker_report(run.output_last_message(), &artifacts.raw_report_relative)
            .and_then(|parsed| {
                validate_report_binding(
                    &parsed.report,
                    &subject,
                    &preflight.claim,
                    preflight.semantic_token,
                )?;
                Ok(parsed.report)
            });
        drop(incoming_root);
        drop(capture_root);
        let journals = with_supervisor_artifacts(context.artifacts, |writer, _| {
            import_worker_execution_journals_at(
                writer,
                &subject,
                &incoming,
                &run,
                Some(&layout.root.join("journals")),
            )
        });
        let cleanup = with_supervisor_artifacts(context.artifacts, |writer, _| {
            import_external_attempt_evidence(
                writer,
                ExternalAttemptEvidenceContext {
                    incoming_scratch: &incoming,
                    capture_scratch: &capture,
                    artifacts: &artifacts,
                    external_run: &run,
                    external_command: &command,
                    raw_report_validated: report.is_ok(),
                    runtime,
                },
            )
        });
        outcome
            .command_records
            .push(command_record_from_external_for_runtime(
                &run, &command, runtime,
            ));
        let settlement = settlement?;
        if let Some(sample) = settlement.role_sample(AgentRole::Worker, None) {
            outcome.usage_samples.push(sample);
        } else if settlement.is_degraded() {
            outcome.usage_incomplete = true;
        }
        cleanup?;
        budget_binding_persistence?;
        let primary_after = primary_worktree_snapshot(context.repo, context.execution_runtime)?;
        if primary_after.inspection_problem().is_some()
            || !primary_integrity_changes(&primary_before, &primary_after).is_empty()
            || !external_containment_verified(&run, runtime)
        {
            bail!("nested worker failed containment or primary integrity verification");
        }
        admission.revalidate(&authority, worker_id, &command)?;
        let worker_after =
            primary_worktree_snapshot(&preflight.worktree.path, context.execution_runtime)?;
        let worker_changes = primary_integrity_changes(&worker_before, &worker_after);
        if worker_after.inspection_problem().is_some()
            || !primary_integrity_changes_outside_scope(&worker_changes, &subject.assigned_paths)
                .is_empty()
        {
            bail!("nested worker changed paths outside its authored scope");
        }
        safety_verified = true;
        let journals = journals?;
        // A rejected request can follow edits from earlier tool turns. Retrying
        // only an unchanged candidate prevents losing those turns' journal and
        // per-attempt change evidence when the final report is validated.
        if worker_before == worker_after
            && vibe_worker::retry_capacity_failure(
                context,
                outcome,
                worker_id,
                &preflight.assignment.id,
                parent_attempt,
                &run,
                &command,
                true,
                capacity_retry_used,
            )?
        {
            return Ok(None);
        }
        if !external_process_completed(&run, runtime) {
            bail!("nested worker process did not complete successfully");
        }
        let report = report?;
        if report.files_changed != worker_changes.paths {
            bail!("nested worker report differs from observed per-attempt changes");
        }
        require_complete_nested_worker_journals(&journals)?;
        vibe_worker::resolve_capacity_retry_for_worker_report(outcome, &run, &command, &report);
        Ok(Some(NestedWorkerAttemptEvidence {
            report,
            journals,
            artifacts,
            run,
            candidate_before: worker_before,
            candidate_after: worker_after,
            observed_changed_paths: worker_changes.paths,
            model_provenance: bound.model_provenance,
            capacity_retry: *capacity_retry_used,
        }))
    })();
    if !invoked && result.as_ref().is_err_and(refused_by_weekly_allowance) {
        outcome.findings.extend(weekly_launch_refusal(
            context.budget_ledger,
            subject.role,
            runtime,
        ));
    }
    if result.is_err() {
        if invoked {
            // The parent must not continue accepting changes after uncertain execution.
            // Cancellation is shared with its already-registered managed process tree.
            context.cancellation.cancel();
            outcome.assignment_failed = true;
            outcome.external_containment_failed |= !safety_verified;
            outcome.nested_quiescence_unknown |= !quiescence_verified;
            outcome.usage_incomplete |= !quiescence_verified;
        } else if let Err(cleanup_error) =
            with_supervisor_artifacts(context.artifacts, |writer, _| {
                discard_invocation_scratches(writer, &incoming, &capture)
            })
        {
            result = match result {
                Ok(_) => Err(cleanup_error).context("nested invocation scratch cleanup failed"),
                Err(attempt_error) => Err(attempt_error.context(format!(
                    "nested invocation scratch cleanup also failed: {cleanup_error:#}"
                ))),
            };
        }
    }
    // Finalize every recorded Spawn, including failures before the runner call
    // and errors during cleanup. Uncertain process quiescence still retains scratch.
    if spawned {
        let terminal = record_shared_orchestration_event(
            context.artifacts,
            worker_id,
            Some(&preflight.assignment.id),
            OrchestrationRole::Worker,
            OrchestrationEventKind::Status,
            lifecycle_event_payload(
                if matches!(&result, Ok(Some(_))) {
                    "completed"
                } else {
                    "failed"
                },
                Some(parent_attempt),
                None,
            ),
        );
        if let Err(error) = terminal {
            result = match result {
                Ok(_) => Err(error).context("failed to record nested terminal status"),
                Err(attempt_error) => Err(attempt_error.context(format!(
                    "recording nested terminal status also failed: {error:#}"
                ))),
            };
        }
    }
    result
}

fn require_complete_nested_worker_journals(
    journals: &WorkerExecutionJournalEvidenceSet,
) -> Result<()> {
    let failures = journals
        .iter()
        .filter_map(|(worker_id, journal)| {
            let cause = match &journal.status {
                WorkerExecutionJournalStatus::Loaded(_) => return None,
                WorkerExecutionJournalStatus::Missing => "missing trusted runner capture",
                WorkerExecutionJournalStatus::Invalid(cause) => cause.as_str(),
            };
            Some(format!(
                "{worker_id} ({}): {cause}",
                journal.evidence_relative_path.display()
            ))
        })
        .collect::<Vec<_>>();
    if !failures.is_empty() {
        bail!(
            "nested worker journal evidence is incomplete: {}",
            failures.join("; ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn nested_worker_journal_refusal_retains_invalid_and_missing_capture_causes() {
        let mut journals = WorkerExecutionJournalEvidenceSet::new();
        for (worker, status) in [
            ("invalid", WorkerExecutionJournalStatus::Invalid(
                "failed to parse worker execution journal line 2: expected `,` at line 1 column 85".to_string(),
            )),
            ("missing", WorkerExecutionJournalStatus::Missing),
        ] {
            journals.insert(worker.to_string(), WorkerExecutionJournalEvidence {
                incoming_relative_path: PathBuf::from(format!("worker-journals/{worker}.jsonl")),
                evidence_relative_path: PathBuf::from(format!("logs/workers/{worker}.jsonl")),
                command_binding: None,
                status,
            });
        }
        let error = require_complete_nested_worker_journals(&journals)
            .unwrap_err()
            .to_string();
        assert!(error.contains("invalid (logs/workers/invalid.jsonl): failed to parse"));
        assert!(error.contains("line 1 column 85"));
        assert!(
            error.contains("missing (logs/workers/missing.jsonl): missing trusted runner capture")
        );
        for journal in journals.values_mut() {
            journal.status = WorkerExecutionJournalStatus::Loaded(Vec::new());
        }
        assert!(require_complete_nested_worker_journals(&journals).is_ok());
    }

    fn parent() -> OrchestratorAssignment {
        serde_json::from_value(json!({
            "id":"parent", "phase":"execution", "role":"child_orchestrator",
            "assigned_paths":["src"], "task":"parent task",
            "semantic_symbols":["crate::selected"], "semantic_modules":["crate"],
            "worker_assignments":[
                {"id":"worker", "role":"worker", "assigned_paths":["src/lib.rs"],
                 "semantic_symbols":["crate::selected"], "semantic_modules":["crate"],
                 "task":"worker task", "report_path":"untrusted-location.json"},
                {"id":"sibling", "role":"worker", "assigned_paths":["src/other.rs"]}
            ]
        }))
        .unwrap()
    }

    fn plan(parent: OrchestratorAssignment) -> SupervisorPlan {
        serde_json::from_value(json!({
            "version": SUPERVISOR_SCHEMA_VERSION, "task":"nested executor fixture",
            "max_depth":2, "max_child_assignments":1, "max_child_retries":0,
            "max_gate_corrections":0, "child_timeout_seconds":10,
            "semantic_coordination":"off", "assignments":[parent]
        }))
        .unwrap()
    }

    #[test]
    fn nested_executor_projects_only_the_authored_terminal_subject() -> Result<()> {
        let parent = parent();
        let subject = terminal_subject(&parent, "worker")?;
        assert_eq!(subject.role, AgentRole::Worker);
        assert_eq!(subject.task.as_deref(), Some("worker task"));
        assert_eq!(subject.assigned_paths, vec![PathBuf::from("src/lib.rs")]);
        assert!(subject.worker_assignments.is_empty());
        assert_eq!(
            subject.semantic_symbols,
            parent.worker_assignments[0].semantic_symbols
        );
        assert!(terminal_subject(&parent, "missing").is_err());
        for mutation in [
            "duplicate",
            "role",
            "category",
            "parent",
            "phase",
            "same-id",
        ] {
            let mut changed = parent.clone();
            match mutation {
                "duplicate" => changed
                    .worker_assignments
                    .push(changed.worker_assignments[0].clone()),
                "role" => changed.worker_assignments[0].role = AgentRole::ChildOrchestrator,
                "category" => {
                    changed.worker_assignments[0].role_category =
                        Some(AgentRole::ChildOrchestrator.authority_category())
                }
                "parent" => changed.role = AgentRole::Worker,
                "phase" => changed.phase = AssignmentPhase::Planning,
                "same-id" => changed.id = "worker".into(),
                _ => unreachable!(),
            }
            assert!(
                terminal_subject(&changed, "worker").is_err(),
                "accepted {mutation}"
            );
        }
        Ok(())
    }

    #[test]
    fn nested_executor_artifacts_are_disjoint_and_do_not_use_authored_report_paths() -> Result<()> {
        let plan = plan(parent());
        let first = nested_scratch_index(&plan, 0, "parent", "worker")?;
        let sibling = nested_scratch_index(&plan, 0, "parent", "sibling")?;
        assert!(first >= plan.assignments.len());
        assert_ne!(first, sibling);
        let layout = NestedArtifactLayout::new("parent", "worker", 1, first)?;
        let next = NestedArtifactLayout::new("parent", "worker", 2, first)?;
        let other = NestedArtifactLayout::new("parent", "sibling", 1, sibling)?;
        assert_ne!(layout.incoming, next.incoming);
        assert_ne!(layout.incoming, other.incoming);
        assert_ne!(layout.root, next.root);
        assert_ne!(layout.root, other.root);
        let artifacts = layout.artifacts(
            Path::new("retained-run"),
            Path::new("private-runtime/incoming"),
            Path::new("private-runtime/capture"),
        );
        assert_eq!(
            artifacts.report_path,
            Path::new("private-runtime/incoming/report.json")
        );
        assert_eq!(
            artifacts.log_path,
            Path::new("private-runtime/capture/events.jsonl")
        );
        assert!(artifacts.prompt_path.starts_with("retained-run"));
        assert_eq!(
            artifacts.raw_report_relative,
            Path::new("nested/parent/attempt-1/worker/report.json")
        );
        for id in ["../parent", "parent/worker", " parent", "..", ""] {
            assert!(NestedArtifactLayout::new(id, "worker", 1, first).is_err());
            assert!(NestedArtifactLayout::new("parent", id, 1, first).is_err());
        }
        assert!(NestedArtifactLayout::new("parent", "worker", 0, first).is_err());
        assert!(nested_scratch_index(&plan, 0, "substitute", "worker").is_err());
        assert!(nested_scratch_index(&plan, 1, "parent", "worker").is_err());
        assert!(nested_scratch_index(&plan, 0, "parent", "missing").is_err());
        Ok(())
    }

    #[test]
    fn nested_executor_report_binding_rejects_substitution_and_widening() -> Result<()> {
        let subject = terminal_subject(&parent(), "worker")?;
        let claim: PathClaim =
            serde_json::from_value(json!({"token":1,"agent_id":"parent","paths":["src"]}))?;
        let report: WorkerReport = serde_json::from_value(json!({
            "id":"worker", "role":"worker", "assigned_paths":["src/lib.rs"],
            "semantic_symbols":["crate::selected"], "semantic_modules":["crate"],
            "claim_token":1,"semantic_intent_token":3,"no_further_delegation":true,
            "accepted":true,"rejected":false,"status":"succeeded",
            "remaining_risk":"fixture", "next_safe_action":"parent review"
        }))?;
        validate_report_binding(&report, &subject, &claim, Some(3))?;
        for field in [
            "id",
            "role",
            "paths",
            "symbol",
            "claim",
            "semantic",
            "delegation",
            "changed",
            "escape",
            "kind",
        ] {
            let mut report = report.clone();
            match field {
                "id" => report.id = "sibling".into(),
                "role" => report.role = AgentRole::ChildOrchestrator,
                "paths" => report.assigned_paths = vec!["src".into()],
                "symbol" => report.semantic_symbols.clear(),
                "claim" => report.claim_token = Some(2),
                "semantic" => report.semantic_intent_token = None,
                "delegation" => report.no_further_delegation = Some(false),
                "changed" => report.files_changed = vec!["src/other.rs".into()],
                "escape" => report.files_changed = vec!["src/../lib.rs".into()],
                "kind" => report.assignment_kind = AssignmentKind::MegafileDecomposition,
                _ => unreachable!(),
            }
            assert!(
                validate_report_binding(&report, &subject, &claim, Some(3)).is_err(),
                "accepted {field}"
            );
        }
        Ok(())
    }

    // Real authenticated parent resources, deterministic injected runner. These
    // exercise lifecycle plumbing, not provider availability or Linux confinement.
    fn execution_fixture(case: &str) -> Result<()> {
        let ssh_cleaned = matches!(case, "ssh-cleaned" | "ssh-cleanup-failure");
        let fail_scratch_cleanup = case == "ssh-cleanup-failure";
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        WorktreeManager::init_repository(&repo, "main")?;
        fs::create_dir(repo.join("src"))?;
        fs::write(repo.join("src/lib.rs"), "pub fn selected() {}\n")?;
        let git = crate::git_repository::open(&repo)?;
        let mut index = git.index()?;
        index.add_path(Path::new("src/lib.rs"))?;
        index.write()?;
        let tree = git.find_tree(index.write_tree()?)?;
        let signature = git2::Signature::now("test", "test@example.com")?;
        git.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])?;
        let parent = parent();
        let mut plan = plan(parent.clone());
        let mut worker_selection = configured_role_model_selection(&plan, AgentRole::Worker);
        worker_selection.model = Some(FRONTIER_PROFILE_MODEL.to_string());
        // Successful budget cases require an explicit launch-bound effort;
        // an implicit CLI default cannot supply requested identity.
        worker_selection.reasoning_effort = Some("high".to_string());
        plan.role_models.insert(AgentRole::Worker, worker_selection);
        if case.starts_with("live-") {
            plan.child_timeout_seconds = 300;
        }
        let subject = terminal_subject(&parent, "worker")?;
        let run_id = RunId::new(format!("nested-executor-test-{case}"))?;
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
        let foreign_preflight = if case == "foreign-permit" {
            let mut assignment = parent.clone();
            assignment.id = "foreign-parent".into();
            assignment.assigned_paths = vec!["foreign".into()];
            assignment.worker_assignments.clear();
            let worktree = manager.create(crate::worktree::WorktreeCreateOptions {
                agent_id: assignment.id.clone(),
                branch: None,
                base: None,
                worktree_root: Some(temp.path().join("worktrees")),
            })?;
            let claim = sync_store.claim_paths_for_run(
                &run_id,
                &assignment.id,
                &assignment.assigned_paths,
            )?;
            Some(AssignmentExecutionPreflight {
                nested_turn_attempt: std::sync::atomic::AtomicUsize::new(0),
                journal_parent_id: run_id.as_str(),
                environment_requirements: Vec::new(),
                semantic_token: None,
                child_base_head: current_head_oid(&worktree.path)?,
                mandatory_worktree_controls: provision_mandatory_worktree_controls(&worktree.path)?,
                worktree_write_lease: Some(manager.acquire_write_execution_lease(&assignment.id)?),
                worktree,
                primary_scope_baseline: None,
                managed_process_cancellation: sync_store
                    .managed_process_cancellation_for_claim(claim.token, &cancellation)?,
                claim,
                assignment,
                _semantic_block_turn: None,
            })
        } else {
            None
        };
        let options = SupervisorRunOptions {
            repo: repo.clone(),
            plan_file: temp.path().join("plan.json"),
            run_id: run_id.clone(),
            parent_node: None,
            codex_bin: if case == "packaged-preflight" {
                "codex"
            } else {
                "never-invoke-provider"
            }
            .into(),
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
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "nested-executor-test",
        )?;
        let run_dir = writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&writer);
        write_worker_schema(&mut writer, Path::new("schemas/worker-report.schema.json"))?;
        write_codex_worker_schema(
            &mut writer,
            Path::new("schemas/worker-report.codex-output.schema.json"),
        )?;
        let initial_budget = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
        let base = current_head_oid(&repo)?;
        let mut checkpoint = SupervisorCheckpointWriter::create(
            &repo,
            SupervisorCheckpointPreparation::new(
                &run_id,
                &base,
                "a".repeat(64),
                1,
                &plan,
                writer.resume_binding()?,
                initial_budget.clone(),
            ),
        )?;
        checkpoint.assignment_started(&parent, 0, None, initial_budget)?;
        let mut journal = initialize_orchestration_event_journal(&repo, &run_id, None);
        let mut kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut writer,
            journal: &mut journal,
            autonomy_kpis: &mut kpis,
            checkpoint: Some(&mut checkpoint),
        });
        let budget_config = SupervisorBudgetConfig {
            worker_live_token_limits: if case == "packaged-preflight" {
                BTreeMap::from([("worker".into(), 240_000)])
            } else {
                BTreeMap::new()
            },
            role_token_reservations: BTreeMap::from([(AgentRole::Worker, 2)]),
            ..Default::default()
        };
        let limits = if case == "packaged-preflight" {
            RunBudgetLimits {
                hard_tokens: Some(650_000),
                ..Default::default()
            }
        } else if case == "budget" {
            RunBudgetLimits {
                hard_tokens: Some(1),
                ..Default::default()
            }
        } else if case == "missing-cost" {
            RunBudgetLimits {
                hard_cost_usd: Some(1.0),
                ..Default::default()
            }
        } else if matches!(
            case,
            "live-budget"
                | "live-report"
                | "live-partial"
                | "live-mismatch"
                | "live-checkpoint-failure"
        ) || ssh_cleaned
        {
            RunBudgetLimits {
                hard_tokens: Some(220_000),
                ..Default::default()
            }
        } else {
            RunBudgetLimits::default()
        };
        #[cfg(target_os = "linux")]
        let _weekly_routes = if case == "weekly-local-only" {
            // Mirror supervise run with --shared-account-trust omitted.
            Some((
                tempfile::tempdir()?,
                account_quota::bind_shared_account_routes(Vec::new())?,
            ))
        } else if case.starts_with("weekly-") {
            let (directory, store, alias) = account_quota::tests::fixture(100);
            let codex = account_quota::SharedAccountRoute {
                runtime: "codex".into(),
                admission: alias.admission.clone(),
            };
            let other = account_quota::SharedAccountRoute {
                runtime: "grok".into(),
                admission: crate::account_admission::CoordinatorAccountAdmission::new(
                    crate::peer_quota::authority::PeerQuotaClient::CoordinatorLocal(store),
                    2,
                    11,
                    10,
                )?,
            };
            let guard = account_quota::bind_shared_account_routes(vec![codex, alias, other])?;
            Some((directory, guard))
        } else {
            None
        };
        let ledger = RunBudgetLedger::new(limits)?;
        #[cfg(target_os = "linux")]
        let weekly_observation = if case.starts_with("weekly-") {
            let now = crate::budget_ledger::unix_now()?;
            Some(crate::account_admission::WeeklyAllowanceExhausted {
                observed_at_secs: if case == "weekly-stale" {
                    now - account_quota::WEEKLY_NOTICE_MAX_AGE_SECS - 1
                } else {
                    now
                },
                reset_at_secs: Some(now + 3_600),
            })
        } else {
            None
        };
        let mut metadata = AssignmentMetadata::new();
        if case == "ssh-untrusted" || ssh_cleaned {
            let selection: ExecutorSelection =
                serde_json::from_value(json!({"kind":"ssh", "target":{
                    "host_id":"test-peer", "endpoint":"test.invalid", "user":"runner", "port":2222,
                    "helper":"/opt/mars/helper", "root":"/srv/mars/workspaces"
                }}))?;
            #[cfg(target_os = "linux")]
            if ssh_cleaned {
                metadata
                    .ssh_hosts
                    .push(remote_execution::cleaned_failure_host(
                        selection.clone(),
                        fail_scratch_cleanup,
                    ));
            }
            metadata
                .executors
                .insert((parent.id.clone(), Some(subject.id.clone())), selection);
        }
        if case.starts_with("live-") {
            let validation_writer = Arc::new(Mutex::new(ArtifactRunWriter::reserve(
                &repo,
                RunArtifactFamily::Supervise,
                RunId::new("nested-live-deadline")?,
                "test",
            )?));
            metadata.parent_validation = Some(held_out::ParentValidationAuthority::new(
                held_out::HeldOutRunBinding {
                    manifest_sha256: "a".repeat(64),
                    profile_sha256: "b".repeat(64),
                    profile_id: "profile".into(),
                    repetition: 0,
                    experiment_run_id: "experiment".into(),
                    supervisor_run_id: run_id.as_str().into(),
                    assignment_id: preflight.assignment.id.clone(),
                    baseline_head: "c".repeat(40),
                    baseline_tree: "d".repeat(40),
                },
                Vec::new(),
                std::time::Instant::now() + Duration::from_secs(180),
                1,
                validation_writer,
            ));
        }
        let consultant = SupervisorConsultantPlan::default();
        let guide = SupervisorFieldGuidePrompt::empty()?;
        let catalog =
            RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(["gpt-6.1-sol"])?);
        let calls = AtomicUsize::new(0);
        let runner = |command: &ExternalAgentCommand,
                      _: &ProcessCancellation,
                      _: Option<ExternalPreActionReviewRuntime<'_>>| {
            let invocation = calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(command.cwd, worktree.path);
            assert_eq!(command.agent_lifecycle.as_ref().unwrap().task_id, "worker");
            assert_eq!(
                command.agent_lifecycle.as_ref().unwrap().parent.as_deref(),
                Some("parent")
            );
            assert!(command.assignment_messaging_launch().is_none());
            assert_eq!(command.worker_journal_artifacts.len(), 1);
            if case == "packaged-preflight" {
                // Exercise the actual gate on the production-built nested command,
                // before any provider or credential access. On a packaged host also
                // use the production fixed-path resolver, including its trust checks.
                if Path::new("/usr/bin/codex").exists() {
                    let resolved =
                        crate::external_agent::resolve_trusted_system_codex_executable_for_catalog(
                            &command.cwd,
                        )
                        .expect("trusted system Codex package must remain visible");
                    assert!(resolved.starts_with("/usr") || resolved.starts_with("/nix/store"));
                    eprintln!("nested Worker offline preflight: {}", resolved.display());
                }
                assert_eq!(
                    crate::external_agent::classify_managed_worker_app_server_for_test(command),
                    Ok(true),
                    "nested Worker must pass the native app-server preflight"
                );
                assert_eq!(
                    command.live_token_grant_for_test().unwrap().tokens(),
                    240_000
                );
                assert!(command.live_budget_invocation().unwrap().is_some());
            }
            if matches!(
                case,
                "live-budget"
                    | "live-report"
                    | "live-partial"
                    | "live-mismatch"
                    | "live-checkpoint-failure"
            ) {
                let budget = serde_json::to_value(ledger.report().unwrap()).unwrap();
                let bindings = budget["dispatch_bindings"]
                    .as_array()
                    .expect("durable invocation/grant binding must exist before provider release");
                assert_eq!(bindings.len(), 1);
                assert_eq!(bindings[0]["invocation"]["assignment_id"], "worker");
                assert_eq!(bindings[0]["grant_tokens"], 220_000);
                assert!(run_dir.join("budget/dispatch-1.admitted.json").is_file());
            }
            if case.starts_with("live-") {
                assert!(
                    command.timeout > Duration::ZERO
                        && command.timeout <= Duration::from_secs(180)
                        && command.timeout < Duration::from_secs(plan.child_timeout_seconds)
                );
                assert_eq!(
                    command
                        .live_token_grant_for_test()
                        .map(|grant| grant.tokens()),
                    (case != "live-cost-only").then_some(220_000)
                );
            }
            assert!(fs::read_to_string(&command.prompt)
                .unwrap()
                .contains("worker task"));
            if case == "panic" {
                panic!("injected runner failure");
            }
            let mut simulated = command.clone();
            simulated.model = None;
            let mut run = deterministic_fake_child_run(
                &simulated,
                &subject,
                &metadata,
                claim.token.get(),
                None,
            )
            .unwrap();
            run.stdout.target_launch_attempted = true;
            run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
                crate::process_runner::ContainmentBackend::SystemdUserService,
            ));
            run.side_effects = Some(SideEffectConfinementEvidence::Verified(
                crate::process_runner::SideEffectConfinementProfileKind::ExternalCodex,
            ));
            run.publishable = true;
            run.program_trust = ExternalProgramTrust::TrustedSystemCodex;
            run.codex_permissions = Some(crate::external_agent::CodexPermissionEvidence {
                codex_version: "0.142.3".into(),
                minimum_version: "0.138.0".into(),
                permission_profile: "mars_external_codex".into(),
                workspace_access: command.workspace_access,
                network_enabled: false,
                argv_digest: "fixture".into(),
                executable_identity: "fixture".into(),
            });
            if case.starts_with("capacity-") {
                vibe_worker::retain_vibe_worker_run_for_test(
                    &mut run,
                    command,
                    invocation == 0 || case == "capacity-exhausted",
                )
                .unwrap();
                if case == "capacity-changed" {
                    fs::write(
                        worktree.path.join("src/lib.rs"),
                        "// earlier billed tool turn\n",
                    )
                    .unwrap();
                }
            }
            if case == "quiescence" {
                run.process_tree = None;
            }
            if case.starts_with("live-") || case == "packaged-preflight" {
                super::super::decomposition_tests::retain_worker_app_server_usage_fixture(
                    &mut run,
                    command,
                    case == "live-partial",
                );
            }
            if case == "live-mismatch" {
                let mut changed = command.clone();
                changed.bind_live_token_grant(None);
                changed = changed.with_agent_parent("different-parent");
                changed.bind_live_token_grant(command.live_token_grant_for_test().cloned());
                run.retain_live_budget_invocation_for_test(&changed);
            }
            if matches!(case, "report" | "live-report" | "weekly-report") {
                run.output_last_message = Some(b"{}".to_vec());
            }
            if case == "scope" {
                fs::write(
                    worktree.path.join("src/other.rs"),
                    "unauthorized sibling change\n",
                )
                .unwrap();
            }
            if case == "revoked-after" {
                sync_store.release(claim.token).unwrap();
            }
            #[cfg(target_os = "linux")]
            TEST_WEEKLY_EXHAUSTION.with(|observation| observation.set(weekly_observation));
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
            assignment_metadata: &metadata,
            assignment: &parent,
            evidence_only_reaudit: None,
            options: &options,
            repo: &repo,
            run_dir: &run_dir,
            dirs: &dirs,
            execution_runtime: SupervisorExecutionRuntime::Verified,
            worktree_creation: SupervisorWorktreeCreation::ExistingOnly,
            manager: &manager,
            reused: true,
            sync_store: &sync_store,
            semantic_store: &semantic_store,
            prepared_semantic_token: None,
            prepared_semantic_findings: &[],
            prepared_semantic_signals: &[],
            prepared_semantic_failed: false,
            assignment_schedule: &[],
            field_guide: &guide,
            serial_semantic_warn_intents: None,
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: &artifacts,
            budget_ledger: &ledger,
            budget_policy: {
                let mut policy = AssignmentBudgetPolicy::default();
                if case.starts_with("capacity-") {
                    policy
                        .set_selected_runtime_for_test(AgentRole::Worker, SupervisorRuntime::Vibe);
                }
                policy
            },
            admission_commit: None,
            runtime_model_catalog: &catalog,
            cancellation: cancellation.clone(),
            external_runner: &runner,
        };
        if case == "grok-proof" {
            let grok_binding = crate::account_authority::FrozenGrokSelectedBinding {
                authority_socket: None,
                authority_id: Some("authority".into()),
                provider_id: crate::account_authority::GROK_CLI_PROVIDER_ID.into(),
                account_id: "account".into(),
                account_incarnation: "incarnation".into(),
                selection_revision: 5,
            };
            crate::account_authority::admit_grok_run_account_binding(
                run_id.as_str(),
                Some(grok_binding),
            );
            let mut command = ExternalAgentCommand::codex(
                "grok",
                &worktree.path,
                run_dir.join("nested-proof-prompt.md"),
                run_dir.join("nested-proof-events.jsonl"),
                run_dir.join("nested-proof-report.json"),
                Duration::from_secs(7),
            )
            .with_runtime_adapter(
                SupervisorRuntime::Grok,
                crate::runtime_adapter::RuntimeAdapterConfig::defaults(SupervisorRuntime::Grok),
            )
            .with_model_selection(Some("grok-4.7".into()), Some("xhigh".into()))
            .with_agent_lifecycle(&repo, "worker", run_id.as_str(), "worker")
            .with_agent_parent("parent");
            command.output_schema = Some(run_dir.join("schemas/worker-report.schema.json"));
            command = configure_assignment_phase_command(
                command,
                AssignmentPhase::Execution,
                &subject.assigned_paths,
            )?;
            command = bind_selected_grok_execution_workspace(
                command,
                &subject,
                SupervisorRuntime::Grok,
                &worktree.path,
                true,
            )?;
            let grant = admit_assignment_child_process_intent(
                run_id.as_str(),
                "worker",
                1,
                Path::new("codex"),
                command.model.as_deref(),
                ASSIGNMENT_CHILD_PROCESS_DUTY,
            )?;
            command = command
                .with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant)
                .with_worker_journal_artifact(
                    "worker",
                    run_dir.join("incoming"),
                    run_dir.join("incoming/worker-journals/worker.jsonl"),
                );
            let authority = AssignmentAttemptAuthority::from_preflight(&context, &preflight, 1)?;
            let mut permit = preflight.issue_nested_turn(1)?;
            command = authority.seal_nested_grok_worktree_confinement(
                &preflight,
                &mut permit,
                "worker",
                command,
            )?;
            assert!(command
                .verified_writable_capabilities_for_test(SupervisorRuntime::Grok)?
                .admits_worktree_writable());
            permit.revalidate(&preflight, 1)?;
            let mut stale = command.clone();
            stale.timeout += Duration::from_secs(1);
            assert!(stale
                .verified_writable_capabilities_for_test(SupervisorRuntime::Grok)
                .is_err());
            assert_eq!(sync_store.snapshot()?.len(), 1);
            assert_eq!(manager.list_managed_verified()?.len(), 1);
            crate::account_authority::admit_grok_run_account_binding(run_id.as_str(), None);
            return Ok(());
        }
        let claims_before = sync_store.snapshot()?;
        if case == "revoked" {
            sync_store.release(claim.token)?;
        }
        if case == "cancelled" {
            cancellation.cancel();
        }
        if case == "snapshot" {
            let child_git = crate::git_repository::open(&worktree.path)?;
            fs::write(child_git.path().join("index"), b"invalid index fixture")?;
        }
        let mut outcome = AssignmentExecutionOutcome::default();
        // Both owners have issued permits: rejecting the foreign one must depend
        // on exact preflight identity, not merely the destination's issued bit.
        let _target_permit = if foreign_preflight.is_some() {
            Some(preflight.issue_nested_turn(1)?)
        } else {
            None
        };
        let mut permit = foreign_preflight
            .as_ref()
            .unwrap_or(&preflight)
            .issue_nested_turn(if case == "wrong-permit-attempt" { 3 } else { 1 })?;
        if case == "live-checkpoint-failure" {
            install_checkpoint_failure(run_id.as_str(), "live_budget_settled");
        }
        let result = execute_nested_worker_attempt(
            &context,
            &preflight,
            &mut permit,
            &mut outcome,
            1,
            if case == "unknown" {
                "unknown"
            } else {
                "worker"
            },
        );
        #[cfg(target_os = "linux")]
        if let Some(observation) = weekly_observation {
            use crate::peer_quota::PeerQuotaError;

            let stale = case == "weekly-stale";
            let expected_error = if stale {
                PeerQuotaError::LedgerStale
            } else {
                PeerQuotaError::QuotaExhausted
            };
            let now = crate::budget_ledger::unix_now()?;
            let shared = &ledger.shared_account;
            assert_eq!(
                shared.weekly_admission_error("codex", now),
                Some(expected_error)
            );
            assert_eq!(
                shared.weekly_admission_error("fake", now),
                (case != "weekly-local-only").then_some(expected_error)
            );
            assert_eq!(shared.weekly_admission_error("grok", now), None);
            assert_eq!(outcome.findings.len(), usize::from(!stale));
            if !stale {
                let warning = &outcome.findings[0];
                assert_eq!(warning.severity, FindingSeverity::Warning);
                assert!(warning.message.contains("runtime codex, role worker"));
                assert!(warning
                    .message
                    .contains("Recorded exhaustion during execution"));
                assert!(warning
                    .message
                    .contains(&format!("Reset: {}", observation.reset_at_secs.unwrap())));
            }
            if case == "weekly-report" {
                let error = result.err().context("malformed Worker report must fail")?;
                assert!(error
                    .to_string()
                    .contains("failed to parse direct worker report"));
                assert!(outcome.assignment_failed);
            } else {
                assert_eq!(result?.report().id, "worker");
                let error = execute_nested_worker_attempt(
                    &context,
                    &preflight,
                    &mut permit,
                    &mut outcome,
                    1,
                    "sibling",
                )
                .err()
                .context("sibling must fail shared account admission")?;
                assert_eq!(
                    error.downcast_ref::<PeerQuotaError>(),
                    Some(&expected_error)
                );
                assert!(!cancellation.is_cancelled());
                assert_eq!(outcome.findings.len(), if stale { 0 } else { 2 });
                if !stale {
                    let warning = &outcome.findings[1].message;
                    assert!(warning.contains("runtime codex, role worker"));
                    assert!(warning.contains("Withheld the launch"));
                }
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(outcome.command_records.len(), 1);
            assert_eq!(ledger.report()?.active_reservations, 0);
            assert_eq!(ledger.report()?.charges.len(), 1);
            return Ok(());
        }
        if case.starts_with("capacity-") {
            let expected_calls = if case == "capacity-changed" { 1 } else { 2 };
            assert_eq!(calls.load(Ordering::SeqCst), expected_calls);
            assert_eq!(outcome.command_records.len(), expected_calls);
            let budget = ledger.report()?;
            assert_eq!(budget.active_reservations, 0);
            assert_eq!(budget.consumed.tokens, 14 * expected_calls);
            assert_eq!(budget.charges.len(), expected_calls);
            assert_eq!(sync_store.snapshot()?, claims_before);
            assert!(run_dir
                .join("nested/parent/attempt-1/worker/command.json")
                .is_file());
            if case != "capacity-changed" {
                assert!(run_dir
                    .join("nested/parent/attempt-1/worker/capacity-retry-1/command.json")
                    .is_file());
            }
            if case == "capacity-retry" {
                let evidence = result?;
                assert_eq!(
                    evidence.artifact_root("parent", 1, "worker"),
                    Path::new("nested/parent/attempt-1/worker/capacity-retry-1")
                );
                assert!(!cancellation.is_cancelled());
            } else {
                assert!(result.is_err());
                assert!(cancellation.is_cancelled());
            }
            return Ok(());
        }
        if matches!(
            case,
            "happy" | "live-budget" | "live-cost-only" | "packaged-preflight"
        ) {
            let evidence = result?;
            assert_eq!(evidence.report.id, "worker");
            assert_eq!(evidence.journals.len(), 1);
            assert!(run_dir
                .join(evidence.artifacts.raw_report_relative)
                .is_file());
            assert!(run_dir
                .join("nested/parent/attempt-1/worker/journals/worker.jsonl")
                .is_file());
            assert_eq!(outcome.command_records.len(), 1);
            assert!(outcome.findings.iter().all(|finding| !finding
                .message
                .starts_with(account_quota::WEEKLY_WARNING_PREFIX)));
            assert!(execute_nested_worker_attempt(
                &context,
                &preflight,
                &mut permit,
                &mut outcome,
                1,
                "worker"
            )
            .err()
            .unwrap()
            .to_string()
            .contains("already been reserved"));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        } else {
            assert!(result.is_err(), "unexpected success for {case}");
            if case == "ssh-untrusted" {
                assert!(format!("{:#}", result.as_ref().err().unwrap())
                    .contains("no trusted supervised dispatch"));
                assert!(!outcome.external_containment_failed);
                assert_eq!(ledger.report()?.consumed.tokens, 0);
                assert!(ledger.report()?.usage_complete);
            }
            if ssh_cleaned {
                let error = result.as_ref().err().unwrap();
                assert!(remote_execution::terminal_cleanup_confirmed(error));
                if fail_scratch_cleanup {
                    assert!(format!("{error:#}").contains("nested SSH completion"));
                } else {
                    assert!(!outcome.external_containment_failed);
                }
                assert!(outcome.assignment_failed);
                assert!(outcome.usage_incomplete);
                assert!(!outcome.nested_quiescence_unknown);
                let budget = ledger.report()?;
                assert!(!budget.usage_complete);
                assert_eq!(budget.dispatch_bindings.len(), 1);
                let binding = &budget.dispatch_bindings[0];
                assert_eq!(binding.invocation.assignment_id, subject.id);
                assert_eq!(
                    binding.invocation.parent_id.as_deref(),
                    Some(parent.id.as_str())
                );
                assert_eq!(
                    binding.state,
                    crate::supervise_budget::BudgetDispatchState::Settled
                );
                assert_eq!(binding.charged_tokens, Some(binding.estimate_tokens));
                assert_eq!(binding.usage_complete, Some(false));
                assert_eq!(budget.consumed.tokens, binding.estimate_tokens);
                assert_eq!(budget.charges.len(), 1);
                let receipt: Value = serde_json::from_slice(&fs::read(
                    run_dir.join("budget/dispatch-1.settled.json"),
                )?)?;
                assert_eq!(receipt["binding"], serde_json::to_value(binding)?);
            }
            if matches!(case, "foreign-permit" | "wrong-permit-attempt") {
                assert!(result
                    .as_ref()
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("permit differs"));
                assert!(
                    !run_dir.join("nested").exists(),
                    "foreign permit created reservation artifacts"
                );
                assert!(outcome.command_records.is_empty());
            }
            if case == "budget" {
                assert!(result
                    .as_ref()
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("nested worker budget refused: HardTokenCeiling"));
            }
            if case == "missing-cost" {
                let message = result.as_ref().err().unwrap().to_string();
                for required in [
                    "MissingCostEstimate",
                    "runtime='codex'",
                    FRONTIER_PROFILE_MODEL,
                    "account_id=",
                    "pricing_plan_id",
                    "model_pricing",
                    "pricing_contract",
                    "source_reference",
                    "scopes",
                    "price_map_sha256",
                ] {
                    assert!(message.contains(required), "{message}");
                }
            }
            assert_eq!(
                calls.load(Ordering::SeqCst),
                usize::from(matches!(
                    case,
                    "quiescence"
                        | "panic"
                        | "report"
                        | "scope"
                        | "revoked-after"
                        | "live-report"
                        | "live-partial"
                        | "live-mismatch"
                        | "live-checkpoint-failure"
                ))
            );
        }
        let event_path = run_dir.join(crate::orchestration_event::ORCHESTRATION_EVENT_PATH);
        let event_text = if event_path.exists() {
            fs::read_to_string(event_path)?
        } else {
            String::new()
        };
        let events = event_text
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let worker_events = events
            .iter()
            .filter(|event| event["node"] == "worker")
            .collect::<Vec<_>>();
        let spawned = !matches!(
            case,
            "unknown"
                | "revoked"
                | "cancelled"
                | "budget"
                | "missing-cost"
                | "foreign-permit"
                | "wrong-permit-attempt"
        );
        assert_eq!(
            worker_events
                .iter()
                .filter(|event| event["kind"] == "spawn")
                .count(),
            usize::from(spawned),
            "spawn events for {case}"
        );
        let terminal = worker_events
            .iter()
            .filter(|event| event["kind"] == "status")
            .collect::<Vec<_>>();
        assert_eq!(
            terminal.len(),
            usize::from(spawned),
            "one terminal status per spawn for {case}"
        );
        if spawned {
            assert_eq!(terminal[0]["parent"], "parent");
            assert_eq!(terminal[0]["payload"]["attempt"], 1);
            assert_eq!(
                terminal[0]["payload"]["status"],
                if matches!(
                    case,
                    "happy" | "live-budget" | "live-cost-only" | "packaged-preflight"
                ) {
                    "completed"
                } else {
                    "failed"
                }
            );
        }
        let layout = NestedArtifactLayout::new("parent", "worker", 1, 1)?;
        let incoming = run_dir.join(layout.incoming);
        assert_eq!(
            incoming.exists(),
            matches!(case, "quiescence" | "panic") || fail_scratch_cleanup
        );
        assert_eq!(
            run_dir.join(layout.capture).exists(),
            matches!(case, "quiescence" | "panic")
        );
        #[cfg(target_os = "linux")]
        if ssh_cleaned {
            remote_execution::assert_retained_candidate(&repo)?;
            if fail_scratch_cleanup {
                assert!(incoming.with_extension("original").is_dir());
            }
        }
        if !matches!(case, "revoked" | "revoked-after") {
            assert_eq!(sync_store.snapshot()?, claims_before);
        }
        assert_eq!(
            ledger.report()?.active_reservations,
            0,
            "budget reservation leaked for {case}"
        );
        if case.starts_with("live-") {
            assert_eq!(
                ledger.report()?.consumed.tokens,
                if case == "live-mismatch" { 2 } else { 37_000 },
                "settlement must precede rejected report/drain handling"
            );
            if case == "live-partial" {
                assert!(!ledger.report()?.usage_complete);
                assert!(matches!(
                    ledger.reserve(BudgetReservationRequest {
                        role: AgentRole::Worker,
                        tokens: 1,
                        cost_usd: None,
                    })?,
                    BudgetAdmission::Refused { .. }
                ));
            }
        }
        if matches!(
            case,
            "live-budget"
                | "live-report"
                | "live-partial"
                | "live-mismatch"
                | "live-checkpoint-failure"
        ) {
            let budget = ledger.report()?;
            let binding = &budget.dispatch_bindings[0];
            assert_eq!(
                binding.state,
                crate::supervise_budget::BudgetDispatchState::Settled
            );
            assert_eq!(binding.invocation_verified, case != "live-mismatch");
            assert_eq!(binding.charged_tokens, Some(budget.charges[0].tokens));
            assert_eq!(budget.charges.len(), 1);
            assert_eq!(binding.invocation.run_id, run_id.as_str());
            assert_eq!(binding.invocation.attempt, 1);
            let receipt: Value =
                serde_json::from_slice(&fs::read(run_dir.join("budget/dispatch-1.settled.json"))?)?;
            assert_eq!(receipt["binding"], serde_json::to_value(binding)?);
        }
        assert_eq!(
            manager.list_managed_verified()?.len(),
            if case == "foreign-permit" { 2 } else { 1 }
        );
        artifacts
            .into_inner()
            .map_err(|_| anyhow!("test artifacts poisoned"))?;
        drop(checkpoint);
        #[cfg(target_os = "linux")]
        if ssh_cleaned {
            if fail_scratch_cleanup {
                assert!(writer.resume_binding().is_err());
            } else {
                remote_execution::finalize_candidate_test_run(&repo, &run_id, writer)?;
            }
            return Ok(());
        }
        if matches!(
            case,
            "live-budget"
                | "live-report"
                | "live-partial"
                | "live-mismatch"
                | "live-checkpoint-failure"
        ) {
            open_supervisor_checkpoint(&repo, &run_id)?;
            if case == "live-budget" {
                verify_live_budget_checkpoint_tampering(&repo, &run_id)?;
            }
        }
        Ok(())
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "requires Linux authenticated managed resources"
    )]
    fn nested_worker_capacity_retry_is_bounded_and_refuses_changed_candidate() -> Result<()> {
        for case in ["capacity-retry", "capacity-exhausted", "capacity-changed"] {
            execution_fixture(case)?;
        }
        Ok(())
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "requires Linux authenticated managed resources"
    )]
    fn nested_executor_rejects_foreign_preflight_and_attempt_permits_before_dispatch() -> Result<()>
    {
        execution_fixture("foreign-permit")?;
        execution_fixture("wrong-permit-attempt")
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "requires Linux authenticated managed resources"
    )]
    fn nested_worker_final_live_budget_preserves_shortened_timeout_none_and_failed_report_floor(
    ) -> Result<()> {
        for case in [
            "live-budget",
            "live-cost-only",
            "live-report",
            "live-partial",
        ] {
            execution_fixture(case)?;
        }
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn d714l_nested_worker_packaged_system_preflight() -> Result<()> {
        execution_fixture("packaged-preflight")
    }

    #[test]
    fn nested_worker_durable_budget_binding_positive() -> Result<()> {
        execution_fixture("live-budget")
    }

    #[test]
    fn nested_worker_durable_budget_binding_rejected_completion() -> Result<()> {
        execution_fixture("live-report")
    }

    #[test]
    fn nested_worker_durable_budget_binding_checkpoint_failure() -> Result<()> {
        execution_fixture("live-checkpoint-failure")
    }

    #[test]
    fn nested_worker_durable_budget_binding_mismatch() -> Result<()> {
        execution_fixture("live-mismatch")
    }

    #[test]
    fn nested_worker_durable_budget_binding_partial_failure() -> Result<()> {
        execution_fixture("live-partial")
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "requires Linux authenticated managed resources"
    )]
    fn nested_executor_happy_path_reuses_parent_and_rejects_replay() -> Result<()> {
        execution_fixture("happy")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_worker_weekly_observation_closes_sibling_admission_before_collection() -> Result<()> {
        for case in ["weekly-fresh", "weekly-stale", "weekly-report"] {
            execution_fixture(case)?;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_worker_weekly_observation_blocks_same_route_without_shared_account_trust(
    ) -> Result<()> {
        execution_fixture("weekly-local-only")
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "requires Linux authenticated managed resources"
    )]
    fn nested_ssh_without_trust_refuses_without_local_runner() -> Result<()> {
        execution_fixture("ssh-untrusted")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_ssh_terminal_failure_settles_invoked_budget() -> Result<()> {
        execution_fixture("ssh-cleaned")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_ssh_terminal_failure_retains_custody_when_scratch_cleanup_fails() -> Result<()> {
        execution_fixture("ssh-cleanup-failure")
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "requires Linux authenticated managed resources"
    )]
    fn nested_grok_proof_binds_live_parent_resources_and_serial_permit() -> Result<()> {
        execution_fixture("grok-proof")
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "requires Linux authenticated managed resources"
    )]
    fn nested_executor_refuses_before_dispatch_and_cleans_reserved_scratch() -> Result<()> {
        skip_without_containment!(ok);
        for case in [
            "unknown",
            "revoked",
            "cancelled",
            "budget",
            "missing-cost",
            "snapshot",
        ] {
            execution_fixture(case)?;
        }
        Ok(())
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "requires Linux authenticated managed resources"
    )]
    fn nested_executor_retains_uncertain_scratch_and_cleans_rejected_report() -> Result<()> {
        for case in ["quiescence", "panic", "report", "scope", "revoked-after"] {
            execution_fixture(case)?;
        }
        Ok(())
    }
}
