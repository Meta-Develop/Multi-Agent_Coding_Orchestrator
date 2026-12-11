use super::{
    follow_up_graph::{advance_licensed_follow_up_graph, ensure_licensed_follow_up_graph},
    follow_up_lease::FollowUpLeaseDriver,
    *,
};
use crate::{
    artifacts::repository_authenticator_key_only,
    follow_up_queue::{
        graph::GraphTermination, GeneratedFollowUpDispatchObservation, GeneratedFollowUpQueue,
        GeneratedFollowUpQueueBounds, GeneratedFollowUpQueueEntrypoint,
        GeneratedFollowUpQueuePhase, GeneratedFollowUpQueueRootInput, GeneratedFollowUpQueueSource,
        GeneratedFollowUpRetentionBinding,
    },
    gate_denial::ApprovalReviewDenial,
    machine_global::MachineGlobalRetentionBinding,
    mutation_taxonomy::autonomous_decision_for_supervisor_child_dispatch,
};
use std::{collections::BTreeSet, io::Write};

mod leased_execution;

const FOLLOW_UP_CASCADE_VERSION: u32 = 1;

pub(super) struct FollowUpCascadeInvocation<'a> {
    pub(super) outer_entrypoint: GeneratedFollowUpQueueEntrypoint,
    pub(super) outer_command_run_id: &'a RunId,
    pub(super) concurrency_policy: SupervisorConcurrencyPolicy,
    pub(super) runtime_catalog: FollowUpRuntimeCatalog,
}

#[derive(Clone, Copy)]
pub(super) enum FollowUpRuntimeCatalog {
    Production,
    #[cfg(test)]
    Injected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GeneratedFollowUpDispatchEvidence {
    NoDurableDispatchStart,
    DurableDispatchStart { observation: RoleUsageObservation },
}

/// Opaque proof that a finalized subordinate report was authenticated and its
/// normalized plan exactly matched one immutable queued follow-up item.
///
/// Only this module can construct the proof. The queue consumes it while
/// applying the private observation and acknowledgement reducers.
pub(crate) struct AuthenticatedGeneratedFollowUpTerminal {
    queue_instance_id: String,
    item_id: String,
    observation: GeneratedFollowUpDispatchObservation,
}

impl AuthenticatedGeneratedFollowUpTerminal {
    pub(crate) fn into_parts(self) -> (String, String, GeneratedFollowUpDispatchObservation) {
        (self.queue_instance_id, self.item_id, self.observation)
    }
}

enum FollowUpPreparation {
    Ready {
        plan_file: Box<GeneratedPlanFile>,
        loaded: Box<LoadedSupervisorPlan>,
    },
    Refused(GateDenial),
    Cancelled,
    EnvironmentFailed(EnvironmentFailure),
}

pub(super) fn source_only_cascade_outcome(
    source_report: SupervisorFinalReport,
) -> SupervisorCascadeOutcome {
    let follow_up_cascade_success =
        source_report.success && source_report.generated_follow_up_tasks.is_empty();
    SupervisorCascadeOutcome {
        source_report,
        follow_up_cascade_version: FOLLOW_UP_CASCADE_VERSION,
        follow_up_cascade_success,
        follow_up_primary_worktree_untouched: None,
        follow_up_queue: None,
        follow_up_reports: Vec::new(),
        follow_up_gate_denials: Vec::new(),
        follow_up_environment_failures: Vec::new(),
    }
}

pub(super) struct ResolvedFollowUpCascadeOuterContext {
    pub(super) outer_entrypoint: GeneratedFollowUpQueueEntrypoint,
    pub(super) outer_command_run_id: RunId,
}

/// When a durable queue already exists, outer provenance must be taken from the
/// authenticated journal snapshot, not from the resume operator's supervise run id.
pub(super) fn resolve_follow_up_cascade_outer_context_for_resume(
    repo: &Path,
    source_report: &SupervisorFinalReport,
    source_plan_sha256: &str,
    supervise_outer_command_run_id: &RunId,
) -> Result<ResolvedFollowUpCascadeOuterContext> {
    let authenticator = repository_authenticator_key_only(repo)?;
    if let Some(queue) = GeneratedFollowUpQueue::open_existing_for_source_execution(
        authenticator,
        source_report.run_id.as_str(),
        source_plan_sha256,
    )? {
        let authenticated = queue.snapshot().source();
        let outer_command_run_id =
            RunId::new(authenticated.outer_command_run_id()).with_context(|| {
                format!(
                    "authenticated generated follow-up queue outer command run id {:?} is invalid",
                    authenticated.outer_command_run_id()
                )
            })?;
        return Ok(ResolvedFollowUpCascadeOuterContext {
            outer_entrypoint: authenticated.outer_entrypoint(),
            outer_command_run_id,
        });
    }
    Ok(ResolvedFollowUpCascadeOuterContext {
        outer_entrypoint: GeneratedFollowUpQueueEntrypoint::SuperviseRun,
        outer_command_run_id: supervise_outer_command_run_id.clone(),
    })
}

pub(super) fn ensure_generated_follow_up_cascade_needs_resume(
    repo: &Path,
    source_loaded: &LoadedSupervisorPlan,
    source_report: &SupervisorFinalReport,
) -> Result<()> {
    let source_plan_sha256 = normalized_supervisor_plan_sha256(
        &source_loaded.plan,
        &source_loaded.consultant,
        &source_loaded.assignment_metadata,
        &source_loaded.plan_metadata,
    )?;
    verify_authenticated_source_basis(repo, source_loaded, source_report, &source_plan_sha256)?;
    if source_report.generated_follow_up_tasks.is_empty() {
        bail!(
            "supervise run '{}' already exists and has no generated follow-up queue to resume",
            source_report.run_id.as_str()
        );
    }
    let authenticator = repository_authenticator_key_only(repo)?;
    let Some(queue) = GeneratedFollowUpQueue::open_existing_for_source_execution(
        authenticator,
        source_report.run_id.as_str(),
        &source_plan_sha256,
    )?
    else {
        // A crash after source finalization but before queue creation is safe to
        // resume: the authenticated source report is the immutable enqueue basis.
        return Ok(());
    };
    let summary = queue.summary();
    let complete = summary.acknowledged_terminal == summary.capacity
        && summary.staged == 0
        && summary.enqueued == 0
        && summary.claimed == 0
        && summary.dispatch_started == 0
        && summary.dispatch_observed == 0
        && summary.held_ambiguous == 0;
    if complete {
        bail!(
            "supervise run '{}' already exists and its generated follow-up queue is complete",
            source_report.run_id.as_str()
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_generated_follow_up_cascade(
    repo: &Path,
    source_loaded: &LoadedSupervisorPlan,
    source_report: SupervisorFinalReport,
    supervisor_template: &SupervisorRunOptions,
    invocation: FollowUpCascadeInvocation<'_>,
    caller_cancellation: Option<&ProcessCancellation>,
    cancellation_observed: &AtomicBool,
    before_dispatch: &mut dyn FnMut(&SupervisorPlan) -> Result<Option<GateDenial>>,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<SupervisorCascadeOutcome> {
    let source_plan_sha256 = normalized_supervisor_plan_sha256(
        &source_loaded.plan,
        &source_loaded.consultant,
        &source_loaded.assignment_metadata,
        &source_loaded.plan_metadata,
    )?;
    verify_authenticated_source_basis(repo, source_loaded, &source_report, &source_plan_sha256)?;
    observe_caller_cancellation(caller_cancellation, cancellation_observed);
    // Authentication precedes every early return. Resume is therefore bound
    // to the immutable finalized source artifact even when that source has no
    // generated work, failed, or was not publishable.
    if source_report.generated_follow_up_tasks.is_empty() {
        return Ok(source_only_cascade_outcome(source_report));
    }
    if !source_report.success || !source_report.accepted || !source_report.publishable {
        return Ok(source_only_cascade_outcome(source_report));
    }
    let primary_baseline =
        primary_worktree_snapshot_sha256(repo, SupervisorExecutionRuntime::Verified)?;
    let retention = supervisor_template
        .machine_global_retention
        .as_ref()
        .context(
            "generated follow-up cascade requires the inherited machine-global retention binding",
        )?;
    let retained_binding = match GeneratedFollowUpRetentionBinding::from_machine_global(retention) {
        Ok(binding) => binding,
        Err(error) => {
            let mut outcome = source_only_cascade_outcome(source_report);
            outcome.follow_up_cascade_success = false;
            outcome
                .follow_up_environment_failures
                .push(retention_probe_failure(&error));
            return Ok(outcome);
        }
    };
    let authenticator = repository_authenticator_key_only(repo)?;
    let repository_id = authenticator.binding().repository_id.clone();
    let source = GeneratedFollowUpQueueSource::root(GeneratedFollowUpQueueRootInput {
        source_supervisor_run_id: source_report.run_id.as_str().to_string(),
        source_normalized_plan_sha256: source_plan_sha256,
        source_report_accepted: source_report.accepted,
        source_report_publishable: source_report.publishable,
        outer_entrypoint: invocation.outer_entrypoint,
        outer_command_run_id: invocation.outer_command_run_id.as_str().to_string(),
        repository_id,
        whole_primary_baseline_sha256: primary_baseline.clone(),
        machine_global_retention: retained_binding,
    })?;
    let bounds = GeneratedFollowUpQueueBounds::from_validated_source_plan_and_tasks_in_repo(
        &source_loaded.plan,
        &source_report.generated_follow_up_tasks,
        Some(repo),
    )?;
    let mut queue = GeneratedFollowUpQueue::create_or_open(authenticator, source, bounds)?;
    #[cfg(test)]
    record_queue_test_observation("created_or_opened", &queue, 0);
    if !queue.snapshot().enqueue_committed() {
        if queue.snapshot().staged_count() == 0 {
            queue.enqueue_all_before_dispatch(&source_report.generated_follow_up_tasks)?;
        } else {
            queue.complete_staged_batch(&source_report.generated_follow_up_tasks)?;
        }
    } else {
        queue.enqueue_all_before_dispatch(&source_report.generated_follow_up_tasks)?;
    }
    #[cfg(test)]
    record_queue_test_observation("enqueued", &queue, 0);
    #[cfg(test)]
    interrupt_after_follow_up_enqueue()?;

    let graph_mode = ensure_licensed_follow_up_graph(&mut queue)?;
    if graph_mode {
        advance_licensed_follow_up_graph(&mut queue)?;
    } else {
        queue.release_claimed_before_dispatch()?;
    }
    let worker_run_id =
        authenticated_outer_command_run_id(&queue, invocation.outer_command_run_id)?;
    let mut lease_driver = if graph_mode {
        let mut driver = FollowUpLeaseDriver::new(&queue, &worker_run_id)?;
        driver.prepare_existing_claims(&mut queue)?;
        advance_licensed_follow_up_graph(&mut queue)?;
        Some(driver)
    } else {
        None
    };
    let mut follow_up_reports = Vec::new();
    let mut authenticated_child_dispatch_started_count = 0_usize;
    let mut cascade_success = true;
    let mut cascade_gate_denials = Vec::new();
    let mut cascade_environment_failures = Vec::new();

    reconcile_started_items(
        repo,
        &mut queue,
        graph_mode,
        &mut follow_up_reports,
        &mut authenticated_child_dispatch_started_count,
        &mut cascade_success,
        &mut cascade_gate_denials,
    )?;
    if graph_mode {
        advance_licensed_follow_up_graph(&mut queue)?;
    }

    // Never overtake an unresolved earlier effect. In particular an Active
    // subordinate remains DispatchStarted and blocks every pending sibling
    // until a later invocation can authenticate a terminal report.
    let unresolved = follow_up_dispatch_unresolved(&queue, graph_mode, lease_driver.as_ref());
    if unresolved {
        cascade_success = false;
    }
    let pending = if unresolved {
        Vec::new()
    } else if graph_mode {
        graph_dispatch_pending_item_ids(&queue, lease_driver.as_ref())?
    } else {
        queue
            .snapshot()
            .pending_item_ids()
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    for item_id in pending {
        if !graph_mode {
            queue.claim(&item_id)?;
        }
        let preparation = (|| -> Result<FollowUpPreparation> {
            if primary_worktree_snapshot_sha256(repo, SupervisorExecutionRuntime::Verified)?
                != primary_baseline
            {
                return Ok(FollowUpPreparation::Refused(primary_integrity_denial(
                    &item_id,
                )?));
            }
            match retention_binding_matches(retention, &queue) {
                Ok(true) => {}
                Ok(false) => {
                    return Ok(FollowUpPreparation::Refused(permission_expansion_denial(
                        &item_id,
                    )?));
                }
                Err(error) => {
                    return Ok(FollowUpPreparation::EnvironmentFailed(
                        retention_probe_failure(&error),
                    ));
                }
            }

            let task = queue
                .snapshot()
                .item(&item_id)
                .context("claimed generated follow-up item disappeared")?
                .task()
                .clone();
            if task.cascade_depth != LICENSED_BREAKAGE_CASCADE_DEPTH {
                return Ok(FollowUpPreparation::Refused(permission_expansion_denial(
                    &item_id,
                )?));
            }
            let effective = validate_generated_follow_up_plan_document_in_repo(
                &task.supervisor_plan,
                Some(repo),
            )?;
            let plan_file = generated_plan_file(repo, &task.supervisor_plan)?;
            #[cfg(test)]
            run_before_generated_follow_up_plan_load_hook(plan_file.path());
            if plan_file.verify().is_err() {
                return Ok(FollowUpPreparation::Refused(permission_expansion_denial(
                    &item_id,
                )?));
            }
            let Some(reloaded) =
                load_exact_generated_plan_file(plan_file.path(), &task.supervisor_plan, repo)?
            else {
                return Ok(FollowUpPreparation::Refused(permission_expansion_denial(
                    &item_id,
                )?));
            };
            if reloaded.plan != effective {
                bail!("generated follow-up ordinary plan file changed before dispatch");
            }
            if plan_file.verify().is_err() {
                return Ok(FollowUpPreparation::Refused(permission_expansion_denial(
                    &item_id,
                )?));
            }
            if observe_caller_cancellation(caller_cancellation, cancellation_observed) {
                return Ok(FollowUpPreparation::Cancelled);
            }
            let taxonomy_decision = autonomous_decision_for_supervisor_child_dispatch();
            if let Some(gate_id) = taxonomy_decision.gate_id() {
                let effective_paths = reloaded
                    .plan
                    .assignments
                    .iter()
                    .flat_map(|assignment| assignment.assigned_paths.iter().cloned())
                    .collect::<Vec<_>>();
                return Ok(FollowUpPreparation::Refused(
                    GateDenial::from_approval_review(
                        &item_id,
                        gate_id,
                        ApprovalReviewDenial::HumanReviewRequired,
                        effective_paths,
                    )?,
                ));
            }
            if let Some(denial) = before_dispatch(&reloaded.plan)? {
                return Ok(FollowUpPreparation::Refused(denial));
            }

            // These are the last effectful-path checks. They run after the
            // full loader and caller-specific profile callback, immediately
            // before the durable dispatch-start marker and subordinate call.
            if primary_worktree_snapshot_sha256(repo, SupervisorExecutionRuntime::Verified)?
                != primary_baseline
            {
                return Ok(FollowUpPreparation::Refused(primary_integrity_denial(
                    &item_id,
                )?));
            }
            match retention_binding_matches(retention, &queue) {
                Ok(true) => {}
                Ok(false) => {
                    return Ok(FollowUpPreparation::Refused(permission_expansion_denial(
                        &item_id,
                    )?));
                }
                Err(error) => {
                    return Ok(FollowUpPreparation::EnvironmentFailed(
                        retention_probe_failure(&error),
                    ));
                }
            }
            if observe_caller_cancellation(caller_cancellation, cancellation_observed) {
                return Ok(FollowUpPreparation::Cancelled);
            }
            Ok(FollowUpPreparation::Ready {
                plan_file: Box::new(plan_file),
                loaded: Box::new(reloaded),
            })
        })();
        let (plan_file, reloaded) = match preparation {
            Ok(FollowUpPreparation::Ready { plan_file, loaded }) => (plan_file, *loaded),
            Ok(FollowUpPreparation::Refused(denial)) => {
                if graph_mode {
                    record_graph_preparation_diagnostics(
                        &mut queue,
                        lease_driver
                            .as_mut()
                            .expect("graph mode requires lease driver"),
                        &item_id,
                        Some(denial.clone()),
                        Vec::new(),
                    )?;
                } else {
                    queue.release_before_dispatch(&item_id, Some(denial.clone()), Vec::new())?;
                }
                cascade_gate_denials.push(denial);
                cascade_success = false;
                break;
            }
            Ok(FollowUpPreparation::Cancelled) => {
                if graph_mode {
                    record_graph_preparation_diagnostics(
                        &mut queue,
                        lease_driver
                            .as_mut()
                            .expect("graph mode requires lease driver"),
                        &item_id,
                        None,
                        Vec::new(),
                    )?;
                } else {
                    queue.release_before_dispatch(&item_id, None, Vec::new())?;
                }
                cascade_success = false;
                break;
            }
            Ok(FollowUpPreparation::EnvironmentFailed(failure)) => {
                if graph_mode {
                    record_graph_preparation_diagnostics(
                        &mut queue,
                        lease_driver
                            .as_mut()
                            .expect("graph mode requires lease driver"),
                        &item_id,
                        None,
                        vec![failure.clone()],
                    )?;
                } else {
                    queue.release_before_dispatch(&item_id, None, vec![failure.clone()])?;
                }
                cascade_environment_failures.push(failure);
                cascade_success = false;
                #[cfg(test)]
                record_queue_test_observation(
                    "environment_failed",
                    &queue,
                    authenticated_child_dispatch_started_count,
                );
                break;
            }
            Err(error) => {
                if graph_mode {
                    record_graph_preparation_diagnostics(
                        &mut queue,
                        lease_driver
                            .as_mut()
                            .expect("graph mode requires lease driver"),
                        &item_id,
                        None,
                        Vec::new(),
                    )?;
                    return Err(error.context(
                        "generated follow-up preparation failed before durable dispatch start",
                    ));
                }
                // No dispatch marker exists yet, so an injected crash or
                // validation/read error can be made explicitly retryable.
                queue.release_before_dispatch(&item_id, None, Vec::new())?;
                return Err(error.context(
                    "generated follow-up preparation failed before durable dispatch start",
                ));
            }
        };
        let started = if graph_mode {
            let driver = lease_driver
                .as_mut()
                .expect("graph mode requires lease driver");
            driver.claim_prepared(&mut queue, &item_id)?;
            if primary_worktree_snapshot_sha256(repo, SupervisorExecutionRuntime::Verified)?
                != primary_baseline
            {
                let denial = primary_integrity_denial(&item_id)?;
                record_graph_preparation_diagnostics(
                    &mut queue,
                    driver,
                    &item_id,
                    Some(denial.clone()),
                    Vec::new(),
                )?;
                cascade_gate_denials.push(denial);
                cascade_success = false;
                break;
            }
            match retention_binding_matches(retention, &queue) {
                Ok(true) => {}
                Ok(false) => {
                    let denial = permission_expansion_denial(&item_id)?;
                    record_graph_preparation_diagnostics(
                        &mut queue,
                        driver,
                        &item_id,
                        Some(denial.clone()),
                        Vec::new(),
                    )?;
                    cascade_gate_denials.push(denial);
                    cascade_success = false;
                    break;
                }
                Err(error) => {
                    let failure = retention_probe_failure(&error);
                    record_graph_preparation_diagnostics(
                        &mut queue,
                        driver,
                        &item_id,
                        None,
                        vec![failure.clone()],
                    )?;
                    cascade_environment_failures.push(failure);
                    cascade_success = false;
                    break;
                }
            }
            if observe_caller_cancellation(caller_cancellation, cancellation_observed) {
                record_graph_preparation_diagnostics(
                    &mut queue,
                    driver,
                    &item_id,
                    None,
                    Vec::new(),
                )?;
                cascade_success = false;
                break;
            }
            driver.mark_effect_started(&mut queue, &item_id)?
        } else {
            queue.mark_dispatch_started(&item_id)?
        };
        #[cfg(test)]
        record_queue_test_observation(
            "dispatch_started",
            &queue,
            authenticated_child_dispatch_started_count,
        );
        #[cfg(test)]
        if take_interrupt_after_follow_up_dispatch_started() {
            let denial = ambiguous_dispatch_denial(&item_id)?;
            leased_execution::hold_ambiguous(&mut queue, &item_id, Some(denial), Vec::new())?;
            record_queue_test_observation(
                "held_ambiguous",
                &queue,
                authenticated_child_dispatch_started_count,
            );
            bail!("injected interruption after durable generated follow-up ambiguous hold");
        }
        let subordinate_run_id = RunId::new(
            started
                .subordinate_run_id
                .as_deref()
                .context("durable generated follow-up dispatch has no subordinate run id")?,
        )?;
        let subordinate_options = SupervisorRunOptions {
            repo: repo.to_path_buf(),
            plan_file: plan_file.path().to_path_buf(),
            run_id: subordinate_run_id.clone(),
            parent_node: Some(supervisor_template.run_id.as_str().to_string()),
            codex_bin: supervisor_template.codex_bin.clone(),
            runtime: supervisor_template.runtime,
            allow_dirty_primary: supervisor_template.allow_dirty_primary,
            allow_live_run_collision: supervisor_template.allow_live_run_collision,
            development_codex_network: supervisor_template.development_codex_network,
            admission_overrides: supervisor_template.admission_overrides,
            budget_overrides: supervisor_template.budget_overrides,
            budget_max_duration_seconds: supervisor_template.budget_max_duration_seconds,
            machine_global_retention: Some(retention.clone()),
        };
        let _runtime_executable_guard = super::runtime_executables::bind_subordinate(
            repo,
            &supervisor_template.run_id,
            &subordinate_run_id,
        )?;
        let result = if graph_mode {
            let driver = lease_driver
                .as_ref()
                .expect("graph mode requires lease driver");
            leased_execution::with_heartbeat(
                &mut queue,
                driver,
                &item_id,
                |heartbeat_cancellation| {
                    let heartbeat_observed = AtomicBool::new(false);
                    let monitored_runner = |command: &ExternalAgentCommand,
                                        scheduler_cancellation: &ProcessCancellation,
                                        review: Option<ExternalPreActionReviewRuntime<'_>>| {
                    let run = || {
                        run_with_caller_process_cancellation(
                            heartbeat_cancellation,
                            scheduler_cancellation,
                            &heartbeat_observed,
                            || external_runner(command, scheduler_cancellation, review),
                        )
                    };
                    match caller_cancellation {
                        Some(caller) => run_with_caller_process_cancellation(
                            caller,
                            scheduler_cancellation,
                            cancellation_observed,
                            run,
                        ),
                        None => run(),
                    }
                };
                    run_follow_up_supervisor_loaded_plan(
                        subordinate_options,
                        reloaded,
                        invocation.concurrency_policy,
                        invocation.runtime_catalog,
                        &monitored_runner,
                    )
                },
            )
        } else {
            run_follow_up_supervisor_loaded_plan(
                subordinate_options,
                reloaded,
                invocation.concurrency_policy,
                invocation.runtime_catalog,
                external_runner,
            )
        };
        #[cfg(test)]
        interrupt_after_authenticated_follow_up_child_start(repo, &subordinate_run_id)?;
        // The loader no longer needs the private file once the ordinary call
        // returns; keeping the handle alive across the call prevents path reuse.
        plan_file.verify()?;
        match result {
            Ok(report) => {
                let child_started = match observe_and_acknowledge(
                    repo,
                    &mut queue,
                    graph_mode,
                    &item_id,
                    &subordinate_run_id,
                    &report,
                )? {
                    FinalizedTerminalTransition::Acknowledged { child_started } => child_started,
                    FinalizedTerminalTransition::PlanMismatch(denial) => {
                        cascade_gate_denials.push(denial);
                        cascade_success = false;
                        break;
                    }
                };
                if child_started {
                    authenticated_child_dispatch_started_count =
                        authenticated_child_dispatch_started_count
                            .checked_add(1)
                            .context("generated follow-up dispatch evidence count overflowed")?;
                }
                #[cfg(test)]
                record_queue_test_observation(
                    "acknowledged_terminal",
                    &queue,
                    authenticated_child_dispatch_started_count,
                );
                cascade_gate_denials.extend(report.gate_denials.iter().cloned());
                if !report.generated_follow_up_tasks.is_empty() {
                    cascade_gate_denials.push(permission_expansion_denial(&item_id)?);
                    cascade_success = false;
                }
                cascade_success &= report.success;
                follow_up_reports.push(report);
                if !cascade_gate_denials.is_empty() {
                    break;
                }
            }
            Err(_error) => match subordinate_reconciliation(repo, &subordinate_run_id)? {
                SubordinateReconciliation::Finalized(report) => {
                    let child_started = match observe_and_acknowledge(
                        repo,
                        &mut queue,
                        graph_mode,
                        &item_id,
                        &subordinate_run_id,
                        &report,
                    )? {
                        FinalizedTerminalTransition::Acknowledged { child_started } => {
                            child_started
                        }
                        FinalizedTerminalTransition::PlanMismatch(denial) => {
                            cascade_gate_denials.push(denial);
                            cascade_success = false;
                            break;
                        }
                    };
                    if child_started {
                        authenticated_child_dispatch_started_count =
                            authenticated_child_dispatch_started_count
                                .checked_add(1)
                                .context(
                                    "generated follow-up dispatch evidence count overflowed",
                                )?;
                    }
                    #[cfg(test)]
                    record_queue_test_observation(
                        "acknowledged_terminal",
                        &queue,
                        authenticated_child_dispatch_started_count,
                    );
                    cascade_gate_denials.extend(report.gate_denials.iter().cloned());
                    cascade_success &=
                        report.success && report.generated_follow_up_tasks.is_empty();
                    if !report.generated_follow_up_tasks.is_empty() {
                        cascade_gate_denials.push(permission_expansion_denial(&item_id)?);
                    }
                    follow_up_reports.push(*report);
                }
                SubordinateReconciliation::Active
                | SubordinateReconciliation::RetryableStatusRead => {
                    cascade_gate_denials.push(ambiguous_dispatch_denial(&item_id)?);
                    cascade_success = false;
                    break;
                }
                SubordinateReconciliation::Ambiguous => {
                    let denial = ambiguous_dispatch_denial(&item_id)?;
                    leased_execution::hold_ambiguous(
                        &mut queue,
                        &item_id,
                        Some(denial.clone()),
                        Vec::new(),
                    )?;
                    cascade_gate_denials.push(denial);
                    cascade_success = false;
                    break;
                }
            },
        }
        if graph_mode {
            advance_licensed_follow_up_graph(&mut queue)?;
        }
        if !cascade_success {
            // A failed/refused generated subordinate never authorizes a later
            // sibling effect. Remaining work stays durably Enqueued for an
            // explicit later reconciliation decision.
            break;
        }
    }

    let final_primary =
        primary_worktree_snapshot_sha256(repo, SupervisorExecutionRuntime::Verified)?;
    let follow_up_primary_worktree_untouched = final_primary == primary_baseline;
    if !follow_up_primary_worktree_untouched {
        cascade_gate_denials.push(primary_integrity_denial(source_report.run_id.as_str())?);
        cascade_success = false;
    }
    if graph_mode {
        advance_licensed_follow_up_graph(&mut queue)?;
    }
    let queue_summary = queue.summary();
    cascade_success &= queue_summary.acknowledged_terminal == queue_summary.capacity
        && queue_summary.enqueued == 0
        && queue_summary.claimed == 0
        && queue_summary.dispatch_started == 0
        && queue_summary.dispatch_observed == 0
        && queue_summary.held_ambiguous == 0;
    if graph_mode {
        let graph_success = queue
            .snapshot()
            .graph()
            .and_then(|graph| graph.termination())
            == Some(GraphTermination::Success);
        cascade_success &= graph_success;
    }
    Ok(SupervisorCascadeOutcome {
        source_report,
        follow_up_cascade_version: FOLLOW_UP_CASCADE_VERSION,
        follow_up_cascade_success: cascade_success,
        follow_up_primary_worktree_untouched: Some(follow_up_primary_worktree_untouched),
        follow_up_queue: Some(SupervisorFollowUpQueueSummary {
            queue_instance_id: queue_summary.queue_instance_id,
            source_supervisor_run_id: queue_summary.source_supervisor_run_id,
            enqueue_committed: queue.snapshot().enqueue_committed(),
            item_count: queue_summary.capacity,
            pending_count: queue_summary.enqueued,
            claimed_count: queue_summary.claimed,
            dispatch_started_count: queue_summary.dispatch_started,
            dispatch_observed_count: queue_summary.dispatch_observed,
            acknowledged_terminal_count: queue_summary.acknowledged_terminal,
            held_ambiguous_count: queue_summary.held_ambiguous,
            authenticated_child_dispatch_started_count,
        }),
        follow_up_reports,
        follow_up_gate_denials: cascade_gate_denials,
        follow_up_environment_failures: cascade_environment_failures,
    })
}

fn retention_probe_failure(error: &anyhow::Error) -> EnvironmentFailure {
    let diagnostic = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(|error| format!("I/O error kind {:?}", error.kind()))
        .unwrap_or_else(|| "content or identity validation failed".to_string());
    EnvironmentFailure::probe_failed(format!(
        "machine-global retention config probe failed before generated follow-up dispatch: {diagnostic}"
    ))
}

pub(crate) fn generated_follow_up_dispatch_evidence_after_cascade_error(
    repo: &Path,
    pre_dispatch_source_plan_sha256: &str,
    source_supervisor_run_id: &RunId,
    outer_command_run_id: &RunId,
) -> Result<GeneratedFollowUpDispatchEvidence> {
    let (source_plan_sha256, source_lifecycle_observed) =
        match supervisor_status(repo, source_supervisor_run_id.clone()) {
            Ok(status) if status.lifecycle == SupervisorRunLifecycle::Finalized => {
                let finalized = status
                    .final_report
                    .context("finalized cascade source has no authenticated final report")?;
                // Queue creation consumes only generated tasks from the finalized source.
                // An authenticated empty set proves that this source could not have opened
                // or started a generated follow-up queue, even when an earlier supervisor
                // preflight failed before persisting the normalized plan artifact.
                if finalized.generated_follow_up_tasks.is_empty() {
                    return Ok(GeneratedFollowUpDispatchEvidence::NoDurableDispatchStart);
                }
                let reader = ArtifactRunReader::open(
                    repo,
                    RunArtifactFamily::Supervise,
                    source_supervisor_run_id,
                )
                .context("finalized cascade source artifact is not authenticated")?;
                let plan_bytes = reader
                    .read("assignments/supervisor-plan.json")
                    .context("finalized cascade source has no authenticated normalized plan")?;
                let plan_text = String::from_utf8(plan_bytes)
                    .context("authenticated cascade source plan is not UTF-8")?;
                let loaded = parse_supervisor_plan_with_consultant_in_repo(&plan_text, Some(repo))?;
                (
                    normalized_supervisor_plan_sha256(
                        &loaded.plan,
                        &loaded.consultant,
                        &loaded.assignment_metadata,
                        &loaded.plan_metadata,
                    )?,
                    true,
                )
            }
            Ok(_) => {
                // Queue creation is strictly after a finalized source return.
                return Ok(GeneratedFollowUpDispatchEvidence::NoDurableDispatchStart);
            }
            Err(_) => (pre_dispatch_source_plan_sha256.to_string(), false),
        };
    let authenticator = repository_authenticator_key_only(repo)?;
    let Some(snapshot) = GeneratedFollowUpQueue::inspect_existing_for_source_execution(
        authenticator,
        source_supervisor_run_id.as_str(),
        &source_plan_sha256,
    )?
    else {
        return Ok(if source_lifecycle_observed {
            GeneratedFollowUpDispatchEvidence::NoDurableDispatchStart
        } else {
            GeneratedFollowUpDispatchEvidence::DurableDispatchStart {
                observation: RoleUsageObservation::NotProcessObservable,
            }
        });
    };
    let source = snapshot.source();
    if source.outer_entrypoint() != GeneratedFollowUpQueueEntrypoint::AutopilotRun
        || source.outer_command_run_id() != outer_command_run_id.as_str()
    {
        bail!("generated follow-up error evidence belongs to a different outer command");
    }

    let mut authenticated_start = false;
    let mut started_but_not_process_observable = false;
    for item in snapshot.items().values() {
        if matches!(
            item.phase(),
            GeneratedFollowUpQueuePhase::Enqueued | GeneratedFollowUpQueuePhase::Claimed
        ) {
            continue;
        }
        let subordinate_run_id = RunId::new(
            item.subordinate_run_id()
                .context("durably started generated follow-up has no subordinate run id")?,
        )?;
        match authenticated_child_dispatch_started(repo, &subordinate_run_id) {
            Ok(true) => authenticated_start = true,
            Ok(false) | Err(_) => started_but_not_process_observable = true,
        }
    }
    if authenticated_start {
        Ok(GeneratedFollowUpDispatchEvidence::DurableDispatchStart {
            observation: RoleUsageObservation::SupervisorAggregate,
        })
    } else if started_but_not_process_observable {
        Ok(GeneratedFollowUpDispatchEvidence::DurableDispatchStart {
            observation: RoleUsageObservation::NotProcessObservable,
        })
    } else {
        Ok(GeneratedFollowUpDispatchEvidence::NoDurableDispatchStart)
    }
}

pub(crate) fn normalized_supervisor_plan_file_sha256(path: &Path, repo: &Path) -> Result<String> {
    let loaded = load_supervisor_plan_file_with_consultant(path, Some(repo))?;
    normalized_supervisor_plan_sha256(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )
}

fn run_follow_up_supervisor_loaded_plan(
    options: SupervisorRunOptions,
    loaded: LoadedSupervisorPlan,
    concurrency_policy: SupervisorConcurrencyPolicy,
    runtime_catalog: FollowUpRuntimeCatalog,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<SupervisorFinalReport> {
    let max_concurrent_children = concurrency_policy.resolve(HostProcessCapacity::measured());
    validate_max_concurrent_children(max_concurrent_children)?;
    let repo = discover_repo_root(&options.repo)?;
    let manager = WorktreeManager::new(&repo);
    let cleanliness = manager.acquire_repository_cleanliness()?;
    let runtime_model_catalog = match runtime_catalog {
        FollowUpRuntimeCatalog::Production => {
            super::plan_api::validate_plan_storage_pre_dispatch(&loaded, &options, true)?;
            admit_production_supervisor_catalog_preflight_grant(&options, &repo)
                .and_then(|grant| RuntimeModelCatalog::for_supervisor(&options, &repo, grant))
        }
        #[cfg(test)]
        FollowUpRuntimeCatalog::Injected => {
            Ok(test_runtime_model_catalog(&loaded.plan, options.runtime)?)
        }
    };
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

fn authenticated_outer_command_run_id(
    queue: &GeneratedFollowUpQueue,
    outer_command_run_id: &RunId,
) -> Result<RunId> {
    let authenticated = queue.snapshot().source().outer_command_run_id();
    if authenticated != outer_command_run_id.as_str() {
        bail!("generated follow-up cascade outer command run id does not match authenticated queue source");
    }
    RunId::new(authenticated)
}

fn follow_up_dispatch_unresolved(
    queue: &GeneratedFollowUpQueue,
    graph_mode: bool,
    driver: Option<&FollowUpLeaseDriver>,
) -> bool {
    for item in queue.snapshot().items().values() {
        match item.phase() {
            GeneratedFollowUpQueuePhase::DispatchStarted
            | GeneratedFollowUpQueuePhase::DispatchObserved
            | GeneratedFollowUpQueuePhase::HeldAmbiguous => return true,
            GeneratedFollowUpQueuePhase::Claimed => {
                if graph_mode {
                    if let Some(driver) = driver {
                        if !driver.owns_claim(queue, item.item_id()) {
                            return true;
                        }
                    } else {
                        return true;
                    }
                } else {
                    return true;
                }
            }
            GeneratedFollowUpQueuePhase::Enqueued
            | GeneratedFollowUpQueuePhase::AcknowledgedTerminal => {}
        }
    }
    false
}

fn graph_dispatch_pending_item_ids(
    queue: &GeneratedFollowUpQueue,
    driver: Option<&FollowUpLeaseDriver>,
) -> Result<Vec<String>> {
    let pending = queue
        .snapshot()
        .pending_item_ids()
        .into_iter()
        .collect::<BTreeSet<_>>();
    let mut ordered = Vec::new();
    for item_id in queue.snapshot().items().keys() {
        if pending.contains(item_id.as_str()) {
            ordered.push(item_id.clone());
            continue;
        }
        let item = queue
            .snapshot()
            .item(item_id)
            .context("generated follow-up queue item disappeared during pending admission")?;
        if item.phase() == GeneratedFollowUpQueuePhase::Claimed
            && driver.is_some_and(|driver| driver.owns_claim(queue, item_id))
        {
            ordered.push(item_id.clone());
        }
    }
    Ok(ordered)
}

fn record_graph_preparation_diagnostics(
    queue: &mut GeneratedFollowUpQueue,
    driver: &mut FollowUpLeaseDriver,
    item_id: &str,
    gate_denial: Option<GateDenial>,
    environment_failures: Vec<EnvironmentFailure>,
) -> Result<()> {
    let phase = queue
        .snapshot()
        .item(item_id)
        .context("generated follow-up item disappeared during preparation diagnostics")?
        .phase();
    match phase {
        GeneratedFollowUpQueuePhase::Enqueued => {
            queue.record_preparation_while_enqueued(item_id, gate_denial, environment_failures)?;
        }
        GeneratedFollowUpQueuePhase::Claimed => {
            let proof = driver.claim_prepared(queue, item_id)?;
            queue.record_leased_preparation(item_id, proof, gate_denial, environment_failures)?;
        }
        _ => {
            bail!("graph follow-up preparation diagnostics require enqueued or owned claimed state")
        }
    }
    Ok(())
}

fn retention_binding_matches(
    retention: &MachineGlobalRetentionBinding,
    queue: &GeneratedFollowUpQueue,
) -> Result<bool> {
    // Both exact config contents and stable file identity are represented in
    // this digest. Reconstructing it from the inherited binding prevents a
    // generated round from bypassing the machine-global retention boundary.
    let observed = GeneratedFollowUpRetentionBinding::from_machine_global(retention)?;
    Ok(observed.binding_sha256() == queue.snapshot().source().retention_binding_sha256())
}

fn reconcile_started_items(
    repo: &Path,
    queue: &mut GeneratedFollowUpQueue,
    graph_mode: bool,
    reports: &mut Vec<SupervisorFinalReport>,
    authenticated_dispatches: &mut usize,
    cascade_success: &mut bool,
    cascade_gate_denials: &mut Vec<GateDenial>,
) -> Result<()> {
    let items = queue
        .snapshot()
        .items()
        .values()
        .map(|item| {
            (
                item.item_id().to_string(),
                item.phase(),
                item.subordinate_run_id().map(str::to_string),
                item.last_gate_denial().cloned(),
            )
        })
        .collect::<Vec<_>>();
    for (item_id, phase, subordinate_run_id, prior_gate_denial) in items {
        match phase {
            GeneratedFollowUpQueuePhase::DispatchStarted => {
                let run_id = RunId::new(
                    subordinate_run_id
                        .as_deref()
                        .context("started generated follow-up has no subordinate run id")?,
                )?;
                match subordinate_reconciliation(repo, &run_id)? {
                    SubordinateReconciliation::Finalized(report) => {
                        let child_started = match observe_and_acknowledge(
                            repo, queue, graph_mode, &item_id, &run_id, &report,
                        )? {
                            FinalizedTerminalTransition::Acknowledged { child_started } => {
                                child_started
                            }
                            FinalizedTerminalTransition::PlanMismatch(denial) => {
                                cascade_gate_denials.push(denial);
                                *cascade_success = false;
                                continue;
                            }
                        };
                        if child_started {
                            *authenticated_dispatches =
                                authenticated_dispatches.checked_add(1).context(
                                    "generated follow-up dispatch evidence count overflowed",
                                )?;
                        }
                        #[cfg(test)]
                        record_queue_test_observation(
                            "acknowledged_terminal",
                            queue,
                            *authenticated_dispatches,
                        );
                        cascade_gate_denials.extend(report.gate_denials.iter().cloned());
                        if !report.generated_follow_up_tasks.is_empty() {
                            cascade_gate_denials.push(permission_expansion_denial(&item_id)?);
                        }
                        *cascade_success &=
                            report.success && report.generated_follow_up_tasks.is_empty();
                        reports.push(*report);
                    }
                    SubordinateReconciliation::Active
                    | SubordinateReconciliation::RetryableStatusRead => {
                        if authenticated_child_dispatch_started(repo, &run_id)? {
                            *authenticated_dispatches =
                                authenticated_dispatches.checked_add(1).context(
                                    "generated follow-up dispatch evidence count overflowed",
                                )?;
                        }
                        cascade_gate_denials.push(ambiguous_dispatch_denial(&item_id)?);
                        *cascade_success = false;
                    }
                    SubordinateReconciliation::Ambiguous => {
                        if authenticated_child_dispatch_started(repo, &run_id)? {
                            *authenticated_dispatches =
                                authenticated_dispatches.checked_add(1).context(
                                    "generated follow-up dispatch evidence count overflowed",
                                )?;
                        }
                        let denial = ambiguous_dispatch_denial(&item_id)?;
                        leased_execution::hold_ambiguous(
                            queue,
                            &item_id,
                            Some(denial.clone()),
                            Vec::new(),
                        )?;
                        cascade_gate_denials.push(denial);
                        *cascade_success = false;
                    }
                }
            }
            GeneratedFollowUpQueuePhase::DispatchObserved => {
                let run_id = RunId::new(
                    subordinate_run_id
                        .as_deref()
                        .context("observed generated follow-up has no subordinate run id")?,
                )?;
                if let Some(report) = conclusive_finalized_report(repo, &run_id)? {
                    let child_started = match observe_and_acknowledge(
                        repo, queue, graph_mode, &item_id, &run_id, &report,
                    )? {
                        FinalizedTerminalTransition::Acknowledged { child_started } => {
                            child_started
                        }
                        FinalizedTerminalTransition::PlanMismatch(denial) => {
                            cascade_gate_denials.push(denial);
                            *cascade_success = false;
                            continue;
                        }
                    };
                    if child_started {
                        *authenticated_dispatches = authenticated_dispatches
                            .checked_add(1)
                            .context("generated follow-up dispatch evidence count overflowed")?;
                    }
                    #[cfg(test)]
                    record_queue_test_observation(
                        "acknowledged_terminal",
                        queue,
                        *authenticated_dispatches,
                    );
                    cascade_gate_denials.extend(report.gate_denials.iter().cloned());
                    *cascade_success &=
                        report.success && report.generated_follow_up_tasks.is_empty();
                    if !report.generated_follow_up_tasks.is_empty() {
                        cascade_gate_denials.push(permission_expansion_denial(&item_id)?);
                    }
                    reports.push(report);
                } else {
                    if authenticated_child_dispatch_started(repo, &run_id)? {
                        *authenticated_dispatches = authenticated_dispatches
                            .checked_add(1)
                            .context("generated follow-up dispatch evidence count overflowed")?;
                    }
                    cascade_gate_denials.push(ambiguous_dispatch_denial(&item_id)?);
                    *cascade_success = false;
                }
            }
            GeneratedFollowUpQueuePhase::HeldAmbiguous => {
                let run_id = RunId::new(
                    subordinate_run_id
                        .as_deref()
                        .context("held generated follow-up has no subordinate run id")?,
                )?;
                match subordinate_reconciliation(repo, &run_id)? {
                    SubordinateReconciliation::Finalized(report) => {
                        let child_started = match observe_and_acknowledge(
                            repo, queue, graph_mode, &item_id, &run_id, &report,
                        )? {
                            FinalizedTerminalTransition::Acknowledged { child_started } => {
                                child_started
                            }
                            FinalizedTerminalTransition::PlanMismatch(denial) => {
                                cascade_gate_denials.push(denial);
                                *cascade_success = false;
                                continue;
                            }
                        };
                        if child_started {
                            *authenticated_dispatches =
                                authenticated_dispatches.checked_add(1).context(
                                    "generated follow-up dispatch evidence count overflowed",
                                )?;
                        }
                        #[cfg(test)]
                        record_queue_test_observation(
                            "acknowledged_terminal",
                            queue,
                            *authenticated_dispatches,
                        );
                        cascade_gate_denials.extend(report.gate_denials.iter().cloned());
                        if !report.generated_follow_up_tasks.is_empty() {
                            cascade_gate_denials.push(permission_expansion_denial(&item_id)?);
                        }
                        *cascade_success &=
                            report.success && report.generated_follow_up_tasks.is_empty();
                        reports.push(*report);
                    }
                    SubordinateReconciliation::Active
                    | SubordinateReconciliation::Ambiguous
                    | SubordinateReconciliation::RetryableStatusRead => {
                        if authenticated_child_dispatch_started(repo, &run_id)? {
                            *authenticated_dispatches =
                                authenticated_dispatches.checked_add(1).context(
                                    "generated follow-up dispatch evidence count overflowed",
                                )?;
                        }
                        cascade_gate_denials.push(match prior_gate_denial {
                            Some(denial) => denial,
                            None => ambiguous_dispatch_denial(&item_id)?,
                        });
                        *cascade_success = false;
                    }
                }
            }
            GeneratedFollowUpQueuePhase::AcknowledgedTerminal => {
                let run_id = RunId::new(
                    subordinate_run_id
                        .as_deref()
                        .context("acknowledged generated follow-up has no subordinate run id")?,
                )?;
                if let Some(report) = conclusive_finalized_report(repo, &run_id)? {
                    let queued_plan = &queue
                        .snapshot()
                        .item(&item_id)
                        .context("acknowledged generated follow-up item disappeared")?
                        .task()
                        .supervisor_plan;
                    if !authenticated_subordinate_plan_matches(repo, &run_id, queued_plan, &report)?
                    {
                        cascade_gate_denials.push(permission_expansion_denial(&item_id)?);
                        *cascade_success = false;
                        continue;
                    }
                    if authenticated_child_dispatch_started(repo, &run_id)? {
                        *authenticated_dispatches = authenticated_dispatches
                            .checked_add(1)
                            .context("generated follow-up dispatch evidence count overflowed")?;
                    }
                    cascade_gate_denials.extend(report.gate_denials.iter().cloned());
                    *cascade_success &=
                        report.success && report.generated_follow_up_tasks.is_empty();
                    if !report.generated_follow_up_tasks.is_empty() {
                        cascade_gate_denials.push(permission_expansion_denial(&item_id)?);
                    }
                    reports.push(report);
                } else {
                    cascade_gate_denials.push(ambiguous_dispatch_denial(&item_id)?);
                    *cascade_success = false;
                }
            }
            GeneratedFollowUpQueuePhase::Enqueued | GeneratedFollowUpQueuePhase::Claimed => {}
        }
    }
    Ok(())
}

enum FinalizedTerminalTransition {
    Acknowledged { child_started: bool },
    PlanMismatch(GateDenial),
}

enum SubordinateReconciliation {
    Finalized(Box<SupervisorFinalReport>),
    Active,
    Ambiguous,
    RetryableStatusRead,
}

fn subordinate_reconciliation(repo: &Path, run_id: &RunId) -> Result<SubordinateReconciliation> {
    let Ok(status) = supervisor_status(repo, run_id.clone()) else {
        // Preserve DispatchStarted so a later invocation can retry the
        // authenticated status read. A transient read failure is not evidence
        // that the external effect is permanently ambiguous.
        return Ok(SubordinateReconciliation::RetryableStatusRead);
    };
    match status.lifecycle {
        SupervisorRunLifecycle::Finalized => status
            .final_report
            .map(Box::new)
            .map(SubordinateReconciliation::Finalized)
            .context("finalized generated follow-up has no authenticated report"),
        SupervisorRunLifecycle::Resumable | SupervisorRunLifecycle::Interrupted => {
            match resume_supervisor_run(repo, run_id.clone())?.final_report {
                Some(report) => Ok(SubordinateReconciliation::Finalized(Box::new(report))),
                None => Ok(SubordinateReconciliation::Ambiguous),
            }
        }
        SupervisorRunLifecycle::Active => Ok(SubordinateReconciliation::Active),
        SupervisorRunLifecycle::Uncertain => Ok(SubordinateReconciliation::Ambiguous),
    }
}

fn conclusive_finalized_report(
    repo: &Path,
    run_id: &RunId,
) -> Result<Option<SupervisorFinalReport>> {
    match subordinate_reconciliation(repo, run_id)? {
        SubordinateReconciliation::Finalized(report) => Ok(Some(*report)),
        SubordinateReconciliation::Active
        | SubordinateReconciliation::Ambiguous
        | SubordinateReconciliation::RetryableStatusRead => Ok(None),
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    use crate::supervise::tests::{artifact_test_final_report, injected_repository};

    #[test]
    fn subordinate_reconciliation_recovers_a_stale_checkpoint_head() {
        skip_without_containment!();
        let (_temp, repo) = injected_repository();
        let run_id = RunId::new("subordinate-stale-head").unwrap();
        let plan: SupervisorPlan = serde_json::from_value(json!({})).unwrap();
        let budget = RunBudgetLedger::new(RunBudgetLimits::default())
            .unwrap()
            .report()
            .unwrap();
        let writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "subordinate-recovery-test",
        )
        .unwrap();
        let mut checkpoint = SupervisorCheckpointWriter::create(
            &repo,
            SupervisorCheckpointPreparation::new(
                &run_id,
                &current_head_oid(&repo).unwrap(),
                normalized_supervisor_plan_sha256(
                    &plan,
                    &SupervisorConsultantPlan::default(),
                    &AssignmentMetadata::new(),
                    &SupervisorPlanMetadata::default(),
                )
                .unwrap(),
                1,
                &plan,
                writer.resume_binding().unwrap(),
                budget.clone(),
            ),
        )
        .unwrap();
        checkpoint
            .scheduler_closed(writer.resume_binding().unwrap(), budget.clone())
            .unwrap();
        let head = repo
            .join(".git/maco/state")
            .join(crate::state_journal::JOURNAL_ROOT_NAME)
            .join(run_id.as_str())
            .join(".head.json");
        let prior_head = fs::read(&head).unwrap();
        let mut report = artifact_test_final_report(&run_id);
        report.run_budget = Some(budget);
        checkpoint
            .final_report_planned(
                &report,
                &encode_final_report(&report).unwrap(),
                writer.resume_binding().unwrap(),
            )
            .unwrap();
        drop(checkpoint);
        drop(writer);
        fs::write(head, prior_head).unwrap();
        assert_eq!(
            supervisor_status(&repo, run_id.clone()).unwrap().lifecycle,
            SupervisorRunLifecycle::Interrupted
        );

        let SubordinateReconciliation::Finalized(recovered) =
            subordinate_reconciliation(&repo, &run_id).unwrap()
        else {
            panic!("recoverable subordinate must finalize without another dispatch");
        };
        assert_eq!(*recovered, report);
        ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id).unwrap();
    }
}

fn observe_and_acknowledge(
    repo: &Path,
    queue: &mut GeneratedFollowUpQueue,
    graph_mode: bool,
    item_id: &str,
    run_id: &RunId,
    report: &SupervisorFinalReport,
) -> Result<FinalizedTerminalTransition> {
    let item = queue
        .snapshot()
        .item(item_id)
        .context("finalized generated follow-up item disappeared")?;
    let phase = item.phase();
    if !authenticated_subordinate_plan_matches(repo, run_id, &item.task().supervisor_plan, report)?
    {
        let denial = permission_expansion_denial(item_id)?;
        if phase == GeneratedFollowUpQueuePhase::DispatchStarted {
            leased_execution::hold_ambiguous(queue, item_id, Some(denial.clone()), Vec::new())?;
        }
        return Ok(FinalizedTerminalTransition::PlanMismatch(denial));
    }
    let child_started = authenticated_child_dispatch_started(repo, run_id)?;
    let observation = GeneratedFollowUpDispatchObservation::new(
        run_id.as_str(),
        report.gate_denials.first().cloned(),
        report.environment_failures.clone(),
        Some(ExternalSideEffectState::Completed),
    )?;
    let authenticated = AuthenticatedGeneratedFollowUpTerminal {
        queue_instance_id: queue.snapshot().queue_instance_id().to_string(),
        item_id: item_id.to_string(),
        observation,
    };
    leased_execution::apply_terminal(queue, authenticated, report)?;
    if graph_mode {
        advance_licensed_follow_up_graph(queue)?;
    }
    Ok(FinalizedTerminalTransition::Acknowledged { child_started })
}

fn verify_authenticated_source_basis(
    repo: &Path,
    supplied: &LoadedSupervisorPlan,
    source: &SupervisorFinalReport,
    supplied_sha256: &str,
) -> Result<()> {
    let reader = ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, &source.run_id)
        .context("generated follow-up source is not an authenticated finalized run")?;
    let final_report_relative = RunArtifactFamily::Supervise.final_report_relative_path();
    let authenticated_report_bytes = reader
        .read(&final_report_relative)
        .context("generated follow-up source has no authenticated final report")?;
    let supplied_report_bytes = encode_final_report(source)?;
    let authenticated = read_supervisor_final_report(&reader)?;
    // The finalized bytes are the authenticated execution basis. Comparing
    // them with the same canonical encoder used by persistence covers every
    // report field without depending on whether serde's decode defaults are
    // structurally PartialEq-stable. The typed read above still rejects a
    // malformed report before any queue state is opened.
    if authenticated_report_bytes != supplied_report_bytes {
        bail!("supplied generated follow-up source report differs from the authenticated canonical final-report bytes");
    }
    if authenticated.run_id != source.run_id
        || authenticated.run_lifecycle != SupervisorRunLifecycle::Finalized
    {
        bail!("authenticated generated follow-up source report is not the expected finalized run");
    }
    // A finalized empty generated-task set is sufficient for the source-only
    // outcome. Runtime-catalog preflight failures intentionally finalize before
    // the normalized plan artifact exists, and there is no queue input to bind.
    if authenticated.generated_follow_up_tasks.is_empty() {
        return Ok(());
    }
    let plan_bytes = reader
        .read("assignments/supervisor-plan.json")
        .context("generated follow-up source has no authenticated normalized plan")?;
    let plan_text = String::from_utf8(plan_bytes)
        .context("authenticated generated follow-up source plan is not UTF-8")?;
    let authenticated_loaded =
        parse_supervisor_plan_with_consultant_in_repo(&plan_text, Some(repo))?;
    let authenticated_sha256 = normalized_supervisor_plan_sha256(
        &authenticated_loaded.plan,
        &authenticated_loaded.consultant,
        &authenticated_loaded.assignment_metadata,
        &authenticated_loaded.plan_metadata,
    )?;
    if &authenticated_loaded != supplied || authenticated_sha256 != supplied_sha256 {
        bail!("supplied generated follow-up source plan differs from its authenticated finalized plan");
    }
    Ok(())
}

fn authenticated_subordinate_plan_matches(
    repo: &Path,
    run_id: &RunId,
    queued: &GeneratedFollowUpSupervisorPlan,
    report: &SupervisorFinalReport,
) -> Result<bool> {
    let reader = ArtifactRunReader::open(repo, RunArtifactFamily::Supervise, run_id)
        .context("generated follow-up subordinate is not an authenticated finalized run")?;
    let report_bytes = reader
        .read(RunArtifactFamily::Supervise.final_report_relative_path())
        .context("generated follow-up subordinate has no authenticated final report")?;
    if report_bytes != encode_final_report(report)? {
        bail!("generated follow-up subordinate report differs from its authenticated finalized report");
    }
    let plan_bytes = reader
        .read("assignments/supervisor-plan.json")
        .context("generated follow-up subordinate has no authenticated normalized plan")?;
    let plan_text = String::from_utf8(plan_bytes)
        .context("authenticated generated follow-up subordinate plan is not UTF-8")?;
    let loaded = parse_supervisor_plan_with_consultant_in_repo(&plan_text, Some(repo))?;
    loaded_generated_plan_matches(&loaded, queued, Some(repo))
}

struct GeneratedPlanFile {
    file: tempfile::NamedTempFile,
    file_binding: crate::safe_state::RegularFileBindingGuard,
    state_binding: crate::repository_state::ConfinementStateBinding,
    directory: crate::safe_state::SafeRoot,
    #[cfg(target_os = "linux")]
    mount: u64,
}

impl GeneratedPlanFile {
    fn path(&self) -> &Path {
        self.file.path()
    }

    fn verify(&self) -> Result<()> {
        self.state_binding.verify()?;
        self.directory.verify()?;
        #[cfg(target_os = "linux")]
        self.directory.verify_linux_mount_id(self.mount)?;
        self.file_binding.verify()
    }
}

fn generated_plan_file(repo: &Path, plan: &impl Serialize) -> Result<GeneratedPlanFile> {
    let repository = crate::git_repository::open(repo)?;
    let state_binding = crate::repository_state::ConfinementStateBinding::bind(&repository)?;
    let selection = crate::repository_state::control_selection(repository.commondir())?;
    let context = crate::repository_state::RepositoryStateContext::open_existing(
        &repository,
        selection.as_ref(),
    )?;
    let directory = if selection
        .as_ref()
        .is_some_and(|selection| selection.root().is_some())
    {
        let context = context
            .as_ref()
            .context("external follow-up state binding is absent")?;
        context.revalidate()?;
        let path = context
            .worktree_state_path()
            .context("external follow-up worktree state binding is absent")?;
        crate::safe_state::SafeRoot::open_existing(path)?
    } else {
        crate::safe_state::SafeRoot::open_existing(repository.path())?
    };
    #[cfg(target_os = "linux")]
    let mount = directory.linux_mount_id()?;
    let mut file = tempfile::Builder::new()
        .prefix("mars-generated-follow-up-")
        .suffix(".json")
        .tempfile_in(directory.path())?;
    serde_json::to_writer(file.as_file_mut(), plan)?;
    file.as_file_mut().flush()?;
    file.as_file().sync_all()?;
    let max_bytes = file.as_file().metadata()?.len();
    let file_binding = crate::safe_state::RegularFileBindingGuard::bind(file.path(), max_bytes)?;
    let plan_file = GeneratedPlanFile {
        file,
        file_binding,
        state_binding,
        directory,
        #[cfg(target_os = "linux")]
        mount,
    };
    plan_file.verify()?;
    Ok(plan_file)
}

fn load_exact_generated_plan_file(
    path: &Path,
    generated: &GeneratedFollowUpSupervisorPlan,
    repo: &Path,
) -> Result<Option<LoadedSupervisorPlan>> {
    let loaded = load_supervisor_plan_file_with_consultant(path, Some(repo))?;
    if !loaded_generated_plan_matches(&loaded, generated, Some(repo))? {
        return Ok(None);
    }
    Ok(Some(loaded))
}

fn loaded_generated_plan_matches(
    loaded: &LoadedSupervisorPlan,
    generated: &GeneratedFollowUpSupervisorPlan,
    repo: Option<&Path>,
) -> Result<bool> {
    let encoded = serde_json::to_string(generated)
        .context("failed to encode the immutable queued generated follow-up plan")?;
    let expected = parse_supervisor_plan_with_consultant_in_repo(&encoded, repo)
        .context("immutable queued generated follow-up plan no longer parses")?;
    Ok(loaded == &expected)
}

#[cfg(test)]
type BeforeGeneratedFollowUpPlanLoadHook = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static BEFORE_GENERATED_FOLLOW_UP_PLAN_LOAD_HOOK: std::cell::RefCell<Option<BeforeGeneratedFollowUpPlanLoadHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn set_before_generated_follow_up_plan_load_hook(hook: impl FnMut(&Path) + 'static) {
    BEFORE_GENERATED_FOLLOW_UP_PLAN_LOAD_HOOK
        .with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
thread_local! {
    static INTERRUPT_AFTER_FOLLOW_UP_ENQUEUE: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn set_interrupt_after_follow_up_enqueue() {
    INTERRUPT_AFTER_FOLLOW_UP_ENQUEUE.with(|slot| slot.set(true));
}

#[cfg(test)]
fn interrupt_after_follow_up_enqueue() -> Result<()> {
    let interrupted = INTERRUPT_AFTER_FOLLOW_UP_ENQUEUE.with(|slot| slot.replace(false));
    if interrupted {
        bail!("injected interruption after durable generated follow-up enqueue");
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static INTERRUPT_AFTER_FOLLOW_UP_DISPATCH_STARTED: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn set_interrupt_after_follow_up_dispatch_started() {
    INTERRUPT_AFTER_FOLLOW_UP_DISPATCH_STARTED.with(|slot| slot.set(true));
}

#[cfg(test)]
fn take_interrupt_after_follow_up_dispatch_started() -> bool {
    INTERRUPT_AFTER_FOLLOW_UP_DISPATCH_STARTED.with(|slot| slot.replace(false))
}

#[cfg(test)]
thread_local! {
    static INTERRUPT_AFTER_AUTHENTICATED_FOLLOW_UP_CHILD_START: std::cell::Cell<bool> = const {
        std::cell::Cell::new(false)
    };
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn set_interrupt_after_authenticated_follow_up_child_start() {
    INTERRUPT_AFTER_AUTHENTICATED_FOLLOW_UP_CHILD_START.with(|slot| slot.set(true));
}

#[cfg(test)]
fn interrupt_after_authenticated_follow_up_child_start(repo: &Path, run_id: &RunId) -> Result<()> {
    let interrupted =
        INTERRUPT_AFTER_AUTHENTICATED_FOLLOW_UP_CHILD_START.with(|slot| slot.replace(false));
    if interrupted {
        if !authenticated_child_dispatch_started(repo, run_id)? {
            bail!("injected post-start interruption did not observe an authenticated child start");
        }
        bail!("injected interruption after authenticated generated follow-up child start");
    }
    Ok(())
}

#[cfg(test)]
fn run_before_generated_follow_up_plan_load_hook(path: &Path) {
    BEFORE_GENERATED_FOLLOW_UP_PLAN_LOAD_HOOK.with(|slot| {
        if let Some(mut hook) = slot.borrow_mut().take() {
            hook(path);
        }
    });
}

#[cfg(test)]
type GeneratedFollowUpQueueObserver = Box<dyn FnMut(GeneratedFollowUpQueueTestObservation)>;

#[cfg(test)]
thread_local! {
    static GENERATED_FOLLOW_UP_QUEUE_OBSERVER: std::cell::RefCell<Option<GeneratedFollowUpQueueObserver>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn set_generated_follow_up_queue_observer(
    observer: impl FnMut(GeneratedFollowUpQueueTestObservation) + 'static,
) {
    GENERATED_FOLLOW_UP_QUEUE_OBSERVER.with(|slot| *slot.borrow_mut() = Some(Box::new(observer)));
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn clear_generated_follow_up_queue_observer() {
    GENERATED_FOLLOW_UP_QUEUE_OBSERVER.with(|slot| *slot.borrow_mut() = None);
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn clear_follow_up_cascade_test_isolation() {
    BEFORE_GENERATED_FOLLOW_UP_PLAN_LOAD_HOOK.with(|slot| *slot.borrow_mut() = None);
    INTERRUPT_AFTER_FOLLOW_UP_ENQUEUE.with(|slot| slot.set(false));
    INTERRUPT_AFTER_FOLLOW_UP_DISPATCH_STARTED.with(|slot| slot.set(false));
    INTERRUPT_AFTER_AUTHENTICATED_FOLLOW_UP_CHILD_START.with(|slot| slot.set(false));
    clear_generated_follow_up_queue_observer();
}

#[cfg(test)]
fn record_queue_test_observation(
    label: &'static str,
    queue: &GeneratedFollowUpQueue,
    authenticated_child_dispatch_started_count: usize,
) {
    let summary = queue.summary();
    let item_ids = queue.snapshot().items().keys().cloned().collect();
    let subordinate_run_ids = queue
        .snapshot()
        .items()
        .values()
        .filter_map(|item| item.subordinate_run_id().map(str::to_string))
        .collect();
    let environment_failures = queue
        .snapshot()
        .items()
        .values()
        .flat_map(|item| item.last_environment_failures().iter().cloned())
        .collect();
    let observation = GeneratedFollowUpQueueTestObservation {
        label,
        queue_instance_id: summary.queue_instance_id.clone(),
        outer_entrypoint: summary.outer_entrypoint.as_str().to_string(),
        outer_command_run_id: summary.outer_command_run_id.clone(),
        item_ids,
        subordinate_run_ids,
        environment_failures,
        pending_count: summary.enqueued,
        claimed_count: summary.claimed,
        dispatch_started_count: summary.dispatch_started,
        dispatch_observed_count: summary.dispatch_observed,
        acknowledged_terminal_count: summary.acknowledged_terminal,
        held_ambiguous_count: summary.held_ambiguous,
        authenticated_child_dispatch_started_count,
    };
    GENERATED_FOLLOW_UP_QUEUE_OBSERVER.with(|slot| {
        if let Some(observer) = slot.borrow_mut().as_mut() {
            observer(observation);
        }
    });
}

fn primary_integrity_denial(correlation_id: &str) -> Result<GateDenial> {
    Ok(GateDenial::new(
        correlation_id,
        GateDenialReason::PrimaryIntegrityFailure,
        VerifiedGateContext::new(
            correlation_id,
            GateCheckSource::PrimaryIntegrity,
            std::iter::empty::<&Path>(),
        )?,
    )?)
}

fn ambiguous_dispatch_denial(correlation_id: &str) -> Result<GateDenial> {
    Ok(GateDenial::new(
        correlation_id,
        GateDenialReason::ExternalSideEffect {
            state: ExternalSideEffectState::Ambiguous,
        },
        VerifiedGateContext::new(
            correlation_id,
            GateCheckSource::ExternalSideEffect,
            std::iter::empty::<&Path>(),
        )?,
    )?)
}

fn permission_expansion_denial(correlation_id: &str) -> Result<GateDenial> {
    Ok(GateDenial::new(
        correlation_id,
        GateDenialReason::ApprovalReview {
            denial: crate::gate_denial::ApprovalReviewDenial::PermissionExpansion,
        },
        VerifiedGateContext::new(
            correlation_id,
            GateCheckSource::FutureApprovalReview,
            std::iter::empty::<&Path>(),
        )?,
    )?)
}

#[cfg(all(test, target_os = "linux"))]
mod external_plan_storage_tests {
    use super::*;
    use crate::{
        machine_global::{
            with_test_repository_state_selection, MachineGlobalConfig, RepositoryStateSelection,
        },
        repository_state::{eligible_control_tempdir, RepositoryStateContext},
        safe_state::SafeRoot,
    };
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn follow_up_file_stays_in_bound_external_control_and_rejects_replacement() -> Result<()> {
        let Some(temp) = eligible_control_tempdir() else {
            return Ok(());
        };
        let base = fs::canonicalize(temp.path())?;
        let repository = git2::Repository::init(base.join("repo"))?;
        let control = SafeRoot::open_or_create(base.join("control"))?;
        let config_dir = SafeRoot::open_or_create(base.join("configuration"))?;
        let config = config_dir.path().join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: base.join("machine-state"),
                repository_state_root: Some(control.path().to_path_buf()),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let selection =
            RepositoryStateSelection::load(&config)?.with_test_registry(base.join("registrations"));
        with_test_repository_state_selection(selection, || -> Result<()> {
            let context = RepositoryStateContext::establish_or_open(&repository, None)?;
            let worktree = repository.workdir().context("fixture worktree")?;
            let file = generated_plan_file(worktree, &serde_json::json!({"private": "plan"}))?;
            assert_eq!(file.path().parent(), context.worktree_state_path());
            assert!(!file.path().starts_with(repository.path()));
            file.verify()?;
            let original = fs::read(file.path())?;
            fs::rename(file.path(), file.path().with_extension("retained"))?;
            fs::write(file.path(), original)?;
            assert!(file.verify().is_err());
            assert!(!repository.commondir().join("maco").exists());
            assert!(crate::worktree::install_primary_worktree_guard(worktree).is_err());
            assert!(!repository
                .commondir()
                .join("hooks/.mars-worktree-guard")
                .exists());
            Ok(())
        })
    }
}
