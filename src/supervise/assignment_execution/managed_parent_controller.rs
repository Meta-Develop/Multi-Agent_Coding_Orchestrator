//! Managed-parent cycle: one fresh inbox turn, one Worker pass, one final parent.
//! Refusal without verified scratch quiescence aborts while the capture is still owned.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use anyhow::{bail, Context, Result};

use super::bound_parent_turn::{BoundIsolatedWorkers, BoundParentTurnYield};
use super::{
    collect_prepared_managed_parent_final, dispatch_and_capture_attached_parent_attempt,
    import_external_attempt_evidence, inspect_attached_parent_capture, prepare_child_attempt,
    prepare_managed_parent_final_attempt, with_supervisor_artifacts, AgentRole,
    AssignmentAttemptAuthority, AssignmentBudgetPolicy, AssignmentExecutionContext,
    AssignmentExecutionDisposition, AssignmentExecutionOutcome, AssignmentExecutionPreflight,
    AssignmentPhase, AttachedParentCapture, AttachedParentInspection, CollectedChildAttempt,
    ExternalAttemptEvidenceContext, InspectedAttachedParent, ParentContinuationLaunch,
    PreparedChildAttempt, PreparedManagedParentFinal, RoleCategory, SupervisorExecutionRuntime,
    WorkspaceAccess,
};
use crate::artifacts::repository_authenticator_key_only;
use crate::process_runner::ProcessCancellation;
use crate::supervise::account_quota::{WeeklyReleaseRefused, WEEKLY_WARNING_PREFIX};
use crate::supervise::messaging_bridge::with_supervisor_messaging_session;
use crate::supervise::messaging_bridge::worker_requests::frozen::{
    WorkerInboxEndpoint, WorkerInboxResources, WorkerInboxTurn,
};
use crate::supervise::messaging_bridge::worker_requests::WorkerRequestInbox;
use crate::supervise::FindingSeverity;

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_and_collect_managed_parent_attempt<'budget>(
    context: &AssignmentExecutionContext<'budget, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    source_attempt: usize,
    prepared: Box<PreparedChildAttempt<'budget>>,
    budget_policy: &AssignmentBudgetPolicy,
    max_attempts: usize,
    schema_path: &Path,
    worker_schema_path: &Path,
    auditor_schema_path: &Path,
) -> Result<CollectedChildAttempt<'budget>> {
    require_managed_parent_input(context, preflight, source_attempt, &prepared)?;
    let turn_number = u64::try_from(source_attempt)
        .context("managed parent source attempt does not fit a supervisor turn")?;
    if turn_number == 0 {
        bail!("managed parent inbox turn must be nonzero");
    }
    let binding = with_supervisor_messaging_session(context.run_dir, |factory| {
        factory.claim_fresh_worker_request_binding(
            &context.options.run_id,
            &preflight.assignment,
            source_attempt,
            prepared.launch_runtime,
        )
    })?;
    let lease = preflight
        .worktree_write_lease
        .as_ref()
        .context("managed parent cycle requires the held write lease")?;
    let turn = WorkerInboxTurn::new(
        binding.clone(),
        turn_number,
        WorkerInboxResources {
            repo: context.repo,
            parent: &preflight.assignment,
            lease,
            claim: &preflight.claim,
            claims: context.sync_store,
        },
    )?;
    let inbox = WorkerRequestInbox::create(
        repository_authenticator_key_only(context.repo)?,
        binding.clone(),
    )?;
    let endpoint = WorkerInboxEndpoint::start(
        context.run_dir,
        &turn,
        inbox,
        managed_cancellation(preflight).clone(),
    )?;
    let (parent, frozen) = match dispatch_and_inspect_initial_parent_attempt(
        context,
        outcome,
        preflight,
        journal_parent_id,
        source_attempt,
        prepared,
        endpoint,
    )? {
        AttachedParentInspection::Ready { parent, frozen } => (parent, *frozen),
        AttachedParentInspection::Refused(capture) => {
            return refuse_attached_parent(preflight, capture);
        }
    };
    let bound = BoundParentTurnYield::bind_inspected(
        context,
        preflight,
        source_attempt,
        &parent,
        &turn,
        frozen,
    )?;
    let requested = bound
        .requests()
        .map(|(_, worker_id)| worker_id.to_string())
        .collect::<Vec<_>>();
    let source_runtime = parent.prepared.launch_runtime;
    require_exact_authored_workers(preflight, &requested)?;
    if bound.selects_isolated_route(context, preflight, source_attempt, &turn)? {
        // Persist the quiescent initial turn before any Worker can run or
        // materialize. No fallible evidence import may follow owner release.
        import_held_initial_parent_evidence(context, &parent)
            .context("isolated initial parent evidence import failed")?;
        return collect_isolated_parent_cycle(
            context,
            outcome,
            preflight,
            journal_parent_id,
            source_attempt,
            source_runtime,
            bound,
            &turn,
            budget_policy,
            max_attempts,
            schema_path,
            worker_schema_path,
            auditor_schema_path,
        );
    }

    // A serial Worker refusal still leaves the quiescent initial parent owned
    // here. Retain the error until its evidence and scratch have been consumed.
    let prepared_final = prepare_serial_parent_continuation(
        context,
        outcome,
        preflight,
        journal_parent_id,
        source_attempt,
        source_runtime,
        bound,
        &turn,
        budget_policy,
        max_attempts,
        schema_path,
        worker_schema_path,
        auditor_schema_path,
    );
    let imported = import_initial_parent_evidence(context, parent);
    match (prepared_final, imported) {
        (Ok(prepared_final), Ok(())) => {
            collect_prepared_managed_parent_final(context, outcome, preflight, prepared_final)
        }
        (Ok(_prepared_final), Err(import_error)) => {
            Err(import_error).context("managed parent initial evidence import failed")
        }
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(import_error)) => Err(error).context(format!(
            "managed parent initial evidence import also failed: {import_error:#}"
        )),
    }
}

#[inline(never)]
fn dispatch_and_inspect_initial_parent_attempt<'budget, 'turn>(
    context: &AssignmentExecutionContext<'budget, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    source_attempt: usize,
    mut prepared: Box<PreparedChildAttempt<'budget>>,
    endpoint: WorkerInboxEndpoint<'turn>,
) -> Result<AttachedParentInspection<'budget, 'turn>> {
    let launch = endpoint.launch();
    prepared.command = prepared
        .command
        .clone()
        .with_assignment_messaging(launch.clone());
    prepared
        .command
        .verify_assignment_messaging_protocol_instructions()?;
    if prepared.command.assignment_messaging_launch() != Some(&launch) {
        bail!("managed parent command did not keep the fresh inbox launch");
    }
    require_read_only_native_off(&prepared, "managed parent initial attempt")?;
    prepared.command_admission = Some(admit_read_only(
        context,
        preflight,
        source_attempt,
        &prepared.command,
    )?);
    let capture = dispatch_and_capture_attached_parent_attempt(
        context,
        outcome,
        preflight,
        journal_parent_id,
        source_attempt,
        prepared,
        endpoint,
    )?;
    Ok(inspect_attached_parent_capture(context, preflight, capture))
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn prepare_serial_parent_continuation<'budget, 'inbox, 'parent>(
    context: &AssignmentExecutionContext<'budget, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    source_attempt: usize,
    source_runtime: super::SupervisorRuntime,
    bound: BoundParentTurnYield<'inbox, 'parent>,
    turn: &WorkerInboxTurn<'_>,
    budget_policy: &AssignmentBudgetPolicy,
    max_attempts: usize,
    schema_path: &Path,
    worker_schema_path: &Path,
    auditor_schema_path: &Path,
) -> Result<Box<PreparedManagedParentFinal<'budget>>> {
    let completed = bound.execute_serial(
        context,
        preflight,
        source_attempt,
        turn,
        outcome,
        budget_policy,
    )?;
    let release_state = std::sync::atomic::AtomicU8::new(0);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let continuation = ParentContinuationLaunch::from_bound_completed_workers(
            context,
            preflight,
            source_attempt,
            source_runtime,
            turn,
            &completed,
        )?;
        let (_, _, bound_source_attempt, next_attempt) = continuation.binding();
        if bound_source_attempt != source_attempt {
            bail!("managed parent continuation left the source attempt");
        }
        let mut final_prepared = match prepare_child_attempt(
            context,
            outcome,
            budget_policy,
            preflight,
            journal_parent_id,
            next_attempt,
            max_attempts,
            &None,
            schema_path,
            worker_schema_path,
            auditor_schema_path,
            Some(&continuation),
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("managed parent continuation stopped before final parent dispatch")
            }
        };
        require_read_only_native_off(&final_prepared, "managed parent continuation")?;
        final_prepared.command_admission = Some(admit_read_only(
            context,
            preflight,
            next_attempt,
            &final_prepared.command,
        )?);
        continuation.revalidate(context, preflight, next_attempt)?;
        let mut captured = super::dispatch_and_capture_child_attempt_with_release_state(
            context,
            outcome,
            preflight,
            journal_parent_id,
            next_attempt,
            final_prepared,
            Some(&release_state),
        )?;
        if !captured.external_run.scratch_quiescence_verified()
            || release_state.load(std::sync::atomic::Ordering::Acquire) != 1
        {
            std::mem::forget(captured);
            bail!("serial final parent capture has unknown quiescence");
        }
        if let Some(error) = captured.post_return_error.take() {
            return Err(error);
        }
        let prepared_final = prepare_managed_parent_final_attempt(
            context,
            preflight,
            captured,
            &continuation,
            &completed,
            source_attempt,
            turn,
        );
        drop(continuation);
        prepared_final
    }));
    let result = match result {
        Ok(result) => result,
        Err(_) => {
            outcome.nested_quiescence_unknown = true;
            Err(anyhow::anyhow!("serial final parent continuation panicked"))
        }
    };
    if release_state.load(std::sync::atomic::Ordering::Acquire) == 2 {
        outcome.nested_quiescence_unknown = true;
    }
    if outcome.nested_quiescence_unknown {
        context.cancellation.cancel();
        outcome.assignment_failed = true;
        outcome.external_containment_failed = true;
        outcome.usage_incomplete = true;
        std::mem::forget(completed);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn collect_isolated_parent_cycle<'budget>(
    context: &AssignmentExecutionContext<'budget, '_>,
    outcome: &mut AssignmentExecutionOutcome,
    preflight: &AssignmentExecutionPreflight<'_>,
    journal_parent_id: &str,
    source_attempt: usize,
    source_runtime: super::SupervisorRuntime,
    bound: BoundParentTurnYield<'_, '_>,
    turn: &WorkerInboxTurn<'_>,
    budget_policy: &AssignmentBudgetPolicy,
    max_attempts: usize,
    schema_path: &Path,
    worker_schema_path: &Path,
    auditor_schema_path: &Path,
) -> Result<CollectedChildAttempt<'budget>> {
    let completed = bound.execute_isolated(
        context,
        preflight,
        source_attempt,
        turn,
        outcome,
        budget_policy,
    )?;
    let mut held = IsolatedContinuationWorkers {
        completed: Some(completed),
        retain_on_drop: true,
    };
    let completed = held.completed.as_mut().expect("owned isolated completion");
    let release_state = std::sync::atomic::AtomicU8::new(0);
    let mut verified_final_capture = false;
    let mut final_panicked = false;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        completed.materialize_review_candidate(context, preflight, source_attempt, turn)?;
        let continuation = ParentContinuationLaunch::from_bound_isolated_workers(
            context,
            preflight,
            source_attempt,
            source_runtime,
            turn,
            completed,
        )?;
        let (_, _, bound_source, next_attempt) = continuation.binding();
        if bound_source != source_attempt {
            bail!("isolated continuation left its source parent turn");
        }
        #[cfg(all(test, target_os = "linux"))]
        super::managed_parent_controller_tests::observe_weekly_preparation_fixture(
            context.budget_ledger,
        )?;
        let mut prepared = match super::prepare_child_attempt_with_purpose(
            context,
            outcome,
            budget_policy,
            preflight,
            journal_parent_id,
            next_attempt,
            max_attempts,
            &None,
            schema_path,
            worker_schema_path,
            auditor_schema_path,
            super::ChildAttemptPurpose::IsolatedParentContinuation(&continuation),
        )? {
            AssignmentExecutionDisposition::Continue(prepared) => prepared,
            AssignmentExecutionDisposition::Complete => {
                bail!("isolated continuation stopped before dispatch")
            }
        };
        #[cfg(all(test, target_os = "linux"))]
        super::managed_parent_controller_tests::configure_weekly_pre_entry_fixture(
            context.budget_ledger,
            &mut prepared,
        );
        let weekly_fallback = prepared.weekly_continuation_fallback;
        let admission = require_read_only_native_off(&prepared, "isolated parent continuation")
            .and_then(|()| admit_read_only(context, preflight, next_attempt, &prepared.command));
        match admission {
            Ok(admission) => prepared.command_admission = Some(admission),
            Err(error) if weekly_fallback => {
                if let Err(cleanup_error) =
                    super::abandon_unstarted_attached_parent(context.artifacts, prepared)
                {
                    outcome.release_errors.push(format!(
                        "unstarted isolated continuation cleanup failed: {cleanup_error:#}"
                    ));
                }
                return Err(error.context(super::WeeklyContinuationBlocked));
            }
            Err(error) => return Err(error),
        }
        continuation.revalidate(context, preflight, next_attempt)?;
        let mut captured = super::dispatch_and_capture_child_attempt_with_release_state(
            context,
            outcome,
            preflight,
            journal_parent_id,
            next_attempt,
            prepared,
            Some(&release_state),
        )
        .map_err(|error| {
            if release_state.load(std::sync::atomic::Ordering::Acquire) == 0
                && (weekly_fallback || error.downcast_ref::<WeeklyReleaseRefused>().is_some())
            {
                error.context(super::WeeklyContinuationBlocked)
            } else {
                error
            }
        })?;
        // Report validity cannot establish quiescence. Only the existing returned
        // capture gate admits safe cleanup when final report preparation rejects it.
        if captured.budget_reservation.state != super::DispatchBudgetReservationState::Settled
            || release_state.load(std::sync::atomic::Ordering::Acquire) != 1
        {
            std::mem::forget(captured);
            bail!("isolated final capture lost its actual settled return disposition");
        }
        let run = &captured.external_run;
        let weekly_exhausted = run.observed_weekly_allowance_exhaustion().is_some();
        #[cfg(all(test, target_os = "linux"))]
        let weekly_exhausted =
            weekly_exhausted || super::managed_parent_controller_tests::weekly_return_fixture();
        // A completed turn can report reaching the weekly limit. Collect its
        // final report normally when the process itself completed successfully.
        let weekly_stop = weekly_exhausted
            && !run.timed_out
            && run.budget_interruption().is_none()
            && !super::external_process_completed(run, captured.launch_runtime);
        if let Err(error) =
            super::require_managed_parent_final_capture(context, preflight, &captured, !weekly_stop)
        {
            std::mem::forget(captured);
            return Err(error);
        }
        if weekly_stop {
            // Keep the returned evidence and consume the quiescent final scratches
            // without treating an exhausted turn as a valid final report.
            if let Err(error) = with_supervisor_artifacts(context.artifacts, |writer, _| {
                import_external_attempt_evidence(
                    writer,
                    ExternalAttemptEvidenceContext {
                        incoming_scratch: &captured.incoming_scratch,
                        capture_scratch: &captured.capture_scratch,
                        artifacts: &captured.attempt_artifacts,
                        external_run: &captured.external_run,
                        external_command: &captured.command,
                        raw_report_validated: false,
                        runtime: captured.launch_runtime,
                    },
                )
            }) {
                std::mem::forget(captured);
                return Err(error)
                    .context("exhausted isolated continuation evidence cleanup failed");
            }
            verified_final_capture = true;
            return match captured.post_return_error.take() {
                Some(error) => Err(error.context(super::WeeklyContinuationBlocked)),
                None => Err(super::WeeklyContinuationBlocked.into()),
            };
        }
        verified_final_capture = true;
        if let Some(error) = captured.post_return_error.take() {
            return Err(error);
        }
        let final_attempt = super::prepare_managed_parent_isolated_final_attempt(
            context,
            preflight,
            captured,
            &continuation,
            completed,
            source_attempt,
            turn,
        )?;
        // The isolated source and all independent leases/captures remain owned until
        // the shared collector captures trees and performs the exact accepted import.
        super::collect_prepared_managed_parent_isolated_final(
            context,
            outcome,
            preflight,
            final_attempt,
            completed,
            source_attempt,
            turn,
        )
    }))
    .unwrap_or_else(|_| {
        final_panicked = true;
        context.cancellation.cancel();
        outcome.external_containment_failed = true;
        Err(anyhow::anyhow!(
            "isolated final continuation panicked; held resources require supervisor recovery"
        ))
    });
    if result
        .as_ref()
        .is_ok_and(|collected| !super::report_failed(&collected.attempt_report))
    {
        // Outer review captures its candidate after this controller returns.
        // Preserve the accepted union; refusal cleanup below must still retain
        // recovery ownership once Worker materialization has started.
        held.retain_on_drop = false;
        return result;
    }
    // A rejected Ok report whose refusal cleanup succeeds below is an ordinary
    // correctable parent rejection: the attempt gate decides between a corrective
    // cycle and a terminal failed report, and a terminal failed report still fails
    // the run through the published child report (#1050).
    if result.is_err() {
        outcome.assignment_failed = true;
    }
    let never_entered = release_state.load(std::sync::atomic::Ordering::Acquire) == 0;
    if !final_panicked && (never_entered || verified_final_capture) {
        let retain_checkpoint = result.as_ref().is_err_and(|error| {
            error
                .downcast_ref::<super::WeeklyContinuationBlocked>()
                .is_some()
        });
        let cleanup = (|| -> Result<_> {
            let inspection = if retain_checkpoint {
                if outcome.requires_scheduler_abort() {
                    bail!("isolated checkpoint requires supervisor recovery");
                }
                let candidate = completed.review_candidate()?;
                let inspection = super::inspect_assignment_candidate(context, preflight)?;
                if inspection.changed_paths != candidate.paths {
                    bail!("isolated checkpoint paths differ from the verified Worker candidate");
                }
                Some(inspection)
            } else {
                completed.discard_review_candidate(context, preflight)?;
                None
            };
            completed.release_completed_claims(
                context,
                preflight,
                source_attempt,
                turn,
                outcome,
            )?;
            Ok(inspection)
        })();
        match cleanup {
            Ok(inspection) => {
                if let Some(inspection) = inspection {
                    outcome.candidate_inspection = Some(inspection);
                    if let Some(warning) = outcome.findings.iter_mut().rev().find(|finding| {
                        finding.severity == FindingSeverity::Warning
                            && finding.message.starts_with(WEEKLY_WARNING_PREFIX)
                    }) {
                        warning.message.push_str(
                            " Preserved the verified Worker candidate in the original worktree.",
                        );
                    }
                }
                held.retain_on_drop = false;
                return result;
            }
            Err(cleanup_error) => {
                outcome.release_errors.push(format!(
                    "isolated final refusal retained resources: {cleanup_error:#}"
                ));
            }
        }
    }
    // Source drift, cancellation refusal, or unknown returned capture never
    // relaxes release. Rejected Ok reports use this same verified cleanup path.
    outcome.assignment_failed = true;
    context.cancellation.cancel();
    outcome.external_containment_failed = true;
    result
        .and_then(|_| bail!("isolated final collector rejected its Worker set"))
        .context("isolated final refusal retained resources for supervisor recovery")
}

struct IsolatedContinuationWorkers<'inbox, 'parent> {
    completed: Option<BoundIsolatedWorkers<'inbox, 'parent>>,
    retain_on_drop: bool,
}

impl Drop for IsolatedContinuationWorkers<'_, '_> {
    fn drop(&mut self) {
        if self.retain_on_drop {
            if let Some(completed) = self.completed.take() {
                std::mem::forget(completed);
            }
        }
    }
}

fn require_managed_parent_input(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    source_attempt: usize,
    prepared: &PreparedChildAttempt<'_>,
) -> Result<()> {
    if source_attempt % 2 != 1
        || context.execution_runtime != SupervisorExecutionRuntime::Verified
        || context.execution_target.is_some()
        || context.evidence_only_reaudit.is_some()
        || preflight.assignment.role != AgentRole::ChildOrchestrator
        || preflight.assignment.phase != AssignmentPhase::Execution
        || preflight.assignment.effective_role_category() != RoleCategory::DelegatingCoordinator
        || preflight.assignment.worker_assignments.is_empty()
        || prepared.launch_runtime != prepared.model_provenance.launch_runtime
        || prepared.command.workspace_access != WorkspaceAccess::ReadOnly
    {
        bail!(
            "managed parent cycle requires an odd source attempt on a verified child orchestrator with authored workers and no primary, evidence-only, or simulated runtime"
        );
    }
    Ok(())
}

fn require_read_only_native_off(prepared: &PreparedChildAttempt<'_>, label: &str) -> Result<()> {
    if prepared.command.workspace_access != WorkspaceAccess::ReadOnly {
        bail!("{label} requires a read-only workspace");
    }
    prepared
        .command
        .managed_parent_control_transport(prepared.launch_runtime)
        .with_context(|| format!("{label} has no verified managed control transport"))?;
    Ok(())
}

fn require_exact_authored_workers(
    preflight: &AssignmentExecutionPreflight<'_>,
    requested: &[String],
) -> Result<()> {
    let authored = preflight
        .assignment
        .worker_assignments
        .iter()
        .map(|worker| worker.id.as_str())
        .collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    if requested.len() != authored.len()
        || requested.iter().any(|worker_id| {
            !authored.contains(&worker_id.as_str()) || !seen.insert(worker_id.as_str())
        })
        || seen.len() != authored.len()
    {
        bail!("frozen parent requests do not cover each authored worker once");
    }
    Ok(())
}

fn admit_read_only(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    attempt: usize,
    command: &crate::external_agent::ExternalAgentCommand,
) -> Result<super::AssignmentCommandAdmission> {
    let runtime = command
        .invocation
        .adapter_id()
        .and_then(|adapter| adapter.to_runtime_id())
        .context("managed parent has no selected runtime descriptor")?;
    AssignmentAttemptAuthority::from_preflight(context, preflight, attempt)?
        .admit_managed_parent_read_only(&preflight.assignment.id, command, runtime)
}

#[cfg(test)]
pub(super) fn admit_attached_parent_initial_for_test(
    context: &AssignmentExecutionContext<'_, '_>,
    preflight: &AssignmentExecutionPreflight<'_>,
    prepared: &PreparedChildAttempt<'_>,
) -> Result<super::AssignmentCommandAdmission> {
    require_read_only_native_off(prepared, "managed parent initial attempt")?;
    admit_read_only(context, preflight, 1, &prepared.command)
}

fn managed_cancellation<'a>(
    preflight: &'a AssignmentExecutionPreflight<'_>,
) -> &'a ProcessCancellation {
    preflight.managed_process_cancellation.cancellation()
}

#[inline(never)]
fn refuse_attached_parent<'budget>(
    preflight: &AssignmentExecutionPreflight<'_>,
    capture: Box<AttachedParentCapture<'budget, '_>>,
) -> Result<CollectedChildAttempt<'budget>> {
    managed_cancellation(preflight).cancel();
    let quiescence_verified = capture
        .external_run
        .as_ref()
        .is_some_and(|run| run.scratch_quiescence_verified());
    if quiescence_verified {
        let detail = if capture.diagnostics.is_empty() {
            "attached parent inspection refused the capture".to_string()
        } else {
            capture.diagnostics.join("; ")
        };
        bail!("managed parent inspection refused a quiescent capture: {detail}");
    }
    // Owners stay in this frame. Abort skips destructors, so the live capture is not detached.
    let _owner = &capture;
    let _ = writeln!(
        std::io::stderr().lock(),
        "fatal: attached parent owner remained live without verified scratch quiescence; aborting rather than detaching owned execution"
    );
    std::process::abort()
}

// The inspected capture is quiescent and remains borrowed by the frozen turn.
// Its descriptor-held evidence can be imported without consuming that binding.
fn import_held_initial_parent_evidence(
    context: &AssignmentExecutionContext<'_, '_>,
    parent: &InspectedAttachedParent<'_>,
) -> Result<()> {
    let prepared = &parent.prepared;
    with_supervisor_artifacts(context.artifacts, |writer, _| {
        import_external_attempt_evidence(
            writer,
            ExternalAttemptEvidenceContext {
                incoming_scratch: &prepared.incoming_scratch,
                capture_scratch: &prepared.capture_scratch,
                artifacts: &prepared.attempt_artifacts,
                external_run: &parent.external_run,
                external_command: &prepared.command,
                raw_report_validated: true,
                runtime: prepared.launch_runtime,
            },
        )
    })
}

#[inline(never)]
fn import_initial_parent_evidence(
    context: &AssignmentExecutionContext<'_, '_>,
    parent: Box<InspectedAttachedParent<'_>>,
) -> Result<()> {
    let InspectedAttachedParent {
        prepared,
        external_run,
        ..
    } = *parent;
    let attempt_artifacts = prepared.attempt_artifacts;
    let command = prepared.command;
    let incoming_scratch = prepared.incoming_scratch;
    let capture_scratch = prepared.capture_scratch;
    let incoming_output_root = prepared.incoming_output_root;
    let capture_output_root = prepared.capture_output_root;
    let launch_runtime = prepared.launch_runtime;
    let budget_reservation = prepared.budget_reservation;
    drop(incoming_output_root);
    drop(capture_output_root);
    let imported = with_supervisor_artifacts(context.artifacts, |writer, _| {
        import_external_attempt_evidence(
            writer,
            ExternalAttemptEvidenceContext {
                incoming_scratch: &incoming_scratch,
                capture_scratch: &capture_scratch,
                artifacts: &attempt_artifacts,
                external_run: &external_run,
                external_command: &command,
                raw_report_validated: true,
                runtime: launch_runtime,
            },
        )
    });
    drop(budget_reservation);
    imported
}
