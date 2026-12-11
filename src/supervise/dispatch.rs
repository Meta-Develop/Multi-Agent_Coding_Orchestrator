use super::*;

/// Catalog rates and unbound tables are usable only for simulations.
pub(super) fn pricing_for_runtime(
    plan: &SupervisorPlan,
    model: &str,
    runtime: SupervisorRuntime,
) -> Option<ModelPricing> {
    (runtime == SupervisorRuntime::Fake)
        .then(|| crate::llm::provider::resolve_model_pricing(&plan.model_pricing, model))
        .flatten()
        .map(|resolved| resolved.pricing)
}

#[cfg(test)]
pub(super) fn reserve_dispatch_budget<'a>(
    plan: &SupervisorPlan,
    budget_config: &SupervisorBudgetConfig,
    ledger: &'a RunBudgetLedger,
    role_runtime: (AgentRole, SupervisorRuntime),
    command: &ExternalAgentCommand,
) -> Result<DispatchBudgetAdmission<'a>> {
    reserve_dispatch_budget_cancellable(
        plan,
        budget_config,
        ledger,
        role_runtime,
        command,
        &ExecutorSelection::Local,
        &ProcessCancellation::default(),
    )
}

pub(super) fn reserve_dispatch_budget_cancellable<'a>(
    plan: &SupervisorPlan,
    budget_config: &SupervisorBudgetConfig,
    ledger: &'a RunBudgetLedger,
    role_runtime: (AgentRole, SupervisorRuntime),
    command: &ExternalAgentCommand,
    executor: &ExecutorSelection,
    cancellation: &ProcessCancellation,
) -> Result<DispatchBudgetAdmission<'a>> {
    let (role, runtime) = role_runtime;
    let live_limit = command
        .agent_lifecycle
        .as_ref()
        .and_then(|identity| {
            budget_config
                .worker_live_token_limits
                .get(&identity.task_id)
        })
        .copied();
    if live_limit.is_some()
        && (role != AgentRole::Worker
            || runtime != SupervisorRuntime::Codex
            || !command.uses_live_app_server_budget())
    {
        bail!("required Worker live token control is unsupported for this dispatch; no provider release");
    }

    let tokens = budget_config.reservation_tokens(role).with_context(|| {
        format!(
            "run_budget has no token reservation for dispatched role '{}'",
            role.as_str()
        )
    })?;
    let pricing = command
        .model
        .as_ref()
        .and_then(|model| {
            if runtime == SupervisorRuntime::Fake {
                pricing_for_runtime(plan, model, runtime)
            } else {
                ledger
                    .operator_pricing
                    .as_ref()
                    .filter(|view| view.matches_prices(&plan.model_pricing))
                    .and_then(|view| view.price_for(runtime, model))
            }
        })
        .filter(|_| runtime != SupervisorRuntime::GeminiCli || !command.uses_gemini_bridge());
    let cost_usd = pricing
        .map(|pricing| {
            const TOKENS_PER_MILLION: f64 = 1_000_000.0;
            let conservative_rate = pricing
                .input_usd_per_million_tokens
                .max(pricing.output_usd_per_million_tokens);
            tokens as f64 * conservative_rate / TOKENS_PER_MILLION
        })
        .filter(|cost| cost.is_finite());
    #[cfg(test)]
    let mut admission_checks = 0;
    match ledger
        .reserve_dispatch_waiting_for_live_grants(
            BudgetReservationRequest {
                role,
                tokens,
                cost_usd,
            },
            command
                .agent_lifecycle
                .as_ref()
                .map(|identity| (identity.task_id.as_str(), identity.parent.as_deref())),
            command.timeout,
            || {
                #[cfg(test)]
                {
                    admission_checks += 1;
                    if admission_checks == 2 {
                        if let Some(identity) = &command.agent_lifecycle {
                            observe_budget_admission_for_test(
                                &identity.run_id,
                                "waiting_for_grant",
                                &identity.task_id,
                            );
                        }
                    }
                }
                cancellation.is_cancelled()
            },
        )
        .context("run budget admission failed")?
    {
        BudgetAdmission::Admitted { reservation, .. } => {
            if let Some(limit) = live_limit {
                if let Err(error) = ledger.configure_live_token_limit(reservation.id, limit) {
                    ledger.release(reservation.id)?;
                    return Err(error.into());
                }
            }
            // SSH admits shared allowance only at a new launch, after recovery.
            if let Some(shared) = ledger
                .shared_account
                .as_ref()
                .filter(|_| executor.ssh_target().is_none())
            {
                if let Err(error) = shared.reserve(reservation.id.get(), runtime_name(runtime)) {
                    ledger.release(reservation.id)?;
                    return Err(error).context("shared account admission refused before dispatch");
                }
            }
            Ok(DispatchBudgetAdmission::Admitted(
                DispatchBudgetReservation {
                    ledger,
                    reservation,
                    pricing,
                    pricing_model: command.model.clone(),
                    state: DispatchBudgetReservationState::Reserved(runtime),
                },
            ))
        }
        BudgetAdmission::Refused { refusal, .. } => Ok(DispatchBudgetAdmission::Refused(refusal)),
    }
}

pub(super) fn external_dispatch_may_have_started(
    run: &ExternalAgentRun,
    runtime: SupervisorRuntime,
) -> bool {
    runtime == SupervisorRuntime::Fake
        || (!run.source_probe_confirmed_no_provider_release()
            && !run
                .gemini_bridge_evidence()
                .is_some_and(|evidence| evidence.no_release_quiescent)
            && (run.process_tree.is_some() || !run.scratch_quiescence_verified()))
}

pub(super) fn record_budget_dispatch_refusal(
    outcome: &mut AssignmentExecutionOutcome,
    assignment: &OrchestratorAssignment,
    owner_role: (&str, AgentRole),
    refusal: &BudgetAdmissionRefusal,
    pricing_context: Option<(SupervisorRuntime, &ExternalAgentCommand, &RunBudgetLedger)>,
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    journal_parent_id: &str,
) -> Result<()> {
    let (owner, role) = owner_role;
    let denial = GateDenial::new(
        outcome
            .gate_tracker
            .as_ref()
            .context("gate correction tracker was not initialized")?
            .correlation_id_for_observation(&assignment.id),
        GateDenialReason::BudgetAdmission {
            denial: match refusal {
                BudgetAdmissionRefusal::NewDispatchStopped => {
                    BudgetAdmissionDenial::NewDispatchStopped
                }
                BudgetAdmissionRefusal::MissingCostEstimate => {
                    BudgetAdmissionDenial::MissingCostEstimate
                }
                BudgetAdmissionRefusal::HardTokenCeiling { .. } => {
                    BudgetAdmissionDenial::HardTokenCeiling
                }
                BudgetAdmissionRefusal::HardCostCeiling { .. } => {
                    BudgetAdmissionDenial::HardCostCeiling
                }
            },
        },
        VerifiedGateContext::new(
            owner,
            GateCheckSource::BudgetAdmission,
            &assignment.assigned_paths,
        )?,
    )
    .context("failed to construct budget-admission gate denial")?;
    outcome
        .gate_tracker
        .as_mut()
        .context("gate correction tracker was not initialized")?
        .escalate(denial, artifacts, &assignment.id, journal_parent_id)?;
    outcome.assignment_failed = true;
    outcome.budget_dispatch_stopped = true;
    let guidance = if matches!(refusal, BudgetAdmissionRefusal::MissingCostEstimate) {
        let (runtime, command, ledger) =
            pricing_context.context("missing pricing context for cost-estimate refusal")?;
        operator_pricing::missing_cost_estimate_guidance(runtime, command, ledger)
    } else {
        "inspect the typed gate denial and run_budget report".to_string()
    };
    outcome.findings.push(Finding {
        severity: FindingSeverity::Error,
        message: format!(
            "run budget denied new '{}' dispatch for assignment '{}'; {guidance}",
            role.as_str(),
            assignment.id
        ),
        paths: assignment.assigned_paths.clone(),
    });
    Ok(())
}

pub(super) fn record_isolated_assignment_failure(
    outcome: &mut AssignmentExecutionOutcome,
    assignment: &OrchestratorAssignment,
    stage: &str,
    error: &anyhow::Error,
) {
    outcome.assignment_failed = true;
    outcome.findings.push(Finding {
        severity: FindingSeverity::Error,
        message: format!(
            "supervisor assignment '{}' failed during {stage}: {error:#}",
            assignment.id
        ),
        paths: assignment.assigned_paths.clone(),
    });
}

pub(super) fn semantic_resolution_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        let message = cause.to_string();
        message.starts_with("unresolved semantic symbol:")
            || message.starts_with("ambiguous semantic symbol ")
            || message.starts_with("unresolved semantic module:")
            || message == "symbol query cannot be empty"
            || message == "module query cannot be empty"
    })
}

pub(super) fn semantic_resolution_finding(
    assignment: &OrchestratorAssignment,
    error: &anyhow::Error,
) -> Finding {
    Finding {
        severity: FindingSeverity::Error,
        message: format!(
            "supervisor assignment '{}' failed during semantic resolution: {error:#}",
            assignment.id
        ),
        paths: assignment.assigned_paths.clone(),
    }
}
