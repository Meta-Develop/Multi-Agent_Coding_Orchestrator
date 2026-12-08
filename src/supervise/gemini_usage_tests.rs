use super::*;

#[test]
fn gemini_clean_partitioned_budget_stop_settles_without_stopping_funded_sibling() -> Result<()> {
    use crate::budget_ledger::{self, RollingBudgetQuota, WorkspaceBudgetLedger};
    use crate::runtime_adapter::{RuntimeAdapterConfig, RuntimeId};

    for terminal in ["eof", "aborted"] {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        git2::Repository::init(&repo)?;
        let quota = RollingBudgetQuota {
            max_tokens: Some(120),
            max_cost_usd: None,
            window_seconds: budget_ledger::DEFAULT_ROLLING_WINDOW_SECONDS,
        };
        let now = budget_ledger::unix_now()?;
        WorkspaceBudgetLedger::seed_history(&repo, 4090, now - quota.window_seconds - 1)?;
        let _rolling = budget_ledger::bind_rolling_budget(&repo, quota, "gemini-budget-stop")?;
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            soft_tokens: Some(130),
            hard_tokens: Some(140),
            ..Default::default()
        })?;
        let reserve = |tokens| {
            ledger
                .reserve(BudgetReservationRequest {
                    role: AgentRole::Worker,
                    tokens,
                    cost_usd: None,
                })
                .map(|admission| admission.reservation().unwrap().clone())
        };
        let first = reserve(20)?;
        let sibling = reserve(40)?;
        let grant = ledger.live_token_grant(first.id)?.unwrap();
        assert_eq!(grant.tokens(), 60);
        let sibling_stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
        sibling_stop.record_observed(47);
        let mut command = ExternalAgentCommand::codex(
            "gemini",
            &repo,
            "prompt",
            "log",
            "result",
            Duration::from_secs(1),
        )
        .with_runtime_adapter(
            RuntimeId::GeminiCli,
            RuntimeAdapterConfig::defaults(RuntimeId::GeminiCli),
        )
        .with_model_selection(Some("gemini-2.5-pro".into()), None);
        command.bind_live_token_grant(Some(grant.clone()));
        let run = crate::external_agent::gemini_bridge::test_partitioned_budget_stop_run(
            &command, grant, terminal,
        )?;
        assert!(!run.publishable);
        assert!(external_safety_verified(&run, SupervisorRuntime::GeminiCli));
        assert!(!ledger.dispatch_stopped() && !sibling_stop.stopped());

        let mut reservation = DispatchBudgetReservation {
            ledger: &ledger,
            reservation: first,
            pricing: None,
            pricing_model: None,
            state: DispatchBudgetReservationState::Invoked(SupervisorRuntime::GeminiCli),
        };
        let settlement = reservation.settle_bound_runtime(&run, &command)?;
        let complete = terminal == "eof";
        assert_eq!(
            settlement.reliability,
            if complete {
                DispatchUsageReliability::Reliable
            } else {
                DispatchUsageReliability::Estimated
            }
        );
        assert_eq!(
            settlement.reliable_usage().map(|usage| usage.total_tokens),
            complete.then_some(40)
        );
        assert_eq!(ledger.dispatch_stopped(), !complete);
        assert_eq!(sibling_stop.stopped(), !complete);
    }
    Ok(())
}

fn settle_usage(
    run: &ExternalAgentRun,
    command: &ExternalAgentCommand,
) -> Result<(
    DispatchUsageSettlement,
    crate::supervise_budget::RunBudgetReport,
)> {
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(1000),
        ..Default::default()
    })?;
    let BudgetAdmission::Admitted { reservation, .. } =
        ledger.reserve(BudgetReservationRequest {
            role: AgentRole::Worker,
            tokens: 100,
            cost_usd: None,
        })?
    else {
        bail!("fixture reservation refused")
    };
    let mut reservation = DispatchBudgetReservation {
        ledger: &ledger,
        reservation,
        pricing: None,
        pricing_model: command.model.clone(),
        state: DispatchBudgetReservationState::Invoked(SupervisorRuntime::GeminiCli),
    };
    let settlement = reservation.settle_bound_runtime(run, command)?;
    Ok((settlement, ledger.report()?))
}

#[test]
fn gemini_settlement_reports_observed_model_and_never_fills_missing_usage() -> Result<()> {
    crate::external_agent::gemini_bridge::test_worker_usage_consumer(|run, command, case| {
        // The held response model remains observable without complete usage.
        // Shared settlement must preserve that observation without billing it.
        let response_model = run
            .gemini_bridge_evidence()
            .and_then(|evidence| evidence.observed_model_for_command(command));
        assert_eq!(
            response_model,
            match case {
                "fallback" | "forged" => None,
                "mismatch" => Some("gemini-2.5-flash"),
                _ => Some("gemini-2.5-pro"),
            },
            "{case}"
        );
        let (settlement, report) = settle_usage(run, command)?;
        let expected = match case {
            "complete" => DispatchUsageReliability::Reliable,
            "missing" | "forged" => DispatchUsageReliability::Missing,
            _ => DispatchUsageReliability::Estimated,
        };
        assert_eq!(settlement.reliability, expected, "{case}");
        assert_eq!(
            settlement.observed_usage.is_some(),
            matches!(case, "complete" | "mismatch" | "effort"),
            "{case}"
        );
        assert_eq!(
            settlement.model.as_deref(),
            match case {
                "complete" | "effort" | "missing" | "partial" => Some("gemini-2.5-pro"),
                "mismatch" => Some("gemini-2.5-flash"),
                _ => None,
            },
            "{case}"
        );
        assert_eq!(settlement.cost_usd, None);
        let sample = settlement.role_sample(AgentRole::Worker, None);
        assert_eq!(sample.is_some(), case == "complete", "{case}");
        if let Some(sample) = sample {
            assert_eq!(sample.model.as_deref(), Some("gemini-2.5-pro"));
            assert_eq!(sample.usage.total_tokens, 20);
            assert_eq!(sample.cost_usd, None);
        }
        assert_eq!(report.active_reservations, 0);
        assert_eq!(report.usage_complete, case == "complete", "{case}");
        let charge = &report.charges[0];
        assert_eq!(charge.pricing.model, settlement.model);
        assert_eq!(charge.pricing.basis, ChargePricingBasis::Unpriced);
        assert!(
            charge.tokens >= 20,
            "missing usage was coerced to zero: {case}"
        );
        assert_eq!(charge.cost_usd, None);
        if case == "complete" {
            for mutation in [
                "invocation",
                "model",
                "worktree",
                "exceptions",
                "input",
                "role",
                "attempt",
                "primary",
            ] {
                let mut wrong = command.clone();
                match mutation {
                    "invocation" => {
                        wrong.invocation =
                            crate::external_agent::ExternalAgentInvocation::CodexSupervisor
                    }
                    "model" => wrong.model = Some("gemini-2.5-flash".into()),
                    "worktree" => wrong.cwd = wrong.cwd.parent().unwrap().to_path_buf(),
                    "exceptions" => wrong.worktree_control_exceptions.push(".agents".into()),
                    "input" => wrong.read_only_input_files.push("outside-input".into()),
                    "role" => {
                        wrong.agent_lifecycle =
                            Some(crate::external_agent::ExternalAgentLifecycleIdentity {
                                registry_repo: wrong.cwd.clone(),
                                role: "child_orchestrator".into(),
                                run_id: "other-run".into(),
                                task_id: "other-task".into(),
                                parent: None,
                            })
                    }
                    "attempt" => wrong.assignment_process_launch_attempt = Some(2),
                    "primary" => {
                        wrong.writable_launch_target =
                            crate::runtime_adapter::WritableLaunchTarget::PrimaryWorktree
                    }
                    _ => unreachable!(),
                }
                let (settlement, report) = settle_usage(run, &wrong)?;
                assert_eq!(
                    settlement.reliability,
                    DispatchUsageReliability::Estimated,
                    "{mutation}"
                );
                assert!(settlement.observed_usage.is_none());
                assert!(settlement.model.is_none());
                assert!(report.charges[0].pricing.model.is_none());
                assert!(!report.usage_complete);
                let identity = crate::runtime_adapter::RuntimeIdentityObservation::capture(
                    run,
                    &wrong,
                    SupervisorRuntime::GeminiCli,
                );
                assert!(identity.model.is_none(), "{mutation}");
                assert!(identity.model_basis.is_none(), "{mutation}");
            }
        }
        Ok(())
    })
}

#[test]
fn gemini_shared_identity_capture_is_independent_of_usage_and_never_restores_custody() -> Result<()>
{
    use crate::runtime_adapter::{IdentityBasis, RuntimeIdentityObservation};

    crate::external_agent::gemini_bridge::test_worker_usage_consumer(|run, command, case| {
        let identity =
            RuntimeIdentityObservation::capture(run, command, SupervisorRuntime::GeminiCli);
        let expected_model = match case {
            "fallback" | "forged" => None,
            "mismatch" => Some("gemini-2.5-flash"),
            _ => Some("gemini-2.5-pro"),
        };
        assert_eq!(identity.requested_model, command.model, "{case}");
        assert_eq!(
            identity.requested_effort, command.reasoning_effort,
            "{case}"
        );
        assert_eq!(identity.model.as_deref(), expected_model, "{case}");
        assert_eq!(
            identity.model_basis,
            expected_model.map(|_| IdentityBasis::ProviderReported),
            "{case}"
        );
        assert!(identity.effort.is_none(), "{case}");
        assert!(identity.effort_basis.is_none(), "{case}");

        let (settlement, report) = settle_usage(run, command)?;
        assert_eq!(settlement.model, identity.model, "{case}");
        if matches!(case, "missing" | "partial") {
            assert!(identity.model.is_some(), "{case}");
            assert!(settlement.observed_usage.is_none(), "{case}");
            assert!(settlement.reliable_usage().is_none(), "{case}");
            assert!(settlement.role_sample(AgentRole::Worker, None).is_none());
            assert!(!report.usage_complete && !report.new_dispatch_allowed);
        }
        // Descriptive identity must not upgrade incomplete usage, a fallback,
        // a served-model mismatch or unobserved requested effort to completion.
        assert_eq!(
            external_process_completed(run, SupervisorRuntime::GeminiCli),
            case == "complete",
            "{case}"
        );

        // Restored output/configuration cannot recreate the held response
        // observation, even when the original model was uniquely observed.
        let restored: ExternalAgentRun = serde_json::from_slice(&serde_json::to_vec(run)?)?;
        let restored_identity =
            RuntimeIdentityObservation::capture(&restored, command, SupervisorRuntime::GeminiCli);
        assert_eq!(restored_identity.requested_model, command.model);
        assert!(restored_identity.model.is_none(), "{case}");
        assert!(restored_identity.model_basis.is_none(), "{case}");
        Ok(())
    })
}
