//! A stopped native turn is incomplete evidence, not a malformed Worker report.

use super::*;

#[derive(Debug)]
struct IncompleteWorkerSet {
    errors: Vec<anyhow::Error>,
    clean_partitioned_budget_stop: bool,
}

impl std::fmt::Display for IncompleteWorkerSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "isolated Worker set failed; no continuation or replay authorized: {}",
            self.errors
                .iter()
                .map(|error| format!("{error:#}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    }
}

impl std::error::Error for IncompleteWorkerSet {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.errors
            .iter()
            .find(|error| error.is::<IncompleteWorkerOutcome>())
            .or_else(|| self.errors.first())
            .map(|error| error.as_ref())
    }
}

pub(super) fn incomplete_set(
    errors: Vec<anyhow::Error>,
    clean_partitioned_budget_stop: bool,
) -> anyhow::Error {
    IncompleteWorkerSet {
        errors,
        clean_partitioned_budget_stop,
    }
    .into()
}

pub(super) fn is_clean_partitioned_batch_stop(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<IncompleteWorkerSet>()
        .is_some_and(|outcome| outcome.clean_partitioned_budget_stop)
}

#[derive(Debug, serde::Serialize, thiserror::Error)]
#[error("isolated Worker incomplete: {cause}")]
pub(super) struct IncompleteWorkerOutcome {
    status: &'static str,
    usage_complete: bool,
    #[serde(skip)]
    clean_budget_stop: bool,
    assignment_id: String,
    reservation_id: crate::supervise_budget::BudgetReservationId,
    cause: IncompleteWorkerCause,
}

impl IncompleteWorkerOutcome {
    fn from_run(
        run: &ExternalAgentRun,
        runtime: SupervisorRuntime,
        usage_complete: bool,
        containment_verified: bool,
        assignment_id: &str,
        reservation_id: crate::supervise_budget::BudgetReservationId,
    ) -> Self {
        let cause = match run.budget_interruption() {
            Some(interruption) => IncompleteWorkerCause::BudgetInterruption {
                grant: interruption.grant,
                observed_floor: interruption.observed_floor,
                thread_id: interruption.thread_id.clone(),
                turn_id: interruption.turn_id.clone(),
                terminal_acknowledgement: interruption.terminal_acknowledgement,
            },
            None => IncompleteWorkerCause::Process {
                exit_code: run.exit_code,
                timed_out: run.timed_out,
            },
        };
        Self {
            status: "rejected_incomplete",
            usage_complete,
            clean_budget_stop: usage_complete
                && containment_verified
                && match runtime {
                    SupervisorRuntime::Codex => run.completed_codex_turn_at_budget_stop(),
                    SupervisorRuntime::GeminiCli => run.completed_gemini_turn_at_budget_stop(),
                    SupervisorRuntime::Vibe => run.exit_code == Some(3),
                    _ => false,
                },
            assignment_id: assignment_id.into(),
            reservation_id,
            cause,
        }
    }
}

#[derive(Debug, serde::Serialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum IncompleteWorkerCause {
    #[error("budget interruption: grant={grant}, observed_floor={observed_floor}, terminal_acknowledgement={terminal_acknowledgement:?}")]
    BudgetInterruption {
        grant: u64,
        observed_floor: u64,
        thread_id: String,
        turn_id: String,
        terminal_acknowledgement:
            Option<crate::external_agent::codex_app_server::TurnTerminalStatus>,
    },
    #[error(
        "process did not complete successfully: exit_code={exit_code:?}, timed_out={timed_out}"
    )]
    Process {
        exit_code: Option<i32>,
        timed_out: bool,
    },
}

pub(super) fn is_clean_budget_stop(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<IncompleteWorkerOutcome>()
        .is_some_and(|outcome| outcome.clean_budget_stop)
}

pub(super) fn require_completed(
    context: &AssignmentExecutionContext<'_, '_>,
    capture: &CapturedChildAttempt<'_>,
) -> Result<()> {
    if external_process_completed(&capture.external_run, capture.launch_runtime) {
        return Ok(());
    }
    let rejected = IncompleteWorkerOutcome::from_run(
        &capture.external_run,
        capture.launch_runtime,
        capture.usage_settlement.reliability == DispatchUsageReliability::Reliable,
        capture.attempt_containment_verified && !capture.environment_blocked,
        &context.assignment.id,
        capture.budget_reservation.reservation.id,
    );
    with_supervisor_artifacts(context.artifacts, |writer, _| {
        write_artifact_json(
            writer,
            &capture
                .attempt_artifacts
                .raw_report_relative
                .with_extension("outcome.json"),
            &rejected,
            MAX_SUPERVISOR_REPORT_BYTES,
            ArtifactFileDisposition::PrivateEvidence,
        )
    })
    .with_context(|| rejected.to_string())?;
    Err(rejected.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervise::scheduler::cancel_aborted_concurrent_assignment;
    use std::sync::mpsc;

    #[test]
    fn gemini_clean_partitioned_budget_stop_preserves_funded_worker() -> Result<()> {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(120),
            ..Default::default()
        })?;
        let reserve = || -> Result<_> {
            Ok(ledger
                .reserve(BudgetReservationRequest {
                    role: AgentRole::Worker,
                    tokens: 20,
                    cost_usd: None,
                })?
                .reservation()
                .context("fixture Worker reservation refused")?
                .id)
        };
        let worker = reserve()?;
        let sibling_reservation = reserve()?;
        let grant = ledger
            .live_token_grant(worker)?
            .context("fixture Worker grant missing")?;
        let command = ExternalAgentCommand::codex(
            "gemini",
            ".",
            "prompt",
            "log",
            "result",
            Duration::from_secs(1),
        );
        let run = crate::external_agent::gemini_bridge::test_clean_partitioned_budget_stop_run(
            &command, grant,
        )?;
        let runtime = SupervisorRuntime::GeminiCli;
        assert!(!external_process_completed(&run, runtime));
        let settlement = ledger.reconcile(
            worker,
            UsageMeasurement::Reliable {
                tokens: 40,
                cost_usd: None,
            },
        )?;
        assert_eq!(settlement.report.active_reservations, 1);

        let batch = ProcessCancellation::new();
        let sibling = batch.child_scope();
        let (result, _) = run_isolated_worker_in_batch::<()>(&ledger, &batch, || {
            let rejected =
                IncompleteWorkerOutcome::from_run(&run, runtime, true, true, "worker", worker);
            (Err(rejected.into()), AssignmentExecutionOutcome::default())
        });
        assert!(is_clean_budget_stop(&result.unwrap_err()));
        assert!(!sibling.is_cancelled());
        assert!(!ledger
            .live_cost_stop_handle(sibling_reservation)
            .unwrap()
            .stopped());
        Ok(())
    }

    #[test]
    fn clean_partitioned_budget_stop_allows_active_coordinator_to_complete() -> Result<()> {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(100),
            ..Default::default()
        })?;
        let reserve = |role| -> Result<_> {
            let admission = ledger.reserve(BudgetReservationRequest {
                role,
                tokens: 20,
                cost_usd: None,
            })?;
            Ok(admission
                .reservation()
                .context("fixture reservation refused")?
                .id)
        };
        let worker = reserve(AgentRole::Worker)?;
        let sibling = reserve(AgentRole::ChildOrchestrator)?;
        let grant = ledger
            .live_token_grant_with_limit(worker, Some(35))?
            .context("fixture Worker grant missing")?;
        assert_eq!(grant.tokens(), 35);
        let cancellation = ProcessCancellation::new();
        let coordinator_a = cancellation.child_scope();
        let coordinator_b = cancellation.child_scope();
        let worker_batch = coordinator_a.child_scope();
        std::thread::scope(|scope| -> Result<()> {
            let (running_tx, running_rx) = mpsc::sync_channel(0);
            let (processed_tx, processed_rx) = mpsc::sync_channel(0);
            let ledger = &ledger;
            let sibling = scope.spawn(move || -> Result<()> {
                running_tx.send(())?;
                processed_rx.recv()?;
                assert!(!coordinator_b.is_cancelled());
                let settlement = ledger.reconcile(
                    sibling,
                    UsageMeasurement::Reliable {
                        tokens: 20,
                        cost_usd: Some(0.0),
                    },
                )?;
                assert!(settlement.report.new_dispatch_allowed);
                Ok(())
            });
            running_rx.recv()?;
            let stopped = run_isolated_worker_in_batch(ledger, &worker_batch, || {
                let result = (|| -> Result<()> {
                    grant.exhaust();
                    let settlement = ledger.reconcile(
                        worker,
                        UsageMeasurement::Reliable {
                            tokens: usize::try_from(grant.tokens())?,
                            cost_usd: Some(0.0),
                        },
                    )?;
                    assert!(settlement.report.new_dispatch_allowed);
                    assert_eq!(settlement.report.active_reservations, 1);
                    Err(IncompleteWorkerOutcome {
                        status: "rejected_incomplete",
                        usage_complete: true,
                        clean_budget_stop: true,
                        assignment_id: "worker-a".into(),
                        reservation_id: worker,
                        cause: IncompleteWorkerCause::BudgetInterruption {
                            grant: grant.tokens(),
                            observed_floor: grant.tokens(),
                            thread_id: "thread-a".into(),
                            turn_id: "turn-a".into(),
                            terminal_acknowledgement: Some(
                                crate::external_agent::codex_app_server::TurnTerminalStatus::Completed,
                            ),
                        },
                    }
                    .into())
                })();
                (result, AssignmentExecutionOutcome::default())
            });
            let mut outcome = AssignmentExecutionOutcome::default();
            let error =
                finish_isolated_worker_batch(ledger, &coordinator_a, &mut outcome, vec![stopped])
                    .expect_err("the incomplete Worker set must never authorize a continuation");
            assert!(is_clean_partitioned_batch_stop(&error));
            assert!(outcome.assignment_failed && outcome.budget_dispatch_stopped);
            let assignment: OrchestratorAssignment = serde_json::from_value(json!({
                "id": "coordinator-a",
                "phase": "execution",
            }))?;
            let report = stopped_isolated_worker_batch_report(
                &assignment,
                ledger,
                &coordinator_a,
                &outcome,
                error,
            )?;
            assert_eq!(report.id, assignment.id);
            assert_eq!(report.status, ReviewStatus::Failed);
            assert!(!report.accepted && !report.rejected);
            outcome.report = Some(report);
            assert!(!coordinator_a.is_cancelled());
            assert!(!worker_batch.is_cancelled());
            assert!(!cancel_aborted_concurrent_assignment(
                &outcome,
                &cancellation
            ));
            assert!(ledger.report()?.new_dispatch_allowed);
            processed_tx.send(())?;
            sibling.join().expect("coordinator B panicked")?;
            Ok(())
        })
    }
}
