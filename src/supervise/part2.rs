impl AssignmentExecutionOutcome {
    fn authority_requires_quarantine(&self) -> bool {
        self.nested_quiescence_unknown || self.external_containment_failed
    }

    fn quarantine_execution_authority(&mut self) {
        if self.authority_requires_quarantine() {
            self.quarantined_authority
                .claim_tokens
                .append(&mut self.claim_tokens);
            self.quarantined_authority
                .semantic_tokens
                .append(&mut self.semantic_tokens);
        }
    }

    fn fatal(message: impl Into<String>) -> Self {
        Self {
            fatal_error: Some(message.into()),
            ..Self::default()
        }
    }

    fn requires_scheduler_abort(&self) -> bool {
        self.fatal_error.is_some()
            || self.authority_requires_quarantine()
            || !self.release_errors.is_empty()
            || !self.semantic_release_errors.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AssignmentAdmissionState {
    Ready,
    Waiting,
    Suppressed { parent_assignment_id: String },
}

struct AssignmentExecutionContext<'a, 'writer> {
    index: usize,
    concurrent_mode: bool,
    plan: &'a SupervisorPlan,
    requested_plan: &'a SupervisorPlan,
    budget_config: &'a SupervisorBudgetConfig,
    consultant: &'a SupervisorConsultantPlan,
    assignment_metadata: &'a AssignmentMetadata,
    assignment: &'a OrchestratorAssignment,
    evidence_only_reaudit: Option<&'a EvidenceOnlyReauditSource>,
    options: &'a SupervisorRunOptions,
    repo: &'a Path,
    run_dir: &'a Path,
    dirs: &'a RunDirs,
    execution_runtime: SupervisorExecutionRuntime,
    execution_target: Option<&'a SupervisorExecutionTarget>,
    worktree_creation: SupervisorWorktreeCreation<'a>,
    manager: &'a WorktreeManager,
    reused: bool,
    sync_store: &'a SyncStore,
    semantic_store: &'a SemanticIntentStore,
    prepared_semantic_token: Option<u64>,
    prepared_semantic_findings: &'a [Finding],
    prepared_semantic_signals: &'a [SwarmHealthSignal],
    prepared_semantic_failed: bool,
    assignment_schedule: &'a [AssignmentScheduleEntry],
    field_guide: &'a SupervisorFieldGuidePrompt,
    serial_semantic_warn_intents: Option<&'a Mutex<Vec<(usize, SemanticIntent)>>>,
    semantic_block_order: Option<usize>,
    semantic_block_gate: Option<&'a SemanticBlockGate>,
    artifacts: &'a Mutex<SharedSupervisorArtifacts<'writer>>,
    budget_ledger: &'a RunBudgetLedger,
    budget_policy: AssignmentBudgetPolicy,
    admission_commit: Option<AdmissionCommitSignal>,
    runtime_model_catalog: &'a RuntimeModelCatalog,
    cancellation: ProcessCancellation,
    external_runner: &'a CancellableExternalRunner<'a>,
}

#[cfg(test)]
type BudgetAdmissionTestHook = Arc<dyn Fn(&str, &str) + Send + Sync>;

#[cfg(test)]
fn budget_admission_test_hooks() -> &'static Mutex<BTreeMap<String, BudgetAdmissionTestHook>> {
    static HOOKS: std::sync::OnceLock<Mutex<BTreeMap<String, BudgetAdmissionTestHook>>> =
        std::sync::OnceLock::new();
    HOOKS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
#[cfg(target_os = "linux")]
struct BudgetAdmissionTestHookGuard(String);

#[cfg(test)]
#[cfg(target_os = "linux")]
impl Drop for BudgetAdmissionTestHookGuard {
    fn drop(&mut self) {
        budget_admission_test_hooks()
            .lock()
            .unwrap()
            .remove(&self.0);
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
fn install_budget_admission_test_hook(
    run_id: &str,
    hook: BudgetAdmissionTestHook,
) -> BudgetAdmissionTestHookGuard {
    budget_admission_test_hooks()
        .lock()
        .unwrap()
        .insert(run_id.to_string(), hook);
    BudgetAdmissionTestHookGuard(run_id.to_string())
}

#[cfg(test)]
fn observe_budget_admission_for_test(run_id: &str, stage: &str, owner: &str) {
    let hook = budget_admission_test_hooks()
        .lock()
        .unwrap()
        .get(run_id)
        .cloned();
    if let Some(hook) = hook {
        hook(stage, owner);
    }
}

#[derive(Clone)]
struct AdmissionCommitSignal {
    sender: mpsc::SyncSender<()>,
    notified: Arc<AtomicBool>,
}

impl AdmissionCommitSignal {
    fn new() -> (Self, mpsc::Receiver<()>) {
        let (sender, receiver) = mpsc::sync_channel(1);
        (
            Self {
                sender,
                notified: Arc::new(AtomicBool::new(false)),
            },
            receiver,
        )
    }

    fn notify(&self) {
        if !self.notified.swap(true, Ordering::SeqCst) {
            let _ = self.sender.send(());
        }
    }
}

enum DispatchBudgetAdmission<'a> {
    Admitted(DispatchBudgetReservation<'a>),
    Refused(BudgetAdmissionRefusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchBudgetReservationState {
    Reserved(SupervisorRuntime),
    Invoked(SupervisorRuntime),
    Settled,
}

#[cfg(all(test, target_os = "linux"))]
#[path = "gemini_usage_tests.rs"]
mod gemini_usage_tests;

struct DispatchBudgetReservation<'a> {
    ledger: &'a RunBudgetLedger,
    reservation: BudgetReservation,
    pricing: Option<ModelPricing>,
    pricing_model: Option<String>,
    state: DispatchBudgetReservationState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchUsageReliability {
    Reliable,
    Estimated,
    Missing,
    NotStarted,
}

#[derive(Debug, Clone, PartialEq)]
struct DispatchUsageSettlement {
    observed_usage: Option<Usage>,
    reliability: DispatchUsageReliability,
    model: Option<String>,
    cost_usd: Option<f64>,
}

impl DispatchUsageSettlement {
    fn reliable_usage(&self) -> Option<Usage> {
        (self.reliability == DispatchUsageReliability::Reliable)
            .then_some(self.observed_usage)
            .flatten()
    }

    fn is_degraded(&self) -> bool {
        matches!(
            self.reliability,
            DispatchUsageReliability::Estimated | DispatchUsageReliability::Missing
        )
    }

    fn role_sample(&self, role: AgentRole, lens_id: Option<String>) -> Option<RoleUsageSample> {
        self.reliable_usage().map(|usage| RoleUsageSample {
            role,
            lens_id,
            model: self.model.clone(),
            usage,
            cost_usd: self.cost_usd,
        })
    }
}

#[cfg(test)]
std::thread_local! {
    static DISPATCH_PRE_RUNNER_FAULT: Cell<Option<AgentRole>> = const { Cell::new(None) };
}

#[cfg(test)]
fn set_dispatch_pre_runner_fault(role: AgentRole) {
    DISPATCH_PRE_RUNNER_FAULT.with(|fault| fault.set(Some(role)));
}

impl DispatchBudgetReservation<'_> {
    fn mark_invoked_for_runtime(&mut self, launch_runtime: SupervisorRuntime) -> Result<()> {
        self.validate_before_invocation(launch_runtime)?;
        // A completed claim stays charged, but a refused local launch never enters Invoked.
        self.ledger.shared_account.claim_for_provider_release(
            self.reservation.id.get(),
            runtime_name(launch_runtime),
            None,
        )?;
        self.state = DispatchBudgetReservationState::Invoked(launch_runtime);
        Ok(())
    }

    fn mark_invoked_for_executor(
        &mut self,
        launch_runtime: SupervisorRuntime,
        metadata: &AssignmentMetadata,
        assignment_id: &str,
        worker_id: Option<&str>,
    ) -> Result<()> {
        let selection = metadata.executor(assignment_id, worker_id);
        if selection == ExecutorSelection::Local {
            return self.mark_invoked_for_runtime(launch_runtime);
        }
        self.validate_before_invocation(launch_runtime)?;
        // Keep run-budget custody armed for reconciliation of existing SSH
        // attempts. Shared account claims belong to the transport launch boundary.
        self.state = DispatchBudgetReservationState::Invoked(launch_runtime);
        Ok(())
    }

    fn claim_before_ssh_launch(
        &self,
        attempt: crate::peer_quota::authority::QuotaAttempt,
        placed_runtime: Option<&str>,
    ) -> Result<()> {
        let DispatchBudgetReservationState::Invoked(runtime) = self.state else {
            bail!("SSH launch has no matching dispatch budget reservation");
        };
        if self.ledger.dispatch_stopped() {
            bail!("run budget stopped before SSH provider invocation");
        }
        let runtime = runtime_name(runtime);
        if placed_runtime.is_some_and(|placed| placed != runtime) {
            bail!("peer placement runtime does not match the dispatch budget runtime");
        }
        self.ledger
            .shared_account
            .reserve_and_claim_for_ssh(
                self.reservation.id.get(),
                runtime,
                attempt,
                placed_runtime.is_some(),
            )
            .context("shared account admission refused before SSH provider invocation")
    }

    fn with_ssh_launch_admission(
        &self,
        placed_runtime: Option<&str>,
        dispatch: impl FnOnce(
            &dyn Fn(crate::peer_quota::authority::QuotaAttempt) -> Result<()>,
        ) -> Result<ExternalAgentRun>,
    ) -> Result<ExternalAgentRun> {
        // The SSH transport records a textual no-start receipt. Retain the typed
        // fence refusal for checkpoint handling once custody confirms no launch.
        let weekly_refusal = std::cell::Cell::new(None);
        dispatch(
            &|attempt| match self.claim_before_ssh_launch(attempt, placed_runtime) {
                Err(error) if error.is::<account_quota::WeeklyReleaseRefused>() => {
                    let message = format!("{error:#}");
                    weekly_refusal.set(Some(error));
                    Err(anyhow::Error::msg(message))
                }
                admission => admission,
            },
        )
        .map_err(|error| {
            if let Some(refusal) = weekly_refusal
                .take()
                .filter(|_| !remote_execution::launch_may_have_started(&error))
            {
                return refusal.context(format!("{error:#}"));
            }
            error
        })
    }

    fn validate_before_invocation(&self, launch_runtime: SupervisorRuntime) -> Result<()> {
        if self.state != DispatchBudgetReservationState::Reserved(launch_runtime) {
            bail!("budget reservation was invoked outside its reserved runtime or state");
        }
        if self.ledger.dispatch_stopped() {
            bail!("run budget stopped before provider invocation");
        }
        if launch_runtime != SupervisorRuntime::Fake && self.pricing.is_some() {
            let current = self.pricing_model.as_deref().and_then(|model| {
                self.ledger
                    .operator_pricing
                    .as_ref()
                    .and_then(|view| view.price_for(launch_runtime, model))
            });
            if current != self.pricing {
                bail!("pricing_contract applicability changed before provider invocation");
            }
        }
        #[cfg(test)]
        if DISPATCH_PRE_RUNNER_FAULT
            .with(|fault| fault.replace(None))
            .is_some_and(|role| role == self.reservation.role)
        {
            bail!(
                "injected '{}' pre-runner preparation failure",
                self.reservation.role.as_str()
            );
        }
        Ok(())
    }

    #[cfg(test)]
    fn mark_invoked(&mut self) -> Result<()> {
        self.mark_invoked_for_runtime(SupervisorRuntime::Codex)
    }

    fn settle_not_started(&mut self) -> Result<()> {
        if self.state == DispatchBudgetReservationState::Settled {
            bail!("budget reservation was already settled");
        }
        self.ledger
            .release(self.reservation.id)
            .context("failed to release budget for a dispatch that never started")?;
        self.state = DispatchBudgetReservationState::Settled;
        Ok(())
    }

    fn settle_invoked_without_usage(&mut self) -> Result<()> {
        let DispatchBudgetReservationState::Invoked(runtime) = self.state else {
            bail!("budget reservation has no invoked dispatch to reconcile");
        };
        self.ledger.reconcile_for_runtime_if_configured(
            self.reservation.id,
            UsageMeasurement::Missing,
            Some(runtime_name(runtime)),
        )?;
        self.state = DispatchBudgetReservationState::Settled;
        Ok(())
    }

    fn settle_bound_runtime(
        &mut self,
        run: &ExternalAgentRun,
        command: &ExternalAgentCommand,
    ) -> Result<DispatchUsageSettlement> {
        let DispatchBudgetReservationState::Invoked(launch_runtime) = self.state else {
            bail!("budget reservation was settled before its dispatch was invoked")
        };
        if launch_runtime == SupervisorRuntime::GeminiCli {
            // Complete allocation comes only from the private bridge. Failed or
            // partial attempts retain their lower bound without becoming zero.
            let held = run.gemini_bridge_evidence();
            let usage = held.and_then(|evidence| evidence.usage_for_command(command));
            let model = held
                .and_then(|evidence| evidence.observed_model_for_command(command))
                .map(str::to_owned);
            let reliability = if held.is_some_and(|evidence| evidence.no_release_quiescent)
                || !external_dispatch_may_have_started(run, launch_runtime)
            {
                self.ledger.release(self.reservation.id)?;
                DispatchUsageReliability::NotStarted
            } else {
                let (measurement, reliability) = if let Some(usage) = usage.filter(|_| {
                    external_safety_verified(run, launch_runtime)
                        && (external_process_completed(run, launch_runtime)
                            || (!run.publishable
                                && !run.timed_out
                                && held.is_some_and(|evidence| evidence.clean_local_budget_stop)))
                }) {
                    (
                        UsageMeasurement::Reliable {
                            tokens: usage.total_tokens,
                            cost_usd: None,
                        },
                        DispatchUsageReliability::Reliable,
                    )
                } else if let Some(tokens) = held.and_then(|evidence| evidence.tokens) {
                    (
                        UsageMeasurement::Estimated {
                            tokens,
                            cost_usd: None,
                        },
                        DispatchUsageReliability::Estimated,
                    )
                } else {
                    (UsageMeasurement::Missing, DispatchUsageReliability::Missing)
                };
                self.ledger.reconcile_priced_dispatch(
                    self.reservation.id,
                    measurement,
                    Some(runtime_name(launch_runtime)),
                    Some(ChargePricing {
                        basis: ChargePricingBasis::Unpriced,
                        contract: self
                            .ledger
                            .operator_pricing
                            .as_ref()
                            .map(|view| view.provenance()),
                        runtime: Some(runtime_name(launch_runtime).to_string()),
                        model: model.clone(),
                    }),
                )?;
                reliability
            };
            self.state = DispatchBudgetReservationState::Settled;
            return Ok(DispatchUsageSettlement {
                observed_usage: usage,
                reliability,
                model,
                cost_usd: None,
            });
        }
        // Match the returned host-held receipt to the admitted reservation before
        // assigning its usage. Even a mismatch consumes a conservative charge once.
        let invocation = command.live_budget_invocation().ok().flatten();
        let returned = run.live_budget_invocation();
        let commands = run.codex_command_execution_evidence();
        let identity_verified = self.ledger.observe_dispatch_identity(
            self.reservation.id,
            returned,
            run.authenticated_app_server_evidence()
                .and_then(|e| e.thread_id.clone()),
            commands.map(|e| e.turn_id.clone()),
        )?;
        let usage =
            external_usage_for_runtime(run, command, launch_runtime).filter(|_| identity_verified);
        // One parent-owned allocation feeds both the ledger and every role/lens report.
        // A reroute notice cannot allocate cumulative turn usage between models.
        let model = match launch_runtime {
            SupervisorRuntime::Codex => run
                .authenticated_codex_evidence()
                .filter(|evidence| evidence.requested_model == command.model)
                .filter(|_| usage.is_some() && run.authenticated_codex_usage() == usage)
                .and_then(|evidence| evidence.usage_model())
                .map(str::to_owned),
            // Native headless usage does not attest the provider's actual model.
            SupervisorRuntime::Grok => None,
            SupervisorRuntime::ClaudeCode => run.authenticated_claude_model().map(str::to_owned),
            SupervisorRuntime::DeepSeek => crate::runtime_adapter::deepseek::served_model(
                run.stdout_bytes(),
                command.model.as_deref(),
            ),
            // Vibe's held export attests token counters only. The served model
            // stays unknown; the requested model is never promoted to served.
            SupervisorRuntime::Vibe => None,
            _ => command.model.clone(),
        };
        let pricing = match launch_runtime {
            SupervisorRuntime::Fake => self.pricing,
            // Neither native stream attests provider pricing. Reservation estimates do not
            // establish actual money spent.
            SupervisorRuntime::Grok | SupervisorRuntime::ClaudeCode => None,
            // Vibe cost is always unknown: the export carries no attributable
            // price, and configured operator rates are never actual spend.
            SupervisorRuntime::Vibe => None,
            _ => model.as_deref().and_then(|model| {
                self.ledger
                    .operator_pricing
                    .as_ref()
                    .and_then(|view| view.price_for(launch_runtime, model))
            }),
        };
        let cost_usd = usage
            .and_then(|usage| pricing.map(|pricing| pricing.cost_usd(usage)))
            .filter(|cost| cost.is_finite());
        // Identity acceptance is deliberately separate from complete token accounting.
        // This does not relax external_process_completed or any publication gate.
        let token_process_completed = match launch_runtime {
            SupervisorRuntime::Grok => run
                .authenticated_grok_usage(command)
                .is_some_and(|(_, complete)| complete),
            SupervisorRuntime::ClaudeCode => run.authenticated_claude_usage_complete(),
            // Complete Vibe accounting is the parent-held export capture, not a
            // re-parse of stdout or of a mutable export after staging cleanup.
            SupervisorRuntime::Vibe => run
                .vibe_usage(command)
                .is_some_and(|(_, complete)| complete),
            SupervisorRuntime::DeepSeek => {
                (command.workspace_access != WorkspaceAccess::ReadWrite
                    || run.deepseek_writable_qualification_usage(command).is_ok())
                    && crate::runtime_adapter::deepseek::run_completed(
                        run.stdout_bytes(),
                        command.model.as_deref(),
                        command.reasoning_effort.as_deref(),
                    )
                    && external_safety_verified(run, launch_runtime)
                    && run.publishable
                    && run.exit_code == Some(0)
                    && !run.timed_out
                    && run.error.is_none()
            }
            _ if run.authenticated_codex_evidence().is_some() => {
                run.authenticated_codex_usage_complete()
            }
            _ => external_process_completed(run, launch_runtime),
        };
        // Vibe limit stops and clean Codex turns at a grant boundary can supply
        // complete counters while remaining ineligible for publication.
        let usage_reliability_verified = match launch_runtime {
            SupervisorRuntime::Vibe => {
                external_containment_verified(run, launch_runtime)
                    && !run.timed_out
                    && matches!(run.exit_code, Some(0) | Some(3))
            }
            SupervisorRuntime::Codex if run.budget_interruption().is_some() => {
                run.completed_codex_turn_at_budget_stop()
                    && !run.timed_out
                    && external_containment_verified(run, launch_runtime)
            }
            _ => external_safety_verified(run, launch_runtime),
        };
        let codex_protocol_usage_verified = commands.is_none_or(|commands| {
            use crate::external_agent::codex_app_server::TurnTerminalStatus;
            commands.turn_status == TurnTerminalStatus::Completed
                && run
                    .authenticated_app_server_evidence()
                    .is_some_and(|evidence| run.codex_parent_evidence.as_ref() == Some(evidence))
        });
        let capacity_rejection_verified = launch_runtime == SupervisorRuntime::Vibe
            && identity_verified
            && run.held_provider_capacity_failure(command).is_some()
            && external_containment_verified(run, launch_runtime)
            && !run.timed_out
            && run.exit_code == Some(2)
            && !run.stdout.raw_capture_truncated();
        let settlement = if external_dispatch_may_have_started(run, launch_runtime) {
            let (measurement, reliability) = match usage {
                Some(usage) if capacity_rejection_verified && token_process_completed => (
                    UsageMeasurement::ProviderCapacityRejected {
                        reported_tokens: Some(usage.total_tokens),
                    },
                    DispatchUsageReliability::Reliable,
                ),
                Some(usage)
                    if token_process_completed
                        && usage_reliability_verified
                        && !run.stdout.raw_capture_truncated()
                        && codex_protocol_usage_verified =>
                {
                    (
                        UsageMeasurement::Reliable {
                            tokens: usage.total_tokens,
                            cost_usd,
                        },
                        DispatchUsageReliability::Reliable,
                    )
                }
                Some(usage) => (
                    UsageMeasurement::Estimated {
                        tokens: usage.total_tokens,
                        cost_usd,
                    },
                    DispatchUsageReliability::Estimated,
                ),
                None => (UsageMeasurement::Missing, DispatchUsageReliability::Missing),
            };
            self.ledger
                .reconcile_priced_dispatch(
                    self.reservation.id,
                    measurement,
                    Some(runtime_name(launch_runtime)),
                    Some(ChargePricing {
                        basis: if cost_usd.is_none() {
                            ChargePricingBasis::Unpriced
                        } else if launch_runtime == SupervisorRuntime::Fake {
                            ChargePricingBasis::Synthetic
                        } else {
                            ChargePricingBasis::OperatorContractEstimate
                        },
                        contract: self
                            .ledger
                            .operator_pricing
                            .as_ref()
                            .map(|view| view.provenance()),
                        runtime: Some(runtime_name(launch_runtime).to_string()),
                        model: model.clone(),
                    }),
                )
                .context("failed to reconcile started dispatch budget reservation")?;
            // A Worker launch without a live budget grant (for example Vibe) has
            // no dispatch binding; retain its parent-held identity instead (#1058).
            let unbound_identity = command.agent_lifecycle.as_ref().filter(|_| {
                self.reservation.role == AgentRole::Worker
                    && launch_runtime != SupervisorRuntime::Codex
                    && invocation.is_none()
                    && reliability == DispatchUsageReliability::Reliable
            });
            if let Some(identity) = unbound_identity {
                self.ledger
                    .record_unbound_worker_settlement(
                        self.reservation.id,
                        &identity.task_id,
                        identity.parent.as_deref(),
                    )
                    .context("failed to record the unbound Worker settlement")?;
            }
            DispatchUsageSettlement {
                observed_usage: usage,
                reliability,
                model,
                cost_usd,
            }
        } else {
            self.ledger
                .release(self.reservation.id)
                .context("failed to release budget for a dispatch that never started")?;
            DispatchUsageSettlement {
                observed_usage: usage,
                reliability: DispatchUsageReliability::NotStarted,
                model: None,
                cost_usd: None,
            }
        };
        self.state = DispatchBudgetReservationState::Settled;
        if !identity_verified || (returned.is_some() && returned != invocation.as_ref()) {
            bail!("returned live budget invocation does not match the admitted reservation");
        }
        Ok(settlement)
    }

    #[cfg(test)]
    fn settle(
        &mut self,
        run: &ExternalAgentRun,
        runtime: SupervisorRuntime,
        command: &ExternalAgentCommand,
    ) -> Result<DispatchUsageSettlement> {
        if !matches!(self.state, DispatchBudgetReservationState::Invoked(bound) if bound == runtime)
        {
            bail!("test settlement runtime does not match the retained launch runtime");
        }
        self.settle_bound_runtime(run, command)
    }
}

impl Drop for DispatchBudgetReservation<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.ledger.shared_account.finish(self.reservation.id.get()) {
            eprintln!("shared account settlement could not be confirmed: {error}");
        }
        let result = match self.state {
            DispatchBudgetReservationState::Reserved(_) => {
                self.ledger.release(self.reservation.id).map(|_| ())
            }
            DispatchBudgetReservationState::Invoked(launch_runtime) => self
                .ledger
                .reconcile_for_runtime_if_configured(
                    self.reservation.id,
                    UsageMeasurement::Missing,
                    Some(runtime_name(launch_runtime)),
                )
                .map(|_| ()),
            DispatchBudgetReservationState::Settled => Ok(()),
        };
        if result.is_ok() {
            self.state = DispatchBudgetReservationState::Settled;
        }
    }
}

#[derive(Default)]
struct SemanticBlockGate {
    next_order: Mutex<usize>,
    changed: std::sync::Condvar,
}

struct SemanticBlockTurn<'a> {
    next_order: std::sync::MutexGuard<'a, usize>,
    gate: &'a SemanticBlockGate,
}

impl Drop for SemanticBlockTurn<'_> {
    fn drop(&mut self) {
        *self.next_order = self.next_order.saturating_add(1);
        self.gate.changed.notify_all();
    }
}

impl SemanticBlockGate {
    fn wait_for_turn(&self, order: usize) -> Result<SemanticBlockTurn<'_>> {
        let mut next_order = match self.next_order.lock() {
            Ok(next_order) => next_order,
            Err(poisoned) => poisoned.into_inner(),
        };
        while *next_order < order {
            next_order = match self.changed.wait(next_order) {
                Ok(next_order) => next_order,
                Err(poisoned) => poisoned.into_inner(),
            };
        }
        if *next_order != order {
            bail!(
                "semantic Block dispatch order {order} was already passed at {}",
                *next_order
            );
        }
        Ok(SemanticBlockTurn {
            next_order,
            gate: self,
        })
    }
}

struct CompletionSignal {
    index: usize,
    sender: mpsc::Sender<usize>,
}

impl Drop for CompletionSignal {
    fn drop(&mut self) {
        let _ = self.sender.send(self.index);
    }
}

#[derive(Default)]
struct PreparedSemanticAssignment {
    token: Option<u64>,
    findings: Vec<Finding>,
    health_signals: Vec<SwarmHealthSignal>,
    assignment_failed: bool,
}

#[cfg(test)]
fn test_runtime_model_catalog(
    plan: &SupervisorPlan,
    runtime: SupervisorRuntime,
) -> Result<RuntimeModelCatalog> {
    match runtime {
        SupervisorRuntime::Codex => {
            let mut models = if plan.role_models.is_empty() {
                crate::selection::built_in_prior_dataset()?
                    .models
                    .into_iter()
                    .filter(|prior| prior.runtime == "codex")
                    .filter(|prior| {
                        crate::selection::runtime_model_policy::offered_by_codex_cli_0_162(
                            &prior.model,
                        )
                    })
                    .map(|prior| prior.model)
                    .collect::<BTreeSet<_>>()
            } else {
                [
                    AgentRole::Supervisor,
                    AgentRole::ChildOrchestrator,
                    AgentRole::Worker,
                    AgentRole::GateClassifier,
                    AgentRole::Auditor,
                ]
                .into_iter()
                .flat_map(|role| {
                    let selection = effective_role_model_selection(plan, role);
                    let mut models = selection.configured_model_chain();
                    if let UnavailableModelFallback::OrderedCatalogChain(chain) =
                        selection.unavailable_model_fallback
                    {
                        models.extend(chain.budget_degrade_models);
                    }
                    models
                })
                .collect::<BTreeSet<_>>()
            };
            models.extend(
                plan.review_lenses
                    .iter()
                    .map(|lens| lens.backend.model().to_string()),
            );
            CodexRuntimeModelCatalog::from_slugs(models).map(RuntimeModelCatalog::Codex)
        }
        SupervisorRuntime::Fake => Ok(RuntimeModelCatalog::LocalDeterministicFake),
        SupervisorRuntime::Grok
        | SupervisorRuntime::Cursor
        | SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::DeepSeek
        | SupervisorRuntime::Vibe => Ok(RuntimeModelCatalog::OperatorDeclared),
    }
}

#[cfg(test)]
fn run_supervisor_plan_with_runner(
    plan: SupervisorPlan,
    consultant: SupervisorConsultantPlan,
    options: SupervisorRunOptions,
    execution_runtime: SupervisorExecutionRuntime,
    external_runner: &mut (dyn FnMut(&ExternalAgentCommand) -> ExternalAgentRun + Send),
) -> Result<SupervisorFinalReport> {
    run_supervisor_plan_with_budget_and_runner(
        plan,
        consultant,
        SupervisorBudgetConfig::default(),
        options,
        execution_runtime,
        external_runner,
    )
}

#[cfg(test)]
fn run_supervisor_plan_with_budget_and_runner(
    plan: SupervisorPlan,
    consultant: SupervisorConsultantPlan,
    run_budget: SupervisorBudgetConfig,
    options: SupervisorRunOptions,
    execution_runtime: SupervisorExecutionRuntime,
    external_runner: &mut (dyn FnMut(&ExternalAgentCommand) -> ExternalAgentRun + Send),
) -> Result<SupervisorFinalReport> {
    let runtime_model_catalog = test_runtime_model_catalog(&plan, options.runtime)?;
    run_supervisor_plan_with_budget_catalog_and_runner(
        plan,
        consultant,
        run_budget,
        options,
        execution_runtime,
        Ok(runtime_model_catalog),
        external_runner,
    )
}

#[cfg(test)]
fn run_supervisor_plan_with_runtime_model_catalog_and_runner(
    plan: SupervisorPlan,
    consultant: SupervisorConsultantPlan,
    options: SupervisorRunOptions,
    execution_runtime: SupervisorExecutionRuntime,
    runtime_model_catalog: RuntimeModelCatalogAcquisition,
    external_runner: &mut (dyn FnMut(&ExternalAgentCommand) -> ExternalAgentRun + Send),
) -> Result<SupervisorFinalReport> {
    run_supervisor_plan_with_budget_catalog_and_runner(
        plan,
        consultant,
        SupervisorBudgetConfig::default(),
        options,
        execution_runtime,
        runtime_model_catalog,
        external_runner,
    )
}

#[cfg(test)]
fn bind_assessed_injected_plan(
    plan: &SupervisorPlan,
    repo: &Path,
    metadata: &mut SupervisorPlanMetadata,
) -> Result<crate::selection::routing_policy::RoutingPolicyGuard> {
    let frozen = crate::selection::routing_policy::load_routing_policy(repo)?;
    let mut paths = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    let mut modules = BTreeSet::new();
    let mut dependencies = BTreeSet::new();
    for assignment in &plan.assignments {
        paths.extend(assignment.assigned_paths.iter().cloned());
        symbols.extend(assignment.semantic_symbols.iter().cloned());
        modules.extend(assignment.semantic_modules.iter().cloned());
        dependencies.extend(
            assignment
                .decision_refs
                .iter()
                .map(|reference| reference.question_key().to_owned()),
        );
        for worker in &assignment.worker_assignments {
            paths.extend(worker.assigned_paths.iter().cloned());
            symbols.extend(worker.semantic_symbols.iter().cloned());
            modules.extend(worker.semantic_modules.iter().cloned());
        }
    }
    // Declare one bounded fixture task over its actual scope union. The selector
    // recounts final execution topology; this grants no account or launch authority.
    let proposal: crate::planning::TaskDecompositionProposal = serde_json::from_value(json!({
        "fragments":[{"id":"injected-fixture", "text": &plan.task}],
        "assignments":[{"id":"injected-fixture", "task": &plan.task,
            "fragment_ids":["injected-fixture"], "assigned_paths":paths,
            "semantic_symbols":symbols, "semantic_modules":modules,
            "decision_dependencies":dependencies}],
        "diagnostics":{"degraded":false, "notes":[]},
        "disjointness":{"disjoint":true, "conflicts":[]}
    }))?;
    let assessment = task_routing::assess_task_routing(&plan.task, &proposal, &frozen)?;
    let mut document = serde_json::to_value(plan)?;
    document["resolved_routing_policy"] = serde_json::to_value(&frozen)?;
    document["task_routing_assessment"] = serde_json::to_value(assessment)?;
    let loaded = plan_api::parse_supervisor_plan_with_consultant_in_repo(
        &serde_json::to_string(&document)?,
        Some(repo),
    )?;
    // Preserve the original plan, consultant, budget, lenses and assignment metadata.
    // Only carry the parser-validated assessment and its exact frozen policy.
    metadata.resolved_routing_policy = loaded.plan_metadata.resolved_routing_policy;
    metadata.task_routing_assessment = loaded.plan_metadata.task_routing_assessment;
    crate::selection::routing_policy::bind_routing_policy(metadata.resolved_routing_policy.clone())
}

#[cfg(test)]
fn run_supervisor_plan_with_budget_catalog_and_runner(
    plan: SupervisorPlan,
    consultant: SupervisorConsultantPlan,
    run_budget: SupervisorBudgetConfig,
    options: SupervisorRunOptions,
    execution_runtime: SupervisorExecutionRuntime,
    runtime_model_catalog: RuntimeModelCatalogAcquisition,
    external_runner: &mut (dyn FnMut(&ExternalAgentCommand) -> ExternalAgentRun + Send),
) -> Result<SupervisorFinalReport> {
    let mut plan_metadata = SupervisorPlanMetadata {
        run_budget,
        operator_pricing: tests::synthetic_fixture_pricing(&plan, options.runtime)?,
        ..SupervisorPlanMetadata::default()
    };
    // Simulation retains its existing legacy path. Explicit loaded-plan and
    // catalog-failure controls do not receive an invented assessment.
    let _routing_policy = if execution_runtime == SupervisorExecutionRuntime::Verified
        && runtime_model_catalog.is_ok()
        && !plan.assignments.is_empty()
    {
        Some(bind_assessed_injected_plan(
            &plan,
            &options.repo,
            &mut plan_metadata,
        )?)
    } else {
        None
    };
    let serialized_runner = Mutex::new(external_runner);
    let worktree_creation = match execution_runtime {
        SupervisorExecutionRuntime::Verified => SupervisorWorktreeCreation::VerifiedTestOnly,
        SupervisorExecutionRuntime::NonpublishableSimulation => {
            SupervisorWorktreeCreation::TestOnly
        }
    };
    run_supervisor_plan_with_runner_and_creation(
        LoadedSupervisorPlan {
            plan,
            consultant,
            assignment_metadata: AssignmentMetadata::new(),
            plan_metadata,
        },
        options,
        1,
        execution_runtime,
        worktree_creation,
        runtime_model_catalog,
        &|command, _cancellation, _review_runtime| match serialized_runner.lock() {
            Ok(mut runner) => runner(command),
            Err(poisoned) => poisoned.into_inner()(command),
        },
    )
}

#[cfg(test)]
fn run_loaded_supervisor_plan_with_runner(
    loaded: LoadedSupervisorPlan,
    options: SupervisorRunOptions,
    external_runner: &mut (dyn FnMut(&ExternalAgentCommand, bool) -> ExternalAgentRun + Send),
) -> Result<SupervisorFinalReport> {
    let runtime_model_catalog = test_runtime_model_catalog(&loaded.plan, options.runtime)?;
    let serialized_runner = Mutex::new(external_runner);
    run_supervisor_plan_with_runner_and_creation(
        loaded,
        options,
        1,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        SupervisorWorktreeCreation::TestOnly,
        Ok(runtime_model_catalog),
        &|command, _cancellation, review_runtime| match serialized_runner.lock() {
            Ok(mut runner) => runner(command, review_runtime.is_some()),
            Err(poisoned) => poisoned.into_inner()(command, review_runtime.is_some()),
        },
    )
}

#[cfg(test)]
fn run_supervisor_plan_with_concurrent_runner(
    plan: SupervisorPlan,
    consultant: SupervisorConsultantPlan,
    options: SupervisorRunOptions,
    max_concurrent_children: usize,
    external_runner: &(dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun + Send + Sync),
) -> Result<SupervisorFinalReport> {
    run_supervisor_plan_with_budget_and_concurrent_runner(
        plan,
        consultant,
        SupervisorBudgetConfig::default(),
        options,
        max_concurrent_children,
        external_runner,
    )
}

#[cfg(test)]
fn run_supervisor_plan_with_budget_and_concurrent_runner(
    plan: SupervisorPlan,
    consultant: SupervisorConsultantPlan,
    run_budget: SupervisorBudgetConfig,
    options: SupervisorRunOptions,
    max_concurrent_children: usize,
    external_runner: &(dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun + Send + Sync),
) -> Result<SupervisorFinalReport> {
    let runtime_model_catalog = test_runtime_model_catalog(&plan, options.runtime)?;
    let mut plan_metadata = SupervisorPlanMetadata {
        run_budget,
        operator_pricing: tests::synthetic_fixture_pricing(&plan, options.runtime)?,
        ..SupervisorPlanMetadata::default()
    };
    scheduler::carry_selected_concurrent_fixture_metadata(
        &plan,
        &options,
        &runtime_model_catalog,
        &mut plan_metadata,
    )?;
    run_supervisor_plan_with_runner_and_creation(
        LoadedSupervisorPlan {
            plan,
            consultant,
            assignment_metadata: AssignmentMetadata::new(),
            plan_metadata,
        },
        options,
        max_concurrent_children,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        SupervisorWorktreeCreation::TestOnly,
        Ok(runtime_model_catalog),
        &|command, _cancellation, _review_runtime| external_runner(command),
    )
}

#[cfg(test)]
fn run_supervisor_plan_with_concurrent_cancellable_runner(
    plan: SupervisorPlan,
    consultant: SupervisorConsultantPlan,
    options: SupervisorRunOptions,
    max_concurrent_children: usize,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<SupervisorFinalReport> {
    let runtime_model_catalog = test_runtime_model_catalog(&plan, options.runtime)?;
    let mut plan_metadata = SupervisorPlanMetadata {
        operator_pricing: tests::synthetic_fixture_pricing(&plan, options.runtime)?,
        ..SupervisorPlanMetadata::default()
    };
    scheduler::carry_selected_concurrent_fixture_metadata(
        &plan,
        &options,
        &runtime_model_catalog,
        &mut plan_metadata,
    )?;
    run_supervisor_plan_with_runner_and_creation(
        LoadedSupervisorPlan {
            plan,
            consultant,
            assignment_metadata: AssignmentMetadata::new(),
            plan_metadata,
        },
        options,
        max_concurrent_children,
        SupervisorExecutionRuntime::NonpublishableSimulation,
        SupervisorWorktreeCreation::TestOnly,
        Ok(runtime_model_catalog),
        external_runner,
    )
}

#[cfg(test)]
fn validate_legacy_supervisor_plan(plan: SupervisorPlan) -> Result<SupervisorPlan> {
    let metadata = SupervisorPlanMetadata {
        assignment_schedule: plan
            .assignments
            .iter()
            .enumerate()
            .map(|(flattened_index, assignment)| AssignmentScheduleEntry {
                assignment_id: assignment.id.trim().to_string(),
                parent_assignment_id: None,
                depth: MIN_SUPERVISOR_DEPTH,
                flattened_index,
            })
            .collect(),
        ..SupervisorPlanMetadata::default()
    };
    validate_supervisor_plan(plan, metadata).map(|(plan, _)| plan)
}

#[derive(Debug, Clone)]
struct AssignmentSemanticScope<'a> {
    label: String,
    semantic_symbols: &'a [String],
    semantic_modules: &'a [String],
}

enum SemanticAssignmentCoordination {
    Ready(Option<u64>),
    Blocked(usize),
}

struct ChildReportCollectionContext<'a> {
    assignment: &'a OrchestratorAssignment,
    assignment_metadata: &'a AssignmentMetadata,
    report_path: &'a Path,
    external_run: &'a ExternalAgentRun,
    external_command: &'a ExternalAgentCommand,
    worktree_path: &'a Path,
    child_base_head: &'a Oid,
    worker_journals: &'a WorkerExecutionJournalEvidenceSet,
    evidence_only_source: Option<&'a OrchestratorReviewReport>,
    observed_changed_paths: Option<&'a [PathBuf]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SupervisorCandidateInspection {
    binding: CandidateValidationBinding,
    changed_paths: Vec<PathBuf>,
}

struct AuditorReviewPathCoverage {
    missing_paths: Vec<PathBuf>,
    excluded_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrimaryWorktreeSnapshot {
    head: PrimaryHeadSnapshot,
    index: BTreeMap<PrimaryIndexEntryKey, PrimaryIndexEntryState>,
    index_storage: PrimaryIndexStorageSnapshot,
    status: BTreeMap<Vec<u8>, PrimaryStatusState>,
    worktree: BTreeMap<Vec<u8>, PrimaryPathState>,
    inspection_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrimaryHeadSnapshot {
    detached: bool,
    reference_name: Option<Vec<u8>>,
    symbolic_target: Option<Vec<u8>>,
    target: Option<Oid>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PrimaryIndexEntryKey {
    path: Vec<u8>,
    stage: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrimaryIndexEntryState {
    id: Oid,
    mode: u32,
    tag: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrimaryStatusState {
    code: [u8; 2],
    original_path: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrimaryIndexStorageSnapshot {
    worktree_index: IndexFileSnapshot,
    shared_index: Option<SharedIndexFileSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SharedIndexFileSnapshot {
    path: PathBuf,
    storage: IndexFileSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum IndexFileSnapshot {
    Missing,
    Present { bytes: u64, digest: Oid },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrimaryPathState {
    Missing,
    File {
        id: Oid,
        mode: u32,
    },
    Symlink {
        target: PathBuf,
        mode: u32,
    },
    Directory {
        nested_repository: Option<Box<PrimaryWorktreeSnapshot>>,
        contents_digest: Option<Oid>,
        mode: u32,
    },
    Other {
        mode: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrimaryIntegrityChanges {
    details: Vec<String>,
    paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrimaryScopeSnapshot {
    files: BTreeMap<PathBuf, PrimaryScopedFileState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PrimaryScopedFileState {
    Missing,
    File { id: Oid, mode: u32, bytes: Vec<u8> },
}

impl PrimaryIntegrityChanges {
    fn is_empty(&self) -> bool {
        self.details.is_empty()
    }
}

impl PrimaryWorktreeSnapshot {
    fn inspection_problem(&self) -> Option<String> {
        if let Some(error) = &self.inspection_error {
            return Some(error.clone());
        }
        self.worktree.iter().find_map(|(path, state)| {
            let PrimaryPathState::Directory {
                nested_repository: Some(nested),
                ..
            } = state
            else {
                return None;
            };
            nested.inspection_problem().map(|error| {
                format!(
                    "nested repository {}: {error}",
                    finding_path_from_git_bytes(path).display()
                )
            })
        })
    }
}

#[derive(Debug, Clone)]
struct ClaimConflictDetail {
    path: PathBuf,
    owner: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedReport<T> {
    report: T,
    recovered: bool,
}

#[cfg(test)]
fn create_invocation_scratches(
    writer: &mut ArtifactRunWriter,
) -> Result<(ArtifactScratchDirectory, ArtifactScratchDirectory)> {
    create_named_invocation_scratches(writer, Path::new("incoming"), Path::new("capture"))
}

struct AcceptedFieldGuideDraft {
    source_node: String,
    source_role: &'static str,
    finding_bytes: usize,
    context_bytes: usize,
    draft: FieldGuideDraft,
}

trait ReportStatus {
    fn accepted(&self) -> bool;
    fn rejected(&self) -> bool;
    fn status(&self) -> ReviewStatus;
}

impl ReportStatus for OrchestratorReviewReport {
    fn accepted(&self) -> bool {
        self.accepted
    }

    fn rejected(&self) -> bool {
        self.rejected
    }

    fn status(&self) -> ReviewStatus {
        self.status
    }
}

impl ReportStatus for WorkerReport {
    fn accepted(&self) -> bool {
        self.accepted
    }

    fn rejected(&self) -> bool {
        self.rejected
    }

    fn status(&self) -> ReviewStatus {
        self.status
    }
}

impl ReportStatus for AuditorReport {
    fn accepted(&self) -> bool {
        self.accepted
    }

    fn rejected(&self) -> bool {
        self.rejected
    }

    fn status(&self) -> ReviewStatus {
        self.status
    }
}

#[derive(Debug, Clone, PartialEq)]
struct RoleUsageSample {
    role: AgentRole,
    lens_id: Option<String>,
    model: Option<String>,
    usage: Usage,
    cost_usd: Option<f64>,
}

struct RoleUsageAggregation {
    reports: BTreeMap<AgentRole, RoleUsageReport>,
    lens_reports: Vec<ReviewLensUsageReport>,
    total_usage: Option<Usage>,
    total_cost_usd: Option<f64>,
    lens_total_usage: Option<Usage>,
    lens_total_cost_usd: Option<f64>,
}

#[derive(Debug)]
struct RunDirs {
    run_dir: PathBuf,
    assignments: PathBuf,
    schemas: PathBuf,
    reports: PathBuf,
}

impl RunDirs {
    fn for_writer(writer: &ArtifactRunWriter) -> Self {
        let run_dir = writer.run_dir().to_path_buf();
        Self {
            assignments: run_dir.join("assignments"),
            schemas: run_dir.join("schemas"),
            reports: run_dir.join("reports"),
            run_dir,
        }
    }

    fn relative(&self, path: &Path) -> Result<PathBuf> {
        path.strip_prefix(&self.run_dir)
            .map(Path::to_path_buf)
            .with_context(|| {
                format!(
                    "artifact path {} is outside supervise run {}",
                    path.display(),
                    self.run_dir.display()
                )
            })
    }
}

#[derive(Debug, Clone)]
struct PathOwner {
    id: String,
    path: PathBuf,
}

#[cfg(test)]
mod codex_budget_interruption_settlement_tests {
    use super::*;
    use crate::external_agent::codex_app_server::{
        BudgetInterruption, CommandExecutionEvidence, TurnTerminalStatus,
    };
    use crate::external_agent::{
        CodexParentEvidence, CodexParentResolvedField, CodexParentTurnUsage,
        CodexPermissionEvidence,
    };
    use crate::process_runner::{ContainmentBackend, SideEffectConfinementProfileKind};

    #[derive(Debug, Clone, Copy)]
    enum Capture {
        CompletedAfterStop,
        Interrupted,
        Unacknowledged,
        MissingUsage,
        Timeout,
        Truncated,
        UnverifiedContainment,
        MismatchedEvidence,
    }

    fn assert_budget_stop_settlement(capture: Capture, expected: DispatchUsageReliability) {
        let root = tempfile::tempdir().unwrap();
        let command = ExternalAgentCommand::codex(
            "codex",
            root.path(),
            root.path().join("prompt"),
            root.path().join("log"),
            root.path().join("report"),
            Duration::from_secs(1),
        );
        let ledger = RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
            hard_tokens: Some(100),
            ..Default::default()
        })
        .unwrap();
        let reserve = |tokens| {
            ledger
                .reserve(BudgetReservationRequest {
                    role: AgentRole::Worker,
                    tokens,
                    cost_usd: None,
                })
                .unwrap()
                .reservation()
                .unwrap()
                .clone()
        };
        let first = reserve(40);
        let sibling = reserve(60);
        let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
        let sibling_grant = ledger.live_token_grant(sibling.id).unwrap().unwrap();
        let mut held = DispatchBudgetReservation {
            ledger: &ledger,
            reservation: first,
            pricing: None,
            pricing_model: None,
            state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::Codex),
        };
        held.mark_invoked().unwrap();
        grant.exhaust();
        assert!(!sibling_grant.stopped());

        let mut run = deterministic_fake_run(&command, Vec::new());
        run.exit_code = None;
        run.error = Some("app-server exceeded its live token grant".into());
        run.timed_out = matches!(capture, Capture::Timeout);
        run.stdout.target_launch_attempted = true;
        run.stdout.truncated = matches!(capture, Capture::Truncated);
        run.process_tree = (!matches!(capture, Capture::UnverifiedContainment)).then_some(
            ProcessTreeEvidence::VerifiedEmpty(ContainmentBackend::SystemdUserService),
        );
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex,
        ));
        run.program_trust = ExternalProgramTrust::TrustedSystemCodex;
        run.codex_permissions = Some(CodexPermissionEvidence {
            codex_version: "0.144.4".into(),
            minimum_version: "0.138.0".into(),
            permission_profile: "mars_external_codex".into(),
            workspace_access: command.workspace_access,
            network_enabled: false,
            argv_digest: "fixture".into(),
            executable_identity: "fixture".into(),
        });
        let terminal_acknowledgement = match capture {
            Capture::Interrupted => Some(TurnTerminalStatus::Interrupted),
            Capture::Unacknowledged => None,
            _ => Some(TurnTerminalStatus::Completed),
        };
        run.set_codex_command_execution_evidence_for_test(CommandExecutionEvidence {
            thread_id: "thread".into(),
            turn_id: "turn".into(),
            turn_status: terminal_acknowledgement.unwrap_or(TurnTerminalStatus::Failed),
            observations: Vec::new(),
        });
        run.set_budget_interruption_for_test(BudgetInterruption {
            grant: grant.tokens(),
            observed_floor: 42,
            thread_id: "thread".into(),
            turn_id: "turn".into(),
            terminal_acknowledgement,
        });
        run.codex_parent_evidence = Some(CodexParentEvidence {
            codex_version: Some("0.144.4".into()),
            thread_id: Some("thread".into()),
            requested_model: command.model.clone(),
            requested_effort: command.reasoning_effort.clone(),
            rollout_model: CodexParentResolvedField::Unknown,
            rollout_effort: CodexParentResolvedField::Unknown,
            observed_model: CodexParentResolvedField::Unknown,
            observed_effort: CodexParentResolvedField::Unknown,
            server_rerouted_model: None,
            model_mismatch: false,
            turn_usage: if matches!(capture, Capture::MissingUsage) {
                CodexParentTurnUsage::Unknown {
                    reason: "no usage notice".into(),
                }
            } else {
                CodexParentTurnUsage::Known {
                    input_tokens: 40,
                    output_tokens: 2,
                    cached_input_tokens: 0,
                    reasoning_output_tokens: 0,
                }
            },
            resolution_status: "turn_failed".into(),
        });
        run.retain_app_server_parent_evidence_for_test();
        if matches!(capture, Capture::MismatchedEvidence) {
            run.codex_parent_evidence.as_mut().unwrap().thread_id = Some("other-thread".into());
        } else {
            assert_eq!(
                run.authenticated_app_server_usage_complete(),
                expected == DispatchUsageReliability::Reliable,
                "{capture:?}"
            );
        }
        assert!(!run.publishable);
        assert!(!external_process_completed(&run, SupervisorRuntime::Codex));

        let settled = held.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settled.reliability, expected, "{capture:?}");
        let reliable = expected == DispatchUsageReliability::Reliable;
        assert_eq!(ledger.dispatch_stopped(), !reliable, "{capture:?}");
        assert_eq!(sibling_grant.stopped(), !reliable, "{capture:?}");
        if reliable {
            assert!(run.authenticated_codex_usage_complete());
            assert_eq!(ledger.report().unwrap().consumed.tokens, 42);
        }
    }

    #[test]
    fn completed_turn_at_budget_stop_preserves_sibling_below_hard_ceiling() {
        assert_budget_stop_settlement(
            Capture::CompletedAfterStop,
            DispatchUsageReliability::Reliable,
        );
    }

    #[test]
    fn budget_stop_without_complete_usage_stops_sibling_under_hard_ceiling() {
        for capture in [
            Capture::Interrupted,
            Capture::Unacknowledged,
            Capture::Timeout,
            Capture::Truncated,
            Capture::UnverifiedContainment,
            Capture::MismatchedEvidence,
        ] {
            assert_budget_stop_settlement(capture, DispatchUsageReliability::Estimated);
        }
        assert_budget_stop_settlement(Capture::MissingUsage, DispatchUsageReliability::Missing);
    }
}

#[cfg(test)]
mod grok_native_settlement_tests {
    use super::*;
    use crate::process_runner::{
        CapturedBytes, ContainmentBackend, SideEffectConfinementProfileKind,
    };
    use crate::runtime_adapter::RuntimeAdapterConfig;

    fn command(root: &Path) -> ExternalAgentCommand {
        let mut command = ExternalAgentCommand::codex(
            "grok",
            root,
            root.join("prompt"),
            root.join("log"),
            root.join("report"),
            Duration::from_secs(1),
        )
        .with_runtime_adapter(
            SupervisorRuntime::Grok,
            RuntimeAdapterConfig::defaults(SupervisorRuntime::Grok),
        );
        command.model = Some("requested-only-model".into());
        command
    }

    fn capture() -> CapturedBytes {
        CapturedBytes::from_bytes_for_test(b"{\"type\":\"end\",\"stopReason\":\"stop\",\"sessionId\":\"s\",\"requestId\":\"r\",\"usage\":{\"input_tokens\":12,\"output_tokens\":5,\"cache_read_input_tokens\":4,\"cache_creation_input_tokens\":3,\"reasoning_tokens\":2,\"total_tokens\":24}}\n".to_vec())
    }

    fn native_run(command: &ExternalAgentCommand, complete: bool) -> ExternalAgentRun {
        let mut run = deterministic_fake_run(command, Vec::new());
        // Explicit per-case parent-capture injection; no generic fixture gains custody.
        run.stdout.text = String::from_utf8(capture().as_bytes().to_vec()).unwrap();
        run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
            ContainmentBackend::SystemdUserService,
        ));
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalGrok,
        ));
        run.publishable = true;
        run.retain_grok_native_usage_for_test(command, &capture(), complete);
        run
    }

    fn reserve(ledger: &RunBudgetLedger) -> DispatchBudgetReservation<'_> {
        let reservation = ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 10,
                cost_usd: Some(0.01),
            })
            .unwrap()
            .reservation()
            .expect("admitted")
            .clone();
        DispatchBudgetReservation {
            ledger,
            reservation,
            pricing: None,
            pricing_model: None,
            state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::Grok),
        }
    }

    fn ledger(cost: Option<f64>) -> RunBudgetLedger {
        RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
            hard_tokens: Some(100),
            hard_cost_usd: cost,
            ..Default::default()
        })
        .unwrap()
    }

    #[test]
    fn grok_native_settlement_reaches_same_reservation_role_and_total_without_model_price() {
        let temp = tempfile::tempdir().unwrap();
        let command = command(temp.path());
        let mut run = native_run(&command, true);
        // Public output/log replacement cannot erase or replace private counters.
        std::fs::write(
            &command.json_log,
            b"{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}\n",
        )
        .unwrap();
        run.stdout.text = "altered public summary".into();
        run.grok_stream_usage_evidence =
            Some(crate::runtime_adapter::grok::GrokStreamUsageEvidence::NotProcessObservable);
        let ledger = ledger(None);
        let mut reservation = reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Grok)
            .unwrap();
        let settled = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settled.reliability, DispatchUsageReliability::Reliable);
        assert_eq!(
            settled.observed_usage,
            Some(Usage {
                input_tokens: 19,
                output_tokens: 5,
                total_tokens: 24
            })
        );
        assert_eq!(settled.model, None);
        assert_eq!(settled.cost_usd, None);
        assert!(
            reservation.settle_bound_runtime(&run, &command).is_err(),
            "settle once"
        );
        let budget = ledger.report().unwrap();
        assert_eq!(budget.consumed.tokens, 24);
        assert_eq!(budget.consumed.cost_usd, None);
        assert_eq!(budget.reserved.tokens, 0);
        assert!(budget.usage_complete && budget.new_dispatch_allowed);
        let plan: SupervisorPlan = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(plan.review_lenses.len(), 3);
        let report = role_usage_report(
            &plan,
            vec![settled.role_sample(AgentRole::Worker, None).unwrap()],
        )
        .unwrap();
        assert_eq!(report.total_usage, settled.observed_usage);
        assert_eq!(report.total_cost_usd, None);
        assert_eq!(
            report.reports[&AgentRole::Worker].usage,
            settled.observed_usage
        );
        assert!(report.reports[&AgentRole::Worker].models.is_empty());
        assert!(report.lens_reports.iter().all(|lens| lens.usage.is_none()));
        drop(reserve(&ledger));
        assert_eq!(
            ledger.report().unwrap().reserved.tokens,
            0,
            "ordinary second admission and RAII refund"
        );
    }

    #[test]
    fn grok_native_settlement_unknown_usd_stops_next_invocation() {
        let temp = tempfile::tempdir().unwrap();
        let command = command(temp.path());
        let run = native_run(&command, true);
        let ledger = ledger(Some(1.0));
        let mut reservation = reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Grok)
            .unwrap();
        let settled = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(
            settled.cost_usd, None,
            "requested model's reservation price is not observed cost"
        );
        let report = ledger.report().unwrap();
        assert_eq!(report.consumed.tokens, 24);
        assert!(report.usage_complete);
        assert!(!report.new_dispatch_allowed);
        assert!(matches!(
            ledger
                .reserve(BudgetReservationRequest {
                    role: AgentRole::Worker,
                    tokens: 1,
                    cost_usd: Some(0.0)
                })
                .unwrap(),
            BudgetAdmission::Refused { .. }
        ));
    }

    #[test]
    fn grok_native_settlement_cancelled_partial_is_charged_without_acceptance_or_price() {
        let temp = tempfile::tempdir().unwrap();
        let command = command(temp.path());
        let mut run = native_run(&command, false);
        run.error = Some("supervisor cancellation".into());
        run.publishable = false;
        let ledger = ledger(None);
        let mut reservation = reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Grok)
            .unwrap();
        let settled = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settled.reliability, DispatchUsageReliability::Estimated);
        assert_eq!(settled.observed_usage.unwrap().total_tokens, 24);
        assert_eq!(settled.cost_usd, None);
        assert!(settled.role_sample(AgentRole::Worker, None).is_none());
        assert!(!external_process_completed(&run, SupervisorRuntime::Grok));
        let report = ledger.report().unwrap();
        assert_eq!(report.consumed.tokens, 24);
        assert_eq!(report.reserved.tokens, 0);
        assert!(
            !report.usage_complete,
            "incomplete spend cannot qualify usage"
        );
        assert!(!report.new_dispatch_allowed);
    }

    #[test]
    fn grok_native_settlement_public_log_or_wire_cannot_mint_private_tokens() {
        let temp = tempfile::tempdir().unwrap();
        let command = command(temp.path());
        let original = native_run(&command, true);
        std::fs::write(
            &command.json_log,
            b"{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":7,\"output_tokens\":3}}\n",
        )
        .unwrap();
        let restored: ExternalAgentRun =
            serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
        assert!(external_process_completed(
            &restored,
            SupervisorRuntime::Grok
        ));
        assert!(external_usage_for_runtime(&restored, &command, SupervisorRuntime::Grok).is_none());
        let ledger = ledger(None);
        let mut reservation = reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Grok)
            .unwrap();
        let settled = reservation
            .settle_bound_runtime(&restored, &command)
            .unwrap();
        assert_eq!(settled.reliability, DispatchUsageReliability::Missing);
        assert_eq!(settled.observed_usage, None);
        let report = ledger.report().unwrap();
        assert_eq!(
            report.consumed.tokens, 10,
            "conservative admission charge, not forged log tokens"
        );
        assert!(!report.usage_complete);
        assert!(!report.new_dispatch_allowed);
    }

    #[test]
    fn grok_native_reservation_preserves_runtime_binding_refund_and_drop_charge() {
        let ledger = ledger(None);
        {
            let mut reservation = reserve(&ledger);
            assert!(reservation
                .mark_invoked_for_runtime(SupervisorRuntime::Codex)
                .is_err());
            reservation.settle_not_started().unwrap();
        }
        assert_eq!(ledger.report().unwrap().consumed.tokens, 0);
        assert_eq!(ledger.report().unwrap().reserved.tokens, 0);
        {
            let mut reservation = reserve(&ledger);
            reservation
                .mark_invoked_for_runtime(SupervisorRuntime::Grok)
                .unwrap();
        }
        let report = ledger.report().unwrap();
        assert_eq!(report.consumed.tokens, 10);
        assert_eq!(report.reserved.tokens, 0);
        assert!(!report.usage_complete);
    }

    fn vibe_command(root: &Path) -> ExternalAgentCommand {
        let mut command = ExternalAgentCommand::codex(
            "vibe",
            root,
            root.join("prompt"),
            root.join("log"),
            root.join("report"),
            Duration::from_secs(1),
        )
        .with_runtime_adapter(
            SupervisorRuntime::Vibe,
            RuntimeAdapterConfig::defaults(SupervisorRuntime::Vibe),
        );
        command.model = Some("zai-glm-5-3".into());
        command
    }

    fn vibe_export() -> Vec<u8> {
        br#"{"usage":{"input_tokens":9990000,"output_tokens":19950,"cached_input_tokens":0,"total_tokens":10009950},"outcome":"token_limit"}"#
            .to_vec()
    }

    fn vibe_run(command: &ExternalAgentCommand, exit_code: i32) -> ExternalAgentRun {
        let mut run = deterministic_fake_run(command, Vec::new());
        run.exit_code = Some(exit_code);
        run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
            ContainmentBackend::SystemdUserService,
        ));
        run.side_effects = Some(SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::ExternalCodex,
        ));
        run.retain_vibe_fixture_for_test(command, Some(&vibe_export()), b"")
            .unwrap();
        run
    }

    fn vibe_ledger() -> RunBudgetLedger {
        RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
            hard_tokens: Some(20_000_000),
            ..Default::default()
        })
        .unwrap()
    }

    fn vibe_reserve(ledger: &RunBudgetLedger) -> DispatchBudgetReservation<'_> {
        let reservation = ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 400_000,
                cost_usd: None,
            })
            .unwrap()
            .reservation()
            .expect("admitted")
            .clone();
        DispatchBudgetReservation {
            ledger,
            reservation,
            pricing: None,
            pricing_model: None,
            state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::Vibe),
        }
    }

    #[test]
    fn vibe_stop_settlement_exit3_charges_exact_export_tokens_as_reliable() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        let run = vibe_run(&command, 3);
        let ledger = vibe_ledger();
        let mut reservation = vibe_reserve(&ledger);
        let sibling = vibe_reserve(&ledger);
        let sibling_grant = ledger
            .live_token_grant_with_limit(sibling.reservation.id, Some(1_000_000))
            .unwrap()
            .unwrap();
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Vibe)
            .unwrap();
        let settled = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settled.reliability, DispatchUsageReliability::Reliable);
        assert_eq!(settled.observed_usage.unwrap().total_tokens, 10_009_950);
        let report = ledger.report().unwrap();
        assert_eq!(report.consumed.tokens, 10_009_950);
        assert!(report.usage_complete);
        assert!(!report
            .reasons
            .contains(&BudgetReason::EstimatedProviderUsage));
        assert!(report.new_dispatch_allowed);
        assert!(!ledger.dispatch_stopped());
        assert!(!sibling_grant.stopped());
    }

    #[test]
    fn vibe_stop_settlement_exit3_timed_out_stays_estimated() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        let mut run = vibe_run(&command, 3);
        run.timed_out = true;
        let ledger = vibe_ledger();
        let mut reservation = vibe_reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Vibe)
            .unwrap();
        let settled = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settled.reliability, DispatchUsageReliability::Estimated);
        let report = ledger.report().unwrap();
        assert!(!report.usage_complete);
        assert!(!report.new_dispatch_allowed);
    }

    #[test]
    fn vibe_stop_settlement_exit2_stays_estimated() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        let run = vibe_run(&command, 2);
        let ledger = vibe_ledger();
        let mut reservation = vibe_reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Vibe)
            .unwrap();
        let settled = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settled.reliability, DispatchUsageReliability::Estimated);
        let report = ledger.report().unwrap();
        assert!(!report.usage_complete);
        assert!(!report.new_dispatch_allowed);
    }

    #[test]
    fn vibe_stop_settlement_exit3_unverified_process_tree_stays_estimated() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        let mut run = vibe_run(&command, 3);
        run.process_tree = None;
        let ledger = vibe_ledger();
        let mut reservation = vibe_reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Vibe)
            .unwrap();
        let settled = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settled.reliability, DispatchUsageReliability::Estimated);
        let report = ledger.report().unwrap();
        assert!(!report.usage_complete);
        assert!(!report.new_dispatch_allowed);
    }

    #[test]
    fn vibe_stop_settlement_exit0_stays_reliable() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        let run = vibe_run(&command, 0);
        let ledger = vibe_ledger();
        let mut reservation = vibe_reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Vibe)
            .unwrap();
        let settled = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settled.reliability, DispatchUsageReliability::Reliable);
        assert_eq!(settled.observed_usage.unwrap().total_tokens, 10_009_950);
        let report = ledger.report().unwrap();
        assert!(report.usage_complete);
        assert!(report.new_dispatch_allowed);
    }

    fn capacity_run(command: &ExternalAgentCommand, export: Option<&[u8]>) -> ExternalAgentRun {
        let mut run = vibe_run(command, 2);
        run.retain_vibe_fixture_for_test(command, export, b"")
            .unwrap();
        run.retain_provider_capacity_fixture_for_test(
            br#"API error occurred: Status 429. Body: {"error":"backend_out_of_capacity","raw_status_code":429,"code":"3505"}"#,
        );
        run
    }

    #[test]
    fn capacity_rejection_settles_actual_usage_and_retries_once_with_path_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        let export = br#"{"usage":{"input_tokens":11,"output_tokens":7,"cached_input_tokens":0,"total_tokens":18}}"#;
        let ledger = vibe_ledger();
        let mut retry_used = false;
        for attempt in 1..=2 {
            let run = capacity_run(&command, Some(export));
            let mut reservation = vibe_reserve(&ledger);
            reservation
                .mark_invoked_for_runtime(SupervisorRuntime::Vibe)
                .unwrap();
            let settlement = reservation.settle_bound_runtime(&run, &command).unwrap();
            assert_eq!(settlement.reliability, DispatchUsageReliability::Reliable);
            assert_eq!(settlement.observed_usage.unwrap().total_tokens, 18);
            assert_eq!(settlement.cost_usd, None);
            let report = ledger.report().unwrap();
            assert_eq!(report.consumed.tokens, 18 * attempt);
            assert_eq!(report.reserved.tokens, 0);
            assert!(report.usage_complete);
            assert!(report.new_dispatch_allowed);
            let event = vibe_worker::capacity_retry_event(
                &run,
                &command,
                attempt,
                report.new_dispatch_allowed,
                &mut retry_used,
            );
            if attempt == 1 {
                let event = event.expect("one bounded supervisor retry");
                assert_eq!(event["retry_path"], "bounded_delay_then_reselect");
                assert_eq!(event["retry_delay_ms"], 250);
                assert_eq!(event["retry_limit"], 1);
                assert_eq!(event["provider_capacity_failure"]["raw_http_status"], 429);
                assert_eq!(
                    event["provider_capacity_failure"]["provider_error_code"],
                    "3505"
                );
            } else {
                assert!(event.is_none(), "second capacity rejection is terminal");
                assert!(run.provider_capacity_failure().is_some());
                assert!(run.environment_blocked());
            }
        }
    }

    #[test]
    fn capacity_rejection_without_export_preserves_uncertainty_stop() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        let run = capacity_run(&command, None);
        let ledger = vibe_ledger();
        let mut reservation = vibe_reserve(&ledger);
        reservation
            .mark_invoked_for_runtime(SupervisorRuntime::Vibe)
            .unwrap();
        let settlement = reservation.settle_bound_runtime(&run, &command).unwrap();
        assert_eq!(settlement.reliability, DispatchUsageReliability::Missing);
        assert!(settlement.observed_usage.is_none());
        let report = ledger.report().unwrap();
        assert_eq!(report.consumed.tokens, 400_000);
        assert_eq!(report.reserved.tokens, 0);
        assert!(!report.usage_complete);
        assert!(!report.new_dispatch_allowed);
    }

    #[test]
    fn capacity_rejection_with_destructive_cleanup_denial_never_consumes_retry() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        let mut run = capacity_run(&command, Some(&vibe_export()));
        assert!(run.held_provider_capacity_failure(&command).is_some());
        assert!(vibe_worker::capacity_retry_event(&run, &command, 1, true, &mut false).is_some());
        run.retain_gate_denial_for_test(
            GateDenial::from_destructive_active_claim_intersection(
                "capacity-cleanup",
                "worker",
                crate::protected_path::DeclaredPathCoordinate::new(
                    "runtime",
                    Path::new("output").join("staging"),
                )
                .unwrap(),
                crate::protected_path::DeclaredPathCoordinate::new("runtime", "output").unwrap(),
            )
            .unwrap(),
        );
        let mut used = false;
        for attempt in 1..=2 {
            assert!(
                vibe_worker::capacity_retry_event(&run, &command, attempt, true, &mut used,)
                    .is_none()
            );
            assert!(!used, "a gate refusal must not consume the capacity retry");
        }
    }

    #[test]
    fn capacity_rejection_does_not_retry_or_refund_unverified_or_replayed_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let command = vibe_command(temp.path());
        for case in [
            "process_tree",
            "side_effects",
            "timeout",
            "budget",
            "replay",
            "binding",
        ] {
            let mut run = capacity_run(&command, Some(&vibe_export()));
            let mut requested = command.clone();
            match case {
                "process_tree" => run.process_tree = None,
                "side_effects" => run.side_effects = None,
                "timeout" => run.timed_out = true,
                "replay" => {
                    run = serde_json::from_value(serde_json::to_value(&run).unwrap()).unwrap();
                }
                "binding" => requested.prompt = temp.path().join("different-prompt"),
                _ => {}
            }
            assert!(
                vibe_worker::capacity_retry_event(
                    &run,
                    &requested,
                    1,
                    case != "budget",
                    &mut false,
                )
                .is_none(),
                "{case}"
            );
            if case != "budget" {
                let ledger = vibe_ledger();
                let mut reservation = vibe_reserve(&ledger);
                reservation
                    .mark_invoked_for_runtime(SupervisorRuntime::Vibe)
                    .unwrap();
                reservation.settle_bound_runtime(&run, &requested).unwrap();
                assert!(!ledger.report().unwrap().new_dispatch_allowed, "{case}");
            }
        }
    }
}
