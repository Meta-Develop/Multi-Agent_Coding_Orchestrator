//! Attempt-scoped adapter for an explicitly trusted lifecycle transport.
//!
//! This seam does not create local run evidence from remote bytes. Its events
//! must be persisted by the coordinator before advancing across effects. Durable
//! resume, candidate import/recapture, and cleanup authorization belong to that
//! coordinator. Advancing an attempt never authorizes cleanup.

use super::*;
use crate::executor::{SshConfig, SshConfigInput};
use crate::process_runner::ProcessCancellation;
use std::{
    num::NonZeroU32,
    path::{Component, Path, PathBuf},
};

/// Coordinator-owned identity. Reuse the nonce only when resuming this attempt.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisedAttemptId {
    pub run_id: RunId,
    pub assignment_id: AssignmentId,
    pub attempt: NonZeroU32,
    pub nonce: Nonce,
}

impl SupervisedAttemptId {
    pub(crate) fn assignment_identity(
        &self,
        host_id: &HostId,
    ) -> ExecutorResult<AssignmentIdentity> {
        // Keep the attempt number and coordinator nonce inside every existing
        // lifecycle key without changing the underlying wire identity contract.
        let nonce = Nonce::new(format!(
            "attempt-{}-{}",
            self.attempt,
            Digest::for_bytes(self.nonce.as_str().as_bytes()).as_str()
        ))?;
        Ok(AssignmentIdentity::new(
            host_id.clone(),
            self.run_id.clone(),
            self.assignment_id.clone(),
            nonce,
        ))
    }
}

/// Lexical translation only: callers supply bytes from their existing secure
/// input readers. This type neither follows links nor reads a local workspace.
#[derive(Debug)]
pub struct SupervisedPaths {
    root: PathBuf,
}

impl SupervisedPaths {
    pub fn new(root: PathBuf) -> ExecutorResult<Self> {
        require_absolute_normalized(&root)?;
        Ok(Self { root })
    }

    pub fn logical(&self, path: &Path) -> ExecutorResult<LogicalPath> {
        require_absolute_normalized(path)?;
        let relative = path
            .strip_prefix(&self.root)
            .map_err(|_| invalid("translated path is outside its declared local root"))?;
        let mut parts = Vec::new();
        for component in relative.components() {
            let Component::Normal(part) = component else {
                return Err(invalid("translated path is not normalized"));
            };
            parts.push(
                part.to_str()
                    .ok_or_else(|| invalid("translated path is not UTF-8"))?,
            );
        }
        LogicalPath::new(parts.join("/"))
    }

    pub fn input(
        &self,
        path: &Path,
        purpose: ManifestPurpose,
        bytes: Vec<u8>,
    ) -> ExecutorResult<ManifestEntry> {
        ManifestEntry::input_file(self.logical(path)?, purpose, bytes)
    }

    pub fn output(
        &self,
        path: &Path,
        purpose: ManifestPurpose,
        max_bytes: u64,
    ) -> ExecutorResult<ManifestEntry> {
        ManifestEntry::output_path(self.logical(path)?, purpose, max_bytes)
    }

    pub fn argument(&self, path: &Path) -> ExecutorResult<TypedArg> {
        Ok(TypedArg::ManifestPath(self.logical(path)?))
    }
}

fn require_absolute_normalized(path: &Path) -> ExecutorResult<()> {
    let text = path
        .to_str()
        .ok_or_else(|| invalid("local path is not UTF-8"))?;
    if !path.is_absolute()
        || text
            .split(['/', '\\'])
            .any(|part| matches!(part, "." | ".."))
    {
        return Err(invalid(
            "local path must be absolute without dot components",
        ));
    }
    Ok(())
}

/// The factory must construct a noninteractive lifecycle transport using the
/// supplied trust configuration, including strict host keys and explicit identity.
/// It must not launch a remote assignment during construction. The atomic SSH
/// executor is a different protocol and cannot be used as this factory's transport.
pub struct SupervisedSshExecutor<T> {
    trust: SshConfig,
    executor: SshExecutor<T>,
}

impl<T: SshTransport> SupervisedSshExecutor<T> {
    /// Fixture for dispatch paths that must return before inspecting SSH trust files.
    #[cfg(test)]
    pub(crate) fn new_for_pre_trust_test(
        target: SshTargetConfig,
        trust: SshConfigInput,
        transport: T,
    ) -> Self {
        Self {
            trust: SshConfig::from_test_input(trust),
            executor: SshExecutor::new(target, transport),
        }
    }

    pub(crate) fn cancellation_grace_millis(&self) -> u64 {
        self.trust.limits().cancellation_grace_millis
    }
    pub(crate) fn validate_trust(&self) -> ExecutorResult<()> {
        revalidate_trust(
            &self.trust,
            trust_deadline(self.trust.limits().execution_timeout_millis),
        )
    }

    pub(crate) fn validate_transport_trust(&self) -> ExecutorResult<()> {
        self.executor.transport().validate_trust_without_spawn()
    }

    pub fn configure(
        selection: &ExecutorSelection,
        trust: Option<SshConfig>,
        factory: impl FnOnce(&SshConfig) -> ExecutorResult<T>,
    ) -> ExecutorResult<Self> {
        let target = selection
            .ssh_target()
            .ok_or_else(|| invalid("SSH bridge requires an explicit SSH selection"))?;
        let trust = trust.ok_or_else(|| invalid("SSH target has no trusted configuration"))?;
        if target.host_id.as_str() != trust.host_id()
            || target.endpoint.as_str() != trust.host()
            || target.user.as_str() != trust.user()
            || target.port.get() != trust.port()
            || target.root.as_str() != trust.remote_root()
            || target.helper.as_str() != trust.helper_path()
        {
            return Err(invalid(
                "SSH selection does not match its trusted configuration",
            ));
        }
        revalidate_trust(
            &trust,
            trust_deadline(trust.limits().execution_timeout_millis),
        )?;
        let transport = factory(&trust)?;
        Ok(Self {
            trust,
            executor: SshExecutor::new(target.clone(), transport),
        })
    }

    pub fn prepare(
        &self,
        binding: SupervisedAttemptId,
        manifest: InputManifest,
        launch: LaunchSpec,
        outputs: OutputPolicy,
        cancellation: ProcessCancellation,
        termination: TerminationPolicy,
    ) -> ExecutorResult<SupervisedSshAttempt<'_, T>> {
        let assignment = binding.assignment_identity(&self.executor.target().host_id)?;
        super::ssh::validate_manifest_launch_spec(&manifest, &launch)?;
        let request = StageRequest::new(assignment, manifest, launch, outputs)?;
        Ok(SupervisedSshAttempt {
            owner: self,
            binding,
            request,
            cancellation,
            termination,
            state: State::Prepared,
        })
    }
}

fn trust_deadline(timeout_millis: u64) -> Option<std::time::Instant> {
    std::time::Instant::now().checked_add(std::time::Duration::from_millis(timeout_millis))
}

fn revalidate_trust(trust: &SshConfig, deadline: Option<std::time::Instant>) -> ExecutorResult<()> {
    if trust.has_registry_trust() {
        return trust
            .revalidate_until(deadline)
            .map_err(|_| invalid("SSH trust configuration is unavailable or no longer valid"));
    }
    if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
        return Err(invalid(
            "SSH trust configuration is unavailable or no longer valid",
        ));
    }
    SshConfig::new(SshConfigInput {
        host_id: trust.host_id().to_string(),
        host: trust.host().to_string(),
        user: trust.user().to_string(),
        port: trust.port(),
        identity_file: trust.identity_file().to_path_buf(),
        known_hosts_file: trust.known_hosts_file().to_path_buf(),
        remote_root: trust.remote_root().to_string(),
        helper_path: trust.helper_path().to_string(),
        limits: trust.limits().clone(),
    })
    .map(|_| ())
    .map_err(|_| invalid("SSH trust configuration is unavailable or no longer valid"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SupervisedEvent {
    CancelledBeforeLaunch,
    Staged(Effect<SubmittedLaunchIdentity>),
    Launched(Effect<LaunchReceipt>),
    Reconciled(ExecutionStatus),
    Waited(WaitOutcome),
    Terminated(Effect<TerminationReceipt>),
    Collected(Effect<CollectedResult>),
}

#[allow(clippy::large_enum_variant)]
pub(super) enum State {
    Prepared,
    Staged(StagedAssignment),
    StageUncertain(Box<UncertainEffect>),
    Submitted(SubmittedLaunchIdentity),
    Running(ExecutionIdentity),
    Terminal(ExecutionIdentity),
    Collected(CollectedResult),
    CancelledBeforeLaunch,
    Failed,
}

/// One in-memory attempt, deliberately neither cloneable nor deserializable.
/// Dropping it does not establish remote quiescence. The coordinator must retain
/// custody on errors/uncertain effects and persist bindings before dispatch.
pub struct SupervisedSshAttempt<'a, T> {
    pub(super) owner: &'a SupervisedSshExecutor<T>,
    pub(super) binding: SupervisedAttemptId,
    pub(super) request: StageRequest,
    cancellation: ProcessCancellation,
    termination: TerminationPolicy,
    pub(super) state: State,
}

impl<T: SshTransport> SupervisedSshAttempt<'_, T> {
    pub(crate) fn preflight(&mut self) -> ExecutorResult<()> {
        self.observe_prelaunch_cancellation();
        if matches!(self.state, State::CancelledBeforeLaunch) {
            return Ok(());
        }
        let launch_millis = self.request.launch_spec().deadline().get();
        revalidate_trust(
            &self.owner.trust,
            trust_deadline(
                self.owner
                    .trust
                    .limits()
                    .execution_timeout_millis
                    .min(launch_millis),
            ),
        )
        .map_err(|error| TransportNotStarted::new(error.to_string()))?;
        if matches!(self.state, State::Collected(_) | State::StageUncertain(_)) {
            return Ok(());
        }
        self.owner.executor.transport().preflight()
    }
    pub(crate) fn observe_prelaunch_cancellation(&mut self) {
        if matches!(self.state, State::Prepared | State::Staged(_))
            && self.cancellation.is_cancelled()
        {
            self.state = State::CancelledBeforeLaunch;
        }
    }
    /// Only the coordinator may authorize this after its durable import barrier.
    pub(crate) fn cleanup_collected(&self) -> ExecutorResult<Effect<CleanupReceipt>> {
        let State::Collected(result) = &self.state else {
            return Err(invalid("cleanup requires a collected attempt"));
        };
        self.cleanup_execution(result.identity())
    }

    pub(crate) fn cleanup_rejected_collection(
        &self,
        receipt: &CollectionReceipt,
    ) -> ExecutorResult<Effect<CleanupReceipt>> {
        let State::Terminal(identity) = &self.state else {
            return Err(invalid("rejection cleanup requires a terminal attempt"));
        };
        super::ssh::validate_terminal_collection_rejection(identity, receipt)?;
        self.cleanup_execution(identity)
    }

    fn cleanup_execution(
        &self,
        identity: &ExecutionIdentity,
    ) -> ExecutorResult<Effect<CleanupReceipt>> {
        revalidate_trust(
            &self.owner.trust,
            trust_deadline(self.owner.trust.limits().execution_timeout_millis),
        )?;
        self.owner
            .executor
            .cleanup(CleanupRequest::new(identity.clone()))
    }

    pub(crate) fn cleanup_cancelled_stage(&self) -> ExecutorResult<Effect<DiscardStageReceipt>> {
        if !matches!(self.state, State::CancelledBeforeLaunch) {
            return Err(invalid("stage cleanup requires prelaunch cancellation"));
        }
        revalidate_trust(
            &self.owner.trust,
            trust_deadline(self.owner.trust.limits().execution_timeout_millis),
        )?;
        let call = self
            .owner
            .executor
            .transport()
            .discard_stage(StageTransportRequest {
                target: self.owner.executor.target().clone(),
                stage: self.request.clone(),
            });
        self.validate_stage_discard(call).map(Effect::Confirmed)
    }

    pub(crate) fn discard_confirmed_stage(&self) -> ExecutorResult<DiscardStageReceipt> {
        let State::Staged(staged) = &self.state else {
            return Err(invalid("identity-bound discard requires a confirmed stage"));
        };
        revalidate_trust(
            &self.owner.trust,
            trust_deadline(self.owner.trust.limits().execution_timeout_millis),
        )?;
        self.validate_stage_discard(self.owner.executor.transport().discard_confirmed_stage(
            ConfirmedStageDiscardRequest {
                target: self.owner.executor.target().clone(),
                stage_key: self.request.key().clone(),
                staged: SubmittedLaunchIdentity::for_launch(staged),
            },
        ))
    }

    fn validate_stage_discard(
        &self,
        call: TransportCall<DiscardStageReceipt>,
    ) -> ExecutorResult<DiscardStageReceipt> {
        match call {
            TransportCall::Response(receipt) => {
                if receipt.protocol_version != EXECUTOR_PROTOCOL_VERSION
                    || receipt.stage_key != *self.request.key()
                    || receipt.identity != *self.request.identity()
                    || !receipt.workspace_removed
                {
                    return Err(invalid(
                        "stage cleanup receipt differs from cancelled request",
                    ));
                }
                Ok(receipt)
            }
            TransportCall::NotStarted(error) => Err(error.into()),
            TransportCall::LostResponse { .. } => Err(invalid(
                "cancelled stage cleanup uncertain; reconcile identical attempt",
            )),
        }
    }

    pub fn binding(&self) -> &SupervisedAttemptId {
        &self.binding
    }

    /// Immutable pre-effect binding for the coordinator's durable intent record.
    pub fn stage_request(&self) -> &StageRequest {
        &self.request
    }

    /// Exact launch intent, available after staging and before launch. A
    /// coordinator must persist this query before calling `advance` again.
    pub fn execution_query(&self) -> Option<ExecutionQuery> {
        match &self.state {
            State::Staged(staged) => Some(ExecutionQuery::Submitted(
                SubmittedLaunchIdentity::for_launch(staged),
            )),
            State::Submitted(submitted) => Some(ExecutionQuery::Submitted(submitted.clone())),
            State::Running(identity) | State::Terminal(identity) => {
                Some(ExecutionQuery::Known(identity.clone()))
            }
            State::Collected(result) => Some(ExecutionQuery::Known(result.identity().clone())),
            _ => None,
        }
    }

    /// Advance at most one lifecycle operation. A wait is limited to 100 ms so
    /// inherited cancellation is observed between bounded transport operations.
    /// Transport implementations must also bound their own connection/read time.
    pub fn advance(&mut self) -> ExecutorResult<SupervisedEvent> {
        self.advance_with_deadline(|| false, || Ok(()))
    }

    /// Coordinator deadline, checked again after the potentially blocking
    /// preflight and after final admission. Admission runs only for Staged,
    /// after the coordinator has persisted the write-ahead launch checkpoint.
    /// Submitted custody follows status/cancellation/collection reconciliation.
    pub(crate) fn advance_with_deadline(
        &mut self,
        mut deadline_expired: impl FnMut() -> bool,
        before_launch: impl FnOnce() -> anyhow::Result<()>,
    ) -> ExecutorResult<SupervisedEvent> {
        self.observe_prelaunch_cancellation();
        if matches!(self.state, State::CancelledBeforeLaunch) {
            return Ok(SupervisedEvent::CancelledBeforeLaunch);
        }
        let preflight = self.preflight();
        if deadline_expired() {
            self.cancellation.cancel();
        }
        self.observe_prelaunch_cancellation();
        if matches!(self.state, State::CancelledBeforeLaunch) {
            return Ok(SupervisedEvent::CancelledBeforeLaunch);
        }
        preflight?;
        match &self.state {
            State::Prepared => {
                // Do not blindly retry even if the lifecycle call returns an error.
                self.state = State::Failed;
                let effect = match self.owner.executor.stage(self.request.clone()) {
                    Err(error @ ExecutorError::NotStarted(_)) => {
                        self.state = State::Prepared;
                        return Err(error);
                    }
                    outcome => outcome?,
                };
                match effect {
                    Effect::Confirmed(staged) => {
                        let submitted = SubmittedLaunchIdentity::for_launch(&staged);
                        self.state = State::Staged(staged);
                        Ok(SupervisedEvent::Staged(Effect::Confirmed(submitted)))
                    }
                    Effect::Uncertain(uncertain) => {
                        self.state = State::StageUncertain(uncertain.clone());
                        Ok(SupervisedEvent::Staged(Effect::Uncertain(uncertain)))
                    }
                }
            }
            State::StageUncertain(uncertain) => {
                // Stage reconciliation is explicitly operator-only in this protocol.
                Ok(SupervisedEvent::Staged(Effect::Uncertain(
                    uncertain.clone(),
                )))
            }
            State::Staged(staged) => {
                if let Err(refusal) = before_launch() {
                    self.cancellation.cancel();
                    return Err(TransportNotStarted::new(format!("{refusal:#}")).into());
                }
                let expired = deadline_expired();
                if expired || self.cancellation.is_cancelled() {
                    self.cancellation.cancel();
                    let reason = if expired {
                        "SSH assignment deadline expired during final launch admission"
                    } else {
                        "SSH assignment cancelled during final launch admission"
                    };
                    return Err(TransportNotStarted::new(reason.into()).into());
                }
                // Retain the exact submitted identity before crossing the effect.
                // After a possible effect, subsequent advances query instead of relaunching.
                let submitted = SubmittedLaunchIdentity::for_launch(staged);
                let retry = self.checkpoint();
                let State::Staged(staged) =
                    std::mem::replace(&mut self.state, State::Submitted(submitted))
                else {
                    unreachable!();
                };
                let effect = match self.owner.executor.launch(LaunchRequest::new(staged)) {
                    Err(error @ ExecutorError::NotStarted(_)) => {
                        self.restore_checkpoint(&retry, None, false)?;
                        return Err(error);
                    }
                    outcome => outcome?,
                };
                if let Effect::Confirmed(receipt) = &effect {
                    self.state = State::Running(receipt.identity().clone());
                }
                Ok(SupervisedEvent::Launched(effect))
            }
            State::Submitted(submitted) => {
                let status = self.owner.executor.status(StatusRequest {
                    query: ExecutionQuery::Submitted(submitted.clone()),
                })?;
                self.observe_status(&status);
                // NotFound leaves submission uncertain: it never authorizes replay.
                Ok(SupervisedEvent::Reconciled(status))
            }
            State::Running(identity) => {
                let identity = identity.clone();
                if self.cancellation.is_cancelled() {
                    let effect = self.owner.executor.terminate(TerminateRequest::new(
                        identity.clone(),
                        self.termination.clone(),
                    ))?;
                    if let Effect::Confirmed(receipt) = &effect {
                        let outcome = receipt.after_kill.as_ref().unwrap_or(&receipt.after_term);
                        if !outcome.is_running() {
                            self.state = State::Terminal(identity);
                        }
                    }
                    return Ok(SupervisedEvent::Terminated(effect));
                }
                let outcome = self.owner.executor.wait(WaitRequest::new(
                    identity.clone(),
                    WaitSpec::new(BoundedMillis::new(100)?),
                ))?;
                if !outcome.is_running() {
                    self.state = State::Terminal(identity);
                }
                Ok(SupervisedEvent::Waited(outcome))
            }
            State::Terminal(identity) => {
                // Lost collection replies may be replayed only with this exact
                // identity and its pre-bound collection authority/key.
                let effect = self
                    .owner
                    .executor
                    .collect(CollectRequest::new(identity.clone()))?;
                if let Effect::Confirmed(result) = &effect {
                    self.state = State::Collected(result.clone());
                }
                Ok(SupervisedEvent::Collected(effect))
            }
            State::Collected(result) => Ok(SupervisedEvent::Collected(Effect::Confirmed(
                result.clone(),
            ))),
            State::CancelledBeforeLaunch => unreachable!(),
            State::Failed => Err(invalid(
                "failed attempt requires coordinator reconciliation",
            )),
        }
    }

    fn observe_status(&mut self, status: &ExecutionStatus) {
        match status {
            ExecutionStatus::NotFound => {}
            ExecutionStatus::Running(identity) => self.state = State::Running(identity.clone()),
            ExecutionStatus::Exited { identity, .. }
            | ExecutionStatus::Signaled { identity, .. } => {
                self.state = State::Terminal(identity.clone());
            }
        }
    }
}

fn invalid(reason: &str) -> ExecutorError {
    ExecutorError::InvalidField {
        field: "supervised SSH attempt",
        reason: reason.to_string(),
    }
}
