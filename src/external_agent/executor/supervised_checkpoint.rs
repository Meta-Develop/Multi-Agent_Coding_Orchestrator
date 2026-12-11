//! Coordinator-only recovery DTOs. These carry no local execution authority.
use super::{supervised::State, CollectionAuthority as CollectionBinding, *};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupervisedCheckpoint {
    pub(crate) binding: SupervisedAttemptId,
    stage_key: IdempotencyKey,
    state: ResumeState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum ResumeState {
    Prepared,
    StageUncertain,
    Staged(Session),
    Submitted(Session),
    Running(Process),
    Terminal(Process),
    Collected(Process),
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    session: SessionId,
    workspace: WorkspaceId,
    launch_key: IdempotencyKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Process {
    session: Session,
    pid: u32,
    pgid: u32,
    start: StartToken,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cleanup_key: Option<IdempotencyKey>,
}

impl SupervisedCheckpoint {
    pub(crate) fn migration_matches_reference(&self, initial: &Self) -> bool {
        self.binding == initial.binding && self.stage_key == initial.stage_key
    }

    pub(crate) fn preserves_execution_lineage_from(&self, previous: &Self) -> bool {
        self.session()
            .zip(previous.session())
            .is_none_or(|(current, previous)| current == previous)
            && self
                .process()
                .zip(previous.process())
                .is_none_or(|(current, previous)| {
                    (current.pid, current.pgid, &current.start)
                        == (previous.pid, previous.pgid, &previous.start)
                        && current
                            .cleanup_key
                            .as_ref()
                            .zip(previous.cleanup_key.as_ref())
                            .is_none_or(|(current, previous)| current == previous)
                })
    }

    /// Each process includes a session, and only processes can carry cleanup keys.
    pub(crate) fn execution_lineage_depth(&self) -> u8 {
        if let Some(process) = self.process() {
            return 2 + u8::from(process.cleanup_key.is_some());
        }
        u8::from(self.session().is_some())
    }

    fn session(&self) -> Option<&Session> {
        match &self.state {
            ResumeState::Staged(session) | ResumeState::Submitted(session) => Some(session),
            _ => self.process().map(|process| &process.session),
        }
    }

    fn process(&self) -> Option<&Process> {
        match &self.state {
            ResumeState::Running(process)
            | ResumeState::Terminal(process)
            | ResumeState::Collected(process) => Some(process),
            _ => None,
        }
    }

    pub(crate) fn collected_workspace(&self) -> Option<&WorkspaceId> {
        let ResumeState::Collected(process) = &self.state else {
            return None;
        };
        Some(&process.session.workspace)
    }

    pub(crate) fn collected_cleanup_key(&self) -> Option<&IdempotencyKey> {
        let ResumeState::Collected(process) = &self.state else {
            return None;
        };
        process.cleanup_key.as_ref()
    }

    pub(crate) fn cleanup_key(&self) -> Option<&IdempotencyKey> {
        self.process()?.cleanup_key.as_ref()
    }

    /// Clear only a `Collected` cleanup key, for legacy commits without a binding.
    pub(crate) fn without_collected_cleanup_key(mut self) -> Self {
        if let ResumeState::Collected(process) = &mut self.state {
            process.cleanup_key = None;
        }
        self
    }

    /// Revalidate the stored receipt and derive its cleanup key without a transport.
    pub(crate) fn validate_committed_collection(
        &self,
        intent_host_id: &HostId,
        staged_manifest_digest: &Digest,
        binding: &CollectionBinding,
        collection: &DurableCollection,
    ) -> ExecutorResult<IdempotencyKey> {
        let ResumeState::Collected(process) = &self.state else {
            return Err(invalid("cleanup key requires a collected checkpoint"));
        };
        let identity =
            self.execution_identity(process, intent_host_id, staged_manifest_digest, binding)?;
        collection.restore(&identity)?;
        Ok(CleanupRequest::key_for(&identity))
    }

    pub(crate) fn validate_terminal_collection_rejection(
        &self,
        intent_host_id: &HostId,
        receipt: &CollectionReceipt,
    ) -> ExecutorResult<IdempotencyKey> {
        let ResumeState::Terminal(process) = &self.state else {
            return Err(invalid(
                "collection rejection requires a terminal checkpoint",
            ));
        };
        let claimed = receipt.identity();
        let identity = self.execution_identity(
            process,
            intent_host_id,
            claimed.staged_digest(),
            claimed.collection_authority(),
        )?;
        super::ssh::validate_terminal_collection_rejection(&identity, receipt)?;
        Ok(CleanupRequest::key_for(&identity))
    }

    fn execution_identity(
        &self,
        process: &Process,
        intent_host_id: &HostId,
        staged_manifest_digest: &Digest,
        collection: &CollectionBinding,
    ) -> ExecutorResult<ExecutionIdentity> {
        let assignment = self.binding.assignment_identity(intent_host_id)?;
        let expected_stage_key =
            derive_assignment_key("stage", &assignment, staged_manifest_digest, collection);
        if expected_stage_key != self.stage_key {
            return Err(invalid(
                "committed collection differs from the checkpoint stage key",
            ));
        }
        ExecutionIdentity::from_wire(
            assignment.host_id,
            assignment.run_id,
            assignment.assignment_id,
            assignment.nonce,
            staged_manifest_digest.clone(),
            process.session.session.clone(),
            process.session.workspace.clone(),
            collection.launch_spec_digest().clone(),
            collection.clone(),
            process.pid,
            process.pgid,
            process.start.clone(),
            process.session.launch_key.clone(),
        )
    }

    pub(crate) fn may_have_launched(&self) -> bool {
        matches!(
            self.state,
            ResumeState::Submitted(_)
                | ResumeState::Running(_)
                | ResumeState::Terminal(_)
                | ResumeState::Collected(_)
        )
    }

    pub(crate) fn has_confirmed_unlaunched_stage(&self) -> bool {
        matches!(self.state, ResumeState::Staged(_))
    }

    pub(super) fn confirmed_stage_discard(
        &self,
        target: &SshTargetConfig,
    ) -> ExecutorResult<ConfirmedStageDiscardRequest> {
        let ResumeState::Staged(session) = &self.state else {
            return Err(invalid("identity-bound discard requires a confirmed stage"));
        };
        Ok(ConfirmedStageDiscardRequest {
            target: target.clone(),
            stage_key: self.stage_key.clone(),
            assignment: self.binding.assignment_identity(&target.host_id)?,
            session_id: session.session.clone(),
            workspace_id: session.workspace.clone(),
            launch_key: session.launch_key.clone(),
        })
    }

    pub(crate) fn is_cancelled_before_launch(&self) -> bool {
        matches!(self.state, ResumeState::Cancelled)
    }

    pub(crate) fn may_start_collection(&self) -> bool {
        matches!(
            self.state,
            ResumeState::Terminal(_) | ResumeState::Collected(_)
        )
    }

    pub(crate) fn regresses_launch_progress_from(&self, previous: &Self) -> bool {
        match (self.launch_progress(), previous.launch_progress()) {
            (None, _) => previous.may_have_launched(),
            (Some(_), None) => true,
            (Some(current), Some(previous)) => current < previous,
        }
    }

    pub(crate) fn allows_not_started_rollback_from(&self, previous: &Self) -> bool {
        match (&previous.state, &self.state) {
            (ResumeState::StageUncertain, ResumeState::Prepared) => true,
            (ResumeState::Submitted(previous), ResumeState::Staged(current)) => previous == current,
            _ => false,
        }
    }

    pub(crate) fn allows_prelaunch_cancellation_from(&self, previous: &Self) -> bool {
        matches!(
            (&previous.state, &self.state),
            (ResumeState::Submitted(_), ResumeState::Cancelled)
        )
    }

    fn launch_progress(&self) -> Option<u8> {
        Some(match self.state {
            ResumeState::Prepared => 0,
            ResumeState::StageUncertain => 1,
            ResumeState::Staged(_) => 2,
            ResumeState::Submitted(_) => 3,
            ResumeState::Running(_) => 4,
            ResumeState::Terminal(_) => 5,
            ResumeState::Collected(_) => 6,
            ResumeState::Cancelled => return None,
        })
    }
}

impl Session {
    fn submitted(identity: &SubmittedLaunchIdentity) -> Self {
        Self {
            session: identity.session_id().clone(),
            workspace: identity.workspace_id().clone(),
            launch_key: identity.launch_key().clone(),
        }
    }

    fn staged(&self, request: &StageRequest) -> ExecutorResult<StagedAssignment> {
        let staged = StagedAssignment {
            identity: request.identity.clone(),
            staged_digest: request.manifest.digest().clone(),
            session_id: self.session.clone(),
            workspace_id: self.workspace.clone(),
            manifest: request.manifest.clone(),
            launch_spec: request.launch_spec.clone(),
            collection: request.collection.clone(),
        };
        if SubmittedLaunchIdentity::for_launch(&staged).launch_key() != &self.launch_key {
            return Err(invalid(
                "checkpoint launch identity differs from the staged request",
            ));
        }
        Ok(staged)
    }
}

impl Process {
    fn capture(identity: &ExecutionIdentity) -> Self {
        Self {
            session: Session {
                session: identity.session_id().clone(),
                workspace: identity.workspace_id().clone(),
                launch_key: identity.launch_key().clone(),
            },
            pid: identity.pid(),
            pgid: identity.pgid(),
            start: identity.start_token().clone(),
            cleanup_key: None,
        }
    }

    fn restore(&self, request: &StageRequest) -> ExecutorResult<ExecutionIdentity> {
        self.session.staged(request)?;
        ExecutionIdentity::from_wire(
            request.identity.host_id.clone(),
            request.identity.run_id.clone(),
            request.identity.assignment_id.clone(),
            request.identity.nonce.clone(),
            request.manifest.digest().clone(),
            self.session.session.clone(),
            self.session.workspace.clone(),
            request.launch_spec.digest().clone(),
            request.collection.clone(),
            self.pid,
            self.pgid,
            self.start.clone(),
            self.session.launch_key.clone(),
        )
    }
}

impl<T: SshTransport> SupervisedSshAttempt<'_, T> {
    pub(crate) fn checkpoint(&self) -> SupervisedCheckpoint {
        let state = match &self.state {
            State::Prepared => ResumeState::Prepared,
            State::Staged(staged) => ResumeState::Staged(Session::submitted(
                &SubmittedLaunchIdentity::for_launch(staged),
            )),
            State::Submitted(submitted) => ResumeState::Submitted(Session::submitted(submitted)),
            State::Running(identity) => ResumeState::Running(Process::capture(identity)),
            State::Terminal(identity) => ResumeState::Terminal(Process::capture(identity)),
            State::Collected(result) => ResumeState::Collected(Process {
                cleanup_key: Some(CleanupRequest::key_for(result.identity())),
                ..Process::capture(result.identity())
            }),
            State::CancelledBeforeLaunch => ResumeState::Cancelled,
            State::StageUncertain(_) | State::Failed => ResumeState::StageUncertain,
        };
        SupervisedCheckpoint {
            binding: self.binding.clone(),
            stage_key: self.request.key().clone(),
            state,
        }
    }

    /// Persist this *before* advance. A crash across launch must query rather
    /// than replay; a crash across stage retains the protocol's operator gate.
    pub(crate) fn write_ahead_checkpoint(&mut self) -> SupervisedCheckpoint {
        self.observe_prelaunch_cancellation();
        let mut checkpoint = self.checkpoint();
        checkpoint.state = match checkpoint.state {
            ResumeState::Prepared => ResumeState::StageUncertain,
            ResumeState::Staged(session) => ResumeState::Submitted(session),
            state => state,
        };
        checkpoint
    }

    pub(crate) fn restore_checkpoint(
        &mut self,
        checkpoint: &SupervisedCheckpoint,
        collection: Option<(&DurableCollection, Option<&CollectionBinding>)>,
        allow_legacy_stage_discard: bool,
    ) -> ExecutorResult<()> {
        if !self.matches_checkpoint_request(checkpoint) {
            return Err(invalid(
                "checkpoint differs from the exact attempt and staged request",
            ));
        }
        self.state = match &checkpoint.state {
            ResumeState::Prepared => State::Prepared,
            // Legacy recovery may discard this exact stage but cannot replay it.
            ResumeState::StageUncertain if allow_legacy_stage_discard => {
                State::CancelledBeforeLaunch
            }
            ResumeState::StageUncertain => {
                return Err(invalid(
                    "stage reply is uncertain; operator reconciliation required",
                ));
            }
            ResumeState::Staged(session) => State::Staged(session.staged(&self.request)?),
            ResumeState::Submitted(session) => State::Submitted(
                SubmittedLaunchIdentity::for_launch(&session.staged(&self.request)?),
            ),
            ResumeState::Running(process) => State::Running(process.restore(&self.request)?),
            ResumeState::Terminal(process) => State::Terminal(process.restore(&self.request)?),
            ResumeState::Collected(process) => {
                let identity = process.restore(&self.request)?;
                let (bytes, binding) =
                    collection.ok_or_else(|| invalid("collected bytes are missing"))?;
                if binding.is_some_and(|binding| binding != identity.collection_authority()) {
                    return Err(invalid(
                        "collected checkpoint binding differs from the staged request",
                    ));
                }
                match &process.cleanup_key {
                    Some(stored) if *stored == CleanupRequest::key_for(&identity) => {}
                    None if binding.is_none() => {}
                    _ => {
                        return Err(invalid(
                            "collected checkpoint cleanup key differs from execution",
                        ));
                    }
                }
                State::Collected(bytes.restore(&identity)?)
            }
            ResumeState::Cancelled => State::CancelledBeforeLaunch,
        };
        Ok(())
    }

    pub(crate) fn collected_identity(&self) -> Option<&ExecutionIdentity> {
        let State::Collected(result) = &self.state else {
            return None;
        };
        Some(result.identity())
    }

    pub(crate) fn matches_checkpoint_request(&self, checkpoint: &SupervisedCheckpoint) -> bool {
        checkpoint.binding == self.binding && checkpoint.stage_key == *self.request.key()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DurableCollection {
    patch: Vec<u8>,
    changed_paths: Vec<String>,
    outputs: Vec<Output>,
    manifest_digest: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    path: String,
    media_type: String,
    bytes: Vec<u8>,
}

impl DurableCollection {
    pub(crate) fn capture(result: &CollectedResult) -> Self {
        Self {
            patch: result.patch().to_vec(),
            changed_paths: result
                .changed_paths()
                .iter()
                .map(ToString::to_string)
                .collect(),
            outputs: result
                .outputs()
                .iter()
                .map(|output| Output {
                    path: output.path().to_string(),
                    media_type: output.media_type().into(),
                    bytes: output.bytes().to_vec(),
                })
                .collect(),
            manifest_digest: result.binding().manifest_digest().clone(),
        }
    }

    /// Older commits lack the staged identity needed to verify the receipt digest.
    pub(crate) fn validate_legacy(
        &self,
        binding: Option<&CollectionBinding>,
    ) -> ExecutorResult<()> {
        let policy = binding.map(CollectionBinding::policy);
        if let Some(binding) = binding {
            let policy = binding.policy();
            policy.revalidate()?;
            if policy.digest() != binding.policy_digest() {
                return Err(invalid(
                    "SSH legacy collection policy digest differs from its authority",
                ));
            }
        }

        let mut declarations = Vec::new();
        let mut previous = None;
        for output in &self.outputs {
            let path = LogicalPath::new(output.path.clone())?;
            if previous.as_ref().is_some_and(|previous| previous >= &path) {
                return Err(invalid(
                    "SSH legacy collected output paths are not sorted and unique",
                ));
            }
            if let Some(policy) = policy {
                let declaration = policy
                    .declared_outputs()
                    .iter()
                    .find(|declaration| declaration.path() == &path)
                    .ok_or_else(|| ExecutorError::UndeclaredOutput(path.to_string()))?;
                if declaration.media_type() != output.media_type.as_str()
                    || output.bytes.len() as u64 > declaration.max_bytes()
                {
                    return Err(invalid(
                        "SSH legacy collected output differs from its declaration",
                    ));
                }
            } else {
                declarations.push(DeclaredOutput::new(
                    path.clone(),
                    output.media_type.clone(),
                    (output.bytes.len() as u64).max(1),
                )?);
            }
            previous = Some(path);
        }

        if binding.is_none() {
            // Use the protocol ceilings for historical receipts with no policy.
            let output_bytes = declarations
                .iter()
                .map(DeclaredOutput::max_bytes)
                .sum::<u64>();
            OutputPolicy::new(
                (self.patch.len() as u64).max(1),
                self.changed_paths.len().max(1),
                vec![LogicalPath::new("workspace")?],
                declarations,
                output_bytes.max(1),
            )?;
        }

        let changed_paths = self
            .changed_paths
            .iter()
            .cloned()
            .map(LogicalPath::new)
            .collect::<ExecutorResult<Vec<_>>>()?;
        if let Some(policy) = policy {
            if self.patch.len() as u64 > policy.patch_max_bytes()
                || changed_paths.len() > policy.changed_paths_max()
                || changed_paths.iter().any(|path| {
                    !policy
                        .assignment_scopes()
                        .iter()
                        .any(|scope| path.is_within(scope))
                })
            {
                return Err(invalid(
                    "SSH legacy collection patch differs from its output policy",
                ));
            }
        }
        if super::ssh::parse_patch_paths(&self.patch)? != changed_paths {
            return Err(invalid(
                "SSH legacy collection changed paths lack patch headers matching the manifest",
            ));
        }
        Ok(())
    }

    fn restore(&self, identity: &ExecutionIdentity) -> ExecutorResult<CollectedResult> {
        let authority = identity.collection_authority();
        let limits = TransportReadLimits::for_policy(authority.policy())?;
        let patch = CollectedBlob::checksummed(self.patch.clone(), limits.patch_max_bytes())?;
        let outputs = self
            .outputs
            .iter()
            .map(|output| {
                CollectedOutputEnvelope::from_wire(
                    output.path.clone(),
                    output.media_type.clone(),
                    CollectedBlob::checksummed(
                        output.bytes.clone(),
                        limits.output_file_max_bytes(),
                    )?,
                )
            })
            .collect::<ExecutorResult<Vec<_>>>()?;
        let receipt = CollectionReceipt::from_wire_bounded(
            EXECUTOR_PROTOCOL_VERSION,
            authority.collection_key().clone(),
            identity.clone(),
            authority.policy_digest().clone(),
            patch,
            self.changed_paths.clone(),
            outputs,
            self.manifest_digest.clone(),
            &limits,
        )?;
        super::ssh::restore_collection_receipt(identity, receipt)
    }
}

fn invalid(reason: &str) -> ExecutorError {
    ExecutorError::InvalidField {
        field: "supervised SSH checkpoint",
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_lineage_compares_each_observed_identity_field() -> anyhow::Result<()> {
        use serde_json::json;

        let checkpoint = |state| -> serde_json::Result<SupervisedCheckpoint> {
            serde_json::from_value(json!({
                "binding": {"run_id": "run", "assignment_id": "assignment", "attempt": 1, "nonce": "nonce"},
                "stage_key": "0".repeat(64),
                "state": state,
            }))
        };
        let execution = json!({
            "session": {"session": "session", "workspace": "workspace", "launch_key": "1".repeat(64)},
            "pid": 41,
            "pgid": 41,
            "start": "start-41",
            "cleanup_key": "2".repeat(64),
        });
        let collected = checkpoint(json!({"Collected": execution}))?;
        let staged = checkpoint(json!({"Staged": execution["session"]}))?;
        let cancelled = checkpoint(json!("Cancelled"))?;
        assert!(collected.preserves_execution_lineage_from(&staged));
        assert!(cancelled.preserves_execution_lineage_from(&collected));

        for (field, value) in [
            ("/session/session", json!("other-session")),
            ("/session/workspace", json!("other-workspace")),
            ("/session/launch_key", json!("3".repeat(64))),
            ("/pid", json!(42)),
            ("/pgid", json!(42)),
            ("/start", json!("start-42")),
            ("/cleanup_key", json!("3".repeat(64))),
        ] {
            let mut changed = execution.clone();
            *changed.pointer_mut(field).unwrap() = value;
            let terminal = checkpoint(json!({"Terminal": changed}))?;
            assert!(
                !terminal.preserves_execution_lineage_from(&collected),
                "{field}"
            );
        }
        Ok(())
    }

    #[test]
    fn allows_only_legacy_not_started_rollbacks() {
        let prepared: SupervisedCheckpoint = serde_json::from_value(serde_json::json!({
            "binding": {"run_id": "run", "assignment_id": "assignment", "attempt": 1, "nonce": "nonce"},
            "stage_key": "0".repeat(64),
            "state": "Prepared",
        }))
        .unwrap();
        let checkpoint = |state| SupervisedCheckpoint {
            state,
            ..prepared.clone()
        };
        let uncertain = checkpoint(ResumeState::StageUncertain);
        let session = Session {
            session: SessionId::new("session").unwrap(),
            workspace: WorkspaceId::new("workspace").unwrap(),
            launch_key: IdempotencyKey::new("1".repeat(64)).unwrap(),
        };
        let submitted = checkpoint(ResumeState::Submitted(session.clone()));
        let staged = checkpoint(ResumeState::Staged(session.clone()));
        let different_workspace = checkpoint(ResumeState::Staged(Session {
            workspace: WorkspaceId::new("other-workspace").unwrap(),
            ..session
        }));

        assert!(prepared.allows_not_started_rollback_from(&uncertain));
        assert!(!uncertain.allows_not_started_rollback_from(&prepared));
        assert!(staged.allows_not_started_rollback_from(&submitted));
        assert!(!different_workspace.allows_not_started_rollback_from(&submitted));
        assert!(!prepared.allows_not_started_rollback_from(&submitted));
        assert!(!staged.allows_not_started_rollback_from(&staged));
    }
}
