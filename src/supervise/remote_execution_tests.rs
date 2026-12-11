use super::*;
use crate::executor::{ExecutorLimits, SshConfig, SshConfigInput};
use crate::external_agent::executor::*;
#[cfg(target_os = "linux")]
use crate::machine_global::{
    with_test_repository_state_selection, MachineGlobalConfig, RepositoryStateSelection,
};
use std::collections::VecDeque;
#[cfg(target_os = "linux")]
use std::io::ErrorKind;
use tempfile::TempDir;

thread_local! {
    static BEFORE_NOT_STARTED_APPEND: RefCell<Option<ProcessCancellation>> = const { RefCell::new(None) };
    static DURING_TRANSPORT_TRUST: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

pub(super) fn before_not_started_append() {
    if let Some(cancellation) = BEFORE_NOT_STARTED_APPEND.with(|slot| slot.take()) {
        cancellation.cancel();
        FAIL_PHASE.with(|slot| slot.replace(Some("before_effect".into())));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn migration_validates_attempt_references_and_typed_cleanup_commitments() -> Result<()> {
    let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
        return Ok(());
    };
    let repo = temp.path().join("repository");
    Repository::init(&repo)?;
    seed_migration_test_history(&repo)?;
    let auth = crate::artifacts::repository_authenticator_key_only(&repo)?;
    let mut history = migration_export(&auth)?;
    let (instance, records) = history.instances.iter_mut().next().context("SSH history")?;
    let original = records[1].payload.clone();
    records[1].payload["checkpoint"]["stage_key"] = json!("9".repeat(64));
    assert!(validate_migration_history(instance, records).is_err());
    records[1].payload = original;
    let commit = records
        .iter()
        .position(|record| record.phase == "collection_committed")
        .context("legacy collection commit")?;
    let original = records[commit].payload.clone();
    assert!(original.get("collection_binding").is_none());
    assert!(original["checkpoint"]["state"]["Collected"]
        .get("cleanup_key")
        .is_none());
    records[commit].payload["checkpoint"]["state"]["Collected"]["cleanup_key"] =
        json!("4".repeat(64));
    assert!(validate_migration_history(instance, records).is_err());
    records[commit].payload = original;
    validate_migration_history(instance, records)?;
    records.last_mut().context("cleanup")?.payload["workspace"] = json!("foreign-workspace");
    assert!(validate_migration_history(instance, records).is_err());
    records.last_mut().context("cleanup")?.payload["workspace"] = json!("workspace");
    records.last_mut().context("cleanup")?.payload["key"] = json!("not-a-key");
    assert!(validate_migration_history(instance, records).is_err());
    // Only trusted dispatch can verify a legacy key with the staged request.
    records.last_mut().context("cleanup")?.payload["key"] = json!("5".repeat(64));
    validate_migration_history(instance, records)?;
    let digest = records[commit].payload["digest"].clone();
    records.remove(records.len() - 2); // before_cleanup
    assert!(validate_migration_history(instance, records).is_err());
    let outcome = records.last_mut().context("cleanup")?;
    outcome.phase = "cleanup_uncertain".into();
    outcome.payload = json!({"collection_digest": digest, "receipt": "lost response"});
    assert!(validate_migration_history(instance, records).is_err());
    Ok(())
}

#[derive(Default)]
struct Observed {
    local_checks: usize,
    stages: Vec<StageTransportRequest>,
    launches: Vec<LaunchTransportRequest>,
    statuses: Vec<StatusTransportRequest>,
    waits: Vec<WaitTransportRequest>,
    controls: Vec<ControlTransportRequest>,
    collections: Vec<CollectionTransportRequest>,
    cleanups: usize,
    cleanup_keys: Vec<IdempotencyKey>,
    discards: Vec<StageTransportRequest>,
    confirmed_discards: Vec<ConfirmedStageDiscardRequest>,
    fail_launch_intent_after_stage: bool,
    lost_discard: bool,
    fail_discard_receipt_write: bool,
    lost_cleanup: bool,
    cancel_on_wait: Option<ProcessCancellation>,
    cancel_on_stage: Option<ProcessCancellation>,
    cancel_on_launch: Option<ProcessCancellation>,
    identity: Option<ExecutionIdentity>,
    stage_identity: Option<(SessionId, WorkspaceId)>,
    lost_stage: bool,
    unacknowledged_stage: Option<StageTransportRequest>,
    not_started_stage: bool,
    not_started_launch: bool,
    preflight_failure: bool,
    preflight_failure_after_stage: bool,
    stage_delay: Option<Duration>,
    staged_preflights: usize,
    staged_preflight_delay: Option<(usize, Duration)>,
    #[cfg(unix)]
    replace_candidate_store_on_staged_preflight: Option<(usize, PathBuf, PathBuf)>,
    fail_receipt_after_staged_preflight_delay: bool,
    #[cfg(unix)]
    block_head_after_staged_preflight_delay: Option<PathBuf>,
    next_preflight_delay: Option<Duration>,
    not_started_grace_wait: bool,
    refuse_wait_after_term: bool,
    lost_launch: bool,
    fail_launch_receipt_write: bool,
    lost_collect: bool,
    lost_control: bool,
    lost_wait: bool,
    not_found: usize,
    outside_scope: bool,
    terminal_scope_rejection: bool,
    invalid_patch: bool,
    delete_absent_path: bool,
    collection_patch: Option<(Vec<u8>, Vec<String>)>,
    collection_result: Option<Vec<u8>>,
    trust_fails_after_hook: bool,
    outcomes: VecDeque<WaitOutcome>,
}

#[derive(Clone, Default)]
struct FakeTransport(Arc<Mutex<Observed>>);

impl FakeTransport {
    fn call_counts(&self) -> [usize; 9] {
        let observed = self.0.lock().unwrap();
        [
            observed.local_checks,
            observed.stages.len(),
            observed.launches.len(),
            observed.statuses.len(),
            observed.waits.len(),
            observed.controls.len(),
            observed.collections.len(),
            observed.cleanups,
            observed.discards.len(),
        ]
    }
}

impl SshTransport for FakeTransport {
    fn validate_trust_without_spawn(&self) -> ExecutorResult<()> {
        let refuse_after_hook = {
            let mut state = self.0.lock().unwrap();
            state.local_checks += 1;
            std::mem::take(&mut state.trust_fails_after_hook)
        };
        if let Some(hook) = DURING_TRANSPORT_TRUST.with(|slot| slot.take()) {
            hook();
        }
        if refuse_after_hook {
            return Err(ExecutorError::InvalidField {
                field: "test transport trust",
                reason: "injected transport trust refusal".into(),
            });
        }
        Ok(())
    }

    fn preflight(&self) -> ExecutorResult<()> {
        let mut state = self.0.lock().unwrap();
        state.local_checks += 1;
        if let Some(delay) = state.next_preflight_delay.take() {
            advance_assignment_clock(delay);
        }
        if !state.stages.is_empty() && state.launches.is_empty() {
            state.staged_preflights += 1;
            #[cfg(unix)]
            if state
                .replace_candidate_store_on_staged_preflight
                .as_ref()
                .is_some_and(|(call, _, _)| *call == state.staged_preflights)
            {
                let (_, candidates, target) = state
                    .replace_candidate_store_on_staged_preflight
                    .take()
                    .unwrap();
                fs::remove_dir(&candidates).unwrap();
                std::os::unix::fs::symlink(target, candidates).unwrap();
            }
            if state
                .staged_preflight_delay
                .as_ref()
                .is_some_and(|(call, _)| *call == state.staged_preflights)
            {
                let (_, delay) = state.staged_preflight_delay.take().unwrap();
                advance_assignment_clock(delay);
                if state.fail_receipt_after_staged_preflight_delay {
                    FAIL_PHASE.with(|slot| slot.replace(Some("receipt".into())));
                }
                #[cfg(unix)]
                if let Some(head) = state.block_head_after_staged_preflight_delay.take() {
                    // Preserve the authenticated head while obstructing its replacement.
                    fs::rename(&head, head.with_extension("saved")).unwrap();
                    fs::create_dir(head).unwrap();
                }
            }
        }
        if state.preflight_failure {
            return Err(TransportNotStarted::new(
                "enable delegated local cgroup with Delegate=yes".into(),
            )
            .into());
        }
        Ok(())
    }
    fn stage(&self, request: StageTransportRequest) -> TransportCall<StageTransportReceipt> {
        let mut state = self.0.lock().unwrap();
        state.stages.push(request.clone());
        if std::mem::take(&mut state.not_started_stage) {
            return TransportCall::NotStarted(TransportNotStarted::new(
                "stage local prerequisite changed".into(),
            ));
        }
        if let Some(cancellation) = state.cancel_on_stage.take() {
            cancellation.cancel();
        }
        if state.preflight_failure_after_stage {
            state.preflight_failure = true;
        }
        if let Some(delay) = state.stage_delay.take() {
            advance_assignment_clock(delay);
        }
        if state.lost_stage {
            state.unacknowledged_stage = Some(request);
            return lost();
        }
        if std::mem::take(&mut state.fail_launch_intent_after_stage) {
            FAIL_PHASE.with(|slot| slot.replace(Some("before_effect".into())));
        }
        let (session, workspace) = state.stage_identity.clone().unwrap_or_else(|| {
            (
                SessionId::new("session-3").unwrap(),
                WorkspaceId::new("workspace-3").unwrap(),
            )
        });
        TransportCall::Response(StageTransportReceipt::from_wire(
            EXECUTOR_PROTOCOL_VERSION,
            request.stage.key().clone(),
            request.stage.identity().clone(),
            request.stage.manifest().digest().clone(),
            session,
            workspace,
        ))
    }

    fn discard_stage(&self, request: StageTransportRequest) -> TransportCall<DiscardStageReceipt> {
        let mut state = self.0.lock().unwrap();
        state.discards.push(request.clone());
        if state.unacknowledged_stage.as_ref() == Some(&request) {
            state.unacknowledged_stage = None;
        }
        if std::mem::take(&mut state.lost_discard) {
            return lost();
        }
        if std::mem::take(&mut state.fail_discard_receipt_write) {
            FAIL_PHASE.with(|slot| slot.replace(Some("receipt".into())));
        }
        TransportCall::Response(DiscardStageReceipt {
            protocol_version: EXECUTOR_PROTOCOL_VERSION,
            stage_key: request.stage.key().clone(),
            identity: request.stage.identity().clone(),
            workspace_removed: true,
        })
    }

    fn discard_confirmed_stage(
        &self,
        request: ConfirmedStageDiscardRequest,
    ) -> TransportCall<DiscardStageReceipt> {
        let mut state = self.0.lock().unwrap();
        state.confirmed_discards.push(request.clone());
        if std::mem::take(&mut state.lost_discard) {
            return lost();
        }
        TransportCall::Response(DiscardStageReceipt {
            protocol_version: EXECUTOR_PROTOCOL_VERSION,
            stage_key: request.stage_key,
            identity: request.assignment,
            workspace_removed: true,
        })
    }

    fn launch(&self, request: LaunchTransportRequest) -> TransportCall<LaunchReceipt> {
        let mut state = self.0.lock().unwrap();
        if let Some(cancellation) = state.cancel_on_launch.take() {
            cancellation.cancel();
        }
        if std::mem::take(&mut state.not_started_launch) {
            return TransportCall::NotStarted(TransportNotStarted::new(
                "launch local prerequisite changed".into(),
            ));
        }
        let submitted = &request.submitted;
        let assignment = submitted.assignment();
        let identity = ExecutionIdentity::from_wire(
            assignment.host_id().clone(),
            assignment.run_id().clone(),
            assignment.assignment_id().clone(),
            assignment.nonce().clone(),
            submitted.staged_digest().clone(),
            submitted.session_id().clone(),
            submitted.workspace_id().clone(),
            submitted.launch_spec_digest().clone(),
            submitted.collection_authority().clone(),
            41,
            41,
            StartToken::new("start-41").unwrap(),
            submitted.launch_key().clone(),
        )
        .unwrap();
        state.identity = Some(identity.clone());
        state.launches.push(request);
        if std::mem::take(&mut state.fail_launch_receipt_write) {
            FAIL_PHASE.with(|slot| slot.replace(Some("receipt".into())));
        }
        if state.lost_launch {
            return lost();
        }
        TransportCall::Response(LaunchReceipt::from_wire(
            EXECUTOR_PROTOCOL_VERSION,
            identity.launch_key().clone(),
            identity,
        ))
    }

    fn status(&self, request: StatusTransportRequest) -> TransportCall<StatusReceipt> {
        let mut state = self.0.lock().unwrap();
        state.statuses.push(request.clone());
        let status = if state.not_found > 0 {
            state.not_found -= 1;
            ExecutionStatus::NotFound
        } else {
            ExecutionStatus::Running(state.identity.clone().unwrap())
        };
        TransportCall::Response(StatusReceipt::from_wire(
            EXECUTOR_PROTOCOL_VERSION,
            request.key,
            request.query,
            status,
        ))
    }

    fn wait(&self, request: WaitTransportRequest) -> TransportCall<WaitReceipt> {
        let mut state = self.0.lock().unwrap();
        state.waits.push(request.clone());
        if std::mem::take(&mut state.not_started_grace_wait) {
            return TransportCall::NotStarted(TransportNotStarted::new(
                "wait local prerequisite changed".into(),
            ));
        }
        if let Some(cancellation) = state.cancel_on_wait.take() {
            cancellation.cancel();
            return TransportCall::Response(WaitReceipt::from_wire(
                EXECUTOR_PROTOCOL_VERSION,
                request.key,
                request.identity,
                WaitOutcome::RunningAtDeadline,
            ));
        }
        if std::mem::take(&mut state.lost_wait) {
            return lost();
        }
        let outcome = state
            .outcomes
            .pop_front()
            .unwrap_or(WaitOutcome::Exited { code: 0 });
        TransportCall::Response(WaitReceipt::from_wire(
            EXECUTOR_PROTOCOL_VERSION,
            request.key,
            request.identity,
            outcome,
        ))
    }

    fn control(&self, request: ControlTransportRequest) -> TransportCall<ControlReceipt> {
        let mut state = self.0.lock().unwrap();
        state.controls.push(request.clone());
        if state.refuse_wait_after_term && request.signal == ControlSignal::Term {
            state.not_started_grace_wait = true;
        }
        if std::mem::take(&mut state.lost_control) {
            return lost();
        }
        TransportCall::Response(ControlReceipt::from_wire(
            EXECUTOR_PROTOCOL_VERSION,
            request.key,
            request.identity,
            request.signal,
        ))
    }

    fn collect(&self, request: CollectionTransportRequest) -> TransportCall<CollectionReceipt> {
        let mut state = self.0.lock().unwrap();
        state.collections.push(request.clone());
        if std::mem::take(&mut state.lost_collect) {
            return lost();
        }
        if state.terminal_scope_rejection {
            return TransportCall::Response(
                CollectionReceipt::outside_scope_rejection(request.identity).unwrap(),
            );
        }
        let path = if state.delete_absent_path {
            "workspace/src/absent.rs"
        } else if state.outside_scope {
            "workspace/other.rs"
        } else {
            "workspace/src/lib.rs"
        };
        let patch_bytes = if state.delete_absent_path {
            format!(
                "diff --git a/{path} b/{path}
deleted file mode 100644
--- a/{path}
+++ /dev/null
@@ -1 +0,0 @@
-old
"
            )
            .into_bytes()
        } else if state.invalid_patch {
            format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ invalid hunk @@\n-old\n+new\n"
            ).into_bytes()
        } else {
            format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-old\n+new\n"
            ).into_bytes()
        };
        let (patch_bytes, paths) = state
            .collection_patch
            .clone()
            .unwrap_or_else(|| (patch_bytes, vec![path.to_string()]));
        let patch =
            CollectedBlob::checksummed(patch_bytes, request.read_limits.patch_max_bytes()).unwrap();
        let output = request
            .policy
            .declared_outputs()
            .iter()
            .find(|output| output.media_type() == "application/json")
            .unwrap();
        let outputs = vec![CollectedOutputEnvelope::from_wire(
            output.path().as_str().into(),
            output.media_type().into(),
            CollectedBlob::checksummed(
                state
                    .collection_result
                    .clone()
                    .unwrap_or_else(|| b"{\"status\":\"candidate\"}".to_vec()),
                1024,
            )
            .unwrap(),
        )
        .unwrap()];
        let digest = CollectionReceipt::canonical_manifest_digest(
            EXECUTOR_PROTOCOL_VERSION,
            &request.key,
            &request.identity,
            &request.policy_digest,
            &patch,
            &paths,
            &outputs,
        );
        TransportCall::Response(
            CollectionReceipt::from_wire_bounded(
                EXECUTOR_PROTOCOL_VERSION,
                request.key,
                request.identity,
                request.policy_digest,
                patch,
                paths,
                outputs,
                digest,
                &request.read_limits,
            )
            .unwrap(),
        )
    }

    fn cleanup(&self, request: CleanupTransportRequest) -> TransportCall<CleanupReceipt> {
        let mut state = self.0.lock().unwrap();
        state.cleanups += 1;
        state.cleanup_keys.push(request.key.clone());
        if std::mem::take(&mut state.lost_cleanup) {
            return lost();
        }
        TransportCall::Response(CleanupReceipt::from_wire(
            EXECUTOR_PROTOCOL_VERSION,
            request.key,
            request.identity,
            request.workspace_id,
            true,
        ))
    }
}

fn lost<T>() -> TransportCall<T> {
    TransportCall::LostResponse {
        detail: "injected lost reply".into(),
    }
}

fn target() -> SshTargetConfig {
    serde_json::from_value(serde_json::json!({
        "host_id": "test-host", "endpoint": "test.invalid", "user": "runner", "port": 2222,
        "helper": "/opt/mars/helper", "root": "/srv/mars/workspaces"
    }))
    .unwrap()
}

fn trust(temp: &TempDir) -> SshConfig {
    trust_with_grace(temp, 500)
}

fn trust_with_grace(temp: &TempDir, grace: u64) -> SshConfig {
    trust_with_limits(temp, test_limits(grace))
}

fn test_limits(grace: u64) -> ExecutorLimits {
    ExecutorLimits {
        max_workspace_entries: 16,
        max_workspace_bytes: 4096,
        max_file_bytes: 2048,
        max_stdout_bytes: 4096,
        max_stderr_bytes: 4096,
        max_event_count: 16,
        max_event_bytes: 2048,
        max_request_bytes: 16 * 1024,
        max_receipt_bytes: 16 * 1024,
        connect_timeout_millis: 500,
        execution_timeout_millis: 60_000,
        cancellation_grace_millis: grace,
        poll_interval_millis: 10,
    }
}

fn trust_input(temp: &TempDir, limits: ExecutorLimits) -> SshConfigInput {
    let target = target();
    SshConfigInput {
        host_id: target.host_id.as_str().into(),
        host: target.endpoint.as_str().into(),
        user: target.user.as_str().into(),
        port: target.port.get(),
        identity_file: temp.path().join("identity"),
        known_hosts_file: temp.path().join("known_hosts"),
        remote_root: target.root.as_str().into(),
        helper_path: target.helper.as_str().into(),
        limits,
    }
}

fn trust_with_limits(temp: &TempDir, limits: ExecutorLimits) -> SshConfig {
    let input = trust_input(temp, limits);
    fs::write(&input.identity_file, b"offline fake identity").unwrap();
    fs::write(&input.known_hosts_file, b"offline fake host key").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&input.identity_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&input.known_hosts_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    SshConfig::new(input).unwrap()
}

fn payload(root: &Path) -> (InputManifest, LaunchSpec, OutputPolicy) {
    let paths = SupervisedPaths::new(root.to_path_buf()).unwrap();
    let prompt = root.join("input/prompt.txt");
    let schema = root.join("input/schema.json");
    let output = root.join("output/result.json");
    let manifest = InputManifest::new(vec![
        paths
            .input(
                &prompt,
                ManifestPurpose::Prompt,
                b"edit the source".to_vec(),
            )
            .unwrap(),
        paths
            .input(&schema, ManifestPurpose::Schema, b"{}".to_vec())
            .unwrap(),
        paths
            .input(
                &root.join("workspace/src/lib.rs"),
                ManifestPurpose::WorkspaceInput,
                b"old\n".to_vec(),
            )
            .unwrap(),
        paths
            .output(&output, ManifestPurpose::DeclaredOutput, 1024)
            .unwrap(),
    ])
    .unwrap();
    let launch = LaunchSpec::new(
        TypedArgv::new(vec![
            TypedArg::Literal(BoundedLiteral::new("codex").unwrap()),
            TypedArg::Literal(BoundedLiteral::new("--output-schema").unwrap()),
            paths.argument(&schema).unwrap(),
            TypedArg::Literal(BoundedLiteral::new("--output-last-message").unwrap()),
            paths.argument(&output).unwrap(),
            TypedArg::FinalStdinMarker,
        ])
        .unwrap(),
        paths.logical(&prompt).unwrap(),
        BoundedMillis::new(60_000).unwrap(),
    );
    let policy = OutputPolicy::new(
        4096,
        8,
        vec![LogicalPath::new("workspace/src").unwrap()],
        vec![
            DeclaredOutput::new(paths.logical(&output).unwrap(), "application/json", 1024).unwrap(),
        ],
        1024,
    )
    .unwrap();
    (manifest, launch, policy)
}

#[derive(Default)]
struct CaptureState {
    imports: usize,
    validations: usize,
    recaptures: usize,
    fail_import_after_effect: bool,
    reject_import: bool,
    fail_recapture: bool,
    candidate_only: bool,
    manifest_drift: bool,
}

struct Coordinator {
    repo: PathBuf,
    state: Mutex<CaptureState>,
}

impl Coordinator {
    fn validate_existing_candidate(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        self.state.lock().unwrap().validations += 1;
        manifest.revalidate()?;
        if manifest.digest() != result.identity().staged_digest() {
            bail!("candidate frozen source changed");
        }
        if fs::read(command.cwd.join("src/lib.rs"))? != b"new\n" {
            bail!("persisted candidate drifted");
        }
        Ok(())
    }
}

impl SupervisedSshCoordinator for Coordinator {
    fn cleanup_after_candidate_import(&self) -> bool {
        self.state.lock().unwrap().candidate_only
    }
    fn prepare(&self, command: &ExternalAgentCommand) -> Result<SupervisedSshInputs> {
        let (manifest, launch, outputs) = payload(&command.cwd);
        let manifest = if self.state.lock().unwrap().manifest_drift {
            let mut entries = manifest.entries().to_vec();
            let source = entries
                .iter_mut()
                .find(|entry| entry.path().as_str() == "workspace/src/lib.rs")
                .context("fixture source entry")?;
            *source = ManifestEntry::input_file(
                source.path().clone(),
                ManifestPurpose::WorkspaceInput,
                b"changed frozen source\n".to_vec(),
            )?;
            InputManifest::new(entries)?
        } else {
            manifest
        };
        Ok(SupervisedSshInputs {
            manifest,
            launch,
            outputs,
        })
    }

    fn import_candidate(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
    ) -> Result<()> {
        let phases = phases(&self.repo);
        assert!(phases.contains(&"collection_committed".into()));
        assert_eq!(phases.last().unwrap(), "before_import");
        assert!(result.is_candidate_evidence_only());
        assert_eq!(
            result.changed_paths(),
            &[LogicalPath::new("workspace/src/lib.rs")?]
        );
        {
            let mut state = self.state.lock().unwrap();
            state.imports += 1;
            if state.reject_import {
                bail!(CandidateContentRejection(
                    "injected content rejection".into()
                ));
            }
        }
        // A rejected malformed patch has no candidate publication effect.
        parse_candidate_patch(result.patch())?;
        let path = command.cwd.join("src/lib.rs");
        let observed = fs::read(&path)?;
        assert!(observed == b"old\n" || observed == b"new\n");
        if observed == b"old\n" {
            fs::write(path, b"new\n")?;
        }
        let mut state = self.state.lock().unwrap();
        if std::mem::take(&mut state.fail_import_after_effect) {
            bail!("injected import reply loss");
        }
        Ok(())
    }

    fn revalidate_candidate_from_inputs(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        self.validate_existing_candidate(command, result, manifest)
    }

    fn recapture(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
    ) -> Result<ExternalAgentRun> {
        assert_eq!(fs::read(command.cwd.join("src/lib.rs"))?, b"new\n");
        assert!(!result.patch().is_empty());
        let mut state = self.state.lock().unwrap();
        state.recaptures += 1;
        if std::mem::take(&mut state.fail_recapture) {
            bail!("injected local recapture failure");
        }
        // A remote report never acquires native runtime/containment authority.
        let mut run = crate::external_agent::refused_external_run_before_launch(
            command,
            "offline candidate capture only".into(),
        );
        run.duration_ms = 17;
        Ok(run)
    }
}

#[cfg(target_os = "linux")]
#[test]
fn candidate_directory_stays_bound_to_the_authenticated_linked_worktree() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir()?;
    let repo_path = temp.path().join("repo");
    let repo = Repository::init(&repo_path)?;
    fs::set_permissions(repo.commondir(), fs::Permissions::from_mode(0o755))?;
    let tree = repo.find_tree(repo.index()?.write_tree()?)?;
    let signature = git2::Signature::now("mars test", "mars-test@example.invalid")?;
    repo.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])?;
    let linked = temp.path().join("linked");
    repo.worktree("linked", &linked, None)?;

    let authenticator = repository_auth_writer(&linked)?.into_authenticator()?;
    let journal = RemoteJournal::open_or_initialize(authenticator, &"1".repeat(64))?;
    let mars = repo.commondir().join("maco");
    let expected = mars.join("ssh-candidates");
    let parent = candidate_storage_parent(journal.authenticator())?;
    assert_eq!(parent.direct_child("ssh-candidates")?, expected);
    assert!(!expected.exists());
    assert_eq!(fs::metadata(&mars)?.permissions().mode() & 0o777, 0o700);

    fs::rename(&linked, temp.path().join("old-linked"))?;
    let replacement = Repository::init(&linked)?;
    let rebound = candidate_storage_parent(journal.authenticator())?;
    assert_eq!(rebound.identity(), parent.identity());
    assert_eq!(rebound.direct_child("ssh-candidates")?, expected);
    assert!(!replacement.commondir().join("maco").exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn canonical_candidate_directory_verifies_both_parent_mounts() -> Result<()> {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let common = journal.authenticator().common_root();
    let mars = candidate_storage_parent(journal.authenticator())?;
    mars.open_or_create_direct_child_directory_pinned(CANDIDATE_DIRECTORY)?;
    let candidates = candidate_directory_if_present(&mars)?.context("missing candidate root")?;
    let mount = common.linux_mount_id()?;
    assert_eq!(candidates.linux_mount_id()?, mount);
    candidates.verify_descriptor_pinned()?;

    for directory in [&mars, &candidates] {
        crate::safe_state::with_test_directory_mount_id(directory, mount ^ 1, || {
            for result in [candidates.verify(), candidates.verify_descriptor_pinned()] {
                let error = result.expect_err("candidate root crossed a parent mount");
                assert!(format!("{error:#}").contains("mount"), "{error:#}");
            }
            assert!(candidate_directory_if_present(&mars).is_err());
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn configure_candidate_fixture(
    fixture: &Fixture,
    coordinator: Arc<dyn SupervisedSshCoordinator>,
) -> Result<SupervisedSshHost> {
    let mut limits = trust(&fixture._temp).limits().clone();
    limits.max_receipt_bytes = 16 * 1024 * 1024;
    SupervisedSshHost::configure(
        ExecutorSelection::ssh(target()),
        Some(trust_with_limits(&fixture._temp, limits)),
        |_| Ok(fixture.transport.clone()),
        coordinator,
    )
}

#[cfg(target_os = "linux")]
fn candidate_fixture() -> Result<(Fixture, SupervisedSshHost)> {
    let fixture = Fixture::new();
    let source = Repository::init(&fixture.command.cwd)?;
    let mut index = source.index()?;
    index.add_path(Path::new("src/lib.rs"))?;
    index.write()?;
    commit_candidate_fixture_index(&source, &mut index)?;
    fs::write(&fixture.command.prompt, b"edit the source")?;
    let host = configure_candidate_fixture(
        &fixture,
        Arc::new(crate::supervise::remote_cli::CandidateCoordinator),
    )?;
    Ok((fixture, host))
}

#[cfg(target_os = "linux")]
fn commit_candidate_fixture_index(source: &Repository, index: &mut git2::Index) -> Result<()> {
    let signature = git2::Signature::now("Test", "test@example.invalid")?;
    let tree = source.find_tree(index.write_tree()?)?;
    let parent = source
        .head()
        .ok()
        .map(|head| head.peel_to_commit())
        .transpose()?;
    let parents = parent.iter().collect::<Vec<_>>();
    source.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "base",
        &tree,
        &parents,
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn legacy_read_only_fixture() -> Result<(
    Fixture,
    ExternalAgentCommand,
    SupervisedSshHost,
    SupervisedSshHost,
)> {
    let (fixture, current, head) = predecessor_candidate_fixture()?;
    let command = fixture
        .command
        .clone()
        .with_workspace_access(WorkspaceAccess::ReadOnly);
    Ok((fixture, command, current, head))
}

#[cfg(target_os = "linux")]
fn predecessor_candidate_fixture() -> Result<(Fixture, SupervisedSshHost, SupervisedSshHost)> {
    use crate::supervise::remote_cli::CandidateCoordinator;

    struct HeadCoordinator;

    impl SupervisedSshCoordinator for HeadCoordinator {
        fn prepare(&self, command: &ExternalAgentCommand) -> Result<SupervisedSshInputs> {
            CandidateCoordinator.prepare(command)
        }

        fn prepare_for_scopes(
            &self,
            command: &ExternalAgentCommand,
            scopes: &[PathBuf],
        ) -> Result<SupervisedSshInputs> {
            if CandidateCoordinator.command_uses_canonical_candidate_route(command) {
                return CandidateCoordinator
                    .prepare_predecessor_recovery_for_scopes(command, scopes)?
                    .context("expected predecessor canonical staging request");
            }
            CandidateCoordinator
                .prepare_legacy_head_recovery_for_scopes(command, scopes)?
                .context("expected HEAD plain Codex staging request")
        }

        fn import_candidate(
            &self,
            command: &ExternalAgentCommand,
            result: &CollectedResult,
        ) -> Result<()> {
            CandidateCoordinator.import_candidate(command, result)
        }

        fn import_candidate_in_repo(
            &self,
            _: &Path,
            command: &ExternalAgentCommand,
            result: &CollectedResult,
            manifest: &InputManifest,
        ) -> Result<()> {
            let legacy_parent =
                SafeRoot::open_or_create_managed(command.json_log.parent().unwrap())?;
            CandidateCoordinator.import_candidate_in_repo_pinned(
                &legacy_parent,
                command,
                result,
                manifest,
            )
        }

        fn recapture(
            &self,
            command: &ExternalAgentCommand,
            result: &CollectedResult,
        ) -> Result<ExternalAgentRun> {
            CandidateCoordinator.recapture(command, result)
        }
    }

    let (fixture, current) = candidate_fixture()?;
    let head = configure_candidate_fixture(&fixture, Arc::new(HeadCoordinator))?;
    Ok((fixture, current, head))
}

#[cfg(target_os = "linux")]
#[test]
fn submitted_canonical_predecessor_requires_exact_stage_bytes_for_recovery() -> Result<()> {
    let (fixture, current, predecessor) = predecessor_candidate_fixture()?;
    let command = &fixture.command;
    let scopes = [PathBuf::from("src")];
    let source_file = command.cwd.join("src/lib.rs");
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };

    fixture.transport.0.lock().unwrap().lost_launch = true;
    assert!(launch_may_have_started(&dispatch(&predecessor)));
    fs::write(&source_file, b"unrelated local drift\n")?;
    let before = phases(&fixture.repo);
    let error = dispatch(&current);
    assert!(format!("{error:#}").contains("checkpoint differs from the exact attempt"));
    assert!(launch_may_have_started(&error));
    assert_eq!(phases(&fixture.repo), before);
    assert!(fixture.transport.0.lock().unwrap().statuses.is_empty());

    fs::write(&source_file, b"old\n")?;
    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.collection_binding.is_some());
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.cleanups, 1);
    assert!(observed.discards.is_empty());
    assert_eq!(fs::read(&source_file)?, b"old\n");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn unsubmitted_canonical_predecessor_never_resends_staging_bytes() -> Result<()> {
    let (fixture, current, predecessor) = predecessor_candidate_fixture()?;
    fixture.transport.0.lock().unwrap().not_started_stage = true;
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &fixture.command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };

    let error = dispatch(&predecessor);
    assert!(format!("{error:#}").contains("stage local prerequisite changed"));
    let before = phases(&fixture.repo);
    let error = dispatch(&current);
    assert!(format!("{error:#}").contains("checkpoint differs from the exact attempt"));
    assert_eq!(phases(&fixture.repo), before);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert!(observed.launches.is_empty());
    assert!(observed.discards.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn confirmed_predecessor_discards_after_crash_before_launch_intent() -> Result<()> {
    let (fixture, current, predecessor) = predecessor_candidate_fixture()?;
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &fixture.command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    fixture
        .transport
        .0
        .lock()
        .unwrap()
        .fail_launch_intent_after_stage = true;
    assert!(format!("{:#}", dispatch(&predecessor)).contains("before_effect"));
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.checkpoint.unwrap().has_confirmed_unlaunched_stage());

    fs::remove_file(fixture.command.cwd.join("src/lib.rs"))?;

    fixture.transport.0.lock().unwrap().lost_discard = true;
    assert!(format!("{:#}", dispatch(&current)).contains("cleanup uncertain"));
    for _ in 0..2 {
        let error = dispatch(&current);
        assert!(!launch_may_have_started(&error));
        assert!(format!("{error:#}").contains("predecessor stage discarded"));
    }
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.stage_discarded);
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.stages.len(), 1);
    assert!(state.launches.is_empty() && state.discards.is_empty());
    assert_eq!(state.confirmed_discards.len(), 2);
    assert_eq!(state.confirmed_discards[0], state.confirmed_discards[1]);
    assert_eq!(
        state.confirmed_discards[0].stage_key,
        *state.stages[0].stage.key()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cancelled_predecessor_recovers_lost_discard_by_confirmed_stage_identity() -> Result<()> {
    assert_cancelled_predecessor_discard_recovery(None)
}

#[cfg(target_os = "linux")]
#[test]
fn cancelled_predecessor_recovers_after_crash_before_discard_intent() -> Result<()> {
    assert_cancelled_predecessor_discard_recovery(Some("stage_discard_intent"))
}

#[cfg(target_os = "linux")]
#[test]
fn cancelled_predecessor_recovers_after_crash_before_cancellation_receipt() -> Result<()> {
    assert_cancelled_predecessor_discard_recovery(Some("cancelled_receipt"))
}

#[cfg(target_os = "linux")]
fn assert_cancelled_predecessor_discard_recovery(crash_at: Option<&str>) -> Result<()> {
    let (fixture, current, predecessor) = predecessor_candidate_fixture()?;
    // The predecessor staged the worktree, while the updated route pins HEAD.
    fs::write(
        fixture.command.cwd.join("src/lib.rs"),
        b"predecessor worktree edit\n",
    )?;
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost,
                    cancellation: &ProcessCancellation,
                    admit: &dyn Fn() -> Result<()>| {
        let custody = std::cell::Cell::new(LaunchCustody::Submitted);
        let error = host
            .dispatch
            .dispatch(
                &fixture.repo,
                fixture.identity(),
                &scopes,
                &fixture.command,
                cancellation,
                admit,
                &|_| panic!("a cancelled stage must not reach launch admission"),
                &custody,
            )
            .unwrap_err();
        assert_eq!(custody.get(), LaunchCustody::NotStarted);
        error
    };

    let session = SessionId::new("predecessor-session")?;
    let workspace = WorkspaceId::new("predecessor-workspace")?;
    let cancellation = ProcessCancellation::new();
    let before_receipt = crash_at == Some("cancelled_receipt");
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.lost_discard = crash_at.is_none();
        observed.cancel_on_stage = before_receipt.then(|| cancellation.clone());
        observed.stage_identity = Some((session.clone(), workspace.clone()));
    }
    if let Some(phase) = crash_at {
        FAIL_PHASE.with(|slot| slot.replace(Some(phase.into())));
    }
    let error = dispatch(&predecessor, &cancellation, &|| {
        if !fixture.transport.0.lock().unwrap().stages.is_empty() {
            bail!("peer capacity refused after staging");
        }
        Ok(())
    });
    let expected = if before_receipt {
        "publication failure: receipt"
    } else {
        "cleanup requires identical-attempt reconciliation"
    };
    assert!(format!("{error:#}").contains(expected));
    {
        let journal = fixture.journal();
        if crash_at.is_some() {
            let last = journal.records().last().context("cancellation receipt")?;
            if before_receipt {
                assert_eq!(last.phase, "before_effect");
                assert_eq!(last.payload["receipt"], "intent");
            } else {
                assert!(format!("{error:#}").contains("publication failure: before_effect"));
                assert_eq!(last.phase, "receipt");
                assert_eq!(
                    last.payload["receipt"],
                    "prelaunch refusal: peer capacity refused after staging"
                );
            }
            assert!(journal
                .records()
                .iter()
                .all(|record| { record.payload["receipt"] != "cancelled stage cleanup intent" }));
            assert!(fixture.transport.0.lock().unwrap().discards.is_empty());
        }
        let (_, replay) = replay_journal(&journal)?;
        assert!(replay.checkpoint.unwrap().is_cancelled_before_launch());
        assert!(replay.cancelled && replay.discard_required && !replay.stage_discarded);
    }

    fs::remove_file(fixture.command.cwd.join("src/lib.rs"))?;
    for _ in 0..2 {
        let error = dispatch(&current, &ProcessCancellation::new(), &|| {
            panic!("discard must not readmit the attempt")
        });
        assert!(format!("{error:#}").contains("predecessor stage discarded"));
    }
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.checkpoint.unwrap().is_cancelled_before_launch());
    assert!(replay.stage_discarded);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    if crash_at.is_some() {
        assert!(observed.discards.is_empty());
    } else {
        assert_eq!(observed.discards, observed.stages);
    }
    let [discard] = observed.confirmed_discards.as_slice() else {
        panic!("expected one identity-only discard");
    };
    assert_eq!(discard.stage_key, *observed.stages[0].stage.key());
    assert_eq!(&discard.assignment, observed.stages[0].stage.identity());
    assert_eq!(discard.session_id, session);
    assert_eq!(discard.workspace_id, workspace);
    assert!(observed.launches.is_empty() && observed.statuses.is_empty());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn fresh_candidate_sync_rollback_preserves_collection_until_retry() -> Result<()> {
    let (fixture, host) = candidate_fixture()?;
    let candidate_dir = Repository::open(&fixture.repo)?
        .commondir()
        .join("maco/ssh-candidates");
    let candidate_root = SafeRoot::open_or_create(&candidate_dir)?;
    let dispatch = |custody: &std::cell::Cell<LaunchCustody>,
                    admission: &dyn Fn() -> Result<()>| {
        host.dispatch.dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
            admission,
            &|_| Ok(()),
            custody,
        )
    };

    // The one-shot failure is consumed by the publication rename's sync.
    crate::safe_state::fail_next_directory_sync(candidate_root.path());
    let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
    let error = dispatch(&custody, &|| Ok(())).unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("SSH candidate publication requires reconciliation"),
        "{message}"
    );
    assert!(
        message.contains("injected directory sync failure"),
        "{message}"
    );
    assert_eq!(custody.get(), LaunchCustody::Submitted);
    let before = phases(&fixture.repo);
    assert!(before.iter().any(|phase| phase == "collection_committed"));
    for phase in [
        "candidate_rejected",
        "candidate_imported",
        "candidate_held",
        "cleanup_receipt",
    ] {
        assert!(!before.iter().any(|record| record == phase), "{before:?}");
    }
    let collection_key = {
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.cleanups, 0);
        assert_eq!(observed.collections.len(), 1);
        observed.collections[0].key.as_str().to_owned()
    };
    assert!(!candidate_root.direct_child_exists(&collection_key)?);

    let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
    let error = dispatch(&custody, &|| {
        panic!("recovery must reuse the submitted launch")
    })
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("native acceptance refused"),
        "{error:#}"
    );
    assert_eq!(custody.get(), LaunchCustody::Cleaned);
    let after = phases(&fixture.repo);
    for phase in ["candidate_imported", "candidate_held", "cleanup_receipt"] {
        assert!(after.iter().any(|record| record == phase), "{after:?}");
    }
    assert!(!after.iter().any(|phase| phase == "candidate_rejected"));
    assert_eq!(
        fs::read(
            candidate_dir
                .join(collection_key)
                .join("workspace/src/lib.rs")
        )?,
        b"new\n"
    );
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.collections.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn candidate_staging_cleanup_sync_failure_preserves_submitted_custody() -> Result<()> {
    let (fixture, host) = candidate_fixture()?;
    fixture.transport.0.lock().unwrap().invalid_patch = true;
    let candidate_dir = Repository::open(&fixture.repo)?
        .commondir()
        .join("maco/ssh-candidates");
    let candidate_root = SafeRoot::open_or_create(&candidate_dir)?;
    let candidate_subdirectories = || -> Result<Vec<PathBuf>> {
        let mut directories = Vec::new();
        for entry in fs::read_dir(candidate_root.path())? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                directories.push(entry.path());
            }
        }
        Ok(directories)
    };
    let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
    let dispatch = |admission: &dyn Fn() -> Result<()>| {
        host.dispatch.dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
            admission,
            &|_| Ok(()),
            &custody,
        )
    };

    // Opening and pinning the candidate root flushes it before the import lock
    // is acquired. The malformed patch then reaches cleanup before publication.
    let sync_path = candidate_root.path().to_path_buf();
    crate::safe_state::set_kernel_lock_after_flock_hook(move |lock_path| {
        if lock_path.parent() != Some(sync_path.as_path()) {
            return false;
        }
        crate::safe_state::fail_next_directory_sync(&sync_path);
        true
    });
    let error = dispatch(&|| Ok(())).unwrap_err();
    assert!(!error_is_candidate_content_rejection(&error), "{error:#}");
    let message = format!("{error:#}");
    assert!(
        message.contains("SSH candidate publication requires reconciliation"),
        "{message}"
    );
    assert!(
        message.contains("injected directory sync failure"),
        "{message}"
    );
    assert_eq!(custody.get(), LaunchCustody::Submitted);
    let collection_key = {
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.cleanups, 0);
        assert_eq!(observed.collections.len(), 1);
        observed.collections[0].key.as_str().to_owned()
    };
    let before = phases(&fixture.repo);
    assert!(before.iter().any(|phase| phase == "collection_committed"));
    assert!(before.iter().any(|phase| phase == "before_import"));
    for phase in [
        "candidate_rejected",
        "candidate_imported",
        "candidate_held",
        "before_cleanup",
        "cleanup_uncertain",
        "cleanup_receipt",
    ] {
        assert!(!before.iter().any(|record| record == phase), "{before:?}");
    }
    // The failed parent sync rolls the quarantine rename back to the staging name.
    let staging_prefix = format!(".import-stage-{collection_key}-");
    let directories = candidate_subdirectories()?;
    let staging = directories.iter().find(|directory| {
        directory
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(&staging_prefix))
    });
    let staging = staging.unwrap_or_else(|| {
        panic!("expected restored staging with prefix {staging_prefix}, found {directories:?}")
    });
    assert!(fs::metadata(staging.join(".git/HEAD"))?.is_file());

    // With the fault consumed, the same frozen patch proves a content rejection.
    let error = dispatch(&|| panic!("recovery must reuse the submitted launch")).unwrap_err();
    assert!(error_is_candidate_content_rejection(&error), "{error:#}");
    assert_eq!(custody.get(), LaunchCustody::Cleaned);
    let directories = candidate_subdirectories()?;
    assert!(
        directories.is_empty(),
        "candidate directories remain: {directories:?}"
    );
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.collections.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn current_candidate_resume_refuses_new_environment_requirements() -> Result<()> {
    use crate::external_agent::{EnvironmentExecutable, EnvironmentRequirement};

    let (fixture, host) = candidate_fixture()?;
    let scopes = [PathBuf::from("src")];
    let cancellation = ProcessCancellation::new();
    let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
    let dispatch = |command: &ExternalAgentCommand, admission: &dyn Fn() -> Result<()>| {
        host.dispatch.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            command,
            &cancellation,
            admission,
            &|_| Ok(()),
            &custody,
        )
    };
    FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
    let error = dispatch(&fixture.command, &|| Ok(())).unwrap_err();
    assert!(
        format!("{error:#}").contains("publication failure: before_import"),
        "{error:#}"
    );
    assert_eq!(custody.get(), LaunchCustody::Submitted);
    let before = phases(&fixture.repo);

    let requirement = EnvironmentRequirement::executable(EnvironmentExecutable::Git, None);
    let command = fixture
        .command
        .clone()
        .with_environment_requirement(requirement);
    let error = dispatch(&command, &|| bail!("resume requested new launch admission")).unwrap_err();
    assert!(
        format!("{error:#}").contains("execution capability requires a remote binding"),
        "{error:#}"
    );
    assert_eq!(custody.get(), LaunchCustody::Submitted);
    assert_eq!(phases(&fixture.repo), before);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.collections.len(), 1);
    assert!(observed.statuses.is_empty());
    assert!(observed.discards.is_empty());
    assert_eq!(observed.cleanups, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn transient_current_staging_failure_preserves_candidate_route() -> Result<()> {
    struct FailingStagingCoordinator;

    impl SupervisedSshCoordinator for FailingStagingCoordinator {
        fn prepare(&self, _: &ExternalAgentCommand) -> Result<SupervisedSshInputs> {
            bail!("injected transient staging failure")
        }

        fn prepare_legacy_head_recovery_for_scopes(
            &self,
            _: &ExternalAgentCommand,
            _: &[PathBuf],
        ) -> Result<Option<SupervisedSshInputs>> {
            panic!("transient staging failure entered legacy recovery")
        }

        fn import_candidate(&self, _: &ExternalAgentCommand, _: &CollectedResult) -> Result<()> {
            panic!("candidate import followed a staging failure")
        }

        fn recapture(
            &self,
            _: &ExternalAgentCommand,
            _: &CollectedResult,
        ) -> Result<ExternalAgentRun> {
            panic!("native recapture followed a staging failure")
        }
    }

    for (stop_at, bound) in [("before_import", true), ("collection_committed", false)] {
        let (fixture, current) = candidate_fixture()?;
        let mut command = fixture.command.clone();
        let log_parent = fixture._temp.path().join("dispatch-log");
        command.json_log = log_parent.join("log");
        let dispatch = |host: &SupervisedSshHost| {
            host.dispatch(
                &fixture.repo,
                fixture.identity(),
                &[PathBuf::from("src")],
                &command,
                &ProcessCancellation::new(),
            )
            .unwrap_err()
        };
        FAIL_PHASE.with(|slot| slot.replace(Some(stop_at.into())));
        let error = dispatch(&current);
        assert!(
            format!("{error:#}").contains(&format!("publication failure: {stop_at}")),
            "{error:#}"
        );
        let (_, replay) = replay_journal(&fixture.journal())?;
        assert_eq!(replay.collection_binding.is_some(), bound);
        let before = phases(&fixture.repo);

        let failing = configure_candidate_fixture(&fixture, Arc::new(FailingStagingCoordinator))?;
        let error = dispatch(&failing);
        assert!(
            format!("{error:#}").contains("injected transient staging failure"),
            "{stop_at}: {error:#}"
        );
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted)
        );
        assert_eq!(phases(&fixture.repo), before);
        assert!(!log_parent.exists());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_candidate_recovers_only_an_authenticated_legacy_intent() -> Result<()> {
    let (fixture, command, current, head) = legacy_read_only_fixture()?;
    let scopes = [PathBuf::from("src")];
    let cancellation = ProcessCancellation::new();
    let transport = &fixture.transport;
    let error = current
        .dispatch
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &cancellation,
            &|| bail!("fresh read-only refusal reached the capacity probe"),
            &|_| panic!("fresh read-only refusal reached final admission"),
            &std::cell::Cell::new(LaunchCustody::NotStarted),
        )
        .unwrap_err();
    assert!(format!("{error:#}").contains("requires a Codex candidate command"));
    assert!(fixture.journal().records().is_empty());
    assert!(transport.0.lock().unwrap().stages.is_empty());

    let dispatch = |host: &SupervisedSshHost, command: &ExternalAgentCommand| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            command,
            &cancellation,
        )
        .unwrap_err()
    };
    FAIL_PHASE.with(|slot| slot.replace(Some("candidate_imported".into())));
    let error = dispatch(&head, &command);
    assert!(
        format!("{error:#}")
            .contains("injected SSH checkpoint publication failure: candidate_imported"),
        "{error:#}"
    );
    rewrite_as_legacy_collection(&fixture)?;
    assert_eq!(transport.0.lock().unwrap().cleanups, 0);
    let legacy = command.json_log.parent().unwrap().join("ssh-candidates");
    let candidate = fs::read_dir(&legacy)?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .context("expected a legacy candidate before the import record")?;
    let candidate_file = candidate.join("workspace/src/lib.rs");
    assert_eq!(fs::read(&candidate_file)?, b"new\n");

    let writable = command
        .clone()
        .with_workspace_access(WorkspaceAccess::ReadWrite);
    let error = dispatch(&current, &writable);
    assert!(format!("{error:#}").contains("command, trust selection, or scopes changed"));
    fs::write(&candidate_file, b"tampered\n")?;
    let error = dispatch(&current, &command);
    assert!(format!("{error:#}").contains("persisted candidate revalidation refused"));
    assert_eq!(transport.0.lock().unwrap().cleanups, 0);

    fs::write(&candidate_file, b"new\n")?;
    for path in [&candidate, &legacy] {
        crate::safe_state::fail_next_directory_sync(path);
        let error = dispatch(&current, &command);
        assert!(format!("{error:#}").contains("injected directory sync failure"));
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted)
        );
        assert_eq!(transport.0.lock().unwrap().cleanups, 0);
        assert!(!phases(&fixture.repo).contains(&"before_cleanup".into()));
    }
    let error = dispatch(&current, &command);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    let phases = phases(&fixture.repo);
    for phase in ["candidate_imported", "candidate_held", "cleanup_receipt"] {
        assert!(phases.iter().any(|record| record == phase), "{phases:?}");
    }
    assert!(!phases.iter().any(|record| record == "candidate_rejected"));
    let observed = transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.cleanups, 1);
    assert_eq!(fs::read(command.cwd.join("src/lib.rs"))?, b"old\n");
    assert!(!fixture.repo.join(".git/maco/ssh-candidates").exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn preexisting_candidate_hierarchy_is_flushed_on_publication_and_recovery() -> Result<()> {
    let (fixture, command, current, head) = legacy_read_only_fixture()?;
    let repository = Repository::open(&fixture.repo)?;
    let common = repository.commondir();
    let mars = common.join("maco");
    let root = SafeRoot::open_or_create(mars.join("ssh-candidates"))?;
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
    let error = dispatch(&head);
    assert!(format!("{error:#}").contains("publication failure: before_import"));
    rewrite_as_legacy_collection(&fixture)?;

    // A publication can be visible while its parent still needs a durability fence.
    // The coordinator must retain the collection and retry the existing candidate.
    for path in [mars.as_path(), root.path(), mars.as_path(), common] {
        crate::safe_state::fail_next_directory_sync(path);
        let error = dispatch(&current);
        assert!(
            format!("{error:#}").contains("injected directory sync failure"),
            "{path:?}: {error:#}"
        );
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted)
        );
        let phases = phases(&fixture.repo);
        assert!(!phases.iter().any(|phase| phase == "candidate_imported"));
        assert!(!phases.iter().any(|phase| phase == "before_cleanup"));
    }

    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_read_only_collection_commit_recovers_before_import_to_cleaned() -> Result<()> {
    let (fixture, command, current, head) = legacy_read_only_fixture()?;
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    // HEAD seeds the submitted intent and stops before the collection commit
    // becomes durable, so production legacy recovery must commit it.
    FAIL_PHASE.with(|slot| slot.replace(Some("collection_committed".into())));
    let error = dispatch(&head);
    assert!(
        format!("{error:#}").contains("publication failure: collection_committed"),
        "{error:#}"
    );
    assert!(!phases(&fixture.repo).contains(&"collection_committed".into()));

    FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
    let error = dispatch(&current);
    assert!(
        format!("{error:#}").contains("publication failure: before_import"),
        "{error:#}"
    );
    let journal = fixture.journal();
    let commit = journal
        .records()
        .iter()
        .find(|record| record.phase == "collection_committed")
        .context("legacy recovery must commit the collection")?;
    assert!(commit.payload["collection_binding"].is_null());
    assert!(commit.payload["staged_manifest_digest"].is_null());
    assert!(replay_journal(&journal)?.1.collection_binding.is_none());
    drop(journal);
    let before = phases(&fixture.repo);
    for phase in [
        "candidate_imported",
        "candidate_held",
        "before_cleanup",
        "cleanup_receipt",
    ] {
        assert!(!before.iter().any(|record| record == phase), "{before:?}");
    }
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);

    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    assert!(
        format!("{error:#}").contains("native acceptance refused"),
        "{error:#}"
    );
    let phases = phases(&fixture.repo);
    for phase in ["candidate_imported", "candidate_held", "cleanup_receipt"] {
        assert!(phases.iter().any(|record| record == phase), "{phases:?}");
    }
    assert!(!phases.iter().any(|record| record == "candidate_rejected"));
    assert!(replay_journal(&fixture.journal())?.1.cleaned);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn writable_keyless_collection_after_import_uses_log_adjacent_candidate() -> Result<()> {
    // The read-only command from the fixture is unused: HEAD and current hosts
    // dispatch the plain writable `fixture.command`.
    let (fixture, _, current, head) = legacy_read_only_fixture()?;
    let log_parent = SafeRoot::open_or_create(fixture._temp.path().join("adjacent-log"))?;
    let mut command = fixture.command.clone();
    command.json_log = log_parent.direct_child("log")?;
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    let error = dispatch(&head);
    assert!(
        format!("{error:#}")
            .contains("remote candidate bytes cannot create native runtime evidence"),
        "{error:#}"
    );
    let canonical = fixture.repo.join(".git/maco").join(CANDIDATE_DIRECTORY);
    // HEAD imports beside `command.json_log`, not in the canonical store.
    let adjacent = log_parent.direct_child(CANDIDATE_DIRECTORY)?;
    rewrite_as_legacy_collection(&fixture)?;
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.imported && replay.collection_binding.is_none());
    let before = phases(&fixture.repo);
    assert_eq!(
        before
            .iter()
            .filter(|phase| *phase == "candidate_imported")
            .count(),
        1
    );
    assert!(!before.iter().any(|phase| phase == "cleanup_receipt"));
    let candidate_file = {
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.cleanups, 0);
        adjacent
            .join(observed.collections[0].key.as_str())
            .join("workspace/src/lib.rs")
    };
    assert_eq!(fs::read(&candidate_file)?, b"new\n");
    assert!(!canonical.exists());

    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    assert!(
        format!("{error:#}")
            .contains("remote candidate bytes cannot create native runtime evidence"),
        "{error:#}"
    );
    let phases = phases(&fixture.repo);
    for phase in ["candidate_held", "cleanup_receipt"] {
        assert!(phases.iter().any(|record| record == phase), "{phases:?}");
    }
    assert_eq!(
        phases
            .iter()
            .filter(|phase| *phase == "candidate_imported")
            .count(),
        1,
        "{phases:?}"
    );
    assert!(!phases.iter().any(|record| record == "candidate_rejected"));
    assert!(replay_journal(&fixture.journal())?.1.cleaned);
    assert_eq!(fs::read(&candidate_file)?, b"new\n");
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn canonical_prepare_mismatch_never_enters_legacy_recovery_or_cancels() -> Result<()> {
    use crate::supervise::remote_cli::CandidateCoordinator;

    struct NoLegacyCoordinator;

    impl SupervisedSshCoordinator for NoLegacyCoordinator {
        fn prepare(&self, command: &ExternalAgentCommand) -> Result<SupervisedSshInputs> {
            CandidateCoordinator.prepare(command)
        }

        fn prepare_for_scopes(
            &self,
            command: &ExternalAgentCommand,
            scopes: &[PathBuf],
        ) -> Result<SupervisedSshInputs> {
            // The staged `input/prompt` differs only while the canonical
            // prepare reads it; the real bytes are restored before returning
            // (also on Err), i.e. before any legacy re-read could happen.
            let original = fs::read(&command.prompt)?;
            fs::write(&command.prompt, b"a different transient prompt")?;
            let prepared = CandidateCoordinator.prepare_for_scopes(command, scopes);
            fs::write(&command.prompt, original)?;
            prepared
        }

        fn prepare_legacy_head_recovery_for_scopes(
            &self,
            _: &ExternalAgentCommand,
            _: &[PathBuf],
        ) -> Result<Option<SupervisedSshInputs>> {
            panic!("canonical checkpoint mismatch entered legacy recovery")
        }

        fn import_candidate(&self, _: &ExternalAgentCommand, _: &CollectedResult) -> Result<()> {
            panic!("candidate import followed a canonical mismatch")
        }

        fn recapture(
            &self,
            _: &ExternalAgentCommand,
            _: &CollectedResult,
        ) -> Result<ExternalAgentRun> {
            panic!("native recapture followed a canonical mismatch")
        }
    }

    let (fixture, current) = candidate_fixture()?;
    let scopes = [PathBuf::from("src")];
    let command = fixture.command.clone();
    // Leave an unlaunched (staged) checkpoint behind.
    let error = current
        .dispatch
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
            &|| {
                FAIL_PHASE.with(|slot| slot.replace(Some("before_effect".into())));
                Ok(())
            },
            &|_| panic!("fault before launch intent must precede final admission"),
            &std::cell::Cell::new(LaunchCustody::NotStarted),
        )
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("publication failure: before_effect"),
        "{error:#}"
    );
    let before = phases(&fixture.repo);
    assert!(fixture.transport.0.lock().unwrap().launches.is_empty());

    // The guarded coordinator transiently alters the staged prompt only
    // inside its canonical prepare, changing the freshly prepared attempt.
    let guarded = configure_candidate_fixture(&fixture, Arc::new(NoLegacyCoordinator))?;
    let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
    let error = guarded
        .dispatch
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
            &|| panic!("mismatched canonical recovery requested launch admission"),
            &|_| panic!("unexpected final launch admission"),
            &custody,
        )
        .unwrap_err();
    assert!(
        format!("{error:#}").contains(
            "invalid supervised SSH checkpoint: checkpoint differs from the exact attempt and staged request"
        ),
        "{error:#}"
    );
    assert_ne!(custody.get(), LaunchCustody::Cleaned, "{error:#}");
    let after = phases(&fixture.repo);
    assert_eq!(after, before, "{error:#}");
    assert!(!after.iter().any(|phase| phase.contains("cancel")));
    {
        let observed = fixture.transport.0.lock().unwrap();
        assert!(observed.launches.is_empty());
        assert!(observed.controls.is_empty());
    }

    // The wrapper restored the original bytes; the checkpoint stays resumable and uncancelled.
    assert_eq!(fs::read(&command.prompt)?, b"edit the source");
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(!replay.cancelled);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_legacy_prelaunch_intent_discards_without_admission_or_launch() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for refused_stage in [true, false] {
        let (fixture, command, current, head) = legacy_read_only_fixture()?;
        let scopes = [PathBuf::from("src")];
        fixture.transport.0.lock().unwrap().not_started_stage = refused_stage;
        let error = head
            .dispatch
            .dispatch(
                &fixture.repo,
                fixture.identity(),
                &scopes,
                &command,
                &ProcessCancellation::new(),
                &|| {
                    if !refused_stage && !fixture.transport.0.lock().unwrap().stages.is_empty() {
                        FAIL_PHASE.with(|slot| slot.replace(Some("before_effect".into())));
                    }
                    Ok(())
                },
                &|_| panic!("unlaunched predecessor must not reach final admission"),
                &std::cell::Cell::new(LaunchCustody::NotStarted),
            )
            .unwrap_err();
        let expected = if refused_stage {
            "stage local prerequisite changed"
        } else {
            "publication failure: before_effect"
        };
        assert!(format!("{error:#}").contains(expected), "{error:#}");
        let journal = fixture.journal();
        let record = journal
            .records()
            .last()
            .context("expected prelaunch checkpoint")?;
        let progress: Progress = serde_json::from_value(record.payload.clone())?;
        let checkpoint = serde_json::to_value(progress.checkpoint)?;
        if refused_stage {
            assert_eq!(record.phase, "not_started");
            assert_eq!(checkpoint["state"], "Prepared");
        } else {
            assert_eq!(record.phase, "receipt");
            assert!(checkpoint["state"].get("Staged").is_some());
        }
        drop(journal);

        let mars = fixture.repo.join(".git/maco");
        fs::create_dir_all(&mars)?;
        fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;
        for _ in 0..2 {
            let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
            let error = current
                .dispatch
                .dispatch(
                    &fixture.repo,
                    fixture.identity(),
                    &scopes,
                    &command,
                    &ProcessCancellation::new(),
                    &|| panic!("prelaunch legacy recovery requested launch admission"),
                    &|_| panic!("unexpected final launch admission"),
                    &custody,
                )
                .unwrap_err();
            assert!(
                format!("{error:#}")
                    .contains("legacy staging intent may only recover an already-submitted launch"),
                "{error:#}"
            );
            assert_eq!(custody.get(), LaunchCustody::NotStarted);
        }
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.stages.len(), 1);
        assert_eq!(observed.discards, observed.stages);
        assert!(observed.launches.is_empty());
        assert!(observed.statuses.is_empty());
        assert_eq!(fs::metadata(&mars)?.permissions().mode() & 0o777, 0o755);
        assert!(!mars.join(CANDIDATE_DIRECTORY).exists());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_head_lifecycle_defers_private_candidate_storage_check() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let (fixture, command, current, head) = legacy_read_only_fixture()?;
    let scopes = [PathBuf::from("src")];
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.lost_launch = true;
        observed.invalid_patch = true;
    }
    let error = head
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();
    assert!(launch_may_have_started(&error), "{error:#}");

    let mars = fixture.repo.join(".git/maco");
    fs::create_dir_all(&mars)?;
    fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;
    let resume = |cancellation: &ProcessCancellation| {
        current.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            cancellation,
        )
    };
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
    let error = resume(&cancellation).unwrap_err();
    assert!(launch_may_have_started(&error), "{error:#}");
    assert!(format!("{error:#}").contains("publication failure: before_import"));
    {
        let journal = fixture.journal();
        let (_, replay) = replay_journal(&journal)?;
        assert!(
            replay.cancelled && replay.collection_binding.is_none(),
            "{error:#}"
        );
        assert!(!replay.imported && !replay.rejected && !replay.cleaned);
    }
    {
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.controls.len(), 1);
        assert_eq!(observed.controls[0].signal, ControlSignal::Term);
        assert_eq!(observed.collections.len(), 1);
        assert_eq!(observed.cleanups, 0);
    }
    assert!(!phases(&fixture.repo).contains(&"before_import".into()));
    assert!(!mars.join(CANDIDATE_DIRECTORY).exists());

    FAIL_PHASE.with(|slot| slot.replace(Some("before_cleanup".into())));
    let error = resume(&ProcessCancellation::new()).unwrap_err();
    assert!(format!("{error:#}").contains("publication failure: before_cleanup"));
    assert!(phases(&fixture.repo).contains(&"candidate_rejected".into()));
    assert!(!mars.join(CANDIDATE_DIRECTORY).exists());

    let error = resume(&ProcessCancellation::new()).unwrap_err();
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    assert!(format!("{error:#}").contains("SSH candidate rejected after durable collection"));
    let error = resume(&ProcessCancellation::new()).unwrap_err();
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    assert!(format!("{error:#}").contains("native acceptance refused"));
    assert_eq!(fs::metadata(&mars)?.permissions().mode() & 0o777, 0o755);
    let phases = phases(&fixture.repo);
    assert!(phases.contains(&"cleanup_receipt".into()));
    assert!(!phases.contains(&"candidate_imported".into()));
    assert!(!phases.contains(&"candidate_recaptured".into()));
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.collections.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn read_only_legacy_uncertain_stage_discards_without_admission_or_launch() -> Result<()> {
    let (fixture, command, current, head) = legacy_read_only_fixture()?;
    let scopes = [PathBuf::from("src")];
    fixture.transport.0.lock().unwrap().lost_stage = true;
    let error = head
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("SSH effect is uncertain"),
        "{error:#}"
    );
    let journal = fixture.journal();
    let record = journal
        .records()
        .last()
        .context("expected uncertain stage")?;
    assert_eq!(record.payload["checkpoint"]["state"], "StageUncertain");
    drop(journal);
    assert!(fixture
        .transport
        .0
        .lock()
        .unwrap()
        .unacknowledged_stage
        .is_some());

    for _ in 0..2 {
        let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
        let error = current
            .dispatch
            .dispatch(
                &fixture.repo,
                fixture.identity(),
                &scopes,
                &command,
                &ProcessCancellation::new(),
                &|| panic!("prelaunch legacy recovery requested launch admission"),
                &|_| panic!("unexpected final launch admission"),
                &custody,
            )
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("legacy staging intent may only recover an already-submitted launch"),
            "{message}"
        );
        assert!(
            !message.contains("cleanup requires identical-attempt reconciliation"),
            "{message}"
        );
        assert_eq!(custody.get(), LaunchCustody::NotStarted);
    }
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.discards, observed.stages);
    assert!(observed.unacknowledged_stage.is_none());
    assert!(observed.launches.is_empty());
    assert!(observed.statuses.is_empty());
    Ok(())
}

#[test]
fn candidate_refusal_cleans_terminal_workspace_without_native_recapture_claim() {
    for reject_import in [false, true] {
        let fixture = Fixture::new();
        {
            let mut state = fixture.coordinator.state.lock().unwrap();
            state.candidate_only = true;
            state.reject_import = reject_import;
            state.fail_recapture = !reject_import;
        }
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(launch_may_have_started(&error));
        assert!(terminal_cleanup_confirmed(&error));
        assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
        let phases = phases(&fixture.repo);
        assert!(phases.contains(&"collection_committed".into()));
        assert!(phases.contains(&"candidate_held".into()));
        assert!(phases.contains(&"cleanup_receipt".into()));
        assert!(!phases.contains(&"candidate_recaptured".into()));
        assert_eq!(phases.contains(&"candidate_rejected".into()), reject_import);
    }
}

#[test]
fn candidate_lost_cleanup_keeps_exact_attempt_for_reconciliation() {
    let fixture = Fixture::new();
    {
        let mut state = fixture.coordinator.state.lock().unwrap();
        state.candidate_only = true;
        state.fail_recapture = true;
    }
    fixture.transport.0.lock().unwrap().lost_cleanup = true;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(launch_may_have_started(&error));
    assert!(phases(&fixture.repo).contains(&"cleanup_uncertain".into()));
    let run = fixture.dispatch(&ProcessCancellation::new()).unwrap();
    assert!(!run.publishable);
    let transport = fixture.transport.0.lock().unwrap();
    assert_eq!(transport.launches.len(), 1);
    assert_eq!(transport.cleanups, 2);
    assert_eq!(transport.cleanup_keys[0], transport.cleanup_keys[1]);
}

#[test]
fn placement_expiry_blocks_new_launch_but_preserves_submitted_custody() {
    let mut fixture = Fixture::new();
    fixture.command.runtime_adapter = Some(crate::runtime_adapter::RuntimeAdapterConfig::defaults(
        RuntimeId::Codex,
    ));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let role = RoleCategory::NonDelegatingTerminalWorker;
    let admission = serde_json::from_value(json!({
        "host_key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea",
        "key_generation":1,"advertised_at":now,"expires_at":now+30,
        "effective_capacity":1,"runtimes":["codex"],"role_categories":[role],
        "qualifications":[{"runtime":"codex","role_category":role,
            "qualified_at":now,"expires_at":now+3600}],
    })).unwrap();
    fixture.host = fixture
        .host
        .clone()
        .with_peer_admission(admission)
        .with_peer_capacity_probe(|_, role| Ok(healthy_peer_capacity(role)))
        .bind_peer_assignment(PeerAssignmentRequest {
            peer_id: target().host_id.as_str().into(),
            runtime: "codex".into(),
            role_category: role,
            assignment_id: fixture.identity().assignment_id,
            worker_id: None,
        })
        .unwrap();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    let request = fixture.host.peer_assignment.take().unwrap();
    let qualification = &mut fixture.host.peer_admission.as_mut().unwrap().qualifications[0];
    qualification.qualified_at = now - 60;
    qualification.expires_at = now - 1;
    fixture.host = fixture
        .host
        .clone()
        .with_peer_capacity_probe(|_, _| panic!("expired placement must not probe"))
        .bind_peer_assignment(request)
        .unwrap();

    let mut next = fixture.identity();
    next.attempt = NonZeroU32::new(4).unwrap();
    let error = fixture
        .host
        .dispatch(
            &fixture.repo,
            next,
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("QualificationExpired"),
        "{error:#}"
    );
    assert!(!launch_may_have_started(&error));
    {
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.stages.len(), 1);
        assert_eq!(observed.launches.len(), 1);
        assert!(observed.statuses.is_empty());
    }

    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.statuses.len(), 1);
}

fn healthy_peer_capacity(role: RoleCategory) -> crate::peer_capacity::CapacityReport {
    use crate::peer_capacity::*;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut report = CapacityReport::from_snapshot(
        PeerCapacitySnapshot {
            free_cpu_cores: Some(1),
            free_memory_bytes: Some(4096),
            free_disk_bytes: Some(4096),
            qualified_runtimes: Some(vec![crate::runtime_adapter::RuntimeId::Codex]),
            qualified_role_categories: Some(vec![role]),
            sampled_at_unix_secs: Some(now),
            activity_state: HostActivityState::Idle,
            protected_activity: ActivityProbeStatus::Clear,
            other_work: ActivityProbeStatus::Clear,
        },
        PeerCapacityQueryInput {
            now_unix_secs: now,
            ttl_secs: 30,
        },
    );
    report.source = CapacitySource::PairedSsh;
    report.host_name = Some("test-host".into());
    report.qualifications = vec![RuntimeRoleEvidence {
        runtime: crate::runtime_adapter::RuntimeId::Codex,
        role_category: role,
        evidence_id: 1,
        proven: true,
        qualified_at_unix_secs: now,
        expires_at_unix_secs: now + 30,
    }];
    report
}

#[cfg(target_os = "linux")]
#[test]
fn ssh_dispatch_recovers_authenticated_custody_with_exhausted_shared_quota() -> Result<()> {
    use crate::{
        peer_quota::PeerQuotaError,
        supervise::account_quota::tests::{fixture as quota_fixture, prepare_ssh_budget},
    };

    for placed in [false, true] {
        for worker_id in [None, Some("worker")] {
            let (_quota_directory, store, mut route) = quota_fixture(10);
            route.runtime = "codex".into();
            let _routes = account_quota::bind_shared_account_routes(vec![route])?;
            let fixture = Fixture::new();
            let identity = SshDispatchIdentity {
                run_id: "fixture".into(),
                assignment_id: "assignment".into(),
                worker_id: worker_id.map(str::to_owned),
                attempt: NonZeroU32::MIN,
            };
            let journal_id = identity.journal_id()?;
            let mut host = fixture.host.clone();
            if placed {
                let now = crate::budget_ledger::unix_now()?;
                let role = AgentRole::Worker.authority_category();
                let admission = serde_json::from_value(json!({
                    "host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea",
                    "key_generation": 1, "advertised_at": now, "expires_at": now + 30,
                    "effective_capacity": 1, "runtimes": ["codex"], "role_categories": [role],
                    "qualifications": [{"runtime": "codex", "role_category": role,
                        "qualified_at": now, "expires_at": now + 3600}],
                }))?;
                host = host
                    .with_peer_admission(admission)
                    .with_peer_capacity_probe(|_, role| Ok(healthy_peer_capacity(role)))
                    .bind_peer_assignment(PeerAssignmentRequest {
                        peer_id: target().host_id.as_str().into(),
                        runtime: "codex".into(),
                        role_category: role,
                        assignment_id: identity.assignment_id.clone(),
                        worker_id: identity.worker_id.clone(),
                    })?;
            }
            let mut metadata = AssignmentMetadata::new();
            metadata.executors.insert(
                (identity.assignment_id.clone(), identity.worker_id.clone()),
                host.selection().clone(),
            );
            metadata.ssh_hosts.push(host.clone());
            let dispatch =
                |fixture: &Fixture,
                 metadata: &AssignmentMetadata,
                 before_launch: &dyn Fn(QuotaAttempt) -> Result<()>| {
                    assignment_executor::dispatch_assignment_external(
                        metadata,
                        &fixture.repo,
                        &crate::orchestrator::RunId::new(&identity.run_id)?,
                        &identity.assignment_id,
                        worker_id,
                        1,
                        &[PathBuf::from("src")],
                        &fixture.command,
                        &ProcessCancellation::new(),
                        None,
                        &|_, _, _| panic!("SSH dispatch fell back to the local runner"),
                        before_launch,
                    )
                };
            let placed_runtime = metadata.placed_ssh_runtime(&identity.assignment_id, worker_id);
            assert_eq!(placed_runtime, placed.then_some("codex"));
            fixture.transport.0.lock().unwrap().lost_launch = true;
            let original = RunBudgetLedger::new(RunBudgetLimits::default())?;
            let mut first = prepare_ssh_budget(&original, &fixture.command, &metadata, worker_id);
            let lost = dispatch(&fixture, &metadata, &|attempt| {
                first.claim_before_ssh_launch(attempt, placed_runtime)
            })
            .unwrap_err();
            assert!(launch_may_have_started(&lost), "{lost:#}");
            assert_eq!(
                inspect_journal_launch_custody(&fixture.repo, &journal_id)?,
                LaunchCustody::Submitted
            );
            let auth = repository_authenticator_key_only(&fixture.repo)?;
            let journal = RemoteJournal::inspect_published_instance(auth, &journal_id)?;
            let (intent, _) = replay_journal(&journal)?;
            drop(journal);
            let digest = intent
                .quota_attempt
                .context("authenticated SSH quota digest")?;
            assert_eq!(
                digest,
                identity.quota_attempt(&intent.checkpoint.binding.nonce)?
            );
            let claim = store
                .claimed_attempt(1, 11, digest)?
                .context("original SSH claim")?;
            first.settle_invoked_without_usage()?;

            let restarted = RunBudgetLedger::new(RunBudgetLimits::default())?;
            if placed {
                metadata.ssh_hosts[0] = host.clone().with_peer_capacity_probe(|_, _| {
                    panic!("submitted recovery must not query fresh capacity")
                });
            }
            let mut recovery =
                prepare_ssh_budget(&restarted, &fixture.command, &metadata, worker_id);
            let run = dispatch(&fixture, &metadata, &|_| {
                panic!("submitted recovery must not readmit the original claim")
            })?;
            assert!(!run.publishable);
            recovery.settle_invoked_without_usage()?;
            assert_eq!(
                inspect_journal_launch_custody(&fixture.repo, &journal_id)?,
                LaunchCustody::Cleaned
            );
            {
                let observed = fixture.transport.0.lock().unwrap();
                assert_eq!(observed.stages.len(), 1);
                assert_eq!(observed.launches.len(), 1);
                assert_eq!(observed.statuses.len(), 1);
                assert_eq!(observed.collections.len(), 1);
                assert_eq!(observed.cleanups, 1);
            }

            metadata.ssh_hosts[0] = host;
            let second_repo = Fixture::new();
            let mut fresh =
                prepare_ssh_budget(&restarted, &second_repo.command, &metadata, worker_id);
            let denial = dispatch(&second_repo, &metadata, &|attempt| {
                assert_ne!(
                    attempt, digest,
                    "repository-local IDs cannot alias a prior claim"
                );
                let result = fresh.claim_before_ssh_launch(attempt, placed.then_some("codex"));
                assert_eq!(
                    result
                        .as_ref()
                        .unwrap_err()
                        .downcast_ref::<PeerQuotaError>(),
                    Some(&PeerQuotaError::QuotaExhausted)
                );
                result
            })
            .unwrap_err();
            assert!(format!("{denial:#}").contains("account quota exhausted"));
            assert!(!launch_may_have_started(&denial));
            fresh.settle_not_started()?;
            assert_eq!(store.claimed_attempt(1, 11, digest)?, Some(claim));
            let observed = fixture.transport.0.lock().unwrap();
            assert_eq!(observed.stages.len(), 2);
            assert_eq!(observed.launches.len(), 1);
            assert_eq!(observed.discards.as_slice(), &observed.stages[1..]);
        }
    }
    Ok(())
}

fn phases(repo: &Path) -> Vec<String> {
    let root = repo
        .join(".git/maco/state")
        .join(RemoteJournalSpec::ROOT_NAME);
    let entries = fs::read_dir(root).unwrap();
    let mut records = Vec::new();
    for instance in entries {
        let instance = instance.unwrap().path();
        if !instance.is_dir() {
            continue;
        }
        for entry in fs::read_dir(instance).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().unwrap().to_string_lossy().starts_with('.') {
                continue;
            }
            let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            if let (Some(sequence), Some(phase)) =
                (value["sequence"].as_u64(), value["phase"].as_str())
            {
                records.push((sequence, phase.to_string()));
            }
        }
    }
    records.sort();
    records.into_iter().map(|(_, phase)| phase).collect()
}

struct Fixture {
    _temp: TempDir,
    repo: PathBuf,
    command: ExternalAgentCommand,
    transport: FakeTransport,
    coordinator: Arc<Coordinator>,
    host: SupervisedSshHost,
}

impl Fixture {
    fn new() -> Self {
        Self::in_temp(tempfile::tempdir().unwrap())
    }

    fn in_temp(temp: TempDir) -> Self {
        let repo = temp.path().join("repo");
        Repository::init(&repo).unwrap();
        let cwd = temp.path().join("candidate");
        fs::create_dir_all(cwd.join("src")).unwrap();
        fs::write(cwd.join("src/lib.rs"), b"old\n").unwrap();
        let command = ExternalAgentCommand::codex(
            "codex",
            &cwd,
            cwd.join("prompt"),
            cwd.join("log"),
            cwd.join("result"),
            Duration::from_secs(60),
        );
        let transport = FakeTransport::default();
        let coordinator = Arc::new(Coordinator {
            repo: repo.clone(),
            state: Mutex::new(CaptureState::default()),
        });
        let host = SupervisedSshHost::configure(
            ExecutorSelection::ssh(target()),
            Some(trust(&temp)),
            |_| Ok(transport.clone()),
            coordinator.clone(),
        )
        .unwrap();
        Self {
            _temp: temp,
            repo,
            command,
            transport,
            coordinator,
            host,
        }
    }

    fn identity(&self) -> SshDispatchIdentity {
        SshDispatchIdentity {
            run_id: "run-7".into(),
            assignment_id: "assignment-4".into(),
            worker_id: None,
            attempt: NonZeroU32::new(3).unwrap(),
        }
    }

    #[cfg(unix)]
    fn bind_other_assignment(&mut self) {
        self.host.peer_assignment = Some(PeerAssignmentRequest {
            peer_id: target().host_id.as_str().into(),
            runtime: "codex".into(),
            role_category: RoleCategory::NonDelegatingTerminalWorker,
            assignment_id: "other-assignment".into(),
            worker_id: None,
        });
    }

    fn dispatch(&self, cancellation: &ProcessCancellation) -> Result<ExternalAgentRun> {
        self.dispatch_from(&self.repo, cancellation)
    }

    fn dispatch_from(
        &self,
        repo: &Path,
        cancellation: &ProcessCancellation,
    ) -> Result<ExternalAgentRun> {
        self.host.dispatch(
            repo,
            self.identity(),
            &[PathBuf::from("src")],
            &self.command,
            cancellation,
        )
    }

    fn dispatch_with_admission(
        &self,
        admission: &dyn Fn() -> Result<()>,
    ) -> Result<ExternalAgentRun> {
        self.dispatch_with_custody(&ProcessCancellation::new(), admission)
            .0
    }

    fn dispatch_with_custody(
        &self,
        cancellation: &ProcessCancellation,
        admission: &dyn Fn() -> Result<()>,
    ) -> (Result<ExternalAgentRun>, LaunchCustody) {
        let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
        let result = self.host.dispatch.dispatch(
            &self.repo,
            self.identity(),
            &[PathBuf::from("src")],
            &self.command,
            cancellation,
            admission,
            &|_| Ok(()),
            &custody,
        );
        (result, custody.get())
    }

    fn journal(&self) -> RemoteJournal {
        let id = self.identity().journal_id().unwrap();
        RemoteJournal::open_or_initialize(
            repository_auth_writer(&self.repo)
                .unwrap()
                .into_authenticator()
                .unwrap(),
            &id,
        )
        .unwrap()
    }
}

#[test]
fn admission_refusal_after_stage_discards_without_launch_and_retains_refusal() {
    for reason in [
        "capacity advertisement expired",
        "fresh capacity probe unavailable",
    ] {
        let fixture = Fixture::new();
        let admission = || {
            if !fixture.transport.0.lock().unwrap().stages.is_empty() {
                bail!(reason);
            }
            Ok(())
        };
        let error = fixture.dispatch_with_admission(&admission).unwrap_err();
        assert!(error.to_string().contains(reason));
        {
            let observed = fixture.transport.0.lock().unwrap();
            assert_eq!(observed.stages.len(), 1);
            assert_eq!(observed.discards.len(), 1);
            assert_eq!(observed.discards[0], observed.stages[0]);
            assert!(observed.launches.is_empty());
            assert!(observed.statuses.is_empty());
        }
        let journal = fixture.journal();
        let refusal = journal
            .records()
            .iter()
            .find(|record| {
                record.payload["receipt"].as_str().is_some_and(|receipt| {
                    receipt.starts_with("prelaunch refusal: ") && receipt.contains(reason)
                })
            })
            .unwrap();
        assert_eq!(refusal.payload["cancelled"], true);
        assert_eq!(refusal.payload["checkpoint"]["state"], "Cancelled");
        drop(journal);
        // Even newly available capacity cannot revive a durably refused attempt.
        let error = fixture.dispatch_with_admission(&|| Ok(())).unwrap_err();
        assert!(error.to_string().contains(reason));
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.discards.len(), 1);
        assert!(observed.launches.is_empty());
    }
}

#[test]
fn final_launch_admission_refusal_recovers_discard_without_replaying_admission() {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_discard = true;
    let admission_calls = std::cell::Cell::new(0);
    let cancellation = ProcessCancellation::new();
    let sibling_cancellation = cancellation.child_scope();
    let dispatch = |before_launch: &dyn Fn(QuotaAttempt) -> Result<()>| {
        fixture.host.dispatch_with_launch_admission(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &cancellation,
            before_launch,
        )
    };
    let error = dispatch(&|_| {
        admission_calls.set(admission_calls.get() + 1);
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.stages.len(), 1);
        assert_eq!(observed.staged_preflights, 2);
        assert!(observed.launches.is_empty());
        bail!("quota claim refused")
    })
    .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<ExecutorError>(),
        Some(ExecutorError::NotStarted(_))
    ));
    assert!(format!("{error:#}").contains("quota claim refused"));
    assert!(format!("{error:#}").contains("cleanup requires identical-attempt reconciliation"));
    assert!(!launch_may_have_started(&error));
    assert_eq!(admission_calls.get(), 1);
    assert!(!cancellation.is_cancelled());
    assert!(!sibling_cancellation.is_cancelled());
    {
        let journal = fixture.journal();
        let rollback_index = journal
            .records()
            .iter()
            .position(|record| record.phase == "not_started")
            .unwrap();
        let rollback = &journal.records()[rollback_index];
        let intent = &journal.records()[rollback_index - 1];
        assert_eq!(intent.phase, "before_effect");
        assert_eq!(
            rollback.payload["checkpoint"]["state"]["Staged"],
            intent.payload["checkpoint"]["state"]["Submitted"]
        );
        assert_eq!(rollback.payload["cancelled"], true);
        let (_, replay) = replay_journal(&journal).unwrap();
        assert!(replay.discard_required && !replay.stage_discarded);
    }

    let error =
        dispatch(&|_| panic!("refused launch must not reenter final admission")).unwrap_err();
    assert!(error.to_string().contains("quota claim refused"));
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.discards.len(), 2);
    assert_eq!(observed.discards[0], observed.stages[0]);
    assert_eq!(observed.discards[1], observed.stages[0]);
    assert!(observed.launches.is_empty());
    assert!(observed.statuses.is_empty());
    assert!(
        replay_journal(&fixture.journal())
            .unwrap()
            .1
            .stage_discarded
    );
}

#[test]
fn refused_stage_discard_lost_reply_resumes_exact_stage_without_readmission() {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_discard = true;
    let error = fixture
        .dispatch_with_admission(&|| {
            if !fixture.transport.0.lock().unwrap().stages.is_empty() {
                bail!("fresh capacity is zero");
            }
            Ok(())
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("fresh capacity is zero"));
    assert!(format!("{error:#}").contains("reconciliation"));
    let error = fixture
        .dispatch_with_admission(&|| panic!("cancelled stage recovery must not require admission"))
        .unwrap_err();
    assert!(error.to_string().contains("fresh capacity is zero"));
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.discards.len(), 2);
    assert_eq!(observed.discards[0], observed.discards[1]);
    assert!(observed.launches.is_empty());
}

#[test]
fn refused_stage_cleanup_receipt_failure_retries_exact_discard_without_launch() {
    let fixture = Fixture::new();
    // Fail the receipt only after the cancellation receipt has been persisted.
    fixture
        .transport
        .0
        .lock()
        .unwrap()
        .fail_discard_receipt_write = true;
    let error = fixture
        .dispatch_with_admission(&|| {
            if !fixture.transport.0.lock().unwrap().stages.is_empty() {
                bail!("capacity refused before launch");
            }
            Ok(())
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("capacity refused before launch"));
    assert!(format!("{error:#}").contains("publication failure"));
    assert!(fixture
        .dispatch_with_admission(&|| { panic!("persisted refusal cannot be readmitted") })
        .is_err());
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.discards.len(), 2);
    assert_eq!(observed.discards[0], observed.discards[1]);
    assert!(observed.launches.is_empty());
}

#[test]
fn resumed_staged_attempt_cleans_up_when_admission_has_expired() {
    let fixture = Fixture::new();
    let error = fixture
        .dispatch_with_admission(&|| {
            if !fixture.transport.0.lock().unwrap().stages.is_empty() {
                FAIL_PHASE.with(|slot| slot.replace(Some("before_effect".into())));
            }
            Ok(())
        })
        .unwrap_err();
    assert!(format!("{error:#}").contains("publication failure: before_effect"));
    let error = fixture
        .dispatch_with_admission(&|| bail!("qualification expired during interruption"))
        .unwrap_err();
    assert!(error.to_string().contains("qualification expired"));
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.discards.len(), 1);
    assert_eq!(observed.discards[0], observed.stages[0]);
    assert!(observed.launches.is_empty());
}

// Advance the assignment clock at the tested boundary. Journal I/O and
// scheduling latency must not make the test expire at an earlier boundary.
thread_local! {
    static ASSIGNMENT_TEST_CLOCK: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

pub(super) fn assignment_deadline_now() -> Instant {
    ASSIGNMENT_TEST_CLOCK.with(|clock| clock.get().unwrap_or_else(Instant::now))
}

struct AssignmentTestClock;

impl AssignmentTestClock {
    fn start() -> Self {
        ASSIGNMENT_TEST_CLOCK.with(|clock| {
            assert!(clock.replace(Some(Instant::now())).is_none());
        });
        Self
    }
}

impl Drop for AssignmentTestClock {
    fn drop(&mut self) {
        ASSIGNMENT_TEST_CLOCK.with(|clock| clock.set(None));
    }
}

fn advance_assignment_clock(elapsed: Duration) {
    ASSIGNMENT_TEST_CLOCK.with(|clock| {
        clock.set(Some(clock.get().expect("assignment test clock") + elapsed));
    });
}

const DEADLINE_TEST_TIMEOUT: Duration = Duration::from_secs(5);
const DEADLINE_TEST_STALL: Duration = Duration::from_secs(6);

#[test]
fn preflight_and_deadline_failure_after_stage_discard_without_launch() {
    let _clock = AssignmentTestClock::start();
    for deadline in [false, true] {
        let mut fixture = Fixture::new();
        {
            let mut observed = fixture.transport.0.lock().unwrap();
            if deadline {
                fixture.command.timeout = DEADLINE_TEST_TIMEOUT;
                observed.stage_delay = Some(DEADLINE_TEST_STALL);
            } else {
                observed.preflight_failure_after_stage = true;
            }
        }
        let error = fixture.dispatch_with_admission(&|| Ok(())).unwrap_err();
        assert!(error.to_string().contains(if deadline {
            "deadline expired before launch"
        } else {
            "Delegate=yes"
        }));
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.stages.len(), 1);
        assert_eq!(observed.discards.len(), 1);
        assert_eq!(observed.discards[0], observed.stages[0]);
        assert!(observed.launches.is_empty());
    }
}

#[test]
fn slow_final_admission_or_preflight_expires_deadline_before_launch() {
    for boundary in ["admission", "dispatch_preflight", "attempt_preflight"] {
        let _clock = AssignmentTestClock::start();
        let mut fixture = Fixture::new();
        fixture.command.timeout = DEADLINE_TEST_TIMEOUT;
        // Provision private journal state before measuring the assignment.
        drop(fixture.journal());
        if boundary != "admission" {
            fixture.transport.0.lock().unwrap().staged_preflight_delay = Some((
                if boundary == "dispatch_preflight" {
                    1
                } else {
                    2
                },
                DEADLINE_TEST_STALL,
            ));
        }
        let slow_probe_ran = std::cell::Cell::new(false);
        let error = fixture
            .dispatch_with_admission(&|| {
                if boundary == "admission" && !fixture.transport.0.lock().unwrap().stages.is_empty()
                {
                    slow_probe_ran.set(true);
                    advance_assignment_clock(DEADLINE_TEST_STALL);
                }
                Ok(())
            })
            .unwrap_err();
        assert!(
            error.to_string().contains("deadline expired before launch"),
            "{boundary}: {error:#}"
        );
        let journal = fixture.journal();
        assert!(
            journal.records().iter().any(|record| {
                record.payload["cancelled"] == true
                    && record.payload["checkpoint"]["state"] == "Cancelled"
                    && record.payload["receipt"].as_str().is_some_and(|receipt| {
                        receipt.starts_with("prelaunch refusal: ")
                            && receipt.contains("deadline expired")
                    })
            }),
            "{boundary}: expiry must be durable before discard"
        );
        assert_eq!(
            journal_launch_custody(&journal).unwrap(),
            LaunchCustody::NotStarted,
            "{boundary}"
        );
        drop(journal);
        {
            let observed = fixture.transport.0.lock().unwrap();
            assert_eq!(observed.stages.len(), 1, "{boundary}");
            assert!(observed.launches.is_empty(), "{boundary}");
            assert_eq!(observed.discards.len(), 1, "{boundary}");
            assert_eq!(observed.discards[0], observed.stages[0], "{boundary}");
            match boundary {
                "admission" => assert!(slow_probe_ran.get()),
                "dispatch_preflight" => assert_eq!(observed.staged_preflights, 1),
                "attempt_preflight" => assert_eq!(observed.staged_preflights, 2),
                _ => unreachable!(),
            }
        }
        let error = fixture
            .dispatch_with_admission(&|| panic!("deadline cancellation cannot be readmitted"))
            .unwrap_err();
        assert!(error.to_string().contains("deadline expired before launch"));
        let observed = fixture.transport.0.lock().unwrap();
        assert!(observed.launches.is_empty());
        assert!(observed.statuses.is_empty());
        assert_eq!(
            observed.discards.len(),
            1,
            "completed discard must not repeat"
        );
    }
}

#[test]
fn cancellation_receipt_failure_before_record_preserves_submitted_journal() {
    let _clock = AssignmentTestClock::start();
    let mut fixture = Fixture::new();
    fixture.command.timeout = DEADLINE_TEST_TIMEOUT;
    drop(fixture.journal());
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.staged_preflight_delay = Some((2, DEADLINE_TEST_STALL));
        observed.fail_receipt_after_staged_preflight_delay = true;
    }

    let (result, custody) = fixture.dispatch_with_custody(&ProcessCancellation::new(), &|| Ok(()));
    let error = result.unwrap_err();
    assert!(format!("{error:#}").contains("injected SSH checkpoint publication failure: receipt"));
    // The cancellation was observed in memory before the append was attempted.
    assert_eq!(custody, LaunchCustody::NotStarted);
    let journal = fixture.journal();
    let last = journal.records().last().unwrap();
    assert_eq!(last.phase, "before_effect");
    assert!(last.payload["checkpoint"]["state"]
        .get("Submitted")
        .is_some());
    assert_eq!(
        journal_launch_custody(&journal).unwrap(),
        LaunchCustody::Submitted
    );

    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.staged_preflights, 2);
    assert!(observed.launches.is_empty());
    assert!(observed.discards.is_empty());
    assert_eq!(observed.cleanups, 0);
}

#[cfg(unix)]
fn cancellation_receipt_head_failure_fixture() -> Result<(Fixture, PathBuf)> {
    let _clock = AssignmentTestClock::start();
    let mut fixture = Fixture::new();
    fixture.command.timeout = DEADLINE_TEST_TIMEOUT;
    let id = fixture.identity().journal_id()?;
    let head = {
        let journal = fixture.journal();
        journal
            .authenticator()
            .state_root()
            .path()
            .join(RemoteJournalSpec::ROOT_NAME)
            .join(&id)
            .join(RemoteJournalSpec::HEAD_FILE_NAME)
    };
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.staged_preflight_delay = Some((2, DEADLINE_TEST_STALL));
        observed.block_head_after_staged_preflight_delay = Some(head.clone());
    }

    let (result, custody) = fixture.dispatch_with_custody(&ProcessCancellation::new(), &|| Ok(()));
    let error = result.unwrap_err();
    assert!(format!("{error:#}").contains("failed to replace checkpoint head"));
    assert_eq!(custody, LaunchCustody::NotStarted);

    // Remove the obstruction and restore the unchanged, authenticated Submitted head.
    let saved_head = head.with_extension("saved");
    fs::remove_dir(&head)?;
    fs::rename(saved_head, &head)?;
    Ok((fixture, head))
}

#[cfg(unix)]
#[test]
fn cancellation_receipt_head_failure_recovers_authenticated_cancelled_tail() -> Result<()> {
    let (fixture, head) = cancellation_receipt_head_failure_fixture()?;
    let id = fixture.identity().journal_id()?;
    let submitted_head: Value = serde_json::from_slice(&fs::read(head)?)?;
    let auth = || repository_authenticator_key_only(&fixture.repo);
    let journal = RemoteJournal::inspect_published_instance(auth()?, &id)?;
    let [submitted, cancelled] = journal
        .records()
        .last_chunk()
        .context("cancellation tail")?;
    assert_eq!(submitted_head["sequence"], json!(submitted.sequence));
    assert_eq!(submitted.phase, "before_effect");
    assert!(submitted.payload["checkpoint"]["state"]["Submitted"].is_object());
    assert_eq!(cancelled.sequence, submitted.sequence + 1);
    assert_eq!(cancelled.phase, "receipt");
    assert_eq!(cancelled.payload["checkpoint"]["state"], "Cancelled");
    assert_eq!(cancelled.payload["cancelled"], true);
    drop(journal);

    drop(RemoteJournal::open_published_instance(auth()?, &id)?);
    let recovered = RemoteJournal::open_instance_read_only(auth()?, &id)?;
    assert_eq!(
        journal_launch_custody(&recovered)?,
        LaunchCustody::NotStarted
    );
    let observed = fixture.transport.0.lock().unwrap();
    assert!(observed.launches.is_empty());
    assert!(observed.discards.is_empty());
    Ok(())
}

#[cfg(unix)]
#[test]
fn trust_refusal_preserves_not_started_from_authenticated_cancelled_tail() -> Result<()> {
    let (fixture, head) = cancellation_receipt_head_failure_fixture()?;
    let before = fs::read(&head)?;
    let calls = fixture.transport.call_counts();
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;

    let (result, custody) = fixture.dispatch_with_custody(&ProcessCancellation::new(), &|| {
        panic!("trust refusal must precede admission")
    });
    let error = result.unwrap_err();
    assert!(
        format!("{error:#}").contains("SSH trust configuration is unavailable or no longer valid"),
        "{error:#}"
    );
    assert_eq!(custody, LaunchCustody::NotStarted);
    assert_eq!(fs::read(head)?, before);
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[test]
fn deadline_during_submitted_recovery_keeps_custody_and_never_discards_stage() {
    let _clock = AssignmentTestClock::start();
    let mut fixture = Fixture::new();
    fixture.command.timeout = DEADLINE_TEST_TIMEOUT;
    drop(fixture.journal());
    fixture.transport.0.lock().unwrap().lost_launch = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.launches.len(), 1);
        observed.next_preflight_delay = Some(DEADLINE_TEST_STALL);
    }
    let run = fixture
        .dispatch_with_admission(&|| {
            panic!("submitted recovery cannot request new launch admission")
        })
        .unwrap();
    assert!(!run.publishable);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.statuses.len(), 1);
    assert!(
        !observed.controls.is_empty(),
        "expired launched custody must cancel normally"
    );
    assert!(observed.discards.is_empty());
    assert_eq!(observed.cleanups, 1);
}

#[test]
fn admission_changes_never_discard_uncertain_stage_or_submitted_launch() {
    for launched in [false, true] {
        let fixture = Fixture::new();
        {
            let mut observed = fixture.transport.0.lock().unwrap();
            observed.lost_stage = !launched;
            observed.lost_launch = launched;
        }
        assert!(fixture.dispatch_with_admission(&|| Ok(())).is_err());
        let resumed = fixture.dispatch_with_admission(&|| {
            panic!("uncertain-effect recovery must not be gated on new capacity")
        });
        assert_eq!(resumed.is_ok(), launched);
        let observed = fixture.transport.0.lock().unwrap();
        assert!(observed.discards.is_empty());
        assert_eq!(observed.stages.len(), 1);
        assert_eq!(observed.launches.len(), usize::from(launched));
    }
}

#[test]
fn admission_refusal_publication_failure_never_discards_or_launches() {
    let fixture = Fixture::new();
    let first = std::cell::Cell::new(true);
    assert!(fixture
        .dispatch_with_admission(&|| {
            if !fixture.transport.0.lock().unwrap().stages.is_empty() {
                if first.replace(false) {
                    FAIL_PHASE.with(|slot| slot.replace(Some("before_effect".into())));
                }
                bail!("capacity refused after stage");
            }
            Ok(())
        })
        .is_err());
    {
        let observed = fixture.transport.0.lock().unwrap();
        assert!(observed.discards.is_empty());
        assert!(observed.launches.is_empty());
    }
    assert!(fixture
        .dispatch_with_admission(&|| { bail!("capacity still refused") })
        .is_err());
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.discards.len(), 1);
    assert!(observed.launches.is_empty());
}

#[test]
fn cancelled_prelaunch_checkpoint_survives_lost_receipt_without_speculative_intent() {
    for staged in [false, true] {
        let fixture = Fixture::new();
        let cancellation = ProcessCancellation::new();
        if staged {
            fixture.transport.0.lock().unwrap().cancel_on_stage = Some(cancellation.clone());
        } else {
            cancellation.cancel();
        }
        FAIL_PHASE.with(|slot| slot.replace(Some("cancelled_receipt".into())));
        let error = fixture.dispatch(&cancellation).unwrap_err();
        assert!(!launch_may_have_started(&error));
        {
            let journal = fixture.journal();
            let last = journal.records().last().unwrap();
            assert_eq!(last.phase, if staged { "before_effect" } else { "intent" });
            assert_eq!(last.payload["checkpoint"]["state"], "Cancelled");
            if staged {
                assert_eq!(last.payload["cancelled"], true);
            }
        }
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(!launch_may_have_started(&error));
        assert!(error.to_string().contains("cancelled before launch"));
        let state = fixture.transport.0.lock().unwrap();
        assert_eq!(state.stages.len(), usize::from(staged));
        assert!(state.launches.is_empty());
        assert!(state.statuses.is_empty());
        assert_eq!(state.cleanups, 0);
    }
}

#[test]
fn prelaunch_refusals_have_no_launch_custody_but_lost_launch_does() {
    let fixture = Fixture::new();
    let error = fixture
        .host
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("outside")],
            &fixture.command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();
    assert!(!launch_may_have_started(&error));
    assert!(fixture.transport.0.lock().unwrap().stages.is_empty());
    fixture.transport.0.lock().unwrap().lost_stage = true;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(!launch_may_have_started(&error));
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(!launch_may_have_started(&error));
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(launch_may_have_started(&error));
}

const DEADLINE_OVERFLOW: &str = "SSH assignment deadline exceeds the monotonic clock range";

#[test]
fn timeout_overflow_with_uninspectable_key_preserves_submitted_custody() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let missing_repo = temp.path().join("missing-repository");
    assert!(repository_authenticator_key_only(&missing_repo).is_err());
    let identity = SshDispatchIdentity {
        run_id: "run-7".into(),
        assignment_id: "assignment-4".into(),
        worker_id: None,
        attempt: NonZeroU32::MIN,
    };
    let target = target();
    let selection = ExecutorSelection::ssh(target.clone());
    let transport = FakeTransport::default();
    let host = SupervisedSshHost {
        selection: selection.clone(),
        dispatch: Arc::new(ConfiguredHost {
            selection,
            executor: SupervisedSshExecutor::new_for_pre_trust_test(
                target,
                trust_input(&temp, test_limits(500)),
                transport.clone(),
            ),
            coordinator: Arc::new(Coordinator {
                repo: missing_repo.clone(),
                state: Mutex::new(CaptureState::default()),
            }),
        }),
        peer_admission: None,
        peer_assignment: None,
        peer_capacity_probe: None,
    };
    let command = ExternalAgentCommand::codex(
        "unused",
        temp.path(),
        temp.path().join("prompt"),
        temp.path().join("log"),
        temp.path().join("result"),
        Duration::MAX,
    );

    let error = host
        .dispatch(
            &missing_repo,
            identity,
            &[],
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();

    assert_eq!(error.root_cause().to_string(), DEADLINE_OVERFLOW);
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(!missing_repo.exists());
    assert_eq!(transport.call_counts(), [0; 9]);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn timeout_overflow_with_submitted_journal_preserves_submitted_custody() -> Result<()> {
    let mut fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let cancellation = ProcessCancellation::new();
    assert!(fixture.dispatch(&cancellation).is_err());
    assert_eq!(
        journal_launch_custody(&fixture.journal())?,
        LaunchCustody::Submitted
    );
    fixture.command.timeout = Duration::MAX;
    let calls = fixture.transport.call_counts();

    let error = fixture.dispatch(&cancellation).unwrap_err();

    assert_eq!(error.root_cause().to_string(), DEADLINE_OVERFLOW);
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn timeout_overflow_preserves_cleaned_custody_after_cancelled_collected_checkpoint() -> Result<()> {
    let mut fixture = Fixture::new();
    {
        let mut state = fixture.coordinator.state.lock().unwrap();
        state.candidate_only = true;
        state.fail_recapture = true;
    }
    let cancellation = ProcessCancellation::new();
    let error = fixture.dispatch(&cancellation).unwrap_err();
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");

    let mut journal = fixture.journal();
    assert_eq!(
        journal.records().last().map(|record| record.phase.as_str()),
        Some("cleanup_receipt")
    );
    let collection = journal
        .records()
        .iter()
        .find(|record| record.phase == "collection_committed")
        .context("missing committed collection")?;
    let commit: CollectionCommit = serde_json::from_value(collection.payload.clone())?;
    append_remote(
        &mut journal,
        "before_effect",
        None,
        &Progress {
            checkpoint: commit.checkpoint,
            receipt: "cancelled stage cleanup intent".into(),
            cancelled: true,
        },
    )?;
    drop(journal);

    cancellation.cancel();
    fixture.command.timeout = Duration::MAX;
    let calls = fixture.transport.call_counts();
    let error = fixture.dispatch(&cancellation).unwrap_err();
    assert_eq!(error.root_cause().to_string(), DEADLINE_OVERFLOW);
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Cleaned)
    );

    let mut journal = fixture.journal();
    append_remote(&mut journal, "before_effect", None, &json!({}))?;
    assert!(journal_launch_custody(&journal).is_err());
    drop(journal);
    let error = fixture.dispatch(&cancellation).unwrap_err();
    assert_eq!(error.root_cause().to_string(), DEADLINE_OVERFLOW);
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[cfg(target_os = "linux")]
fn cleanup_receipt_fixture(candidate_only: bool) -> Result<(Fixture, RemoteJournal, Value)> {
    let fixture = Fixture::new();
    if candidate_only {
        let mut state = fixture.coordinator.state.lock().unwrap();
        state.candidate_only = true;
        state.fail_recapture = true;
    }
    FAIL_PHASE.with(|slot| slot.replace(Some("before_cleanup".into())));
    let _ = fixture.dispatch(&ProcessCancellation::new());
    let journal = fixture.journal();
    let records = journal.records();
    let last = records.last().context("missing candidate barrier")?;
    assert_eq!(
        last.phase,
        if candidate_only {
            "candidate_held"
        } else {
            "candidate_recaptured"
        }
    );
    assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::Submitted);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.cleanups, 0);
    let identity = observed
        .identity
        .clone()
        .context("missing execution identity")?;
    let receipt = json!({
        "collection_digest": last.payload["collection_digest"],
        "key": CleanupRequest::new(identity.clone()).key(),
        "workspace": identity.workspace_id(),
        "receipt": "removed",
    });
    drop(observed);
    Ok((fixture, journal, receipt))
}

#[cfg(target_os = "linux")]
fn assert_invalid_cleanup_preserves_submitted_custody(
    mut fixture: Fixture,
    journal: RemoteJournal,
    expected_error: &str,
) {
    let Err(error) = replay_journal(&journal) else {
        panic!("cleanup history must be rejected");
    };
    assert_eq!(error.to_string(), expected_error);
    drop(journal);

    fixture.command.timeout = Duration::MAX;
    let calls = fixture.transport.call_counts();
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert_eq!(error.root_cause().to_string(), DEADLINE_OVERFLOW);
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert_eq!(fixture.transport.call_counts(), calls);
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_receipt_with_wrong_key_preserves_submitted_custody() -> Result<()> {
    let (fixture, mut journal, mut receipt) = cleanup_receipt_fixture(true)?;
    let barrier = json!({"collection_digest": receipt["collection_digest"]});
    append_remote(&mut journal, "before_cleanup", None, &barrier)?;
    let wrong_key = json!("0".repeat(64));
    assert_ne!(receipt["key"], wrong_key);
    receipt["key"] = wrong_key;
    append_remote(&mut journal, "cleanup_receipt", None, &receipt)?;
    assert_invalid_cleanup_preserves_submitted_custody(
        fixture,
        journal,
        "SSH cleanup receipt differs from checkpoint cleanup key",
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_receipt_without_before_cleanup_preserves_submitted_custody() -> Result<()> {
    for candidate_only in [true, false] {
        let (fixture, mut journal, receipt) = cleanup_receipt_fixture(candidate_only)?;
        append_remote(&mut journal, "cleanup_receipt", None, &receipt)?;
        assert_invalid_cleanup_preserves_submitted_custody(
            fixture,
            journal,
            "SSH cleanup outcome precedes its before_cleanup barrier",
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn cleaned_candidate_fixture() -> Result<(Fixture, RemoteJournal)> {
    let fixture = Fixture::new();
    {
        let mut state = fixture.coordinator.state.lock().unwrap();
        state.candidate_only = true;
        state.fail_recapture = true;
    }
    let cancellation = ProcessCancellation::new();
    let error = fixture.dispatch(&cancellation).unwrap_err();
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");

    let journal = fixture.journal();
    assert_eq!(
        journal.records().last().map(|record| record.phase.as_str()),
        Some("cleanup_receipt")
    );
    assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::Cleaned);
    Ok((fixture, journal))
}

#[cfg(target_os = "linux")]
fn copy_cleanup_history(
    mut fixture: Fixture,
    source: RemoteJournal,
    mut update: impl FnMut(&str, &mut Value) -> Result<()>,
) -> Result<(Fixture, RemoteJournal)> {
    fixture.repo = fixture._temp.path().join("replay-repo");
    Repository::init(&fixture.repo)?;
    let mut journal = fixture.journal();
    for record in source.records() {
        let mut payload = record.payload.clone();
        update(&record.phase, &mut payload)?;
        append_remote(
            &mut journal,
            &record.phase,
            record.subject.as_deref(),
            &payload,
        )?;
    }
    Ok((fixture, journal))
}

fn strip_collection_commit_authority(payload: &mut Value) -> Result<()> {
    let commit = payload.as_object_mut().context("collection commit")?;
    commit.remove("staged_manifest_digest");
    commit
        .remove("collection_binding")
        .context("missing current collection binding")?;
    payload["checkpoint"]["state"]["Collected"]
        .as_object_mut()
        .context("collected process")?
        .remove("cleanup_key")
        .context("missing current cleanup key")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn rewrite_as_legacy_collection(fixture: &Fixture) -> Result<()> {
    // The fixture dispatches HEAD inputs through today's journal writer.
    // Re-sign the history in HEAD's format while retaining its candidate paths.
    let journal = fixture.journal();
    let source_path = journal.root().direct_child(journal.instance_id())?;
    let records = journal.records().to_vec();
    drop(journal);
    fs::rename(source_path, fixture._temp.path().join("bound-ssh-history"))?;

    let mut journal = fixture.journal();
    for mut record in records {
        if record.phase == "collection_committed" {
            strip_collection_commit_authority(&mut record.payload)?;
        }
        append_remote(
            &mut journal,
            &record.phase,
            record.subject.as_deref(),
            &record.payload,
        )?;
    }
    assert!(replay_journal(&journal)?.1.collection_binding.is_none());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn divergent_legacy_cleanup_receipts_preserve_submitted_custody() -> Result<()> {
    let (fixture, source) = cleaned_candidate_fixture()?;
    let proper_receipt = source
        .records()
        .last()
        .context("missing cleanup receipt")?
        .payload
        .clone();
    let (fixture, mut journal) = copy_cleanup_history(fixture, source, |phase, payload| {
        if phase == "collection_committed" {
            strip_collection_commit_authority(payload)?;
        }
        if phase == "cleanup_receipt" {
            let wrong_key = json!("0".repeat(64));
            assert_ne!(payload["key"], wrong_key);
            payload["key"] = wrong_key;
        }
        Ok(())
    })?;
    assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::Submitted);
    append_remote(&mut journal, "cleanup_receipt", None, &proper_receipt)?;
    assert_invalid_cleanup_preserves_submitted_custody(
        fixture,
        journal,
        "SSH cleanup receipt changes its recorded cleanup key",
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_cleanup_receipt_preserves_observed_process_key() -> Result<()> {
    for state in ["Running", "Terminal"] {
        let (fixture, source) = cleaned_candidate_fixture()?;
        let key = source
            .records()
            .last()
            .context("missing cleanup receipt")?
            .payload["key"]
            .clone();
        let mut observed = false;
        let (fixture, journal) = copy_cleanup_history(fixture, source, |phase, payload| {
            if let Some(process) = payload
                .get_mut("checkpoint")
                .and_then(|checkpoint| checkpoint.get_mut("state"))
                .and_then(|checkpoint_state| checkpoint_state.get_mut(state))
            {
                process["cleanup_key"] = key.clone();
                observed = true;
            }
            if phase == "collection_committed" {
                strip_collection_commit_authority(payload)?;
            }
            if phase == "cleanup_receipt" {
                let wrong_key = json!("0".repeat(64));
                assert_ne!(payload["key"], wrong_key);
                payload["key"] = wrong_key;
            }
            Ok(())
        })?;
        assert!(observed, "missing {state} checkpoint");
        assert_invalid_cleanup_preserves_submitted_custody(
            fixture,
            journal,
            "SSH cleanup receipt differs from checkpoint cleanup key",
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn uncleaned_legacy_rejection_reimports_before_authorizing_cleanup() -> Result<()> {
    for invalid_patch in [false, true] {
        let (fixture, host) = candidate_fixture()?;
        fixture.transport.0.lock().unwrap().invalid_patch = invalid_patch;
        let scopes = [PathBuf::from("src")];
        FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
        let error = host
            .dispatch(
                &fixture.repo,
                fixture.identity(),
                &scopes,
                &fixture.command,
                &ProcessCancellation::new(),
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("publication failure: before_import"));
        let source = fixture.journal();
        let (fixture, mut journal) = copy_cleanup_history(fixture, source, |phase, payload| {
            if phase == "collection_committed" {
                strip_collection_commit_authority(payload)?;
            }
            Ok(())
        })?;
        let (_, replay) = replay_journal(&journal)?;
        let barrier =
            json!({"collection_digest": replay.collection_digest.context("collection digest")?});
        append_remote(&mut journal, "before_import", None, &barrier)?;
        append_remote(&mut journal, "candidate_rejected", None, &barrier)?;
        let (_, replay) = replay_journal(&journal)?;
        assert!(replay.rejected && replay.collection_binding.is_none());
        assert!(!replay.imported && !replay.cleaned);
        assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::Submitted);
        drop(journal);

        let key = {
            let observed = fixture.transport.0.lock().unwrap();
            assert_eq!(observed.cleanups, 0);
            observed.collections[0].key.clone()
        };
        let candidate = Repository::open(&fixture.repo)?
            .commondir()
            .join("maco/ssh-candidates")
            .join(key.as_str());
        assert!(!candidate.exists());
        let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
        let error = host
            .dispatch
            .dispatch(
                &fixture.repo,
                fixture.identity(),
                &scopes,
                &fixture.command,
                &ProcessCancellation::new(),
                &|| panic!("recovery must reuse the submitted launch"),
                &|_| panic!("unexpected final launch admission"),
                &custody,
            )
            .unwrap_err();
        let after = phases(&fixture.repo);
        assert_eq!(
            error_is_candidate_content_rejection(&error),
            invalid_patch,
            "{error:#}"
        );
        assert_eq!(
            after.iter().any(|phase| phase == "candidate_imported"),
            !invalid_patch
        );
        assert_eq!(
            after
                .iter()
                .filter(|phase| *phase == "candidate_rejected")
                .count(),
            if invalid_patch { 2 } else { 1 }
        );
        if invalid_patch {
            assert!(!candidate.exists());
        } else {
            assert!(format!("{error:#}").contains("native acceptance refused"));
            assert_eq!(fs::read(candidate.join("workspace/src/lib.rs"))?, b"new\n");
        }
        assert!(!after.iter().any(|phase| phase == "candidate_recaptured"));
        assert!(after.iter().any(|phase| phase == "cleanup_receipt"));
        assert_eq!(custody.get(), LaunchCustody::Cleaned);
        if !invalid_patch {
            let (_, replay) = replay_journal(&fixture.journal())?;
            assert!(replay.imported && replay.cleaned);
            assert!(!replay.rejected);
            fs::remove_dir_all(&candidate)?;
            let error = host
                .dispatch(
                    &fixture.repo,
                    fixture.identity(),
                    &scopes,
                    &fixture.command,
                    &ProcessCancellation::new(),
                )
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("SSH persisted candidate revalidation refused"),
                "{error:#}"
            );
            assert!(!candidate.exists());
            assert_eq!(phases(&fixture.repo), after);
        }
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.launches.len(), 1);
        assert_eq!(observed.collections.len(), 1);
        assert_eq!(observed.cleanups, 1);
    }
    Ok(())
}

#[test]
fn collection_replay_preserves_candidate_outcomes_and_launch_checkpoint() -> Result<()> {
    let target = target();
    let executor = SshExecutor::new(target.clone(), FakeTransport::default());
    let binding = SupervisedAttemptId {
        run_id: crate::external_agent::executor::RunId::new("run")?,
        assignment_id: AssignmentId::new("assignment")?,
        attempt: NonZeroU32::new(1).unwrap(),
        nonce: Nonce::new("nonce")?,
    };
    let identity = SshDispatchIdentity {
        run_id: binding.run_id.as_str().into(),
        assignment_id: binding.assignment_id.as_str().into(),
        worker_id: None,
        attempt: binding.attempt,
    };
    let instance = identity.journal_id()?;
    let (manifest, launch, policy) = payload(&std::env::current_dir()?);
    let stage = StageRequest::new(
        binding.assignment_identity(&target.host_id)?,
        manifest,
        launch,
        policy,
    )?;
    let mut checkpoint = json!({"binding": binding, "stage_key": stage.key(), "state": "Prepared"});
    let intent = serde_json::to_value(Intent {
        identity,
        selection: ExecutorSelection::ssh(target),
        command_digest: "1".repeat(64),
        scopes: vec![PathBuf::from("src")],
        checkpoint: SupervisedCheckpoint::deserialize(&checkpoint)?,
        quota_attempt: None,
        termination: DurableTermination {
            term_grace_ms: 100,
            kill_wait_ms: 100,
        },
    })?;
    let Effect::Confirmed(staged) = executor.stage(stage)? else {
        panic!("fake stage must succeed");
    };
    let Effect::Confirmed(launch) = executor.launch(LaunchRequest::new(staged))? else {
        panic!("fake launch must succeed");
    };
    let execution = launch.identity();
    let session = json!({
        "session": execution.session_id(),
        "workspace": execution.workspace_id(),
        "launch_key": execution.launch_key(),
    });
    let mut terminal_checkpoint = checkpoint.clone();
    terminal_checkpoint["state"] = json!({"Terminal": {
        "session": session,
        "pid": execution.pid(),
        "pgid": execution.pgid(),
        "start": execution.start_token(),
    }});
    let terminal =
        json!({"checkpoint": terminal_checkpoint, "receipt": "terminal", "cancelled": false});
    checkpoint["state"] = json!({"Collected": {
        "session": session,
        "pid": execution.pid(),
        "pgid": execution.pgid(),
        "start": execution.start_token(),
        "cleanup_key": CleanupRequest::key_for(execution),
    }});
    let authority = execution.collection_authority();
    let patch = CollectedBlob::checksummed(Vec::new(), authority.policy().patch_max_bytes())?;
    let manifest_digest = CollectionReceipt::canonical_manifest_digest(
        EXECUTOR_PROTOCOL_VERSION,
        authority.collection_key(),
        execution,
        authority.policy_digest(),
        &patch,
        &[],
        &[],
    );
    let collection = serde_json::to_vec(&json!({
        "patch": [], "changed_paths": [], "outputs": [],
        "manifest_digest": manifest_digest,
    }))?;
    let digest = crate::artifacts::state_auth::sha256_hex(&collection);
    let commit = json!({
        "digest": digest, "chunks": 1, "checkpoint": checkpoint,
        "collection_binding": execution.collection_authority(),
        "staged_manifest_digest": execution.staged_digest(),
    });
    let start = json!({});
    let chunk = json!(collection);
    let prefix = [
        ("intent", None, &intent),
        ("receipt", None, &terminal),
        ("collection_started", None, &start),
        ("collection_chunk", None, &chunk),
        ("collection_committed", None, &commit),
    ];
    let (_, replay) = replay_ssh_history(&instance, prefix.into_iter())?;
    assert!(replay.collection_binding.is_some());
    let mut other_intent = intent.clone();
    let mut other_commit = commit.clone();
    let mut other_terminal = terminal.clone();
    let other_stage_key = json!("f".repeat(64));
    assert_ne!(intent["checkpoint"]["stage_key"], other_stage_key);
    other_intent["checkpoint"]["stage_key"] = other_stage_key.clone();
    other_terminal["checkpoint"]["stage_key"] = other_stage_key.clone();
    other_commit["checkpoint"]["stage_key"] = other_stage_key;
    let Err(error) = replay_ssh_history(
        &instance,
        [
            ("intent", None, &other_intent),
            ("receipt", None, &other_terminal),
            ("collection_started", None, &start),
            ("collection_chunk", None, &chunk),
            ("collection_committed", None, &other_commit),
        ]
        .into_iter(),
    ) else {
        panic!("collection must match the intent's stage key");
    };
    assert!(error
        .to_string()
        .contains("committed collection differs from the checkpoint stage key"));
    let barrier = json!({"collection_digest": digest});
    for (first, second, expected) in [
        (
            "candidate_rejected",
            "candidate_imported",
            "SSH candidate import follows a bound rejection",
        ),
        (
            "candidate_imported",
            "candidate_rejected",
            "SSH candidate rejection follows a successful import",
        ),
    ] {
        let records = prefix
            .into_iter()
            .chain([(first, None, &barrier), (second, None, &barrier)]);
        let Err(error) = replay_ssh_history(&instance, records) else {
            panic!("{second} must fail after {first}");
        };
        assert_eq!(error.to_string(), expected);
    }

    checkpoint["state"] = json!({"Staged": session});
    let rollback =
        json!({"checkpoint": checkpoint, "receipt": "local refusal", "cancelled": false});
    let records = prefix.into_iter().chain([("not_started", None, &rollback)]);
    let Err(error) = replay_ssh_history(&instance, records) else {
        panic!("not_started must fail after collection commit");
    };
    assert_eq!(
        error.to_string(),
        "SSH progress changes the committed collection checkpoint"
    );

    let cleanup = json!({
        "collection_digest": digest,
        "key": CleanupRequest::key_for(execution),
        "workspace": execution.workspace_id(),
        "receipt": "removed",
    });
    let mut legacy_commit = commit.clone();
    legacy_commit
        .as_object_mut()
        .context("collection commit")?
        .remove("staged_manifest_digest")
        .context("missing staged manifest digest")?;
    for (commit, expected_custody) in [
        (&commit, LaunchCustody::Cleaned),
        (&legacy_commit, LaunchCustody::Submitted),
    ] {
        let history = prefix.into_iter().take(4).chain([
            ("collection_committed", None, commit),
            ("before_import", None, &barrier),
            ("candidate_imported", None, &barrier),
            ("candidate_held", None, &barrier),
            ("before_cleanup", None, &barrier),
            ("cleanup_receipt", None, &cleanup),
        ]);
        let (intent, replay) = replay_ssh_history(&instance, history)?;
        assert_eq!(replay.launch_custody(&intent), expected_custody);
    }
    // Authenticate the receipt and the outer commit around inconsistent paths.
    // Replay must still run content validation, including for older commits.
    let changed_paths = vec!["workspace/src/lib.rs".to_owned()];
    let wrong_paths_manifest = CollectionReceipt::canonical_manifest_digest(
        EXECUTOR_PROTOCOL_VERSION,
        authority.collection_key(),
        execution,
        authority.policy_digest(),
        &patch,
        &changed_paths,
        &[],
    );
    let wrong_paths_bytes = serde_json::to_vec(&json!({
        "patch": [], "changed_paths": changed_paths, "outputs": [],
        "manifest_digest": wrong_paths_manifest,
    }))?;
    let wrong_paths_digest = json!(crate::artifacts::state_auth::sha256_hex(&wrong_paths_bytes));
    let wrong_paths_chunk = json!(wrong_paths_bytes);
    let mut unbound_commit = legacy_commit.clone();
    strip_collection_commit_authority(&mut unbound_commit)?;
    for (mut invalid_commit, message) in [
        (
            commit.clone(),
            "patch header paths do not exactly match changed_paths",
        ),
        (legacy_commit.clone(), "changed paths lack patch headers"),
        (unbound_commit, "changed paths lack patch headers"),
    ] {
        invalid_commit["digest"] = wrong_paths_digest.clone();
        let records = prefix.into_iter().take(3).chain([
            ("collection_chunk", None, &wrong_paths_chunk),
            ("collection_committed", None, &invalid_commit),
        ]);
        let Err(error) = replay_ssh_history(&instance, records) else {
            panic!("collection with inconsistent patch paths must fail replay");
        };
        assert!(error.to_string().contains(message), "{error:#}");
    }

    strip_collection_commit_authority(&mut legacy_commit)?;
    let legacy_history = prefix.into_iter().take(4).chain([
        ("collection_committed", None, &legacy_commit),
        ("before_import", None, &barrier),
        ("candidate_rejected", None, &barrier),
        ("before_import", None, &barrier),
        ("candidate_imported", None, &barrier),
        ("candidate_held", None, &barrier),
        ("before_cleanup", None, &barrier),
        ("cleanup_receipt", None, &cleanup),
    ]);
    let (_, replay) = replay_ssh_history(&instance, legacy_history)?;
    assert!(replay.imported && replay.cleaned);
    assert!(!replay.rejected);

    let mut keyed_intent = intent.clone();
    keyed_intent["checkpoint"] = terminal["checkpoint"].clone();
    keyed_intent["checkpoint"]["state"]["Terminal"]["cleanup_key"] = cleanup["key"].clone();
    let mut wrong_cleanup = cleanup.clone();
    wrong_cleanup["key"] = json!("0".repeat(64));
    assert_ne!(cleanup["key"], wrong_cleanup["key"]);
    for (receipt, valid) in [(&cleanup, true), (&wrong_cleanup, false)] {
        // Keyless progress and a legacy commit cannot erase the intent's key.
        let history = [("intent", None, &keyed_intent)]
            .into_iter()
            .chain(prefix.into_iter().skip(1).take(3))
            .chain([
                ("collection_committed", None, &legacy_commit),
                ("candidate_imported", None, &barrier),
                ("candidate_held", None, &barrier),
                ("before_cleanup", None, &barrier),
                ("cleanup_receipt", None, receipt),
            ]);
        let result = replay_ssh_history(&instance, history);
        if valid {
            let (intent, replay) = result?;
            assert_eq!(replay.launch_custody(&intent), LaunchCustody::Submitted);
        } else {
            let Err(error) = result else {
                panic!("cleanup must match the key observed in the intent");
            };
            assert_eq!(
                error.to_string(),
                "SSH cleanup receipt differs from checkpoint cleanup key"
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_cleanup_receipt_requires_trusted_stage_request() -> Result<()> {
    for valid_key in [true, false] {
        let (fixture, source) = cleaned_candidate_fixture()?;
        let (mut fixture, journal) = copy_cleanup_history(fixture, source, |phase, payload| {
            if phase == "collection_committed" {
                strip_collection_commit_authority(payload)?;
            }
            if phase == "cleanup_receipt" && !valid_key {
                let wrong_key = json!("0".repeat(64));
                assert_ne!(payload["key"], wrong_key);
                payload["key"] = wrong_key;
            }
            Ok(())
        })?;
        assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::Submitted);
        drop(journal);

        let calls = fixture.transport.call_counts();
        let timeout = fixture.command.timeout;
        fixture.command.timeout = Duration::MAX;
        let cancellation = ProcessCancellation::new();
        let error = fixture.dispatch(&cancellation).unwrap_err();
        assert_eq!(error.root_cause().to_string(), DEADLINE_OVERFLOW);
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted)
        );
        assert_eq!(fixture.transport.call_counts(), calls);

        fixture.command.timeout = timeout;
        fixture.coordinator.state.lock().unwrap().fail_recapture = true;
        let error = fixture.dispatch(&cancellation).unwrap_err();
        if valid_key {
            assert!(terminal_cleanup_confirmed(&error), "{error:#}");
            assert_eq!(
                error.root_cause().to_string(),
                "injected local recapture failure"
            );
        } else {
            assert_eq!(
                error.downcast_ref::<LaunchCustody>(),
                Some(&LaunchCustody::Submitted)
            );
            assert_eq!(
                error.root_cause().to_string(),
                "SSH cleanup receipt key differs from the restored execution"
            );
        }
        assert_eq!(&fixture.transport.call_counts()[1..], &calls[1..]);
        assert_eq!(
            journal_launch_custody(&fixture.journal())?,
            LaunchCustody::Submitted
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn matching_wrong_checkpoint_and_receipt_keys_preserve_submitted_custody() -> Result<()> {
    let (fixture, source) = cleaned_candidate_fixture()?;
    let wrong_key = json!("0".repeat(64));
    let (fixture, journal) = copy_cleanup_history(fixture, source, |phase, payload| {
        if phase == "collection_committed" {
            assert!(payload["collection_binding"].is_object());
            let stored = &mut payload["checkpoint"]["state"]["Collected"]["cleanup_key"];
            assert_ne!(*stored, wrong_key);
            *stored = wrong_key.clone();
        }
        if phase == "cleanup_receipt" {
            assert_ne!(payload["key"], wrong_key);
            payload["key"] = wrong_key.clone();
        }
        Ok(())
    })?;
    assert_invalid_cleanup_preserves_submitted_custody(
        fixture,
        journal,
        "SSH committed collection cleanup key differs from execution",
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn self_consistent_cleanup_for_a_different_execution_preserves_submitted_custody() -> Result<()> {
    let (fixture, source) = cleaned_candidate_fixture()?;
    let stage = fixture.transport.0.lock().unwrap().stages[0].stage.clone();
    let earlier_transport = FakeTransport::default();
    earlier_transport.0.lock().unwrap().stage_identity = Some((
        SessionId::new("earlier-session")?,
        WorkspaceId::new("earlier-workspace")?,
    ));
    let Effect::Confirmed(staged) = SshExecutor::new(target(), earlier_transport).stage(stage)?
    else {
        bail!("fixture did not stage the earlier execution");
    };
    let earlier_session = json!({
        "session": staged.session_id(),
        "workspace": staged.workspace_id(),
        "launch_key": derive_staged_key(&staged, staged.launch_spec().digest()),
    });
    let earlier_process = json!({
        "session": earlier_session,
        "pid": 42,
        "pgid": 42,
        "start": "start-42",
    });
    let mut observed = [false; 4];
    // Keep the authenticated collection and cleanup receipt for the original
    // execution while recording a different execution during launch progress.
    let (fixture, journal) = copy_cleanup_history(fixture, source, |phase, payload| {
        if matches!(phase, "before_effect" | "receipt") {
            let state = &mut payload["checkpoint"]["state"];
            for (seen, (name, replacement)) in observed.iter_mut().zip([
                ("Staged", &earlier_session),
                ("Submitted", &earlier_session),
                ("Running", &earlier_process),
                ("Terminal", &earlier_process),
            ]) {
                if let Some(identity) = state.get_mut(name) {
                    *identity = replacement.clone();
                    *seen = true;
                }
            }
        }
        Ok(())
    })?;
    assert_eq!(observed, [true; 4]);
    let Err(error) = replay_journal(&journal) else {
        panic!("replay accepted cleanup for a different execution");
    };
    assert_eq!(
        error.to_string(),
        "SSH history checkpoint changes its execution lineage"
    );
    drop(journal);
    assert_eq!(
        pre_trust_launch_custody(&fixture.repo, &fixture.identity().journal_id()?),
        LaunchCustody::Submitted
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn invalid_collection_manifest_digest_preserves_submitted_custody() -> Result<()> {
    for (invalid_digest, message) in [
        ("g", "must be exactly 64 lowercase hexadecimal characters"),
        (
            "0",
            "collection manifest digest does not bind the complete receipt",
        ),
    ] {
        let (fixture, source) = cleaned_candidate_fixture()?;
        let mut chunks = source
            .records()
            .iter()
            .filter(|record| record.phase == "collection_chunk");
        let chunk = chunks.next().context("missing collection chunk")?;
        assert!(chunks.next().is_none(), "fixture must fit in one chunk");
        let bytes = collection_chunk_bytes(&chunk.payload)?;
        let mut collection: Value = serde_json::from_slice(&bytes)?;
        let tampered = json!(invalid_digest.repeat(64));
        assert_ne!(collection["manifest_digest"], tampered);
        collection["manifest_digest"] = tampered;
        let bytes = serde_json::to_vec(&collection)?;
        let digest = json!(crate::artifacts::state_auth::sha256_hex(&bytes));
        let (fixture, journal) = copy_cleanup_history(fixture, source, |phase, payload| {
            if phase == "collection_chunk" {
                *payload = json!(bytes);
            } else if phase == "collection_committed" {
                payload["digest"] = digest.clone();
            } else if let Some(collection_digest) = payload.get_mut("collection_digest") {
                *collection_digest = digest.clone();
            }
            Ok(())
        })?;

        let Err(error) = replay_journal(&journal) else {
            panic!("replay must reject the invalid collection manifest digest");
        };
        assert!(
            error.root_cause().to_string().contains(message),
            "{error:#}"
        );
        drop(journal);
        assert_eq!(
            pre_trust_launch_custody(&fixture.repo, &fixture.identity().journal_id()?),
            LaunchCustody::Submitted
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn self_consistent_cleanup_for_a_different_stage_preserves_submitted_custody() -> Result<()> {
    let (fixture, source) = cleaned_candidate_fixture()?;
    let other_stage_key = {
        let transport = fixture.transport.0.lock().unwrap();
        let stage = &transport.stages[0].stage;
        let mut entries = stage.manifest().entries().to_vec();
        let prompt = entries
            .iter_mut()
            .find(|entry| entry.purpose() == ManifestPurpose::Prompt)
            .context("missing staged prompt")?;
        *prompt = ManifestEntry::input_file(
            prompt.path().clone(),
            ManifestPurpose::Prompt,
            b"different stage input".to_vec(),
        )?;
        let manifest = InputManifest::new(entries)?;
        let other_stage = StageRequest::new(
            stage.identity().clone(),
            manifest,
            stage.launch_spec().clone(),
            stage.collection_authority().policy().clone(),
        )?;
        assert_ne!(other_stage.manifest().digest(), stage.manifest().digest());
        assert_ne!(other_stage.key(), stage.key());
        json!(other_stage.key())
    };
    // Preserve the matching collection, launch identity and cleanup receipt.
    // All signed checkpoint references now identify a different frozen stage.
    let (fixture, journal) = copy_cleanup_history(fixture, source, |_, payload| {
        if let Some(checkpoint) = payload.get_mut("checkpoint") {
            checkpoint["stage_key"] = other_stage_key.clone();
        }
        Ok(())
    })?;
    let Err(error) = replay_journal(&journal) else {
        panic!("a cleanup receipt for a different stage must be rejected");
    };
    assert!(error
        .to_string()
        .contains("committed collection differs from the checkpoint stage key"));
    drop(journal);
    assert_eq!(
        pre_trust_launch_custody(&fixture.repo, &fixture.identity().journal_id()?),
        LaunchCustody::Submitted
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn bound_collection_without_cleanup_key_preserves_submitted_custody() -> Result<()> {
    let (fixture, source) = cleaned_candidate_fixture()?;
    let (fixture, journal) = copy_cleanup_history(fixture, source, |phase, payload| {
        if phase == "collection_committed" {
            assert!(payload["collection_binding"].is_object());
            payload["checkpoint"]["state"]["Collected"]
                .as_object_mut()
                .context("collected process")?
                .remove("cleanup_key")
                .context("missing current cleanup key")?;
        }
        Ok(())
    })?;
    assert_invalid_cleanup_preserves_submitted_custody(
        fixture,
        journal,
        "SSH committed collection with binding lacks a cleanup key",
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn prelaunch_progress_after_committed_collection_preserves_submitted_custody() -> Result<()> {
    for phase in ["before_effect", "receipt", "not_started"] {
        for cleaned in [false, true] {
            let (fixture, mut journal) = if cleaned {
                cleaned_candidate_fixture()?
            } else {
                let (fixture, journal, _) = cleanup_receipt_fixture(true)?;
                (fixture, journal)
            };
            let intent: Intent = serde_json::from_value(journal.records()[0].payload.clone())?;
            assert!(!intent.checkpoint.may_have_launched());
            append_remote(
                &mut journal,
                phase,
                None,
                &Progress {
                    checkpoint: intent.checkpoint,
                    receipt: "trailing prelaunch checkpoint".into(),
                    cancelled: true,
                },
            )?;
            assert_invalid_cleanup_preserves_submitted_custody(
                fixture,
                journal,
                "SSH progress changes the committed collection checkpoint",
            );
        }
    }
    Ok(())
}

#[test]
fn legacy_not_started_rollbacks_before_collection() -> Result<()> {
    let identity = SshDispatchIdentity {
        run_id: "run".into(),
        assignment_id: "assignment".into(),
        worker_id: None,
        attempt: NonZeroU32::new(1).unwrap(),
    };
    let instance = identity.journal_id()?;
    let checkpoint = json!({
        "binding": {"run_id": "run", "assignment_id": "assignment", "attempt": 1, "nonce": "nonce"},
        "stage_key": "0".repeat(64), "state": "Prepared",
    });
    let intent = serde_json::to_value(Intent {
        identity,
        selection: ExecutorSelection::ssh(target()),
        command_digest: "1".repeat(64),
        scopes: vec![PathBuf::from("src")],
        checkpoint: SupervisedCheckpoint::deserialize(&checkpoint)?,
        quota_attempt: None,
        termination: DurableTermination {
            term_grace_ms: 100,
            kill_wait_ms: 100,
        },
    })?;
    let progress = |state| {
        let mut checkpoint = checkpoint.clone();
        checkpoint["state"] = state;
        json!({"checkpoint": checkpoint, "receipt": "test progress", "cancelled": false})
    };
    let session =
        json!({"session": "session", "workspace": "workspace", "launch_key": "2".repeat(64)});
    let mut other_session = session.clone();
    other_session["session"] = json!("other-session");
    let staged = progress(json!({"Staged": session}));
    let submitted = progress(json!({"Submitted": session}));
    let uncertain = progress(json!("StageUncertain"));
    let prepared = progress(json!("Prepared"));
    let other_staged = progress(json!({"Staged": other_session}));
    let cancelled = progress(json!("Cancelled"));
    for (previous, phase, next, allowed) in [
        (&uncertain, "not_started", &prepared, true),
        (&uncertain, "receipt", &prepared, false),
        (&uncertain, "before_effect", &prepared, false),
        (&uncertain, "receipt", &staged, true),
        (&staged, "receipt", &uncertain, false),
        (&staged, "receipt", &cancelled, true),
        (&cancelled, "receipt", &staged, false),
        (&submitted, "receipt", &cancelled, false),
        (&submitted, "not_started", &staged, true),
        (&submitted, "not_started", &other_staged, false),
        (&submitted, "receipt", &staged, false),
        (&submitted, "before_effect", &staged, false),
    ] {
        let replay = replay_ssh_history(
            &instance,
            [
                ("intent", None, &intent),
                ("before_effect", None, previous),
                (phase, None, next),
            ]
            .into_iter(),
        );
        if allowed {
            let (_, replay) = replay?;
            assert_eq!(
                replay.checkpoint,
                Some(SupervisedCheckpoint::deserialize(&next["checkpoint"])?)
            );
        } else {
            let Err(error) = replay else {
                panic!("{phase} must reject the checkpoint rollback");
            };
            assert_eq!(
                error.to_string(),
                "SSH history regresses launch checkpoint progress"
            );
        }
    }
    let collected = progress(json!({"Collected": {
        "session": session, "pid": 1, "pgid": 1, "start": "start",
    }}));
    let collection = serde_json::to_vec(&json!({
        "patch": [], "changed_paths": [], "outputs": [],
        "manifest_digest": Digest::for_bytes(b"legacy rollback collection"),
    }))?;
    let start = json!({});
    let commit = json!({
        "digest": crate::artifacts::state_auth::sha256_hex(&collection),
        "chunks": 1, "checkpoint": collected["checkpoint"],
    });
    let chunk = json!(collection);
    let terminal = progress(json!({"Terminal": {
        "session": session, "pid": 1, "pgid": 1, "start": "start",
    }}));
    let prefix = [
        ("intent", None, &intent),
        ("receipt", None, &terminal),
        ("collection_started", None, &start),
        ("collection_chunk", None, &chunk),
        ("collection_committed", None, &commit),
    ];
    assert!(replay_ssh_history(&instance, prefix.into_iter())?
        .1
        .collection_digest
        .is_some());
    for phase in ["receipt", "before_effect", "not_started"] {
        let Err(error) = replay_ssh_history(
            &instance,
            prefix.into_iter().chain([(phase, None, &prepared)]),
        ) else {
            panic!("{phase} must reject a prelaunch rollback after collection");
        };
        assert_eq!(
            error.to_string(),
            "SSH progress changes the committed collection checkpoint"
        );
    }
    Ok(())
}

fn collection_start_test_intent() -> Result<(String, Value)> {
    let identity = SshDispatchIdentity {
        run_id: "run".into(),
        assignment_id: "assignment".into(),
        worker_id: None,
        attempt: NonZeroU32::new(1).unwrap(),
    };
    let instance = identity.journal_id()?;
    let checkpoint = json!({
        "binding": {"run_id": "run", "assignment_id": "assignment", "attempt": 1, "nonce": "nonce"},
        "stage_key": "0".repeat(64), "state": "Prepared",
    });
    let intent = serde_json::to_value(Intent {
        identity,
        selection: ExecutorSelection::ssh(target()),
        command_digest: "1".repeat(64),
        scopes: vec![PathBuf::from("src")],
        checkpoint: SupervisedCheckpoint::deserialize(&checkpoint)?,
        quota_attempt: None,
        termination: DurableTermination {
            term_grace_ms: 100,
            kill_wait_ms: 100,
        },
    })?;
    Ok((instance, intent))
}

#[test]
fn legacy_prelaunch_cancellation_replay_requires_submitted_and_eligible_progress() -> Result<()> {
    let (instance, intent) = collection_start_test_intent()?;
    let session =
        json!({"session": "session", "workspace": "workspace", "launch_key": "2".repeat(64)});
    let progress = |state, receipt: &str, cancelled| {
        let mut checkpoint = intent["checkpoint"].clone();
        checkpoint["state"] = state;
        json!({"checkpoint": checkpoint, "receipt": receipt, "cancelled": cancelled})
    };
    let submitted = progress(json!({"Submitted": session}), "intent", false);
    let running = progress(
        json!({"Running": {"session": session, "pid": 1, "pgid": 1, "start": "start"}}),
        "launched",
        false,
    );
    let replay = |running_before_cancel: bool, phase: &str, cancellation: &Value| {
        replay_ssh_history(
            &instance,
            [
                ("intent", None, &intent),
                ("before_effect", None, &submitted),
            ]
            .into_iter()
            .chain(running_before_cancel.then_some(("receipt", None, &running)))
            .chain([(phase, None, cancellation)]),
        )
    };
    for (phase, receipt) in [
        ("receipt", "CancelledBeforeLaunch"),
        ("receipt", "prelaunch refusal: deadline expired"),
        ("before_effect", "cancelled stage cleanup intent"),
        ("receipt", "cancelled stage cleanup confirmed: removed"),
    ] {
        let cancellation = progress(json!("Cancelled"), receipt, true);
        let (intent, replay) = replay(false, phase, &cancellation)?;
        assert_eq!(replay.launch_custody(&intent), LaunchCustody::NotStarted);
        assert!(replay.cancelled);
        assert_eq!(replay.last_receipt, receipt);
        assert_eq!(
            replay.discard_required,
            receipt == "cancelled stage cleanup intent"
        );
        assert!(replay.predecessor_stage_for_discard().is_none());
        assert_eq!(
            replay.stage_discarded,
            receipt == "cancelled stage cleanup confirmed: removed"
        );
    }

    for (running_before_cancel, receipt, cancelled) in [
        (true, "CancelledBeforeLaunch", true),
        (false, "CancelledBeforeLaunch", false),
        (false, "CancelledBeforeLaunch extra", true),
        (false, "prelaunch refusal:missing space", true),
    ] {
        let cancellation = progress(json!("Cancelled"), receipt, cancelled);
        let Err(error) = replay(running_before_cancel, "receipt", &cancellation) else {
            panic!("accepted invalid cancellation: running={running_before_cancel}, {receipt} ({cancelled})");
        };
        assert_eq!(
            error.to_string(),
            "SSH history regresses launch checkpoint progress"
        );
    }
    let cancellation = progress(json!("Cancelled"), "CancelledBeforeLaunch", true);
    let Err(error) = replay(false, "other_progress", &cancellation) else {
        panic!("accepted cancellation in an unknown phase");
    };
    assert_eq!(
        error.to_string(),
        "unknown SSH journal phase: other_progress"
    );
    Ok(())
}

#[test]
fn replay_rejects_stage_discard_confirmation_without_cancellation_evidence() -> Result<()> {
    let (instance, intent) = collection_start_test_intent()?;
    for (phase, cancelled, state) in [
        ("receipt", false, json!("Cancelled")),
        ("not_started", true, json!("Cancelled")),
        (
            "receipt",
            true,
            json!({"Submitted": {
                "session": "session", "workspace": "workspace", "launch_key": "2".repeat(64),
            }}),
        ),
    ] {
        let mut checkpoint = intent["checkpoint"].clone();
        checkpoint["state"] = state;
        let progress = json!({
            "checkpoint": checkpoint,
            "receipt": "cancelled stage cleanup confirmed: removed",
            "cancelled": cancelled,
        });
        let Err(error) = replay_ssh_history(
            &instance,
            [("intent", None, &intent), (phase, None, &progress)].into_iter(),
        ) else {
            panic!("unverified discard confirmation suppressed cleanup: {phase} {progress}");
        };
        assert_eq!(
            error.to_string(),
            "SSH stage discard confirmation lacks cancellation evidence"
        );
    }
    Ok(())
}

#[test]
fn collection_start_rejects_prelaunch_checkpoint() -> Result<()> {
    let (instance, intent) = collection_start_test_intent()?;
    let start = json!({});
    let mut staged = intent["checkpoint"].clone();
    staged["state"] = json!({"Staged": {
        "session": "session", "workspace": "workspace", "launch_key": "2".repeat(64),
    }});
    let progress = json!({"checkpoint": staged, "receipt": "staged", "cancelled": false});
    for before in [None, Some(("receipt", None, &progress))] {
        let records = [("intent", None, &intent)]
            .into_iter()
            .chain(before)
            .chain([("collection_started", None, &start)]);
        let Err(error) = replay_ssh_history(&instance, records) else {
            panic!("collection must require a terminal or collected checkpoint");
        };
        assert_eq!(
            error.to_string(),
            "SSH collection starts before a terminal or collected checkpoint"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn collection_start_from_submitted_or_running_preserves_submitted_custody() -> Result<()> {
    for state in ["Submitted", "Running"] {
        let (fixture, source) = cleaned_candidate_fixture()?;
        let mut changed = false;
        let (fixture, journal) = copy_cleanup_history(fixture, source, |phase, payload| {
            if matches!(phase, "before_effect" | "receipt" | "not_started") {
                let checkpoint_state = &mut payload["checkpoint"]["state"];
                if let Some(process) = checkpoint_state
                    .get("Running")
                    .or_else(|| checkpoint_state.get("Terminal"))
                    .cloned()
                {
                    *checkpoint_state = if state == "Submitted" {
                        json!({"Submitted": process["session"]})
                    } else {
                        json!({"Running": process})
                    };
                    changed = true;
                }
            }
            Ok(())
        })?;
        assert!(changed, "missing process checkpoint");
        assert_invalid_cleanup_preserves_submitted_custody(
            fixture,
            journal,
            "SSH collection starts before a terminal or collected checkpoint",
        );
    }
    Ok(())
}

#[test]
fn collection_start_accepts_terminal_or_collected_checkpoint() -> Result<()> {
    let (instance, intent) = collection_start_test_intent()?;
    let session =
        json!({"session": "session", "workspace": "workspace", "launch_key": "2".repeat(64)});
    let start = json!({});
    for state in ["Terminal", "Collected"] {
        let mut checkpoint = intent["checkpoint"].clone();
        checkpoint["state"] = json!({state: {
            "session": session, "pid": 1, "pgid": 1, "start": "start",
        }});
        let progress =
            json!({"checkpoint": checkpoint, "receipt": "ready to collect", "cancelled": false});
        let (intent, replay) = replay_ssh_history(
            &instance,
            [
                ("intent", None, &intent),
                ("receipt", None, &progress),
                ("collection_started", None, &start),
            ]
            .into_iter(),
        )?;
        assert_eq!(replay.launch_custody(&intent), LaunchCustody::Submitted);
    }
    Ok(())
}

#[test]
fn interrupted_collection_retains_chunks_and_blocks_checkpoint_rollback() -> Result<()> {
    let (instance, intent) = collection_start_test_intent()?;
    let session =
        json!({"session": "session", "workspace": "workspace", "launch_key": "2".repeat(64)});
    let mut checkpoint = intent["checkpoint"].clone();
    checkpoint["state"] = json!({"Terminal": {
        "session": session, "pid": 1, "pgid": 1, "start": "start",
    }});
    let terminal = json!({"checkpoint": checkpoint, "receipt": "terminal", "cancelled": false});
    let interrupted =
        json!({"checkpoint": checkpoint, "receipt": "collection interrupted", "cancelled": true});
    checkpoint["state"] = json!({"Staged": session});
    let rollback = json!({"checkpoint": checkpoint, "receipt": "local refusal", "cancelled": true});
    let start = json!({});
    let chunk = json!([1, 2, 3]);
    let prefix = [
        ("intent", None, &intent),
        ("receipt", None, &terminal),
        ("collection_started", None, &start),
        ("collection_chunk", None, &chunk),
        ("receipt", None, &interrupted),
    ];
    let (_, replay) = replay_ssh_history(&instance, prefix.into_iter())?;
    assert!(replay.cancelled);
    assert!(replay.collection.is_none());
    assert_eq!(replay.pending_collection, Some((vec![1, 2, 3], 1)));

    checkpoint["state"] = json!("Cancelled");
    let cancellation = json!({
        "checkpoint": checkpoint, "receipt": "CancelledBeforeLaunch", "cancelled": true,
    });
    for (phase, progress) in [("not_started", &rollback), ("receipt", &cancellation)] {
        let records = prefix.into_iter().chain([(phase, None, progress)]);
        let Err(error) = replay_ssh_history(&instance, records) else {
            panic!("the retained collection prefix must bar checkpoint rollback");
        };
        assert_eq!(
            error.to_string(),
            "SSH progress changes the checkpoint during an active collection"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn progress_regressions_before_collection_preserve_submitted_custody() -> Result<()> {
    for (phase, regress_to_submitted) in [("not_started", false), ("receipt", true)] {
        let fixture = Fixture::new();
        fixture.transport.0.lock().unwrap().lost_collect = true;
        assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
        let mut journal = fixture.journal();
        let checkpoint = if regress_to_submitted {
            let submitted = journal
                .records()
                .iter()
                .find(|record| {
                    record.payload["checkpoint"]["state"]
                        .get("Submitted")
                        .is_some()
                })
                .context("missing submitted checkpoint")?;
            Progress::deserialize(&submitted.payload)?.checkpoint
        } else {
            Intent::deserialize(&journal.records()[0].payload)?.checkpoint
        };
        append_remote(
            &mut journal,
            phase,
            None,
            &Progress {
                checkpoint,
                receipt: "regressed launch checkpoint".into(),
                cancelled: false,
            },
        )?;
        assert_invalid_cleanup_preserves_submitted_custody(
            fixture,
            journal,
            "SSH history regresses launch checkpoint progress",
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn timeout_overflow_fails_closed_after_collection_chunk_outside_collection() -> Result<()> {
    let (fixture, mut journal) = cleaned_candidate_fixture()?;
    append_remote(&mut journal, "collection_chunk", None, &[7_u8])?;
    assert_invalid_cleanup_preserves_submitted_custody(
        fixture,
        journal,
        "SSH collection chunk outside an active collection",
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn timeout_overflow_fails_closed_after_collection_start_after_cleanup() -> Result<()> {
    let (fixture, mut journal) = cleaned_candidate_fixture()?;
    append_remote(&mut journal, "collection_started", None, &json!({}))?;
    assert_invalid_cleanup_preserves_submitted_custody(
        fixture,
        journal,
        "SSH collection started after terminal cleanup",
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn timeout_overflow_fails_closed_after_unknown_journal_phase() -> Result<()> {
    let (fixture, mut journal) = cleaned_candidate_fixture()?;
    append_remote(&mut journal, "unknown_phase", None, &json!({}))?;
    assert_invalid_cleanup_preserves_submitted_custody(
        fixture,
        journal,
        "unknown SSH journal phase: unknown_phase",
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn timeout_overflow_with_confirmed_absent_journal_has_no_launch_custody() -> Result<()> {
    let mut fixture = Fixture::new();
    let auth = repository_auth_writer(&fixture.repo)?.into_authenticator()?;
    let journal_id = fixture.identity().journal_id()?;
    assert!(RemoteJournal::instance_is_absent(&auth, &journal_id)?);
    fixture.command.timeout = Duration::MAX;
    let calls = fixture.transport.call_counts();

    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();

    assert_eq!(error.root_cause().to_string(), DEADLINE_OVERFLOW);
    assert!(error.downcast_ref::<LaunchCustody>().is_none());
    assert!(RemoteJournal::instance_is_absent(&auth, &journal_id)?);
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[cfg(unix)]
#[test]
fn placement_mismatch_preserves_submitted_journal_custody() -> Result<()> {
    let mut fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let cancellation = ProcessCancellation::new();
    assert!(fixture.dispatch(&cancellation).is_err());
    assert_eq!(
        journal_launch_custody(&fixture.journal())?,
        LaunchCustody::Submitted
    );
    let calls = fixture.transport.call_counts();

    fixture.bind_other_assignment();
    let error = fixture.dispatch(&cancellation).unwrap_err();
    assert!(format!("{error:#}").contains("peer placement runtime or assignment binding mismatch"));
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(launch_may_have_started(&error));
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[cfg(unix)]
#[test]
fn placement_mismatch_with_confirmed_absent_journal_has_no_launch_custody() -> Result<()> {
    let mut fixture = Fixture::new();
    let auth = repository_auth_writer(&fixture.repo)?.into_authenticator()?;
    let journal_id = fixture.identity().journal_id()?;
    assert!(RemoteJournal::instance_is_absent(&auth, &journal_id)?);

    fixture.bind_other_assignment();
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert_eq!(
        error.to_string(),
        "peer placement runtime or assignment binding mismatch; no fallback"
    );
    assert!(!launch_may_have_started(&error));
    assert!(RemoteJournal::instance_is_absent(&auth, &journal_id)?);
    assert_eq!(fixture.transport.call_counts(), [0; 9]);
    Ok(())
}

#[test]
fn placement_mismatch_with_uninspectable_key_fails_closed() -> Result<()> {
    struct UnexpectedDispatch;

    impl HostDispatch for UnexpectedDispatch {
        fn validate_trust(&self) -> Result<()> {
            panic!("placement mismatch reached the trust check");
        }

        fn dispatch(
            &self,
            _: &Path,
            _: SshDispatchIdentity,
            _: &[PathBuf],
            _: &ExternalAgentCommand,
            _: &ProcessCancellation,
            _: &dyn Fn() -> Result<()>,
            _: &dyn Fn(QuotaAttempt) -> Result<()>,
            _: &std::cell::Cell<LaunchCustody>,
        ) -> Result<ExternalAgentRun> {
            panic!("placement mismatch reached the transport dispatch");
        }
    }

    let temp = tempfile::tempdir()?;
    let missing_repo = temp.path().join("missing-repository");
    let identity = SshDispatchIdentity {
        run_id: "run-7".into(),
        assignment_id: "assignment-4".into(),
        worker_id: None,
        attempt: NonZeroU32::MIN,
    };
    let host = SupervisedSshHost {
        selection: ExecutorSelection::ssh(target()),
        dispatch: Arc::new(UnexpectedDispatch),
        peer_admission: None,
        peer_assignment: Some(PeerAssignmentRequest {
            peer_id: target().host_id.as_str().into(),
            runtime: "codex".into(),
            role_category: RoleCategory::NonDelegatingTerminalWorker,
            assignment_id: identity.assignment_id.clone(),
            worker_id: None,
        }),
        peer_capacity_probe: None,
    };
    let mut command = ExternalAgentCommand::codex(
        "unused",
        temp.path(),
        temp.path().join("prompt"),
        temp.path().join("log"),
        temp.path().join("result"),
        Duration::from_secs(60),
    );
    command.invocation = crate::external_agent::ExternalAgentInvocation::ClaudeCode;
    let error = host
        .dispatch(
            &missing_repo,
            identity,
            &[],
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();

    assert!(format!("{error:#}").contains("peer placement runtime or assignment binding mismatch"));
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(launch_may_have_started(&error));
    assert!(!missing_repo.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn pre_trust_unauthenticated_paths_fail_closed_without_creating_state() -> Result<()> {
    let fixture = Fixture::new();
    let missing_repo = fixture._temp.path().join("missing-repository");
    let non_repo = fixture._temp.path().join("non-repository");
    fs::create_dir(&non_repo)?;
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;

    for repo in [&missing_repo, &non_repo] {
        let error = fixture
            .dispatch_from(repo, &ProcessCancellation::new())
            .unwrap_err();
        assert_submitted_trust_refusal(&error);
    }
    assert!(!missing_repo.try_exists()?);
    assert_eq!(fs::read_dir(non_repo)?.count(), 0);
    assert_eq!(fixture.transport.call_counts(), [0; 9]);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pre_trust_linked_worktree_missing_git_file_preserves_submitted_custody() -> Result<()> {
    let fixture = Fixture::new();
    let repo = Repository::open(&fixture.repo)?;
    let tree = repo.find_tree(repo.index()?.write_tree()?)?;
    let signature = git2::Signature::now("mars test", "mars-test@example.invalid")?;
    repo.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])?;
    let linked = fixture._temp.path().join("linked");
    repo.worktree("linked", &linked, None)?;

    let cancellation = ProcessCancellation::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let error = fixture.dispatch_from(&linked, &cancellation).unwrap_err();
    assert!(launch_may_have_started(&error), "{error:#}");
    assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
    let calls = fixture.transport.call_counts();
    let before = phases(&fixture.repo);

    let git_file = linked.join(".git");
    fs::remove_file(&git_file)?;
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;
    assert!(repository_authenticator_key_only(&linked).is_err());
    let error = fixture.dispatch_from(&linked, &cancellation).unwrap_err();
    assert_submitted_trust_refusal(&error);
    assert!(!git_file.try_exists()?);
    assert_eq!(phases(&fixture.repo), before);
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pre_trust_missing_git_head_preserves_submitted_custody() -> Result<()> {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(launch_may_have_started(&error), "{error:#}");
    let journal = fixture.journal();
    assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::Submitted);
    let instance = journal.root().path().join(journal.instance_id());
    assert!(instance.is_dir());
    drop(journal);
    let before = phases(&fixture.repo);

    fs::remove_file(fixture.repo.join(".git/HEAD"))?;
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;
    assert!(repository_authenticator_key_only(&fixture.repo).is_err());
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(
        format!("{error:#}").contains("SSH trust configuration is unavailable or no longer valid"),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(launch_may_have_started(&error));
    assert!(instance.is_dir());
    assert_eq!(phases(&fixture.repo), before);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert!(observed.statuses.is_empty());
    assert_eq!(observed.cleanups, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
fn migrate_lost_launch(fixture: &Fixture) -> Result<(RepositoryStateSelection, PathBuf)> {
    migrate_ssh_history(fixture, LaunchCustody::Submitted, || {
        fixture.transport.0.lock().unwrap().lost_launch = true;
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(launch_may_have_started(&error), "{error:#}");
        assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
        Ok(())
    })
}

#[cfg(target_os = "linux")]
fn migrate_ssh_history(
    fixture: &Fixture,
    custody: LaunchCustody,
    seed: impl FnOnce() -> Result<()>,
) -> Result<(RepositoryStateSelection, PathBuf)> {
    use crate::state_migration::{migrate_repository_state, StateMigrationStatus};
    use std::os::unix::fs::PermissionsExt;

    let base = fs::canonicalize(fixture._temp.path())?;
    let control = SafeRoot::open_or_create(base.join("control"))?;
    let registry = base.join("registry");
    let load_selection = |name: &str, repository_state_root| -> Result<RepositoryStateSelection> {
        let config = base.join(name);
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: base.join("machine-state"),
                repository_state_root,
                roots: Vec::new(),
                supervisor_worktree_root: None,
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        Ok(RepositoryStateSelection::load(&config)?.with_test_registry(registry.clone()))
    };
    let legacy = load_selection("legacy-global.json", None)?;
    let instance = with_test_repository_state_selection(legacy, || -> Result<String> {
        seed()?;
        let journal = fixture.journal();
        assert_eq!(journal_launch_custody(&journal)?, custody);
        Ok(journal.instance_id().to_owned())
    })?;

    let selection = load_selection("machine-global.json", Some(control.path().to_owned()))?;
    let head = with_test_repository_state_selection(selection.clone(), || -> Result<PathBuf> {
        assert_eq!(
            migrate_repository_state(&fixture.repo, true)?.status,
            StateMigrationStatus::Applied
        );
        assert_eq!(
            fs::symlink_metadata(fixture.repo.join(".git/maco/state"))
                .unwrap_err()
                .kind(),
            ErrorKind::NotFound
        );
        let auth = repository_authenticator_key_only(&fixture.repo)?;
        assert!(auth.state_root().path().starts_with(control.path()));
        let journal = RemoteJournal::open_instance_read_only(auth, &instance)?;
        assert_eq!(journal_launch_custody(&journal)?, custody);
        Ok(journal
            .root()
            .path()
            .join(instance)
            .join(RemoteJournalSpec::HEAD_FILE_NAME))
    })?;
    Ok((selection, head))
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_submitted_prelaunch_refusal_migrates_and_resumes_stage_discard() -> Result<()> {
    let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
        return Ok(());
    };
    let fixture = Fixture::in_temp(temp);
    let (selection, _) = migrate_ssh_history(&fixture, LaunchCustody::NotStarted, || {
        // Leave a real write-ahead Submitted checkpoint without a remote launch.
        fixture.transport.0.lock().unwrap().not_started_launch = true;
        FAIL_PHASE.with(|slot| slot.replace(Some("not_started".into())));
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(format!("{error:#}").contains("publication failure: not_started"));
        assert!(launch_may_have_started(&error));
        let mut journal = fixture.journal();
        assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::Submitted);
        let submitted = journal.records().last().context("missing submission")?;
        assert_eq!(submitted.phase, "before_effect");
        let mut checkpoint = submitted.payload["checkpoint"].clone();
        assert!(checkpoint["state"].get("Submitted").is_some());

        // HEAD could persist these records and stop before confirming the discard.
        checkpoint["state"] = json!("Cancelled");
        for (phase, receipt) in [
            (
                "receipt",
                "prelaunch refusal: SSH assignment deadline expired before launch",
            ),
            ("before_effect", "cancelled stage cleanup intent"),
        ] {
            append_remote(
                &mut journal,
                phase,
                None,
                &json!({"checkpoint": checkpoint, "cancelled": true, "receipt": receipt}),
            )?;
        }
        Ok(())
    })?;

    with_test_repository_state_selection(selection, || -> Result<()> {
        let resumed = fixture
            .dispatch_with_admission(&|| panic!("migrated cancellation must not be readmitted"))
            .unwrap_err();
        let replayed = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(!launch_may_have_started(&replayed));
        for error in [resumed, replayed] {
            assert_eq!(
                error.to_string(),
                "SSH assignment deadline expired before launch"
            );
        }
        let journal = fixture.journal();
        let (intent, replay) = replay_journal(&journal)?;
        assert_eq!(replay.launch_custody(&intent), LaunchCustody::NotStarted);
        assert!(replay.cancelled && replay.stage_discarded);
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.stages.len(), 1);
        assert_eq!(observed.discards, observed.stages);
        assert!(observed.launches.is_empty());
        assert!(observed.statuses.is_empty());
        Ok(())
    })
}

#[cfg(unix)]
fn assert_submitted_trust_refusal(error: &anyhow::Error) {
    assert!(
        format!("{error:#}").contains("SSH trust configuration is unavailable or no longer valid"),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(launch_may_have_started(error));
}

#[cfg(target_os = "linux")]
#[test]
fn missing_registry_lock_preserves_submitted_custody_on_trust_refusal() -> Result<()> {
    let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
        return Ok(());
    };
    let fixture = Fixture::in_temp(temp);
    let (selection, head) = migrate_lost_launch(&fixture)?;
    let before = fs::read(&head)?;
    let calls = fixture.transport.call_counts();

    let lock = selection
        .registry_path()?
        .join("repository-state-registration-v1.lock");
    fs::remove_file(&lock)?;
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;
    with_test_repository_state_selection(selection, || -> Result<()> {
        let error = repository_authenticator_key_only(&fixture.repo)
            .err()
            .context("missing registration lock should block authentication")?;
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(ErrorKind::NotFound),
            "{error:#}"
        );
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert_submitted_trust_refusal(&error);
        Ok(())
    })?;
    assert!(!lock.exists());
    assert_eq!(fs::read(head)?, before);
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pre_trust_migrated_headless_repository_preserves_submitted_custody() -> Result<()> {
    let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
        return Ok(());
    };
    let fixture = Fixture::in_temp(temp);
    let (selection, head) = migrate_lost_launch(&fixture)?;
    let before = fs::read(&head)?;
    let calls = fixture.transport.call_counts();

    fs::remove_file(fixture.repo.join(".git/HEAD"))?;
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;
    with_test_repository_state_selection(selection, || {
        assert!(repository_authenticator_key_only(&fixture.repo).is_err());
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert_submitted_trust_refusal(&error);
    });
    assert_eq!(fs::read(head)?, before);
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pre_trust_subdirectory_dispatch_preserves_submitted_custody() -> Result<()> {
    let fixture = Fixture::new();
    let nested = fixture.repo.join("sub/nested");
    fs::create_dir_all(&nested)?;
    let cancellation = ProcessCancellation::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let error = fixture.dispatch_from(&nested, &cancellation).unwrap_err();
    assert!(launch_may_have_started(&error), "{error:#}");
    assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
    let calls = fixture.transport.call_counts();
    let before = phases(&fixture.repo);

    fs::remove_file(fixture.repo.join(".git/HEAD"))?;
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;
    assert!(repository_authenticator_key_only(&nested).is_err());
    let error = fixture.dispatch_from(&nested, &cancellation).unwrap_err();
    assert_submitted_trust_refusal(&error);
    assert_eq!(phases(&fixture.repo), before);
    assert_eq!(fixture.transport.call_counts(), calls);
    Ok(())
}

#[test]
fn post_launch_trust_tamper_refuses_with_submitted_custody() -> Result<()> {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(launch_may_have_started(&error), "{error:#}");
    let before = phases(&fixture.repo);

    fs::remove_file(fixture._temp.path().join("known_hosts"))?;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(
        format!("{error:#}").contains("SSH trust configuration is unavailable or no longer valid"),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(launch_may_have_started(&error));
    assert_eq!(phases(&fixture.repo), before);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert!(observed.statuses.is_empty());
    assert!(observed.discards.is_empty());
    assert_eq!(observed.cleanups, 0);
    Ok(())
}

#[test]
fn missing_first_record_preserves_submitted_custody_on_trust_refusal() -> Result<()> {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(launch_may_have_started(&error), "{error:#}");

    let journal = fixture.journal();
    let instance = journal.root().path().join(journal.instance_id());
    let submitted = journal
        .records()
        .iter()
        .filter(|record| record.phase == "before_effect")
        .find(|record| {
            serde_json::from_value::<Progress>(record.payload.clone())
                .unwrap()
                .checkpoint
                .may_have_launched()
        })
        .context("missing write-ahead launch record")?;
    let submitted_path = instance.join(format!("{:020}.json", submitted.sequence));
    drop(journal);

    let first = instance.join("00000000000000000001.json");
    fs::remove_file(&first)?;
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;
    let before = fs::read(&submitted_path)?;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(
        format!("{error:#}").contains("SSH trust configuration is unavailable or no longer valid"),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(launch_may_have_started(&error));
    assert!(!first.exists());
    assert_eq!(fs::read(submitted_path)?, before);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert!(observed.statuses.is_empty());
    assert_eq!(observed.cleanups, 0);
    Ok(())
}

#[test]
fn busy_submitted_journal_preserves_custody_on_trust_refusal() -> Result<()> {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(launch_may_have_started(&error), "{error:#}");

    let holder = fixture.journal();
    let before = phases(&fixture.repo);
    fs::remove_file(fixture._temp.path().join("known_hosts"))?;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(
        format!("{error:#}").contains("SSH trust configuration is unavailable or no longer valid"),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(launch_may_have_started(&error));
    assert_eq!(phases(&fixture.repo), before);
    drop(holder);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert!(observed.statuses.is_empty());
    assert!(observed.discards.is_empty());
    assert_eq!(observed.cleanups, 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn busy_journal_root_with_absent_instance_preserves_submitted_on_trust_refusal() -> Result<()> {
    use crate::artifacts::state_auth::BoundStateLock;

    for namespace_exists in [true, false] {
        let fixture = Fixture::new();
        let auth = repository_auth_writer(&fixture.repo)?.into_authenticator()?;
        let state_root = auth.state_root().clone();
        let target_id = fixture.identity().journal_id()?;
        let lock_root = if namespace_exists {
            // Initialize the registry using a different attempt, leaving the target absent.
            let mut other_attempt = fixture.identity();
            other_attempt.attempt = NonZeroU32::new(4).unwrap();
            drop(RemoteJournal::open_or_initialize(
                auth,
                &other_attempt.journal_id()?,
            )?);
            let journal_root =
                SafeRoot::open_existing(state_root.direct_child(RemoteJournalSpec::ROOT_NAME)?)?;
            assert!(!journal_root.direct_child_exists(&target_id)?);
            journal_root
        } else {
            assert!(RemoteJournal::instance_is_absent(&auth, &target_id)?);
            assert!(!state_root.direct_child_exists(RemoteJournalSpec::ROOT_NAME)?);
            assert!(!state_root.direct_child_exists(RemoteJournalSpec::ROOT_LOCK_NAME)?);
            state_root.clone()
        };
        let holder = if namespace_exists {
            BoundStateLock::try_acquire_existing_exclusive(
                &lock_root,
                RemoteJournalSpec::ROOT_LOCK_NAME,
            )?
        } else {
            BoundStateLock::try_acquire_exclusive(&lock_root, RemoteJournalSpec::ROOT_LOCK_NAME)?
        };
        let mut expected_calls = fixture.transport.call_counts();
        expected_calls[0] += 1;
        fixture.transport.0.lock().unwrap().trust_fails_after_hook = true;

        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();

        assert!(
            format!("{error:#}").contains("injected transport trust refusal"),
            "{error:#}"
        );
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted)
        );
        assert_eq!(
            state_root.direct_child_exists(RemoteJournalSpec::ROOT_NAME)?,
            namespace_exists
        );
        assert!(!lock_root.direct_child_exists(&target_id)?);
        holder.verify(&lock_root)?;
        assert_eq!(fixture.transport.call_counts(), expected_calls);
    }
    Ok(())
}

#[test]
fn busy_writable_open_does_not_return_stale_not_started_custody() -> Result<()> {
    use std::sync::mpsc::channel;

    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().not_started_launch = true;
    fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    let id = fixture.identity().journal_id()?;
    assert_eq!(
        pre_trust_launch_custody(&fixture.repo, &id),
        LaunchCustody::NotStarted
    );
    fixture.transport.0.lock().unwrap().lost_launch = true;

    let (start_peer, peer_start) = channel();
    let (peer_ready, wait_for_peer) = channel();
    let error = std::thread::scope(|scope| {
        let (release_peer, peer_release) = channel::<()>();
        let fixture = &fixture;
        scope.spawn(move || {
            peer_start.recv_timeout(Duration::from_secs(10)).unwrap();
            let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
            assert!(launch_may_have_started(&error), "{error:#}");
            let journal = fixture.journal();
            assert_eq!(
                journal_launch_custody(&journal).unwrap(),
                LaunchCustody::Submitted
            );
            peer_ready.send(()).unwrap();
            let _ = peer_release.recv();
        });
        DURING_TRANSPORT_TRUST.with(|slot| {
            slot.replace(Some(Box::new(move || {
                start_peer.send(()).unwrap();
                wait_for_peer.recv_timeout(Duration::from_secs(10)).unwrap();
            })));
        });
        let result = fixture.dispatch(&ProcessCancellation::new());
        drop(release_peer);
        result.unwrap_err()
    });
    assert!(
        format!("{error:#}").contains("instance is active elsewhere"),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn owner_0755_mars_refuses_new_attempt_before_admission_or_preflight() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for mars_mode in [0o755, 0o700] {
        let fixture = Fixture::new();
        let mars = fixture.repo.join(".git/maco");
        fs::create_dir(&mars)?;
        fs::set_permissions(&mars, fs::Permissions::from_mode(mars_mode))?;
        let candidates = mars.join(CANDIDATE_DIRECTORY);
        let unsafe_root = if mars_mode == 0o700 {
            fs::create_dir(&candidates)?;
            fs::set_permissions(&candidates, fs::Permissions::from_mode(0o755))?;
            &candidates
        } else {
            &mars
        };
        let mut expected_calls = fixture.transport.call_counts();
        expected_calls[0] += 1; // Transport trust, without transport preflight.

        let (result, custody) = fixture.dispatch_with_custody(&ProcessCancellation::new(), &|| {
            panic!("unsafe candidate storage reached launch admission")
        });
        let error = result.unwrap_err();

        assert_eq!(custody, LaunchCustody::NotStarted, "{error:#}");
        let message = error.to_string();
        assert!(
            message.contains("expected 0700, observed 0755"),
            "{error:#}"
        );
        assert!(
            message.ends_with(&*unsafe_root.to_string_lossy()),
            "{error:#}"
        );
        assert_eq!(fixture.transport.call_counts(), expected_calls);
        assert!(fixture
            .transport
            .0
            .lock()
            .unwrap()
            .unacknowledged_stage
            .is_none());
        assert!(phases(&fixture.repo).is_empty());
        assert_eq!(fs::metadata(&mars)?.permissions().mode() & 0o777, mars_mode);
        if mars_mode == 0o700 {
            assert_eq!(
                fs::metadata(&candidates)?.permissions().mode() & 0o777,
                0o755
            );
            assert!(fs::read_dir(&candidates)?.next().is_none());
        } else {
            assert!(!candidates.exists());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_legacy_head_candidate_revalidates_under_owner_0755_mars() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let (fixture, mut command, current, head) = legacy_read_only_fixture()?;
    // Place the legacy candidate beside the log in a subdirectory of
    // `.git/maco`: inside the 0755 mars, outside the canonical store.
    let mars = fixture.repo.join(".git/maco");
    let log_dir = mars.join("legacy-log");
    fs::create_dir_all(&log_dir)?;
    fs::set_permissions(&mars, fs::Permissions::from_mode(0o700))?;
    command.json_log = log_dir.join("log");
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    FAIL_PHASE.with(|slot| slot.replace(Some("candidate_imported".into())));
    let error = dispatch(&head);
    assert!(
        format!("{error:#}").contains("publication failure: candidate_imported"),
        "{error:#}"
    );
    rewrite_as_legacy_collection(&fixture)?;
    let legacy = command.json_log.parent().unwrap().join("ssh-candidates");
    assert!(legacy.is_dir());
    assert!(legacy.starts_with(&log_dir) && !legacy.starts_with(mars.join(CANDIDATE_DIRECTORY)));
    fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;
    assert!(!mars.join(CANDIDATE_DIRECTORY).exists());

    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    assert_eq!(fs::metadata(&mars)?.permissions().mode() & 0o777, 0o755);
    assert!(!mars.join(CANDIDATE_DIRECTORY).exists());
    let phases = phases(&fixture.repo);
    for phase in ["candidate_imported", "candidate_held", "cleanup_receipt"] {
        assert!(phases.iter().any(|record| record == phase), "{phases:?}");
    }
    assert!(!phases.iter().any(|record| record == "candidate_rejected"));
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn explicit_collection_binding_replay_never_adopts_log_adjacent_candidate_under_nonprivate_mars(
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let (fixture, mut command, current, head) = legacy_read_only_fixture()?;
    let log_parent = SafeRoot::open_or_create(fixture._temp.path().join("bound-log"))?;
    command.json_log = log_parent.direct_child("log")?;
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    // The read-only attempt publishes a real candidate beside the private log
    // before the journal marker, keeping its explicit current-format binding.
    FAIL_PHASE.with(|slot| slot.replace(Some("candidate_imported".into())));
    let error = dispatch(&head);
    assert!(
        format!("{error:#}").contains("publication failure: candidate_imported"),
        "{error:#}"
    );
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.collection.is_some() && replay.collection_binding.is_some());
    assert!(!replay.imported);

    let mars = fixture.repo.join(".git/maco");
    let canonical = mars.join(CANDIDATE_DIRECTORY);
    let adjacent = log_parent.direct_child(CANDIDATE_DIRECTORY)?;
    assert!(!adjacent.starts_with(&mars) && !canonical.exists());
    let candidate_file = adjacent
        .join(
            fixture.transport.0.lock().unwrap().collections[0]
                .key
                .as_str(),
        )
        .join("workspace/src/lib.rs");
    assert_eq!(fs::read(&candidate_file)?, b"new\n");
    fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;
    let before = phases(&fixture.repo);

    let error = dispatch(&current);
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted),
        "{error:#}"
    );
    let chain = format!("{error:#}");
    assert!(
        chain.contains("safe state directory is not owner-private")
            && chain.contains(&mars.display().to_string()),
        "{chain}"
    );
    assert!(!canonical.exists(), "canonical candidate store was created");
    assert_eq!(fs::read(&candidate_file)?, b"new\n");
    assert_eq!(phases(&fixture.repo), before);
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_unpublished_legacy_candidate_uses_private_log_adjacent_store() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let (fixture, command, current, head) = legacy_read_only_fixture()?;
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
    let error = dispatch(&head);
    assert!(
        format!("{error:#}").contains("publication failure: before_import"),
        "{error:#}"
    );
    rewrite_as_legacy_collection(&fixture)?;
    let mars = fixture.repo.join(".git/maco");
    fs::create_dir_all(&mars)?;
    fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;
    let adjacent = command.json_log.parent().unwrap().join(CANDIDATE_DIRECTORY);
    assert!(!adjacent.exists());

    let canonical = mars.join(CANDIDATE_DIRECTORY);
    fs::create_dir(&canonical)?;
    let cleanups = fixture.transport.0.lock().unwrap().cleanups;
    assert_eq!(cleanups, 0);
    let error = dispatch(&current);
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted),
        "{error:#}"
    );
    assert!(!adjacent.exists());
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, cleanups);
    fs::remove_dir(&canonical)?;

    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    assert_eq!(fs::metadata(&adjacent)?.permissions().mode() & 0o777, 0o700);
    assert!(!canonical.exists());
    let candidate = fs::read_dir(&adjacent)?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .context("expected imported legacy candidate")?;
    assert_eq!(fs::read(candidate.join("workspace/src/lib.rs"))?, b"new\n");
    assert_eq!(
        journal_launch_custody(&fixture.journal())?,
        LaunchCustody::Submitted
    );
    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    let phases = phases(&fixture.repo);
    assert!(phases.contains(&"candidate_imported".into()));
    assert!(!phases.contains(&"candidate_recaptured".into()));
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_unpublished_legacy_candidate_creates_absent_nested_log_parent() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let (fixture, mut command, current, head) = legacy_read_only_fixture()?;
    // The nested log parent is absent: neither it nor its parent exist.
    let log_dir = fixture.repo.join("absent-parent/nested-log");
    command.json_log = log_dir.join("log");
    assert!(!log_dir.exists() && !log_dir.parent().unwrap().exists());
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
    let error = dispatch(&head);
    assert!(
        format!("{error:#}").contains("publication failure: before_import"),
        "{error:#}"
    );
    rewrite_as_legacy_collection(&fixture)?;
    assert!(phases(&fixture.repo).contains(&"collection_committed".into()));
    assert!(!log_dir.exists());
    let mars = fixture.repo.join(".git/maco");
    fs::create_dir_all(&mars)?;
    fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;
    let adjacent = log_dir.join(CANDIDATE_DIRECTORY);
    let canonical = mars.join(CANDIDATE_DIRECTORY);

    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    assert_eq!(fs::metadata(&log_dir)?.permissions().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&mars)?.permissions().mode() & 0o777, 0o755);
    assert!(!canonical.exists());
    let candidate = fs::read_dir(&adjacent)?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .context("expected imported legacy candidate")?;
    assert_eq!(fs::read(candidate.join("workspace/src/lib.rs"))?, b"new\n");
    assert_eq!(
        journal_launch_custody(&fixture.journal())?,
        LaunchCustody::Submitted
    );
    let error = dispatch(&current);
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    let phases = phases(&fixture.repo);
    assert!(phases.contains(&"candidate_imported".into()));
    assert!(!phases.contains(&"candidate_recaptured".into()));
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn missing_imported_legacy_candidate_under_owner_0755_mars_stays_submitted() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let (fixture, command, current, head) = legacy_read_only_fixture()?;
    let scopes = [PathBuf::from("src")];
    let dispatch = |host: &SupervisedSshHost| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    let _ = dispatch(&head);
    rewrite_as_legacy_collection(&fixture)?;
    FAIL_PHASE.with(|slot| slot.replace(Some("before_cleanup".into())));
    let error = dispatch(&current);
    assert!(
        format!("{error:#}").contains("publication failure: before_cleanup"),
        "{error:#}"
    );
    assert!(phases(&fixture.repo).contains(&"candidate_imported".into()));
    let legacy = command.json_log.parent().unwrap().join(CANDIDATE_DIRECTORY);
    let candidate = fs::read_dir(&legacy)?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .context("expected imported legacy candidate")?;
    fs::remove_dir_all(&candidate)?;
    let mars = fixture.repo.join(".git/maco");
    fs::create_dir_all(&mars)?;
    fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;
    let cleanups = fixture.transport.0.lock().unwrap().cleanups;
    assert_eq!(cleanups, 0);

    let error = dispatch(&current);
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted),
        "{error:#}"
    );
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, cleanups);
    assert!(!candidate.exists());
    assert!(!phases(&fixture.repo).contains(&"cleanup_receipt".into()));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn current_format_attempt_under_owner_0755_mars_refuses_without_log_adjacent_scratch() -> Result<()>
{
    use std::os::unix::fs::PermissionsExt;

    // Only a true legacy HEAD intent may fall back to the disposable
    // log-adjacent store; a current-format attempt must keep the strict refusal.
    let (fixture, host) = candidate_fixture()?;
    let scopes = [PathBuf::from("src")];
    let dispatch = || {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &fixture.command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };
    FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
    let error = dispatch();
    assert!(
        format!("{error:#}").contains("publication failure: before_import"),
        "{error:#}"
    );
    let mars = fixture.repo.join(".git/maco");
    fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;
    let canonical = mars.join(CANDIDATE_DIRECTORY);
    let adjacent = fixture
        .command
        .json_log
        .parent()
        .unwrap()
        .join(CANDIDATE_DIRECTORY);
    assert!(!canonical.exists() && !adjacent.exists());

    for _ in 0..2 {
        let error = dispatch();
        assert!(
            format!("{error:#}").contains("expected 0700, observed 0755"),
            "{error:#}"
        );
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted),
            "{error:#}"
        );
        assert!(!adjacent.exists());
        assert!(!canonical.exists());
    }
    assert_eq!(fs::metadata(&mars)?.permissions().mode() & 0o777, 0o755);
    let phases = phases(&fixture.repo);
    assert!(!phases.iter().any(|record| record == "candidate_imported"));
    assert!(!phases.iter().any(|record| record == "cleanup_receipt"));
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.cleanups, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn writable_retry_with_matching_stage_and_keyless_collection_refuses_tampered_adjacent_candidate(
) -> Result<()> {
    let (mut fixture, host) = candidate_fixture()?;
    let log_parent = SafeRoot::open_or_create(fixture._temp.path().join("head-log"))?;
    fixture.command.json_log = log_parent.direct_child("log")?;
    let scopes = [PathBuf::from("src")];
    let dispatch = |fixture: &Fixture| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &fixture.command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };

    // A keyless recovery may discover the log-adjacent candidate, but it must
    // revalidate it; a tampered candidate is refused without cleanup.
    FAIL_PHASE.with(|slot| slot.replace(Some("candidate_held".into())));
    let error = dispatch(&fixture);
    assert!(
        format!("{error:#}").contains("publication failure: candidate_held"),
        "{error:#}"
    );
    let canonical = fixture.repo.join(".git/maco").join(CANDIDATE_DIRECTORY);
    let adjacent = log_parent.direct_child(CANDIDATE_DIRECTORY)?;
    fs::rename(&canonical, &adjacent)?;
    rewrite_as_legacy_collection(&fixture)?;
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.imported && replay.collection_binding.is_none());
    let before = phases(&fixture.repo);

    let candidate_file = {
        let observed = fixture.transport.0.lock().unwrap();
        adjacent
            .join(observed.collections[0].key.as_str())
            .join("workspace/src/lib.rs")
    };
    assert_eq!(fs::read(&candidate_file)?, b"new\n");
    fs::write(&candidate_file, b"tampered\n")?;
    let error = dispatch(&fixture);
    assert!(
        format!("{error:#}").contains(
            "SSH persisted candidate revalidation refused; preserve collection and cleanup state"
        ),
        "{error:#}"
    );
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert_eq!(fs::read(&candidate_file)?, b"tampered\n");
    assert_eq!(fs::read(fixture.command.cwd.join("src/lib.rs"))?, b"old\n");
    assert_eq!(phases(&fixture.repo), before);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.collections.len(), 1);
    assert_eq!(observed.cleanups, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn current_retry_ignores_matching_log_adjacent_candidate() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let (fixture, host) = candidate_fixture()?;
    let mut command = fixture.command.clone();
    let log_parent = SafeRoot::open_or_create(fixture._temp.path().join("current-log"))?;
    command.json_log = log_parent.direct_child("log")?;
    let scopes = [PathBuf::from("src")];
    let dispatch = || {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &scopes,
            &command,
            &ProcessCancellation::new(),
        )
        .unwrap_err()
    };

    FAIL_PHASE.with(|slot| slot.replace(Some("candidate_held".into())));
    let error = dispatch();
    assert!(
        format!("{error:#}").contains("publication failure: candidate_held"),
        "{error:#}"
    );
    let before = phases(&fixture.repo);
    assert!(before.iter().any(|phase| phase == "candidate_imported"));

    // Move the exact publication for this journal, with receipt and tree intact.
    let mars = fixture.repo.join(".git/maco");
    let canonical = mars.join(CANDIDATE_DIRECTORY);
    let adjacent = log_parent.direct_child(CANDIDATE_DIRECTORY)?;
    fs::rename(&canonical, &adjacent)?;
    for (mode, expected_error) in [
        (0o700, "SSH persisted candidate is missing"),
        (0o755, "expected 0700, observed 0755"),
    ] {
        fs::set_permissions(&mars, fs::Permissions::from_mode(mode))?;
        let error = dispatch();
        assert!(format!("{error:#}").contains(expected_error), "{error:#}");
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted),
            "{error:#}"
        );
        assert_eq!(phases(&fixture.repo), before);
        assert!(!canonical.exists());
        assert!(adjacent.is_dir());
        assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    }

    fs::set_permissions(&mars, fs::Permissions::from_mode(0o700))?;
    fs::rename(&adjacent, &canonical)?;
    let error = dispatch();
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    let after = phases(&fixture.repo);
    assert!(after.iter().any(|phase| phase == "cleanup_receipt"));
    assert!(!after.iter().any(|phase| phase == "candidate_recaptured"));
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn created_legacy_log_parent_flushes_containing_directory_before_import() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    // Both cases fail the first recovery's containing-directory sync. The
    // second case also re-arms the fault while the created parent already
    // exists, proving that a retry flushes again before the final recovery.
    for probe_existing_parent in [false, true] {
        let (fixture, mut command, current, head) = legacy_read_only_fixture()?;
        // The authentic legacy log parent is absent; recovery creates it directly
        // under an exclusive, pre-existing containing directory, which must then
        // be flushed. The one-shot fault targets that directory rather than the
        // repository so earlier repository syncs cannot consume it.
        let containing_dir = fixture._temp.path().join("legacy-log-container");
        SafeRoot::open_or_create(&containing_dir)?;
        let log_dir = containing_dir.join("absent-log");
        command.json_log = log_dir.join("log");
        assert!(
            containing_dir.is_dir() && !log_dir.exists(),
            "legacy log fixture shape: containing_dir={} is_dir={} log_dir={} exists={}",
            containing_dir.display(),
            containing_dir.is_dir(),
            log_dir.display(),
            log_dir.exists()
        );
        let scopes = [PathBuf::from("src")];
        let dispatch = |host: &SupervisedSshHost| {
            host.dispatch(
                &fixture.repo,
                fixture.identity(),
                &scopes,
                &command,
                &ProcessCancellation::new(),
            )
            .unwrap_err()
        };
        FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
        let error = dispatch(&head);
        assert!(
            format!("{error:#}").contains("publication failure: before_import"),
            "{error:#}"
        );
        rewrite_as_legacy_collection(&fixture)?;
        assert!(!log_dir.exists());
        let mars = fixture.repo.join(".git/maco");
        fs::create_dir_all(&mars)?;
        fs::set_permissions(&mars, fs::Permissions::from_mode(0o755))?;

        let adjacent = log_dir.join(CANDIDATE_DIRECTORY);
        let assert_flush_failure = |error: &anyhow::Error| -> Result<()> {
            assert!(
                format!("{error:#}").contains("injected directory sync failure"),
                "{probe_existing_parent}: {error:#}"
            );
            assert_eq!(
                error.downcast_ref::<LaunchCustody>(),
                Some(&LaunchCustody::Submitted),
                "{probe_existing_parent}: {error:#}"
            );
            let recorded = phases(&fixture.repo);
            assert!(!recorded
                .iter()
                .any(|phase| phase == "candidate_imported" || phase == "before_cleanup"));
            assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
            assert!(log_dir.is_dir());
            assert!(!adjacent.exists());
            assert_eq!(
                journal_launch_custody(&fixture.journal())?,
                LaunchCustody::Submitted
            );
            Ok(())
        };

        crate::safe_state::fail_next_directory_sync(&containing_dir);
        assert_flush_failure(&dispatch(&current))?;
        if probe_existing_parent {
            // The log parent now exists; reopening it must still flush the
            // directory that contains it before anything is imported.
            crate::safe_state::fail_next_directory_sync(&containing_dir);
            assert_flush_failure(&dispatch(&current))?;
        }

        let error = dispatch(&current);
        assert!(terminal_cleanup_confirmed(&error), "{error:#}");
        let candidate = fs::read_dir(&adjacent)?
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.is_dir())
            .context("expected imported legacy candidate")?;
        assert_eq!(fs::read(candidate.join("workspace/src/lib.rs"))?, b"new\n");
        assert!(!mars.join(CANDIDATE_DIRECTORY).exists());
        assert_eq!(
            journal_launch_custody(&fixture.journal())?,
            LaunchCustody::Submitted
        );
        let error = dispatch(&current);
        assert!(terminal_cleanup_confirmed(&error), "{error:#}");
        assert!(phases(&fixture.repo).contains(&"candidate_imported".into()));
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.launches.len(), 1);
        assert_eq!(observed.cleanups, 1);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn staged_checkpoint_with_replaced_candidate_store_discards_without_launch() -> Result<()> {
    let fixture = Fixture::new();
    // The canonical candidate store exists and is empty before the first dispatch.
    let candidates = fixture.repo.join(".git/maco").join(CANDIDATE_DIRECTORY);
    SafeRoot::open_or_create(&candidates)?;
    fixture.transport.0.lock().unwrap().not_started_launch = true;
    let (result, custody) = fixture.dispatch_with_custody(&ProcessCancellation::new(), &|| Ok(()));
    let error = result.unwrap_err();
    assert!(
        matches!(
            error.downcast_ref::<ExecutorError>(),
            Some(ExecutorError::NotStarted(_))
        ),
        "{error:#}"
    );
    assert_eq!(custody, LaunchCustody::NotStarted, "{error:#}");
    assert!(!launch_may_have_started(&error), "{error:#}");
    {
        let journal = fixture.journal();
        let record = journal
            .records()
            .last()
            .context("expected staged checkpoint")?;
        assert_eq!(record.phase, "not_started");
        let progress: Progress = serde_json::from_value(record.payload.clone())?;
        let checkpoint = serde_json::to_value(progress.checkpoint)?;
        assert!(checkpoint["state"].get("Staged").is_some(), "{checkpoint}");
    }
    {
        // A regression that still launches must now be able to succeed.
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.not_started_launch = false;
        assert_eq!(observed.stages.len(), 1);
        assert!(observed.launches.is_empty());
    }

    // Replace the canonical candidate store with a symlink to a foreign directory.
    fs::remove_dir_all(&candidates)?;
    let foreign = fixture._temp.path().join("foreign-candidates");
    fs::create_dir(&foreign)?;
    std::os::unix::fs::symlink(&foreign, &candidates)?;

    let (result, custody) = fixture.dispatch_with_custody(&ProcessCancellation::new(), &|| Ok(()));
    let error = result.unwrap_err();
    assert_eq!(custody, LaunchCustody::NotStarted, "{error:#}");
    assert!(!launch_may_have_started(&error), "{error:#}");
    // The refusal comes from the strict candidate-store check, which names the store.
    assert!(
        format!("{error:#}").contains(CANDIDATE_DIRECTORY),
        "{error:#}"
    );
    {
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.stages.len(), 1);
        assert_eq!(observed.discards, observed.stages);
        assert!(observed.unacknowledged_stage.is_none());
        assert!(observed.launches.is_empty());
        assert!(observed.statuses.is_empty());
    }
    {
        let journal = fixture.journal();
        assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::NotStarted);
        let (intent, replay) = replay_journal(&journal)?;
        assert_eq!(replay.launch_custody(&intent), LaunchCustody::NotStarted);
        assert!(replay.prelaunch_refusal.is_some());
        assert!(replay.stage_discarded);
    }
    assert!(fs::symlink_metadata(&candidates)?.file_type().is_symlink());
    assert!(fs::read_dir(&foreign)?.next().is_none());
    Ok(())
}

#[cfg(unix)]
#[test]
fn staged_retry_rechecks_candidate_store_after_preflight_and_discards_without_launch() -> Result<()>
{
    for retry_preflight in [1, 2] {
        assert_staged_retry_refuses_candidate_store_replacement(retry_preflight)?;
    }
    Ok(())
}

#[cfg(unix)]
fn assert_staged_retry_refuses_candidate_store_replacement(retry_preflight: usize) -> Result<()> {
    let fixture = Fixture::new();
    let candidates = fixture.repo.join(".git/maco").join(CANDIDATE_DIRECTORY);
    SafeRoot::open_or_create(&candidates)?;
    let target = TempDir::new()?;

    fixture.transport.0.lock().unwrap().not_started_launch = true;
    let (result, custody) = fixture.dispatch_with_custody(&ProcessCancellation::new(), &|| Ok(()));
    let error = result.unwrap_err();
    assert!(
        matches!(
            error.downcast_ref::<ExecutorError>(),
            Some(ExecutorError::NotStarted(_))
        ),
        "{error:#}"
    );
    assert_eq!(custody, LaunchCustody::NotStarted);
    {
        let journal = fixture.journal();
        let record = journal
            .records()
            .last()
            .context("expected staged checkpoint")?;
        assert_eq!(record.phase, "not_started");
        assert!(record.payload["checkpoint"]["state"]["Staged"].is_object());
    }

    let replacement_call = {
        let mut observed = fixture.transport.0.lock().unwrap();
        let call = observed.staged_preflights + retry_preflight;
        observed.replace_candidate_store_on_staged_preflight =
            Some((call, candidates.clone(), target.path().to_path_buf()));
        call
    };
    let cancellation = ProcessCancellation::new();
    let (result, custody) = fixture.dispatch_with_custody(&cancellation, &|| Ok(()));
    let error = result.unwrap_err();
    assert!(
        format!("{error:#}").contains(CANDIDATE_DIRECTORY),
        "retry preflight {retry_preflight}: {error:#}"
    );
    assert_eq!(custody, LaunchCustody::NotStarted);
    assert!(cancellation.is_cancelled());

    {
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.staged_preflights, replacement_call);
        assert_eq!(observed.stages.len(), 1);
        assert_eq!(observed.discards, observed.stages);
        assert!(observed.launches.is_empty());
        assert!(observed.statuses.is_empty());
    }
    let journal = fixture.journal();
    let records = journal.records();
    let refusal_index = records
        .iter()
        .position(|record| {
            record.payload["cancelled"] == true
                && record.payload["checkpoint"]["state"] == "Cancelled"
                && record.payload["receipt"]
                    .as_str()
                    .is_some_and(|receipt| receipt.starts_with("prelaunch refusal: "))
        })
        .context("expected durable prelaunch refusal")?;
    let refusal = &records[refusal_index];
    if retry_preflight == 2 {
        let submitted = &records[refusal_index - 1];
        assert_eq!(submitted.phase, "before_effect");
        assert!(submitted.payload["checkpoint"]["state"]["Submitted"].is_object());
        assert_eq!(refusal.phase, "receipt");
    } else {
        assert_eq!(refusal.phase, "before_effect");
    }
    let (intent, replay) = replay_journal(&journal)?;
    assert_eq!(replay.launch_custody(&intent), LaunchCustody::NotStarted);
    let refusal = replay
        .prelaunch_refusal
        .context("expected replayed store refusal")?;
    assert!(format!("{refusal:#}").contains(CANDIDATE_DIRECTORY));
    assert!(replay.cancelled && replay.stage_discarded);
    assert_eq!(fs::read_link(candidates)?.as_path(), target.path());
    assert!(fs::read_dir(target.path())?.next().is_none());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn candidate_durability_entry_bound_rejects_and_cleans_remote_workspace() -> Result<()> {
    use std::io::Write;

    let (fixture, host) = candidate_fixture()?;
    let source = Repository::open(&fixture.command.cwd)?;
    let mut index = source.index()?;
    let mut patch = Vec::new();
    let mut paths = Vec::new();
    // Each edited file adds a distinct loose blob and parent tree. The worktree
    // and .git snapshot each fit their own bounds, but together exceed 4096.
    for number in 0..1022 {
        let relative = format!("src/dir-{number:04}/file");
        let local = fixture.command.cwd.join(&relative);
        fs::create_dir(local.parent().context("tracked file parent")?)?;
        fs::write(local, b"old\n")?;
        index.add_path(Path::new(&relative))?;
        let path = format!("workspace/{relative}");
        writeln!(
            patch,
            "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-old\n+changed {number}"
        )?;
        paths.push(path);
    }
    index.write()?;
    commit_candidate_fixture_index(&source, &mut index)?;
    fixture.transport.0.lock().unwrap().collection_patch = Some((patch, paths));

    let error = host
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();

    assert!(
        format!("{error:#}").contains("SSH candidate exceeds bounded durability limits"),
        "{error:#}"
    );
    assert!(error_is_candidate_content_rejection(&error), "{error:#}");
    assert!(terminal_cleanup_confirmed(&error), "{error:#}");
    let journal = fixture.journal();
    let records = journal.records();
    assert!(records
        .iter()
        .any(|record| record.phase == "candidate_rejected"));
    assert!(!records
        .iter()
        .any(|record| record.phase == "candidate_imported"));
    let cleanup = records
        .last()
        .context("expected workspace removal receipt")?;
    assert_eq!(cleanup.phase, "cleanup_receipt");
    assert_eq!(cleanup.payload["workspace"], "workspace-3");
    assert_eq!(journal_launch_custody(&journal)?, LaunchCustody::Cleaned);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.collections.len(), 1);
    assert_eq!(observed.cleanups, 1);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn absent_frozen_tree_deletion_is_a_deterministic_candidate_rejection() -> Result<()> {
    let (fixture, host) = candidate_fixture()?;
    fixture.transport.0.lock().unwrap().delete_absent_path = true;
    let custody = std::cell::Cell::new(LaunchCustody::NotStarted);
    let error = host
        .dispatch
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
            &|| Ok(()),
            &|_| Ok(()),
            &custody,
        )
        .unwrap_err();
    assert!(error_is_candidate_content_rejection(&error), "{error:#}");
    assert!(
        format!("{error:#}").contains("SSH candidate patch conflicts with pinned source"),
        "{error:#}"
    );
    assert_eq!(custody.get(), LaunchCustody::Cleaned);
    let phases = phases(&fixture.repo);
    assert!(phases.iter().any(|phase| phase == "candidate_rejected"));
    assert!(!phases.iter().any(|phase| phase == "candidate_imported"));
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
    Ok(())
}

#[test]
fn concurrent_submit_during_transport_trust_keeps_submitted_on_trust_refusal() -> Result<()> {
    use std::sync::mpsc::channel;

    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let (start_peer, peer_start) = channel();
    let (peer_ready, wait_for_peer) = channel();
    let error = std::thread::scope(|scope| {
        let (release_peer, peer_release) = channel::<()>();
        let fixture = &fixture;
        scope.spawn(move || {
            peer_start.recv_timeout(Duration::from_secs(10)).unwrap();
            let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
            assert!(launch_may_have_started(&error), "{error:#}");
            peer_ready.send(()).unwrap();
            let _ = peer_release.recv();
        });
        DURING_TRANSPORT_TRUST.with(|slot| {
            slot.replace(Some(Box::new(move || {
                start_peer.send(()).unwrap();
                wait_for_peer.recv_timeout(Duration::from_secs(10)).unwrap();
            })));
        });
        fixture.transport.0.lock().unwrap().trust_fails_after_hook = true;
        let result = fixture.dispatch(&ProcessCancellation::new());
        drop(release_peer);
        result.unwrap_err()
    });
    assert!(launch_may_have_started(&error), "{error:#}");
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
    Ok(())
}

#[test]
fn termination_policy_is_frozen_from_trusted_limits_across_resume() {
    let fixture = Fixture::new();
    let cancellation = ProcessCancellation::new();
    {
        let mut state = fixture.transport.0.lock().unwrap();
        state.cancel_on_wait = Some(cancellation.clone());
        state.lost_control = true;
    }
    assert!(fixture.dispatch(&cancellation).is_err());
    {
        let journal = fixture.journal();
        assert_eq!(
            journal.records()[0].payload["termination"]["term_grace_ms"],
            500
        );
        assert_eq!(
            journal.records()[0].payload["termination"]["kill_wait_ms"],
            500
        );
    }
    let host = SupervisedSshHost::configure(
        ExecutorSelection::ssh(target()),
        Some(trust_with_grace(&fixture._temp, 777)),
        |_| Ok(fixture.transport.clone()),
        fixture.coordinator.clone(),
    )
    .unwrap();
    host.dispatch(
        &fixture.repo,
        fixture.identity(),
        &[PathBuf::from("src")],
        &fixture.command,
        &ProcessCancellation::new(),
    )
    .unwrap();
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.controls.len(), 2);
    assert_eq!(state.controls[0].key, state.controls[1].key);
    assert!(state.waits.iter().any(|wait| wait.max_wait.get() == 500));
    assert!(state.waits.iter().all(|wait| wait.max_wait.get() != 777));
}

#[test]
fn finished_resume_recaptures_without_growing_the_journal() {
    let fixture = Fixture::new();
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    let count = fixture.journal().records().len();
    for _ in 0..8 {
        fixture.dispatch(&ProcessCancellation::new()).unwrap();
        assert_eq!(fixture.journal().records().len(), count);
    }
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
    let state = fixture.coordinator.state.lock().unwrap();
    assert_eq!(state.recaptures, 9);
    assert_eq!(state.imports, 1);
    assert_eq!(state.validations, 8);
}

#[test]
fn lost_reply_restart_never_duplicates_launch() {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_launch = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    let mut state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.launches.len(), 1);
    state.not_found = 1;
    drop(state);
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    let run = fixture.dispatch(&ProcessCancellation::new()).unwrap();
    assert!(!run.publishable);
    assert!(run.process_tree.is_none());
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.stages.len(), 1);
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.statuses.len(), 2);
    assert_eq!(state.cleanups, 1);
}

#[test]
fn lost_launch_receipt_publication_never_relaunches() {
    let fixture = Fixture::new();
    fixture
        .transport
        .0
        .lock()
        .unwrap()
        .fail_launch_receipt_write = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.statuses.len(), 1);
    assert!(matches!(
        state.statuses[0].query,
        ExecutionQuery::Submitted(_)
    ));
}

#[test]
fn persisted_candidate_recovery_refuses_removal_and_tamper_before_cleanup() {
    for phase in [
        "candidate_imported",
        "candidate_recaptured",
        "candidate_held",
        "cleanup_uncertain",
        "cleanup_receipt",
    ] {
        for remove in [false, true] {
            let fixture = Fixture::new();
            match phase {
                "candidate_imported" => {
                    fixture.coordinator.state.lock().unwrap().fail_recapture = true;
                }
                "candidate_recaptured" => {
                    FAIL_PHASE.with(|slot| slot.replace(Some("before_cleanup".into())));
                }
                "candidate_held" => {
                    let mut state = fixture.coordinator.state.lock().unwrap();
                    state.candidate_only = true;
                    state.fail_recapture = true;
                    FAIL_PHASE.with(|slot| slot.replace(Some("before_cleanup".into())));
                }
                "cleanup_uncertain" => fixture.transport.0.lock().unwrap().lost_cleanup = true,
                "cleanup_receipt" => {}
                _ => unreachable!(),
            }
            let _ = fixture.dispatch(&ProcessCancellation::new());
            assert!(phases(&fixture.repo).contains(&phase.to_owned()), "{phase}");
            let candidate = fixture.command.cwd.join("src/lib.rs");
            if remove {
                fs::remove_file(&candidate).unwrap();
            } else {
                fs::write(&candidate, b"tampered\n").unwrap();
            }
            let before = phases(&fixture.repo);
            let cleanups = fixture.transport.0.lock().unwrap().cleanups;
            let imports = fixture.coordinator.state.lock().unwrap().imports;
            let recaptures = fixture.coordinator.state.lock().unwrap().recaptures;
            let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
            assert!(
                format!("{error:#}").contains("revalidation"),
                "{phase}: {error:#}"
            );
            assert!(launch_may_have_started(&error));
            assert_eq!(
                terminal_cleanup_confirmed(&error),
                phase == "cleanup_receipt"
            );
            assert_eq!(phases(&fixture.repo), before, "{phase}");
            let state = fixture.coordinator.state.lock().unwrap();
            assert_eq!(
                state.imports, imports,
                "validation must not republish {phase}"
            );
            assert_eq!(state.recaptures, recaptures, "{phase}");
            assert_eq!(state.validations, 1, "{phase}");
            drop(state);
            let observed = fixture.transport.0.lock().unwrap();
            assert_eq!(observed.cleanups, cleanups, "{phase}");
            assert_eq!(observed.launches.len(), 1);
            if remove {
                assert!(
                    !candidate.exists(),
                    "missing {phase} candidate must stay absent"
                );
            } else {
                assert_eq!(fs::read(candidate).unwrap(), b"tampered\n");
            }
        }
    }
}

#[test]
fn rejected_candidate_recovery_preserves_rejection_without_promoting_or_reimporting() {
    let fixture = Fixture::new();
    {
        let mut state = fixture.coordinator.state.lock().unwrap();
        state.candidate_only = true;
        state.reject_import = true;
    }
    FAIL_PHASE.with(|slot| slot.replace(Some("candidate_held".into())));
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    let before = phases(&fixture.repo);
    assert!(!before.contains(&"candidate_imported".into()));
    assert!(!before.contains(&"candidate_recaptured".into()));
    assert_eq!(
        before
            .iter()
            .filter(|phase| *phase == "candidate_rejected")
            .count(),
        1
    );
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    assert_eq!(phases(&fixture.repo), before);
    let state = fixture.coordinator.state.lock().unwrap();
    assert_eq!(state.imports, 1);
    assert_eq!(state.recaptures, 0);
    assert_eq!(state.validations, 0);
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
}

#[test]
fn invalid_patch_rejection_without_candidate_reconciles_lost_cleanup_reply() {
    let fixture = Fixture::new();
    fixture.coordinator.state.lock().unwrap().candidate_only = true;
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.invalid_patch = true;
        observed.lost_cleanup = true;
    }
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(launch_may_have_started(&error));
    let before = phases(&fixture.repo);
    assert!(before.contains(&"candidate_rejected".into()));
    assert!(before.contains(&"cleanup_uncertain".into()));
    let candidate = fixture.command.cwd.join("src/lib.rs");
    assert_eq!(
        fs::read(&candidate).unwrap(),
        b"old\n",
        "no candidate was published"
    );
    fs::remove_file(&candidate).unwrap();
    // A changed frozen source cannot authorize even rejection cleanup.
    fixture.coordinator.state.lock().unwrap().manifest_drift = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
    assert_eq!(phases(&fixture.repo), before);
    fixture.coordinator.state.lock().unwrap().manifest_drift = false;
    let error = fixture
        .dispatch_with_admission(&|| {
            panic!("rejected collection recovery must never request a new launch")
        })
        .unwrap_err();
    assert!(error.to_string().contains("previously rejected"));
    assert!(
        !candidate.exists(),
        "rejection recovery must not recreate a candidate"
    );
    let completed = phases(&fixture.repo);
    assert!(completed.contains(&"cleanup_receipt".into()));
    assert!(!completed.contains(&"candidate_imported".into()));
    assert!(!completed.contains(&"candidate_recaptured".into()));
    assert_eq!(
        completed
            .iter()
            .filter(|phase| *phase == "candidate_rejected")
            .count(),
        1
    );
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(launch_may_have_started(&error));
    assert!(terminal_cleanup_confirmed(&error));
    assert_eq!(
        phases(&fixture.repo),
        completed,
        "completed rejection adds no events"
    );
    let state = fixture.coordinator.state.lock().unwrap();
    assert_eq!(state.imports, 1);
    assert_eq!(state.validations, 0);
    assert_eq!(state.recaptures, 0);
    drop(state);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.launches.len(), 1);
    assert_eq!(observed.collections.len(), 1);
    assert_eq!(observed.cleanups, 2);
    assert_eq!(observed.cleanup_keys[0], observed.cleanup_keys[1]);
}

#[test]
fn recapture_receipt_is_required_before_cleanup() {
    let fixture = Fixture::new();
    FAIL_PHASE.with(|slot| slot.replace(Some("candidate_recaptured".into())));
    let run = fixture.dispatch(&ProcessCancellation::new()).unwrap();
    assert!(!run.publishable);
    assert_eq!(run.duration_ms, 17);
    assert!(run.error.unwrap().contains("candidate_recaptured"));
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 1);
    let capture = fixture.coordinator.state.lock().unwrap();
    assert_eq!(capture.imports, 1);
    assert_eq!(capture.recaptures, 2);
}

#[test]
fn cleanup_requires_persisted_imported_collection() {
    let fixture = Fixture::new();
    FAIL_PHASE.with(|slot| slot.replace(Some("collection_committed".into())));
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    assert_eq!(fixture.coordinator.state.lock().unwrap().imports, 0);
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    fixture.coordinator.state.lock().unwrap().fail_recapture = true;
    let cancelled = ProcessCancellation::new();
    cancelled.cancel();
    assert!(fixture.dispatch(&cancelled).is_err());
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.collections.len(), 2);
    assert_eq!(state.collections[0].key, state.collections[1].key);
    assert_eq!(state.cleanups, 1);
    let capture = fixture.coordinator.state.lock().unwrap();
    assert_eq!(capture.imports, 1);
    assert_eq!(capture.recaptures, 2);
    let phases = phases(&fixture.repo);
    let at = |phase: &str| phases.iter().position(|item| item == phase).unwrap();
    assert!(at("collection_committed") < at("before_import"));
    assert!(at("candidate_imported") < at("candidate_recaptured"));
    assert!(at("candidate_recaptured") < at("before_cleanup"));
    assert!(at("before_cleanup") < at("cleanup_receipt"));
}

#[test]
fn lost_collection_and_import_replies_resume_exact_collection() {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_collect = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    fixture
        .coordinator
        .state
        .lock()
        .unwrap()
        .fail_import_after_effect = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.collections.len(), 2);
    assert_eq!(state.collections[0].key, state.collections[1].key);
    assert_eq!(fixture.coordinator.state.lock().unwrap().imports, 2);
    assert_eq!(state.cleanups, 1);
}

#[test]
fn assignment_scopes_use_the_output_policy_path_order() -> Result<()> {
    let paths = [PathBuf::from("src/nested.rs"), PathBuf::from("src-test")];
    assert_eq!(
        candidate_assignment_scopes(&paths)?,
        [
            LogicalPath::new("workspace/src-test")?,
            LogicalPath::new("workspace/src/nested.rs")?
        ],
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_assignment_scope_refuses_literal_backslashes() {
    assert!(candidate_assignment_scopes(&[PathBuf::from(r"src\lib.rs")]).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn cancelled_modern_candidate_recovers_partial_collection_without_granting_authority() -> Result<()>
{
    let (mut fixture, host) = candidate_fixture()?;
    let proposed_report = br#"{"accepted":true,"publishable":true,"usage":{"total_tokens":7}}"#;
    let schema = fixture._temp.path().join("worker-report.schema.json");
    fs::write(&schema, br#"{"type":"object"}"#)?;
    fixture.command = fixture
        .command
        .with_read_only_input_file(&schema)
        .with_worker_journal_artifact(
            "worker",
            fixture._temp.path(),
            fixture._temp.path().join("journal"),
        )
        .with_codex_native_delegation_disabled();
    fixture.command.output_schema = Some(schema);
    fixture.command.runtime_adapter = Some(crate::runtime_adapter::RuntimeAdapterConfig::defaults(
        RuntimeId::Codex,
    ));
    fixture.host = host;
    let cancellation = ProcessCancellation::new();
    {
        let mut state = fixture.transport.0.lock().unwrap();
        state.cancel_on_wait = Some(cancellation.clone());
        state.lost_collect = true;
        state.collection_result = Some(proposed_report.to_vec());
    }
    let error = fixture.dispatch(&cancellation).unwrap_err();
    assert!(cancellation.is_cancelled());
    assert!(launch_may_have_started(&error));
    assert!(!terminal_cleanup_confirmed(&error));

    FAIL_PHASE.with(|slot| slot.replace(Some("collection_committed".into())));
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(format!("{error:#}").contains("publication failure: collection_committed"));
    let partial_phases = phases(&fixture.repo);
    assert!(partial_phases
        .iter()
        .any(|phase| phase == "collection_chunk"));
    assert!(!partial_phases.iter().any(|phase| phase == "before_import"));

    fixture.transport.0.lock().unwrap().collection_result = Some(b"{}".to_vec());
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(format!("{error:#}").contains("differs from the authenticated partial collection"));
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    assert_eq!(phases(&fixture.repo), partial_phases);

    {
        let mut state = fixture.transport.0.lock().unwrap();
        state.collection_result = Some(proposed_report.to_vec());
        state.lost_cleanup = true;
    }
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(format!("{error:#}").contains("terminal cleanup uncertain"));
    assert!(!terminal_cleanup_confirmed(&error));
    let post_cleanup = phases(&fixture.repo);
    let at = |event: &str| {
        post_cleanup
            .iter()
            .position(|phase| phase == event)
            .unwrap()
    };
    assert!(at("collection_committed") < at("candidate_imported"));
    assert!(at("candidate_imported") < at("candidate_held"));
    assert!(at("candidate_held") < at("before_cleanup"));
    for event in ["collection_started", "collection_chunk"] {
        assert_eq!(
            post_cleanup
                .iter()
                .filter(|phase| phase.as_str() == event)
                .count(),
            1
        );
    }
    {
        let journal = fixture.journal();
        let (_, replay) = replay_journal(&journal)?;
        assert!(replay.cancelled);
        let binding = replay
            .collection_binding
            .context("durable collection binding")?;
        let candidate = journal
            .authenticator()
            .common_root()
            .path()
            .join("maco")
            .join(CANDIDATE_DIRECTORY)
            .join(binding.collection_key().as_str());
        assert_eq!(fs::read(candidate.join("workspace/src/lib.rs"))?, b"new\n");
        let collection = serde_json::to_value(replay.collection.context("durable candidate")?)?;
        assert_eq!(collection["outputs"][0]["path"], "output/result");
        assert_eq!(
            collection["outputs"][0]["bytes"],
            json!(proposed_report.as_slice())
        );
    }

    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(terminal_cleanup_confirmed(&error));
    assert!(format!("{error:#}")
        .contains("remote candidate bytes cannot create native runtime evidence"));
    assert!(!phases(&fixture.repo)
        .iter()
        .any(|phase| phase == "candidate_recaptured"));
    assert_eq!(fs::read(fixture.command.cwd.join("src/lib.rs"))?, b"old\n");
    assert!(!fixture.command.output_last_message.exists());
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.stages.len(), 1);
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.controls.len(), 1);
    assert_eq!(state.collections.len(), 4);
    assert!(state
        .collections
        .windows(2)
        .all(|pair| pair[0].key == pair[1].key));
    assert_eq!(state.cleanups, 2);
    assert_eq!(state.cleanup_keys[0], state.cleanup_keys[1]);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn candidate_collection_outside_scope_refuses_import_and_cleanup() -> Result<()> {
    let (mut fixture, host) = candidate_fixture()?;
    fixture.host = host;
    fixture.transport.0.lock().unwrap().outside_scope = true;
    for _ in 0..2 {
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(launch_may_have_started(&error));
        assert!(!terminal_cleanup_confirmed(&error));
        assert!(format!("{error:#}").contains("outside"));
    }
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.collections.len(), 2);
    assert_eq!(state.collections[0].key, state.collections[1].key);
    assert_eq!(state.cleanups, 0);
    assert!(!phases(&fixture.repo)
        .iter()
        .any(|phase| phase == "before_import"));
    assert_eq!(fs::read(fixture.command.cwd.join("src/lib.rs"))?, b"old\n");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn terminal_scope_rejection_is_durable_before_exact_cleanup() -> Result<()> {
    let (mut fixture, host) = candidate_fixture()?;
    fixture.host = host;
    fixture.transport.0.lock().unwrap().terminal_scope_rejection = true;
    let dispatch = || fixture.dispatch(&ProcessCancellation::new()).unwrap_err();

    FAIL_PHASE.with(|slot| slot.replace(Some("terminal_collection_rejected".into())));
    assert!(format!("{:#}", dispatch()).contains("publication failure"));
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);

    fixture.transport.0.lock().unwrap().lost_cleanup = true;
    let error = dispatch();
    assert!(launch_may_have_started(&error) && !terminal_cleanup_confirmed(&error));
    let (_, replay) = replay_journal(&fixture.journal())?;
    let rejection = replay
        .terminal_rejection
        .context("durable terminal rejection")?;
    assert!(replay.rejected && replay.before_cleanup && !replay.cleaned);
    assert!(rejection.patch().bytes().is_empty() && rejection.outputs().is_empty());
    assert!(rejection.changed_paths().is_empty());

    for _ in 0..2 {
        let error = dispatch();
        assert!(terminal_cleanup_confirmed(&error), "{error:#}");
        assert!(format!("{error:#}").contains("outside assignment scope"));
    }
    let phases = phases(&fixture.repo);
    assert!(!phases.iter().any(|phase| phase == "before_import"));
    assert!(!phases.iter().any(|phase| phase == "collection_started"));
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.collections.len(), 2);
    assert_eq!(state.collections[0], state.collections[1]);
    assert_eq!(
        state.cleanup_keys,
        vec![CleanupRequest::key_for(rejection.identity()); 2]
    );
    Ok(())
}

#[test]
fn import_receipt_failure_and_lost_cleanup_preserve_output() {
    let fixture = Fixture::new();
    FAIL_PHASE.with(|slot| slot.replace(Some("candidate_imported".into())));
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    assert_eq!(fixture.transport.0.lock().unwrap().cleanups, 0);
    fixture.transport.0.lock().unwrap().lost_cleanup = true;
    let run = fixture.dispatch(&ProcessCancellation::new()).unwrap();
    assert!(!run.publishable);
    assert_eq!(run.duration_ms, 17);
    assert!(run.error.unwrap().contains("cleanup is uncertain"));
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    // A completed cleanup is never repeated on another resume.
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.collections.len(), 1);
    assert_eq!(state.cleanups, 2);
    assert_eq!(state.cleanup_keys[0], state.cleanup_keys[1]);
    assert_eq!(fixture.coordinator.state.lock().unwrap().imports, 2);
}

#[test]
fn uncertain_stage_and_changed_identity_refuse_without_effects() {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().lost_stage = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    let mut command = fixture.command.clone();
    command.model = Some("different-model".into());
    assert!(fixture
        .host
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &command,
            &ProcessCancellation::new()
        )
        .is_err());
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.stages.len(), 1);
    assert!(state.launches.is_empty());
    assert_eq!(state.cleanups, 0);
}

#[test]
fn tampered_checkpoint_never_replays_or_cleans_up() {
    let fixture = Fixture::new();
    fixture.coordinator.state.lock().unwrap().fail_recapture = true;
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    let root = fixture
        .repo
        .join(".git/maco/state")
        .join(RemoteJournalSpec::ROOT_NAME);
    let instance = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_dir())
        .unwrap();
    fs::write(instance.join(".head.json"), b"{}").unwrap();
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.stages.len(), 1);
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.collections.len(), 1);
    assert_eq!(state.cleanups, 0);
}

#[test]
fn cost_only_budget_stop_cancels_active_ssh_dispatch() -> Result<()> {
    struct RunningSshDispatch {
        ledger: RunBudgetLedger,
        sibling: crate::supervise_budget::BudgetReservationId,
    }

    impl HostDispatch for RunningSshDispatch {
        fn validate_trust(&self) -> Result<()> {
            Ok(())
        }

        fn dispatch(
            &self,
            _: &Path,
            _: SshDispatchIdentity,
            _: &[PathBuf],
            _: &ExternalAgentCommand,
            cancellation: &ProcessCancellation,
            _: &dyn Fn() -> Result<()>,
            _: &dyn Fn(QuotaAttempt) -> Result<()>,
            _: &std::cell::Cell<LaunchCustody>,
        ) -> Result<ExternalAgentRun> {
            let transport_scope = cancellation.child_scope();
            assert!(!transport_scope.is_cancelled());
            self.ledger.reconcile(
                self.sibling,
                UsageMeasurement::Reliable {
                    tokens: 20,
                    cost_usd: Some(1.0),
                },
            )?;
            assert!(self.ledger.dispatch_stopped());
            assert!(transport_scope.is_cancelled());
            bail!("fixture SSH dispatch observed the budget stop")
        }
    }

    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_cost_usd: Some(1.0),
        ..Default::default()
    })?;
    let reserve = || -> Result<_> {
        match ledger.reserve(BudgetReservationRequest {
            role: AgentRole::Worker,
            tokens: 20,
            cost_usd: Some(0.25),
        })? {
            BudgetAdmission::Admitted { reservation, .. } => Ok(reservation.id),
            BudgetAdmission::Refused { refusal, .. } => bail!("fixture reservation: {refusal:?}"),
        }
    };
    let sibling = reserve()?;
    let remote = reserve()?;
    assert!(ledger.live_token_grant(remote)?.is_none());
    let root = Path::new(".");
    let mut command = ExternalAgentCommand::codex(
        "unused-offline",
        root,
        "prompt",
        "events",
        "result",
        Duration::from_secs(60),
    );
    command.live_budget_stop = ledger.live_cost_stop_handle(remote);
    let host = SupervisedSshHost {
        selection: ExecutorSelection::ssh(target()),
        dispatch: Arc::new(RunningSshDispatch { ledger, sibling }),
        peer_admission: None,
        peer_assignment: None,
        peer_capacity_probe: None,
    };
    let cancellation = ProcessCancellation::new();
    let result = host.dispatch(
        root,
        SshDispatchIdentity {
            run_id: "budget-run".into(),
            assignment_id: "remote-worker".into(),
            worker_id: None,
            attempt: NonZeroU32::new(1).unwrap(),
        },
        &[],
        &command,
        &cancellation,
    );
    assert_eq!(
        result.unwrap_err().to_string(),
        "fixture SSH dispatch observed the budget stop"
    );
    assert!(!cancellation.is_cancelled());
    Ok(())
}

#[test]
fn cancellation_survives_lost_control_reply_and_restart() {
    let fixture = Fixture::new();
    let cancellation = ProcessCancellation::new();
    {
        let mut state = fixture.transport.0.lock().unwrap();
        state.cancel_on_wait = Some(cancellation.clone());
        state.lost_control = true;
    }
    assert!(fixture.dispatch(&cancellation).is_err());
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    let state = fixture.transport.0.lock().unwrap();
    assert_eq!(state.launches.len(), 1);
    assert_eq!(state.controls.len(), 2);
    assert_eq!(state.controls[0].key, state.controls[1].key);
    assert_eq!(state.cleanups, 1);
}

#[test]
fn selected_supervisor_dispatch_requires_explicit_trust_and_keeps_local_default() {
    let mut fixture = Fixture::new();
    fixture.command.runtime_adapter = Some(crate::runtime_adapter::RuntimeAdapterConfig::defaults(
        RuntimeId::Codex,
    ));
    let local = |command: &ExternalAgentCommand,
                 _: &ProcessCancellation,
                 _: Option<ExternalPreActionReviewRuntime<'_>>| {
        crate::external_agent::refused_external_run_before_launch(
            command,
            "local default observed".into(),
        )
    };
    let mut metadata = AssignmentMetadata::new();
    let run_id = crate::orchestrator::RunId::new("run-7").unwrap();
    let launch_admissions = std::cell::Cell::new(0);
    let admitted_digest = std::cell::Cell::new(None);
    let dispatch = |metadata: &AssignmentMetadata, runner: &CancellableExternalRunner<'_>| {
        assignment_executor::dispatch_assignment_external(
            metadata,
            &fixture.repo,
            &run_id,
            "assignment-4",
            None,
            3,
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
            None,
            runner,
            &|digest| {
                admitted_digest.set(Some(digest));
                launch_admissions.set(launch_admissions.get() + 1);
                Ok(())
            },
        )
    };
    assert!(dispatch(&metadata, &local)
        .unwrap()
        .error
        .unwrap()
        .contains("local default"));
    metadata.executors.insert(
        ("assignment-4".into(), None),
        fixture.host.selection().clone(),
    );
    assert!(assignment_executor::validate_assignment_executors_pre_dispatch(&metadata).is_err());
    let never_local = |_: &ExternalAgentCommand,
                       _: &ProcessCancellation,
                       _: Option<ExternalPreActionReviewRuntime<'_>>|
     -> ExternalAgentRun { panic!("SSH must never fall back to Local") };
    assert!(dispatch(&metadata, &never_local).is_err());
    assert_eq!(launch_admissions.get(), 0);
    let _binding = bind_supervised_ssh_hosts(vec![fixture.host.clone()]).unwrap();
    assignment_executor::parse_assignment_executor(
        &json!({"executor": fixture.host.selection()}),
        "assignment-4",
        None,
        &mut metadata,
    )
    .unwrap();
    assignment_executor::validate_assignment_executors_pre_dispatch(&metadata).unwrap();
    let run = dispatch(&metadata, &never_local).unwrap();
    assert!(!run.publishable);
    assert_eq!(launch_admissions.get(), 1);
    assert_eq!(
        replay_journal(&fixture.journal()).unwrap().0.quota_attempt,
        admitted_digest.get()
    );
    assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
    assert!(SupervisedSshHost::configure::<FakeTransport>(
        ExecutorSelection::ssh(target()),
        None,
        |_| panic!("missing trust must not construct a transport"),
        fixture.coordinator.clone()
    )
    .is_err());
}

#[test]
fn preflight_failure_has_no_intent_and_retries_after_repair() {
    let f = Fixture::new();
    f.transport.0.lock().unwrap().preflight_failure = true;
    let error = f.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(error.to_string().contains("Delegate=yes"));
    assert!(!launch_may_have_started(&error));
    assert!(f.journal().records().is_empty());
    assert!(f.transport.0.lock().unwrap().stages.is_empty());
    f.transport.0.lock().unwrap().preflight_failure = false;
    f.dispatch(&ProcessCancellation::new()).unwrap();
    assert_eq!(f.transport.0.lock().unwrap().stages.len(), 1);
}

#[test]
fn no_effect_stage_restores_durable_retry_state() {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().not_started_stage = true;
    let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(error.is::<ExecutorError>());
    assert!(!launch_may_have_started(&error));
    let journal = fixture.journal();
    let record = journal.records().last().unwrap();
    assert_eq!(record.phase, "not_started");
    assert_eq!(record.payload["checkpoint"]["state"], "Prepared");
    drop(journal);
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 2);
    assert_eq!(observed.launches.len(), 1);
    assert!(observed.statuses.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn local_launch_refusal_restores_staged_retry_or_discard() {
    for discard in [false, true] {
        let fixture = Fixture::new();
        fixture.transport.0.lock().unwrap().not_started_launch = true;
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ExecutorError>(),
            Some(ExecutorError::NotStarted(_))
        ));
        assert!(!launch_may_have_started(&error));
        let journal = fixture.journal();
        let records = journal.records();
        let record = records.last().unwrap();
        assert_eq!(record.phase, "not_started");
        let staged = &record.payload["checkpoint"]["state"]["Staged"];
        let submitted = &records[records.len() - 2];
        assert_eq!(submitted.phase, "before_effect");
        assert!(staged.is_object());
        assert_eq!(
            *staged,
            submitted.payload["checkpoint"]["state"]["Submitted"]
        );
        assert_eq!(
            journal_launch_custody(&journal).unwrap(),
            LaunchCustody::NotStarted
        );
        drop(journal);

        if discard {
            let error = fixture
                .dispatch_with_admission(&|| bail!("capacity refused before launch retry"))
                .unwrap_err();
            assert_eq!(error.to_string(), "capacity refused before launch retry");
            assert_eq!(
                journal_launch_custody(&fixture.journal()).unwrap(),
                LaunchCustody::NotStarted
            );
        } else {
            fixture.dispatch(&ProcessCancellation::new()).unwrap();
        }
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.stages.len(), 1);
        assert!(observed.statuses.is_empty());
        if discard {
            assert_eq!(observed.discards, observed.stages);
            assert!(observed.launches.is_empty());
        } else {
            assert_eq!(observed.launches.len(), 1);
            assert!(observed.discards.is_empty());
        }
    }
}

#[test]
fn cancelled_local_launch_refusal_discards_staged_workspace_in_same_dispatch() {
    let fixture = Fixture::new();
    fixture.coordinator.state.lock().unwrap().candidate_only = true;
    let cancellation = ProcessCancellation::new();
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.cancel_on_launch = Some(cancellation.clone());
        observed.not_started_launch = true;
    }

    let (result, custody) = fixture.dispatch_with_custody(&cancellation, &|| Ok(()));
    let error = result.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<ExecutorError>(),
        Some(ExecutorError::NotStarted(_))
    ));
    assert_eq!(custody, LaunchCustody::NotStarted);
    assert!(cancellation.is_cancelled());
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.discards.len(), 1);
    assert_eq!(observed.discards, observed.stages);
    assert!(observed.launches.is_empty());

    let journal = fixture.journal();
    let [rollback, cleanup_intent, confirmation] = journal.records().last_chunk().unwrap();
    assert_eq!(rollback.phase, "not_started");
    assert!(rollback.payload["checkpoint"]["state"]["Staged"].is_object());
    assert_eq!(cleanup_intent.phase, "before_effect");
    assert_eq!(
        cleanup_intent.payload["receipt"],
        "cancelled stage cleanup intent"
    );
    assert_eq!(cleanup_intent.payload["cancelled"], true);
    assert_eq!(confirmation.phase, "receipt");
    assert_eq!(confirmation.payload["cancelled"], true);
    let (intent, replay) = replay_journal(&journal).unwrap();
    assert!(replay.stage_discarded);
    assert_eq!(replay.launch_custody(&intent), LaunchCustody::NotStarted);
}

#[test]
fn cancelled_local_launch_not_started_discards_without_candidate_cleanup() {
    let fixture = Fixture::new();
    assert!(!fixture.coordinator.cleanup_after_candidate_import());
    let cancellation = ProcessCancellation::new();
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.cancel_on_launch = Some(cancellation.clone());
        observed.not_started_launch = true;
    }

    let (result, custody) = fixture.dispatch_with_custody(&cancellation, &|| Ok(()));
    assert!(matches!(
        result.unwrap_err().downcast_ref::<ExecutorError>(),
        Some(ExecutorError::NotStarted(_))
    ));
    assert_eq!(custody, LaunchCustody::NotStarted);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.discards.len(), 1);
    assert_eq!(observed.discards, observed.stages);
    assert!(observed.launches.is_empty());
    let (intent, replay) = replay_journal(&fixture.journal()).unwrap();
    assert!(replay.prelaunch_refusal.is_none());
    assert!(replay.stage_discarded);
    assert_eq!(replay.launch_custody(&intent), LaunchCustody::NotStarted);
}

#[test]
fn cancelled_local_launch_not_started_retries_interrupted_discard() {
    let fixture = Fixture::new();
    assert!(!fixture.coordinator.cleanup_after_candidate_import());
    let cancellation = ProcessCancellation::new();
    {
        let mut observed = fixture.transport.0.lock().unwrap();
        observed.cancel_on_launch = Some(cancellation.clone());
        observed.not_started_launch = true;
        observed.lost_discard = true;
    }

    let (result, custody) = fixture.dispatch_with_custody(&cancellation, &|| Ok(()));
    let error = result.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<ExecutorError>(),
        Some(ExecutorError::NotStarted(_))
    ));
    assert!(format!("{error:#}").contains("cleanup requires identical-attempt reconciliation"));
    assert_eq!(custody, LaunchCustody::NotStarted);
    assert_eq!(fixture.transport.0.lock().unwrap().discards.len(), 1);
    let (_, replay) = replay_journal(&fixture.journal()).unwrap();
    assert!(replay.cancelled);
    assert!(!replay.stage_discarded);
    assert!(replay.prelaunch_refusal.is_none());

    let (result, custody) = fixture.dispatch_with_custody(&ProcessCancellation::new(), &|| {
        panic!("cancelled stage recovery must not require admission")
    });
    assert_eq!(
        result.unwrap_err().to_string(),
        "SSH assignment cancelled before launch"
    );
    assert_eq!(custody, LaunchCustody::NotStarted);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.stages.len(), 1);
    assert_eq!(observed.discards.len(), 2);
    assert_eq!(observed.discards[0], observed.stages[0]);
    assert_eq!(observed.discards[1], observed.stages[0]);
    assert!(observed.launches.is_empty());
    let (_, replay) = replay_journal(&fixture.journal()).unwrap();
    assert!(replay.stage_discarded);
}

#[test]
fn late_not_started_cancellation_survives_discard_intent_publication_failure() -> Result<()> {
    let fixture = Fixture::new();
    fixture.transport.0.lock().unwrap().not_started_launch = true;
    let cancellation = ProcessCancellation::new();
    BEFORE_NOT_STARTED_APPEND.with(|slot| slot.replace(Some(cancellation.clone())));

    let (result, custody) = fixture.dispatch_with_custody(&cancellation, &|| Ok(()));
    let error = result.unwrap_err();
    assert!(format!("{error:#}").contains("publication failure: before_effect"));
    assert_eq!(custody, LaunchCustody::NotStarted);
    assert!(fixture.transport.0.lock().unwrap().discards.is_empty());
    {
        let journal = fixture.journal();
        let records = journal.records();
        let rollback = &records[records.len() - 2];
        assert_eq!(rollback.phase, "not_started");
        assert_eq!(rollback.payload["cancelled"], false);
        let cancelled = records.last().unwrap();
        assert_eq!(cancelled.phase, "not_started");
        assert_eq!(cancelled.payload["cancelled"], true);
        let (_, replay) = replay_journal(&journal)?;
        assert!(replay.cancelled && replay.discard_required && !replay.stage_discarded);
    }

    let error = fixture
        .dispatch_with_admission(&|| panic!("cancelled stage recovery must not readmit"))
        .unwrap_err();
    assert_eq!(error.to_string(), "SSH assignment cancelled before launch");
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.stage_discarded);
    let observed = fixture.transport.0.lock().unwrap();
    assert_eq!(observed.discards, observed.stages);
    assert_eq!(observed.discards.len(), 1);
    assert!(observed.launches.is_empty());
    Ok(())
}
#[test]
fn local_refusal_after_term_preserves_uncertain_cancellation() {
    let f = Fixture::new();
    let cancellation = ProcessCancellation::new();
    {
        let mut state = f.transport.0.lock().unwrap();
        state.cancel_on_wait = Some(cancellation.clone());
        state.refuse_wait_after_term = true;
    }
    let error = f.dispatch(&cancellation).unwrap_err();
    assert!(launch_may_have_started(&error));
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(error.to_string().contains("reconciliation"));
    let state = f.transport.0.lock().unwrap();
    assert_eq!(state.controls.len(), 1);
    assert_eq!(state.controls[0].signal, ControlSignal::Term);
    assert!(!phases(&f.repo).contains(&"not_started".into()));
}
