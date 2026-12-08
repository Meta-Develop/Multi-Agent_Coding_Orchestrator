use super::*;
use crate::executor::{ExecutorLimits, SshConfig, SshConfigInput};
use crate::external_agent::executor::*;
use std::collections::VecDeque;
use tempfile::TempDir;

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
    let mut checkpoint = records[0].payload["checkpoint"].clone();
    checkpoint["state"] = json!({"Collected": {
        "session": {"session": "session", "workspace": "workspace", "launch_key": "2".repeat(64)},
        "pid": 123, "pgid": 123, "start": "process-start",
    }});
    let collection = serde_json::to_vec(&json!({
        "patch": [], "changed_paths": [], "outputs": [], "manifest_digest": "3".repeat(64),
    }))?;
    let digest = crate::artifacts::state_auth::sha256_hex(&collection);
    for (phase, payload) in [
        ("collection_started", json!({})),
        ("collection_chunk", serde_json::to_value(&collection)?),
        (
            "collection_committed",
            json!({"digest": digest, "chunks": 1, "checkpoint": checkpoint}),
        ),
        ("before_import", json!({"collection_digest": digest})),
        ("candidate_imported", json!({"collection_digest": digest})),
        ("candidate_recaptured", json!({"collection_digest": digest})),
        ("before_cleanup", json!({"collection_digest": digest})),
        (
            "cleanup_receipt",
            json!({"collection_digest": digest, "key": "4".repeat(64), "workspace": "workspace", "receipt": "removed"}),
        ),
    ] {
        records.push(crate::state_journal::MigratedJournalRecord {
            phase: phase.into(),
            subject: None,
            payload,
        });
    }
    validate_migration_history(instance, records)?;
    records.last_mut().context("cleanup")?.payload["workspace"] = json!("foreign-workspace");
    assert!(validate_migration_history(instance, records).is_err());
    records.last_mut().context("cleanup")?.payload["workspace"] = json!("workspace");
    records.last_mut().context("cleanup")?.payload["key"] = json!("not-a-key");
    assert!(validate_migration_history(instance, records).is_err());
    Ok(())
}

#[derive(Default)]
struct Observed {
    stages: Vec<StageTransportRequest>,
    launches: Vec<LaunchTransportRequest>,
    statuses: Vec<StatusTransportRequest>,
    waits: Vec<WaitTransportRequest>,
    controls: Vec<ControlTransportRequest>,
    collections: Vec<CollectionTransportRequest>,
    cleanups: usize,
    cleanup_keys: Vec<IdempotencyKey>,
    discards: Vec<StageTransportRequest>,
    lost_discard: bool,
    fail_discard_receipt_write: bool,
    lost_cleanup: bool,
    cancel_on_wait: Option<ProcessCancellation>,
    cancel_on_stage: Option<ProcessCancellation>,
    identity: Option<ExecutionIdentity>,
    lost_stage: bool,
    not_started_stage: bool,
    not_started_launch: bool,
    preflight_failure: bool,
    preflight_failure_after_stage: bool,
    stage_delay: Option<Duration>,
    staged_preflights: usize,
    staged_preflight_delay: Option<(usize, Duration)>,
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
    invalid_patch: bool,
    outcomes: VecDeque<WaitOutcome>,
}

#[derive(Clone, Default)]
struct FakeTransport(Arc<Mutex<Observed>>);

impl SshTransport for FakeTransport {
    fn preflight(&self) -> ExecutorResult<()> {
        let mut state = self.0.lock().unwrap();
        if let Some(delay) = state.next_preflight_delay.take() {
            std::thread::sleep(delay);
        }
        if !state.stages.is_empty() && state.launches.is_empty() {
            state.staged_preflights += 1;
            if state
                .staged_preflight_delay
                .as_ref()
                .is_some_and(|(call, _)| *call == state.staged_preflights)
            {
                let (_, delay) = state.staged_preflight_delay.take().unwrap();
                std::thread::sleep(delay);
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
            std::thread::sleep(delay);
        }
        if state.lost_stage {
            return lost();
        }
        TransportCall::Response(StageTransportReceipt::from_wire(
            EXECUTOR_PROTOCOL_VERSION,
            request.stage.key().clone(),
            request.stage.identity().clone(),
            request.stage.manifest().digest().clone(),
            SessionId::new("session-3").unwrap(),
            WorkspaceId::new("workspace-3").unwrap(),
        ))
    }

    fn discard_stage(&self, request: StageTransportRequest) -> TransportCall<DiscardStageReceipt> {
        let mut state = self.0.lock().unwrap();
        state.discards.push(request.clone());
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

    fn launch(&self, request: LaunchTransportRequest) -> TransportCall<LaunchReceipt> {
        let mut state = self.0.lock().unwrap();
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
        let path = if state.outside_scope {
            "workspace/other.rs"
        } else {
            "workspace/src/lib.rs"
        };
        let patch_bytes = if state.invalid_patch {
            format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ invalid hunk @@\n-old\n+new\n"
            ).into_bytes()
        } else {
            format!(
                "diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-old\n+new\n"
            ).into_bytes()
        };
        let patch =
            CollectedBlob::checksummed(patch_bytes, request.read_limits.patch_max_bytes()).unwrap();
        let paths = vec![path.to_string()];
        let outputs = vec![CollectedOutputEnvelope::from_wire(
            "output/result.json".into(),
            "application/json".into(),
            CollectedBlob::checksummed(b"{\"status\":\"candidate\"}".to_vec(), 1024).unwrap(),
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
        "helper": "/opt/maco/helper", "root": "/srv/maco/workspaces"
    }))
    .unwrap()
}

fn trust(temp: &TempDir) -> SshConfig {
    trust_with_grace(temp, 500)
}

fn trust_with_grace(temp: &TempDir, grace: u64) -> SshConfig {
    let identity_file = temp.path().join("identity");
    let known_hosts_file = temp.path().join("known_hosts");
    fs::write(&identity_file, b"offline fake identity").unwrap();
    fs::write(&known_hosts_file, b"offline fake host key").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&identity_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&known_hosts_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let target = target();
    SshConfig::new(SshConfigInput {
        host_id: target.host_id.as_str().into(),
        host: target.endpoint.as_str().into(),
        user: target.user.as_str().into(),
        port: target.port.get(),
        identity_file,
        known_hosts_file,
        remote_root: target.root.as_str().into(),
        helper_path: target.helper.as_str().into(),
        limits: ExecutorLimits {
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
        },
    })
    .unwrap()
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
        self.state.lock().unwrap().imports += 1;
        // A rejected malformed patch has no candidate publication effect.
        git2::Diff::from_buffer(result.patch())?;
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

#[test]
fn candidate_refusal_cleans_terminal_workspace_without_native_recapture_claim() {
    for reject_import in [false, true] {
        let fixture = Fixture::new();
        {
            let mut state = fixture.coordinator.state.lock().unwrap();
            state.candidate_only = true;
            state.fail_import_after_effect = reject_import;
            state.fail_recapture = !reject_import;
        }
        let error = fixture.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(
            !launch_may_have_started(&error),
            "terminal cleanup released remote custody"
        );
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
    fixture.host.peer_admission.as_mut().unwrap().expires_at = now - 1;
    // The original launch is reconciled; expiry grants no second launch.
    fixture.dispatch(&ProcessCancellation::new()).unwrap();
    assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
    let mut next = fixture.identity();
    next.attempt = NonZeroU32::new(4).unwrap();
    assert!(fixture
        .host
        .dispatch(
            &fixture.repo,
            next,
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new()
        )
        .is_err());
    assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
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
        let temp = tempfile::tempdir().unwrap();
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

    fn dispatch(&self, cancellation: &ProcessCancellation) -> Result<ExternalAgentRun> {
        self.host.dispatch(
            &self.repo,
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
        let custody = std::cell::Cell::new(false);
        self.host.dispatch.dispatch(
            &self.repo,
            self.identity(),
            &[PathBuf::from("src")],
            &self.command,
            &ProcessCancellation::new(),
            admission,
            &custody,
        )
    }

    fn journal(&self) -> RemoteJournal {
        let id = crate::artifacts::state_auth::sha256_hex(
            &serde_json::to_vec(&self.identity()).unwrap(),
        );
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
    fixture.transport.0.lock().unwrap().not_started_launch = true;
    assert!(fixture.dispatch_with_admission(&|| Ok(())).is_err());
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

// Dispatch includes authenticated journal setup and preflight before stage/launch.
// Leave headroom for busy CI; the injected stall alone must exceed the full budget.
const DEADLINE_TEST_TIMEOUT: Duration = Duration::from_secs(5);
const DEADLINE_TEST_STALL: Duration = Duration::from_secs(6);

#[test]
fn preflight_and_deadline_failure_after_stage_discard_without_launch() {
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
                    std::thread::sleep(DEADLINE_TEST_STALL);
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
fn deadline_during_submitted_recovery_keeps_custody_and_never_discards_stage() {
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
            assert_eq!(launch_may_have_started(&error), phase != "cleanup_receipt");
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
        state.fail_import_after_effect = true;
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
    assert!(
        !launch_may_have_started(&error),
        "confirmed rejection cleanup releases custody"
    );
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
    assert!(fixture.dispatch(&ProcessCancellation::new()).is_err());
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
            _: &std::cell::Cell<bool>,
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
    let fixture = Fixture::new();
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
fn no_effect_stage_or_launch_restores_durable_retry_state() {
    for stage in [true, false] {
        let f = Fixture::new();
        if stage {
            f.transport.0.lock().unwrap().not_started_stage = true;
        } else {
            f.transport.0.lock().unwrap().not_started_launch = true;
        }
        let error = f.dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(error.is::<ExecutorError>());
        assert!(!launch_may_have_started(&error));
        let journal = f.journal();
        let record = journal.records().last().unwrap();
        assert_eq!(record.phase, "not_started");
        let progress: Progress = serde_json::from_value(record.payload.clone()).unwrap();
        assert!(!progress.checkpoint.may_have_launched());
        let checkpoint = serde_json::to_value(&progress.checkpoint).unwrap();
        assert_ne!(checkpoint["state"], "StageUncertain");
        assert!(checkpoint["state"].get("Submitted").is_none());
        drop(journal);
        f.dispatch(&ProcessCancellation::new()).unwrap();
        let observed = f.transport.0.lock().unwrap();
        assert_eq!(observed.stages.len(), if stage { 2 } else { 1 });
        assert_eq!(observed.launches.len(), 1);
        assert!(
            observed.statuses.is_empty(),
            "no-effect launch must not require remote lookup"
        );
    }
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
    assert!(error.to_string().contains("reconciliation"));
    let state = f.transport.0.lock().unwrap();
    assert_eq!(state.controls.len(), 1);
    assert_eq!(state.controls[0].signal, ControlSignal::Term);
    assert!(!phases(&f.repo).contains(&"not_started".into()));
}
