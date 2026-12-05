//! Candidate-only operator route. Native runtime authority is never reconstructed
//! from a remote output file. Bounded candidates are imported in isolation;
//! publication still requires independent trusted native recapture.
use super::*;
use crate::{
    external_agent::executor::{
        lifecycle::{LifecycleSshClient, OperatorTrust},
        *,
    },
    safe_state::BoundedRegularReader,
};

/// Load only explicit operator capabilities. A plan cannot call this loader.
pub fn bind_operator_ssh(path: &Path) -> Result<remote_execution::SupervisedSshBindGuard> {
    remote_execution::bind_supervised_ssh_hosts(operator_ssh_hosts(path)?)
}

/// Construct the same candidate-only hosts used by the CLI, for controlled embedding.
pub fn operator_ssh_hosts(path: &Path) -> Result<Vec<remote_execution::SupervisedSshHost>> {
    let trust = OperatorTrust::load(path)?;
    let mut hosts = Vec::new();
    for (selection, config) in trust.targets() {
        crate::peer_placement::PeerPlacementReceipt::new(
            selection
                .ssh_target()
                .context("SSH target missing")?
                .host_id
                .as_str(),
        )
        .map_err(|_| anyhow!("operator SSH requires an opaque peer ID, never an IP address"))?;
        let client = LifecycleSshClient::new(trust.clone(), config)?;
        let capacity_client = client.clone();
        let host = remote_execution::SupervisedSshHost::configure(
            selection.clone(),
            Some(config.clone()),
            |_| Ok(client),
            Arc::new(CandidateCoordinator),
        )?;
        let host = match trust.peer_admission(
            &selection
                .ssh_target()
                .context("SSH target missing")?
                .host_id,
        ) {
            Some(admission) => host.with_peer_admission(admission.clone()),
            None => host,
        };
        let host = if trust
            .peer_capacity_probe(
                &selection
                    .ssh_target()
                    .context("SSH target missing")?
                    .host_id,
            )
            .is_some()
        {
            host.with_peer_capacity_probe(move |_, _| capacity_client.probe_capacity())
        } else {
            host
        };
        hosts.push(host);
    }
    Ok(hosts)
}

/// Explicit operator opt-in; plan data cannot install peer-registry SSH trust.
#[derive(Clone)]
pub struct PeerRegistrySshTargetSpec {
    pub target: SshTargetConfig,
    pub identity_file: PathBuf,
    pub limits: crate::executor::ExecutorLimits,
    pub expected_generation: u64,
    /// OpenSSH public key whose fingerprint must match the paired registry entry.
    pub host_key: String,
}

/// Bind only explicitly selected, registry-verified candidate hosts.
pub fn bind_operator_ssh_from_peer_registry(
    ssh_binary: &Path,
    store: &crate::peer_registry::PeerRegistryStore,
    specs: &[PeerRegistrySshTargetSpec],
) -> Result<remote_execution::SupervisedSshBindGuard> {
    remote_execution::bind_supervised_ssh_hosts(operator_ssh_hosts_from_peer_registry(
        ssh_binary, store, specs,
    )?)
}

/// Construct candidate-only hosts pinned to reviewed peer keys and generations.
pub fn operator_ssh_hosts_from_peer_registry(
    ssh_binary: &Path,
    store: &crate::peer_registry::PeerRegistryStore,
    specs: &[PeerRegistrySshTargetSpec],
) -> Result<Vec<remote_execution::SupervisedSshHost>> {
    if specs.is_empty() || specs.len() > 32 {
        bail!("peer-registry operator SSH trust requires 1 to 32 targets");
    }
    let mut ids = BTreeSet::new();
    for spec in specs {
        if !ids.insert(&spec.target.host_id) {
            bail!("duplicate operator host ID");
        }
    }
    let mut targets = Vec::new();
    for spec in specs {
        let config = crate::executor::SshConfig::from_peer_registry(
            crate::executor::SshConfigInput {
                host_id: spec.target.host_id.as_str().into(),
                host: spec.target.endpoint.as_str().into(),
                user: spec.target.user.as_str().into(),
                port: spec.target.port.get(),
                remote_root: spec.target.root.as_str().into(),
                helper_path: spec.target.helper.as_str().into(),
                identity_file: spec.identity_file.clone(),
                // Replaced by a private, single-peer registry snapshot.
                known_hosts_file: PathBuf::new(),
                limits: spec.limits.clone(),
            },
            store,
            spec.expected_generation,
            crate::peer_registry::SshHostKeyMaterial::PublicKey(&spec.host_key),
        )?;
        targets.push((ExecutorSelection::ssh(spec.target.clone()), config));
    }
    let trust = OperatorTrust::from_peer_registry(ssh_binary, targets)?;
    let mut hosts = Vec::new();
    for (selection, config) in trust.targets() {
        crate::peer_placement::PeerPlacementReceipt::new(
            selection
                .ssh_target()
                .context("SSH target missing")?
                .host_id
                .as_str(),
        )
        .map_err(|_| anyhow!("operator SSH requires an opaque peer ID, never an IP address"))?;
        let client = LifecycleSshClient::new(trust.clone(), config)?;
        hosts.push(remote_execution::SupervisedSshHost::configure(
            selection.clone(),
            Some(config.clone()),
            |_| Ok(client),
            Arc::new(CandidateCoordinator),
        )?);
    }
    Ok(hosts)
}

#[path = "remote_candidate.rs"]
mod candidate;

struct CandidateCoordinator;
const MAX_INPUT: u64 = 1024 * 1024;

impl remote_execution::SupervisedSshCoordinator for CandidateCoordinator {
    fn prepare(&self, _: &ExternalAgentCommand) -> Result<remote_execution::SupervisedSshInputs> {
        bail!("SSH candidate preparation requires assignment scopes")
    }

    fn prepare_for_scopes(
        &self,
        command: &ExternalAgentCommand,
        scopes: &[PathBuf],
    ) -> Result<remote_execution::SupervisedSshInputs> {
        if command.invocation != crate::external_agent::ExternalAgentInvocation::CodexSupervisor
            || command.runtime_adapter.is_some()
            || !command.worker_journal_artifacts.is_empty()
            || !command.read_only_input_files.is_empty()
        {
            bail!("SSH candidate route supports plain Codex assignments only; native runtime capabilities require a remote binding");
        }
        let input = |path: &Path, logical: &str, purpose| -> Result<ManifestEntry> {
            Ok(ManifestEntry::input_file(
                LogicalPath::new(logical)?,
                purpose,
                BoundedRegularReader::read_tree_no_follow(path, MAX_INPUT)?,
            )?)
        };
        let mut entries = vec![input(
            &command.prompt,
            "input/prompt",
            ManifestPurpose::Prompt,
        )?];
        let mut args = vec![
            TypedArg::Literal(BoundedLiteral::new(
                command
                    .program
                    .to_str()
                    .context("SSH program is not UTF8")?,
            )?),
            TypedArg::Literal(BoundedLiteral::new("exec")?),
            TypedArg::Literal(BoundedLiteral::new("--json")?),
        ];
        if let Some(schema) = &command.output_schema {
            entries.push(input(schema, "input/schema", ManifestPurpose::Schema)?);
            args.extend([
                TypedArg::Literal(BoundedLiteral::new("--output-schema")?),
                TypedArg::ManifestPath(LogicalPath::new("input/schema")?),
            ]);
        }
        if let Some(model) = &command.model {
            args.extend([
                TypedArg::Literal(BoundedLiteral::new("--model")?),
                TypedArg::Literal(BoundedLiteral::new(model)?),
            ]);
        }
        for (key, value) in [
            ("model_provider", &command.model_provider),
            ("model_reasoning_effort", &command.reasoning_effort),
        ] {
            if let Some(value) = value {
                args.extend([
                    TypedArg::Literal(BoundedLiteral::new("-c")?),
                    TypedArg::Literal(BoundedLiteral::new(format!(
                        "{key}={}",
                        serde_json::to_string(value)?
                    ))?),
                ]);
            }
        }
        args.extend([
            TypedArg::Literal(BoundedLiteral::new("--output-last-message")?),
            TypedArg::ManifestPath(LogicalPath::new("output/result")?),
            TypedArg::FinalStdinMarker,
        ]);
        entries.push(ManifestEntry::output_path(
            LogicalPath::new("output/result")?,
            ManifestPurpose::DeclaredOutput,
            MAX_INPUT,
        )?);
        entries.push(ManifestEntry::output_path(
            LogicalPath::new("output/events")?,
            ManifestPurpose::DeclaredOutput,
            MAX_INPUT,
        )?);
        let bundle =
            crate::external_agent::executor::lifecycle::repository::snapshot_bundle(&command.cwd)?;
        entries.push(ManifestEntry::input_file(
            LogicalPath::new(crate::external_agent::executor::lifecycle::repository::BUNDLE_PATH)?,
            ManifestPurpose::Schema,
            bundle,
        )?);
        Ok(remote_execution::SupervisedSshInputs {
            manifest: InputManifest::new(entries)?,
            launch: LaunchSpec::new(
                TypedArgv::new(args)?,
                LogicalPath::new("input/prompt")?,
                BoundedMillis::new(u64::try_from(command.timeout.as_millis())?)?,
            ),
            outputs: OutputPolicy::new(
                4 * MAX_INPUT,
                1024,
                scopes
                    .iter()
                    .map(|s| {
                        LogicalPath::new(format!(
                            "workspace/{}",
                            s.to_string_lossy().replace('\\', "/")
                        ))
                    })
                    .collect::<std::result::Result<_, _>>()?,
                vec![
                    DeclaredOutput::new(
                        LogicalPath::new("output/result")?,
                        "application/json",
                        MAX_INPUT,
                    )?,
                    DeclaredOutput::new(
                        LogicalPath::new("output/events")?,
                        "application/x-ndjson",
                        MAX_INPUT,
                    )?,
                ],
                2 * MAX_INPUT,
            )?,
        })
    }

    fn import_candidate(&self, _: &ExternalAgentCommand, _: &CollectedResult) -> Result<()> {
        bail!("SSH candidate import requires the coordinator's frozen repository manifest")
    }

    fn import_candidate_from_inputs(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        manifest.revalidate()?;
        if manifest.digest() != result.identity().staged_digest() {
            bail!("SSH candidate differs from coordinator's frozen staging manifest");
        }
        let bundle = manifest
            .entries()
            .iter()
            .find(|entry| {
                entry.path().as_str()
                    == crate::external_agent::executor::lifecycle::repository::BUNDLE_PATH
            })
            .and_then(ManifestEntry::input_bytes)
            .context("SSH candidate repository bundle is missing from frozen inputs")?;
        candidate::import(command, result, bundle).map(|_| ())
    }

    fn revalidate_candidate_from_inputs(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        candidate::revalidate_from_inputs(command, result, manifest)
    }

    fn cleanup_after_candidate_import(&self) -> bool {
        // Durable collection and completed/refused import permit terminal
        // cleanup only. They never establish native acceptance authority.
        true
    }

    fn recapture(&self, _: &ExternalAgentCommand, _: &CollectedResult) -> Result<ExternalAgentRun> {
        bail!("remote candidate bytes cannot create native runtime evidence")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        executor::{ExecutorLimits, SshConfig, SshConfigInput},
        peer_registry::{PeerError, PeerRegistryStore, SshHostKeyMaterial},
    };
    use std::os::unix::fs::PermissionsExt;

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";
    const CHANGED_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID1AF8PoQ4lakrcKp00bfrycmCzPLsSWjMDNVfEq9GYM";

    #[test]
    fn operator_peer_placement_round_trip_requires_pinned_fresh_admission() {
        let Some(f) = Fixture::new("remote_cli::operator_peer_placement_round_trip") else {
            return;
        };
        let root = f.binary.parent().unwrap();
        let known = root.join("placement-known-hosts");
        write(&known, format!("workstation.local {KEY}\n"), 0o600);
        let path = root.join("placement-trust.json");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let role = RoleCategory::NonDelegatingTerminalWorker;
        let admission = serde_json::json!({
            "host_key": KEY, "key_generation": 1, "advertised_at": now,
            "expires_at": now + 30, "effective_capacity": 1,
            "runtimes": ["codex"], "role_categories": [role],
            "qualifications": [{"runtime": "codex", "role_category": role,
                "qualified_at": now, "expires_at": now + 3600}],
        });
        let document = serde_json::json!({
            "version": 1, "ssh_binary": f.binary,
            "targets": [{"target": f.spec.target, "identity_file": f.spec.identity_file,
                "known_hosts_file": known, "limits": f.spec.limits, "peer_admission": admission}],
        });
        write(&path, serde_json::to_vec(&document).unwrap(), 0o600);
        let hosts = operator_ssh_hosts(&path).unwrap();
        let _guard = remote_execution::bind_supervised_ssh_hosts(hosts).unwrap();
        let raw = serde_json::json!({"runtime": "codex", "role_category": role,
            "placement": {"peer_id": "workstation", "runtime": "codex", "role_category": role}});
        let mut metadata = AssignmentMetadata::default();
        assignment_executor::parse_assignment_executor(
            &raw,
            "assignment",
            Some("worker"),
            &mut metadata,
        )
        .unwrap();
        assert_eq!(
            metadata.executor("assignment", Some("worker")),
            ExecutorSelection::ssh(f.spec.target.clone())
        );
        assignment_executor::validate_assignment_executors_pre_dispatch(&metadata).unwrap();
        let mut normalized = serde_json::json!({"runtime":"codex", "role_category":role});
        assignment_executor::serialize_assignment_executor(
            &mut normalized,
            "assignment",
            Some("worker"),
            &metadata,
        )
        .unwrap();
        assert_eq!(normalized["placement"], raw["placement"]);
        assert!(normalized.get("executor").is_none());
        let mut missing = raw.clone();
        missing["placement"]["peer_id"] = serde_json::json!("missing");
        assert!(assignment_executor::parse_assignment_executor(
            &missing,
            "assignment",
            None,
            &mut AssignmentMetadata::default()
        )
        .is_err());
        let mut invalid = raw.clone();
        invalid["executor"] = serde_json::json!({"kind":"local"});
        assert!(assignment_executor::parse_assignment_executor(
            &invalid,
            "assignment",
            None,
            &mut AssignmentMetadata::default()
        )
        .is_err());
        invalid = raw.clone();
        invalid["placement"]["effective_capacity"] = serde_json::json!(9);
        assert!(assignment_executor::parse_assignment_executor(
            &invalid,
            "assignment",
            None,
            &mut AssignmentMetadata::default()
        )
        .is_err());
        invalid = raw;
        invalid["runtime"] = serde_json::json!("other");
        assert!(assignment_executor::parse_assignment_executor(
            &invalid,
            "assignment",
            None,
            &mut AssignmentMetadata::default()
        )
        .is_err());
        let mut untrusted = document.clone();
        untrusted["targets"][0]["peer_admission"]["host_key"] = serde_json::json!(CHANGED_KEY);
        write(&path, serde_json::to_vec(&untrusted).unwrap(), 0o600);
        assert!(operator_ssh_hosts(&path).is_err());
        let mut expired = document;
        expired["targets"][0]["peer_admission"]["expires_at"] = serde_json::json!(now - 1);
        write(&path, serde_json::to_vec(&expired).unwrap(), 0o600);
        let _expired =
            remote_execution::bind_supervised_ssh_hosts(operator_ssh_hosts(&path).unwrap())
                .unwrap();
        assert!(assignment_executor::parse_assignment_executor(
            &normalized,
            "assignment",
            Some("worker"),
            &mut AssignmentMetadata::default()
        )
        .is_err());
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        store: PeerRegistryStore,
        binary: PathBuf,
        spec: PeerRegistrySshTargetSpec,
    }

    fn write(path: &Path, bytes: impl AsRef<[u8]>, mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    impl Fixture {
        fn new(name: &str) -> Option<Self> {
            if crate::containment_probe::skip_if_host_ownership_unavailable(name).unwrap() {
                return None;
            }
            let temp = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let root = temp.path().canonicalize().unwrap();
            let store =
                PeerRegistryStore::new(root.join("private").join("peers.json"), "alice").unwrap();
            store
                .update(|registry| {
                    registry.pair_with_public_key(
                        "workstation",
                        "Workstation",
                        "ssh://workstation.local:22",
                        KEY,
                        100,
                    )
                })
                .unwrap();
            let identity_file = root.join("identity");
            write(&identity_file, b"inert offline identity fixture", 0o600);
            let binary = root.join("ssh");
            // No test launches this executable or opens a network connection.
            write(&binary, b"#!/bin/sh\nexit 99\n", 0o700);
            let target = serde_json::from_value(serde_json::json!({
                "host_id": "workstation", "endpoint": "workstation.local",
                "user": "runner", "port": 22,
                "root": "/srv/maco", "helper": "/usr/bin/maco-helper",
            }))
            .unwrap();
            Some(Self {
                _temp: temp,
                store,
                binary,
                spec: PeerRegistrySshTargetSpec {
                    target,
                    identity_file,
                    limits: ExecutorLimits {
                        max_workspace_entries: 10,
                        max_workspace_bytes: 4096,
                        max_file_bytes: 4096,
                        max_stdout_bytes: 4096,
                        max_stderr_bytes: 4096,
                        max_event_count: 32,
                        max_event_bytes: 4096,
                        max_request_bytes: 65536,
                        max_receipt_bytes: 65536,
                        connect_timeout_millis: 1000,
                        execution_timeout_millis: 5000,
                        cancellation_grace_millis: 100,
                        poll_interval_millis: 10,
                    },
                    expected_generation: 1,
                    host_key: KEY.into(),
                },
            })
        }

        fn input(&self) -> SshConfigInput {
            SshConfigInput {
                host_id: self.spec.target.host_id.as_str().into(),
                host: self.spec.target.endpoint.as_str().into(),
                user: self.spec.target.user.as_str().into(),
                port: self.spec.target.port.get(),
                remote_root: self.spec.target.root.as_str().into(),
                helper_path: self.spec.target.helper.as_str().into(),
                identity_file: self.spec.identity_file.clone(),
                known_hosts_file: PathBuf::new(),
                limits: self.spec.limits.clone(),
            }
        }

        fn targets(&self) -> Vec<(ExecutorSelection, SshConfig)> {
            let config = SshConfig::from_peer_registry(
                self.input(),
                &self.store,
                1,
                SshHostKeyMaterial::PublicKey(KEY),
            )
            .unwrap();
            vec![(ExecutorSelection::ssh(self.spec.target.clone()), config)]
        }

        fn hosts(&self) -> Result<Vec<remote_execution::SupervisedSshHost>> {
            operator_ssh_hosts_from_peer_registry(
                &self.binary,
                &self.store,
                std::slice::from_ref(&self.spec),
            )
        }
    }

    #[test]
    fn paired_peer_builds_and_binds_exact_ssh_selection() {
        let Some(f) = Fixture::new("remote_cli::paired_peer_builds_and_binds_exact_ssh_selection")
        else {
            return;
        };
        let selection = ExecutorSelection::ssh(f.spec.target.clone());
        let trust = OperatorTrust::from_peer_registry(&f.binary, f.targets()).unwrap();
        trust.validate().unwrap();
        let hosts = f.hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].selection(), &selection);
        hosts[0].validate_trust().unwrap();
        let previous = remote_execution::current_hosts();
        {
            let _guard = bind_operator_ssh_from_peer_registry(
                &f.binary,
                &f.store,
                std::slice::from_ref(&f.spec),
            )
            .unwrap();
            let bound = remote_execution::current_hosts();
            assert_eq!(bound.len(), 1);
            assert_eq!(bound[0].selection(), &selection);
            bound[0].validate_trust().unwrap();
        }
        assert_eq!(remote_execution::current_hosts(), previous);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn supervised_advance_bounds_peer_registry_lock_wait() {
        use crate::external_agent::executor::RunId;
        use crate::safe_state::{KernelStateLock, SafeRoot};
        use std::{num::NonZeroU32, time::Instant};

        for (execution_millis, launch_millis) in [(150, 1000), (5000, 150)] {
            let Some(mut f) =
                Fixture::new("remote_cli::supervised_advance_bounds_peer_registry_lock_wait")
            else {
                return;
            };
            f.spec.limits.connect_timeout_millis = 100;
            f.spec.limits.execution_timeout_millis = execution_millis;
            f.spec.limits.validate().unwrap();
            let (selection, config) = f.targets().pop().unwrap();
            let trust = OperatorTrust::from_peer_registry(
                &f.binary,
                vec![(selection.clone(), config.clone())],
            )
            .unwrap();
            let client = LifecycleSshClient::new(trust, &config).unwrap();
            let host =
                SupervisedSshExecutor::configure(&selection, Some(config), |_| Ok(client)).unwrap();
            let prompt = LogicalPath::new("input/prompt").unwrap();
            let mut attempt = host
                .prepare(
                    SupervisedAttemptId {
                        run_id: RunId::new("offline-run").unwrap(),
                        assignment_id: AssignmentId::new("offline-assignment").unwrap(),
                        attempt: NonZeroU32::new(1).unwrap(),
                        nonce: Nonce::new("offline-nonce").unwrap(),
                    },
                    InputManifest::new(vec![ManifestEntry::input_file(
                        prompt.clone(),
                        ManifestPurpose::Prompt,
                        b"offline prompt".to_vec(),
                    )
                    .unwrap()])
                    .unwrap(),
                    LaunchSpec::new(
                        TypedArgv::new(vec![
                            TypedArg::Literal(BoundedLiteral::new("offline-unused").unwrap()),
                            TypedArg::FinalStdinMarker,
                        ])
                        .unwrap(),
                        prompt,
                        BoundedMillis::new(launch_millis).unwrap(),
                    ),
                    OutputPolicy::new(
                        1024,
                        1,
                        vec![LogicalPath::new("workspace").unwrap()],
                        vec![],
                        1024,
                    )
                    .unwrap(),
                    ProcessCancellation::new(),
                    TerminationPolicy::new(
                        BoundedMillis::new(20).unwrap(),
                        BoundedMillis::new(30).unwrap(),
                    ),
                )
                .unwrap();

            let private_dir = f.binary.parent().unwrap().join("private");
            let root = SafeRoot::open_or_create(&private_dir).unwrap();
            let held_lock =
                KernelStateLock::acquire_direct(&root, ".peer-lock-peers.json").unwrap();
            let started = Instant::now();
            let error = attempt.advance().unwrap_err();
            assert!(started.elapsed() < Duration::from_secs(2));
            assert!(matches!(&error, ExecutorError::NotStarted(_)));
            assert!(error.to_string().contains("SSH trust configuration"));
            assert!(attempt.execution_query().is_none());

            if execution_millis == 150 {
                let started = Instant::now();
                assert!(host.validate_trust().is_err());
                assert!(started.elapsed() < Duration::from_secs(2));
            }
            drop(held_lock);
            host.validate_trust().unwrap();
        }
    }

    #[test]
    fn peer_registry_refuses_unpaired_stale_wrong_key_and_endpoint() {
        for (case, expected) in [
            ("unpaired", PeerError::Unpaired),
            ("generation", PeerError::StaleGeneration),
            ("key", PeerError::FingerprintMismatch),
            ("endpoint", PeerError::EndpointMismatch),
            ("fingerprint-only", PeerError::InvalidPublicKey),
        ] {
            let Some(mut f) = Fixture::new(
                "remote_cli::peer_registry_refuses_unpaired_stale_wrong_key_and_endpoint",
            ) else {
                return;
            };
            match case {
                "unpaired" => {
                    f.store.update(|r| r.unpair("workstation")).unwrap();
                }
                "generation" => f.spec.expected_generation = 2,
                "key" => f.spec.host_key = CHANGED_KEY.into(),
                "endpoint" => f.spec.target.endpoint = Endpoint::new("other.local").unwrap(),
                "fingerprint-only" => {
                    f.spec.host_key = crate::peer_registry::SshPublicKey::parse(KEY)
                        .unwrap()
                        .fingerprint()
                        .into();
                }
                _ => unreachable!(),
            }
            let error = f.hosts().unwrap_err();
            assert_eq!(error.downcast_ref::<PeerError>(), Some(&expected), "{case}");
        }
    }

    #[test]
    fn peer_registry_rejects_empty_oversized_and_duplicate_specs_and_targets() {
        let Some(f) = Fixture::new(
            "remote_cli::peer_registry_rejects_empty_oversized_and_duplicate_specs_and_targets",
        ) else {
            return;
        };
        for specs in [vec![], vec![f.spec.clone(); 33], vec![f.spec.clone(); 2]] {
            let error =
                operator_ssh_hosts_from_peer_registry(&f.binary, &f.store, &specs).unwrap_err();
            assert!(error.to_string().contains(if specs.len() == 2 {
                "duplicate operator host ID"
            } else {
                "requires 1 to 32 targets"
            }));
        }
        let targets = f.targets();
        for targets in [
            vec![],
            vec![targets[0].clone(); 33],
            vec![targets[0].clone(); 2],
        ] {
            let error = OperatorTrust::from_peer_registry(&f.binary, targets)
                .err()
                .unwrap();
            assert!(
                error.to_string().contains("targets")
                    || error.to_string().contains("duplicate operator host ID")
            );
        }
    }

    #[test]
    fn peer_registry_requires_registry_config_and_exact_ssh_selection() {
        let Some(f) = Fixture::new(
            "remote_cli::peer_registry_requires_registry_config_and_exact_ssh_selection",
        ) else {
            return;
        };
        let targets = f.targets();
        let (selection, config) = &targets[0];
        let mut input = f.input();
        input.known_hosts_file = config.known_hosts_file().to_path_buf();
        let plain = SshConfig::new(input).unwrap();
        let error = OperatorTrust::from_peer_registry(&f.binary, vec![(selection.clone(), plain)])
            .err()
            .unwrap();
        assert_eq!(
            error.to_string(),
            "peer-registry operator SSH trust requires SshConfig::from_peer_registry"
        );
        let mut selections = vec![ExecutorSelection::local()];
        for (field, value) in [
            ("host_id", serde_json::json!("other")),
            ("endpoint", serde_json::json!("other.local")),
            ("user", serde_json::json!("other")),
            ("port", serde_json::json!(2222)),
            ("root", serde_json::json!("/other")),
            ("helper", serde_json::json!("/other/helper")),
        ] {
            let mut target = serde_json::to_value(&f.spec.target).unwrap();
            target[field] = value;
            selections.push(ExecutorSelection::ssh(
                serde_json::from_value(target).unwrap(),
            ));
        }
        for selection in selections {
            let error = OperatorTrust::from_peer_registry(
                &f.binary,
                vec![(selection.clone(), config.clone())],
            )
            .err()
            .unwrap();
            assert!(
                error.to_string().contains("explicit SSH selection")
                    || error.to_string().contains("does not match"),
                "{selection:?}: {error:#}"
            );
        }
    }

    #[test]
    fn retained_peer_trust_refuses_unpair_and_rotation_without_local_fallback() {
        for rotate in [false, true] {
            let Some(f) = Fixture::new(
                "remote_cli::retained_peer_trust_refuses_unpair_and_rotation_without_local_fallback",
            ) else {
                return;
            };
            let targets = f.targets();
            let trust = OperatorTrust::from_peer_registry(&f.binary, targets.clone()).unwrap();
            let hosts = f.hosts().unwrap();
            trust.validate().unwrap();
            hosts[0].validate_trust().unwrap();
            let _guard = remote_execution::bind_supervised_ssh_hosts(hosts.clone()).unwrap();
            let expected = if rotate {
                f.store
                    .update(|r| r.rotate_with_public_key("workstation", CHANGED_KEY, 1, 101))
                    .unwrap();
                PeerError::StaleGeneration
            } else {
                f.store.update(|r| r.unpair("workstation")).unwrap();
                PeerError::Unpaired
            };
            let error = trust.validate().unwrap_err();
            assert_eq!(error.downcast_ref::<PeerError>(), Some(&expected));
            assert!(hosts[0].validate_trust().is_err());
            assert!(LifecycleSshClient::new(trust.clone(), &targets[0].1).is_err());
            let error = OperatorTrust::from_peer_registry(&f.binary, targets)
                .err()
                .unwrap();
            assert_eq!(error.downcast_ref::<PeerError>(), Some(&expected));
            assert!(remote_execution::bind_supervised_ssh_hosts(hosts.clone()).is_err());
            let bound = remote_execution::current_hosts();
            assert_eq!(bound, hosts);
            assert_eq!(
                bound[0].selection(),
                &ExecutorSelection::ssh(f.spec.target.clone())
            );
            assert!(bound[0].validate_trust().is_err());
            let root = f.binary.parent().unwrap();
            let absent_repo = root.join("absent-repository");
            let command = ExternalAgentCommand::codex(
                "offline-unused",
                &absent_repo,
                root.join("prompt"),
                root.join("events"),
                root.join("result"),
                Duration::from_secs(1),
            );
            let error = hosts[0]
                .dispatch(
                    &absent_repo,
                    remote_execution::SshDispatchIdentity {
                        run_id: "offline-run".into(),
                        assignment_id: "offline-assignment".into(),
                        worker_id: None,
                        attempt: std::num::NonZeroU32::new(1).unwrap(),
                    },
                    &[],
                    &command,
                    &ProcessCancellation::new(),
                )
                .unwrap_err();
            assert!(error.to_string().contains("SSH trust configuration"));
            assert!(!absent_repo.exists());
        }
    }

    #[test]
    fn peer_trust_keeps_binary_and_credential_pins() {
        for file in ["identity", "known-hosts", "binary"] {
            let Some(f) = Fixture::new("remote_cli::peer_trust_keeps_binary_and_credential_pins")
            else {
                return;
            };
            let trust = OperatorTrust::from_peer_registry(&f.binary, f.targets()).unwrap();
            trust.validate().unwrap();
            let path = match file {
                "identity" => &f.spec.identity_file,
                "known-hosts" => trust.targets()[0].1.known_hosts_file(),
                "binary" => &f.binary,
                _ => unreachable!(),
            };
            fs::write(path, b"changed offline fixture").unwrap();
            assert!(trust.validate().is_err(), "{file}");
        }
    }

    #[test]
    fn document_trust_retains_source_and_credential_validation() {
        let Some(f) =
            Fixture::new("remote_cli::document_trust_retains_source_and_credential_validation")
        else {
            return;
        };
        let root = f.binary.parent().unwrap();
        let known = root.join("document-known-hosts");
        write(&known, format!("workstation.local {KEY}\n"), 0o600);
        let path = root.join("trust.json");
        let document = serde_json::to_vec(&serde_json::json!({
            "version": 1, "ssh_binary": f.binary,
            "targets": [{"target": f.spec.target, "identity_file": f.spec.identity_file,
                "known_hosts_file": known, "limits": f.spec.limits}],
        }))
        .unwrap();
        write(&path, &document, 0o600);
        let trust = OperatorTrust::load(&path).unwrap();
        let hosts = operator_ssh_hosts(&path).unwrap();
        assert!(!trust.targets()[0].1.has_registry_trust());
        trust.validate().unwrap();
        hosts[0].validate_trust().unwrap();
        f.store.update(|r| r.unpair("workstation")).unwrap();
        trust.validate().unwrap();
        hosts[0].validate_trust().unwrap();
        {
            let _guard = bind_operator_ssh(&path).unwrap();
            assert_eq!(remote_execution::current_hosts().len(), 1);
        }
        fs::write(&path, b"{}").unwrap();
        assert!(trust
            .validate()
            .unwrap_err()
            .to_string()
            .contains("operator SSH trust changed; reload required"));
        assert!(OperatorTrust::load(&path).is_err());
        write(&path, document, 0o600);
        let trust = OperatorTrust::load(&path).unwrap();
        fs::write(&f.spec.identity_file, b"changed identity fixture").unwrap();
        assert!(trust.validate().is_err());
    }

    #[test]
    fn candidate_coordinator_refuses_import_and_native_recapture() {
        use crate::external_agent::executor::RunId;
        use remote_execution::SupervisedSshCoordinator;

        struct OfflineTransport;
        impl SshTransport for OfflineTransport {
            fn stage(&self, r: StageTransportRequest) -> TransportCall<StageTransportReceipt> {
                TransportCall::Response(StageTransportReceipt::from_wire(
                    EXECUTOR_PROTOCOL_VERSION,
                    r.stage.key().clone(),
                    r.stage.identity().clone(),
                    r.stage.manifest().digest().clone(),
                    SessionId::new("offline-session").unwrap(),
                    WorkspaceId::new("offline-workspace").unwrap(),
                ))
            }
            fn launch(&self, r: LaunchTransportRequest) -> TransportCall<LaunchReceipt> {
                let s = r.submitted;
                let a = s.assignment();
                let identity = ExecutionIdentity::from_wire(
                    a.host_id().clone(),
                    a.run_id().clone(),
                    a.assignment_id().clone(),
                    a.nonce().clone(),
                    s.staged_digest().clone(),
                    s.session_id().clone(),
                    s.workspace_id().clone(),
                    s.launch_spec_digest().clone(),
                    s.collection_authority().clone(),
                    41,
                    41,
                    StartToken::new("offline-start").unwrap(),
                    s.launch_key().clone(),
                )
                .unwrap();
                TransportCall::Response(LaunchReceipt::from_wire(
                    EXECUTOR_PROTOCOL_VERSION,
                    s.launch_key().clone(),
                    identity,
                ))
            }
            fn collect(&self, r: CollectionTransportRequest) -> TransportCall<CollectionReceipt> {
                let patch = CollectedBlob::checksummed(Vec::new(), 1024).unwrap();
                let digest = CollectionReceipt::canonical_manifest_digest(
                    EXECUTOR_PROTOCOL_VERSION,
                    &r.key,
                    &r.identity,
                    &r.policy_digest,
                    &patch,
                    &[],
                    &[],
                );
                TransportCall::Response(
                    CollectionReceipt::from_wire_bounded(
                        EXECUTOR_PROTOCOL_VERSION,
                        r.key,
                        r.identity,
                        r.policy_digest,
                        patch,
                        vec![],
                        vec![],
                        digest,
                        &r.read_limits,
                    )
                    .unwrap(),
                )
            }
            fn status(&self, _: StatusTransportRequest) -> TransportCall<StatusReceipt> {
                panic!("unused offline operation")
            }
            fn wait(&self, _: WaitTransportRequest) -> TransportCall<WaitReceipt> {
                panic!("unused offline operation")
            }
            fn control(&self, _: ControlTransportRequest) -> TransportCall<ControlReceipt> {
                panic!("unused offline operation")
            }
            fn cleanup(&self, _: CleanupTransportRequest) -> TransportCall<CleanupReceipt> {
                panic!("candidate refusal must not clean up remote evidence")
            }
        }
        let target: SshTargetConfig = serde_json::from_value(serde_json::json!({
            "host_id": "offline", "endpoint": "offline.invalid", "user": "runner",
            "port": 22, "root": "/srv/maco", "helper": "/usr/bin/maco-helper",
        }))
        .unwrap();
        let executor = SshExecutor::new(target.clone(), OfflineTransport);
        let prompt = LogicalPath::new("input/prompt").unwrap();
        let stage = StageRequest::new(
            AssignmentIdentity::new(
                target.host_id,
                RunId::new("offline-run").unwrap(),
                AssignmentId::new("offline-assignment").unwrap(),
                Nonce::new("offline-nonce").unwrap(),
            ),
            InputManifest::new(vec![ManifestEntry::input_file(
                prompt.clone(),
                ManifestPurpose::Prompt,
                b"offline prompt".to_vec(),
            )
            .unwrap()])
            .unwrap(),
            LaunchSpec::new(
                TypedArgv::new(vec![
                    TypedArg::Literal(BoundedLiteral::new("offline-unused").unwrap()),
                    TypedArg::FinalStdinMarker,
                ])
                .unwrap(),
                prompt,
                BoundedMillis::new(1000).unwrap(),
            ),
            OutputPolicy::new(
                1024,
                1,
                vec![LogicalPath::new("workspace").unwrap()],
                vec![],
                1024,
            )
            .unwrap(),
        )
        .unwrap();
        let Effect::Confirmed(staged) = executor.stage(stage).unwrap() else {
            panic!("offline staging must be confirmed");
        };
        let Effect::Confirmed(launched) = executor.launch(LaunchRequest::new(staged)).unwrap()
        else {
            panic!("offline launch must be confirmed");
        };
        let Effect::Confirmed(result) = executor
            .collect(CollectRequest::new(launched.identity().clone()))
            .unwrap()
        else {
            panic!("offline collection must be confirmed");
        };
        assert!(result.is_candidate_evidence_only());
        let command = ExternalAgentCommand::codex(
            "offline-unused",
            Path::new("/offline"),
            PathBuf::from("/offline/prompt"),
            PathBuf::from("/offline/events"),
            PathBuf::from("/offline/result"),
            Duration::from_secs(1),
        );
        assert!(CandidateCoordinator
            .import_candidate(&command, &result)
            .unwrap_err()
            .to_string()
            .contains("repository"));
        assert!(CandidateCoordinator
            .recapture(&command, &result)
            .unwrap_err()
            .to_string()
            .contains("remote candidate bytes cannot create native runtime evidence"));
    }
}
