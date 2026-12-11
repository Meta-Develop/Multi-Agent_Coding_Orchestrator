//! Candidate-only operator route. Native runtime authority is never reconstructed
//! from a remote output file. Bounded candidates are imported in isolation;
//! publication still requires independent trusted native recapture.
use super::*;
use crate::{
    external_agent::executor::{
        lifecycle::{repository, LifecycleSshClient, OperatorTrust},
        *,
    },
    safe_state::{BoundedRegularReader, SafeRoot},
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

pub(super) struct CandidateCoordinator;
const MAX_INPUT: u64 = 1024 * 1024;
const MAX_SCHEMA_INPUTS: usize = 8;
const MAX_JOURNAL_OUTPUTS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CandidateStage {
    Committed,
    Predecessor,
}

fn candidate_input(path: &Path, logical: &str, purpose: ManifestPurpose) -> Result<ManifestEntry> {
    Ok(ManifestEntry::input_file(
        LogicalPath::new(logical)?,
        purpose,
        BoundedRegularReader::read_tree_no_follow(path, MAX_INPUT)?,
    )?)
}

fn candidate_report_schemas(
    command: &ExternalAgentCommand,
    stage: CandidateStage,
) -> Result<Vec<ManifestEntry>> {
    if command.read_only_input_files.len() > MAX_SCHEMA_INPUTS {
        bail!("SSH candidate report schema count exceeds the staging limit");
    }
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for path in &command.read_only_input_files {
        let Some(output_schema) = &command.output_schema else {
            bail!("SSH read-only inputs require a remote binding or an assignment output schema");
        };
        if path == output_schema || !seen.insert(path) {
            continue;
        }
        // The supervisor binds its report schemas as siblings of the generated
        // output schema. Other local file capabilities need an explicit remote binding.
        let name = path
            .file_name()
            .and_then(OsStr::to_str)
            .filter(|name| name.ends_with(".schema.json"))
            .filter(|_| path.parent() == output_schema.parent())
            .context("SSH read-only input is outside the assignment schema binding")?;
        let purpose = if stage == CandidateStage::Committed {
            validate_candidate_input_path(path)?;
            ManifestPurpose::ReadOnlyInput
        } else {
            ManifestPurpose::Schema
        };
        entries.push(candidate_input(
            path,
            &format!("input/schemas/{name}"),
            purpose,
        )?);
    }
    Ok(entries)
}

fn validate_candidate_input_path(path: &Path) -> Result<()> {
    repository::source_path(
        path.file_name()
            .and_then(OsStr::to_str)
            .context("SSH input file name is not UTF-8")?,
    )?;
    for part in path.components() {
        match part {
            std::path::Component::Normal(name) => {
                let name = name.to_str().context("SSH input path is not UTF-8")?;
                // Local containing directories are omitted from the manifest.
                // Apply the credential-name policy without requiring portable
                // spelling of checkout ancestors or rejecting the run store.
                let portable = name.replace(
                    |ch: char| !ch.is_ascii_alphanumeric() && !matches!(ch, '.' | '-' | '_'),
                    "_",
                );
                if !portable.eq_ignore_ascii_case(".mars") {
                    repository::source_path(&portable)?;
                }
            }
            std::path::Component::ParentDir => bail!("SSH input path contains parent traversal"),
            _ => {}
        }
    }
    Ok(())
}

fn candidate_journal_paths(command: &ExternalAgentCommand) -> Result<Vec<LogicalPath>> {
    if command.worker_journal_artifacts.len() > MAX_JOURNAL_OUTPUTS {
        bail!("SSH candidate journal count exceeds the collection limit");
    }
    command
        .worker_journal_artifacts
        .iter()
        .map(|journal| {
            let subject = AssignmentId::new(&journal.worker_id)?;
            let relative = format!("worker-journals/{}.jsonl", subject.as_str());
            repository::source_path(&relative)?;
            Ok(LogicalPath::new(format!("output/{relative}"))?)
        })
        .collect()
}

fn translate_candidate_prompt(
    command: &ExternalAgentCommand,
    prompt: Vec<u8>,
    journals: &[LogicalPath],
) -> Result<Vec<u8>> {
    let mut paths = vec![
        (command.cwd.as_path(), ".".to_owned()),
        (
            command.output_last_message.as_path(),
            "../output/result".into(),
        ),
        (command.prompt.as_path(), "../input/prompt".into()),
        (command.json_log.as_path(), "<coordinator log>".into()),
    ];
    if let Some(schema) = &command.output_schema {
        paths.push((schema, "../input/schema".into()));
        for input in &command.read_only_input_files {
            if input != schema {
                let name = input
                    .file_name()
                    .and_then(OsStr::to_str)
                    .context("SSH schema name")?;
                paths.push((input, format!("../input/schemas/{name}")));
            }
        }
    }
    for (journal, logical) in command.worker_journal_artifacts.iter().zip(journals) {
        paths.push((&journal.path, format!("../{}", logical.as_str())));
        paths.push((&journal.incoming_root, "../output".into()));
    }
    if let Some(lifecycle) = &command.agent_lifecycle {
        paths.push((&lifecycle.registry_repo, "<coordinator repository>".into()));
    }
    for root in &command.hidden_roots {
        paths.push((root, "<coordinator path>".into()));
    }
    // Translate rendered coordinator paths before sending the opaque task text.
    // Longer bindings win over their containing directories.
    paths.sort_by_key(|(path, _)| std::cmp::Reverse(path.as_os_str().len()));
    let mut prompt = String::from_utf8(prompt).context("SSH candidate prompt is not UTF-8")?;
    for (path, logical) in paths {
        if path.is_absolute() && path.parent().is_some() {
            let rendered = path.to_str().context("SSH prompt path is not UTF-8")?;
            prompt = prompt.replace(rendered, &logical);
            #[cfg(windows)]
            prompt = prompt
                .replace(&rendered.replace('\\', "/"), &logical)
                .replace(&rendered.replace('\\', "\\\\"), &logical);
        }
    }
    let mut translated = String::with_capacity(prompt.len());
    for line in prompt.lines() {
        let line = if line.starts_with("- Run artifact root: ") {
            "- Run artifact root: <coordinator artifacts>"
        } else if line.starts_with("- Artifact-only incoming root: ") {
            "- Artifact-only incoming root: ../output"
        } else {
            line
        };
        translated.push_str(line);
        translated.push('\n');
    }
    translated.push_str(
        "\nSSH candidate execution\n\
         Work only in the assigned paths under the current directory. Return the schema-valid report as your final message.\n\
         Local journal append and supervisor messaging bindings are unavailable. Use the remote tools for this candidate and report only observed evidence.\n\
         Staged report schemas are under ../input/schemas when declared.\n",
    );
    for journal in journals {
        translated.push_str(&format!(
            "If the remote runtime emits this journal, its declared output path is ../{}.\n",
            journal.as_str()
        ));
    }
    Ok(translated.into_bytes())
}

impl CandidateCoordinator {
    /// Absolute lexical form of a log parent; parent traversal is refused.
    fn normalize_log_parent(parent: &Path) -> Result<PathBuf> {
        let absolute = if parent.is_absolute() {
            parent.to_path_buf()
        } else {
            std::env::current_dir()
                .context("resolve current directory for SSH JSON log parent")?
                .join(parent)
        };
        let mut normalized = PathBuf::new();
        for component in absolute.components() {
            match component {
                std::path::Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
                std::path::Component::RootDir => {
                    normalized.push(Path::new(std::path::MAIN_SEPARATOR_STR))
                }
                std::path::Component::CurDir => {}
                std::path::Component::Normal(segment) => normalized.push(segment),
                std::path::Component::ParentDir => {
                    bail!("SSH JSON log parent contains parent traversal")
                }
            }
        }
        // Reject NUL anywhere before any ancestor can be created.
        if normalized.as_os_str().as_encoded_bytes().contains(&0) {
            bail!("SSH JSON log parent contains a NUL byte");
        }
        Ok(normalized)
    }
}

impl remote_execution::SupervisedSshCoordinator for CandidateCoordinator {
    fn prepare(&self, _: &ExternalAgentCommand) -> Result<remote_execution::SupervisedSshInputs> {
        bail!("SSH candidate preparation requires assignment scopes")
    }

    fn command_uses_canonical_candidate_route(&self, command: &ExternalAgentCommand) -> bool {
        remote_execution::is_native_codex_command(command)
            && !command.codex_managed_worker_requests_enabled()
            && !command.codex_managed_readonly_continuation_enabled()
            && command.workspace_access == WorkspaceAccess::ReadWrite
            && command.writable_launch_target
                == crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree
            && command.environment_requirements.is_empty()
    }

    fn prepare_for_scopes(
        &self,
        command: &ExternalAgentCommand,
        scopes: &[PathBuf],
    ) -> Result<remote_execution::SupervisedSshInputs> {
        if !self.command_uses_canonical_candidate_route(command) {
            bail!(
                "SSH candidate route requires a Codex candidate command; this runtime or execution capability requires a remote binding"
            );
        }
        Self::prepare_candidate_inputs(
            command,
            scopes,
            command.codex_native_delegation_is_disabled(),
            CandidateStage::Committed,
        )
    }

    fn prepare_predecessor_recovery_for_scopes(
        &self,
        command: &ExternalAgentCommand,
        scopes: &[PathBuf],
    ) -> Result<Option<remote_execution::SupervisedSshInputs>> {
        if !self.command_uses_canonical_candidate_route(command) {
            return Ok(None);
        }
        Self::prepare_candidate_inputs(
            command,
            scopes,
            command.codex_native_delegation_is_disabled(),
            CandidateStage::Predecessor,
        )
        .map(Some)
    }

    fn prepare_legacy_head_recovery_for_scopes(
        &self,
        command: &ExternalAgentCommand,
        scopes: &[PathBuf],
    ) -> Result<Option<remote_execution::SupervisedSshInputs>> {
        if command.invocation != crate::external_agent::ExternalAgentInvocation::CodexSupervisor
            || command.runtime_adapter.is_some()
            || !command.worker_journal_artifacts.is_empty()
            || !command.read_only_input_files.is_empty()
            || !command.environment_requirements.is_empty()
            || command.codex_managed_worker_requests_enabled()
            || command.codex_managed_readonly_continuation_enabled()
            || command.codex_native_delegation_is_disabled()
            || command.writable_launch_target
                != crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree
        {
            return Ok(None);
        }
        // Keep the workspace access in the command digest while reproducing
        // HEAD's staging bytes for plain Codex, including read-only recovery.
        Self::prepare_candidate_inputs(command, scopes, false, CandidateStage::Predecessor)
            .map(Some)
    }

    fn import_candidate(&self, _: &ExternalAgentCommand, _: &CollectedResult) -> Result<()> {
        bail!("SSH candidate import requires the coordinator's frozen repository manifest")
    }

    fn import_candidate_in_repo_pinned(
        &self,
        candidate_parent: &SafeRoot,
        _: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        candidate::import(candidate_parent, result, manifest)
    }

    fn legacy_candidate_dir_for_recovery(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
    ) -> Result<Option<PathBuf>> {
        let parent = command
            .json_log
            .parent()
            .context("SSH JSON log has no parent")?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        // The no-follow walk includes the log parent. Only the candidate store
        // must satisfy the owner-private policy.
        let root = match SafeRoot::open_existing(parent.join(remote_execution::CANDIDATE_DIRECTORY))
        {
            Ok(root) => root.require_owner_private()?,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(None)
            }
            Err(error) => return Err(error).context("inspect SSH candidate directory"),
        };
        Ok(root
            .direct_child_exists(result.binding().collection_key().as_str())?
            .then(|| root.path().to_path_buf()))
    }

    fn log_adjacent_candidate_parent_for_recovery(
        &self,
        command: &ExternalAgentCommand,
        canonical_candidate_dir: &Path,
    ) -> Result<Option<SafeRoot>> {
        let parent = command
            .json_log
            .parent()
            .context("SSH JSON log has no parent")?;
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let parent = match SafeRoot::open_existing_and_flush_parents(parent) {
            Ok(parent) => parent,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                // Absent log parent: resolve lexically, reject traversal, and
                // refuse any overlap with the strict canonical store before mkdir.
                let normalized = Self::normalize_log_parent(parent)?;
                let candidate = normalized.join(remote_execution::CANDIDATE_DIRECTORY);
                let canonical_mars = canonical_candidate_dir.parent();
                if normalized.starts_with(canonical_candidate_dir)
                    || candidate.starts_with(canonical_candidate_dir)
                    || canonical_mars.is_some_and(|mars| normalized == mars)
                {
                    return Ok(None);
                }
                SafeRoot::open_or_create_and_flush_parents(&normalized)
                    .context("create SSH JSON log parent for candidate recovery")?
            }
            Err(error) => return Err(error).context("inspect SSH JSON log parent"),
        };
        if parent
            .direct_child(remote_execution::CANDIDATE_DIRECTORY)?
            .starts_with(canonical_candidate_dir)
        {
            return Ok(None);
        }
        parent.verify()?;
        Ok(Some(parent))
    }

    fn revalidate_candidate_in_repo(
        &self,
        candidate_dir: &Path,
        _: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        // Walk the candidate store path without following symlinks and require
        // an owner-private store with an existing key.
        candidate::revalidate_candidate_root_from_inputs(
            &SafeRoot::open_existing(candidate_dir)?,
            result,
            manifest,
        )
    }

    fn revalidate_candidate_in_repo_pinned(
        &self,
        candidate_parent: &SafeRoot,
        _: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        candidate::revalidate_from_inputs(candidate_parent, result, manifest)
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

impl CandidateCoordinator {
    fn prepare_candidate_inputs(
        command: &ExternalAgentCommand,
        scopes: &[PathBuf],
        disable_native_delegation: bool,
        stage: CandidateStage,
    ) -> Result<remote_execution::SupervisedSshInputs> {
        let assignment_scopes = remote_execution::candidate_assignment_scopes(scopes)?;
        let program = command
            .program
            .to_str()
            .context("SSH program is not UTF-8")?;
        if stage == CandidateStage::Committed {
            AssignmentId::new(program).context("SSH requires a literal remote program name")?;
            repository::source_path(program)?;
            validate_candidate_input_path(&command.prompt)?;
        }
        let mut entries = candidate_report_schemas(command, stage)?;
        let journals = if stage == CandidateStage::Committed {
            candidate_journal_paths(command)?
        } else {
            Vec::new()
        };
        let mut prompt = BoundedRegularReader::read_tree_no_follow(&command.prompt, MAX_INPUT)?;
        if stage == CandidateStage::Committed {
            prompt = translate_candidate_prompt(command, prompt, &journals)?;
        } else if !command.worker_journal_artifacts.is_empty()
            || !command.read_only_input_files.is_empty()
        {
            // Local journal, messaging and output capabilities stay with the coordinator.
            // Carry source edits and a final message through the bounded candidate channel.
            prompt.extend_from_slice(
                b"\nSSH candidate execution\n\
                  Use the current directory as the assigned worktree. Return the report as your final message.\n\
                  The coordinator owns its journal, messaging and artifact paths. Report only evidence you observed.\n\
                  The staged report schemas are under ../input/schemas relative to the worktree.\n",
            );
        }
        if prompt.len() as u64 > MAX_INPUT {
            bail!("SSH candidate prompt exceeds the staging limit");
        }
        entries.push(ManifestEntry::input_file(
            LogicalPath::new("input/prompt")?,
            ManifestPurpose::Prompt,
            prompt,
        )?);
        let mut args = vec![
            TypedArg::Literal(BoundedLiteral::new(program)?),
            TypedArg::Literal(BoundedLiteral::new("exec")?),
            TypedArg::Literal(BoundedLiteral::new("--json")?),
        ];
        if disable_native_delegation {
            for feature in ["multi_agent", "goals"] {
                args.extend([
                    TypedArg::Literal(BoundedLiteral::new("--disable")?),
                    TypedArg::Literal(BoundedLiteral::new(feature)?),
                ]);
            }
        }
        if let Some(schema) = &command.output_schema {
            if stage == CandidateStage::Committed {
                validate_candidate_input_path(schema)?;
            }
            entries.push(candidate_input(
                schema,
                "input/schema",
                ManifestPurpose::Schema,
            )?);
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
        let mut outputs = Vec::new();
        for (path, media_type) in [
            (LogicalPath::new("output/result")?, "application/json"),
            (LogicalPath::new("output/events")?, "application/x-ndjson"),
        ]
        .into_iter()
        .chain(
            journals
                .into_iter()
                .map(|path| (path, "application/x-ndjson")),
        ) {
            entries.push(ManifestEntry::output_path(
                path.clone(),
                ManifestPurpose::DeclaredOutput,
                MAX_INPUT,
            )?);
            outputs.push(DeclaredOutput::new(path, media_type, MAX_INPUT)?);
        }
        let output_max_bytes = outputs.len() as u64 * MAX_INPUT;
        let bundle = match stage {
            CandidateStage::Committed => repository::committed_snapshot_bundle(&command.cwd)?,
            CandidateStage::Predecessor => repository::snapshot_bundle(&command.cwd)?,
        };
        entries.push(ManifestEntry::input_file(
            LogicalPath::new(repository::BUNDLE_PATH)?,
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
                assignment_scopes,
                outputs,
                output_max_bytes,
            )?,
        })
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
                "root": "/srv/mars", "helper": "/usr/bin/mars-helper",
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
            assert!(
                format!("{error:#}").contains("SSH trust configuration"),
                "{error:#}"
            );
            assert_eq!(
                error.downcast_ref::<remote_execution::LaunchCustody>(),
                Some(&remote_execution::LaunchCustody::Submitted)
            );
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
    fn modern_codex_candidate_stages_schemas_without_coordinator_authority() -> Result<()> {
        use remote_execution::SupervisedSshCoordinator;

        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let worktree = root.join("worktree");
        let repo = Repository::init(&worktree)?;
        fs::write(worktree.join("source.txt"), b"base\n")?;
        let mut index = repo.index()?;
        index.add_path(Path::new("source.txt"))?;
        index.write()?;
        let prompt = root.join("prompt");
        let schema_root = root.join(".mars/o2/runs/test/schemas");
        fs::create_dir_all(&schema_root)?;
        let schema = schema_root.join("worker-report.schema.json");
        let output_schema = schema_root.join("worker-report.codex-output.schema.json");
        let local_journal = root.join("private-journal");
        let original_prompt = format!(
            "Edit source.txt in {}\n- Run artifact root: {}\n- Execution journal path: {}\n",
            worktree.display(),
            schema_root.parent().unwrap().display(),
            local_journal.display(),
        );
        fs::write(&prompt, &original_prompt)?;
        fs::write(&local_journal, b"coordinator-only evidence")?;
        fs::write(&schema, b"{\"title\":\"worker report\"}")?;
        fs::write(&output_schema, b"{\"type\":\"object\"}")?;
        let mut command = ExternalAgentCommand::codex(
            "codex",
            &worktree,
            prompt,
            root.join("events"),
            root.join("result"),
            Duration::from_secs(10),
        )
        .with_read_only_input_file(&schema)
        .with_read_only_input_file(&schema)
        .with_read_only_input_file(&output_schema)
        .with_worker_journal_artifact("worker", &root, &local_journal)
        .with_codex_native_delegation_disabled();
        command.output_schema = Some(output_schema);
        command.runtime_adapter = Some(crate::runtime_adapter::RuntimeAdapterConfig::defaults(
            RuntimeId::Codex,
        ));
        let scopes = [PathBuf::from("source.txt")];
        let signature = git2::Signature::now("Test", "test@example.invalid")?;
        let tree = repo.find_tree(index.write_tree()?)?;
        repo.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])?;
        // The bundle for a fresh attempt follows HEAD even if its worktree drifts.
        fs::write(worktree.join("source.txt"), b"local edits\n")?;
        let inputs = CandidateCoordinator.prepare_for_scopes(&command, &scopes)?;
        let entries = inputs.manifest.entries();
        let schema_entry = entries
            .iter()
            .find(|entry| entry.path().as_str() == "input/schemas/worker-report.schema.json")
            .context("staged worker report schema")?;
        assert_eq!(
            schema_entry.input_bytes(),
            Some(fs::read(&schema)?.as_slice())
        );
        assert_eq!(schema_entry.purpose(), ManifestPurpose::ReadOnlyInput);
        assert_eq!(entries.len(), 7);
        let output = LogicalPath::new("output/worker-journals/worker.jsonl")?;
        let journal_entry = inputs
            .manifest
            .entry(&output)
            .context("journal declaration")?;
        assert_eq!(journal_entry.purpose(), ManifestPurpose::DeclaredOutput);
        assert!(journal_entry.input_bytes().is_none());
        assert!(inputs
            .outputs
            .declared_outputs()
            .iter()
            .any(|entry| { entry.path() == &output && entry.max_bytes() == MAX_INPUT }));
        let prompt = inputs
            .manifest
            .entry(&LogicalPath::new("input/prompt")?)
            .and_then(ManifestEntry::input_bytes)
            .context("staged prompt")?;
        let prompt = std::str::from_utf8(prompt)?;
        assert!(prompt.contains("../output/worker-journals/worker.jsonl"));
        assert!(!prompt.contains(root.to_str().unwrap()));
        assert_eq!(fs::read_to_string(&command.prompt)?, original_prompt);
        assert_eq!(fs::read(&local_journal)?, b"coordinator-only evidence");
        let predecessor = CandidateCoordinator
            .prepare_predecessor_recovery_for_scopes(&command, &scopes)?
            .context("predecessor stage")?;
        assert_eq!(predecessor.outputs.declared_outputs().len(), 2);
        assert!(predecessor.manifest.entry(&output).is_none());
        let bundle_path = LogicalPath::new(repository::BUNDLE_PATH)?;
        let bundle = |manifest: &InputManifest| {
            manifest
                .entry(&bundle_path)
                .and_then(ManifestEntry::input_digest)
                .cloned()
        };
        assert_ne!(bundle(&inputs.manifest), bundle(&predecessor.manifest));
        fs::write(worktree.join("source.txt"), b"more local edits\n")?;
        assert_eq!(
            bundle(&inputs.manifest),
            bundle(
                &CandidateCoordinator
                    .prepare_for_scopes(&command, &scopes)?
                    .manifest
            )
        );
        let argv = inputs.launch.argv().arguments();
        for feature in ["multi_agent", "goals"] {
            assert!(argv.windows(2).any(|pair| {
                matches!(pair, [TypedArg::Literal(flag), TypedArg::Literal(value)]
                    if flag.as_str() == "--disable" && value.as_str() == feature)
            }));
        }
        assert!(argv.contains(&TypedArg::ManifestPath(LogicalPath::new("input/schema")?)));
        assert_eq!(argv.last(), Some(&TypedArg::FinalStdinMarker));
        assert!(CandidateCoordinator
            .prepare_for_scopes(
                &command
                    .clone()
                    .with_read_only_input_file(root.join("auth.json")),
                &scopes,
            )
            .is_err());
        assert!(CandidateCoordinator
            .prepare_for_scopes(
                &command
                    .clone()
                    .with_worker_journal_artifact("../outside", &root, &local_journal,),
                &scopes,
            )
            .is_err());
        let mut absolute_program = command.clone();
        absolute_program.program = root.join("codex");
        assert!(CandidateCoordinator
            .prepare_for_scopes(&absolute_program, &scopes)
            .is_err());
        let mut unsupported = command.clone();
        unsupported
            .runtime_adapter
            .as_mut()
            .unwrap()
            .argument_template = vec!["override".into()];
        assert!(CandidateCoordinator
            .prepare_for_scopes(&unsupported, &scopes)
            .is_err());
        unsupported = command;
        unsupported.invocation = crate::external_agent::ExternalAgentInvocation::Grok;
        assert!(CandidateCoordinator
            .prepare_for_scopes(&unsupported, &scopes)
            .is_err());
        Ok(())
    }

    #[test]
    fn legacy_candidate_refuses_capabilities_outside_head_staging() -> Result<()> {
        use crate::external_agent::{
            EnvironmentConfiguration, EnvironmentCredential, EnvironmentExecutable,
            EnvironmentNetworkAccess, EnvironmentRequirement, EnvironmentSandboxCapability,
        };
        use remote_execution::SupervisedSshCoordinator;

        // Missing files ensure the capability guard runs before input staging.
        let command = ExternalAgentCommand::codex(
            "codex",
            "missing-worktree",
            "missing-prompt",
            "events",
            "result",
            Duration::from_secs(10),
        )
        .with_workspace_access(WorkspaceAccess::ReadOnly);
        for requirement in [
            EnvironmentRequirement::executable(EnvironmentExecutable::Git, None),
            EnvironmentRequirement::credential(EnvironmentCredential::CodexApiKey),
            EnvironmentRequirement::configuration(EnvironmentConfiguration::CodexAuthFile),
            EnvironmentRequirement::network(EnvironmentNetworkAccess::Disabled),
            EnvironmentRequirement::sandbox(EnvironmentSandboxCapability::VerifiedExternalCodex),
        ] {
            let unsupported = command.clone().with_environment_requirement(requirement);
            let inputs =
                CandidateCoordinator.prepare_legacy_head_recovery_for_scopes(&unsupported, &[])?;
            assert!(inputs.is_none());
        }
        for unsupported in [
            command.clone().with_codex_managed_worker_requests(),
            command.clone().with_codex_managed_readonly_continuation(),
            command.clone().with_codex_native_delegation_disabled(),
            command.with_writable_launch_target(
                crate::runtime_adapter::WritableLaunchTarget::PrimaryWorktree,
            ),
        ] {
            let inputs =
                CandidateCoordinator.prepare_legacy_head_recovery_for_scopes(&unsupported, &[])?;
            assert!(inputs.is_none());
        }
        Ok(())
    }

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

    #[test]
    fn candidate_coordinator_refuses_import_and_native_recapture() {
        use crate::external_agent::executor::RunId;
        use remote_execution::SupervisedSshCoordinator;

        let target: SshTargetConfig = serde_json::from_value(serde_json::json!({
            "host_id": "offline", "endpoint": "offline.invalid", "user": "runner",
            "port": 22, "root": "/srv/mars", "helper": "/usr/bin/mars-helper",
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

    #[test]
    fn log_adjacent_recovery_rejects_unsafe_parents_before_creating_ancestors() {
        use remote_execution::SupervisedSshCoordinator;
        use std::os::unix::ffi::OsStringExt;

        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let canonical = base
            .join("maco")
            .join(remote_execution::CANDIDATE_DIRECTORY);
        let command_with_parent = |parent: PathBuf| {
            let mut command = ExternalAgentCommand::codex(
                "recovery-unused",
                Path::new("/offline"),
                PathBuf::from("/offline/prompt"),
                PathBuf::from("/offline/events"),
                PathBuf::from("/offline/result"),
                Duration::from_secs(1),
            );
            command.json_log = parent.join("log");
            command
        };

        // A missing ancestor followed by a NUL component must not be created.
        let nul = std::ffi::OsString::from_vec(b"bad\0name".to_vec());
        let command = command_with_parent(base.join("nul-ancestor").join(nul));
        assert!(CandidateCoordinator
            .log_adjacent_candidate_parent_for_recovery(&command, &canonical)
            .is_err());
        assert!(!base.join("nul-ancestor").exists());

        // Parent traversal is refused without creating the leading ancestor.
        let command = command_with_parent(base.join("dots-ancestor").join("..").join("escape"));
        assert!(CandidateCoordinator
            .log_adjacent_candidate_parent_for_recovery(&command, &canonical)
            .is_err());
        assert!(!base.join("dots-ancestor").exists());
        assert!(!base.join("escape").exists());

        // A parent inside the canonical store is declined without creating it.
        let command = command_with_parent(canonical.join("nested"));
        assert!(CandidateCoordinator
            .log_adjacent_candidate_parent_for_recovery(&command, &canonical)
            .unwrap()
            .is_none());
        assert!(!base.join("maco").exists());
    }

    /// Imports a real candidate into `<store>/ssh-candidates` and returns the
    /// command whose JSON log lives in `store`, plus the frozen result/manifest.
    fn imported_candidate(
        base: &Path,
        store: &Path,
    ) -> Result<(ExternalAgentCommand, CollectedResult, InputManifest)> {
        use crate::external_agent::executor::RunId;
        use remote_execution::SupervisedSshCoordinator;

        let repo_dir = base.join("repo");
        fs::create_dir(&repo_dir)?;
        let repo = git2::Repository::init(&repo_dir)?;
        fs::write(repo_dir.join("a.txt"), b"a\n")?;
        let mut index = repo.index()?;
        index.add_path(Path::new("a.txt"))?;
        index.write()?;
        fs::write(base.join("prompt"), b"offline prompt")?;
        let mut command = ExternalAgentCommand::codex(
            "offline-unused",
            &repo_dir,
            base.join("prompt"),
            base.join("events"),
            base.join("result"),
            Duration::from_secs(1),
        );
        command.json_log = store.join("log");
        let inputs = CandidateCoordinator::prepare_candidate_inputs(
            &command,
            &[PathBuf::from("src")],
            false,
            CandidateStage::Predecessor,
        )?;
        let manifest = inputs.manifest.clone();
        let target: SshTargetConfig = serde_json::from_value(serde_json::json!({
            "host_id": "offline", "endpoint": "offline.invalid", "user": "runner",
            "port": 22, "root": "/srv/mars", "helper": "/usr/bin/mars-helper",
        }))?;
        let executor = SshExecutor::new(target.clone(), OfflineTransport);
        let stage = StageRequest::new(
            AssignmentIdentity::new(
                target.host_id,
                RunId::new("offline-run")?,
                AssignmentId::new("offline-assignment")?,
                Nonce::new("offline-nonce")?,
            ),
            inputs.manifest,
            inputs.launch,
            inputs.outputs,
        )?;
        let Effect::Confirmed(staged) = executor.stage(stage)? else {
            bail!("offline staging must be confirmed");
        };
        let Effect::Confirmed(launched) = executor.launch(LaunchRequest::new(staged))? else {
            bail!("offline launch must be confirmed");
        };
        let Effect::Confirmed(result) =
            executor.collect(CollectRequest::new(launched.identity().clone()))?
        else {
            bail!("offline collection must be confirmed");
        };
        let store_root = SafeRoot::open_existing(store)?.require_owner_private()?;
        CandidateCoordinator.import_candidate_in_repo_pinned(
            &store_root,
            &command,
            &result,
            &manifest,
        )?;
        Ok((command, result, manifest))
    }

    #[test]
    fn candidate_recovery_ignores_log_parent_mode_but_requires_private_candidate_root() -> Result<()>
    {
        use remote_execution::SupervisedSshCoordinator;
        use std::os::unix::fs::symlink;

        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let base = temp.path().canonicalize()?;
        let store = base.join("log-parent");
        fs::create_dir(&store)?;
        fs::set_permissions(&store, fs::Permissions::from_mode(0o700))?;
        let (command, result, manifest) = imported_candidate(&base, &store)?;
        let candidate_dir = store.join(remote_execution::CANDIDATE_DIRECTORY);
        // Operators may leave the log directory group-writable.
        fs::set_permissions(&store, fs::Permissions::from_mode(0o775))?;

        let recover = || CandidateCoordinator.legacy_candidate_dir_for_recovery(&command, &result);
        let revalidate = || {
            CandidateCoordinator.revalidate_candidate_in_repo(
                &candidate_dir,
                &command,
                &result,
                &manifest,
            )
        };
        assert_eq!(recover()?, Some(candidate_dir.clone()));
        revalidate()?;
        for entry in fs::read_dir(&candidate_dir)? {
            let name = entry?.file_name();
            assert!(
                !name.as_encoded_bytes().starts_with(b"import-stage-"),
                "revalidation left a staging entry in the candidate store: {name:?}"
            );
        }

        for mode in [0o755, 0o775] {
            fs::set_permissions(&candidate_dir, fs::Permissions::from_mode(mode))?;
            assert!(recover().is_err(), "legacy recovery accepted {mode:o}");
            assert!(revalidate().is_err(), "revalidation accepted {mode:o}");
            assert_eq!(
                fs::metadata(&candidate_dir)?.permissions().mode() & 0o777,
                mode
            );
        }
        fs::set_permissions(&candidate_dir, fs::Permissions::from_mode(0o700))?;
        assert_eq!(recover()?, Some(candidate_dir.clone()));

        let linked_parent = base.join("linked-log-parent");
        symlink(&store, &linked_parent)?;
        let normal_parent = base.join("other-log-parent");
        fs::create_dir(&normal_parent)?;
        symlink(
            &candidate_dir,
            normal_parent.join(remote_execution::CANDIDATE_DIRECTORY),
        )?;
        for (parent, case) in [
            (linked_parent, "symlinked log parent"),
            (normal_parent, "symlinked candidate store"),
        ] {
            let mut linked_command = command.clone();
            linked_command.json_log = parent.join("log");
            let linked_candidate = parent.join(remote_execution::CANDIDATE_DIRECTORY);
            assert!(
                CandidateCoordinator
                    .legacy_candidate_dir_for_recovery(&linked_command, &result)
                    .is_err(),
                "legacy recovery accepted {case}"
            );
            assert!(
                CandidateCoordinator
                    .revalidate_candidate_in_repo(
                        &linked_candidate,
                        &linked_command,
                        &result,
                        &manifest,
                    )
                    .is_err(),
                "revalidation accepted {case}"
            );
        }

        // An absent candidate store is not an error and is never created.
        let absent = base.join("absent-parent");
        let mut missing = command.clone();
        missing.json_log = absent.join("log");
        assert_eq!(
            CandidateCoordinator.legacy_candidate_dir_for_recovery(&missing, &result)?,
            None
        );
        assert!(!absent.exists());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn log_adjacent_recovery_requires_parent_flush_on_creation_and_reopen() -> Result<()> {
        use crate::safe_state::TEST_UNOWNED_UNREADABLE_CREATION_PARENT;
        use remote_execution::SupervisedSshCoordinator;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let base = temp.path().canonicalize()?;
        let parent = base.join("log-parent");
        let canonical = base
            .join("maco")
            .join(remote_execution::CANDIDATE_DIRECTORY);
        let recover = |parent: &Path| {
            let command = ExternalAgentCommand::codex(
                "recovery-unused",
                &base,
                base.join("prompt"),
                parent.join("events"),
                base.join("result"),
                Duration::from_secs(1),
            );
            CandidateCoordinator.log_adjacent_candidate_parent_for_recovery(&command, &canonical)
        };
        let assert_parent_flush_denied = |attempt: Result<Option<SafeRoot>>, component: &Path| {
            let error = attempt.expect_err("recovery requires a durable parent");
            assert_eq!(
                error
                    .downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::raw_os_error),
                Some(libc::EACCES),
                "{error:#}",
            );
            let context = format!(
                "failed to open parent directory for {}",
                component.display()
            );
            assert!(
                error.chain().any(|cause| cause.to_string() == context),
                "{error:#}",
            );
        };

        assert!(!parent.exists());
        TEST_UNOWNED_UNREADABLE_CREATION_PARENT.with(|slot| slot.replace(Some(parent.clone())));
        let creation = recover(&parent);
        let created_before_flush = parent.is_dir();
        let reopen = recover(&parent);
        TEST_UNOWNED_UNREADABLE_CREATION_PARENT.with(|slot| slot.replace(None));

        assert!(created_before_flush);
        for attempt in [creation, reopen] {
            assert_parent_flush_denied(attempt, &parent);
        }
        let recovered =
            recover(&parent)?.context("recover log parent after restoring flush access")?;
        assert_eq!(recovered.path(), parent.as_path());

        let intermediate = base.join("nested");
        let nested_parent = intermediate.join("log-parent");
        assert!(!intermediate.exists());
        TEST_UNOWNED_UNREADABLE_CREATION_PARENT
            .with(|slot| slot.replace(Some(intermediate.clone())));
        assert_parent_flush_denied(recover(&nested_parent), &intermediate);
        assert!(intermediate.is_dir());
        assert!(!nested_parent.exists());
        assert_parent_flush_denied(recover(&nested_parent), &intermediate);
        assert!(!nested_parent.exists());

        fs::create_dir(&nested_parent)?;
        fs::set_permissions(&nested_parent, fs::Permissions::from_mode(0o700))?;
        let original_permissions = fs::metadata(&base)?.permissions();
        // The seam changes ownership only inside the flush helper. Remove owner
        // write permission so an owned-writable walk cannot mask a skipped flush.
        fs::set_permissions(&base, fs::Permissions::from_mode(0o500))?;
        let containing_mode = fs::metadata(&base).map(|metadata| metadata.permissions().mode());
        let nested_reopen = recover(&nested_parent);
        TEST_UNOWNED_UNREADABLE_CREATION_PARENT.with(|slot| slot.replace(None));
        fs::set_permissions(&base, original_permissions)?;

        assert_eq!(containing_mode? & 0o200, 0);
        assert_parent_flush_denied(nested_reopen, &intermediate);
        let recovered = recover(&nested_parent)?
            .context("recover nested log parent after restoring flush access")?;
        assert_eq!(recovered.path(), nested_parent.as_path());
        Ok(())
    }
}
