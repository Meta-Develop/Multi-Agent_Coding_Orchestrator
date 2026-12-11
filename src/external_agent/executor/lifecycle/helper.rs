use super::*;
use crate::safe_state::BoundedRegularReader;
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const EVENTS_OUTPUT: &str = "output/events";
const RUNNER_EVENTS: &str = "runner-events.json";

#[cfg(test)]
#[path = "capacity_tests.rs"]
mod capacity_tests;

/// Internal fixed subcommands, intercepted before the ordinary CLI/router.
pub fn maybe_run_helper() -> std::io::Result<bool> {
    let args: Vec<_> = std::env::args_os().collect();
    let Some(operation) = args.get(1).and_then(|a| a.to_str()) else {
        return Ok(false);
    };
    let result = match operation {
        "__supervised-ssh-helper" if args.len() == 4 => {
            serve(Path::new(&args[2]), &args[3].to_string_lossy())
        }
        "__supervised-ssh-runner" if args.len() == 3 => runner(Path::new(&args[2])),
        "__supervised-ssh-helper" | "__supervised-ssh-runner" => {
            Err(anyhow::anyhow!("invalid helper arguments"))
        }
        _ => return Ok(false),
    };
    result.map(|()| true).map_err(std::io::Error::other)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StageState {
    request: StageTransportRequest,
    receipt: StageTransportReceipt,
}

fn private_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions.
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
        bail!("helper directory must be an owned private directory");
    }
    if fs::canonicalize(path)? != path {
        bail!("helper directory must be canonical without symlinks");
    }
    Ok(())
}

fn entry_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn remove_assignment_files(dir: &Path) -> Result<()> {
    let root = crate::safe_state::SafeRoot::open_existing(dir)?.require_owner_private()?;
    crate::safe_state::remove_direct_child_tree_with_max_depth(
        &root,
        "files",
        crate::safe_state::TreeLinkPolicy::RejectLinksAndSpecialFiles,
        512,
    )
}

fn create_dir(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o700))?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    private_dir(path)
}

fn atomic(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = serialize_bounded(value, MAX_FRAME, None)?;
    if bytes.len() as u64 > MAX_FRAME {
        bail!("helper state exceeds byte limit");
    }
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().context("state parent")?)?;
    temp.write_all(&bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    File::open(path.parent().context("state parent")?)?.sync_all()?;
    Ok(())
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(
        &BoundedRegularReader::read_tree_no_follow(path, MAX_FRAME)?,
    )?)
}

fn serve(root: &Path, host: &str) -> Result<()> {
    let request: Request = read_frame(&mut std::io::stdin().lock(), MAX_FRAME)?;
    serve_request(root, host, request, &mut std::io::stdout().lock())
}

fn serve_request(root: &Path, host: &str, request: Request, writer: &mut impl Write) -> Result<()> {
    private_dir(root)?;
    HostId::new(host)?;
    if request.target().host_id.as_str() != host
        || request.target().root.as_str() != root.to_string_lossy()
    {
        bail!("helper host/root binding mismatch");
    }
    if fs::canonicalize(request.target().helper.as_str())?
        != fs::canonicalize(std::env::current_exe()?)?
    {
        bail!("helper executable binding mismatch");
    }
    // A capacity query must never open/create a lifecycle lock or workspace.
    // The exact same host/root/helper bindings above still apply.
    if let Request::Capacity(request) = request {
        return write_frame(
            writer,
            &capacity_reply(request)?,
            crate::peer_capacity::MAX_CAPACITY_BYTES as u64,
        );
    }
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join(".lifecycle.lock"))?;
    // SAFETY: lock is an open descriptor held through request processing.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let reply = dispatch(root, request)?;
    write_frame(writer, &reply, MAX_FRAME)
}

#[derive(Serialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
enum Reply {
    Capacity(crate::peer_capacity::CapacityReport),
    Stage(StageTransportReceipt),
    DiscardStage(DiscardStageReceipt),
    Launch(LaunchReceipt),
    Status(StatusReceipt),
    Wait(WaitReceipt),
    Control(ControlReceipt),
    Collect(CollectionReceipt),
    Cleanup(CleanupReceipt),
}

fn capacity_reply(request: CapacityRequest) -> Result<Reply> {
    use crate::peer_capacity::{
        probe_local_capacity, PeerCapacityQueryInput, MAX_CAPACITY_TTL_SECS,
    };
    request
        .observations
        .validate()
        .map_err(|_| anyhow::anyhow!("invalid capacity observations"))?;
    if request.ttl_secs == 0 || request.ttl_secs > MAX_CAPACITY_TTL_SECS {
        bail!("invalid capacity query lifetime");
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    // probe_local_capacity explicitly uses LocalHostProbe and rereads private
    // evidence. No evidence means zero; counters alone never establish idle.
    let report = probe_local_capacity(
        Path::new(&request.observations.remote_disk_path),
        request
            .observations
            .remote_evidence_file
            .as_deref()
            .map(Path::new),
        PeerCapacityQueryInput {
            now_unix_secs: now,
            ttl_secs: request.ttl_secs,
        },
    );
    if report.host_name.as_deref() != Some(request.observations.expected_host_name.as_str()) {
        bail!("capacity host identity mismatch");
    }
    Ok(Reply::Capacity(report))
}

fn dispatch(root: &Path, request: Request) -> Result<Reply> {
    match request {
        Request::Capacity(_) => bail!("capacity queries must bypass lifecycle mutation"),
        Request::Stage(request) => {
            let stage = &request.stage;
            // Reconstruct authority rather than trust deserialized cached digests.
            stage.manifest.revalidate()?;
            stage.launch_spec.revalidate()?;
            for arg in stage.launch_spec.argv().arguments() {
                if let TypedArg::Literal(value) = arg {
                    BoundedLiteral::new(value.as_str())?;
                }
            }
            TypedArgv::new(stage.launch_spec.argv().arguments().to_vec())?;
            BoundedMillis::new(stage.launch_spec.deadline().get())?;
            let rebuilt = StageRequest::new(
                stage.identity.clone(),
                stage.manifest.clone(),
                stage.launch_spec.clone(),
                stage.collection.policy().clone(),
            )?;
            if &rebuilt != stage || stage.identity.host_id != request.target.host_id {
                bail!("invalid stage authority");
            }
            super::super::ssh::validate_manifest_launch_spec(&stage.manifest, &stage.launch_spec)?;
            let dir = root.join(stage.key.as_str());
            if entry_exists(&dir)? {
                private_dir(&dir)?;
                let old: StageState = read(&dir.join("stage.json"))?;
                if old.request != request {
                    bail!("stage key collision");
                }
                return Ok(Reply::Stage(old.receipt));
            }
            // Reserve atomically: never acquire ownership of a collided directory.
            let owned_root = crate::safe_state::SafeRoot::open_existing(root)?;
            let owned = owned_root.reserve_direct_child_directory(stage.key.as_str())?;
            let staged = (|| -> Result<Reply> {
                let files = dir.join("files");
                create_dir(&files)?;
                for entry in stage.manifest.entries() {
                    let logical = entry.path().as_str();
                    let prefix = match entry.purpose() {
                        ManifestPurpose::WorkspaceInput => "workspace/",
                        ManifestPurpose::Prompt
                        | ManifestPurpose::Schema
                        | ManifestPurpose::ReadOnlyInput => "input/",
                        _ => "output/",
                    };
                    if !logical.starts_with(prefix)
                        || logical
                            .split('/')
                            .any(|part| part.eq_ignore_ascii_case(".git"))
                    {
                        bail!(
                            "manifest path is outside its namespace or uses reserved Git metadata"
                        );
                    }
                    if entry.purpose() == ManifestPurpose::ReadOnlyInput {
                        super::repository::source_path(&logical[prefix.len()..])?;
                    }
                    let path = files.join(logical);
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(path.parent().context("manifest parent")?)?;
                    if let Some(bytes) = entry.input_bytes() {
                        let mut file = OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .mode(0o600)
                            .open(path)?;
                        file.write_all(bytes)?;
                        file.sync_all()?;
                    }
                }
                if let Some(bundle) = stage
                    .manifest
                    .entries()
                    .iter()
                    .find(|entry| entry.path().as_str() == super::repository::BUNDLE_PATH)
                {
                    if bundle.purpose() != ManifestPurpose::Schema {
                        bail!("reserved bundle must use its repository input declaration");
                    }
                    if stage
                        .manifest
                        .entries()
                        .iter()
                        .any(|entry| entry.purpose() == ManifestPurpose::WorkspaceInput)
                    {
                        bail!("repository bundle cannot be mixed with loose workspace inputs");
                    }
                    let repo = git2::Repository::init(&files)?;
                    let base = super::repository::fetch_bundle(
                        &repo,
                        bundle
                            .input_bytes()
                            .context("repository bundle must be an input")?,
                    )?;
                    let tree = repo.find_commit(base)?.tree()?;
                    super::repository::materialize(&repo, &tree, &files)?;
                    let mut index = repo.index()?;
                    index.read_tree(&tree)?;
                    index.write()?;
                } else {
                    // Only workspace inputs enter the baseline. Prompt/schema/output are separate.
                    let repo = git2::Repository::init(&files)?;
                    let mut index = repo.index()?;
                    for entry in stage
                        .manifest
                        .entries()
                        .iter()
                        .filter(|e| e.purpose() == ManifestPurpose::WorkspaceInput)
                    {
                        index.add_path(Path::new(entry.path().as_str()))?;
                    }
                    index.write()?;
                    let tree_id = index.write_tree()?;
                    let tree = repo.find_tree(tree_id)?;
                    let signature = git2::Signature::new(
                        "mars lifecycle",
                        "lifecycle@invalid",
                        &git2::Time::new(0, 0),
                    )?;
                    repo.commit(
                        Some("HEAD"),
                        &signature,
                        &signature,
                        "staged inputs",
                        &tree,
                        &[],
                    )?;
                }
                create_dir(&files.join("workspace"))?;
                let receipt = StageTransportReceipt::from_wire(
                    EXECUTOR_PROTOCOL_VERSION,
                    stage.key.clone(),
                    stage.identity.clone(),
                    stage.manifest.digest().clone(),
                    SessionId::new(stage.key.as_str())?,
                    WorkspaceId::new(stage.key.as_str())?,
                );
                atomic(
                    &dir.join("stage.json"),
                    &StageState {
                        request: request.clone(),
                        receipt: receipt.clone(),
                    },
                )?;
                Ok(Reply::Stage(receipt))
            })();
            if staged.is_err() {
                // Stage has no launch effect. Only this reserved inode is removable.
                if let Err(cleanup) = crate::safe_state::remove_direct_child_tree(
                    &owned_root,
                    stage.key.as_str(),
                    Some(owned.identity()),
                    crate::safe_state::TreeLinkPolicy::RejectLinksAndSpecialFiles,
                ) {
                    return Err(staged
                        .err()
                        .context("stage failure")?
                        .context(format!("owned partial-stage cleanup refused: {cleanup:#}")));
                }
            }
            staged
        }
        Request::DiscardStage(request) => {
            let key = request.stage.key();
            let dir = root.join(key.as_str());
            let receipt = DiscardStageReceipt {
                protocol_version: EXECUTOR_PROTOCOL_VERSION,
                stage_key: key.clone(),
                identity: request.stage.identity().clone(),
                workspace_removed: true,
            };
            if !entry_exists(&dir)? {
                return Ok(Reply::DiscardStage(receipt));
            }
            private_dir(&dir)?;
            let state: StageState = read(&dir.join("stage.json"))?;
            if state.request != request {
                bail!("stage cleanup refuses mismatched assignment");
            }
            discard_unlaunched_stage(&dir, receipt)
        }
        Request::DiscardConfirmedStage(request) => {
            let dir = session(root, &request.session_id)?;
            let state: StageState = read(&dir.join("stage.json"))?;
            let expected = submitted(&state);
            if state.request.target != request.target
                || request.stage_key != *state.request.stage.key()
                || request.stage_key != *state.receipt.key()
                || request.stage_key.as_str() != request.session_id.as_str()
                || state.receipt.protocol_version() != EXECUTOR_PROTOCOL_VERSION
                || state.receipt.identity() != &request.assignment
                || state.receipt.staged_digest() != state.request.stage.manifest().digest()
                || &request.assignment != expected.assignment()
                || &request.session_id != expected.session_id()
                || &request.workspace_id != expected.workspace_id()
                || &request.launch_key != expected.launch_key()
            {
                bail!("confirmed stage cleanup refuses mismatched assignment");
            }
            discard_unlaunched_stage(
                &dir,
                DiscardStageReceipt {
                    protocol_version: EXECUTOR_PROTOCOL_VERSION,
                    stage_key: request.stage_key,
                    identity: request.assignment,
                    workspace_removed: true,
                },
            )
        }
        Request::Launch(request) => {
            let dir = session(root, request.submitted.session_id())?;
            if entry_exists(&dir.join("discard-stage.json"))? {
                bail!("cancelled stage cannot be launched");
            }
            let state: StageState = read(&dir.join("stage.json"))?;
            let expected = submitted(&state);
            if request.submitted != expected
                || request.argv != state.request.stage.launch_spec.argv
                || request.stdin != state.request.stage.launch_spec.stdin
                || request.deadline != state.request.stage.launch_spec.deadline
            {
                bail!("launch does not match staged authority");
            }
            let intent = dir.join("launch-intent.json");
            if !intent.exists() {
                atomic(&intent, &request)?;
                let mut command = Command::new(std::env::current_exe()?);
                command
                    .arg("__supervised-ssh-runner")
                    .arg(&dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                // SAFETY: setsid is async-signal-safe; detach from the SSH session.
                unsafe {
                    command.pre_exec(|| {
                        if libc::setsid() < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                // Custody belongs to the durable runner after spawn. A lost reply never respawns it.
                let _child = command.spawn()?;
            } else if read::<LaunchTransportRequest>(&intent)? != request {
                bail!("launch intent collision");
            }
            let started = Instant::now();
            while !dir.join("launch.json").exists() {
                if started.elapsed() > Duration::from_secs(5) {
                    bail!("launch intent unresolved; query only");
                }
                thread::sleep(Duration::from_millis(10));
            }
            Ok(Reply::Launch(read::<LaunchReceipt>(
                &dir.join("launch.json"),
            )?))
        }
        Request::Status(request) => {
            let session_id = match &request.query {
                ExecutionQuery::Submitted(s) => s.session_id(),
                ExecutionQuery::Known(i) => i.session_id(),
            };
            let dir = session(root, session_id)?;
            let status = if dir.join("launch.json").exists() {
                let receipt: LaunchReceipt = read(&dir.join("launch.json"))?;
                match &request.query {
                    ExecutionQuery::Submitted(s)
                        if s != &submitted(&read::<StageState>(&dir.join("stage.json"))?) =>
                    {
                        bail!("query binding mismatch")
                    }
                    ExecutionQuery::Known(i) if i != receipt.identity() => {
                        bail!("query identity mismatch")
                    }
                    _ => (),
                }
                status(&dir, receipt.identity())?
            } else {
                ExecutionStatus::NotFound
            };
            Ok(Reply::Status(StatusReceipt::from_wire(
                EXECUTOR_PROTOCOL_VERSION,
                request.key,
                request.query,
                status,
            )))
        }
        Request::Wait(request) => {
            let dir = checked_identity(root, &request.identity)?;
            BoundedMillis::new(request.max_wait.get())?;
            let start = Instant::now();
            let outcome = loop {
                match status(&dir, &request.identity)? {
                    ExecutionStatus::Exited { code, .. } => break WaitOutcome::Exited { code },
                    ExecutionStatus::Signaled { signal, .. } => {
                        break WaitOutcome::Signaled { signal }
                    }
                    _ if start.elapsed() >= Duration::from_millis(request.max_wait.get()) => {
                        break WaitOutcome::RunningAtDeadline
                    }
                    _ => thread::sleep(Duration::from_millis(10)),
                }
            };
            Ok(Reply::Wait(WaitReceipt::from_wire(
                EXECUTOR_PROTOCOL_VERSION,
                request.key,
                request.identity,
                outcome,
            )))
        }
        Request::Control(request) => {
            let dir = checked_identity(root, &request.identity)?;
            if matches!(
                status(&dir, &request.identity)?,
                ExecutionStatus::Running(_)
            ) {
                if process_token(request.identity.pid())?.as_ref()
                    != Some(request.identity.start_token())
                {
                    bail!("runner identity is uncertain; retain workspace for reconciliation");
                }
                // Only the native containment owner delivers TERM/KILL to workload descendants.
                atomic(&dir.join("cancel.json"), &request)?;
            }
            Ok(Reply::Control(ControlReceipt::from_wire(
                EXECUTOR_PROTOCOL_VERSION,
                request.key,
                request.identity,
                request.signal,
            )))
        }
        Request::Collect(request) => {
            let dir = checked_identity(root, &request.identity)?;
            if !matches!(
                status(&dir, &request.identity)?,
                ExecutionStatus::Exited { .. } | ExecutionStatus::Signaled { .. }
            ) {
                bail!("collection requires terminal custody");
            }
            let authority = request.identity.collection_authority();
            if &request.policy != authority.policy()
                || &request.key != authority.collection_key()
                || &request.policy_digest != authority.policy_digest()
                || request.read_limits != TransportReadLimits::for_policy(&request.policy)?
            {
                bail!("collection authority mismatch");
            }
            let path = dir.join("collection.json");
            if path.exists() {
                return Ok(Reply::Collect(read::<CollectionReceipt>(&path)?));
            }
            let files = dir.join("files");
            bound_candidate_tree(&files.join("workspace"))?;
            let repo = git2::Repository::open(&files)?;
            let mut options = git2::DiffOptions::new();
            options
                .pathspec("workspace")
                .include_untracked(true)
                .recurse_untracked_dirs(true)
                .show_untracked_content(true)
                .show_binary(true);
            let diff = repo.diff_tree_to_workdir_with_index(
                Some(&repo.head()?.peel_to_tree()?),
                Some(&mut options),
            )?;
            let mut patch = Vec::new();
            diff.print(git2::DiffFormat::Patch, |_, _, line| {
                append_patch_line(
                    &mut patch,
                    line.origin(),
                    line.content(),
                    request.read_limits.patch_max_bytes(),
                )
            })?;
            let mut paths = Vec::new();
            for delta in diff.deltas() {
                let p = delta
                    .new_file()
                    .path()
                    .or_else(|| delta.old_file().path())
                    .context("diff path missing")?;
                paths.push(p.to_str().context("non-UTF8 candidate path")?.to_string());
            }
            paths.sort();
            paths.dedup();
            let patch = CollectedBlob::checksummed(patch, request.read_limits.patch_max_bytes())?;
            let mut outputs = Vec::new();
            for output in request.policy.declared_outputs() {
                let Some(bytes) = read_declared_output(&files, output)? else {
                    continue;
                };
                outputs.push(CollectedOutputEnvelope::from_wire(
                    output.path().to_string(),
                    output.media_type().into(),
                    CollectedBlob::checksummed(bytes, output.max_bytes())?,
                )?);
            }
            let digest = CollectionReceipt::canonical_manifest_digest(
                EXECUTOR_PROTOCOL_VERSION,
                &request.key,
                &request.identity,
                &request.policy_digest,
                &patch,
                &paths,
                &outputs,
            );
            let mut receipt = CollectionReceipt::from_wire_bounded(
                EXECUTOR_PROTOCOL_VERSION,
                request.key,
                request.identity.clone(),
                request.policy_digest,
                patch,
                paths,
                outputs,
                digest,
                &request.read_limits,
            )?;
            if super::super::ssh::collection_is_outside_scope(&request.identity, receipt.clone())? {
                receipt = CollectionReceipt::outside_scope_rejection(request.identity)?;
            }
            atomic(&path, &receipt)?;
            Ok(Reply::Collect(receipt))
        }
        Request::Cleanup(request) => {
            let dir = checked_identity(root, &request.identity)?;
            let expected = super::super::types::derive_execution_key("cleanup", &request.identity);
            if request.workspace_id != *request.identity.workspace_id()
                || request.key != expected
                || !dir.join("collection.json").exists()
                || !matches!(
                    status(&dir, &request.identity)?,
                    ExecutionStatus::Exited { .. } | ExecutionStatus::Signaled { .. }
                )
            {
                bail!("cleanup authority or terminal collection missing");
            }
            let collection: CollectionReceipt = read(&dir.join("collection.json"))?;
            if collection.rejection.is_some() {
                super::super::ssh::validate_terminal_collection_rejection(
                    &request.identity,
                    &collection,
                )?;
            } else {
                super::super::ssh::validate_receipt_for_identity(&request.identity, &collection)?;
            }
            let receipt = CleanupReceipt::from_wire(
                EXECUTOR_PROTOCOL_VERSION,
                request.key,
                request.identity,
                request.workspace_id,
                true,
            );
            atomic(&dir.join("cleanup-intent.json"), &receipt)?;
            remove_assignment_files(&dir)?;
            atomic(&dir.join("cleanup.json"), &receipt)?;
            // Keep bounded receipts and the identity tombstone for exact-key reconciliation.
            Ok(Reply::Cleanup(receipt))
        }
    }
}

fn discard_unlaunched_stage(dir: &Path, receipt: DiscardStageReceipt) -> Result<Reply> {
    if entry_exists(&dir.join("launch-intent.json"))? {
        bail!("stage cleanup refuses possibly launched assignment");
    }
    // Keep the tombstone across a lost reply. Launch checks it under the same lock.
    atomic(&dir.join("discard-stage.json"), &receipt)?;
    remove_assignment_files(dir)?;
    Ok(Reply::DiscardStage(receipt))
}

fn submitted(state: &StageState) -> SubmittedLaunchIdentity {
    SubmittedLaunchIdentity::for_launch(&StagedAssignment {
        identity: state.request.stage.identity.clone(),
        staged_digest: state.receipt.staged_digest.clone(),
        session_id: state.receipt.session_id.clone(),
        workspace_id: state.receipt.workspace_id.clone(),
        manifest: state.request.stage.manifest.clone(),
        launch_spec: state.request.stage.launch_spec.clone(),
        collection: state.request.stage.collection.clone(),
    })
}

fn session(root: &Path, id: &SessionId) -> Result<PathBuf> {
    // Session names are derived stage digests, never arbitrary remote paths.
    Digest::new(id.as_str())?;
    let path = root.join(id.as_str());
    private_dir(&path)?;
    Ok(path)
}

fn checked_identity(root: &Path, identity: &ExecutionIdentity) -> Result<PathBuf> {
    let dir = session(root, identity.session_id())?;
    let receipt: LaunchReceipt = read(&dir.join("launch.json"))?;
    if receipt.identity() != identity {
        bail!("execution identity mismatch");
    }
    Ok(dir)
}

fn append_patch_line(patch: &mut Vec<u8>, origin: char, bytes: &[u8], maximum: u64) -> bool {
    let prefix = matches!(origin, ' ' | '+' | '-');
    let Some(length) = patch
        .len()
        .checked_add(bytes.len())
        .and_then(|n| n.checked_add(usize::from(prefix)))
    else {
        return false;
    };
    if length as u64 > maximum || patch.try_reserve_exact(length - patch.len()).is_err() {
        return false;
    }
    if prefix {
        patch.push(origin as u8);
    }
    patch.extend_from_slice(bytes);
    true
}

fn bound_candidate_tree(root: &Path) -> Result<()> {
    let mut pending = vec![root.to_path_buf()];
    let mut count = 0usize;
    let mut total = 0u64;
    let max_entries = 2 * super::repository::MAX_REPOSITORY_ENTRIES + 1;
    while let Some(path) = pending.pop() {
        count += 1;
        if count > max_entries {
            bail!("candidate tree exceeds entry limit");
        }
        if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(".git"))
        {
            bail!("candidate contains reserved Git metadata");
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            for entry in fs::read_dir(path)? {
                if pending.len() + count >= max_entries {
                    bail!("candidate tree exceeds entry limit");
                }
                pending.push(entry?.path());
            }
        } else if metadata.is_file() && metadata.nlink() == 1 {
            total = total
                .checked_add(metadata.len())
                .context("candidate size overflow")?;
            if metadata.len() > 8 * 1024 * 1024
                || total > super::repository::MAX_REPOSITORY_BYTES as u64
            {
                bail!("candidate tree exceeds byte limit");
            }
        } else {
            bail!("candidate tree contains a link or special file");
        }
    }
    Ok(())
}

fn read_declared_output(root: &Path, output: &DeclaredOutput) -> Result<Option<Vec<u8>>> {
    if output.path().as_str() == EVENTS_OUTPUT && entry_exists(&root.join(RUNNER_EVENTS))? {
        // Older runners wrote stdout under output/. New runners retain it
        // outside the sandbox's writable roots, including an explicit null
        // when the capture was truncated.
        let read_limit = output.max_bytes() * 4 + 4;
        let state =
            BoundedRegularReader::read_tree_no_follow(root.join(RUNNER_EVENTS), read_limit)?;
        return Ok(serde_json::from_slice(&state)?);
    }
    let mut components = Path::new(output.path().as_str()).components().peekable();
    let mut path = root.to_path_buf();
    while let Some(component) = components.next() {
        path.push(component.as_os_str());
        match fs::symlink_metadata(&path) {
            Ok(metadata) if components.peek().is_some() && !metadata.is_dir() => {
                bail!("candidate output ancestor must be a directory without links");
            }
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(Some(BoundedRegularReader::read_tree_no_follow(
        path,
        output.max_bytes(),
    )?))
}

fn process_token(pid: u32) -> Result<Option<StartToken>> {
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let fields: Vec<_> = stat
        .rsplit_once(')')
        .context("invalid process stat")?
        .1
        .split_whitespace()
        .collect();
    if fields[0] == "Z" {
        return Ok(None);
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(Some(StartToken::new(format!(
        "{}-{}",
        boot.trim(),
        fields.get(19).context("process start missing")?
    ))?))
}

fn status(dir: &Path, identity: &ExecutionIdentity) -> Result<ExecutionStatus> {
    if dir.join("terminal.json").exists() {
        let outcome: WaitOutcome = read(&dir.join("terminal.json"))?;
        return match outcome {
            WaitOutcome::Exited { code } => Ok(ExecutionStatus::Exited {
                identity: identity.clone(),
                code,
            }),
            WaitOutcome::Signaled { signal } => Ok(ExecutionStatus::Signaled {
                identity: identity.clone(),
                signal,
            }),
            _ => Err(anyhow::anyhow!("invalid terminal receipt")),
        };
    }
    // PID disappearance does not establish native process-tree quiescence.
    if process_token(identity.pid())?.as_ref() != Some(identity.start_token()) {
        bail!("native runner custody is uncertain; retain workspace for reconciliation");
    }
    Ok(ExecutionStatus::Running(identity.clone()))
}

fn runner(dir: &Path) -> Result<()> {
    private_dir(dir)?;
    let request: LaunchTransportRequest = read(&dir.join("launch-intent.json"))?;
    let state: StageState = read(&dir.join("stage.json"))?;
    if submitted(&state) != request.submitted {
        bail!("runner launch binding mismatch");
    }
    let pid = std::process::id();
    let assignment = request.submitted.assignment();
    let identity = ExecutionIdentity::from_wire(
        assignment.host_id().clone(),
        assignment.run_id().clone(),
        assignment.assignment_id().clone(),
        assignment.nonce().clone(),
        request.submitted.staged_digest().clone(),
        request.submitted.session_id().clone(),
        request.submitted.workspace_id().clone(),
        request.submitted.launch_spec_digest().clone(),
        request.submitted.collection_authority().clone(),
        pid,
        pid,
        process_token(pid)?.context("runner start missing")?,
        request.submitted.launch_key().clone(),
    )?;
    if dir.join("launch.json").exists() {
        bail!("runner already started");
    }
    atomic(
        &dir.join("launch.json"),
        &LaunchReceipt::from_wire(
            EXECUTOR_PROTOCOL_VERSION,
            identity.launch_key().clone(),
            identity,
        ),
    )?;
    let files = dir.join("files");
    let mut args = Vec::new();
    for arg in request.argv.arguments() {
        args.push(match arg {
            TypedArg::Literal(s) => s.as_str().to_string(),
            TypedArg::ManifestPath(p) => files.join(p.as_str()).to_string_lossy().into_owned(),
            TypedArg::FinalStdinMarker => "-".into(),
        });
    }
    use crate::process_runner::{
        run_process_cancellable, EnvironmentMode, ProcessCancellation, ProcessSpec,
        SideEffectConfinementProfile, StdinMode, StrictOfflineWorkspaceProfile,
    };
    // Operator-installed programs may live in the private root's fixed bin directory.
    // Literal executable names remain distinct from translated manifest paths.
    let installed = dir
        .parent()
        .context("session root")?
        .join("bin")
        .join(&args[0]);
    let program = if !Path::new(&args[0]).is_absolute() && installed.exists() {
        private_dir(installed.parent().context("program parent")?)?;
        if fs::canonicalize(&installed)? != installed {
            bail!("installed program must not be a symlink");
        }
        installed
    } else {
        PathBuf::from(&args[0])
    };
    let profile = StrictOfflineWorkspaceProfile::read_write(files.join("workspace"))
        .with_visible_read_only_root(files.join(".git"))
        .with_visible_read_only_root(files.join("input"));
    let profile = if entry_exists(&files.join("output"))? {
        profile.with_writable_artifact_root(files.join("output"))
    } else {
        profile
    };
    let profile = if program.is_absolute() {
        profile.with_visible_read_only_file(&program)
    } else {
        profile
    };
    let spec = ProcessSpec::direct(
        "supervised SSH candidate",
        &program,
        &args[1..],
        files.join("workspace"),
        1024 * 1024,
    )
    .with_environment(EnvironmentMode::ClearAndSet(
        std::collections::BTreeMap::from([
            ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()),
            ("LANG".into(), "C.UTF-8".into()),
        ]),
    ))
    .with_stdin(StdinMode::Bytes(BoundedRegularReader::read_tree_no_follow(
        files.join(request.stdin.as_str()),
        8 * 1024 * 1024,
    )?))
    .with_timeout(Some(Duration::from_millis(request.deadline.get())))
    .with_side_effect_confinement(SideEffectConfinementProfile::StrictOfflineWorkspace(
        profile,
    ))
    .with_private_runtime_home(true);
    let cancellation = ProcessCancellation::new();
    let monitor_cancel = cancellation.clone();
    let cancel_path = dir.join("cancel.json");
    let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let monitor_finished = finished.clone();
    let monitor = thread::spawn(move || {
        while !monitor_finished.load(std::sync::atomic::Ordering::SeqCst) {
            if cancel_path.exists() {
                monitor_cancel.cancel();
            }
            thread::sleep(Duration::from_millis(10));
        }
    });
    let result = run_process_cancellable(spec, &cancellation);
    finished.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = monitor.join();
    let output = match result {
        Ok(output) => output,
        Err(error) => {
            atomic(&dir.join("runner-error.json"), &error.to_string())?;
            return Err(error.into());
        }
    };
    if !output.process_tree.is_verified_empty() || !output.side_effects.is_verified() {
        bail!("native runner could not prove terminal containment");
    }
    if let Some(limit) = state
        .request
        .stage
        .manifest
        .entries()
        .iter()
        .find(|e| e.path().as_str() == EVENTS_OUTPUT)
        .and_then(ManifestEntry::output_max_bytes)
    {
        let bytes = output.stdout.as_bytes();
        let capture =
            (!output.stdout.is_truncated() && bytes.len() as u64 <= limit).then_some(bytes);
        atomic(&files.join(RUNNER_EVENTS), &capture)?;
    }
    let exit = output.status.context("native runner omitted exit status")?;
    let outcome = match exit.code() {
        Some(code) => WaitOutcome::Exited { code },
        None => WaitOutcome::Signaled {
            signal: ProcessSignal::new(exit.signal().unwrap_or(libc::SIGKILL) as u16)?,
        },
    };
    atomic(&dir.join("terminal.json"), &outcome)
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    fn private_tempdir() -> Result<tempfile::TempDir> {
        Ok(tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?)
    }

    #[test]
    fn declared_output_reads_only_bounded_regular_single_link_paths() -> Result<()> {
        use std::os::unix::fs::symlink;
        let temp = private_tempdir()?;
        let root = temp.path().canonicalize()?;
        let output = DeclaredOutput::new(
            LogicalPath::new("output/journals/worker")?,
            "application/octet-stream",
            16,
        )?;
        create_dir(&root.join("output"))?;
        assert_eq!(read_declared_output(&root, &output)?, None);
        create_dir(&root.join("other"))?;
        fs::write(root.join("other/worker"), b"outside")?;
        symlink(root.join("other"), root.join("output/journals"))?;
        assert!(read_declared_output(&root, &output).is_err());
        fs::remove_file(root.join("output/journals"))?;
        create_dir(&root.join("output/journals"))?;
        let path = root.join(output.path().as_str());
        symlink(root.join("missing"), &path)?;
        assert!(read_declared_output(&root, &output).is_err());
        fs::remove_file(&path)?;
        fs::hard_link(root.join("other/worker"), &path)?;
        assert!(read_declared_output(&root, &output).is_err());
        fs::remove_file(&path)?;
        fs::write(&path, [b'x'; 17])?;
        assert!(read_declared_output(&root, &output).is_err());
        fs::write(&path, [0xff, 0])?;
        assert_eq!(read_declared_output(&root, &output)?, Some(vec![0xff, 0]));
        Ok(())
    }

    fn stage_fixture(root: &Path, bundle: Vec<u8>) -> Result<StageTransportRequest> {
        let target = serde_json::from_value(serde_json::json!({
            "host_id":"offline-peer", "endpoint":"offline.invalid", "port":22,
            "user":"runner", "root":root, "helper":"/usr/bin/offline-unused",
        }))?;
        let prompt = LogicalPath::new("input/prompt")?;
        Ok(StageTransportRequest {
            target,
            stage: StageRequest::new(
                AssignmentIdentity::new(
                    HostId::new("offline-peer")?,
                    RunId::new("offline-run")?,
                    AssignmentId::new("offline-assignment")?,
                    Nonce::new("offline-attempt")?,
                ),
                InputManifest::new(vec![
                    ManifestEntry::input_file(
                        prompt.clone(),
                        ManifestPurpose::Prompt,
                        b"edit".to_vec(),
                    )?,
                    ManifestEntry::input_file(
                        LogicalPath::new(super::super::repository::BUNDLE_PATH)?,
                        ManifestPurpose::Schema,
                        bundle,
                    )?,
                ])?,
                LaunchSpec::new(
                    TypedArgv::new(vec![
                        TypedArg::Literal(BoundedLiteral::new("offline-unused")?),
                        TypedArg::FinalStdinMarker,
                    ])?,
                    prompt,
                    BoundedMillis::new(1000)?,
                ),
                OutputPolicy::new(4096, 8, vec![LogicalPath::new("workspace")?], vec![], 1024)?,
            )?,
        })
    }

    fn source_bundle() -> Result<Vec<u8>> {
        let temp = tempfile::tempdir()?;
        let repo = git2::Repository::init(temp.path())?;
        fs::write(temp.path().join("a.txt"), b"pinned\n")?;
        let mut index = repo.index()?;
        index.add_path(Path::new("a.txt"))?;
        index.write()?;
        super::super::repository::snapshot_bundle(temp.path())
    }

    #[test]
    fn loose_workspace_stage_is_private_and_idempotent() -> Result<()> {
        let temp = private_tempdir()?;
        let root = temp.path().canonicalize()?;
        let mut request = stage_fixture(&root, Vec::new())?;
        request.stage = StageRequest::new(
            request.stage.identity().clone(),
            InputManifest::new(vec![
                ManifestEntry::input_file(
                    LogicalPath::new("input/prompt")?,
                    ManifestPurpose::Prompt,
                    b"edit".to_vec(),
                )?,
                ManifestEntry::input_file(
                    LogicalPath::new("workspace/nested/a.txt")?,
                    ManifestPurpose::WorkspaceInput,
                    b"pinned\n".to_vec(),
                )?,
            ])?,
            request.stage.launch_spec().clone(),
            request.stage.collection.policy().clone(),
        )?;
        let Reply::Stage(receipt) = dispatch(&root, Request::Stage(request.clone()))? else {
            bail!("expected stage receipt");
        };
        let files = root.join(request.stage.key().as_str()).join("files");
        for directory in ["input", "workspace", "workspace/nested"] {
            assert_eq!(fs::metadata(files.join(directory))?.mode() & 0o777, 0o700);
        }
        assert_eq!(fs::read(files.join("workspace/nested/a.txt"))?, b"pinned\n");
        let repo = git2::Repository::open(&files)?;
        let tree = repo.head()?.peel_to_tree()?;
        assert!(tree.get_path(Path::new("workspace/nested/a.txt")).is_ok());
        assert!(tree.get_path(Path::new("input/prompt")).is_err());
        let Reply::Stage(replayed) = dispatch(&root, Request::Stage(request))? else {
            bail!("expected replayed stage receipt");
        };
        assert_eq!(receipt, replayed);
        Ok(())
    }

    #[test]
    fn bundle_stage_discard_round_trip_is_private_and_idempotent() -> Result<()> {
        let temp = private_tempdir()?;
        let root = temp.path().canonicalize()?;
        let request = stage_fixture(&root, source_bundle()?)?;
        let key = request.stage.key().as_str().to_string();
        assert!(matches!(
            dispatch(&root, Request::Stage(request.clone()))?,
            Reply::Stage(_)
        ));
        let dir = root.join(&key);
        assert_eq!(fs::metadata(&dir)?.mode() & 0o777, 0o700);
        assert_eq!(fs::read(dir.join("files/workspace/a.txt"))?, b"pinned\n");
        assert!(!dir.join("files/.git/objects/info/alternates").exists());
        let state: StageState = read(&dir.join("stage.json"))?;
        let launch = LaunchTransportRequest {
            target: request.target.clone(),
            submitted: submitted(&state),
            argv: request.stage.launch_spec().argv().clone(),
            stdin: request.stage.launch_spec().stdin().clone(),
            deadline: request.stage.launch_spec().deadline(),
        };
        for _ in 0..2 {
            let Reply::DiscardStage(receipt) =
                dispatch(&root, Request::DiscardStage(request.clone()))?
            else {
                bail!("expected stage cleanup receipt");
            };
            assert!(receipt.workspace_removed);
            assert_eq!(receipt.identity.host_id().as_str(), "offline-peer");
            assert!(!dir.join("files").exists());
        }
        assert!(
            dispatch(&root, Request::Launch(launch)).is_err(),
            "tombstone must prohibit later launch"
        );
        Ok(())
    }

    #[test]
    fn discard_removes_deep_stage_and_resumes_interrupted_quarantine() -> Result<()> {
        for interrupt in [false, true] {
            let temp = private_tempdir()?;
            let root = temp.path().canonicalize()?;
            let request = stage_fixture(&root, source_bundle()?)?;
            dispatch(&root, Request::Stage(request.clone()))?;
            let dir = root.join(request.stage.key().as_str());
            let files = dir.join("files");
            let mut nested = files.join("workspace");
            for _ in 0..150 {
                nested.push("d");
            }
            fs::create_dir_all(&nested)?;
            fs::write(nested.join("leaf"), b"discard me")?;

            if interrupt {
                let _hook = crate::safe_state::set_scavenge_deadline_hook(|phase| {
                    phase == "before opening quarantined tree"
                });
                let error = dispatch(&root, Request::DiscardStage(request.clone()))
                    .err()
                    .context("interrupted discard must return an error")?;
                assert!(format!("{error:#}").contains("before opening quarantined tree"));
                assert!(!entry_exists(&files)?);
                assert_eq!(fs::read_dir(&dir)?.count(), 3, "quarantine must remain");
            }

            let Reply::DiscardStage(receipt) = dispatch(&root, Request::DiscardStage(request))?
            else {
                bail!("expected stage cleanup receipt");
            };
            assert!(receipt.workspace_removed);
            assert!(entry_exists(&dir.join("discard-stage.json"))?);
            assert!(entry_exists(&dir.join("stage.json"))?);
            assert_eq!(
                fs::read_dir(&dir)?.count(),
                2,
                "only stage records may remain"
            );
        }
        Ok(())
    }

    #[test]
    fn cleanup_resumes_interrupted_deep_workspace_quarantine() -> Result<()> {
        let temp = private_tempdir()?;
        let root = temp.path().canonicalize()?;
        let request = stage_fixture(&root, source_bundle()?)?;
        dispatch(&root, Request::Stage(request.clone()))?;
        let dir = root.join(request.stage.key().as_str());
        let state: StageState = read(&dir.join("stage.json"))?;
        let launch = submitted(&state);
        let assignment = launch.assignment();
        let identity = ExecutionIdentity::from_wire(
            assignment.host_id().clone(),
            assignment.run_id().clone(),
            assignment.assignment_id().clone(),
            assignment.nonce().clone(),
            launch.staged_digest().clone(),
            launch.session_id().clone(),
            launch.workspace_id().clone(),
            launch.launch_spec_digest().clone(),
            launch.collection_authority().clone(),
            42,
            42,
            StartToken::new("offline-terminal")?,
            launch.launch_key().clone(),
        )?;
        atomic(
            &dir.join("launch.json"),
            &LaunchReceipt::from_wire(
                EXECUTOR_PROTOCOL_VERSION,
                identity.launch_key().clone(),
                identity.clone(),
            ),
        )?;
        atomic(&dir.join("terminal.json"), &WaitOutcome::Exited { code: 0 })?;
        let authority = identity.collection_authority();
        assert!(matches!(
            dispatch(
                &root,
                Request::Collect(CollectionTransportRequest {
                    target: request.target.clone(),
                    key: authority.collection_key().clone(),
                    identity: identity.clone(),
                    policy_digest: authority.policy_digest().clone(),
                    policy: authority.policy().clone(),
                    read_limits: TransportReadLimits::for_policy(authority.policy())?,
                }),
            )?,
            Reply::Collect(_)
        ));

        let cleanup = CleanupTransportRequest {
            target: request.target,
            key: CleanupRequest::key_for(&identity),
            workspace_id: identity.workspace_id().clone(),
            identity,
        };
        let files = dir.join("files");
        let mut nested = files.join("workspace");
        for _ in 0..150 {
            nested.push("d");
        }
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("leaf"), b"clean me")?;
        {
            let _hook = crate::safe_state::set_scavenge_deadline_hook(|phase| {
                phase == "before opening quarantined tree"
            });
            let error = dispatch(&root, Request::Cleanup(cleanup.clone()))
                .err()
                .context("interrupted cleanup must return an error")?;
            assert!(format!("{error:#}").contains("before opening quarantined tree"));
        }
        assert!(!entry_exists(&files)?);
        assert!(!entry_exists(&dir.join("cleanup.json"))?);
        assert_eq!(fs::read_dir(&dir)?.count(), 6, "quarantine must remain");

        for _ in 0..2 {
            let Reply::Cleanup(receipt) = dispatch(&root, Request::Cleanup(cleanup.clone()))?
            else {
                bail!("expected terminal cleanup receipt");
            };
            assert!(receipt.workspace_removed());
        }
        assert!(entry_exists(&dir.join("cleanup.json"))?);
        for entry in fs::read_dir(&dir)? {
            assert!(
                entry?.file_type()?.is_file(),
                "only lifecycle records may remain"
            );
        }
        Ok(())
    }

    #[test]
    fn partial_stage_failure_cleans_only_owned_directory_and_preserves_collisions() -> Result<()> {
        let temp = private_tempdir()?;
        let root = temp.path().canonicalize()?;
        let request = stage_fixture(&root, b"invalid bundle".to_vec())?;
        let dir = root.join(request.stage.key().as_str());
        assert!(dispatch(&root, Request::Stage(request.clone())).is_err());
        assert!(!dir.exists(), "owned partial stage must be removed");
        fs::create_dir(&dir)?;
        fs::write(dir.join("unrelated"), b"keep")?;
        assert!(dispatch(&root, Request::Stage(request)).is_err());
        assert_eq!(fs::read(dir.join("unrelated"))?, b"keep");
        Ok(())
    }

    #[test]
    fn discard_refuses_lost_launch_intent_and_mismatched_assignment() -> Result<()> {
        let temp = private_tempdir()?;
        let root = temp.path().canonicalize()?;
        let request = stage_fixture(&root, source_bundle()?)?;
        dispatch(&root, Request::Stage(request.clone()))?;
        let dir = root.join(request.stage.key().as_str());
        let state: StageState = read(&dir.join("stage.json"))?;
        let staged = submitted(&state);
        let discard = ConfirmedStageDiscardRequest {
            target: request.target.clone(),
            stage_key: request.stage.key().clone(),
            assignment: staged.assignment().clone(),
            session_id: staged.session_id().clone(),
            workspace_id: staged.workspace_id().clone(),
            launch_key: staged.launch_key().clone(),
        };
        let mismatched = ConfirmedStageDiscardRequest {
            stage_key: IdempotencyKey::new(Digest::for_bytes(b"different-stage").as_str())?,
            ..discard.clone()
        };
        assert!(dispatch(&root, Request::DiscardConfirmedStage(mismatched)).is_err());
        // A durable launch intent without a reply is uncertain custody, even
        // with no PID/terminal receipt. Never remove this workspace.
        fs::write(dir.join("launch-intent.json"), b"unresolved launch")?;
        assert!(dispatch(&root, Request::DiscardStage(request)).is_err());
        assert!(dispatch(&root, Request::DiscardConfirmedStage(discard)).is_err());
        assert_eq!(fs::read(dir.join("files/workspace/a.txt"))?, b"pinned\n");
        Ok(())
    }

    #[test]
    fn oversized_patch_line_does_not_grow_buffer() {
        let mut patch = b"keep".to_vec();
        let capacity = patch.capacity();
        assert!(!append_patch_line(&mut patch, '+', &[0; 4096], 16));
        assert_eq!(patch, b"keep");
        assert_eq!(patch.capacity(), capacity);
        assert!(append_patch_line(&mut patch, '+', b"ok", 7));
        assert_eq!(patch, b"keep+ok");
    }
}
