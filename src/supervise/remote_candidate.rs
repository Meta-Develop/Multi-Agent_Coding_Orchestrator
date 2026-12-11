//! Candidate import is an isolated review artifact, never an accepted worktree.
use super::*;
use crate::{
    external_agent::executor::lifecycle::repository,
    safe_state::{
        AtomicStateWriter, BoundedTreeEntryKind, KernelStateLock, ReservedDirectory, SafeRoot,
        StateContentViolation,
    },
};
use remote_execution::{parse_candidate_patch, CandidateContentRejection};
use std::{
    ffi::OsStr,
    io::ErrorKind,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Component,
};

const MAX_CANDIDATE_INDEX_BYTES: u64 = 2 * MAX_INPUT;
const MAX_CANDIDATE_LOOSE_OBJECT_BYTES: u64 = 2 * MAX_INPUT;
const MAX_CANDIDATE_DIR_DEPTH: usize = 512;

fn content_rejection(reason: impl Into<String>) -> CandidateContentRejection {
    CandidateContentRejection(reason.into())
}

fn classify_content_violation(error: anyhow::Error) -> anyhow::Error {
    if error.is::<StateContentViolation>() || error.is::<repository::RepositoryContentViolation>() {
        let rejection = content_rejection(error.to_string());
        error.context(rejection)
    } else {
        error
    }
}

fn classify_entry_violation(
    error: anyhow::Error,
    root: &SafeRoot,
    name: &OsStr,
    expected: BoundedTreeEntryKind,
) -> anyhow::Error {
    // A failed open is ambiguous. Mark a rejection only if a no-follow stat
    // confirms an incompatible child under the same held directory.
    if error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|cause| matches!(cause.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)))
    {
        match root.direct_child_kind_pinned(name) {
            Ok(Some(kind)) if kind != expected => {
                return content_rejection(format!(
                    "SSH candidate entry has an invalid file type: {}",
                    root.path().join(name).display()
                ))
                .into();
            }
            Err(probe_error) => return probe_error,
            _ => {}
        }
    }
    classify_content_violation(error)
}

fn open_candidate_directory(root: &SafeRoot, name: impl AsRef<OsStr>) -> Result<SafeRoot> {
    let name = name.as_ref();
    root.open_direct_child_directory_pinned(name)
        .map_err(|error| {
            classify_entry_violation(error, root, name, BoundedTreeEntryKind::Directory)
        })
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportReceipt {
    version: u32,
    peer_id: String,
    collection_key: String,
    manifest_digest: String,
    patch_digest: String,
    base_commit: String,
    candidate_tree: String,
}

struct StagedCandidate<'a> {
    parent: &'a SafeRoot,
    reserved: ReservedDirectory,
    published: bool,
}

impl<'a> StagedCandidate<'a> {
    fn reserve(parent: &'a SafeRoot, prefix: &str) -> Result<Self> {
        Ok(Self {
            parent,
            reserved: parent.reserve_random_direct_child_directory(prefix)?,
            published: false,
        })
    }

    fn cleanup(mut self) -> Result<()> {
        if !self.published {
            self.parent.remove_reserved_direct_child_tree_pinned(
                &self.reserved,
                MAX_CANDIDATE_DIR_DEPTH,
            )?;
            self.published = true;
        }
        Ok(())
    }
}

fn candidate_staging_seed(key: &str) -> String {
    format!("import-stage-{key}-")
}

fn reserve_candidate_staging<'a>(
    root: &'a SafeRoot,
    lock: &KernelStateLock,
    prefix: &str,
) -> Result<StagedCandidate<'a>> {
    root.sweep_private_random_staging_directories(lock, prefix, MAX_CANDIDATE_DIR_DEPTH)?;
    StagedCandidate::reserve(root, prefix)
}

impl Drop for StagedCandidate<'_> {
    fn drop(&mut self) {
        if self.published || !std::thread::panicking() {
            return;
        }
        if let Err(error) = self
            .parent
            .remove_reserved_direct_child_tree_pinned(&self.reserved, MAX_CANDIDATE_DIR_DEPTH)
        {
            tracing::warn!(
                path = %self.reserved.path().display(),
                %error,
                "failed to remove candidate staging directory"
            );
        }
    }
}

pub(super) fn import(
    candidate_parent: &SafeRoot,
    result: &CollectedResult,
    manifest: &InputManifest,
) -> Result<()> {
    // Use the caller's trusted binding, including the common-directory ancestry
    // of the canonical store, before opening any candidate state.
    candidate_parent.verify()?;
    let (bundle, key) = frozen_candidate_inputs(result, manifest)?;
    candidate_parent.verify()?;
    // Persist newly created hierarchy entries before publishing a candidate.
    let root = candidate_parent
        .open_or_create_direct_child_directory_pinned(remote_execution::CANDIDATE_DIRECTORY)?;
    import_or_validate_in_root(&root, bundle, result, key, false)
}

/// Recovery must inspect an existing publication, never recreate a missing one.
/// The parent is pinned and walked for symlinks only (its mode is not checked);
/// the located candidate root must itself be owner-private.
pub(super) fn revalidate_from_inputs(
    candidate_parent: &SafeRoot,
    result: &CollectedResult,
    manifest: &InputManifest,
) -> Result<()> {
    let root =
        existing_candidate_root(candidate_parent, result.binding().collection_key().as_str())?;
    revalidate_candidate_root_from_inputs(&root, result, manifest)
}

fn existing_candidate_root(parent: &SafeRoot, key: &str) -> Result<SafeRoot> {
    parent.verify()?;
    let root = remote_execution::candidate_directory_if_present(parent)?
        .context("SSH persisted candidate is missing; refusing recovery cleanup")?;
    if !root.direct_child_exists(key)? {
        bail!("SSH persisted candidate is missing; refusing recovery cleanup");
    }
    Ok(root)
}

/// Recovery for a candidate root the caller already opened directly. The root
/// itself must be owner-private; its parent is deliberately not inspected, so a
/// group-writable log directory cannot reject an intact private candidate store.
pub(super) fn revalidate_candidate_root_from_inputs(
    candidate_root: &SafeRoot,
    result: &CollectedResult,
    manifest: &InputManifest,
) -> Result<()> {
    let root = candidate_root.clone().require_owner_private()?;
    let (bundle, key) = frozen_candidate_inputs(result, manifest)?;
    // Refuse a missing key before the import lock can create a lock file; the
    // in-lock check below still covers a concurrent removal.
    if !root.direct_child_exists(key)? {
        bail!("SSH persisted candidate is missing; refusing recovery cleanup");
    }
    import_or_validate_in_root(&root, bundle, result, key, true)
}

fn frozen_candidate_inputs<'a>(
    result: &'a CollectedResult,
    manifest: &'a InputManifest,
) -> Result<(&'a [u8], &'a str)> {
    // Rebuild from the immutable coordinator-held stage, never mutable source or
    // a base/tree reported remotely.
    manifest.revalidate()?;
    if manifest.digest() != result.identity().staged_digest() {
        bail!(content_rejection(
            "SSH candidate differs from coordinator's frozen staging manifest"
        ));
    }
    let bundle = manifest
        .entries()
        .iter()
        .find(|entry| entry.path().as_str() == repository::BUNDLE_PATH)
        .and_then(ManifestEntry::input_bytes)
        .context("SSH candidate repository bundle is missing from frozen inputs")?;
    Ok((bundle, result.binding().collection_key().as_str()))
}

fn has_candidate_directory_component(path: &std::path::Path) -> bool {
    path.components()
        .any(|component| component.as_os_str() == OsStr::new(remote_execution::CANDIDATE_DIRECTORY))
}

fn create_revalidation_scratch_root(
    excluded_root: &std::path::Path,
) -> Result<(tempfile::TempDir, SafeRoot)> {
    create_revalidation_scratch_root_in(
        &[std::env::temp_dir(), "/tmp".into(), "/var/tmp".into()],
        excluded_root,
    )
}

fn create_revalidation_scratch_root_in(
    candidates: &[std::path::PathBuf],
    excluded_root: &std::path::Path,
) -> Result<(tempfile::TempDir, SafeRoot)> {
    let mut tried = Vec::new();
    let mut last_error = None;
    for parent in candidates {
        let parent = match parent.canonicalize() {
            Ok(parent) => parent,
            Err(error) => {
                last_error = Some(anyhow::Error::new(error).context(format!(
                    "canonicalize SSH revalidation scratch parent {}",
                    parent.display()
                )));
                continue;
            }
        };
        if parent.starts_with(excluded_root) || has_candidate_directory_component(&parent) {
            last_error = Some(anyhow!(
                "SSH revalidation scratch parent {} is inside the candidate store or excluded root",
                parent.display()
            ));
            continue;
        }
        if tried.contains(&parent) {
            continue;
        }
        tried.push(parent.clone());
        if let Err(error) = SafeRoot::check_safe_scratch_base(&parent) {
            last_error = Some(error);
            continue;
        }
        let scratch_dir = tempfile::Builder::new()
            .prefix(".mars-ssh-revalidate-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&parent)
            .with_context(|| format!("create SSH revalidation scratch in {}", parent.display()));
        let scratch_dir = match scratch_dir {
            Ok(scratch_dir) => scratch_dir,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        match SafeRoot::open_existing_owner_private_with_safe_ancestors(scratch_dir.path()) {
            Ok(scratch_root) => return Ok((scratch_dir, scratch_root)),
            Err(error) => {
                if scratch_dir.close().is_err() {
                    return Err(error).context("validate SSH revalidation scratch");
                }
                last_error = Some(error);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("no SSH revalidation scratch parents")))
        .context("open private SSH revalidation scratch")
}

fn import_or_validate_in_root(
    root: &SafeRoot,
    bundle: &[u8],
    result: &CollectedResult,
    key: &str,
    require_existing: bool,
) -> Result<()> {
    let lock = KernelStateLock::acquire_direct(root, format!(".import-{key}.lock"))?;
    root.verify()?;
    if require_existing && !root.direct_child_exists(key)? {
        bail!("SSH persisted candidate is missing; refusing recovery cleanup");
    }
    let prefix = candidate_staging_seed(key);
    let scratch = require_existing
        .then(|| create_revalidation_scratch_root(root.path()))
        .transpose()?;
    let scratch_root = scratch
        .as_ref()
        .map_or(root, |(_, scratch_root)| scratch_root);
    let staging = match &scratch {
        // A configured temp directory can point into the candidate store.
        Some(_)
            if scratch_root.path().starts_with(root.path())
                || has_candidate_directory_component(scratch_root.path()) =>
        {
            Err(anyhow!(
                "SSH revalidation scratch is inside the candidate store"
            ))
        }
        Some(_) => StagedCandidate::reserve(scratch_root, &prefix),
        None => reserve_candidate_staging(root, &lock, &prefix),
    };
    let work_result = staging.and_then(|mut staging| {
        let work_result = (|| -> Result<()> {
            // libgit2 canonicalizes repository paths. Check the staged name and its
            // trusted ancestry before path-based Git operations.
            let staged_root = staging.reserved.bind_owner_private_pinned(scratch_root)?;
            staged_root.verify()?;
            let candidate = Repository::init(staged_root.path())?;
            staged_root.verify()?;
            let base = repository::fetch_bundle(&candidate, bundle)?;
            staged_root.verify()?;
            let base_tree = candidate.find_commit(base)?.tree()?;
            staged_root.verify()?;
            let candidate_tree = apply_candidate(
                &candidate,
                &base_tree,
                result.patch(),
                result.changed_paths(),
            )?;
            let receipt = ImportReceipt {
                version: 1,
                peer_id: crate::peer_placement::PeerPlacementReceipt::new(
                    result.identity().host_id().as_str(),
                )
                .map_err(|_| anyhow!("SSH candidate peer identity is invalid"))?
                .peer_id()
                .into(),
                collection_key: key.into(),
                manifest_digest: result.binding().manifest_digest().as_str().into(),
                patch_digest: result.patch_digest().as_str().into(),
                base_commit: base.to_string(),
                candidate_tree: candidate_tree.to_string(),
            };
            if root.direct_child_exists(key)? {
                // A crash after import must reuse the exact candidate, never overwrite it.
                let existing = root.open_direct_child_directory(key)?;
                verify_existing(scratch_root, &prefix, existing, &receipt, candidate_tree)?;
            } else {
                if require_existing {
                    bail!("SSH persisted candidate disappeared during verification");
                }
                staged_root.verify()?;
                let tree = candidate.find_tree(candidate_tree)?;
                staged_root.verify()?;
                repository::materialize(&candidate, &tree, staged_root.path())
                    .map_err(classify_content_violation)?;
                staged_root.verify()?;
                let mut index = candidate.index()?;
                index.read_tree(&tree)?;
                staged_root.verify()?;
                index.write()?;
                let staging_name = staging
                    .reserved
                    .path()
                    .file_name()
                    .context("candidate staging name")?;
                staged_root.verify()?;
                verify_materialized_in_root(
                    root,
                    &prefix,
                    &candidate,
                    &staged_root,
                    candidate_tree,
                )?;
                let mut receipt_bytes = serde_json::to_vec_pretty(&receipt)?;
                receipt_bytes.push(b'\n');
                staged_root.verify()?;
                AtomicStateWriter::write_direct_pinned(
                    &staged_root,
                    "candidate.json",
                    &receipt_bytes,
                )?;
                lock.verify_direct_binding(root)?;
                publish_candidate(root, &staged_root, staging_name, key)?;
                staging.published = true;
            }
            // A previous or concurrent creator may have left the directories visible
            // before syncing the entries that make the candidate reachable.
            root.sync_directory_and_parent_fenced()
        })();
        let cleanup_result = staging.cleanup();
        if require_existing {
            work_result.and(cleanup_result)
        } else {
            // Surface import cleanup failures so submitted custody can be reconciled.
            cleanup_result.and(work_result)
        }
    });
    let work_result = match scratch {
        Some((scratch_dir, scratch_root)) => {
            drop(scratch_root);
            work_result.and(
                scratch_dir
                    .close()
                    .context("close SSH revalidation scratch"),
            )
        }
        None => work_result,
    };
    work_result?;
    lock.verify_direct_binding(root)
}

fn verify_existing(
    scratch_root: &SafeRoot,
    prefix: &str,
    existing: SafeRoot,
    receipt: &ImportReceipt,
    candidate_tree: git2::Oid,
) -> Result<()> {
    let existing = existing.require_owner_private()?;
    let bytes = BoundedRegularReader::read_direct_validated(
        &existing,
        "candidate.json",
        4096,
        |metadata| {
            if metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o777 != 0o600
            {
                bail!(content_rejection(
                    "SSH candidate receipt is not owner-private (expected 0600)"
                ));
            }
            Ok(())
        },
    )
    .map_err(|error| {
        classify_entry_violation(
            error,
            &existing,
            OsStr::new("candidate.json"),
            BoundedTreeEntryKind::RegularFile,
        )
    })?;
    let actual = serde_json::from_slice::<ImportReceipt>(&bytes)
        .context(content_rejection("SSH candidate receipt is malformed"))?;
    if &actual != receipt {
        bail!(content_rejection(
            "SSH candidate import collision or coordinator source drift"
        ));
    }
    verify_candidate_root(scratch_root, prefix, &existing, candidate_tree)?;
    existing.sync_directory_fenced()
}

fn verify_candidate_root(
    scratch_root: &SafeRoot,
    prefix: &str,
    worktree_root: &SafeRoot,
    tree: git2::Oid,
) -> Result<()> {
    let git_root = open_candidate_directory(worktree_root, ".git")?;
    let objects_root = open_candidate_directory(&git_root, "objects")?;
    git_root
        .ensure_direct_child_absent_pinned("commondir")
        .map_err(classify_content_violation)?;
    git_root
        .ensure_direct_child_absent_pinned("gitdir")
        .map_err(classify_content_violation)?;
    if objects_root.direct_child_exists_pinned("info")? {
        let info_root = open_candidate_directory(&objects_root, "info")?;
        info_root
            .ensure_direct_child_absent_pinned("alternates")
            .map_err(classify_content_violation)?;
        info_root
            .ensure_direct_child_absent_pinned("http-alternates")
            .map_err(classify_content_violation)?;
        info_root.verify_descriptor_pinned()?;
    }
    // The snapshot copies the bounded index and Git state relative to the pinned
    // .git descriptor before libgit2 opens either one.
    let snapshot = snapshot_candidate_git(scratch_root, prefix, &git_root)?;
    let verification = (|| {
        let snapshot = snapshot.reserved.bind_owner_private_pinned(scratch_root)?;
        snapshot.verify()?;
        git_root.verify_descriptor_pinned()?;
        verify_candidate_git_snapshot(&snapshot, worktree_root, tree)?;
        snapshot.verify()?;
        objects_root.verify_descriptor_pinned()?;
        git_root.verify_descriptor_pinned()?;
        worktree_root.verify_descriptor_pinned()
    })();
    snapshot.cleanup()?;
    verification
}

fn verify_candidate_git_snapshot(
    snapshot: &SafeRoot,
    worktree_root: &SafeRoot,
    tree: git2::Oid,
) -> Result<()> {
    let snapshot_repo = Repository::open_ext(
        snapshot.path(),
        git2::RepositoryOpenFlags::NO_SEARCH | git2::RepositoryOpenFlags::BARE,
        std::iter::empty::<&std::ffi::OsStr>(),
    )?;
    let snapshot_path = snapshot.path().canonicalize()?;
    if snapshot_repo.path().canonicalize()? != snapshot_path
        || snapshot_repo.commondir().canonicalize()? != snapshot_path
    {
        bail!(content_rejection(
            "SSH candidate Git paths differ from the snapshot directory"
        ));
    }
    if snapshot.path().join("config.worktree").try_exists()? {
        bail!(content_rejection(
            "SSH candidate Git paths differ from the candidate directory"
        ));
    }
    match snapshot_repo.config()?.get_string("core.worktree") {
        Ok(_) => bail!(content_rejection(
            "SSH candidate Git paths differ from the candidate directory"
        )),
        Err(error) if error.code() == git2::ErrorCode::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let index_path = snapshot.path().join("index");
    // libgit2 can open an empty in-memory index for a missing path.
    if !index_path.try_exists()? {
        bail!(content_rejection(
            "SSH imported candidate index is missing or inaccessible"
        ));
    }
    let index = git2::Index::open(&index_path).map_err(|error| {
        if error.class() == git2::ErrorClass::Index {
            let rejection = content_rejection(error.message());
            anyhow::Error::new(error).context(rejection)
        } else {
            error.into()
        }
    })?;
    verify_materialized_with_index(&snapshot_repo, worktree_root, &index, tree)
}

fn is_loose_object_path(relative: &Path) -> bool {
    let mut components = relative.components();
    let (
        Some(Component::Normal(root)),
        Some(Component::Normal(dir)),
        Some(Component::Normal(file)),
        None,
    ) = (
        components.next(),
        components.next(),
        components.next(),
        components.next(),
    )
    else {
        return false;
    };
    let dir = dir.as_encoded_bytes();
    let file = file.as_encoded_bytes();
    root == "objects"
        && dir.len() == 2
        && dir.iter().all(u8::is_ascii_hexdigit)
        && file.len() == 38
        && file.iter().all(u8::is_ascii_hexdigit)
}

fn snapshot_candidate_git<'a>(
    scratch_root: &'a SafeRoot,
    prefix: &str,
    git_root: &SafeRoot,
) -> Result<StagedCandidate<'a>> {
    // Reserve beside the live staging directory without sweeping it.
    let snapshot = StagedCandidate::reserve(scratch_root, prefix)?;
    let copy = (|| {
        let root = snapshot.reserved.bind_owner_private_pinned(scratch_root)?;
        root.verify()?;
        let mut remaining_entries = 4096;
        let mut remaining_bytes = 4 * repository::MAX_REPOSITORY_BYTES;
        snapshot_candidate_git_dir(
            git_root,
            &root,
            Path::new(""),
            0,
            &mut remaining_entries,
            &mut remaining_bytes,
        )?;
        root.verify()
    })();
    if let Err(error) = copy {
        snapshot.cleanup()?;
        return Err(error);
    }
    Ok(snapshot)
}

fn snapshot_candidate_git_dir(
    dir: &SafeRoot,
    snapshot: &SafeRoot,
    relative: &Path,
    depth: usize,
    remaining_entries: &mut usize,
    remaining_bytes: &mut usize,
) -> Result<()> {
    if depth >= MAX_CANDIDATE_DIR_DEPTH {
        bail!(content_rejection(
            "SSH candidate Git metadata exceeds directory depth bound"
        ));
    }
    let names = dir
        .direct_child_names_bounded_pinned((*remaining_entries).max(1))
        .map_err(classify_content_violation)?;
    *remaining_entries = remaining_entries
        .checked_sub(names.len())
        .context(content_rejection(
            "SSH candidate Git metadata exceeds entry bound",
        ))?;
    for name in names {
        let relative = relative.join(&name);
        if matches!(
            relative.to_str(),
            Some(
                "commondir" | "gitdir" | "objects/info/alternates" | "objects/info/http-alternates"
            )
        ) {
            bail!(content_rejection(
                "SSH candidate Git metadata refers to external objects or state"
            ));
        }
        // Probe with a no-follow directory open. Only ENOTDIR falls through
        // to the regular-file reader, which also refuses links and special files.
        match dir.open_direct_child_directory_pinned(&name) {
            Ok(sub) => {
                let destination = snapshot.create_direct_child_directory_pinned(&name)?;
                snapshot_candidate_git_dir(
                    &sub,
                    &destination,
                    &relative,
                    depth + 1,
                    remaining_entries,
                    remaining_bytes,
                )?;
            }
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|cause| cause.kind() == ErrorKind::NotADirectory) =>
            {
                let file_limit = if relative.parent() == Some(Path::new("objects/pack")) {
                    repository::MAX_REPOSITORY_BYTES as u64
                } else if relative == Path::new("index") {
                    MAX_CANDIDATE_INDEX_BYTES
                } else if is_loose_object_path(&relative) {
                    MAX_CANDIDATE_LOOSE_OBJECT_BYTES
                } else {
                    MAX_INPUT
                };
                let bytes = BoundedRegularReader::read_direct_validated_pinned(
                    dir,
                    &name,
                    file_limit.min(*remaining_bytes as u64),
                    |_| Ok(()),
                )
                .map_err(|error| {
                    classify_entry_violation(error, dir, &name, BoundedTreeEntryKind::RegularFile)
                })?;
                *remaining_bytes =
                    remaining_bytes
                        .checked_sub(bytes.len())
                        .context(content_rejection(
                            "SSH candidate Git metadata exceeds byte bound",
                        ))?;
                // Bare repository open still follows config includes, even in a
                // private directory. A libgit2 include section starts with this prefix.
                if matches!(relative.to_str(), Some("config" | "config.worktree"))
                    && bytes
                        .windows(b"[include".len())
                        .any(|prefix| prefix.eq_ignore_ascii_case(b"[include"))
                {
                    bail!(content_rejection(
                        "SSH candidate Git config includes are unsupported"
                    ));
                }
                snapshot.create_private_direct_child_file_pinned(&name, &bytes)?;
            }
            Err(error) => return Err(error),
        }
    }
    dir.verify_descriptor_pinned()?;
    snapshot.verify_descriptor_pinned()
}

/// Publish a complete candidate in one no-replace operation relative to the
/// held private directory. A crash leaves either the old name absent or the
/// complete candidate+receipt; existing directories are never overwritten.
fn publish_candidate(
    root: &SafeRoot,
    staged_root: &SafeRoot,
    staging_name: &OsStr,
    key: &str,
) -> Result<()> {
    staged_root.verify()?;
    sync_candidate_tree(staged_root)?;
    // The descriptor-only sync may finish after the common-directory path moved.
    staged_root.verify()?;
    root.verify()?;
    root.rename_direct_child_directory_noreplace(staged_root, staging_name, key)
}

fn sync_candidate_tree(root: &SafeRoot) -> Result<()> {
    let mut remaining = 4096usize - 1; // The root itself counts toward the bound.
    sync_candidate_dir(root, true, false, 0, &mut remaining)
}

fn sync_candidate_dir(
    dir: &SafeRoot,
    at_root: bool,
    in_git_dir: bool,
    depth: usize,
    remaining: &mut usize,
) -> Result<()> {
    const LIMIT_REASON: &str = "SSH candidate exceeds bounded durability limits";

    if depth >= MAX_CANDIDATE_DIR_DEPTH {
        bail!(content_rejection(LIMIT_REASON));
    }
    let names = dir
        .direct_child_names_bounded_pinned((*remaining).max(1))
        .map_err(|error| {
            if error.is::<StateContentViolation>() {
                error.context(content_rejection(LIMIT_REASON))
            } else {
                error.context("failed to inventory candidate for bounded durability sync")
            }
        })?;
    *remaining = remaining
        .checked_sub(names.len())
        .context(content_rejection(LIMIT_REASON))?;
    for name in names {
        let child_in_git_dir = in_git_dir || (at_root && name == OsStr::new(".git"));
        match dir.open_direct_child_directory_pinned(&name) {
            Ok(child) => sync_candidate_dir(&child, false, child_in_git_dir, depth + 1, remaining)?,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.raw_os_error() == Some(libc::ENOTDIR)) =>
            {
                dir.sync_direct_child_regular_file_pinned(
                    &name,
                    child_in_git_dir.then_some(0o600),
                )?;
            }
            Err(error) => return Err(error),
        }
    }
    if in_git_dir {
        dir.set_directory_permissions_pinned(0o700)?;
    }
    dir.sync_directory_pinned()
}

fn apply_candidate(
    repo: &Repository,
    base: &git2::Tree<'_>,
    patch: &[u8],
    reported: &[LogicalPath],
) -> Result<git2::Oid> {
    if patch.len() > 4 * MAX_INPUT as usize || reported.len() > 1024 {
        bail!(content_rejection("SSH candidate exceeds import bounds"));
    }
    if patch.is_empty() {
        if !reported.is_empty() {
            bail!(content_rejection("SSH candidate paths have no patch"));
        }
        return Ok(base.id());
    }
    let diff = parse_candidate_patch(patch)?;
    validate_binary_expansion(&diff)?;
    let mut paths = BTreeSet::new();
    for delta in diff.deltas() {
        for file in [delta.old_file(), delta.new_file()] {
            if let Some(path) = file.path() {
                let path = path
                    .to_str()
                    .context(content_rejection("SSH patch path is not UTF8"))?;
                repository::source_path(
                    path.strip_prefix("workspace/")
                        .context(content_rejection("SSH patch path is outside workspace"))?,
                )
                .map_err(classify_content_violation)?;
                if !matches!(
                    file.mode(),
                    git2::FileMode::Unreadable
                        | git2::FileMode::Blob
                        | git2::FileMode::BlobExecutable
                ) {
                    bail!(content_rejection(
                        "SSH patch contains symlink, gitlink or special mode"
                    ));
                }
                paths.insert(path.to_string());
            }
        }
    }
    let expected = reported
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect::<BTreeSet<_>>();
    if paths != expected || expected.len() != reported.len() {
        bail!(content_rejection(
            "SSH patch paths differ from collection paths"
        ));
    }
    let mut index = repo.apply_to_tree(base, &diff, None).map_err(|error| {
        if matches!(
            error.code(),
            git2::ErrorCode::ApplyFail
                | git2::ErrorCode::NotFound
                | git2::ErrorCode::Exists
                | git2::ErrorCode::Conflict
        ) && matches!(
            error.class(),
            git2::ErrorClass::Patch | git2::ErrorClass::Tree | git2::ErrorClass::Index
        ) {
            anyhow::Error::new(error).context(content_rejection(
                "SSH candidate patch conflicts with pinned source",
            ))
        } else {
            error.into()
        }
    })?;
    if index.has_conflicts() {
        bail!(content_rejection(
            "SSH candidate patch conflicts with pinned source"
        ));
    }
    let tree = index.write_tree_to(repo)?;
    repository::validate_tree(repo, &repo.find_tree(tree)?).map_err(classify_content_violation)?;
    // Derive the complete diff locally, including deletions and both rename sides.
    let inspected = repo.diff_tree_to_tree(Some(base), Some(&repo.find_tree(tree)?), None)?;
    let mut derived = BTreeSet::new();
    for delta in inspected.deltas() {
        for file in [delta.old_file(), delta.new_file()] {
            if let Some(path) = file.path() {
                derived.insert(
                    path.to_str()
                        .context(content_rejection("derived SSH path is not UTF8"))?
                        .to_string(),
                );
            }
        }
    }
    if derived != expected {
        bail!(content_rejection(
            "SSH imported tree differs from declared patch paths"
        ));
    }
    Ok(tree)
}

fn verify_materialized_in_root(
    candidate_root: &SafeRoot,
    prefix: &str,
    repo: &Repository,
    worktree_root: &SafeRoot,
    tree: git2::Oid,
) -> Result<()> {
    if repo.path() != worktree_root.path().join(".git") {
        bail!(content_rejection(
            "SSH candidate Git paths differ from the candidate directory"
        ));
    }
    verify_candidate_root(candidate_root, prefix, worktree_root, tree)
}

fn verify_materialized_with_index(
    repo: &Repository,
    worktree_root: &SafeRoot,
    index: &git2::Index,
    tree: git2::Oid,
) -> Result<()> {
    let tree = repo.find_tree(tree)?;
    repository::validate_tree(repo, &tree).map_err(classify_content_violation)?;
    if index.has_conflicts() {
        bail!(content_rejection(
            "SSH imported candidate index has conflicts"
        ));
    }
    let mut index_diff_options = git2::DiffOptions::new();
    index_diff_options
        .include_untracked(false)
        .ignore_submodules(true)
        .show_binary(false);
    if repo
        .diff_tree_to_index(Some(&tree), Some(index), Some(&mut index_diff_options))?
        .deltas()
        .len()
        != 0
    {
        bail!(content_rejection("SSH imported candidate index drifted"));
    }

    let inventory = |directory: &SafeRoot, tree: &git2::Tree<'_>, at_root: bool| -> Result<_> {
        let inventory_bound = tree.len() + if at_root { 2 } else { 0 };
        let mut names = directory
            .direct_child_names_bounded_pinned(inventory_bound.max(1))
            .map_err(classify_content_violation)
            .context("SSH imported candidate worktree drifted")?;
        if at_root {
            names.retain(|name| name != ".git" && name != "candidate.json");
        }
        if names.len() != tree.len() {
            bail!(content_rejection("SSH imported candidate worktree drifted"));
        }
        Ok(names.into_iter())
    };
    let names = inventory(worktree_root, &tree, true)?;
    let mut pending = vec![(worktree_root.clone(), tree, names)];
    let mut file_count = 0;
    while let Some((directory, tree, names)) = pending.last_mut() {
        let Some(name) = names.next() else {
            directory.verify_descriptor_pinned()?;
            pending.pop();
            continue;
        };
        let (mode, oid) = tree
            .get_name_bytes(name.as_encoded_bytes())
            .map(|entry| (entry.filemode(), entry.id()))
            .context(content_rejection("SSH imported candidate worktree drifted"))?;
        match mode {
            0o040000 => {
                let child = open_candidate_directory(directory, &name)?;
                let child_tree = repo.find_tree(oid)?;
                let names = inventory(&child, &child_tree, false)?;
                pending.push((child, child_tree, names));
            }
            0o100644 | 0o100755 => {
                file_count += 1;
                let executable = mode == 0o100755;
                let blob = repo.find_blob(oid)?;
                let bytes = BoundedRegularReader::read_direct_validated_pinned(
                    directory,
                    &name,
                    MAX_INPUT,
                    |metadata| {
                        let mode = metadata.permissions().mode();
                        let mode_ok = if executable {
                            mode & 0o100 != 0
                        } else {
                            mode & 0o111 == 0
                        };
                        if !mode_ok {
                            bail!(content_rejection(
                                "SSH imported candidate executable mode drifted"
                            ));
                        }
                        Ok(())
                    },
                )
                .map_err(|error| {
                    classify_entry_violation(
                        error,
                        directory,
                        &name,
                        BoundedTreeEntryKind::RegularFile,
                    )
                })?;
                if bytes.as_slice() != blob.content() {
                    bail!(content_rejection(format!(
                        "SSH imported candidate worktree drifted: {}",
                        directory.path().join(&name).display()
                    )));
                }
            }
            // Candidate trees only permit directories and regular files.
            _ => bail!(content_rejection(
                "SSH candidate tree contains symlink, gitlink or special mode"
            )),
        }
    }
    // libgit2 can omit added entries marked assume-unchanged from the diff.
    if index.len() != file_count {
        bail!(content_rejection("SSH imported candidate index drifted"));
    }
    Ok(())
}

/// libgit2's apply inflates before checking the declared length. Validate the
/// same compressed stream into a fixed-size buffer first, including delta
/// result lengths, so tiny patches cannot request unbounded allocations.
fn inflate_bounded(compressed: &[u8], expected: usize) -> Result<Vec<u8>> {
    if expected > MAX_INPUT as usize {
        bail!(content_rejection(
            "binary candidate inflated length exceeds limit"
        ));
    }
    let mut output = vec![0u8; expected.max(1)];
    let mut length = expected as _;
    // SAFETY: input/output are held slices and their exact lengths are supplied;
    // zlib never writes beyond destination capacity, including on Z_BUF_ERROR.
    let status = unsafe {
        libz_sys::uncompress(
            output.as_mut_ptr(),
            &mut length,
            compressed.as_ptr(),
            compressed.len().try_into()?,
        )
    };
    if matches!(status, libz_sys::Z_DATA_ERROR | libz_sys::Z_BUF_ERROR)
        || (status == libz_sys::Z_OK && usize::try_from(length)? != expected)
    {
        bail!(content_rejection(
            "binary candidate compressed stream exceeds or differs from declared bound"
        ));
    }
    if status != libz_sys::Z_OK {
        bail!("binary candidate decompression failed with zlib status {status}");
    }
    output.truncate(expected);
    Ok(output)
}

fn delta_size(bytes: &mut &[u8]) -> Result<usize> {
    let mut size = 0usize;
    for shift in (0..usize::BITS).step_by(7) {
        let (&byte, remaining) = bytes
            .split_first()
            .context(content_rejection("truncated binary delta size"))?;
        *bytes = remaining;
        let part = usize::from(byte & 0x7f);
        if part > (usize::MAX >> shift) {
            bail!(content_rejection("binary delta size overflow"));
        }
        size = size
            .checked_add(part << shift)
            .context(content_rejection("binary delta size overflow"))?;
        if size > MAX_INPUT as usize {
            bail!(content_rejection("binary delta result exceeds file bound"));
        }
        if byte & 0x80 == 0 {
            return Ok(size);
        }
    }
    bail!(content_rejection("binary delta size overflow"))
}

fn validate_binary_expansion(diff: &git2::Diff<'_>) -> Result<()> {
    let mut total = 0usize;
    let mut problem = None;
    let checked = diff.foreach(
        &mut |_, _| true,
        Some(&mut |_, binary| {
            let result = (|| -> Result<()> {
                if !binary.contains_data() {
                    bail!(content_rejection("binary candidate omits patch contents"));
                }
                for file in [binary.old_file(), binary.new_file()] {
                    if matches!(file.kind(), git2::DiffBinaryKind::None) {
                        continue;
                    }
                    let expanded = inflate_bounded(file.data(), file.inflated_len())?;
                    let result_size = if matches!(file.kind(), git2::DiffBinaryKind::Delta) {
                        let mut delta = expanded.as_slice();
                        delta_size(&mut delta)?; // source size
                        delta_size(&mut delta)? // result size
                    } else {
                        expanded.len()
                    };
                    total = total
                        .checked_add(expanded.len())
                        .and_then(|sum| sum.checked_add(result_size))
                        .context(content_rejection(
                            "binary candidate aggregate size overflow",
                        ))?;
                    if total > 4 * repository::MAX_REPOSITORY_BYTES {
                        bail!(content_rejection(
                            "binary candidate aggregate expansion exceeds bound"
                        ));
                    }
                }
                Ok(())
            })();
            match result {
                Ok(()) => true,
                Err(error) => {
                    problem = Some(error);
                    false
                }
            }
        }),
        None,
        None,
    );
    if let Some(error) = problem {
        return Err(error);
    }
    checked?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safe_state::quarantined_direct_child_cleanup_name;
    use std::{io::Write, os::unix::fs::DirBuilderExt};

    fn private_candidate_tempdir() -> Result<tempfile::TempDir> {
        Ok(tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?)
    }

    fn with_test_candidate_store<T>(
        key: &str,
        verify: impl FnOnce(&SafeRoot, &str) -> Result<T>,
    ) -> Result<T> {
        let temp = private_candidate_tempdir()?;
        let root = SafeRoot::open_or_create(temp.path().join("ssh-candidates"))?;
        let _lock = KernelStateLock::acquire_direct(&root, format!(".import-{key}.lock"))?;
        verify(&root, &candidate_staging_seed(key))
    }

    #[cfg(unix)]
    #[test]
    fn create_revalidation_scratch_root_in_skips_candidate_store_parents() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let base = temp.path();
        let private_dir = |path: std::path::PathBuf| -> Result<std::path::PathBuf> {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&path)?;
            Ok(path.canonicalize()?)
        };
        let excluded_root = private_dir(base.join("excluded-root"))?;
        let excluded_child = private_dir(excluded_root.join("scratch-parent"))?;
        let candidate_parent = private_dir(
            base.join(remote_execution::CANDIDATE_DIRECTORY)
                .join("parent"),
        )?;
        let fallback = private_dir(base.join("fallback"))?;

        let (scratch, scratch_root) = create_revalidation_scratch_root_in(
            &[
                excluded_child.clone(),
                candidate_parent.clone(),
                fallback.clone(),
            ],
            &excluded_root,
        )?;
        assert_eq!(scratch.path().parent(), Some(fallback.as_path()));
        assert!(scratch_root.path().starts_with(&fallback));
        assert!(fs::read_dir(&candidate_parent)?.next().is_none());
        assert!(fs::read_dir(&excluded_child)?.next().is_none());

        assert!(create_revalidation_scratch_root_in(
            &[excluded_root.clone(), candidate_parent.clone()],
            &excluded_root,
        )
        .is_err());
        assert!(fs::read_dir(&candidate_parent)?.next().is_none());
        assert!(fs::read_dir(&excluded_child)?.next().is_none());
        Ok(())
    }

    fn verify_materialized(repo: &Repository, tree: git2::Oid) -> Result<()> {
        let workdir = repo.workdir().context("candidate worktree missing")?;
        let worktree_root = SafeRoot::open_existing(workdir)?.require_owner_private()?;
        with_test_candidate_store(&"1".repeat(64), |root, prefix| {
            verify_materialized_in_root(root, prefix, repo, &worktree_root, tree)
        })?;
        worktree_root.verify()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sync_candidate_tree_handles_wide_directories() -> Result<()> {
        const CHILD: &str = "MARS_CANDIDATE_FD_LIMIT_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "supervise::remote_cli::candidate::tests::sync_candidate_tree_handles_wide_directories",
                ])
                .env(CHILD, "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "candidate traversal child failed\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }

        // Only the isolated child changes its soft limit.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes into a valid rlimit, which setrlimit then reads.
        unsafe {
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            limit.rlim_cur = limit.rlim_cur.min(1024);
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }

        let temp = private_candidate_tempdir()?;
        let git_dir = temp.path().join(".git");
        fs::create_dir(&git_dir)?;
        for index in 0..1200 {
            fs::create_dir(git_dir.join(format!("entry-{index}")))?;
        }
        let root = SafeRoot::open_existing(temp.path())?;
        sync_candidate_tree(&root)?;
        let git_root = root.open_direct_child_directory_pinned(".git")?;
        with_test_candidate_store(&"1".repeat(64), |root, prefix| {
            let snapshot = snapshot_candidate_git(root, prefix, &git_root)?;
            assert_eq!(fs::read_dir(snapshot.reserved.path())?.count(), 1200);
            snapshot.cleanup()
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sync_candidate_tree_handles_deep_tracked_paths() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let repo = Repository::init(temp.path())?;
        // The workspace directory counts toward the candidate's depth.
        let tracked_path = format!("workspace/{}tracked.txt", "a/".repeat(149));
        let file = temp.path().join(&tracked_path);
        fs::create_dir_all(file.parent().context("tracked file parent")?)?;
        fs::write(&file, b"tracked contents")?;
        let mut index = repo.index()?;
        index.add_path(Path::new(&tracked_path))?;
        index.write()?;
        repository::validate_tree(&repo, &repo.find_tree(index.write_tree()?)?)?;

        let root = SafeRoot::open_existing(temp.path())?.require_owner_private()?;
        sync_candidate_tree(&root)?;
        assert_eq!(fs::read(file)?, b"tracked contents");
        Ok(())
    }

    fn verify_existing_path(
        destination: &Path,
        receipt: &ImportReceipt,
        tree: git2::Oid,
    ) -> Result<()> {
        let existing = SafeRoot::open_existing(destination)?;
        with_test_candidate_store(&receipt.collection_key, |root, prefix| {
            verify_existing(root, prefix, existing, receipt, tree)
        })
    }

    fn base(repo: &Repository) -> Result<git2::Oid> {
        let mut workspace = repo.treebuilder(None)?;
        workspace.insert("a.txt", repo.blob(b"old\n")?, 0o100644)?;
        workspace.insert("binary.dat", repo.blob(b"before\0binary")?, 0o100644)?;
        let mut root = repo.treebuilder(None)?;
        root.insert("workspace", workspace.write()?, 0o040000)?;
        Ok(root.write()?)
    }

    const PATCH: &[u8] = b"diff --git a/workspace/a.txt b/workspace/a.txt\nindex 3367afd..3e75765 100644\n--- a/workspace/a.txt\n+++ b/workspace/a.txt\n@@ -1 +1 @@\n-old\n+new\n";

    #[test]
    fn recovery_requires_the_collection_key_in_the_supplied_root() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let canonical_parent = SafeRoot::open_or_create(temp.path().join("git/maco"))?;
        let legacy_parent = SafeRoot::open_or_create(temp.path().join("capture"))?;
        let name = remote_execution::CANDIDATE_DIRECTORY;
        let legacy = legacy_parent.open_or_create_direct_child_directory_pinned(name)?;
        let key = "1".repeat(64);
        legacy.reserve_direct_child_directory(&key)?;
        assert_eq!(
            existing_candidate_root(&legacy_parent, &key)?.identity(),
            legacy.identity()
        );
        assert!(existing_candidate_root(&canonical_parent, &key).is_err());
        assert!(!canonical_parent.direct_child(name)?.exists());

        let canonical = canonical_parent.open_or_create_direct_child_directory_pinned(name)?;
        assert!(existing_candidate_root(&canonical_parent, &key).is_err());
        std::os::unix::fs::symlink("missing", canonical.direct_child(&key)?)?;
        assert_eq!(
            existing_candidate_root(&canonical_parent, &key)?.identity(),
            canonical.identity(),
            "a dangling entry is present and must go through strict validation"
        );
        Ok(())
    }

    #[test]
    fn retry_sweeps_an_orphaned_verification_snapshot() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let root =
            SafeRoot::open_or_create(temp.path().join(remote_execution::CANDIDATE_DIRECTORY))?;
        let key = "1".repeat(64);
        let prefix = candidate_staging_seed(&key);
        let lock_name = format!(".import-{key}.lock");
        let (receipt, tree) = persisted_candidate(&root.direct_child(&key)?)?;
        let orphan = {
            let _lock = KernelStateLock::acquire_direct(&root, &lock_name)?;
            let existing = root.open_direct_child_directory(&key)?;
            let git_root = existing.open_direct_child_directory_pinned(".git")?;
            let snapshot = snapshot_candidate_git(&root, &prefix, &git_root)?;
            // Simulate interruption before explicit cleanup.
            let path = snapshot.reserved.path().to_path_buf();
            assert_eq!(path.parent(), Some(root.path()));
            assert!(path.join("index").is_file());
            path
        };

        let _lock = KernelStateLock::acquire_direct(&root, &lock_name)?;
        let retry = reserve_candidate_staging(&root, &_lock, &prefix)?;
        assert!(!root.direct_child_exists(orphan.file_name().context("snapshot name")?)?);
        verify_existing(
            &root,
            &prefix,
            root.open_direct_child_directory(&key)?,
            &receipt,
            tree,
        )?;
        retry.cleanup()?;
        let mut entries = root.direct_child_names_bounded_pinned(3)?;
        entries.sort();
        assert_eq!(entries, [lock_name.into(), std::ffi::OsString::from(key)]);
        Ok(())
    }

    #[test]
    fn recovery_rejects_public_canonical_and_legacy_candidate_directories() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let canonical = SafeRoot::open_or_create(temp.path().join("git/maco"))?;
        let legacy = SafeRoot::open_or_create(temp.path().join("capture"))?;
        let key = "1".repeat(64);
        for parent in [&legacy, &canonical] {
            let root = parent.open_or_create_direct_child_directory_pinned(
                remote_execution::CANDIDATE_DIRECTORY,
            )?;
            let path = root.path();
            root.reserve_direct_child_directory(&key)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
            let error = existing_candidate_root(parent, &key).unwrap_err();
            assert!(error.to_string().contains("expected 0700, observed 0755"));
            assert!(error.to_string().contains(&path.display().to_string()));
            assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o755);
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    #[test]
    fn staged_candidate_cleanup_handles_supported_directory_depth() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent = SafeRoot::open_or_create(temp.path().join("maco"))?
            .open_or_create_direct_child_directory_pinned(remote_execution::CANDIDATE_DIRECTORY)?;
        let seed = candidate_staging_seed(&"1".repeat(64));
        for depth in [150, MAX_CANDIDATE_DIR_DEPTH] {
            let staging = StagedCandidate {
                parent: &parent,
                reserved: parent.reserve_random_direct_child_directory(&seed)?,
                published: false,
            };
            let leaf = staging.reserved.path().join("a/".repeat(depth));
            fs::create_dir_all(&leaf)?;
            fs::write(leaf.join("payload"), b"staged content")?;
            staging.cleanup()?;
            assert!(
                parent.is_empty()?,
                "staging or quarantine remains at depth {depth}"
            );
        }
        Ok(())
    }

    #[test]
    fn candidate_staging_sweeps_only_the_locked_key_at_supported_depth() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let root = SafeRoot::open_or_create(temp.path().join("ssh-candidates"))?;
        let key = "1".repeat(64);
        let other_key = "2".repeat(64);
        let seed = candidate_staging_seed(&key);
        let other_seed = candidate_staging_seed(&other_key);
        let lock = KernelStateLock::acquire_direct(&root, format!(".import-{key}.lock"))?;
        let other_lock =
            KernelStateLock::acquire_direct(&root, format!(".import-{other_key}.lock"))?;
        let stale = root.reserve_random_direct_child_directory(&seed)?;
        let other_stage = root.reserve_random_direct_child_directory(&other_seed)?;
        let mut quarantines = Vec::new();
        for staging_seed in [&seed, &other_seed] {
            let abandoned = root.reserve_random_direct_child_directory(staging_seed)?;
            let source = abandoned.path().file_name().context("staging name")?;
            let quarantine = quarantined_direct_child_cleanup_name(source, abandoned.identity())?;
            let bound = abandoned.bind_owner_private_pinned(&root)?;
            let leaf = bound.path().join("a/".repeat(MAX_CANDIDATE_DIR_DEPTH));
            fs::create_dir_all(&leaf)?;
            fs::write(leaf.join("payload"), b"partial")?;
            root.rename_direct_child_directory_noreplace(&bound, source, &quarantine)?;
            if staging_seed == &seed {
                let replacement = root.reserve_direct_child_directory(source)?;
                fs::write(replacement.path().join("payload"), b"live")?;
            }
            quarantines.push((source.to_owned(), quarantine));
        }
        let file_blocked = root.reserve_random_direct_child_directory(&seed)?;
        let file_source = file_blocked.path().file_name().context("staging name")?;
        let file_quarantine =
            quarantined_direct_child_cleanup_name(file_source, file_blocked.identity())?;
        fs::write(file_blocked.path().join("payload"), b"partial")?;
        let bound = file_blocked.bind_owner_private_pinned(&root)?;
        root.rename_direct_child_directory_noreplace(&bound, file_source, &file_quarantine)?;
        fs::write(file_blocked.path(), b"rollback blocker")?;

        let noncanonical = root.reserve_direct_child_directory(format!(".{seed}.01-2.tmp"))?;
        let malformed = root.reserve_direct_child_directory(".mars-delete-v2-malformed")?;
        let legacy_stage = root.reserve_random_direct_child_directory("import")?;
        let published = root.reserve_direct_child_directory(&key)?;
        fs::write(published.path().join("candidate.json"), b"published")?;

        let fresh = reserve_candidate_staging(&root, &lock, &seed)?;
        assert!(fresh
            .reserved
            .path()
            .file_name()
            .context("fresh staging name")?
            .as_encoded_bytes()
            .starts_with(format!(".import-stage-{key}-").as_bytes()));
        assert!(!stale.path().exists());
        assert!(!root.direct_child_exists(&quarantines[0].0)?);
        assert!(!root.direct_child_exists(&quarantines[0].1)?);
        assert!(root.direct_child_exists(&quarantines[1].1)?);
        assert!(!root.direct_child_exists(&file_quarantine)?);
        assert_eq!(
            root.direct_child_kind_pinned(file_source)?,
            Some(BoundedTreeEntryKind::RegularFile)
        );
        assert_eq!(fs::read(file_blocked.path())?, b"rollback blocker");
        noncanonical.verify(&root)?;
        malformed.verify(&root)?;
        other_stage.verify(&root)?;
        other_lock.verify_direct_binding(&root)?;
        legacy_stage.verify(&root)?;
        assert_eq!(
            fs::read(published.path().join("candidate.json"))?,
            b"published"
        );
        fresh.cleanup()
    }

    #[test]
    fn binary_inflation_and_delta_lengths_are_bounded_before_apply() -> Result<()> {
        // A zlib stream containing exactly "hello".
        let compressed = [
            0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x06, 0x2c, 0x02, 0x15,
        ];
        assert_eq!(inflate_bounded(&compressed, 5)?, b"hello");
        assert!(
            inflate_bounded(&compressed, 1).is_err(),
            "actual inflation exceeds declared bound"
        );
        assert!(
            inflate_bounded(&compressed, 6).is_err(),
            "declared size must be exact"
        );
        assert!(inflate_bounded(&compressed, usize::MAX).is_err());
        assert_eq!(delta_size(&mut [0x7f].as_slice())?, 127);
        assert!(delta_size(&mut [0x80, 0x80, 0x80, 0x01].as_slice()).is_err());
        assert!(delta_size(&mut [0xff; 16].as_slice()).is_err());
        assert!(delta_size(&mut [].as_slice()).is_err());
        Ok(())
    }

    #[test]
    fn atomic_candidate_publication_preserves_collisions_and_complete_receipt() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let common_dir = temp.path().join(".git");
        fs::create_dir(&common_dir)?;
        let root = SafeRoot::open_or_create(common_dir.join("maco/ssh-candidates"))?;
        let mut stage = StagedCandidate {
            parent: &root,
            reserved: root.reserve_direct_child_directory("staging")?,
            published: false,
        };
        let repo = Repository::init(stage.reserved.path())?;
        drop(repo);
        let abandoned = StagedCandidate {
            parent: &root,
            reserved: root.reserve_direct_child_directory("abandoned")?,
            published: false,
        };
        fs::write(abandoned.reserved.path().join("partial"), b"partial")?;
        root.reserve_direct_child_directory("occupied")?;
        fs::write(root.path().join("occupied/keep"), b"unrelated")?;
        let staged_root = stage.reserved.bind_owner_private_pinned(&root)?;
        AtomicStateWriter::write_direct_pinned(
            &staged_root,
            "candidate.json",
            b"complete receipt",
        )?;
        let staging_name = OsStr::new("staging");
        assert!(publish_candidate(&root, &staged_root, staging_name, "occupied").is_err());
        assert_eq!(fs::read(root.path().join("occupied/keep"))?, b"unrelated");
        publish_candidate(&root, &staged_root, staging_name, "fresh")?;
        stage.published = true;
        assert!(!root.direct_child_exists("staging")?);
        abandoned.cleanup()?;
        assert!(!root.direct_child_exists("abandoned")?);
        assert_eq!(
            root.open_direct_child_directory_pinned("fresh")?.identity(),
            staged_root.identity()
        );
        assert_eq!(
            fs::metadata(root.path().join("fresh"))?
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::read(root.path().join("fresh/candidate.json"))?,
            b"complete receipt"
        );
        Ok(())
    }

    #[test]
    fn candidate_publication_refuses_replaced_common_directory() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let common = SafeRoot::open_or_create(temp.path().join(".git"))?;
        let parent = common.open_or_create_direct_child_directory_pinned("maco")?;
        let root = parent
            .open_or_create_direct_child_directory_pinned(remote_execution::CANDIDATE_DIRECTORY)?;
        let key = "1".repeat(64);
        let staging = root.reserve_direct_child_directory("staging")?;
        let staged_root = staging.bind_owner_private_pinned(&root)?;
        AtomicStateWriter::write_direct_pinned(&staged_root, "candidate.json", b"receipt")?;

        let moved = temp.path().join("moved");
        fs::rename(common.path(), &moved)?;
        let replacement = SafeRoot::open_or_create(common.path())?
            .open_or_create_direct_child_directory_pinned("maco")?
            .open_or_create_direct_child_directory_pinned(remote_execution::CANDIDATE_DIRECTORY)?;
        replacement.reserve_direct_child_directory(&key)?;
        assert!(existing_candidate_root(&parent, &key).is_err());

        let error =
            publish_candidate(&root, &staged_root, OsStr::new("staging"), &key).unwrap_err();
        assert!(format!("{error:#}").contains("safe root path was replaced"));
        assert!(!root.direct_child_exists_pinned(&key)?);
        assert!(replacement.open_direct_child_directory(&key)?.is_empty()?);
        assert_eq!(
            fs::read(moved.join("maco/ssh-candidates/staging/candidate.json"))?,
            b"receipt"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn candidate_publication_rolls_back_when_the_parent_sync_fails() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let root = SafeRoot::open_existing(temp.path())?.require_owner_private()?;
        let staging = root.reserve_direct_child_directory("staging")?;
        let staged_root = staging.bind_owner_private_pinned(&root)?;
        AtomicStateWriter::write_direct_pinned(&staged_root, "candidate.json", b"receipt")?;

        crate::safe_state::fail_next_directory_sync(root.path());
        let staging_name = OsStr::new("staging");
        let error = publish_candidate(&root, &staged_root, staging_name, "candidate").unwrap_err();
        assert_eq!(error.to_string(), "injected directory sync failure");
        assert!(!root.direct_child_exists("candidate")?);
        assert_eq!(
            root.open_direct_child_directory("staging")?.identity(),
            staged_root.identity()
        );

        publish_candidate(&root, &staged_root, staging_name, "candidate")?;
        assert!(!root.direct_child_exists("staging")?);
        assert_eq!(
            root.open_direct_child_directory("candidate")?.identity(),
            staged_root.identity()
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn candidate_durability_rejects_git_symlinks_without_chmod() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let parent = SafeRoot::open_existing(temp.path())?;
        parent.reserve_direct_child_directory("candidate")?;
        let root = parent.open_direct_child_directory("candidate")?;
        root.reserve_direct_child_directory(".git")?;
        let external_dir = temp.path().join("external");
        fs::create_dir(&external_dir)?;
        fs::set_permissions(&external_dir, fs::Permissions::from_mode(0o750))?;
        let external_file = external_dir.join("file");
        fs::write(&external_file, b"external contents")?;
        fs::set_permissions(&external_file, fs::Permissions::from_mode(0o640))?;

        let link = root.path().join(".git/link");
        for target in [&external_dir, &external_file] {
            std::os::unix::fs::symlink(target, &link)?;
            let error = sync_candidate_tree(&root).unwrap_err();
            assert!(
                error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.raw_os_error() == Some(libc::ELOOP)),
                "{error:#}"
            );
            assert_eq!(fs::metadata(&external_file)?.mode() & 0o777, 0o640);
            assert_eq!(fs::metadata(&external_dir)?.mode() & 0o777, 0o750);
            fs::remove_file(&link)?;
        }
        Ok(())
    }

    fn persisted_candidate(destination: &Path) -> Result<(ImportReceipt, git2::Oid)> {
        fs::create_dir(destination)?;
        fs::set_permissions(destination, fs::Permissions::from_mode(0o700))?;
        let repo = Repository::init(destination)?;
        let tree = repo.find_tree(base(&repo)?)?;
        let receipt = materialize_candidate_fixture(&repo, &tree, "4".repeat(40))?;
        verify_existing_path(destination, &receipt, tree.id())?;
        Ok((receipt, tree.id()))
    }

    fn materialize_candidate_fixture(
        repo: &Repository,
        tree: &git2::Tree<'_>,
        base_commit: String,
    ) -> Result<ImportReceipt> {
        let destination = repo.workdir().context("test candidate worktree missing")?;
        repository::materialize(repo, tree, destination)?;
        let mut index = repo.index()?;
        index.read_tree(tree)?;
        index.write()?;
        let receipt = ImportReceipt {
            version: 1,
            peer_id: "offline-peer".into(),
            collection_key: "1".repeat(64),
            manifest_digest: "2".repeat(64),
            patch_digest: "3".repeat(64),
            base_commit,
            candidate_tree: tree.id().to_string(),
        };
        AtomicStateWriter::write_json(destination.join("candidate.json"), &receipt)?;
        Ok(receipt)
    }

    #[test]
    fn persisted_candidate_verification_refuses_missing_tampered_or_changed_source() -> Result<()> {
        for damage in [
            "missing",
            "index",
            "worktree",
            "receipt",
            "receipt mode",
            "source",
        ] {
            let temp = tempfile::tempdir()?;
            let destination = temp.path().join("candidate");
            let (mut expected, tree) = persisted_candidate(&destination)?;
            match damage {
                "missing" => fs::remove_dir_all(&destination)?,
                "index" => fs::remove_file(destination.join(".git/index"))?,
                "worktree" => fs::write(destination.join("workspace/a.txt"), b"tampered\n")?,
                "receipt" => fs::write(destination.join("candidate.json"), b"{}")?,
                "receipt mode" => fs::set_permissions(
                    destination.join("candidate.json"),
                    fs::Permissions::from_mode(0o644),
                )?,
                "source" => expected.base_commit = "5".repeat(40),
                _ => unreachable!(),
            }
            assert!(
                verify_existing_path(&destination, &expected, tree).is_err(),
                "{damage}"
            );
            match damage {
                "missing" => assert!(!destination.exists(), "verification must not republish"),
                "worktree" => assert_eq!(
                    fs::read(destination.join("workspace/a.txt"))?,
                    b"tampered\n"
                ),
                "receipt" => assert_eq!(fs::read(destination.join("candidate.json"))?, b"{}"),
                _ => {}
            }
        }
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_refuses_external_commondir() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let external = Repository::init(temp.path().join("external"))?;
        let git_dir = destination.join(".git");
        let objects = git_dir.join("objects");
        let external_objects = external.path().join("objects");
        let empty_objects = temp.path().join("empty-objects");
        fs::rename(&external_objects, &empty_objects)?;
        fs::rename(&objects, &external_objects)?;
        fs::rename(&empty_objects, &objects)?;
        fs::write(
            git_dir.join("commondir"),
            format!("{}\n", external.path().display()),
        )?;

        let repo = Repository::open(&destination)?;
        assert_eq!(
            repo.commondir().canonicalize()?,
            external.path().canonicalize()?
        );
        assert!(verify_materialized(&repo, tree).is_err());
        assert!(verify_existing_path(&destination, &receipt, tree).is_err());
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_refuses_gitdir_backlink() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let external = temp.path().join("external");
        fs::create_dir(&external)?;
        let git_dir = destination.join(".git");
        fs::write(git_dir.join("gitdir"), format!("{}\n", external.display()))?;

        let error = verify_existing_path(&destination, &receipt, tree).unwrap_err();
        let message = error.to_string();
        assert!(
            message.starts_with("managed direct child must not already exist: ")
                && message.ends_with("/.git/gitdir"),
            "{error:#}"
        );
        let git_root = SafeRoot::open_existing(&git_dir)?;
        let error = with_test_candidate_store(&receipt.collection_key, |root, prefix| {
            let Err(error) = snapshot_candidate_git(root, prefix, &git_root) else {
                panic!("Git snapshot must refuse a gitdir backlink");
            };
            Ok(error)
        })?;
        assert_eq!(
            error.to_string(),
            "SSH candidate Git metadata refers to external objects or state"
        );
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_refuses_external_alternates() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let objects = destination.join(".git/objects");
        let external_objects = temp.path().join("external-objects");
        fs::rename(&objects, &external_objects)?;
        fs::create_dir_all(objects.join("info"))?;
        fs::write(
            objects.join("info/alternates"),
            format!("{}\n", external_objects.display()),
        )?;

        let repo = Repository::open(&destination)?;
        assert!(verify_materialized(&repo, tree).is_err());
        assert!(verify_existing_path(&destination, &receipt, tree).is_err());
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_refuses_git_config_includes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let config_path = destination.join(".git/config");
        let mut config = fs::OpenOptions::new().append(true).open(config_path)?;
        writeln!(config, "[InClUdE]\n\tpath = config-extra")?;

        let error = verify_existing_path(&destination, &receipt, tree).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SSH candidate Git config includes are unsupported"
        );
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_refuses_worktree_config_file() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        fs::write(destination.join(".git/config.worktree"), b"")?;

        let error = verify_existing_path(&destination, &receipt, tree).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SSH candidate Git paths differ from the candidate directory"
        );
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_rejects_oversized_commit_graph() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let info = destination.join(".git/objects/info");
        fs::create_dir_all(&info)?;
        fs::File::create(info.join("commit-graph"))?.set_len(MAX_INPUT + 1)?;

        let error = verify_existing_path(&destination, &receipt, tree).unwrap_err();
        let message = error.to_string();
        assert!(
            message.starts_with(&format!(
                "file exceeds bounded read limit of {MAX_INPUT} bytes"
            )) && message.ends_with("/.git/objects/info/commit-graph"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_rejects_oversized_file_named_pack() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let root = SafeRoot::open_existing(temp.path())?;
        let candidate = root.open_direct_child_directory("candidate")?;
        let pack = candidate.path().join(".git/objects/pack");
        fs::remove_dir(&pack)?;
        fs::File::create(&pack)?.set_len(MAX_INPUT + 1)?;

        let error = with_test_candidate_store(&receipt.collection_key, |root, prefix| {
            verify_existing(root, prefix, candidate, &receipt, tree)
        })
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "file exceeds bounded read limit of {MAX_INPUT} bytes (observed {}): {}",
                MAX_INPUT + 1,
                pack.display()
            )
        );
        Ok(())
    }

    #[test]
    fn candidate_verification_accepts_large_index_at_publication_and_recovery() -> Result<()> {
        let destination = private_candidate_tempdir()?;
        let repo = Repository::init(destination.path())?;
        let blob = repo.blob(b"contents")?;
        let mut files = repo.treebuilder(None)?;
        let file_prefix = "f".repeat(245);
        for number in 0..1900 {
            files.insert(format!("{file_prefix}{number:04}"), blob, 0o100644)?;
        }
        let mut workspace = repo.treebuilder(None)?;
        workspace.insert("d".repeat(250), files.write()?, 0o040000)?;
        let mut root = repo.treebuilder(None)?;
        root.insert("workspace", workspace.write()?, 0o040000)?;
        let tree = repo.find_tree(root.write()?)?;
        let receipt = materialize_candidate_fixture(&repo, &tree, "4".repeat(40))?;
        let index_size = fs::metadata(repo.path().join("index"))?.len();
        assert!(
            index_size > MAX_INPUT && index_size <= MAX_CANDIDATE_INDEX_BYTES,
            "fixture index is {index_size} bytes"
        );

        verify_materialized(&repo, tree.id())?;
        verify_existing_path(destination.path(), &receipt, tree.id())
    }

    // Deterministic xorshift bytes remain large after compression.
    fn fill_incompressible_bytes(bytes: &mut [u8], state: &mut u64) {
        for chunk in bytes.chunks_exact_mut(8) {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
    }

    #[test]
    fn persisted_candidate_verification_accepts_loose_blob_at_input_limit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        fs::DirBuilder::new().mode(0o700).create(&destination)?;
        let repo = Repository::init(&destination)?;
        let mut bytes = vec![0; MAX_INPUT as usize];
        let mut state = 0x1234_5678_9abc_def0u64;
        fill_incompressible_bytes(&mut bytes, &mut state);
        let blob = repo.blob(&bytes)?;
        let oid = blob.to_string();
        let loose_object = repo.path().join("objects").join(&oid[..2]).join(&oid[2..]);
        let loose_size = fs::metadata(loose_object)?.len();
        assert!(
            loose_size > MAX_INPUT,
            "fixture loose object is {loose_size} bytes"
        );

        let mut workspace = repo.treebuilder(None)?;
        workspace.insert("large.bin", blob, 0o100644)?;
        let mut root = repo.treebuilder(None)?;
        root.insert("workspace", workspace.write()?, 0o040000)?;
        let tree = repo.find_tree(root.write()?)?;
        let receipt = materialize_candidate_fixture(&repo, &tree, "4".repeat(40))?;
        verify_existing_path(&destination, &receipt, tree.id())
    }

    #[test]
    fn persisted_candidate_verification_accepts_pack_larger_than_metadata_limit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = Repository::init(temp.path().join("source"))?;
        let mut workspace = source.treebuilder(None)?;
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut bytes = vec![0; 640 * 1024];
        for name in ["first.bin", "second.bin"] {
            fill_incompressible_bytes(&mut bytes, &mut state);
            workspace.insert(name, source.blob(&bytes)?, 0o100644)?;
        }
        let mut root = source.treebuilder(None)?;
        root.insert("workspace", workspace.write()?, 0o040000)?;
        let tree = source.find_tree(root.write()?)?;
        let signature = git2::Signature::new(
            "Candidate fixture",
            "fixture@example.invalid",
            &git2::Time::new(0, 0),
        )?;
        let base = source.commit(
            None,
            &signature,
            &signature,
            "Large pack fixture",
            &tree,
            &[],
        )?;
        let bundle = repository::bundle(&source, base)?;

        let destination = temp.path().join("candidate");
        fs::DirBuilder::new().mode(0o700).create(&destination)?;
        let candidate = Repository::init(&destination)?;
        let fetched = repository::fetch_bundle(&candidate, &bundle)?;
        let pack = fs::read_dir(candidate.path().join("objects/pack"))?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .find(|entry| entry.path().extension().is_some_and(|ext| ext == "pack"))
            .context("bundle import did not create a pack")?;
        let pack_size = pack.metadata()?.len();
        assert!(
            pack_size > MAX_INPUT,
            "fixture pack size is {pack_size} bytes"
        );

        let tree = candidate.find_commit(fetched)?.tree()?;
        let receipt = materialize_candidate_fixture(&candidate, &tree, fetched.to_string())?;
        verify_existing_path(&destination, &receipt, tree.id())
    }

    #[test]
    fn persisted_candidate_verification_refuses_symlinked_pack_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let objects = destination.join(".git/objects");
        let pack = objects.join("pack");
        {
            let repo = Repository::open(&destination)?;
            let mut pack_builder = repo.packbuilder()?;
            pack_builder.insert_tree(tree)?;
            pack_builder.write(&pack, 0o600)?;
        }
        let loose = temp.path().join("loose");
        fs::rename(&objects, &loose)?;
        fs::create_dir(&objects)?;
        fs::rename(loose.join("pack"), &pack)?;
        verify_existing_path(&destination, &receipt, tree)?;

        let external_pack = temp.path().join("external-pack");
        fs::rename(&pack, &external_pack)?;
        std::os::unix::fs::symlink(&external_pack, &pack)?;
        let error = verify_existing_path(&destination, &receipt, tree).unwrap_err();
        assert!(error.to_string().contains("objects/pack"), "{error:#}");
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_refuses_symlinked_loose_object_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let oid = tree.to_string();
        let loose_directory = destination.join(".git/objects").join(&oid[..2]);
        let external_loose = temp.path().join("external-loose");
        fs::rename(&loose_directory, &external_loose)?;
        std::os::unix::fs::symlink(&external_loose, &loose_directory)?;

        let error = verify_existing_path(&destination, &receipt, tree).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("objects/{}", &oid[..2])),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn persisted_candidate_verification_refuses_hardlinked_loose_object() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination = temp.path().join("candidate");
        let (receipt, tree) = persisted_candidate(&destination)?;
        let oid = tree.to_string();
        let loose_object = destination
            .join(".git/objects")
            .join(&oid[..2])
            .join(&oid[2..]);
        fs::hard_link(&loose_object, temp.path().join("linked-object"))?;
        assert_eq!(fs::metadata(&loose_object)?.nlink(), 2);

        let error = verify_existing_path(&destination, &receipt, tree).unwrap_err();
        assert!(
            format!("{error:#}").contains("exactly one hard link (observed 2)"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn candidate_patch_is_rebuilt_in_isolation_and_materialized() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let repo = Repository::init(temp.path())?;
        let base = repo.find_tree(base(&repo)?)?;
        let tree = apply_candidate(&repo, &base, PATCH, &[LogicalPath::new("workspace/a.txt")?])?;
        assert_ne!(tree, base.id());
        repository::materialize(&repo, &repo.find_tree(tree)?, temp.path())?;
        let mut index = repo.index()?;
        index.read_tree(&repo.find_tree(tree)?)?;
        index.write()?;
        verify_materialized(&repo, tree)?;
        assert_eq!(fs::read(temp.path().join("workspace/a.txt"))?, b"new\n");
        fs::write(temp.path().join("workspace/a.txt"), b"drift\n")?;
        assert!(verify_materialized(&repo, tree).is_err());
        Ok(())
    }

    #[test]
    fn materialized_candidate_rejects_index_drift_with_valid_worktree() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let repo = Repository::init(temp.path())?;
        let tree = repo.find_tree(base(&repo)?)?;
        repository::materialize(&repo, &tree, temp.path())?;
        let mut index = repo.index()?;
        index.read_tree(&tree)?;
        index.write()?;
        verify_materialized(&repo, tree.id())?;

        let index_path = repo.path().join("index");
        let mut index = git2::Index::open(&index_path)?;
        let path = Path::new("workspace/a.txt");
        for drift in ["content", "deletion", "extra", "assume-unchanged extra"] {
            index.read_tree(&tree)?;
            let mut entry = index
                .get_path(path, 0)
                .context("test index entry missing")?;
            match drift {
                "content" => {
                    entry.id = repo.blob(b"staged drift\n")?;
                    index.add(&entry)?;
                }
                "deletion" => index.remove_path(path)?,
                "extra" | "assume-unchanged extra" => {
                    entry.path = b"candidate.json".to_vec();
                    if drift == "assume-unchanged extra" {
                        entry.flags |= git2::IndexEntryFlag::VALID.bits();
                    }
                    index.add(&entry)?;
                }
                _ => unreachable!(),
            }
            index.write()?;
            let error = verify_materialized(&repo, tree.id()).unwrap_err();
            assert_eq!(
                error.to_string(),
                "SSH imported candidate index drifted",
                "{drift}"
            );
        }

        fs::remove_file(index_path)?;
        let error = verify_materialized(&repo, tree.id()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SSH imported candidate index is missing or inaccessible"
        );
        Ok(())
    }

    #[test]
    fn materialized_candidate_rejects_git_symlink_and_separate_git_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let workdir = temp.path().join("candidate");
        let (_, tree) = persisted_candidate(&workdir)?;
        let repo = Repository::open(&workdir)?;
        verify_materialized(&repo, tree)?;

        let git_dir = workdir.join(".git");
        let separate_git_dir = temp.path().join("separate.git");
        fs::rename(&git_dir, &separate_git_dir)?;
        std::os::unix::fs::symlink(&separate_git_dir, &git_dir)?;
        // The original handle still names the direct child.
        assert!(verify_materialized(&repo, tree).is_err());

        let separate_repo = Repository::open_bare(&separate_git_dir)?;
        separate_repo.set_workdir(&workdir, false)?;
        let error = verify_materialized(&separate_repo, tree).unwrap_err();
        assert_eq!(
            error.to_string(),
            "SSH candidate Git paths differ from the candidate directory"
        );
        Ok(())
    }

    #[test]
    fn materialized_candidate_rejects_symlinked_index() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let repo = Repository::init(temp.path())?;
        let tree = repo.find_tree(base(&repo)?)?;
        repository::materialize(&repo, &tree, temp.path())?;
        let mut index = repo.index()?;
        index.read_tree(&tree)?;
        index.write()?;
        verify_materialized(&repo, tree.id())?;

        let index_path = repo.path().join("index");
        fs::rename(&index_path, repo.path().join("index-original"))?;
        std::os::unix::fs::symlink("index-original", &index_path)?;

        let error = verify_materialized(&repo, tree.id()).unwrap_err();
        assert!(
            error.is::<CandidateContentRejection>() && error.to_string().contains(".git/index"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn materialized_candidate_rejects_hardlinked_index() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let repo = Repository::init(temp.path())?;
        let tree = repo.find_tree(base(&repo)?)?;
        repository::materialize(&repo, &tree, temp.path())?;
        let mut index = repo.index()?;
        index.read_tree(&tree)?;
        index.write()?;
        verify_materialized(&repo, tree.id())?;

        let index_path = repo.path().join("index");
        fs::hard_link(&index_path, repo.path().join("index-copy"))?;
        assert_eq!(fs::metadata(&index_path)?.nlink(), 2);

        let error = verify_materialized(&repo, tree.id()).unwrap_err();
        assert!(
            error.is::<CandidateContentRejection>()
                && format!("{error:#}").contains("exactly one hard link (observed 2)"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn materialized_candidate_rejects_ignored_files_and_directories() -> Result<()> {
        let temp = private_candidate_tempdir()?;
        let repo = Repository::init(temp.path())?;
        let mut workspace = repo.treebuilder(None)?;
        workspace.insert(
            ".gitignore",
            repo.blob(b"ignored.txt\nignored-dir/\n")?,
            0o100644,
        )?;
        let mut root = repo.treebuilder(None)?;
        root.insert("workspace", workspace.write()?, 0o040000)?;
        let tree = repo.find_tree(root.write()?)?;
        repository::materialize(&repo, &tree, temp.path())?;
        let mut index = repo.index()?;
        index.read_tree(&tree)?;
        index.write()?;
        verify_materialized(&repo, tree.id())?;

        for relative in ["workspace/ignored.txt", "workspace/ignored-dir/extra.txt"] {
            let path = temp.path().join(relative);
            fs::create_dir_all(path.parent().context("test file has no parent")?)?;
            fs::write(&path, b"unexpected bytes\n")?;
            assert!(repo.status_should_ignore(Path::new(relative))?);
            let error = verify_materialized(&repo, tree.id()).unwrap_err();
            assert_eq!(error.to_string(), "SSH imported candidate worktree drifted");
            fs::remove_file(path)?;
        }
        Ok(())
    }

    #[test]
    fn candidate_rejects_lying_paths_traversal_metadata_and_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = Repository::init(temp.path())?;
        let base = repo.find_tree(base(&repo)?)?;
        for paths in [
            vec![],
            vec![LogicalPath::new("workspace/other")?],
            vec![LogicalPath::new("workspace/a.txt")?; 2],
        ] {
            let error = apply_candidate(&repo, &base, PATCH, &paths).unwrap_err();
            assert!(error.is::<CandidateContentRejection>(), "{error:#}");
        }
        for path in [
            "workspace/../outside",
            "workspace/.git/config",
            "workspace/.agents/rule",
            "input/prompt",
            "workspace/AUX.txt",
            "workspace/auth.json",
        ] {
            let patch = String::from_utf8(PATCH.to_vec())?.replace("workspace/a.txt", path);
            assert!(
                apply_candidate(&repo, &base, patch.as_bytes(), &[]).is_err(),
                "{path}"
            );
        }
        let symlink = b"diff --git a/workspace/link b/workspace/link\nnew file mode 120000\n--- /dev/null\n+++ b/workspace/link\n@@ -0,0 +1 @@\n+../../outside\n";
        assert!(apply_candidate(
            &repo,
            &base,
            symlink,
            &[LogicalPath::new("workspace/link")?]
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn binary_patch_round_trip_and_deletion_are_complete() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = Repository::init(temp.path())?;
        let base = repo.find_tree(base(&repo)?)?;
        let workspace = base
            .get_name("workspace")
            .context("workspace")?
            .to_object(&repo)?
            .peel_to_tree()?;
        let mut changed = repo.treebuilder(Some(&workspace))?;
        changed.remove("a.txt")?;
        changed.insert("binary.dat", repo.blob(b"after\0binary")?, 0o100644)?;
        let mut root = repo.treebuilder(None)?;
        root.insert("workspace", changed.write()?, 0o040000)?;
        let target = repo.find_tree(root.write()?)?;
        let mut options = git2::DiffOptions::new();
        options.show_binary(true);
        let diff = repo.diff_tree_to_tree(Some(&base), Some(&target), Some(&mut options))?;
        let mut patch = Vec::new();
        diff.print(git2::DiffFormat::Patch, |_, _, line| {
            if matches!(line.origin(), '+' | '-' | ' ') {
                patch.push(line.origin() as u8);
            }
            patch.extend_from_slice(line.content());
            true
        })?;
        assert_eq!(
            apply_candidate(
                &repo,
                &base,
                &patch,
                &[
                    LogicalPath::new("workspace/a.txt")?,
                    LogicalPath::new("workspace/binary.dat")?,
                ]
            )?,
            target.id()
        );
        Ok(())
    }
}
