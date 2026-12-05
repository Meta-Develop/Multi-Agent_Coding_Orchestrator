//! Candidate import is an isolated review artifact, never an accepted worktree.
use super::*;
use crate::{
    external_agent::executor::lifecycle::repository,
    safe_state::{AtomicStateWriter, KernelStateLock, SafeRoot},
};
use std::os::unix::fs::PermissionsExt;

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

pub(super) fn import(
    command: &ExternalAgentCommand,
    result: &CollectedResult,
    bundle: &[u8],
) -> Result<PathBuf> {
    import_or_validate(command, result, bundle, false)
}

/// Recovery must inspect an existing publication, never recreate a missing one.
pub(super) fn validate_existing(
    command: &ExternalAgentCommand,
    result: &CollectedResult,
    bundle: &[u8],
) -> Result<PathBuf> {
    import_or_validate(command, result, bundle, true)
}

pub(super) fn revalidate_from_inputs(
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
        .find(|entry| entry.path().as_str() == repository::BUNDLE_PATH)
        .and_then(ManifestEntry::input_bytes)
        .context("SSH candidate repository bundle is missing from frozen inputs")?;
    validate_existing(command, result, bundle).map(|_| ())
}

fn import_or_validate(
    command: &ExternalAgentCommand,
    result: &CollectedResult,
    bundle: &[u8],
    require_existing: bool,
) -> Result<PathBuf> {
    // Rebuild from the immutable coordinator-held stage, never mutable source or
    // a base/tree reported remotely.
    let parent = command
        .json_log
        .parent()
        .context("SSH candidate artifact parent missing")?;
    let root = if require_existing {
        SafeRoot::open_existing(parent.join("ssh-candidates"))?
    } else {
        SafeRoot::open_or_create(parent.join("ssh-candidates"))?
    };
    let key = result.binding().collection_key().as_str();
    let _lock = KernelStateLock::acquire_direct(&root, format!(".import-{key}.lock"))?;
    let destination = root.path().join(key);
    if require_existing && !destination.try_exists()? {
        bail!("SSH persisted candidate is missing; refusing recovery cleanup");
    }
    let temporary = tempfile::Builder::new()
        .prefix(".import-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(root.path())?;
    let candidate = Repository::init(temporary.path())?;
    let base = repository::fetch_bundle(&candidate, bundle)?;
    let base_tree = candidate.find_commit(base)?.tree()?;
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
    if destination.try_exists()? {
        // A crash after import must reuse the exact candidate, never overwrite it.
        verify_existing(&destination, &receipt, candidate_tree)?;
        return Ok(destination);
    }
    if require_existing {
        bail!("SSH persisted candidate disappeared during verification");
    }
    let tree = candidate.find_tree(candidate_tree)?;
    repository::materialize(&candidate, &tree, temporary.path())?;
    let mut index = candidate.index()?;
    index.read_tree(&tree)?;
    index.write()?;
    verify_materialized(&candidate, candidate_tree)?;
    AtomicStateWriter::write_json(temporary.path().join("candidate.json"), &receipt)?;
    publish_candidate(&root, temporary.path(), key)?;
    Ok(destination)
}

fn verify_existing(
    destination: &Path,
    receipt: &ImportReceipt,
    candidate_tree: git2::Oid,
) -> Result<()> {
    let existing = SafeRoot::open_existing(destination)?;
    let bytes =
        BoundedRegularReader::read_tree_no_follow(existing.path().join("candidate.json"), 4096)?;
    if &serde_json::from_slice::<ImportReceipt>(&bytes)? != receipt {
        bail!("SSH candidate import collision or coordinator source drift");
    }
    verify_materialized(&Repository::open(existing.path())?, candidate_tree)?;
    existing.verify()
}

/// Publish a complete candidate in one no-replace operation relative to the
/// held private directory. A crash leaves either the old name absent or the
/// complete candidate+receipt; existing directories are never overwritten.
fn publish_candidate(root: &SafeRoot, staged_path: &Path, key: &str) -> Result<()> {
    use std::{
        ffi::CString,
        os::{
            fd::AsRawFd,
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, OpenOptionsExt},
            },
        },
    };
    root.verify()?;
    if staged_path.parent() != Some(root.path()) {
        bail!("candidate staging root mismatch");
    }
    let name = staged_path.file_name().context("candidate staging name")?;
    let staged = root.bind_existing_direct_child_directory(name)?;
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(root.path())?;
    let metadata = directory.metadata()?;
    if metadata.dev() != root.identity().device || metadata.ino() != root.identity().file {
        bail!("candidate publication root changed");
    }
    sync_candidate_tree(staged_path)?;
    let source = CString::new(name.as_bytes())?;
    let target = CString::new(key)?;
    staged.verify(root)?;
    // SAFETY: both NUL-terminated names are single validated components; the
    // owned directory descriptor is held throughout atomic no-replace rename.
    if unsafe {
        libc::renameat2(
            directory.as_raw_fd(),
            source.as_ptr(),
            directory.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    if crate::safe_state::identity_for_path(root.path().join(key))? != *staged.identity() {
        bail!("candidate publication inode changed");
    }
    directory.sync_all()?;
    root.verify()
}

fn sync_candidate_tree(root: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut pending = vec![root.to_path_buf()];
    let mut directories = Vec::new();
    let mut count = 0;
    while let Some(path) = pending.pop() {
        count += 1;
        if count > 4096 {
            bail!("candidate durability entry bound exceeded");
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
            directories.push(path);
        } else if metadata.is_file() {
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?
                .sync_all()?;
        } else {
            bail!("candidate durability refuses links and special files");
        }
    }
    for directory in directories.iter().rev() {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(directory)?
            .sync_all()?;
    }
    Ok(())
}

fn apply_candidate(
    repo: &Repository,
    base: &git2::Tree<'_>,
    patch: &[u8],
    reported: &[LogicalPath],
) -> Result<git2::Oid> {
    if patch.len() > 4 * MAX_INPUT as usize || reported.len() > 1024 {
        bail!("SSH candidate exceeds import bounds");
    }
    if patch.is_empty() {
        if !reported.is_empty() {
            bail!("SSH candidate paths have no patch");
        }
        return Ok(base.id());
    }
    let diff = git2::Diff::from_buffer(patch)?;
    validate_binary_expansion(&diff)?;
    let mut paths = BTreeSet::new();
    for delta in diff.deltas() {
        for file in [delta.old_file(), delta.new_file()] {
            if let Some(path) = file.path() {
                let path = path.to_str().context("SSH patch path is not UTF8")?;
                repository::source_path(
                    path.strip_prefix("workspace/")
                        .context("SSH patch path is outside workspace")?,
                )?;
                if !matches!(
                    file.mode(),
                    git2::FileMode::Unreadable
                        | git2::FileMode::Blob
                        | git2::FileMode::BlobExecutable
                ) {
                    bail!("SSH patch contains symlink, gitlink or special mode");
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
        bail!("SSH patch paths differ from collection paths");
    }
    let mut index = repo.apply_to_tree(base, &diff, None)?;
    if index.has_conflicts() {
        bail!("SSH candidate patch conflicts with pinned source");
    }
    let tree = index.write_tree_to(repo)?;
    repository::validate_tree(repo, &repo.find_tree(tree)?)?;
    // Derive the complete diff locally, including deletions and both rename sides.
    let inspected = repo.diff_tree_to_tree(Some(base), Some(&repo.find_tree(tree)?), None)?;
    let mut derived = BTreeSet::new();
    for delta in inspected.deltas() {
        for file in [delta.old_file(), delta.new_file()] {
            if let Some(path) = file.path() {
                derived.insert(path.to_str().context("derived SSH path")?.to_string());
            }
        }
    }
    if derived != expected {
        bail!("SSH imported tree differs from declared patch paths");
    }
    Ok(tree)
}

fn verify_materialized(repo: &Repository, tree: git2::Oid) -> Result<()> {
    let tree = repo.find_tree(tree)?;
    repository::validate_tree(repo, &tree)?;
    let root = repo.workdir().context("candidate worktree missing")?;
    let mut options = git2::DiffOptions::new();
    options
        .pathspec("workspace")
        .include_untracked(true)
        .recurse_untracked_dirs(true);
    if repo
        .diff_tree_to_workdir_with_index(Some(&tree), Some(&mut options))?
        .deltas()
        .len()
        != 0
    {
        bail!("SSH imported candidate worktree drifted");
    }
    let mut pending = vec![root.join("workspace")];
    let mut count = 0;
    while let Some(path) = pending.pop() {
        if !path.try_exists()? {
            continue;
        }
        count += 1;
        if count > 2 * repository::MAX_REPOSITORY_ENTRIES {
            bail!("candidate entry bound");
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        } else {
            BoundedRegularReader::read_tree_no_follow(path, MAX_INPUT)?;
        }
    }
    Ok(())
}

/// libgit2's apply inflates before checking the declared length. Validate the
/// same compressed stream into a fixed-size buffer first, including delta
/// result lengths, so tiny patches cannot request unbounded allocations.
fn inflate_bounded(compressed: &[u8], expected: usize) -> Result<Vec<u8>> {
    if expected > MAX_INPUT as usize {
        bail!("binary candidate inflated length exceeds limit");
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
    if status != libz_sys::Z_OK || usize::try_from(length)? != expected {
        bail!("binary candidate compressed stream exceeds or differs from declared bound");
    }
    output.truncate(expected);
    Ok(output)
}

fn delta_size(bytes: &mut &[u8]) -> Result<usize> {
    let mut size = 0usize;
    for shift in (0..usize::BITS).step_by(7) {
        let (&byte, remaining) = bytes.split_first().context("truncated binary delta size")?;
        *bytes = remaining;
        let part = usize::from(byte & 0x7f);
        if part > (usize::MAX >> shift) {
            bail!("binary delta size overflow");
        }
        size = size
            .checked_add(part << shift)
            .context("binary delta size overflow")?;
        if size > MAX_INPUT as usize {
            bail!("binary delta result exceeds file bound");
        }
        if byte & 0x80 == 0 {
            return Ok(size);
        }
    }
    bail!("binary delta size overflow")
}

fn validate_binary_expansion(diff: &git2::Diff<'_>) -> Result<()> {
    let mut total = 0usize;
    let mut problem = None;
    let checked = diff.foreach(
        &mut |_, _| true,
        Some(&mut |_, binary| {
            let result = (|| -> Result<()> {
                if !binary.contains_data() {
                    bail!("binary candidate omits patch contents");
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
                        .context("binary candidate aggregate size overflow")?;
                    if total > 4 * repository::MAX_REPOSITORY_BYTES {
                        bail!("binary candidate aggregate expansion exceeds bound");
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
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let root = SafeRoot::open_existing(temp.path())?;
        let stage = tempfile::Builder::new()
            .prefix(".import-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(root.path())?;
        fs::write(stage.path().join("candidate.json"), b"complete receipt")?;
        root.reserve_direct_child_directory("occupied")?;
        fs::write(root.path().join("occupied/keep"), b"unrelated")?;
        assert!(publish_candidate(&root, stage.path(), "occupied").is_err());
        assert_eq!(fs::read(root.path().join("occupied/keep"))?, b"unrelated");
        publish_candidate(&root, stage.path(), "fresh")?;
        assert!(!stage.path().exists());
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
    fn persisted_candidate_verification_refuses_missing_tampered_or_changed_source() -> Result<()> {
        for damage in ["missing", "worktree", "receipt", "source"] {
            let temp = tempfile::tempdir()?;
            let destination = temp.path().join("candidate");
            fs::create_dir(&destination)?;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
            let repo = Repository::init(&destination)?;
            let tree = base(&repo)?;
            repository::materialize(&repo, &repo.find_tree(tree)?, &destination)?;
            let mut index = repo.index()?;
            index.read_tree(&repo.find_tree(tree)?)?;
            index.write()?;
            let mut expected = ImportReceipt {
                version: 1,
                peer_id: "offline-peer".into(),
                collection_key: "1".repeat(64),
                manifest_digest: "2".repeat(64),
                patch_digest: "3".repeat(64),
                base_commit: "4".repeat(40),
                candidate_tree: tree.to_string(),
            };
            AtomicStateWriter::write_json(destination.join("candidate.json"), &expected)?;
            verify_existing(&destination, &expected, tree)?;
            drop(index);
            drop(repo);
            match damage {
                "missing" => fs::remove_dir_all(&destination)?,
                "worktree" => fs::write(destination.join("workspace/a.txt"), b"tampered\n")?,
                "receipt" => fs::write(destination.join("candidate.json"), b"{}")?,
                "source" => expected.base_commit = "5".repeat(40),
                _ => unreachable!(),
            }
            assert!(
                verify_existing(&destination, &expected, tree).is_err(),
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
    fn candidate_patch_is_rebuilt_in_isolation_and_materialized() -> Result<()> {
        let temp = tempfile::tempdir()?;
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
    fn candidate_rejects_lying_paths_traversal_metadata_and_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = Repository::init(temp.path())?;
        let base = repo.find_tree(base(&repo)?)?;
        for paths in [
            vec![],
            vec![LogicalPath::new("workspace/other")?],
            vec![LogicalPath::new("workspace/a.txt")?; 2],
        ] {
            assert!(apply_candidate(&repo, &base, PATCH, &paths).is_err());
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
