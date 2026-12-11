//! Bounded, self-contained Git bundles. No clone, alternates, hooks or network.
use anyhow::{bail, Context, Result};
use git2::{Oid, Repository};
use libz_sys as zlib;
use std::{
    io::Write,
    path::Path,
    time::{Duration, Instant},
};

pub(crate) const BUNDLE_PATH: &str = "input/repository.bundle";
pub(crate) const MAX_REPOSITORY_BYTES: usize = 48 * 1024 * 1024;
pub(crate) const MAX_REPOSITORY_ENTRIES: usize = 2048;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PACK_OBJECT_BYTES: usize = 2 * MAX_FILE_BYTES as usize;
const MAX_PACK_DECODED_BYTES: usize = 2 * MAX_REPOSITORY_BYTES;
const PACK_INDEX_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct RepositoryContentViolation(pub &'static str);

/// Conservative cross-platform path policy, including metadata and secret names.
pub(crate) fn source_path(path: &str) -> Result<()> {
    if path.len() > 502
        || !crate::peer_placement::valid_repo_path(path)
        || path.split('/').any(|part| {
            matches!(
                part.to_ascii_lowercase().as_str(),
                ".env"
                    | ".ssh"
                    | ".codex"
                    | ".claude"
                    | ".gemini"
                    | ".cursor"
                    | ".grok"
                    | ".aws"
                    | ".azure"
                    | ".gnupg"
                    | ".kube"
                    | ".npmrc"
                    | ".pypirc"
                    | ".netrc"
                    | ".git-credentials"
                    | "auth.json"
                    | "credentials.json"
                    | "credentials"
                    | "id_rsa"
                    | "id_ed25519"
            ) || part.to_ascii_lowercase().starts_with(".env.")
        })
    {
        bail!(RepositoryContentViolation(
            "repository transfer refuses unsafe or credential-like paths"
        ));
    }
    Ok(())
}

/// Reproduce the predecessor worktree snapshot when recovering its checkpoint.
pub(crate) fn snapshot_bundle(source: &Path) -> Result<Vec<u8>> {
    const LEGACY_MAX_ENTRIES: usize = 1024;
    const LEGACY_MAX_BYTES: usize = 16 * 1024 * 1024;
    const LEGACY_MAX_FILE_BYTES: u64 = 1024 * 1024;
    let source = Repository::open(source)?;
    let workdir = source.workdir().context("repository needs a worktree")?;
    let source_index = source.index()?;
    if source_index.has_conflicts() || source_index.len() > LEGACY_MAX_ENTRIES {
        bail!("repository index is conflicted or exceeds transfer bounds");
    }
    let temporary = tempfile::tempdir()?;
    let snapshot = Repository::init_bare(temporary.path())?;
    let mut index = snapshot.index()?;
    let mut total = 0usize;
    for mut entry in source_index.iter() {
        let relative = std::str::from_utf8(&entry.path)?;
        source_path(relative)?;
        if !matches!(entry.mode, 0o100644 | 0o100755) {
            bail!("repository transfer refuses symlinks and gitlinks");
        }
        // A tracked deletion is represented by absence in the pinned snapshot.
        let path = workdir.join(relative);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
            Ok(_) => (),
        }
        #[cfg(unix)]
        let bytes = crate::safe_state::BoundedRegularReader::read_tree_no_follow_validated(
            &path,
            LEGACY_MAX_FILE_BYTES,
            |metadata| {
                use std::os::unix::fs::PermissionsExt;
                // Git's executable mode follows the owner execute bit. Capture it
                // from the same validated descriptor as the worktree bytes; the
                // reader rejects mode/identity changes during the bounded read.
                entry.mode = if metadata.permissions().mode() & 0o100 != 0 {
                    0o100755
                } else {
                    0o100644
                };
                Ok(())
            },
        )?;
        // Platforms without Unix execute bits retain the conservative index mode.
        #[cfg(not(unix))]
        let bytes = crate::safe_state::BoundedRegularReader::read_tree_no_follow(
            &path,
            LEGACY_MAX_FILE_BYTES,
        )?;
        total = total
            .checked_add(bytes.len())
            .context("repository size overflow")?;
        if total > LEGACY_MAX_BYTES {
            bail!("repository transfer exceeds byte limit");
        }
        entry.path = format!("workspace/{relative}").into_bytes();
        entry.flags = 0;
        entry.flags_extended = 0;
        index.add_frombuffer(&entry, &bytes)?;
    }
    finish_snapshot(&snapshot, index.write_tree_to(&snapshot)?)
}

/// Pin HEAD once and copy only its tree and reachable blobs into an independent
/// ODB. The synthetic parentless commit retains the lifecycle `workspace/`
/// prefix and the predecessor bundle format without adding history or refs.
pub(crate) fn committed_snapshot_bundle(source: &Path) -> Result<Vec<u8>> {
    let source = Repository::open(source)?;
    let tree = source.head()?.peel_to_commit()?.tree()?;
    validate_tree_from(&source, &tree, "workspace/")?;
    let temporary = tempfile::tempdir()?;
    let snapshot = Repository::init_bare(temporary.path())?;
    let source_odb = source.odb()?;
    let snapshot_odb = snapshot.odb()?;
    let mut pending = vec![tree.id()];
    let mut copied = std::collections::HashSet::new();
    while let Some(id) = pending.pop() {
        if !copied.insert(id) {
            continue;
        }
        let object = source_odb.read(id)?;
        if object.kind() == git2::ObjectType::Tree {
            pending.extend(source.find_tree(id)?.iter().map(|entry| entry.id()));
        }
        if snapshot_odb.write(object.kind(), object.data())? != id {
            bail!("source snapshot object identity mismatch");
        }
    }
    let mut root = snapshot.treebuilder(None)?;
    if !tree.is_empty() {
        root.insert("workspace", tree.id(), 0o040000)?;
    }
    finish_snapshot(&snapshot, root.write()?)
}

fn finish_snapshot(snapshot: &Repository, tree_id: Oid) -> Result<Vec<u8>> {
    let tree = snapshot.find_tree(tree_id)?;
    let signature =
        git2::Signature::new("maco snapshot", "snapshot@invalid", &git2::Time::new(0, 0))?;
    let commit = snapshot.commit(
        Some("HEAD"),
        &signature,
        &signature,
        "isolated assignment source snapshot",
        &tree,
        &[],
    )?;
    bundle(snapshot, commit)
}

pub(crate) fn bundle(repo: &Repository, commit: Oid) -> Result<Vec<u8>> {
    if repo.find_commit(commit)?.parent_count() != 0 {
        bail!("assignment bundle must have a parentless commit");
    }
    let mut bytes = format!("# v2 git bundle\n{commit} refs/heads/assignment\n\n").into_bytes();
    let mut builder = repo.packbuilder()?;
    builder.set_threads(1);
    builder.insert_commit(commit)?;
    builder.foreach(|chunk| {
        if bytes.len().saturating_add(chunk.len()) > MAX_BUNDLE_BYTES {
            return false;
        }
        bytes.extend_from_slice(chunk);
        true
    })?;
    Ok(bytes)
}

/// Fetch the sole immutable bundle ref into a fresh, independently owned ODB.
/// No URLs are interpreted and no prerequisite/alternate objects are accepted.
pub(crate) fn fetch_bundle(repo: &Repository, bytes: &[u8]) -> Result<Oid> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        bail!("repository bundle exceeds byte limit");
    }
    let end = bytes
        .windows(2)
        .position(|w| w == b"\n\n")
        .context("bundle header missing")?;
    if end > 128 {
        bail!("bundle header exceeds bound");
    }
    let header = std::str::from_utf8(&bytes[..end])?;
    let reference = header
        .strip_prefix("# v2 git bundle\n")
        .and_then(|h| h.strip_suffix(" refs/heads/assignment"))
        .context("bundle must contain exactly one prerequisite-free assignment ref")?;
    if reference.len() != 40 || !reference.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid bundle commit");
    }
    let commit = Oid::from_str(reference)?;
    let pack = &bytes[end + 2..];
    let deadline = Instant::now() + PACK_INDEX_DEADLINE;
    validate_pack_resources(pack, deadline)?;
    let odb = repo.odb()?;
    let mut writer = odb.packwriter()?;
    writer.progress(move |_| Instant::now() < deadline);
    writer.write_all(pack)?;
    writer.commit()?;
    if Instant::now() >= deadline {
        bail!("assignment bundle indexing deadline expired");
    }
    let object = repo.find_commit(commit)?;
    if object.parent_count() != 0 {
        bail!("assignment bundle must be a self-contained snapshot");
    }
    validate_tree(repo, &object.tree()?)?;
    repo.reference("refs/heads/assignment", commit, false, "assignment bundle")?;
    repo.set_head("refs/heads/assignment")?;
    Ok(commit)
}

/// Measure every stream before libgit2 can allocate from its headers. A delta
/// stream has a separate decoded result size, which also counts against the cap.
fn validate_pack_resources(pack: &[u8], deadline: Instant) -> Result<()> {
    let header = pack
        .get(..12)
        .context("assignment bundle pack header missing")?;
    if &header[..4] != b"PACK" || !matches!(u32::from_be_bytes(header[4..8].try_into()?), 2 | 3) {
        bail!("unsupported assignment bundle pack header");
    }
    let count = u32::from_be_bytes(header[8..12].try_into()?) as usize;
    if count == 0 || count > 2 * MAX_REPOSITORY_ENTRIES + 2 {
        bail!("assignment bundle pack exceeds object count bound");
    }
    let end = pack
        .len()
        .checked_sub(20)
        .context("Git pack checksum missing")?;
    let mut objects = pack
        .get(12..end)
        .context("Git pack object streams missing")?;
    let mut decoded = 0;
    for _ in 0..count {
        let first = read_pack_byte(&mut objects)?;
        let kind = (first >> 4) & 7;
        let declared = read_pack_size(&mut objects, first, 4)?;
        charge_pack_bytes(&mut decoded, declared)?;
        match kind {
            1..=4 => {}
            6 => {
                // A backward offset uses one bounded continuation sequence.
                let mut complete = false;
                for _ in 0..10 {
                    if read_pack_byte(&mut objects)? & 0x80 == 0 {
                        complete = true;
                        break;
                    }
                }
                if !complete {
                    bail!("Git pack delta offset exceeds its encoding bound");
                }
            }
            7 => objects = objects.get(20..).context("Git pack delta base missing")?,
            _ => bail!("unsupported Git pack object kind"),
        }

        let mut delta_header = [0; 20];
        let consumed = measure_pack_stream(objects, declared, deadline, &mut delta_header)?;
        objects = objects
            .get(consumed..)
            .context("invalid Git pack stream length")?;
        if kind >= 6 {
            let mut sizes = &delta_header[..declared.min(delta_header.len())];
            let first = read_pack_byte(&mut sizes)?;
            let base = read_pack_size(&mut sizes, first, 7)?;
            let first = read_pack_byte(&mut sizes)?;
            let result = read_pack_size(&mut sizes, first, 7)?;
            if base > MAX_PACK_OBJECT_BYTES {
                bail!("Git pack delta base exceeds decoded object limit");
            }
            charge_pack_bytes(&mut decoded, result)?;
        }
    }
    if !objects.is_empty() {
        bail!("trailing bytes in assignment bundle pack objects");
    }
    Ok(())
}

fn measure_pack_stream(
    bytes: &[u8],
    declared: usize,
    deadline: Instant,
    prefix: &mut [u8],
) -> Result<usize> {
    unsafe extern "C" fn allocate(
        _: zlib::voidpf,
        count: zlib::uInt,
        bytes: zlib::uInt,
    ) -> zlib::voidpf {
        // SAFETY: zlib supplies the allocation dimensions. calloc checks their product.
        unsafe { libc::calloc(count as usize, bytes as usize) }
    }
    unsafe extern "C" fn release(_: zlib::voidpf, address: zlib::voidpf) {
        // SAFETY: zlib returns only pointers allocated by its paired callback.
        unsafe { libc::free(address) }
    }
    let mut stream = zlib::z_stream {
        next_in: bytes.as_ptr().cast_mut(),
        avail_in: bytes.len().try_into()?,
        total_in: 0,
        next_out: std::ptr::null_mut(),
        avail_out: 0,
        total_out: 0,
        msg: std::ptr::null_mut(),
        state: std::ptr::null_mut(),
        zalloc: allocate,
        zfree: release,
        opaque: std::ptr::null_mut(),
        data_type: 0,
        adler: 0,
        reserved: 0,
    };
    let stream_size = std::mem::size_of::<zlib::z_stream>().try_into()?;
    // SAFETY: The initialized C layout and allocation callbacks match the linked version.
    if unsafe { zlib::inflateInit_(&mut stream, zlib::zlibVersion(), stream_size) } != zlib::Z_OK {
        bail!("could not initialize the Git pack decoder");
    }
    let mut buffer = [0u8; 8192];
    let result = (|| {
        let mut retained = 0;
        loop {
            if Instant::now() >= deadline {
                bail!("assignment bundle validation deadline expired");
            }
            let before = stream.total_in;
            stream.next_out = buffer.as_mut_ptr();
            stream.avail_out = buffer.len() as zlib::uInt;
            // SAFETY: zlib reads the live input slice and writes only within the live output buffer.
            let status = unsafe { zlib::inflate(&mut stream, zlib::Z_NO_FLUSH) };
            let produced = buffer.len() - stream.avail_out as usize;
            let decoded = usize::try_from(stream.total_out)?;
            if decoded > declared {
                bail!("Git pack object exceeds its declared decoded size");
            }
            let keep = produced.min(prefix.len() - retained);
            prefix[retained..retained + keep].copy_from_slice(&buffer[..keep]);
            retained += keep;
            if status == zlib::Z_STREAM_END {
                if decoded != declared {
                    bail!("Git pack object differs from its declared decoded size");
                }
                return Ok(usize::try_from(stream.total_in)?);
            }
            if status != zlib::Z_OK || (before == stream.total_in && produced == 0) {
                bail!("invalid or incomplete Git pack object stream");
            }
        }
    })();
    // SAFETY: Initialization succeeded, and the stream has remained at the original address.
    unsafe { zlib::inflateEnd(&mut stream) };
    result
}

fn read_pack_byte(bytes: &mut &[u8]) -> Result<u8> {
    let (&byte, rest) = bytes
        .split_first()
        .context("truncated Git pack object header")?;
    *bytes = rest;
    Ok(byte)
}

fn read_pack_size(bytes: &mut &[u8], mut byte: u8, mut shift: u32) -> Result<usize> {
    let mut size = usize::from(byte) & ((1 << shift) - 1);
    while byte & 0x80 != 0 {
        byte = read_pack_byte(bytes)?;
        let part = usize::from(byte & 0x7f);
        if shift >= usize::BITS || part > usize::MAX >> shift {
            bail!("Git pack object size overflows");
        }
        size |= part << shift;
        shift += 7;
    }
    Ok(size)
}

fn charge_pack_bytes(total: &mut usize, size: usize) -> Result<()> {
    if size > MAX_PACK_OBJECT_BYTES || size > MAX_PACK_DECODED_BYTES - *total {
        bail!("assignment bundle pack exceeds decoded object or aggregate limit");
    }
    *total += size;
    Ok(())
}

pub(crate) fn validate_tree(repo: &Repository, tree: &git2::Tree<'_>) -> Result<()> {
    validate_tree_from(repo, tree, "")
}

fn validate_tree_from(repo: &Repository, tree: &git2::Tree<'_>, prefix: &str) -> Result<()> {
    let mut pending = vec![(prefix.to_owned(), tree.id())];
    let mut entries = 0usize;
    let mut files = 0usize;
    let mut bytes = 0usize;
    let odb = repo.odb()?;
    while let Some((prefix, id)) = pending.pop() {
        if prefix.len() > 512 {
            bail!(RepositoryContentViolation(
                "candidate tree depth exceeds bound"
            ));
        }
        for entry in repo.find_tree(id)?.iter() {
            entries += 1;
            if entries > 2 * MAX_REPOSITORY_ENTRIES {
                bail!(RepositoryContentViolation(
                    "candidate tree exceeds entry bound"
                ));
            }
            let name = entry
                .name()
                .context(RepositoryContentViolation("non UTF8 tree path"))?;
            if name.contains('/') {
                bail!(RepositoryContentViolation(
                    "tree name contains a path separator"
                ));
            }
            let path = format!("{prefix}{name}");
            let relative = path.strip_prefix("workspace/");
            if path != "workspace" {
                source_path(relative.context(RepositoryContentViolation(
                    "candidate path outside workspace",
                ))?)?;
            }
            match entry.filemode_raw() {
                0o040000 => pending.push((format!("{path}/"), entry.id())),
                0o100644 | 0o100755 => {
                    if relative.is_none() {
                        bail!(RepositoryContentViolation(
                            "candidate file outside workspace"
                        ));
                    }
                    files += 1;
                    let (size, kind) = odb.read_header(entry.id())?;
                    bytes = bytes
                        .checked_add(size)
                        .context(RepositoryContentViolation("candidate size overflow"))?;
                    if kind != git2::ObjectType::Blob
                        || files > MAX_REPOSITORY_ENTRIES
                        || size as u64 > MAX_FILE_BYTES
                        || bytes > MAX_REPOSITORY_BYTES
                    {
                        bail!(RepositoryContentViolation("candidate file exceeds bounds"));
                    }
                }
                _ => bail!(RepositoryContentViolation(
                    "candidate tree contains symlink, gitlink or special mode"
                )),
            }
        }
    }
    Ok(())
}

/// Write only validated blob bytes. Git checkout filters and hooks never run.
pub(crate) fn materialize(repo: &Repository, tree: &git2::Tree<'_>, root: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    validate_tree(repo, tree)?;
    let mut pending = vec![(root.to_path_buf(), tree.id())];
    while let Some((directory, id)) = pending.pop() {
        for entry in repo.find_tree(id)?.iter() {
            let path = directory.join(entry.name().context("tree name")?);
            if entry.kind() == Some(git2::ObjectType::Tree) {
                std::fs::DirBuilder::new().mode(0o700).create(&path)?;
                pending.push((path, entry.id()));
            } else {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .mode(0o600)
                    .open(&path)?;
                file.write_all(repo.find_blob(entry.id())?.content())?;
                file.set_permissions(std::fs::Permissions::from_mode(
                    if entry.filemode() == 0o100755 {
                        0o700
                    } else {
                        0o600
                    },
                ))?;
                file.sync_all()?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_resource_accounting_enforces_each_budget_without_charging_refusals() -> Result<()> {
        let mut total = MAX_PACK_DECODED_BYTES - MAX_PACK_OBJECT_BYTES;
        assert!(charge_pack_bytes(&mut total, MAX_PACK_OBJECT_BYTES + 1).is_err());
        assert_eq!(total, MAX_PACK_DECODED_BYTES - MAX_PACK_OBJECT_BYTES);
        charge_pack_bytes(&mut total, MAX_PACK_OBJECT_BYTES)?;
        assert!(charge_pack_bytes(&mut total, 1).is_err());
        assert_eq!(total, MAX_PACK_DECODED_BYTES);
        Ok(())
    }
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };

    #[cfg(unix)]
    fn assert_unstaged_executable_mode_snapshot(
        index_mode: u32,
        worktree_mode: u32,
        bundle_mode: i32,
    ) -> Result<()> {
        let source = tempfile::tempdir()?;
        let repo = Repository::init(source.path())?;
        repo.config()?.set_bool("core.filemode", true)?;
        let path = source.path().join("run.sh");
        let contents = b"#!/bin/sh\necho unchanged\n";
        fs::write(&path, contents)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(index_mode))?;
        let mut index = repo.index()?;
        index.add_path(Path::new("run.sh"))?;
        index.write()?;
        let indexed = index.get_path(Path::new("run.sh"), 0).unwrap();
        assert_eq!(indexed.mode, 0o100000 | index_mode);
        let index_bytes = fs::read(repo.path().join("index"))?;
        let original_bundle = snapshot_bundle(source.path())?;

        // Deliberately do not stage the chmod in either direction.
        fs::set_permissions(&path, fs::Permissions::from_mode(worktree_mode))?;
        let bundle = snapshot_bundle(source.path())?;
        assert_ne!(bundle, original_bundle, "the source pin must bind the mode");
        assert_eq!(bundle, snapshot_bundle(source.path())?);
        assert_eq!(fs::read(&path)?, contents);
        assert_eq!(
            fs::metadata(&path)?.permissions().mode() & 0o777,
            worktree_mode
        );
        assert_eq!(fs::read(repo.path().join("index"))?, index_bytes);
        let unchanged = repo.index()?.get_path(Path::new("run.sh"), 0).unwrap();
        assert_eq!(unchanged.mode, indexed.mode);
        assert_eq!(unchanged.id, indexed.id);

        let destination = tempfile::tempdir()?;
        let fetched = Repository::init_bare(destination.path())?;
        let base = fetch_bundle(&fetched, &bundle)?;
        let tree = fetched.find_commit(base)?.tree()?;
        let entry = tree.get_path(Path::new("workspace/run.sh"))?;
        assert_eq!(entry.filemode(), bundle_mode);
        assert_eq!(fetched.find_blob(entry.id())?.content(), contents);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_preserves_unstaged_executable_mode_addition() -> Result<()> {
        assert_unstaged_executable_mode_snapshot(0o644, 0o755, 0o100755)
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_preserves_unstaged_executable_mode_removal() -> Result<()> {
        assert_unstaged_executable_mode_snapshot(0o755, 0o644, 0o100644)
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_mode_capture_refuses_tracked_regular_replaced_by_symlink() -> Result<()> {
        let source = tempfile::tempdir()?;
        let repo = Repository::init(source.path())?;
        let path = source.path().join("run.sh");
        fs::write(&path, b"tracked\n")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let mut index = repo.index()?;
        index.add_path(Path::new("run.sh"))?;
        index.write()?;
        let index_bytes = fs::read(repo.path().join("index"))?;
        let outside = tempfile::tempdir()?;
        let target = outside.path().join("private.sh");
        fs::write(&target, b"never transfer\n")?;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
        fs::remove_file(&path)?;
        symlink(&target, &path)?;

        assert!(snapshot_bundle(source.path()).is_err());
        assert_eq!(fs::read(repo.path().join("index"))?, index_bytes);
        assert_eq!(fs::read_link(&path)?, target);
        assert_eq!(fs::read(&target)?, b"never transfer\n");
        assert_eq!(fs::metadata(&target)?.permissions().mode() & 0o777, 0o755);
        Ok(())
    }

    #[test]
    fn bundle_fetch_round_trip_pins_dirty_source_and_preserves_executable_mode() -> Result<()> {
        let source = tempfile::tempdir()?;
        let repo = Repository::init(source.path())?;
        fs::write(source.path().join("run.sh"), b"old\n")?;
        fs::set_permissions(
            source.path().join("run.sh"),
            fs::Permissions::from_mode(0o700),
        )?;
        let mut index = repo.index()?;
        index.add_path(Path::new("run.sh"))?;
        index.write()?;
        fs::write(source.path().join("run.sh"), b"coordinator edit\n")?;
        fs::write(source.path().join("untracked-secret"), b"never transfer")?;
        let bundle = snapshot_bundle(source.path())?;
        assert_eq!(bundle, snapshot_bundle(source.path())?);
        let destination = tempfile::tempdir()?;
        let fetched = Repository::init(destination.path())?;
        let base = fetch_bundle(&fetched, &bundle)?;
        let commit = fetched.find_commit(base)?;
        assert_eq!(commit.parent_count(), 0);
        materialize(&fetched, &commit.tree()?, destination.path())?;
        assert_eq!(
            fs::read(destination.path().join("workspace/run.sh"))?,
            b"coordinator edit\n"
        );
        assert_eq!(
            fs::metadata(destination.path().join("workspace/run.sh"))?
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(!destination
            .path()
            .join("workspace/untracked-secret")
            .exists());
        assert!(!fetched.path().join("objects/info/alternates").exists());
        assert!(
            fetch_bundle(&fetched, &bundle).is_err(),
            "immutable ref collision must refuse"
        );
        Ok(())
    }

    #[test]
    fn committed_bundle_omits_history_index_and_worktree() -> Result<()> {
        let source = tempfile::tempdir()?;
        let repo = Repository::init(source.path())?;
        let signature = git2::Signature::now("test", "test@invalid")?;
        let historical_blob = repo.blob(&vec![b'x'; MAX_FILE_BYTES as usize + 1])?;
        let mut old_tree = repo.treebuilder(None)?;
        old_tree.insert("retired", historical_blob, 0o100644)?;
        let parent = repo.find_commit(repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "history",
            &repo.find_tree(old_tree.write()?)?,
            &[],
        )?)?;
        assert!(committed_snapshot_bundle(source.path()).is_err());

        let mut current_tree = repo.treebuilder(None)?;
        current_tree.insert("run.sh", repo.blob(b"committed\n")?, 0o100755)?;
        let current_tree = repo.find_tree(current_tree.write()?)?;
        repo.commit(
            Some("HEAD"),
            &signature,
            &signature,
            "current",
            &current_tree,
            &[&parent],
        )?;
        let mut index = repo.index()?;
        index.read_tree(&current_tree)?;
        fs::write(source.path().join("run.sh"), b"staged\n")?;
        index.add_path(Path::new("run.sh"))?;
        index.write()?;
        fs::write(source.path().join("run.sh"), b"dirty\n")?;
        fs::write(source.path().join("untracked"), b"omit\n")?;

        let bundle = committed_snapshot_bundle(source.path())?;
        assert_eq!(bundle, committed_snapshot_bundle(source.path())?);
        assert_ne!(bundle, snapshot_bundle(source.path())?);
        let destination = tempfile::tempdir()?;
        let fetched = Repository::init_bare(destination.path())?;
        let commit = fetched.find_commit(fetch_bundle(&fetched, &bundle)?)?;
        assert_eq!(commit.parent_count(), 0);
        let tree = commit.tree()?;
        let entry = tree.get_path(Path::new("workspace/run.sh"))?;
        assert_eq!(entry.filemode(), 0o100755);
        assert_eq!(fetched.find_blob(entry.id())?.content(), b"committed\n");
        assert!(tree.get_path(Path::new("workspace/untracked")).is_err());
        assert!(!fetched.odb()?.exists(historical_blob));
        assert!(!fetched.odb()?.exists(parent.id()));
        Ok(())
    }

    #[test]
    fn snapshot_refuses_links_credentials_and_gitlinks() -> Result<()> {
        for path in [
            ".env",
            ".env.local",
            ".ssh/config",
            "auth.json",
            ".agents/context",
        ] {
            assert!(source_path(path).is_err(), "{path}");
        }
        let source = tempfile::tempdir()?;
        let repo = Repository::init(source.path())?;
        fs::write(source.path().join("outside"), "private")?;
        symlink("outside", source.path().join("link"))?;
        let mut index = repo.index()?;
        index.add_path(Path::new("link"))?;
        index.write()?;
        assert!(snapshot_bundle(source.path()).is_err());
        Ok(())
    }

    #[test]
    fn fetch_refuses_prerequisites_extra_refs_and_malformed_pack() -> Result<()> {
        let destination = tempfile::tempdir()?;
        let repo = Repository::init(destination.path())?;
        for bytes in [
            b"# v2 git bundle\n-1111111111111111111111111111111111111111 prerequisite\n\n".as_slice(),
            b"# v2 git bundle\n1111111111111111111111111111111111111111 refs/heads/assignment\n2222222222222222222222222222222222222222 refs/heads/other\n\n",
            b"# v2 git bundle\n1111111111111111111111111111111111111111 refs/heads/assignment\n\nnot a pack",
        ] {
            assert!(fetch_bundle(&repo, bytes).is_err());
            assert!(repo.head().is_err());
        }
        Ok(())
    }
}
