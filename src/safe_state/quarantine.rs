// An exclusive mkdir slot is the no-replace boundary on filesystems without
// renameat2 flags. Durable preparation and cleanup proofs bind each recovery
// window; a complete sentinel binds the populated container's identity.
const QUARANTINE_SENTINEL: &str = ".mars-quarantine-container-v1";
const LEGACY_QUARANTINE_SENTINEL: &str = ".maco-quarantine-container-v1";
const PAYLOAD_ENTRY_NAME: &str = "payload";
const EMPTY_CONTAINER_PROOF_PREFIX: &str = ".mars-empty-container-v1.";
const LEGACY_EMPTY_CONTAINER_PROOF_PREFIX: &str = ".maco-empty-container-v1.";
const PREPARATION_PROOF_PREFIX: &str = ".mars-prepare-container-v1.";
const LEGACY_PREPARATION_PROOF_PREFIX: &str = ".maco-prepare-container-v1.";

fn uses_legacy_quarantine_protocol(container: &OsStr) -> bool {
    is_legacy_named_deletion_source(container)
        || (container
            .as_bytes()
            .starts_with(LEGACY_DELETION_QUARANTINE_V2_PREFIX.as_bytes())
            && matches!(deletion_quarantine_binding(container), Ok(Some(_))))
        || (container
            .as_bytes()
            .starts_with(LEGACY_TEMP_QUARANTINE_V2_PREFIX.as_bytes())
            && matches!(canonical_temp_quarantine_binding(container), Ok(Some(_))))
}

fn quarantine_sentinel_name(container: &OsStr) -> &str {
    if uses_legacy_quarantine_protocol(container) {
        LEGACY_QUARANTINE_SENTINEL
    } else {
        QUARANTINE_SENTINEL
    }
}

fn is_preparation_proof_name(name: &OsStr) -> bool {
    [PREPARATION_PROOF_PREFIX, LEGACY_PREPARATION_PROOF_PREFIX]
        .iter()
        .any(|prefix| name.as_bytes().starts_with(prefix.as_bytes()))
}

fn empty_container_proof_prefix(name: &OsStr) -> Option<&'static str> {
    [
        EMPTY_CONTAINER_PROOF_PREFIX,
        LEGACY_EMPTY_CONTAINER_PROOF_PREFIX,
    ]
    .into_iter()
    .find(|prefix| name.as_bytes().starts_with(prefix.as_bytes()))
}

#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContainerPreparation {
    source: Vec<u8>,
    expected: FileIdentity,
    container: Vec<u8>,
    checksum: String,
}

impl ContainerPreparation {
    fn checksum(&self) -> Result<String> {
        Ok(crate::artifacts::state_auth::sha256_hex(
            &serde_json::to_vec(&(
                "MACO\0quarantine-preparation\0v1\0",
                &self.source,
                &self.expected,
                &self.container,
            ))?,
        ))
    }
}

fn preparation_proof_name(container: &OsStr) -> OsString {
    let prefix = if uses_legacy_quarantine_protocol(container) {
        LEGACY_PREPARATION_PROOF_PREFIX
    } else {
        PREPARATION_PROOF_PREFIX
    };
    OsString::from(format!(
        "{prefix}{}",
        quarantine_coordinate_digest(container)
    ))
}

fn quarantine_coordinate_digest(name: &OsStr) -> String {
    let mut bytes = b"MACO\0quarantine-container-coordinate\0v1\0".to_vec();
    bytes.extend_from_slice(name.as_bytes());
    crate::artifacts::state_auth::sha256_hex(&bytes)
}

fn preparation_temp_namespace(proof: &ContainerPreparation) -> Result<Option<OsString>> {
    let source = OsStr::from_bytes(&proof.source);
    let Some(target) = bound_temp_source_target(source, &proof.expected)? else {
        return Ok(None);
    };
    if !temp_quarantine_coordinates(&target, source, &proof.expected)
        .iter()
        .any(|container| container.as_bytes() == proof.container)
    {
        bail!("preparation proof is outside its state temp namespace");
    }
    Ok(Some(target))
}

fn bound_temp_source_target(source: &OsStr, expected: &FileIdentity) -> Result<Option<OsString>> {
    if let Some(target) = canonical_random_temp_target(source) {
        return Ok(Some(target));
    }
    // The prior writer could re-isolate an already quarantined regular file.
    if let Some(binding) = canonical_temp_quarantine_binding(source)? {
        if binding.identity != *expected {
            bail!("state temp quarantine source identity mismatch");
        }
        return Ok(Some(binding.target));
    }
    Ok(None)
}

fn temp_cleanup_coordinate(
    name: &OsStr,
    target: &OsStr,
    proof: &EmptyContainerProof,
) -> Result<OsString> {
    let source = OsStr::from_bytes(&proof.sentinel.source);
    temp_quarantine_coordinates(target, source, &proof.sentinel.expected)
        .into_iter()
        .find(|container| {
            proof
                .container_name
                .as_ref()
                .is_none_or(|actual| actual == container)
                && empty_container_proof_name(container, &proof.sentinel) == name
        })
        .context("cleanup proof is outside its state temp namespace")
}

fn validate_temp_container_source(
    name: &OsStr,
    source: &OsStr,
    binding: &TempQuarantineBinding,
) -> Result<()> {
    if bound_temp_source_target(source, &binding.identity)?.as_ref() != Some(&binding.target)
        || !temp_quarantine_coordinates(&binding.target, source, &binding.identity)
            .iter()
            .any(|coordinate| coordinate == name)
    {
        bail!("state temp container does not match its quarantine namespace");
    }
    Ok(())
}

fn inspect_temp_quarantine(
    root: &SafeRoot,
    name: &OsStr,
    binding: &TempQuarantineBinding,
) -> Result<()> {
    let cname = c_string(name)?;
    let stat = fstatat_no_follow(root.directory.as_raw_fd(), &cname)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
        validate_private_regular_quarantine(&stat, &binding.identity)?;
        verify_linux_mount_at(
            root.directory.as_raw_fd(),
            &cname,
            &stat,
            root.linux_mount_id()?,
            "state temp quarantine",
        )?;
        return root.verify();
    }

    let entries = root.direct_child_names_bounded(MAX_TREE_ENTRIES)?;
    let proof_name = preparation_proof_name(name);
    let source = if entries.contains(&proof_name) {
        let proof = inspect_preparation_proof(root, &proof_name)?
            .context("missing state temp preparation proof")?;
        if proof.expected != binding.identity || proof.container != name.as_bytes() {
            bail!("state temp preparation coordinate or identity mismatch");
        }
        inspect_prepared_slot(root, &proof)?;
        OsString::from_vec(proof.source)
    } else {
        let directory = private_slot(root.directory.as_raw_fd(), &cname, false)?;
        let slot =
            inspect_prepared_container(root, name, None, &binding.identity, &entries, directory)?;
        let source = OsString::from_vec(slot.sentinel.source);
        validate_temp_container_source(name, &source, binding)?;
        if let Some(payload) = &slot.payload {
            validate_private_regular_quarantine(payload, &binding.identity)?;
        }
        if !root.direct_child_exists(&source)? {
            return Ok(());
        }
        if slot.payload.is_some() || slot.cleanup_authorized {
            bail!("in-flight temp container is not an empty prepared slot");
        }
        source
    };
    validate_temp_container_source(name, &source, binding)?;
    let source_stat = fstatat_no_follow(root.directory.as_raw_fd(), &c_string(&source)?)?;
    validate_private_regular_quarantine(&source_stat, &binding.identity)
}

fn inspect_preparation_proof(
    root: &SafeRoot,
    name: &OsStr,
) -> Result<Option<ContainerPreparation>> {
    if !is_preparation_proof_name(name) {
        return Ok(None);
    }
    let (bytes, _, links) = read_quarantine_proof_bytes(root, name)?;
    let proof: ContainerPreparation = serde_json::from_slice(&bytes)?;
    let source = OsStr::from_bytes(&proof.source);
    let container = OsStr::from_bytes(&proof.container);
    validate_single_component(source)?;
    validate_single_component(container)?;
    if links != 1
        || serde_json::to_vec(&proof)? != bytes
        || proof.checksum != proof.checksum()?
        || preparation_proof_name(container) != name
    {
        bail!("invalid quarantine preparation authorization");
    }
    Ok(Some(proof))
}

fn expected_preparation(
    source: &OsStr,
    expected: &FileIdentity,
    container: &OsStr,
) -> Result<ContainerPreparation> {
    validate_single_component(source)?;
    validate_single_component(container)?;
    let mut proof = ContainerPreparation {
        source: source.as_bytes().to_vec(),
        expected: expected.clone(),
        container: container.as_bytes().to_vec(),
        checksum: String::new(),
    };
    proof.checksum = proof.checksum()?;
    Ok(proof)
}

// Partial bytes are recoverable only before mkdir. They never authorize a slot.
fn preparation_is_complete(root: &SafeRoot, proof: &ContainerPreparation) -> Result<bool> {
    let container = OsStr::from_bytes(&proof.container);
    let name = preparation_proof_name(container);
    let (bytes, _, links) = read_quarantine_proof_bytes(root, &name)?;
    let canonical = serde_json::to_vec(proof)?;
    if links != 1 || !canonical.starts_with(&bytes) {
        bail!("preparation authorization binding or prefix mismatch");
    }
    let complete = bytes.len() == canonical.len();
    if !complete && root.direct_child_exists(container)? {
        bail!("partial preparation proof cannot authorize an existing container");
    }
    Ok(complete)
}

// Inventory callers can reconstruct a partial proof only from a live source's
// identity and its deterministic quarantine coordinate, never from proof bytes.
fn inspect_preparation_proof_with_entries(
    root: &SafeRoot,
    name: &OsStr,
    entries: &[OsString],
) -> Result<Option<ContainerPreparation>> {
    if !is_preparation_proof_name(name) {
        return Ok(None);
    }
    let (bytes, _, _) = read_quarantine_proof_bytes(root, name)?;
    if serde_json::from_slice::<ContainerPreparation>(&bytes).is_ok() {
        return inspect_preparation_proof(root, name);
    }
    for source in entries {
        if canonical_random_temp_target(source).is_none()
            && canonical_temp_quarantine_binding(source)?.is_none()
        {
            continue;
        }
        let stat = fstatat_no_follow(root.directory.as_raw_fd(), &c_string(source)?)?;
        let expected = identity_from_stat(&stat);
        let is_directory = stat.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let coordinates = if is_directory {
            if canonical_random_temp_target(source).is_none() {
                continue;
            }
            deletion_quarantine_coordinates(source, &expected)
        } else {
            let target = bound_temp_source_target(source, &expected)?
                .context("missing preparation temp source namespace")?;
            temp_quarantine_coordinates(&target, source, &expected)
        };
        let Some(container) = coordinates
            .into_iter()
            .find(|container| preparation_proof_name(container) == name)
        else {
            continue;
        };
        if is_directory {
            inspect_private_quarantine_directory_read_only(root, source, &stat, &expected)?;
        } else {
            validate_private_regular_quarantine(&stat, &expected)?;
        }
        let proof = expected_preparation(source, &expected, &container)?;
        preparation_is_complete(root, &proof)?;
        return Ok(Some(proof));
    }
    bail!("partial preparation proof has no matching live source");
}

fn preparation_sentinel(
    proof: &ContainerPreparation,
    identity: FileIdentity,
) -> Result<QuarantineSentinel> {
    let mut sentinel = QuarantineSentinel {
        source: proof.source.clone(),
        expected: proof.expected.clone(),
        container: identity,
        checksum: String::new(),
    };
    sentinel.checksum = sentinel.checksum()?;
    Ok(sentinel)
}

// A preparation proof authorizes only a private empty slot, or an exact prefix
// of its canonical sentinel. It never authorizes payloads or other entries.
fn inspect_prepared_slot(root: &SafeRoot, proof: &ContainerPreparation) -> Result<()> {
    let name = OsStr::from_bytes(&proof.container);
    if !root.direct_child_exists(name)? {
        return Ok(());
    }
    preparation_is_complete(root, proof)?;
    let directory = private_slot(root.directory.as_raw_fd(), &c_string(name)?, false)?;
    let slot = SafeRoot {
        path: root.path().join(name),
        identity: identity_from_stat(&fstat(directory.as_raw_fd())?),
        directory: Arc::new(directory),
        policy: RootPolicy::OwnerPrivate,
        parent: Some(Arc::new(root.clone())),
    };
    let names = slot.direct_child_names_bounded(1)?;
    let sentinel_name = quarantine_sentinel_name(name);
    if names.iter().any(|name| name != sentinel_name) {
        bail!("preparing quarantine container contains unexpected entries");
    }
    if !names.is_empty() {
        let (bytes, _, links) = read_quarantine_proof_bytes(&slot, OsStr::new(sentinel_name))?;
        if links != 1
            || !serde_json::to_vec(&preparation_sentinel(proof, slot.identity.clone())?)?
                .starts_with(&bytes)
        {
            bail!("preparing quarantine sentinel is not an authorized prefix");
        }
    }
    slot.verify()?;
    root.verify()
}

fn remove_preparation_proof(root: &SafeRoot, proof: &ContainerPreparation) -> Result<()> {
    let name = preparation_proof_name(OsStr::from_bytes(&proof.container));
    preparation_is_complete(root, proof)?;
    if unsafe { libc::unlinkat(root.directory.as_raw_fd(), c_string(&name)?.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to remove preparation proof");
    }
    root.sync_directory_fenced()
}

pub(crate) fn is_container_preparation_proof(root: &SafeRoot, name: &OsStr) -> Result<bool> {
    if !is_preparation_proof_name(name) {
        return Ok(false);
    }
    let Some(proof) = inspect_preparation_proof_with_entries(
        root,
        name,
        &root.direct_child_names_bounded(MAX_TREE_ENTRIES)?,
    )?
    else {
        return Ok(false);
    };
    inspect_prepared_slot(root, &proof)?;
    Ok(true)
}

#[cfg(test)]
thread_local! {
    static SAFE_STATE_TEST_RENAME_NOREPLACE_ERRNO: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    static SAFE_STATE_TEST_AFTER_CONTAINER_PREPARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static SAFE_STATE_TEST_CONTAINER_PREPARATION_CRASH: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static SAFE_STATE_TEST_CONTAINER_CLEANUP_CHECKPOINT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn interrupt_quarantine_container_preparation(phase: &'static str) {
    SAFE_STATE_TEST_CONTAINER_PREPARATION_CRASH.with(|slot| slot.set(Some(phase)));
}

fn container_preparation_checkpoint(_phase: &str) -> Result<()> {
    #[cfg(test)]
    if SAFE_STATE_TEST_CONTAINER_PREPARATION_CRASH.with(|slot| slot.get() == Some(_phase)) {
        SAFE_STATE_TEST_CONTAINER_PREPARATION_CRASH.with(|slot| slot.set(None));
        bail!("injected quarantine preparation interruption at {_phase}");
    }
    Ok(())
}

fn container_cleanup_checkpoint(_phase: &str) -> Result<()> {
    #[cfg(test)]
    if SAFE_STATE_TEST_CONTAINER_CLEANUP_CHECKPOINT.with(|slot| slot.get() == Some(_phase)) {
        SAFE_STATE_TEST_CONTAINER_CLEANUP_CHECKPOINT.with(|slot| slot.set(None));
        bail!("injected quarantine cleanup interruption at {_phase}");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn interrupt_after_quarantine_container_prepare() {
    SAFE_STATE_TEST_AFTER_CONTAINER_PREPARE.with(|slot| slot.set(true));
}

#[cfg(test)]
pub(crate) fn interrupt_quarantine_container_cleanup(after_rmdir: bool) {
    SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH.with(|slot| slot.set(Some(after_rmdir)));
}

#[cfg(test)]
pub(crate) struct RenameNoreplaceErrnoGuard(Option<i32>);

#[cfg(test)]
pub(crate) fn inject_rename_noreplace_errno(errno: i32) -> RenameNoreplaceErrnoGuard {
    RenameNoreplaceErrnoGuard(
        SAFE_STATE_TEST_RENAME_NOREPLACE_ERRNO.with(|slot| slot.replace(Some(errno))),
    )
}

#[cfg(test)]
impl Drop for RenameNoreplaceErrnoGuard {
    fn drop(&mut self) {
        SAFE_STATE_TEST_RENAME_NOREPLACE_ERRNO.with(|slot| slot.set(self.0));
    }
}

fn is_rename_noreplace_unsupported(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|error| matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)))
}

fn rename_noreplace_between(
    source_fd: RawFd,
    source: &std::ffi::CStr,
    destination_fd: RawFd,
    destination: &std::ffi::CStr,
) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(errno) = SAFE_STATE_TEST_RENAME_NOREPLACE_ERRNO.with(|slot| slot.get()) {
        return Err(std::io::Error::from_raw_os_error(errno));
    }
    if unsafe {
        libc::renameat2(
            source_fd,
            source.as_ptr(),
            destination_fd,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[derive(serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct QuarantineSentinel {
    source: Vec<u8>,
    expected: FileIdentity,
    container: FileIdentity,
    checksum: String,
}

impl QuarantineSentinel {
    fn checksum(&self) -> Result<String> {
        Ok(crate::artifacts::state_auth::sha256_hex(
            &serde_json::to_vec(&(
                "MACO\0quarantine-sentinel\0v1\0",
                &self.source,
                &self.expected,
                &self.container,
            ))?,
        ))
    }
}

struct QuarantineContainer {
    root: SafeRoot,
    sentinel: QuarantineSentinel,
    payload: Option<libc::stat>,
    cleanup_authorized: bool,
}

fn empty_container_proof_name(name: &OsStr, sentinel: &QuarantineSentinel) -> OsString {
    let prefix = if uses_legacy_quarantine_protocol(name) {
        LEGACY_EMPTY_CONTAINER_PROOF_PREFIX
    } else {
        EMPTY_CONTAINER_PROOF_PREFIX
    };
    OsString::from(format!(
        "{prefix}{}.{}.{:016x}.{:016x}",
        quarantine_coordinate_digest(name),
        sentinel.checksum,
        sentinel.container.device,
        sentinel.container.file
    ))
}

// A hard link to the already durable sentinel is an atomic proof publication:
// there is no partially written authorization file to recover. The name binds
// it to the container coordinate; the canonical sentinel binds source/payload
// and container identities. Only this exact, verified empty slot may be removed.
struct EmptyContainerProof {
    sentinel: QuarantineSentinel,
    identity: FileIdentity,
    container_name: Option<OsString>,
}

fn read_quarantine_proof_bytes(
    root: &SafeRoot,
    name: &OsStr,
) -> Result<(Vec<u8>, FileIdentity, u64)> {
    read_quarantine_proof_bytes_with_sync(root, name, false)
}

fn read_quarantine_proof_bytes_with_sync(
    root: &SafeRoot,
    name: &OsStr,
    sync_file: bool,
) -> Result<(Vec<u8>, FileIdentity, u64)> {
    let cname = c_string(name)?;
    let fd = unsafe {
        libc::openat(
            root.directory.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open quarantine proof");
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let before = fstat(file.as_raw_fd())?;
    if before.st_mode & libc::S_IFMT != libc::S_IFREG
        || before.st_mode & 0o7777 != 0o600
        || before.st_uid != unsafe { libc::geteuid() }
        || !(1..=2).contains(&before.st_nlink)
        || before.st_size > 4096
    {
        bail!("unsafe quarantine sentinel/proof");
    }
    let mount = linux_mount_identity_for_fd(root.directory.as_raw_fd())?.mount_id;
    verify_linux_mount_at(
        root.directory.as_raw_fd(),
        &cname,
        &before,
        mount,
        "quarantine proof",
    )?;
    let mut bytes = Vec::new();
    (&file).take(4097).read_to_end(&mut bytes)?;
    if sync_file {
        file.sync_all().context("failed to sync quarantine proof")?;
    }
    let after = fstat(file.as_raw_fd())?;
    let rebound = fstatat_no_follow(root.directory.as_raw_fd(), &cname)?;
    if bytes.len() > 4096
        || identity_from_stat(&before) != identity_from_stat(&after)
        || identity_from_stat(&before) != identity_from_stat(&rebound)
        || before.st_size != after.st_size
        || before.st_nlink != after.st_nlink
        || before.st_mode != after.st_mode
        || before.st_uid != after.st_uid
        || before.st_mtime != after.st_mtime
        || before.st_mtime_nsec != after.st_mtime_nsec
        || before.st_ctime != after.st_ctime
        || before.st_ctime_nsec != after.st_ctime_nsec
        || rebound.st_mode != after.st_mode
        || rebound.st_nlink != after.st_nlink
        || rebound.st_size != after.st_size
    {
        bail!("quarantine proof changed during read");
    }
    Ok((
        bytes,
        identity_from_stat(&before),
        unsigned_to_u64(before.st_nlink),
    ))
}

fn read_quarantine_sentinel(
    root: &SafeRoot,
    name: &OsStr,
) -> Result<(QuarantineSentinel, FileIdentity, u64)> {
    let (bytes, identity, links) = read_quarantine_proof_bytes(root, name)?;
    let sentinel: QuarantineSentinel = serde_json::from_slice(&bytes)?;
    if serde_json::to_vec(&sentinel)? != bytes || sentinel.checksum != sentinel.checksum()? {
        bail!("invalid quarantine proof checksum or encoding");
    }
    validate_single_component(OsStr::from_bytes(&sentinel.source))?;
    Ok((sentinel, identity, links))
}

fn inspect_empty_container_proof(
    root: &SafeRoot,
    name: &OsStr,
    entries: &[OsString],
) -> Result<Option<EmptyContainerProof>> {
    let Some(prefix) = empty_container_proof_prefix(name) else {
        return Ok(None);
    };
    let (sentinel, identity, links) = read_quarantine_sentinel(root, name)?;
    let mut container_name = None;
    for candidate in entries {
        if empty_container_proof_name(candidate, &sentinel) != name {
            continue;
        }
        if fstatat_optional_no_follow(root.directory.as_raw_fd(), &c_string(candidate)?)?.is_none()
        {
            continue;
        }
        if container_name.is_some() {
            bail!("ambiguous empty-container proof");
        }
        let directory = private_slot(root.directory.as_raw_fd(), &c_string(candidate)?, false)?;
        if identity_from_stat(&fstat(directory.as_raw_fd())?) != sentinel.container {
            bail!("empty-container proof identity mismatch");
        }
        let mut budget = TreeBudget {
            remaining_entries: 1,
        };
        let entries = directory_entries(directory.as_raw_fd(), &mut budget)?;
        let sentinel_name = quarantine_sentinel_name(candidate);
        if entries.iter().any(|entry| entry != sentinel_name) {
            bail!("cleanup-authorized container is not empty");
        }
        if entries.is_empty() {
            if links != 1 {
                bail!("empty-container proof has unexpected links");
            }
        } else {
            let stat =
                fstatat_no_follow(directory.as_raw_fd(), &c_string(OsStr::new(sentinel_name))?)?;
            if identity_from_stat(&stat) != identity || links != 2 {
                bail!("cleanup proof does not match linked sentinel");
            }
        }
        container_name = Some(candidate.clone());
    }
    if container_name.is_none() {
        // No coordinate may be reconstructed from an unbound filename. Verify
        // its canonical hash/identity suffix and the absence of its slot.
        let text = name.to_str().context("non-UTF-8 cleanup proof")?;
        let suffix = format!(
            ".{}.{:016x}.{:016x}",
            sentinel.checksum, sentinel.container.device, sentinel.container.file
        );
        let hash = text
            .strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(&suffix))
            .context("malformed cleanup proof name")?;
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || links != 1
        {
            bail!("invalid orphan cleanup proof");
        }
    }
    root.verify()?;
    Ok(Some(EmptyContainerProof {
        sentinel,
        identity,
        container_name,
    }))
}

/// Read-only recognition used by artifact inventory and migration preflight.
pub(crate) fn is_empty_container_cleanup_proof(root: &SafeRoot, name: &OsStr) -> Result<bool> {
    if empty_container_proof_prefix(name).is_none() {
        return Ok(false);
    }
    Ok(inspect_empty_container_proof(
        root,
        name,
        &root.direct_child_names_bounded(MAX_TREE_ENTRIES)?,
    )?
    .is_some())
}

fn remove_empty_container_proof(root: &SafeRoot, name: &OsStr, entries: &[OsString]) -> Result<()> {
    let proof = inspect_empty_container_proof(root, name, entries)?
        .context("missing empty-container proof")?;
    if let Some(container) = proof.container_name {
        let slot =
            open_container_with_entries(root, &container, None, &proof.sentinel.expected, entries)?;
        return remove_empty_container(root, &container, slot);
    }
    let stat = fstatat_no_follow(root.directory.as_raw_fd(), &c_string(name)?)?;
    validate_private_regular_quarantine(&stat, &proof.identity)?;
    if unsafe { libc::unlinkat(root.directory.as_raw_fd(), c_string(name)?.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to remove completed cleanup proof");
    }
    root.sync_directory_fenced()
}

// A terminal preparation uses the first quarantine coordinate as its source.
// Validate the real payload identity, and the original coordinate binding when
// that source is itself an exclusive-slot wrapper.
fn inspect_terminal_preparation_source<F>(
    quarantine: &SafeRoot,
    source: &OsStr,
    coordinate: &F,
) -> Result<Option<FileIdentity>>
where
    F: Fn(&OsStr, &FileIdentity) -> Result<OsString>,
{
    let Some(payload) = inspect_quarantine_payload_root(quarantine, source)? else {
        return Ok(None);
    };
    let expected = payload.identity().clone();
    let stat = fstatat_no_follow(quarantine.directory.as_raw_fd(), &c_string(source)?)?;
    if identity_from_stat(&stat) != expected {
        let slot = open_container(quarantine, source, None, &expected)?;
        if coordinate(OsStr::from_bytes(&slot.sentinel.source), &expected)?.as_os_str() != source {
            bail!("terminal preparation source quarantine namespace mismatch");
        }
    }
    Ok(Some(expected))
}

// A complete terminal sentinel replaces the preparation proof before the
// payload move. It remains deletion authority on either side of that move.
fn recover_terminal_directory_quarantine<F>(
    source_root: &SafeRoot,
    quarantine: &SafeRoot,
    name: &OsStr,
    binding: &DeletionQuarantineBinding,
    coordinate: &F,
) -> Result<()>
where
    F: Fn(&OsStr, &FileIdentity) -> Result<OsString>,
{
    if quarantined_direct_child_cleanup_name(&binding.source, &binding.identity)?.as_os_str()
        != name
    {
        bail!("terminal deletion is outside its derived cleanup coordinate");
    }
    let terminal = open_container(quarantine, name, Some(&binding.source), &binding.identity)?;
    if quarantine.direct_child_exists(&binding.source)? {
        let preceding = open_container(quarantine, &binding.source, None, &binding.identity)?;
        let original = OsStr::from_bytes(&preceding.sentinel.source);
        if coordinate(original, &binding.identity)? != binding.source
            || source_root.direct_child_exists(original)?
            || preceding.payload.is_some() == terminal.payload.is_some()
        {
            bail!("terminal deletion has an unbound or ambiguous preceding container");
        }
    }
    remove_quarantined_direct_child_tree_linux(
        quarantine,
        &binding.source,
        &binding.identity,
        TreeLinkPolicy::RejectLinksAndSpecialFiles,
    )?;
    Ok(())
}

/// Mutation-only recovery for cross-root directory quarantine. The caller must
/// hold the source family's exclusive lock and supply its stable coordinate
/// derivation. Partial proofs are reconstructed from live source identities,
/// never trusted as deletion authority for a container.
pub(crate) fn recover_directory_quarantine_proofs<F>(
    source_root: &SafeRoot,
    quarantine: &SafeRoot,
    coordinate: F,
) -> Result<()>
where
    F: Fn(&OsStr, &FileIdentity) -> Result<OsString>,
{
    source_root.verify()?;
    quarantine.verify()?;
    let entries = quarantine.direct_child_names_bounded(MAX_TREE_ENTRIES)?;
    let mut source_entries = None;
    for name in &entries {
        if !quarantine.direct_child_exists(name)? {
            continue;
        }
        if let Some(binding) = deletion_quarantine_binding(name)? {
            // Proof-bearing transactions retain their existing recovery path.
            // Only a complete sentinel can authorize a proof-free terminal slot.
            if !quarantine.direct_child_exists(preparation_proof_name(name))? {
                let child = quarantine.bind_existing_direct_child_directory(name)?;
                let slot = SafeRoot::open_existing(child.path())?;
                if slot.direct_child_exists(quarantine_sentinel_name(name))? {
                    recover_terminal_directory_quarantine(
                        source_root,
                        quarantine,
                        name,
                        &binding,
                        &coordinate,
                    )?;
                    continue;
                }
            }
        }
        if let Some(proof) = inspect_empty_container_proof(quarantine, name, &entries)? {
            let source = OsStr::from_bytes(&proof.sentinel.source);
            let container = coordinate(source, &proof.sentinel.expected)?;
            if source_root.direct_child_exists(source)? {
                bail!("directory cleanup proof has an occupied source coordinate");
            }
            if empty_container_proof_name(&container, &proof.sentinel) == *name {
                // Removing the first wrapper can be interrupted after its
                // payload has moved to the deterministic deletion coordinate.
                // Keep its authorization until that transaction also finishes.
                remove_quarantined_direct_child_tree_linux(
                    quarantine,
                    &container,
                    &proof.sentinel.expected,
                    TreeLinkPolicy::RejectLinksAndSpecialFiles,
                )?;
            } else {
                // A terminal cleanup wrapper records the preceding quarantine
                // coordinate as its source. It must already be absent, and
                // this proof can authorize only an empty terminal slot.
                let cleanup =
                    quarantined_direct_child_cleanup_name(source, &proof.sentinel.expected)?;
                if empty_container_proof_name(&cleanup, &proof.sentinel) != *name
                    || quarantine.direct_child_exists(source)?
                {
                    bail!("directory cleanup proof has an unbound terminal coordinate");
                }
                remove_empty_container_proof(quarantine, name, &entries)?;
            }
            continue;
        }
        if !is_preparation_proof_name(name) {
            continue;
        }
        let (bytes, _, _) = read_quarantine_proof_bytes(quarantine, name)?;
        let proof = if serde_json::from_slice::<ContainerPreparation>(&bytes).is_ok() {
            inspect_preparation_proof(quarantine, name)?.context("preparation proof")?
        } else {
            if source_entries.is_none() {
                source_entries = Some(source_root.direct_child_names_bounded(MAX_TREE_ENTRIES)?);
            }
            let sources = source_entries.as_ref().expect("enumerated live sources");
            let mut found = None;
            for source in sources {
                let stat =
                    fstatat_no_follow(source_root.directory.as_raw_fd(), &c_string(source)?)?;
                if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                    continue;
                }
                let expected = identity_from_stat(&stat);
                let container = coordinate(source, &expected)?;
                if preparation_proof_name(&container) != *name {
                    continue;
                }
                if found.is_some() {
                    bail!("ambiguous partial directory preparation proof");
                }
                found = Some(expected_preparation(source, &expected, &container)?);
            }
            // Stage two isolates the verified first quarantine wrapper, not
            // a live run in the family root. Reconstruct partial bytes from
            // its payload binding and the terminal deletion coordinate.
            for source in &entries {
                if !quarantine.direct_child_exists(source)? {
                    continue;
                }
                let stat = fstatat_no_follow(quarantine.directory.as_raw_fd(), &c_string(source)?)?;
                if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                    continue;
                }
                let Some(expected) =
                    inspect_terminal_preparation_source(quarantine, source, &coordinate)?
                else {
                    continue;
                };
                let container = quarantined_direct_child_cleanup_name(source, &expected)?;
                if preparation_proof_name(&container) != *name {
                    continue;
                }
                if found.is_some() {
                    bail!("ambiguous partial directory preparation proof");
                }
                found = Some(expected_preparation(source, &expected, &container)?);
            }
            found.context("partial directory preparation proof has no matching live source")?
        };
        let source = OsStr::from_bytes(&proof.source);
        let container = OsStr::from_bytes(&proof.container);
        let terminal = quarantined_direct_child_cleanup_name(source, &proof.expected)?.as_os_str()
            == container;
        if terminal {
            if inspect_terminal_preparation_source(quarantine, source, &coordinate)?.as_ref()
                != Some(&proof.expected)
            {
                bail!("terminal preparation source payload identity mismatch");
            }
        } else if coordinate(source, &proof.expected)?.as_os_str() == container {
            let stat = fstatat_no_follow(source_root.directory.as_raw_fd(), &c_string(source)?)?;
            inspect_private_quarantine_directory_read_only(
                source_root,
                source,
                &stat,
                &proof.expected,
            )?;
        } else {
            bail!("directory preparation proof namespace mismatch");
        }
        preparation_is_complete(quarantine, &proof)?;
        inspect_prepared_slot(quarantine, &proof)?;
        if !quarantine.direct_child_exists(container)? {
            remove_preparation_proof(quarantine, &proof)?;
        }
        if terminal {
            remove_quarantined_direct_child_tree_linux(
                quarantine,
                source,
                &proof.expected,
                TreeLinkPolicy::RejectLinksAndSpecialFiles,
            )?;
        }
    }
    source_root.verify()?;
    quarantine.verify()
}

fn finish_container_cleanup_for_name(
    root: &SafeRoot,
    name: &OsStr,
    expected: &FileIdentity,
) -> Result<bool> {
    let mut removed = false;
    let cleanup = quarantined_direct_child_cleanup_name(name, expected)?;
    let entries = root.direct_child_names_bounded(MAX_TREE_ENTRIES)?;
    for proof_name in &entries {
        if let Some(proof) = inspect_empty_container_proof(root, proof_name, &entries)? {
            if proof.sentinel.expected == *expected
                && [name, cleanup.as_os_str()].iter().any(|coordinate| {
                    empty_container_proof_name(coordinate, &proof.sentinel) == *proof_name
                })
            {
                remove_empty_container_proof(root, proof_name, &entries)?;
                removed = true;
            }
        }
    }
    Ok(removed)
}

fn missing_deletion_coordinate(
    root: &SafeRoot,
    source: &OsStr,
) -> Result<Option<(OsString, FileIdentity)>> {
    let entries = root.direct_child_names_bounded(MAX_TREE_ENTRIES)?;
    let mut found = None;
    for name in &entries {
        let evidence = if let Some(binding) = deletion_quarantine_binding(name)? {
            (binding.source.as_os_str() == source).then(|| (name.clone(), binding.identity))
        } else if let Some(proof) = inspect_empty_container_proof(root, name, &entries)? {
            if proof.sentinel.source != source.as_bytes() {
                continue;
            }
            let coordinate = deletion_quarantine_coordinates(source, &proof.sentinel.expected)
                .into_iter()
                .find(|coordinate| {
                    proof
                        .container_name
                        .as_ref()
                        .is_none_or(|actual| actual == coordinate)
                        && empty_container_proof_name(coordinate, &proof.sentinel) == *name
                });
            if coordinate.is_none() && proof.container_name.is_none() {
                bail!("orphan direct deletion proof is outside its source namespace");
            }
            coordinate.map(|coordinate| (coordinate, proof.sentinel.expected))
        } else {
            None
        };
        if let Some(evidence) = evidence {
            if found.as_ref().is_some_and(|existing| existing != &evidence) {
                bail!("ambiguous missing-source deletion evidence");
            }
            found = Some(evidence);
        }
    }
    Ok(found)
}

fn finish_orphaned_direct_deletion(
    root: &SafeRoot,
    source: &OsStr,
    container: &OsStr,
    expected: &FileIdentity,
) -> Result<bool> {
    let entries = root.direct_child_names_bounded(MAX_TREE_ENTRIES)?;
    for name in &entries {
        let Some(proof) = inspect_empty_container_proof(root, name, &entries)? else {
            continue;
        };
        if proof.sentinel.expected != *expected
            || proof.sentinel.source != source.as_bytes()
            || empty_container_proof_name(container, &proof.sentinel) != *name
        {
            continue;
        }
        if proof.container_name.is_some()
            || fstatat_optional_no_follow(root.directory.as_raw_fd(), &c_string(source)?)?.is_some()
            || fstatat_optional_no_follow(root.directory.as_raw_fd(), &c_string(container)?)?
                .is_some()
        {
            bail!("orphan deletion proof has an occupied coordinate");
        }
        remove_empty_container_proof(root, name, &entries)?;
        return Ok(true);
    }
    Ok(false)
}

fn private_slot(parent_fd: RawFd, name: &std::ffi::CStr, create: bool) -> Result<File> {
    if create && unsafe { libc::mkdirat(parent_fd, name.as_ptr(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to exclusively reserve quarantine slot");
    }
    let file = openat_directory(parent_fd, name)?;
    let stat = fstat(file.as_raw_fd())?;
    let parent = fstat(parent_fd)?;
    let mount = linux_mount_identity_for_fd(parent_fd)?.mount_id;
    if stat.st_uid != unsafe { libc::geteuid() }
        || stat.st_mode & 0o777 != 0o700
        || stat.st_dev != parent.st_dev
    {
        bail!("quarantine slot is not owner-private on the parent filesystem");
    }
    verify_linux_mount_for_fd(file.as_raw_fd(), mount, "quarantine slot")?;
    let rebound = fstatat_no_follow(parent_fd, name)?;
    if identity_from_stat(&rebound) != identity_from_stat(&stat) {
        bail!("quarantine slot changed while opening");
    }
    verify_linux_mount_at(parent_fd, name, &rebound, mount, "quarantine slot binding")?;
    if create {
        let mut budget = TreeBudget {
            remaining_entries: 1,
        };
        if !directory_entries_until(file.as_raw_fd(), &mut budget, None)?.is_empty() {
            bail!("new quarantine slot is not empty");
        }
    }
    Ok(file)
}

fn prepare_container(
    root: &SafeRoot,
    name: &OsStr,
    source: &OsStr,
    expected: &FileIdentity,
) -> Result<QuarantineContainer> {
    validate_single_component(name)?;
    validate_single_component(source)?;
    let proof_name = preparation_proof_name(name);
    let proof = expected_preparation(source, expected, name)?;
    let mut resuming = root.direct_child_exists(&proof_name)?;
    if resuming && !preparation_is_complete(root, &proof)? {
        remove_preparation_proof(root, &proof)?;
        resuming = false;
    }
    if !resuming {
        if root.direct_child_exists(name)? {
            bail!("refusing to authorize an existing unverified quarantine slot");
        }
        root.verify()?;
        let fd = unsafe {
            libc::openat(
                root.directory.as_raw_fd(),
                c_string(&proof_name)?.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to create preparation proof");
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        #[cfg(test)]
        container_preparation_checkpoint("after proof creation")?;
        let canonical = serde_json::to_vec(&proof)?;
        #[cfg(test)]
        {
            file.write_all(&canonical[..canonical.len() / 2])?;
            container_preparation_checkpoint("partial proof")?;
            file.write_all(&canonical[canonical.len() / 2..])?;
        }
        #[cfg(not(test))]
        file.write_all(&canonical)?;
        file.sync_all()?;
        root.sync_directory_fenced()?;
    } else {
        // The previous writer may have finished the JSON but stopped before
        // either fsync. Make the authorization durable before creating a slot.
        let (_, identity, _) = read_quarantine_proof_bytes(root, &proof_name)?;
        let file = open_regular_file_at(root, &proof_name, false)?;
        if identity_from_stat(&fstat(file.as_raw_fd())?) != identity {
            bail!("preparation proof changed before sync");
        }
        file.sync_all()?;
        root.sync_directory_fenced()?;
    }
    if !preparation_is_complete(root, &proof)? {
        bail!("preparation proof is incomplete before mkdir");
    }
    container_preparation_checkpoint("after authorization")?;
    let cname = c_string(name)?;
    let directory = private_slot(
        root.directory.as_raw_fd(),
        &cname,
        !resuming || !root.direct_child_exists(name)?,
    )?;
    container_preparation_checkpoint("after mkdir")?;
    complete_container_preparation(root, name, directory, &proof)
}

fn complete_container_preparation(
    root: &SafeRoot,
    name: &OsStr,
    directory: File,
    proof: &ContainerPreparation,
) -> Result<QuarantineContainer> {
    inspect_prepared_slot(root, proof)?;
    let identity = identity_from_stat(&fstat(directory.as_raw_fd())?);
    let sentinel = preparation_sentinel(proof, identity.clone())?;
    let bytes = serde_json::to_vec(&sentinel)?;
    let slot = SafeRoot {
        path: root.path().join(name),
        identity,
        directory: Arc::new(directory),
        policy: RootPolicy::OwnerPrivate,
        parent: Some(Arc::new(root.clone())),
    };
    slot.verify()?;
    let sentinel_name = OsStr::new(quarantine_sentinel_name(name));
    let sentinel_c = c_string(sentinel_name)?;
    let existed = fstatat_optional_no_follow(slot.directory.as_raw_fd(), &sentinel_c)?;
    let fd = unsafe {
        libc::openat(
            slot.directory.as_raw_fd(),
            sentinel_c.as_ptr(),
            libc::O_WRONLY
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK
                | if existed.is_some() {
                    0
                } else {
                    libc::O_CREAT | libc::O_EXCL
                },
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to reserve quarantine sentinel");
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let opened = fstat(file.as_raw_fd())?;
    validate_private_regular_quarantine(&opened, &identity_from_stat(&opened))?;
    if existed
        .as_ref()
        .is_some_and(|stat| identity_from_stat(stat) != identity_from_stat(&opened))
    {
        bail!("preparation sentinel changed while opening");
    }
    let (prefix, prefix_identity, links) = read_quarantine_proof_bytes(&slot, sentinel_name)?;
    if prefix_identity != identity_from_stat(&opened) || links != 1 || !bytes.starts_with(&prefix) {
        bail!("preparation sentinel changed before completion");
    }
    container_preparation_checkpoint("after sentinel creation")?;
    #[cfg(test)]
    if SAFE_STATE_TEST_CONTAINER_PREPARATION_CRASH
        .with(|slot| slot.get() == Some("partial sentinel"))
    {
        file.write_all(&bytes[..bytes.len() / 2])?;
        file.sync_all()?;
        container_preparation_checkpoint("partial sentinel")?;
    }
    file.write_all(&bytes)?;
    file.set_len(u64::try_from(bytes.len())?)?;
    file.sync_all()?;
    slot.directory.sync_all()?;
    sync_directory(root)?;
    slot.verify()?;
    let (checked, checked_identity, links) = read_quarantine_sentinel(&slot, sentinel_name)?;
    if checked.checksum != sentinel.checksum
        || checked_identity != identity_from_stat(&opened)
        || links != 1
    {
        bail!("completed preparation sentinel changed");
    }
    container_preparation_checkpoint("after sentinel sync")?;
    remove_preparation_proof(root, proof)?;
    #[cfg(test)]
    if SAFE_STATE_TEST_AFTER_CONTAINER_PREPARE.with(|slot| slot.replace(false)) {
        bail!("injected interruption after durable quarantine container preparation");
    }
    Ok(QuarantineContainer {
        root: slot,
        sentinel,
        payload: None,
        cleanup_authorized: false,
    })
}

fn open_container(
    root: &SafeRoot,
    name: &OsStr,
    source: Option<&OsStr>,
    expected: &FileIdentity,
) -> Result<QuarantineContainer> {
    validate_single_component(name)?;
    if let Some(source) = source {
        validate_single_component(source)?;
    }
    // Normal slots need only their known coordinate. Enumerate the parent only
    // for cleanup recovery after its sentinel has already been unlinked.
    let entries = if !root.direct_child_exists(preparation_proof_name(name))?
        && root.direct_child_exists(name)?
        && !SafeRoot::open_existing(root.path().join(name))?
            .direct_child_exists(quarantine_sentinel_name(name))?
    {
        root.direct_child_names_bounded(MAX_TREE_ENTRIES)?
    } else {
        vec![name.to_os_string()]
    };
    open_container_with_entries(root, name, source, expected, &entries)
}

fn open_container_with_entries(
    root: &SafeRoot,
    name: &OsStr,
    source: Option<&OsStr>,
    expected: &FileIdentity,
    entries: &[OsString],
) -> Result<QuarantineContainer> {
    validate_single_component(name)?;
    if let Some(source) = source {
        validate_single_component(source)?;
    }
    let directory = private_slot(root.directory.as_raw_fd(), &c_string(name)?, false)?;
    let proof_name = preparation_proof_name(name);
    if root.direct_child_exists(&proof_name)? {
        let proof = inspect_preparation_proof(root, &proof_name)?
            .context("missing preparation authorization")?;
        if proof.expected != *expected
            || proof.container != name.as_bytes()
            || source.is_some_and(|source| proof.source != source.as_bytes())
        {
            bail!("preparation authorization source/expected/container mismatch");
        }
        return complete_container_preparation(root, name, directory, &proof);
    }
    inspect_prepared_container(root, name, source, expected, entries, directory)
}

// A prepared slot can also be checked by read-only bootstrap classification.
fn inspect_prepared_container(
    root: &SafeRoot,
    name: &OsStr,
    source: Option<&OsStr>,
    expected: &FileIdentity,
    entries: &[OsString],
    directory: File,
) -> Result<QuarantineContainer> {
    let identity = identity_from_stat(&fstat(directory.as_raw_fd())?);
    let slot = SafeRoot {
        path: root.path().join(name),
        identity,
        directory: Arc::new(directory),
        policy: RootPolicy::OwnerPrivate,
        parent: Some(Arc::new(root.clone())),
    };
    let sentinel_name = quarantine_sentinel_name(name);
    let has_sentinel = slot.direct_child_exists(sentinel_name)?;
    let (sentinel, cleanup_authorized) = if has_sentinel {
        let (sentinel, identity, links) =
            read_quarantine_sentinel(&slot, OsStr::new(sentinel_name))?;
        let proof_name = empty_container_proof_name(name, &sentinel);
        let authorized = if root.direct_child_exists(&proof_name)? {
            let proof = inspect_empty_container_proof(root, &proof_name, entries)?
                .context("missing cleanup proof")?;
            if proof.identity != identity || links != 2 {
                bail!("cleanup proof/sentinel link mismatch");
            }
            true
        } else {
            if links != 1 {
                bail!("unexpected linked quarantine sentinel");
            }
            false
        };
        (sentinel, authorized)
    } else {
        let mut found = None;
        for proof_name in entries {
            if let Some(proof) = inspect_empty_container_proof(root, proof_name, entries)? {
                if proof.container_name.as_deref() == Some(name) {
                    if found.is_some() {
                        bail!("ambiguous container cleanup proofs");
                    }
                    found = Some(proof.sentinel);
                }
            }
        }
        (
            found.context("quarantine container has neither sentinel nor cleanup authorization")?,
            true,
        )
    };
    if sentinel.checksum != sentinel.checksum()?
        || sentinel.container != slot.identity
        || sentinel.expected != *expected
        || source.is_some_and(|name| sentinel.source != name.as_bytes())
    {
        bail!("quarantine sentinel source/expected/container binding mismatch");
    }
    validate_single_component(OsStr::from_bytes(&sentinel.source))?;
    let mut budget = TreeBudget {
        remaining_entries: 2,
    };
    let entries = directory_entries_until(slot.directory.as_raw_fd(), &mut budget, None)?;
    if (has_sentinel && !entries.iter().any(|name| name == sentinel_name))
        || (!has_sentinel && !entries.is_empty())
        || entries
            .iter()
            .any(|name| name != sentinel_name && name != PAYLOAD_ENTRY_NAME)
    {
        bail!("quarantine container contains unexpected entries");
    }
    let payload_name = c_string(OsStr::new(PAYLOAD_ENTRY_NAME))?;
    let payload = fstatat_optional_no_follow(slot.directory.as_raw_fd(), &payload_name)?;
    if let Some(stat) = &payload {
        if identity_from_stat(stat) != *expected {
            bail!("quarantine payload identity changed");
        }
        verify_linux_mount_at(
            slot.directory.as_raw_fd(),
            &payload_name,
            stat,
            linux_mount_identity_for_fd(root.directory.as_raw_fd())?.mount_id,
            "quarantine payload",
        )?;
    }
    slot.verify()?;
    root.verify()?;
    Ok(QuarantineContainer {
        root: slot,
        sentinel,
        payload,
        cleanup_authorized,
    })
}

fn move_into_container(
    source_root: &SafeRoot,
    source: &OsStr,
    slot: &QuarantineContainer,
    expected: &FileIdentity,
    directory: bool,
) -> Result<()> {
    if slot.payload.is_some() || slot.cleanup_authorized {
        bail!("quarantine container is populated or already authorized for cleanup");
    }
    source_root.verify()?;
    slot.root.verify()?;
    let source_c = c_string(source)?;
    let stat = fstatat_no_follow(source_root.directory.as_raw_fd(), &source_c)?;
    verify_linux_mount_at(
        source_root.directory.as_raw_fd(),
        &source_c,
        &stat,
        linux_mount_identity_for_fd(slot.root.directory.as_raw_fd())?.mount_id,
        "quarantine source before payload move",
    )?;
    if directory {
        validate_private_quarantine_directory(source_root, source, &stat, expected)?;
    } else {
        validate_private_regular_quarantine(&stat, expected)?;
    }
    let payload = c_string(OsStr::new(PAYLOAD_ENTRY_NAME))?;
    if fstatat_optional_no_follow(slot.root.directory.as_raw_fd(), &payload)?.is_some() {
        bail!("quarantine payload slot is occupied");
    }
    if unsafe {
        libc::renameat(
            source_root.directory.as_raw_fd(),
            source_c.as_ptr(),
            slot.root.directory.as_raw_fd(),
            payload.as_ptr(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error())
            .context("failed to move into exclusive quarantine slot");
    }
    let rebound = fstatat_no_follow(slot.root.directory.as_raw_fd(), &payload)?;
    if directory {
        validate_private_quarantine_directory(
            &slot.root,
            OsStr::new(PAYLOAD_ENTRY_NAME),
            &rebound,
            expected,
        )?;
    } else {
        validate_private_regular_quarantine(&rebound, expected)?;
    }
    verify_linux_mount_at(
        slot.root.directory.as_raw_fd(),
        &payload,
        &rebound,
        linux_mount_identity_for_fd(source_root.directory.as_raw_fd())?.mount_id,
        "moved quarantine payload",
    )?;
    if fstatat_optional_no_follow(source_root.directory.as_raw_fd(), &source_c)?.is_some() {
        bail!("quarantine source reappeared");
    }
    slot.root.sync_directory_fenced()?;
    source_root.sync_directory_fenced()
}

fn remove_empty_container(
    parent: &SafeRoot,
    name: &OsStr,
    slot: QuarantineContainer,
) -> Result<()> {
    let entries = [
        name.to_os_string(),
        empty_container_proof_name(name, &slot.sentinel),
    ];
    let checked = open_container_with_entries(
        parent,
        name,
        Some(OsStr::from_bytes(&slot.sentinel.source)),
        &slot.sentinel.expected,
        &entries,
    )?;
    if checked.payload.is_some() {
        bail!("refusing to remove quarantine container with a payload");
    }
    if checked.root.identity != slot.root.identity {
        bail!("quarantine container replaced before cleanup");
    }
    let proof_name = empty_container_proof_name(name, &checked.sentinel);
    let sentinel_name = quarantine_sentinel_name(name);
    let sentinel = c_string(OsStr::new(sentinel_name))?;
    if !checked.cleanup_authorized {
        if unsafe {
            libc::linkat(
                checked.root.directory.as_raw_fd(),
                sentinel.as_ptr(),
                parent.directory.as_raw_fd(),
                c_string(&proof_name)?.as_ptr(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error())
                .context("failed to publish empty-container cleanup authorization");
        }
        container_cleanup_checkpoint("after proof link")?;
    }
    let entries = [name.to_os_string(), proof_name.clone()];
    let proof = inspect_empty_container_proof(parent, &proof_name, &entries)?
        .context("cleanup proof disappeared")?;
    let (bytes, identity, _) = read_quarantine_proof_bytes_with_sync(parent, &proof_name, true)?;
    if identity != proof.identity || bytes != serde_json::to_vec(&checked.sentinel)? {
        bail!("cleanup proof changed before sync");
    }
    // An existing link may come from a crash before its parent was synced.
    // Re-establish durability on every retry before removing the sentinel.
    parent.sync_directory_fenced()?;
    container_cleanup_checkpoint("after proof sync")?;
    if checked.root.direct_child_exists(sentinel_name)? {
        if unsafe { libc::unlinkat(checked.root.directory.as_raw_fd(), sentinel.as_ptr(), 0) } != 0
        {
            return Err(std::io::Error::last_os_error())
                .context("failed to unlink quarantine sentinel");
        }
        checked.root.sync_directory_fenced()?;
    }
    #[cfg(test)]
    if SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH.with(|slot| slot.get() == Some(false)) {
        SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH.with(|slot| slot.set(None));
        bail!("injected crash after sentinel unlink");
    }
    let name = c_string(name)?;
    let rebound = fstatat_no_follow(parent.directory.as_raw_fd(), &name)?;
    if identity_from_stat(&rebound) != checked.root.identity {
        bail!("quarantine container changed before rmdir");
    }
    verify_linux_mount_at(
        parent.directory.as_raw_fd(),
        &name,
        &rebound,
        linux_mount_identity_for_fd(parent.directory.as_raw_fd())?.mount_id,
        "empty quarantine container",
    )?;
    if unsafe {
        libc::unlinkat(
            parent.directory.as_raw_fd(),
            name.as_ptr(),
            libc::AT_REMOVEDIR,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error())
            .context("failed to remove empty quarantine container");
    }
    parent.sync_directory_fenced()?;
    #[cfg(test)]
    if SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH.with(|slot| slot.get() == Some(true)) {
        SAFE_STATE_TEST_CONTAINER_CLEANUP_CRASH.with(|slot| slot.set(None));
        bail!("injected crash after empty-container rmdir");
    }
    // rmdir removed the only candidate from this inspection snapshot.
    remove_empty_container_proof(parent, &proof_name, &[])
}

pub(crate) fn prepared_directory_quarantine(
    root: &SafeRoot,
    source: &OsStr,
    name: &OsStr,
    expected: &FileIdentity,
) -> Result<bool> {
    // Worktree reconciliation calls this during read-only inspection too.
    // Validate incomplete preparation without repairing it until mutation.
    validate_single_component(source)?;
    validate_single_component(name)?;
    let proof_name = preparation_proof_name(name);
    if root.direct_child_exists(&proof_name)? {
        let proof = inspect_preparation_proof(root, &proof_name)?.context("preparation proof")?;
        if proof.source != source.as_bytes()
            || proof.expected != *expected
            || proof.container != name.as_bytes()
        {
            bail!("prepared directory authorization binding mismatch");
        }
        inspect_prepared_slot(root, &proof)?;
        return Ok(true);
    }
    // Ordinary source/quarantine collisions are not prepared containers. Leave
    // them for the caller's ambiguity check without opening or repairing them.
    let name_c = c_string(name)?;
    let parent_fd = root.directory.as_raw_fd();
    let Some(stat) = fstatat_optional_no_follow(parent_fd, &name_c)? else {
        return Ok(false);
    };
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        || stat.st_uid != unsafe { libc::geteuid() }
        || stat.st_mode & 0o777 != 0o700
        || stat.st_dev != fstat(parent_fd)?.st_dev
    {
        return Ok(false);
    }
    let mount = linux_mount_identity_for_fd(parent_fd)?.mount_id;
    verify_linux_mount_at(parent_fd, &name_c, &stat, mount, "prepared quarantine candidate")?;
    let directory = openat_directory(parent_fd, &name_c)?;
    if identity_from_stat(&fstat(directory.as_raw_fd())?) != identity_from_stat(&stat) {
        bail!("prepared quarantine candidate changed while opening");
    }
    verify_linux_mount_for_fd(directory.as_raw_fd(), mount, "prepared quarantine candidate")?;
    let candidate = SafeRoot {
        path: root.path().join(name),
        identity: identity_from_stat(&stat),
        directory: Arc::new(directory),
        policy: RootPolicy::OwnerPrivate,
        parent: Some(Arc::new(root.clone())),
    };
    if !candidate.direct_child_exists(quarantine_sentinel_name(name))? {
        return Ok(false);
    }
    let slot = open_container(root, name, Some(source), expected)?;
    Ok(slot.payload.is_none())
}

pub(crate) fn quarantine_directory_between(
    source_root: &SafeRoot,
    source: &OsStr,
    destination_root: &SafeRoot,
    destination: &OsStr,
    expected: &FileIdentity,
) -> Result<()> {
    validate_single_component(source)?;
    validate_single_component(destination)?;
    source_root.verify()?;
    destination_root.verify()?;
    let source_c = c_string(source)?;
    let destination_c = c_string(destination)?;
    let source_stat = fstatat_optional_no_follow(source_root.directory.as_raw_fd(), &source_c)?;
    let destination_stat =
        fstatat_optional_no_follow(destination_root.directory.as_raw_fd(), &destination_c)?;
    match (&source_stat, &destination_stat) {
        (Some(stat), Some(_)) => {
            validate_private_quarantine_directory(source_root, source, stat, expected)?;
            let slot = open_container(destination_root, destination, Some(source), expected)?;
            return move_into_container(source_root, source, &slot, expected, true);
        }
        (None, Some(_)) => {
            quarantined_payload_root(destination_root, destination, expected)?
                .context("quarantine payload missing")?;
            return Ok(());
        }
        (None, None) => bail!("directory quarantine source and destination are absent"),
        (Some(_), None) => {}
    }
    let stat = fstatat_no_follow(source_root.directory.as_raw_fd(), &source_c)?;
    validate_private_quarantine_directory(source_root, source, &stat, expected)?;
    match rename_noreplace_between(
        source_root.directory.as_raw_fd(),
        &source_c,
        destination_root.directory.as_raw_fd(),
        &destination_c,
    ) {
        Ok(()) => {
            let stat = fstatat_no_follow(destination_root.directory.as_raw_fd(), &destination_c)?;
            validate_private_quarantine_directory(destination_root, destination, &stat, expected)?;
            if fstatat_optional_no_follow(source_root.directory.as_raw_fd(), &source_c)?.is_some() {
                bail!("artifact quarantine source reappeared");
            }
            source_root.sync_directory_fenced()?;
            destination_root.sync_directory_fenced()
        }
        Err(ref error) if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
            let slot = prepare_container(destination_root, destination, source, expected)?;
            move_into_container(source_root, source, &slot, expected, true)
        }
        Err(error) => Err(error).context("failed no-replace directory quarantine"),
    }
}

pub(crate) fn validate_empty_quarantine_container(
    parent: &SafeRoot,
    source: &OsStr,
    name: &OsStr,
    expected: &FileIdentity,
) -> Result<()> {
    let slot = open_container(parent, name, Some(source), expected)?;
    if slot.root.identity() == expected || slot.payload.is_some() || slot.cleanup_authorized {
        bail!("quarantine slot is not an empty container prepared for the source");
    }
    Ok(())
}

// Returns the real payload root for lock binding and marker inspection. The
// caller's expected identity is always that of the payload, never the slot.
pub(crate) fn quarantined_payload_root(
    parent: &SafeRoot,
    name: &OsStr,
    expected: &FileIdentity,
) -> Result<Option<SafeRoot>> {
    validate_single_component(name)?;
    let stat = fstatat_no_follow(parent.directory.as_raw_fd(), &c_string(name)?)?;
    if identity_from_stat(&stat) == *expected {
        inspect_private_quarantine_directory_read_only(parent, name, &stat, expected)?;
        return SafeRoot::open_existing(parent.path().join(name)).map(Some);
    }
    let slot = open_container(parent, name, None, expected)?;
    if slot.payload.is_none() {
        return Ok(None);
    }
    let payload = slot.payload.as_ref().expect("checked payload");
    inspect_private_quarantine_directory_read_only(
        &slot.root,
        OsStr::new(PAYLOAD_ENTRY_NAME),
        payload,
        expected,
    )?;
    SafeRoot::open_existing(slot.root.path().join(PAYLOAD_ENTRY_NAME)).map(Some)
}

pub(crate) fn inspect_quarantine_payload_root(
    parent: &SafeRoot,
    name: &OsStr,
) -> Result<Option<SafeRoot>> {
    let proof_name = preparation_proof_name(name);
    if let Some(proof) = if parent.direct_child_exists(&proof_name)? {
        inspect_preparation_proof(parent, &proof_name)?
    } else {
        None
    } {
        inspect_prepared_slot(parent, &proof)?;
        return Ok(None);
    }
    let child = parent.bind_existing_direct_child_directory(name)?;
    let root = SafeRoot::open_existing(child.path())?;
    let sentinel_name = quarantine_sentinel_name(name);
    if root.direct_child_exists(sentinel_name)? {
        let (sentinel, _, _) = read_quarantine_sentinel(&root, OsStr::new(sentinel_name))?;
        return quarantined_payload_root(parent, name, &sentinel.expected);
    }
    let entries = parent.direct_child_names_bounded(MAX_TREE_ENTRIES)?;
    for proof_name in &entries {
        if let Some(proof) = inspect_empty_container_proof(parent, proof_name, &entries)? {
            if proof.container_name.as_deref() == Some(name) {
                return Ok(None);
            }
        }
    }
    let stat = fstatat_no_follow(parent.directory.as_raw_fd(), &c_string(name)?)?;
    inspect_private_quarantine_directory_read_only(parent, name, &stat, child.identity())?;
    Ok(Some(root))
}

fn unlink_quarantined_regular(
    root: &SafeRoot,
    name: &OsStr,
    expected: &FileIdentity,
) -> Result<()> {
    let cname = c_string(name)?;
    let stat = fstatat_no_follow(root.directory.as_raw_fd(), &cname)?;
    if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
        let slot = open_container(root, name, None, expected)?;
        if let Some(stat) = &slot.payload {
            validate_private_regular_quarantine(stat, expected)?;
            let payload = c_string(OsStr::new(PAYLOAD_ENTRY_NAME))?;
            if unsafe { libc::unlinkat(slot.root.directory.as_raw_fd(), payload.as_ptr(), 0) } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .context("failed to unlink regular quarantine payload");
            }
            slot.root.sync_directory_fenced()?;
        }
        remove_empty_container(root, name, slot)
    } else {
        validate_private_regular_quarantine(&stat, expected)?;
        if unsafe { libc::unlinkat(root.directory.as_raw_fd(), cname.as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to unlink regular quarantine");
        }
        root.sync_directory_fenced()
    }
}
