#[cfg(unix)]
fn open_existing_stable_private_file_at(
    root: &SafeRoot,
    file_name: &OsStr,
) -> Result<Option<File>> {
    let name = c_string(file_name)?;
    let fd = unsafe {
        libc::openat(
            root.directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(error).with_context(|| {
            format!(
                "failed to open existing stable lock file {}",
                root.path().join(file_name).display()
            )
        });
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata()?;
    ensure_regular_single_link_metadata(&root.path().join(file_name), &metadata)?;
    if metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        bail!(
            "existing stable lock file is not owner-private mode 0600: {}",
            root.path().join(file_name).display()
        );
    }
    Ok(Some(file))
}

#[cfg(not(unix))]
fn open_stable_private_file_at(
    root: &SafeRoot,
    file_name: &OsStr,
    _policy: LockFilePolicy,
) -> Result<File> {
    bail!(
        "handle-relative stable lock files are unsupported on this platform: {}",
        root.path().join(file_name).display()
    )
}

#[cfg(not(unix))]
fn open_existing_stable_private_file_at(
    root: &SafeRoot,
    file_name: &OsStr,
) -> Result<Option<File>> {
    bail!(
        "handle-relative existing lock files are unsupported on this platform: {}",
        root.path().join(file_name).display()
    )
}

#[cfg(unix)]
fn lock_file(file: &File, path: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("kernel state lock timeout overflowed")?;
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error)
                .with_context(|| format!("failed to acquire kernel lock {}", path.display()));
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out after {} seconds waiting for kernel state lock {}",
                timeout.as_secs(),
                path.display()
            );
        }
        thread::sleep(LOCK_RETRY_INTERVAL);
    }
}

#[cfg(unix)]
fn try_lock_file(file: &File, path: &Path, operation: KernelLockOperation) -> Result<()> {
    let operation = match operation {
        KernelLockOperation::Shared => libc::LOCK_SH,
        KernelLockOperation::Exclusive => libc::LOCK_EX,
    };
    if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
        bail!("kernel state lock is already held: {}", path.display());
    }
    Err(error).with_context(|| format!("failed to acquire kernel state lock {}", path.display()))
}

#[cfg(unix)]
fn try_lock_file_if_idle(file: &File, path: &Path) -> Result<bool> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
        return Ok(false);
    }
    Err(error).with_context(|| format!("failed to acquire kernel state lock {}", path.display()))
}

#[cfg(not(unix))]
fn try_lock_file(_file: &File, path: &Path, _operation: KernelLockOperation) -> Result<()> {
    bail!(
        "shared/exclusive cooperative kernel locks are unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(not(unix))]
fn try_lock_file_if_idle(_file: &File, path: &Path) -> Result<bool> {
    bail!(
        "exclusive cooperative kernel lock probing is unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(unix)]
fn unlock_file(file: &File) -> Result<()> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to release kernel lock");
    }
    Ok(())
}

#[cfg(windows)]
fn lock_file(file: &File, path: &Path, timeout: Duration) -> Result<()> {
    use windows_sys::Win32::{
        Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY},
        System::IO::OVERLAPPED,
    };
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let deadline = Instant::now()
        .checked_add(timeout)
        .context("kernel state lock timeout overflowed")?;
    loop {
        let result = unsafe {
            LockFileEx(
                file.as_raw_handle() as _,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut overlapped,
            )
        };
        if result != 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out after {} seconds waiting for kernel state lock {}",
                timeout.as_secs(),
                path.display()
            );
        }
        thread::sleep(LOCK_RETRY_INTERVAL);
    }
}

#[cfg(windows)]
fn unlock_file(file: &File) -> Result<()> {
    use windows_sys::Win32::{Storage::FileSystem::UnlockFileEx, System::IO::OVERLAPPED};
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let result = unsafe {
        UnlockFileEx(
            file.as_raw_handle() as _,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if result == 0 {
        return Err(std::io::Error::last_os_error()).context("failed to release kernel lock");
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn lock_file(_file: &File, path: &Path, _timeout: Duration) -> Result<()> {
    bail!("kernel state locks are unsupported: {}", path.display())
}

#[cfg(not(any(unix, windows)))]
fn unlock_file(_file: &File) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn atomic_replace_at(root: &SafeRoot, source: &OsStr, destination: &OsStr) -> Result<()> {
    let source_name = c_string(source)?;
    let destination_name = c_string(destination)?;
    if unsafe {
        libc::renameat(
            root.directory.as_raw_fd(),
            source_name.as_ptr(),
            root.directory.as_raw_fd(),
            destination_name.as_ptr(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to atomically replace {} with {}",
                root.path().join(destination).display(),
                root.path().join(source).display()
            )
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rename_noreplace_at(root: &SafeRoot, source: &OsStr, destination: &OsStr) -> Result<()> {
    let source_name = c_string(source)?;
    let destination_name = c_string(destination)?;
    if let Err(error) =
        rename_noreplace_fd(root.directory.as_raw_fd(), &source_name, &destination_name)
    {
        return Err(error).with_context(|| {
            format!(
                "failed atomic no-replace quarantine rename from {} to {}",
                root.path().join(source).display(),
                root.path().join(destination).display()
            )
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn rename_noreplace_fd(
    fd: RawFd,
    source: &std::ffi::CStr,
    destination: &std::ffi::CStr,
) -> std::io::Result<()> {
    rename_noreplace_between(fd, source, fd, destination)
}

#[cfg(target_os = "linux")]
fn quarantine_regular_file(
    root: &SafeRoot,
    source: &OsStr,
    quarantine: &OsStr,
    expected: &FileIdentity,
) -> Result<()> {
    let source_name = c_string(source)?;
    let quarantine_name = c_string(quarantine)?;
    let source_stat = fstatat_optional_no_follow(root.directory.as_raw_fd(), &source_name)?;
    let quarantine_stat = fstatat_optional_no_follow(root.directory.as_raw_fd(), &quarantine_name)?;
    match (source_stat, quarantine_stat) {
        (Some(stat), Some(_)) => {
            validate_private_regular_quarantine(&stat, expected)?;
            let slot = open_container(root, quarantine, Some(source), expected)?;
            move_into_container(root, source, &slot, expected, false)
        }
        (None, None) => bail!("state temp source and quarantine are both absent"),
        (None, Some(stat)) => {
            if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                let slot = open_container(root, quarantine, Some(source), expected)?;
                validate_private_regular_quarantine(
                    slot.payload
                        .as_ref()
                        .context("regular quarantine payload missing")?,
                    expected,
                )?;
            } else {
                validate_private_regular_quarantine(&stat, expected)?;
            }
            Ok(())
        }
        (Some(stat), None) => {
            validate_private_regular_quarantine(&stat, expected)?;
            if let Err(error) = rename_noreplace_at(root, source, quarantine) {
                if !is_rename_noreplace_unsupported(&error) {
                    return Err(error);
                }
                let slot = prepare_container(root, quarantine, source, expected)?;
                return move_into_container(root, source, &slot, expected, false);
            }
            let rebound = fstatat_no_follow(root.directory.as_raw_fd(), &quarantine_name)?;
            validate_private_regular_quarantine(&rebound, expected)?;
            if fstatat_optional_no_follow(root.directory.as_raw_fd(), &source_name)?.is_some() {
                bail!("state temp source name reappeared during quarantine");
            }
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn validate_private_regular_quarantine(stat: &libc::stat, expected: &FileIdentity) -> Result<()> {
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_nlink != 1
        || stat.st_uid != unsafe { libc::geteuid() }
        || stat.st_mode & 0o777 != 0o600
        || identity_from_stat(stat) != *expected
    {
        bail!("state temp quarantine is unsafe or changed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn component_checksum(name: &OsStr) -> String {
    stable_checksum(name.as_bytes())
}

#[cfg(unix)]
fn deletion_quarantine_name(name: &OsStr, identity: &FileIdentity) -> OsString {
    deletion_quarantine_name_with_prefix(DELETION_QUARANTINE_V2_PREFIX, name, identity)
}

#[cfg(unix)]
fn is_legacy_named_deletion_source(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let canonical_hex = |text: &str, width| {
        text.len() == width
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let fingerprint = if let Some(rest) = name.strip_prefix(".maco-quarantine-v1-") {
        let Some((id, fingerprint)) = rest.split_once('-') else {
            return false;
        };
        if !canonical_hex(id, 16) {
            return false;
        }
        fingerprint
    } else if let Some(fingerprint) = name
        .strip_prefix(".maco-remove-worktree-")
        .or_else(|| name.strip_prefix(".maco-remove-metadata-"))
    {
        fingerprint
    } else {
        return false;
    };
    fingerprint
        .strip_prefix("maco-v1-")
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(hash, bytes)| canonical_hex(hash, 32) && is_canonical_decimal_u64(bytes))
}

#[cfg(target_os = "linux")]
fn deletion_quarantine_coordinates(name: &OsStr, identity: &FileIdentity) -> [OsString; 2] {
    [
        deletion_quarantine_name(name, identity),
        deletion_quarantine_name_with_prefix(LEGACY_DELETION_QUARANTINE_V2_PREFIX, name, identity),
    ]
}

#[cfg(unix)]
fn deletion_quarantine_name_with_prefix(
    prefix: &str,
    name: &OsStr,
    identity: &FileIdentity,
) -> OsString {
    let source = base64url_encode(name.as_bytes());
    let tag = deletion_quarantine_tag(name, identity);
    OsString::from(format!(
        "{prefix}{source}-{tag}-{:016x}-{:016x}",
        identity.device, identity.file
    ))
}

#[cfg(unix)]
fn deletion_quarantine_tag(name: &OsStr, identity: &FileIdentity) -> String {
    let mut payload = Vec::with_capacity(
        DELETION_QUARANTINE_V2_DOMAIN
            .len()
            .saturating_add(8)
            .saturating_add(name.as_bytes().len())
            .saturating_add(16),
    );
    payload.extend_from_slice(DELETION_QUARANTINE_V2_DOMAIN);
    payload.extend_from_slice(
        &u64::try_from(name.as_bytes().len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(&identity.device.to_be_bytes());
    payload.extend_from_slice(&identity.file.to_be_bytes());
    let checksum = stable_checksum(&payload);
    // stable_checksum has a fixed `maco-v1-` prefix followed by two u64s.
    checksum[8..40].to_string()
}

#[cfg(unix)]
fn base64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut encoded = String::with_capacity(bytes.len().saturating_add(2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        encoded.push(char::from(ALPHABET[usize::from(first >> 2)]));
        let second_index = (first & 0x03) << 4 | chunk.get(1).copied().unwrap_or(0) >> 4;
        encoded.push(char::from(ALPHABET[usize::from(second_index)]));
        if let Some(second) = chunk.get(1).copied() {
            let third_index = (second & 0x0f) << 2 | chunk.get(2).copied().unwrap_or(0) >> 6;
            encoded.push(char::from(ALPHABET[usize::from(third_index)]));
        }
        if let Some(third) = chunk.get(2).copied() {
            encoded.push(char::from(ALPHABET[usize::from(third & 0x3f)]));
        }
    }
    encoded
}

#[cfg(unix)]
fn base64url_decode(encoded: &[u8]) -> Result<Vec<u8>> {
    if encoded.is_empty() || encoded.len() % 4 == 1 {
        bail!("private residue quarantine source encoding is malformed");
    }
    let mut decoded = Vec::with_capacity(encoded.len() / 4 * 3 + 2);
    for chunk in encoded.chunks(4) {
        let mut values = [0u8; 4];
        for (index, byte) in chunk.iter().copied().enumerate() {
            values[index] = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => bail!("private residue quarantine source is not canonical base64url"),
            };
        }
        decoded.push(values[0] << 2 | values[1] >> 4);
        if chunk.len() >= 3 {
            decoded.push(values[1] << 4 | values[2] >> 2);
        }
        if chunk.len() == 4 {
            decoded.push(values[2] << 6 | values[3]);
        }
    }
    if base64url_encode(&decoded).as_bytes() != encoded {
        bail!("private residue quarantine source encoding is not canonical");
    }
    Ok(decoded)
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct DeletionQuarantineBinding {
    source: OsString,
    identity: FileIdentity,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct PrivateRandomDirectoryResidue {
    name: OsString,
    identity: FileIdentity,
    already_quarantined: bool,
    payload_identity: FileIdentity,
}

#[cfg(target_os = "linux")]
fn scavenge_private_random_directories_linux(
    root: &SafeRoot,
    stable_lock_file: &OsStr,
    random_name_seed: &OsStr,
    limits: PrivateDirectoryScavengeLimits,
    deadline: Instant,
) -> Result<usize> {
    if limits.max_root_entries == 0
        || limits.max_directories == 0
        || limits.max_tree_entries == 0
        || limits.max_duration.is_zero()
    {
        bail!("private directory scavenging limits must be non-zero");
    }
    ensure_before_deadline(Some(deadline), "before private residue root verification")?;
    root.verify()?;
    let root_stat = fstat(root.directory.as_raw_fd())?;
    let mut root_budget = TreeBudget {
        remaining_entries: limits.max_root_entries.saturating_add(4),
    };
    let names =
        directory_entries_until(root.directory.as_raw_fd(), &mut root_budget, Some(deadline))
            .with_context(|| {
                format!(
                    "private residue root exceeded its {} entry budget",
                    limits.max_root_entries
                )
            })?;
    let mut saw_lock = false;
    let mut residues = Vec::new();
    let mut identities = BTreeMap::new();
    let mut proofs = Vec::new();
    let mut preparations = Vec::new();
    let mut deletion_coordinates = BTreeMap::<OsString, BTreeSet<OsString>>::new();

    for name in &names {
        ensure_before_deadline(Some(deadline), "during private residue root scan")?;
        let name_c = c_string(name)?;
        let stat = fstatat_no_follow(root.directory.as_raw_fd(), &name_c)?;
        if name == stable_lock_file {
            validate_private_scavenge_lock(root, name, &stat, root_stat.st_dev)?;
            saw_lock = true;
            continue;
        }

        if let Some(proof) = inspect_empty_container_proof(root, name, &names)? {
            let source = OsStr::from_bytes(&proof.sentinel.source);
            if !is_canonical_random_temp_name(random_name_seed, source) {
                bail!("private residue cleanup proof has a noncanonical source");
            }
            let container = deletion_quarantine_coordinates(source, &proof.sentinel.expected)
                .into_iter()
                .find(|container| empty_container_proof_name(container, &proof.sentinel) == *name)
                .context("private residue cleanup proof namespace mismatch")?;
            if root.direct_child_exists(source)? {
                bail!("private residue cleanup proof has an occupied source");
            }
            deletion_coordinates
                .entry(source.to_owned())
                .or_default()
                .insert(container);
            proofs.push(name.clone());
            continue;
        }
        if let Some(proof) = inspect_preparation_proof_with_entries(root, name, &names)? {
            let source = OsStr::from_bytes(&proof.source);
            let container = OsStr::from_bytes(&proof.container);
            if !is_canonical_random_temp_name(random_name_seed, source)
                || !deletion_quarantine_coordinates(source, &proof.expected)
                    .iter()
                    .any(|coordinate| coordinate.as_os_str() == container)
            {
                bail!("private residue preparation proof namespace mismatch");
            }
            inspect_prepared_slot(root, &proof)?;
            let source_stat = fstatat_no_follow(root.directory.as_raw_fd(), &c_string(source)?)?;
            inspect_private_quarantine_directory_read_only(
                root,
                source,
                &source_stat,
                &proof.expected,
            )?;
            deletion_coordinates
                .entry(source.to_owned())
                .or_default()
                .insert(container.to_owned());
            preparations.push((name.clone(), proof));
            continue;
        }
        let live = is_canonical_random_temp_name(random_name_seed, name);
        let quarantined = deletion_quarantine_binding(name)?;
        if !live && quarantined.is_none() {
            bail!(
                "unexpected entry in private residue root requires manual inspection: {}",
                root.path().join(name).display()
            );
        }
        validate_private_scavenge_directory(root, name, &stat, root_stat.st_dev)?;
        let identity = identity_from_stat(&stat);
        let mut payload_identity = identity.clone();
        if let Some(encoded) = quarantined {
            if !is_canonical_random_temp_name(random_name_seed, &encoded.source) {
                bail!(
                    "private residue quarantine does not encode a canonical source name: {}",
                    root.path().join(name).display()
                );
            }
            deletion_coordinates
                .entry(encoded.source.clone())
                .or_default()
                .insert(name.clone());
            if encoded.identity != identity {
                let preparation = preparation_proof_name(name);
                if root.direct_child_exists(&preparation)? {
                    let proof = inspect_preparation_proof(root, &preparation)?
                        .context("preparation proof")?;
                    if proof.source != encoded.source.as_bytes()
                        || proof.expected != encoded.identity
                    {
                        bail!("private residue preparation binding mismatch");
                    }
                    inspect_prepared_slot(root, &proof)?;
                } else {
                    open_container_with_entries(
                        root,
                        name,
                        Some(&encoded.source),
                        &encoded.identity,
                        &names,
                    )?;
                }
                payload_identity = encoded.identity;
            }
        }
        let binding = root.bind_existing_direct_child_directory(name)?;
        if binding.identity() != &identity {
            bail!(
                "private residue directory identity changed while binding: {}",
                root.path().join(name).display()
            );
        }
        if identities
            .insert((identity.device, identity.file), name.clone())
            .is_some()
        {
            bail!("private residue root contains duplicate directory identities");
        }
        residues.push(PrivateRandomDirectoryResidue {
            name: name.clone(),
            identity,
            already_quarantined: !live,
            payload_identity,
        });
    }

    if !saw_lock {
        bail!("private residue root is missing its held stable lock file");
    }
    if deletion_coordinates.values().any(|names| names.len() > 1) {
        bail!("private residue has conflicting deletion coordinates");
    }
    for residue in residues
        .iter()
        .filter(|residue| !residue.already_quarantined)
    {
        if let Some(coordinate) = deletion_coordinates
            .get(&residue.name)
            .and_then(|names| names.first())
        {
            if !deletion_quarantine_coordinates(&residue.name, &residue.identity)
                .contains(coordinate)
            {
                bail!("private residue deletion coordinate does not match its live source");
            }
        }
    }
    // A verified empty prepared wrapper and its still-live source represent
    // one residue. Permit only one such in-flight pair in the recovery headroom.
    let mut paired_containers = BTreeSet::new();
    for residue in &residues {
        if !residue.already_quarantined || residue.identity == residue.payload_identity {
            continue;
        }
        let binding = deletion_quarantine_binding(&residue.name)?.context("quarantine binding")?;
        let Some(source) = residues.iter().find(|source| source.name == binding.source) else {
            continue;
        };
        if source.already_quarantined || source.identity != residue.payload_identity {
            bail!("prepared container does not match its live source");
        }
        let preparation = preparation_proof_name(&residue.name);
        if let Some((_, proof)) = preparations.iter().find(|(name, _)| *name == preparation) {
            inspect_prepared_slot(root, proof)?;
        } else {
            let slot = open_container_with_entries(
                root,
                &residue.name,
                Some(&source.name),
                &source.identity,
                &names,
            )?;
            if slot.payload.is_some() || slot.cleanup_authorized {
                bail!("in-flight container is not an empty prepared slot");
            }
        }
        paired_containers.insert(residue.name.clone());
    }
    if paired_containers.len() > 1 {
        bail!("private residue root has multiple in-flight preparation pairs");
    }
    let logical_directories = residues.len().saturating_sub(paired_containers.len());
    let non_protocol_entries = names
        .len()
        .saturating_sub(proofs.len())
        .saturating_sub(preparations.len())
        .saturating_sub(paired_containers.len());
    if non_protocol_entries > limits.max_root_entries {
        bail!("private residue root exceeded its non-protocol entry budget");
    }
    if logical_directories > limits.max_directories {
        bail!(
            "private residue root contains {} directories, exceeding its cleanup limit of {}",
            logical_directories,
            limits.max_directories
        );
    }

    let mut tree_budget = PrivateResidueTreeBudget {
        entries: TreeBudget {
            remaining_entries: limits.max_tree_entries,
        },
        remaining_bytes: limits.max_total_bytes,
        remaining_isolation_wrappers: MAX_ISOLATION_WRAPPERS,
    };
    // Protocol entries have their own bounded validation: root headroom,
    // exact wrapper contents and canonical proofs of at most 4096 bytes each.
    // Audit only user payloads against the caller's tree and byte limits.
    let authorized_links = BTreeSet::new();
    for residue in &residues {
        if paired_containers.contains(&residue.name) {
            continue;
        }
        ensure_before_deadline(Some(deadline), "before private residue tree audit")?;
        let name_c = c_string(&residue.name)?;
        let directory = openat_directory(root.directory.as_raw_fd(), &name_c)?;
        let opened = fstat(directory.as_raw_fd())?;
        if identity_from_stat(&opened) != residue.identity {
            bail!(
                "private residue directory changed before bounded audit: {}",
                root.path().join(&residue.name).display()
            );
        }
        let directory = if residue.identity != residue.payload_identity {
            let slot = open_container_with_entries(
                root,
                &residue.name,
                None,
                &residue.payload_identity,
                &names,
            )?;
            let Some(payload) = &slot.payload else {
                continue;
            };
            inspect_private_quarantine_directory_read_only(
                &slot.root,
                OsStr::new(PAYLOAD_ENTRY_NAME),
                payload,
                &residue.payload_identity,
            )?;
            let payload = openat_directory(slot.root.directory.as_raw_fd(), c"payload")?;
            if identity_from_stat(&fstat(payload.as_raw_fd())?) != residue.payload_identity {
                bail!("private residue payload changed before bounded audit");
            }
            payload
        } else {
            directory
        };
        audit_private_residue_tree(
            directory.as_raw_fd(),
            root_stat.st_dev,
            0,
            &mut tree_budget,
            &authorized_links,
            Some(deadline),
        )
        .with_context(|| {
            format!(
                "private residue tree exceeded its bounded safety contract: {}",
                root.path().join(&residue.name).display()
            )
        })?;
    }

    let mut removed = 0usize;
    for residue in residues {
        // The live source transaction below owns both coordinates regardless
        // of root enumeration order; never delete its wrapper first.
        if paired_containers.contains(&residue.name) {
            continue;
        }
        if !root.direct_child_exists(&residue.name)? {
            continue;
        }
        ensure_before_deadline(Some(deadline), "before top-level residue quarantine")?;
        let cleanup_name = if residue.already_quarantined {
            residue.name
        } else {
            let cleanup_name = deletion_coordinates
                .get(&residue.name)
                .and_then(|names| names.first())
                .cloned()
                .unwrap_or_else(|| deletion_quarantine_name(&residue.name, &residue.identity));
            quarantine_direct_child_directory_linux(
                root,
                &residue.name,
                &cleanup_name,
                &residue.identity,
            )?;
            cleanup_name
        };
        // Reuse the root scan for sentinel-less cleanup containers. A complete
        // slot with payload can continue through the ordinary tree walker.
        let stat = fstatat_no_follow(root.directory.as_raw_fd(), &c_string(&cleanup_name)?)?;
        if identity_from_stat(&stat) != residue.payload_identity {
            let slot = open_container_with_entries(
                root,
                &cleanup_name,
                None,
                &residue.payload_identity,
                &names,
            )?;
            if slot.payload.is_none() {
                remove_empty_container(root, &cleanup_name, slot)?;
                removed = removed.saturating_add(1);
                continue;
            }
        }
        remove_tree_at_name_linux_with_deadline(
            root,
            &cleanup_name,
            &residue.payload_identity,
            TreeLinkPolicy::UnlinkLinks,
            Some(deadline),
            MAX_TREE_DEPTH,
        )?;
        removed = removed.saturating_add(1);
    }
    for proof in proofs {
        ensure_before_deadline(Some(deadline), "during empty-container proof cleanup")?;
        if root.direct_child_exists(&proof)? {
            remove_empty_container_proof(root, &proof, &names)?;
        }
    }
    for (name, proof) in preparations {
        ensure_before_deadline(Some(deadline), "during preparation proof cleanup")?;
        if root.direct_child_exists(&name)? {
            inspect_prepared_slot(root, &proof)?;
            // A slot is completed/removed by its residue transaction above.
            if root.direct_child_exists(OsStr::from_bytes(&proof.container))? {
                bail!("preparation container was not recovered");
            }
            remove_preparation_proof(root, &proof)?;
        }
    }
    ensure_before_deadline(Some(deadline), "after private residue cleanup")?;
    root.verify()?;
    Ok(removed)
}

#[cfg(target_os = "linux")]
fn validate_private_scavenge_lock(
    root: &SafeRoot,
    name: &OsStr,
    stat: &libc::stat,
    root_device: libc::dev_t,
) -> Result<()> {
    if stat.st_dev != root_device
        || stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_nlink != 1
        || stat.st_uid != unsafe { libc::geteuid() }
        || stat.st_mode & 0o777 != 0o600
    {
        bail!(
            "private residue lock is unsafe or changed: {}",
            root.path().join(name).display()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_private_scavenge_directory(
    root: &SafeRoot,
    name: &OsStr,
    stat: &libc::stat,
    root_device: libc::dev_t,
) -> Result<()> {
    if stat.st_dev != root_device
        || stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        || stat.st_uid != unsafe { libc::geteuid() }
        || stat.st_mode & 0o777 != 0o700
    {
        bail!(
            "private residue entry is not an owner-private directory: {}",
            root.path().join(name).display()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn is_canonical_random_temp_name(seed: &OsStr, name: &OsStr) -> bool {
    let seed = seed.as_bytes();
    let name = name.as_bytes();
    let prefix_len = seed.len().saturating_add(2);
    if name.len() <= prefix_len.saturating_add(4)
        || name.first() != Some(&b'.')
        || name.get(1..1 + seed.len()) != Some(seed)
        || name.get(1 + seed.len()) != Some(&b'.')
        || !name.ends_with(b".tmp")
    {
        return false;
    }
    let middle = &name[prefix_len..name.len() - 4];
    let Some(separator) = middle.iter().position(|byte| *byte == b'-') else {
        return false;
    };
    if middle[separator + 1..].contains(&b'-') {
        return false;
    }
    canonical_decimal_u64(&middle[..separator]) && canonical_decimal_u64(&middle[separator + 1..])
}

#[cfg(target_os = "linux")]
fn canonical_decimal_u64(bytes: &[u8]) -> bool {
    if bytes.is_empty()
        || !bytes.iter().all(u8::is_ascii_digit)
        || (bytes.len() > 1 && bytes.first() == Some(&b'0'))
    {
        return false;
    }
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .is_some()
}

#[cfg(target_os = "linux")]
fn deletion_quarantine_binding(name: &OsStr) -> Result<Option<DeletionQuarantineBinding>> {
    let bytes = name.as_bytes();
    let Some((prefix, body)) = [
        DELETION_QUARANTINE_V2_PREFIX,
        LEGACY_DELETION_QUARANTINE_V2_PREFIX,
    ]
    .into_iter()
    .find_map(|prefix| {
        bytes
            .strip_prefix(prefix.as_bytes())
            .map(|body| (prefix, body))
    }) else {
        if bytes.starts_with(DELETION_QUARANTINE_PREFIX.as_bytes())
            || bytes.starts_with(LEGACY_DELETION_QUARANTINE_PREFIX.as_bytes())
        {
            bail!("private residue deletion quarantine version is unsupported");
        }
        return Ok(None);
    };
    if body.len() < 2 + 32 + 1 + 16 + 1 + 16 {
        bail!("private residue deletion quarantine name is malformed");
    }
    let inode_separator = body
        .len()
        .checked_sub(17)
        .context("private residue quarantine name underflow")?;
    let device_separator = inode_separator
        .checked_sub(17)
        .context("private residue quarantine name underflow")?;
    if body.get(inode_separator) != Some(&b'-') || body.get(device_separator) != Some(&b'-') {
        bail!("private residue deletion quarantine identity is malformed");
    }
    let source_and_tag = &body[..device_separator];
    let tag_separator = source_and_tag
        .len()
        .checked_sub(33)
        .context("private residue quarantine tag underflow")?;
    if source_and_tag.get(tag_separator) != Some(&b'-') {
        bail!("private residue deletion quarantine tag is malformed");
    }
    let encoded_source = &source_and_tag[..tag_separator];
    let tag = &source_and_tag[tag_separator + 1..];
    if tag.len() != 32
        || !tag
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        bail!("private residue deletion quarantine tag is not canonical lowercase hex");
    }
    let source = OsString::from_vec(base64url_decode(encoded_source)?);
    validate_single_component(&source)?;
    let device = parse_fixed_lower_hex_u64(&body[device_separator + 1..inode_separator])?;
    let file = parse_fixed_lower_hex_u64(&body[inode_separator + 1..])?;
    let identity = FileIdentity { device, file };
    if deletion_quarantine_name_with_prefix(prefix, &source, &identity).as_bytes() != bytes {
        bail!("private residue deletion quarantine authentication tag does not match");
    }
    Ok(Some(DeletionQuarantineBinding { source, identity }))
}

#[cfg(unix)]
fn parse_fixed_lower_hex_u64(bytes: &[u8]) -> Result<u64> {
    if bytes.len() != 16
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        bail!("private residue quarantine identity is not canonical lowercase hex");
    }
    u64::from_str_radix(std::str::from_utf8(bytes)?, 16)
        .context("private residue quarantine identity overflow")
}

#[cfg(target_os = "linux")]
struct PrivateResidueTreeBudget {
    entries: TreeBudget,
    remaining_bytes: u64,
    remaining_isolation_wrappers: usize,
}

#[cfg(target_os = "linux")]
fn audit_private_residue_tree(
    fd: RawFd,
    device: libc::dev_t,
    depth: usize,
    budget: &mut PrivateResidueTreeBudget,
    authorized_links: &BTreeSet<(u64, u64)>,
    deadline: Option<Instant>,
) -> Result<()> {
    ensure_before_deadline(deadline, "during private residue tree audit")?;
    if depth > MAX_TREE_DEPTH {
        bail!("private residue tree exceeded its maximum depth of {MAX_TREE_DEPTH}");
    }
    // Enumeration gets only one provisional protocol entry per directory.
    // It is exempted only after its complete isolation binding is checked.
    let mut enumeration_budget = TreeBudget {
        remaining_entries: budget.entries.remaining_entries.saturating_add(1),
    };
    let mut isolation_wrapper_seen = false;
    for name in directory_entries_until(fd, &mut enumeration_budget, deadline)? {
        ensure_before_deadline(deadline, "during private residue tree audit")?;
        let name_c = c_string(&name)?;
        let stat = fstatat_no_follow(fd, &name_c)?;
        if stat.st_dev != device || stat.st_uid != unsafe { libc::geteuid() } {
            bail!(
                "private residue entry changed owner or filesystem: {}",
                name.to_string_lossy()
            );
        }
        let kind = stat.st_mode & libc::S_IFMT;
        // With working no-replace rename the encoded inode is the entry
        // itself, so it receives no wrapper exemption.
        let isolation_identity = entry_quarantine_identity(&name)?
            .filter(|expected| *expected != identity_from_stat(&stat));
        if isolation_identity.is_none() {
            budget.entries.consume()?;
        } else if kind != libc::S_IFDIR || isolation_wrapper_seen {
            bail!("private residue has an invalid or duplicate entry isolation wrapper");
        }
        match kind {
            libc::S_IFDIR => {
                if stat.st_mode & 0o777 != 0o700 {
                    bail!(
                        "private residue directory has unsafe mode: {}",
                        name.to_string_lossy()
                    );
                }
                let child = openat_directory(fd, &name_c)?;
                let opened = fstat(child.as_raw_fd())?;
                if identity_from_stat(&opened) != identity_from_stat(&stat) {
                    bail!(
                        "private residue directory identity changed: {}",
                        name.to_string_lossy()
                    );
                }
                let child_depth = if let Some(expected) = isolation_identity {
                    if expected.device != identity_from_stat(&stat).device {
                        bail!("private residue entry isolation device mismatch");
                    }
                    let mut slot_budget = TreeBudget {
                        remaining_entries: 1,
                    };
                    let entries =
                        directory_entries_until(child.as_raw_fd(), &mut slot_budget, deadline)?;
                    if let Some(payload) = entries.first() {
                        if payload != PAYLOAD_ENTRY_NAME
                            || identity_from_stat(&fstatat_no_follow(
                                child.as_raw_fd(),
                                c"payload",
                            )?) != expected
                        {
                            bail!("private residue entry isolation payload binding mismatch");
                        }
                    }
                    budget.remaining_isolation_wrappers =
                        budget.remaining_isolation_wrappers.checked_sub(1).context(
                            "private residue exceeded its tree-wide isolation wrapper limit",
                        )?;
                    isolation_wrapper_seen = true;
                    // The payload itself and its descendants still consume
                    // the ordinary entry, byte and logical depth budgets.
                    depth
                } else {
                    depth.saturating_add(1)
                };
                audit_private_residue_tree(
                    child.as_raw_fd(),
                    device,
                    child_depth,
                    budget,
                    authorized_links,
                    deadline,
                )?;
            }
            libc::S_IFREG => {
                let identity = identity_from_stat(&stat);
                let authorized_pair = stat.st_nlink == 2
                    && authorized_links.contains(&(identity.device, identity.file));
                if (stat.st_nlink != 1 && !authorized_pair) || stat.st_mode & 0o777 != 0o600 {
                    bail!(
                        "private residue file is not owner-private and single-link: {}",
                        name.to_string_lossy()
                    );
                }
                consume_private_residue_bytes(stat.st_size, &mut budget.remaining_bytes)?;
            }
            libc::S_IFLNK => {
                if stat.st_nlink != 1 {
                    bail!(
                        "private residue symlink has an unsafe link count: {}",
                        name.to_string_lossy()
                    );
                }
                consume_private_residue_bytes(stat.st_size, &mut budget.remaining_bytes)?;
            }
            _ => bail!(
                "private residue contains a special file: {}",
                name.to_string_lossy()
            ),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn entry_quarantine_identity(name: &OsStr) -> Result<Option<FileIdentity>> {
    let Some(suffix) = entry_quarantine_suffix(name) else {
        return Ok(None);
    };
    let fields: Vec<_> = suffix.split(|byte| *byte == b'-').collect();
    // The original source name is gone after isolation. Validate the canonical
    // checksum encoding (including source length), then bind the payload inode.
    if fields.len() != 6
        || fields[0] != b"maco"
        || fields[1] != b"v1"
        || fields[2].len() != 32
        || !fields[2]
            .iter()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        || !canonical_decimal_u64(fields[3])
        || !(1..=255).contains(&std::str::from_utf8(fields[3])?.parse::<u64>()?)
    {
        bail!("private residue entry isolation name is malformed");
    }
    Ok(Some(FileIdentity {
        device: parse_fixed_lower_hex_u64(fields[4])?,
        file: parse_fixed_lower_hex_u64(fields[5])?,
    }))
}

#[cfg(target_os = "linux")]
fn entry_quarantine_suffix(name: &OsStr) -> Option<&[u8]> {
    let bytes = name.as_bytes();
    bytes
        .strip_prefix(ENTRY_QUARANTINE_PREFIX.as_bytes())
        .or_else(|| bytes.strip_prefix(LEGACY_ENTRY_QUARANTINE_PREFIX.as_bytes()))
}

#[cfg(target_os = "linux")]
fn consume_private_residue_bytes(size: libc::off_t, remaining: &mut u64) -> Result<()> {
    let size = u64::try_from(size).context("private residue entry has a negative size")?;
    *remaining = remaining.checked_sub(size).with_context(|| {
        format!(
            "private residue trees exceed their {} byte cleanup budget",
            remaining.saturating_add(size)
        )
    })?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn entry_quarantine_name(name: &OsStr, identity: &FileIdentity) -> OsString {
    OsString::from(format!(
        "{ENTRY_QUARANTINE_PREFIX}{}-{:016x}-{:016x}",
        component_checksum(name),
        identity.device,
        identity.file
    ))
}

#[cfg(target_os = "linux")]
fn temp_quarantine_name(file_name: &OsStr, source: &OsStr, identity: &FileIdentity) -> OsString {
    temp_quarantine_name_with_prefix(TEMP_QUARANTINE_V2_PREFIX, file_name, source, identity)
}

#[cfg(target_os = "linux")]
fn temp_quarantine_coordinates(
    file_name: &OsStr,
    source: &OsStr,
    identity: &FileIdentity,
) -> [OsString; 2] {
    [TEMP_QUARANTINE_V2_PREFIX, LEGACY_TEMP_QUARANTINE_V2_PREFIX]
        .map(|prefix| temp_quarantine_name_with_prefix(prefix, file_name, source, identity))
}

#[cfg(target_os = "linux")]
fn temp_quarantine_name_with_prefix(
    prefix: &str,
    file_name: &OsStr,
    source: &OsStr,
    identity: &FileIdentity,
) -> OsString {
    let encoded_target = base64url_encode(file_name.as_bytes());
    let source_checksum = component_checksum_tag(source);
    let binding = temp_quarantine_binding_tag(file_name, &source_checksum, identity);
    OsString::from(format!(
        "{prefix}{encoded_target}-{source_checksum}-{binding}-{:016x}-{:016x}",
        identity.device, identity.file
    ))
}

#[cfg(target_os = "linux")]
fn component_checksum_tag(name: &OsStr) -> String {
    component_checksum(name)[8..40].to_string()
}

#[cfg(unix)]
fn temp_quarantine_binding_tag(
    file_name: &OsStr,
    source_checksum: &str,
    identity: &FileIdentity,
) -> String {
    let mut payload = Vec::with_capacity(
        TEMP_QUARANTINE_V2_DOMAIN
            .len()
            .saturating_add(8)
            .saturating_add(file_name.as_bytes().len())
            .saturating_add(source_checksum.len())
            .saturating_add(16),
    );
    payload.extend_from_slice(TEMP_QUARANTINE_V2_DOMAIN);
    payload.extend_from_slice(
        &u64::try_from(file_name.as_bytes().len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    payload.extend_from_slice(file_name.as_bytes());
    payload.extend_from_slice(source_checksum.as_bytes());
    payload.extend_from_slice(&identity.device.to_be_bytes());
    payload.extend_from_slice(&identity.file.to_be_bytes());
    stable_checksum(&payload)[8..40].to_string()
}

#[cfg(unix)]
fn canonical_random_temp_target(name: &OsStr) -> Option<OsString> {
    let bytes = name.as_bytes();
    let body = bytes.strip_prefix(b".")?.strip_suffix(b".tmp")?;
    let separator = body.iter().rposition(|byte| *byte == b'.')?;
    let target = body.get(..separator)?;
    let random = body.get(separator + 1..)?;
    if target.is_empty() || random.is_empty() {
        return None;
    }
    let dash = random.iter().position(|byte| *byte == b'-')?;
    if random.get(dash + 1..)?.contains(&b'-') {
        return None;
    }
    let first = std::str::from_utf8(random.get(..dash)?).ok()?;
    let second = std::str::from_utf8(random.get(dash + 1..)?).ok()?;
    if !is_canonical_decimal_u64(first) || !is_canonical_decimal_u64(second) {
        return None;
    }
    Some(OsString::from_vec(target.to_vec()))
}

#[cfg(unix)]
fn is_canonical_decimal_u64(value: &str) -> bool {
    value
        .parse::<u64>()
        .ok()
        .is_some_and(|parsed| parsed.to_string() == value)
}

#[cfg(unix)]
struct TempQuarantineBinding {
    target: OsString,
    #[cfg(target_os = "linux")]
    identity: FileIdentity,
}

#[cfg(unix)]
fn canonical_temp_quarantine_binding(name: &OsStr) -> Result<Option<TempQuarantineBinding>> {
    let bytes = name.as_bytes();
    if ![TEMP_QUARANTINE_PREFIX, LEGACY_TEMP_QUARANTINE_PREFIX]
        .iter()
        .any(|prefix| bytes.starts_with(prefix.as_bytes()))
    {
        return Ok(None);
    }
    let body = bytes
        .strip_prefix(TEMP_QUARANTINE_V2_PREFIX.as_bytes())
        .or_else(|| bytes.strip_prefix(LEGACY_TEMP_QUARANTINE_V2_PREFIX.as_bytes()))
        .context("state temp quarantine version is unsupported")?;
    let inode_separator = body
        .len()
        .checked_sub(17)
        .context("state temp quarantine name is malformed")?;
    let device_separator = inode_separator
        .checked_sub(17)
        .context("state temp quarantine identity is malformed")?;
    let binding_separator = device_separator
        .checked_sub(33)
        .context("state temp quarantine binding is malformed")?;
    let source_separator = binding_separator
        .checked_sub(33)
        .context("state temp quarantine source checksum is malformed")?;
    for separator in [
        source_separator,
        binding_separator,
        device_separator,
        inode_separator,
    ] {
        if body.get(separator) != Some(&b'-') {
            bail!("state temp quarantine framing is malformed");
        }
    }
    let encoded_target = &body[..source_separator];
    let source_checksum = &body[source_separator + 1..binding_separator];
    let binding = &body[binding_separator + 1..device_separator];
    if !is_lower_hex_bytes_width(source_checksum, 32) || !is_lower_hex_bytes_width(binding, 32) {
        bail!("state temp quarantine checksums are not canonical lowercase hex");
    }
    let target = OsString::from_vec(base64url_decode(encoded_target)?);
    validate_single_component(&target)?;
    let device = parse_fixed_lower_hex_u64(&body[device_separator + 1..inode_separator])?;
    let file = parse_fixed_lower_hex_u64(&body[inode_separator + 1..])?;
    let identity = FileIdentity { device, file };
    let source_checksum = std::str::from_utf8(source_checksum)?;
    let expected_binding = temp_quarantine_binding_tag(&target, source_checksum, &identity);
    if expected_binding.as_bytes() != binding {
        bail!("state temp quarantine target/source/identity binding does not match");
    }
    Ok(Some(TempQuarantineBinding {
        target,
        #[cfg(target_os = "linux")]
        identity,
    }))
}

#[cfg(unix)]
fn is_lower_hex_bytes_width(value: &[u8], width: usize) -> bool {
    value.len() == width
        && value
            .iter()
            .copied()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(not(unix))]
fn atomic_replace_at(root: &SafeRoot, source: &OsStr, destination: &OsStr) -> Result<()> {
    let _ = source;
    bail!(
        "handle-relative atomic state replacement is unsupported on this platform: {}",
        root.path().join(destination).display()
    )
}

fn sync_directory(root: &SafeRoot) -> Result<()> {
    root.directory
        .sync_all()
        .with_context(|| format!("failed to flush state directory {}", root.path().display()))
}

#[cfg(target_os = "linux")]
fn quarantine_direct_child_directory_linux(
    root: &SafeRoot,
    child_name: &OsStr,
    quarantine_name: &OsStr,
    expected: &FileIdentity,
) -> Result<FileIdentity> {
    let parent_fd = root.directory.as_raw_fd();
    let source = c_string(child_name)?;
    let quarantine = c_string(quarantine_name)?;
    let source_stat = fstatat_optional_no_follow(parent_fd, &source)?;
    let quarantine_stat = fstatat_optional_no_follow(parent_fd, &quarantine)?;
    match (source_stat, quarantine_stat) {
        (Some(stat), Some(q_stat)) => {
            if identity_from_stat(&stat) != *expected || identity_from_stat(&q_stat) == *expected {
                bail!(
                    "source and quarantine both exist; refusing ambiguous directory quarantine for {}",
                    root.path().join(child_name).display()
                );
            }
            validate_private_quarantine_directory(root, child_name, &stat, expected)?;
            let slot = open_container(root, quarantine_name, Some(child_name), expected)?;
            if slot.payload.is_some() {
                bail!(
                    "source and quarantine both exist; refusing ambiguous directory quarantine for {}",
                    root.path().join(child_name).display()
                );
            }
            move_into_container(root, child_name, &slot, expected, true)?;
            Ok(expected.clone())
        }
        (None, None) => bail!(
            "source and quarantine are both absent; refusing ambiguous recovery for {}",
            root.path().join(child_name).display()
        ),
        (None, Some(stat)) => {
            if identity_from_stat(&stat) == *expected {
                validate_private_quarantine_directory(root, quarantine_name, &stat, expected)?;
            } else {
                let slot = open_container(root, quarantine_name, Some(child_name), expected)?;
                validate_private_quarantine_directory(
                    &slot.root,
                    OsStr::new(PAYLOAD_ENTRY_NAME),
                    slot.payload
                        .as_ref()
                        .context("directory quarantine payload missing")?,
                    expected,
                )?;
            }
            Ok(expected.clone())
        }
        (Some(stat), None) => {
            validate_private_quarantine_directory(root, child_name, &stat, expected)?;
            if root.direct_child_exists(preparation_proof_name(quarantine_name))? {
                let slot = prepare_container(root, quarantine_name, child_name, expected)?;
                move_into_container(root, child_name, &slot, expected, true)?;
                return Ok(expected.clone());
            }
            if let Err(error) = rename_noreplace_at(root, child_name, quarantine_name) {
                if !is_rename_noreplace_unsupported(&error) {
                    return Err(error);
                }
                let slot = prepare_container(root, quarantine_name, child_name, expected)?;
                move_into_container(root, child_name, &slot, expected, true)?;
                return Ok(expected.clone());
            }
            let rebound = fstatat_no_follow(parent_fd, &quarantine)?;
            if rebound.st_mode & libc::S_IFMT != libc::S_IFDIR
                || identity_from_stat(&rebound) != *expected
            {
                bail!(
                    "quarantine identity mismatch after atomic rename for {}",
                    root.path().join(child_name).display()
                );
            }
            if fstatat_optional_no_follow(parent_fd, &source)?.is_some() {
                bail!("source name reappeared during directory quarantine");
            }
            sync_directory(root)?;
            Ok(expected.clone())
        }
    }
}

#[cfg(target_os = "linux")]
fn restore_quarantined_direct_child_directory_linux(
    root: &SafeRoot,
    child_name: &OsStr,
    quarantine_name: &OsStr,
    expected: &FileIdentity,
) -> Result<FileIdentity> {
    finish_container_cleanup_for_name(root, quarantine_name, expected)?;
    let parent_fd = root.directory.as_raw_fd();
    let source = c_string(child_name)?;
    let quarantine = c_string(quarantine_name)?;
    let source_stat = fstatat_optional_no_follow(parent_fd, &source)?;
    let quarantine_stat = fstatat_optional_no_follow(parent_fd, &quarantine)?;
    match (source_stat, quarantine_stat) {
        (Some(stat), Some(q_stat)) => {
            if identity_from_stat(&stat) != *expected || identity_from_stat(&q_stat) == *expected {
                bail!(
                    "source and quarantine both exist; refusing ambiguous directory restore for {}",
                    root.path().join(child_name).display()
                );
            }
            validate_private_quarantine_directory(root, child_name, &stat, expected)?;
            let slot = open_container(root, quarantine_name, Some(child_name), expected)?;
            if slot.payload.is_some() {
                bail!("source and quarantine payload both exist during restore");
            }
            remove_empty_container(root, quarantine_name, slot)?;
            Ok(expected.clone())
        }
        (None, None) => bail!(
            "source and quarantine are both absent; refusing ambiguous restore for {}",
            root.path().join(child_name).display()
        ),
        (Some(stat), None) => {
            validate_private_quarantine_directory(root, child_name, &stat, expected)?;
            let proof = expected_preparation(child_name, expected, quarantine_name)?;
            if root.direct_child_exists(preparation_proof_name(quarantine_name))? {
                remove_preparation_proof(root, &proof)?;
            }
            Ok(expected.clone())
        }
        (None, Some(stat)) => {
            if identity_from_stat(&stat) == *expected {
                validate_private_quarantine_directory(root, quarantine_name, &stat, expected)?;
                rename_noreplace_at(root, quarantine_name, child_name)?;
            } else {
                let slot = open_container(root, quarantine_name, Some(child_name), expected)?;
                validate_private_quarantine_directory(
                    &slot.root,
                    OsStr::new(PAYLOAD_ENTRY_NAME),
                    slot.payload
                        .as_ref()
                        .context("restore quarantine payload missing")?,
                    expected,
                )?;
                rename_noreplace_between(
                    slot.root.directory.as_raw_fd(),
                    c"payload",
                    parent_fd,
                    &source,
                )
                .context("no-replace restore from quarantine container is unavailable")?;
                slot.root.sync_directory_fenced()?;
                sync_directory(root)?;
                remove_empty_container(root, quarantine_name, slot)?;
            }
            let rebound = fstatat_no_follow(parent_fd, &source)?;
            if rebound.st_mode & libc::S_IFMT != libc::S_IFDIR
                || identity_from_stat(&rebound) != *expected
            {
                bail!(
                    "restored directory identity mismatch after atomic rename for {}",
                    root.path().join(child_name).display()
                );
            }
            if fstatat_optional_no_follow(parent_fd, &quarantine)?.is_some() {
                bail!("quarantine name reappeared during directory restore");
            }
            sync_directory(root)?;
            Ok(expected.clone())
        }
    }
}

#[cfg(target_os = "linux")]
fn validate_private_quarantine_directory(
    root: &SafeRoot,
    name: &OsStr,
    stat: &libc::stat,
    expected: &FileIdentity,
) -> Result<()> {
    validate_private_quarantine_directory_mode(root, name, stat, expected, true)
}

#[cfg(target_os = "linux")]
fn inspect_private_quarantine_directory_read_only(
    root: &SafeRoot,
    name: &OsStr,
    stat: &libc::stat,
    expected: &FileIdentity,
) -> Result<()> {
    validate_private_quarantine_directory_mode(root, name, stat, expected, false)
}

#[cfg(target_os = "linux")]
fn validate_private_quarantine_directory_mode(
    root: &SafeRoot,
    name: &OsStr,
    stat: &libc::stat,
    expected: &FileIdentity,
    tighten_mode: bool,
) -> Result<()> {
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR || stat.st_uid != unsafe { libc::geteuid() } {
        bail!(
            "quarantine directory binding is unsafe: {}",
            root.path().join(name).display()
        );
    }
    if identity_from_stat(stat) != *expected {
        bail!(
            "quarantine directory identity changed: {}",
            root.path().join(name).display()
        );
    }
    let cname = c_string(name)?;
    let root_mount_id = linux_mount_identity_for_fd(root.directory.as_raw_fd())?.mount_id;
    verify_linux_mount_at(
        root.directory.as_raw_fd(),
        &cname,
        stat,
        root_mount_id,
        "quarantine directory entry",
    )?;
    let directory = openat_directory(root.directory.as_raw_fd(), &cname)?;
    let opened = fstat(directory.as_raw_fd())?;
    if identity_from_stat(&opened) != *expected {
        bail!("quarantine directory changed while opening its handle");
    }
    verify_linux_mount_for_fd(
        directory.as_raw_fd(),
        root_mount_id,
        "opened quarantine directory",
    )?;
    if opened.st_mode & 0o777 != 0o700 {
        if !tighten_mode {
            bail!("read-only quarantine inspection requires owner-private mode 0700");
        }
        if unsafe { libc::fchmod(directory.as_raw_fd(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to tighten quarantine directory permissions at {}",
                    root.path().join(name).display()
                )
            });
        }
        let tightened = fstat(directory.as_raw_fd())?;
        if identity_from_stat(&tightened) != *expected || tightened.st_mode & 0o777 != 0o700 {
            bail!("quarantine directory did not become owner-private");
        }
        directory
            .sync_all()
            .context("failed to flush owner-private quarantine directory")?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_quarantined_direct_child_tree_linux(
    root: &SafeRoot,
    quarantine_name: &OsStr,
    expected: &FileIdentity,
    policy: TreeLinkPolicy,
) -> Result<bool> {
    let cleanup_name = quarantined_direct_child_cleanup_name(quarantine_name, expected)?;
    let quarantine = c_string(quarantine_name)?;
    let cleanup = c_string(&cleanup_name)?;
    let source_exists =
        fstatat_optional_no_follow(root.directory.as_raw_fd(), &quarantine)?.is_some();
    let cleanup_exists =
        fstatat_optional_no_follow(root.directory.as_raw_fd(), &cleanup)?.is_some();
    if !source_exists && !cleanup_exists {
        let completed_cleanup = finish_container_cleanup_for_name(root, quarantine_name, expected)?;
        if fstatat_optional_no_follow(root.directory.as_raw_fd(), &quarantine)?.is_some()
            || fstatat_optional_no_follow(root.directory.as_raw_fd(), &cleanup)?.is_some()
        {
            bail!("completed quarantine deletion coordinate reappeared");
        }
        return Ok(completed_cleanup);
    }
    let expected_mount_id = linux_mount_identity_for_fd(root.directory.as_raw_fd())?.mount_id;
    let preaudit_name = if source_exists {
        quarantine_name
    } else {
        cleanup_name.as_os_str()
    };
    if let Some(payload) = quarantined_payload_root(root, preaudit_name, expected)? {
        let (parent, leaf) = if payload.identity() == expected
            && payload.path() == root.path().join(preaudit_name)
        {
            (root.clone(), preaudit_name.to_os_string())
        } else {
            (
                open_container(root, preaudit_name, None, expected)?.root,
                OsString::from(PAYLOAD_ENTRY_NAME),
            )
        };
        audit_tree_at_name_linux_on_mount(
            &parent,
            &leaf,
            expected,
            policy,
            None,
            expected_mount_id,
        )?;
    }
    if source_exists {
        let stat = fstatat_no_follow(root.directory.as_raw_fd(), &quarantine)?;
        if identity_from_stat(&stat) == *expected {
            quarantine_direct_child_directory_linux(
                root,
                quarantine_name,
                &cleanup_name,
                expected,
            )?;
        } else {
            let old = open_container(root, quarantine_name, None, expected)?;
            if !cleanup_exists {
                if old.payload.is_none() {
                    remove_empty_container(root, quarantine_name, old)?;
                    return Ok(true);
                }
                // Finish an existing preparation even if no-replace rename is now available.
                let use_container =
                    if root.direct_child_exists(preparation_proof_name(&cleanup_name))? {
                        true
                    } else {
                        match rename_noreplace_at(root, quarantine_name, &cleanup_name) {
                            Ok(()) => {
                                sync_directory(root)?;
                                false
                            }
                            Err(error) if is_rename_noreplace_unsupported(&error) => true,
                            Err(error) => return Err(error),
                        }
                    };
                if use_container {
                    let new = prepare_container(root, &cleanup_name, quarantine_name, expected)?;
                    move_into_container(
                        &old.root,
                        OsStr::new(PAYLOAD_ENTRY_NAME),
                        &new,
                        expected,
                        true,
                    )?;
                    remove_empty_container(root, quarantine_name, old)?;
                }
            } else {
                let new = open_container(root, &cleanup_name, Some(quarantine_name), expected)?;
                match (old.payload.is_some(), new.payload.is_some()) {
                    (true, false) => move_into_container(
                        &old.root,
                        OsStr::new(PAYLOAD_ENTRY_NAME),
                        &new,
                        expected,
                        true,
                    )?,
                    (false, true) => {}
                    _ => bail!("ambiguous quarantine container cleanup transaction"),
                }
                remove_empty_container(root, quarantine_name, old)?;
            }
        }
    }
    remove_tree_at_name_linux(root, &cleanup_name, expected, policy)?;
    // A preceding wrapper may have reached rmdir before its proof unlink,
    // while the payload was already in the deterministic cleanup coordinate.
    finish_container_cleanup_for_name(root, quarantine_name, expected)?;
    Ok(true)
}

/// Idempotently removes a child and resumes its interrupted deletion under
/// an owner-private root. The caller must hold the namespace coordination lock.
#[cfg(target_os = "linux")]
pub(crate) fn remove_direct_child_tree_with_max_depth(
    root: &SafeRoot,
    child_name: impl AsRef<OsStr>,
    policy: TreeLinkPolicy,
    max_depth: usize,
) -> Result<()> {
    let child_name = child_name.as_ref();
    validate_single_component(child_name)?;
    if !matches!(root.policy, RootPolicy::OwnerPrivate) {
        bail!("idempotent tree deletion requires an owner-private root");
    }
    root.verify()?;
    let parent_fd = root.directory.as_raw_fd();
    if let Some(stat) = fstatat_optional_no_follow(parent_fd, &c_string(child_name)?)? {
        remove_direct_child_tree_unix_with_max_depth(
            root,
            child_name,
            Some(&identity_from_stat(&stat)),
            policy,
            max_depth,
        )?;
    }
    if let Some((quarantine, expected)) = missing_deletion_coordinate(root, child_name)? {
        resume_direct_child_tree_deletion(
            root,
            child_name,
            &quarantine,
            &expected,
            policy,
            max_depth,
        )?;
    }
    if root.direct_child_exists(child_name)? {
        bail!("source name reappeared during directory deletion");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_direct_child_tree_unix(
    root: &SafeRoot,
    child_name: &OsStr,
    expected: Option<&FileIdentity>,
    policy: TreeLinkPolicy,
) -> Result<()> {
    remove_direct_child_tree_unix_with_max_depth(root, child_name, expected, policy, MAX_TREE_DEPTH)
}

#[cfg(target_os = "linux")]
fn remove_direct_child_tree_unix_with_max_depth(
    root: &SafeRoot,
    child_name: &OsStr,
    expected: Option<&FileIdentity>,
    policy: TreeLinkPolicy,
    max_depth: usize,
) -> Result<()> {
    let source = c_string(child_name)?;
    let Some(stat) = fstatat_optional_no_follow(root.directory.as_raw_fd(), &source)? else {
        let (quarantine, identity) = missing_deletion_coordinate(root, child_name)?
            .context("missing source has no bound deletion recovery evidence")?;
        if expected.is_some_and(|expected| *expected != identity) {
            bail!("missing-source deletion evidence has a different identity");
        }
        return resume_direct_child_tree_deletion(
            root,
            child_name,
            &quarantine,
            &identity,
            policy,
            max_depth,
        );
    };
    let identity = identity_from_stat(&stat);
    let expected = expected.unwrap_or(&identity);
    let [current, legacy] = deletion_quarantine_coordinates(child_name, expected);
    let mut occupied = Vec::new();
    for coordinate in [&current, &legacy] {
        if root.direct_child_exists(coordinate)?
            || root.direct_child_exists(preparation_proof_name(coordinate))?
        {
            occupied.push(coordinate);
        }
    }
    if occupied.len() > 1 {
        bail!("ambiguous direct deletion coordinates");
    }
    let quarantine = occupied.first().copied().unwrap_or(&current);
    quarantine_direct_child_directory_linux(root, child_name, quarantine, expected)?;
    remove_tree_at_name_linux_with_deadline(root, quarantine, expected, policy, None, max_depth)
}

#[cfg(target_os = "linux")]
fn resume_direct_child_tree_deletion(
    root: &SafeRoot,
    child_name: &OsStr,
    quarantine: &OsStr,
    expected: &FileIdentity,
    policy: TreeLinkPolicy,
    max_depth: usize,
) -> Result<()> {
    let source = c_string(child_name)?;
    let parent_fd = root.directory.as_raw_fd();
    if fstatat_optional_no_follow(parent_fd, &source)?.is_some() {
        bail!("source name reappeared during directory deletion");
    }
    let quarantine_c = c_string(quarantine)?;
    if let Some(stat) = fstatat_optional_no_follow(parent_fd, &quarantine_c)? {
        if identity_from_stat(&stat) == *expected {
            inspect_private_quarantine_directory_read_only(root, quarantine, &stat, expected)?;
        } else {
            if root.direct_child_exists(preparation_proof_name(quarantine))? {
                bail!("quarantine preparation requires its live source");
            }
            open_container(root, quarantine, Some(child_name), expected)?;
        }
        remove_tree_at_name_linux_with_deadline(
            root, quarantine, expected, policy, None, max_depth,
        )?;
    } else if finish_orphaned_direct_deletion(root, child_name, quarantine, expected)? {
        // Check both coordinates with no-follow ENOENT observations, including
        // after unlinking the exact identity-bound orphan authorization.
        if fstatat_optional_no_follow(parent_fd, &quarantine_c)?.is_some() {
            bail!("completed deletion coordinate reappeared");
        }
    } else {
        bail!("missing-source deletion evidence disappeared");
    }
    if fstatat_optional_no_follow(parent_fd, &source)?.is_some() {
        bail!("source name reappeared during directory deletion");
    }
    root.sync_directory_fenced()
}

#[cfg(target_os = "linux")]
fn remove_tree_at_name_linux(
    root: &SafeRoot,
    name: &OsStr,
    expected: &FileIdentity,
    policy: TreeLinkPolicy,
) -> Result<()> {
    remove_tree_at_name_linux_with_deadline(root, name, expected, policy, None, MAX_TREE_DEPTH)
}

#[cfg(target_os = "linux")]
fn remove_tree_at_name_linux_with_deadline(
    root: &SafeRoot,
    name: &OsStr,
    expected: &FileIdentity,
    policy: TreeLinkPolicy,
    deadline: Option<Instant>,
    max_depth: usize,
) -> Result<()> {
    let expected_mount_id = linux_mount_identity_for_fd(root.directory.as_raw_fd())?.mount_id;
    remove_tree_at_name_linux_with_deadline_on_mount(
        root,
        name,
        expected,
        policy,
        deadline,
        expected_mount_id,
        max_depth,
    )
}

#[cfg(target_os = "linux")]
fn audit_tree_at_name_linux_on_mount(
    root: &SafeRoot,
    name: &OsStr,
    expected: &FileIdentity,
    policy: TreeLinkPolicy,
    deadline: Option<Instant>,
    expected_mount_id: u64,
) -> Result<()> {
    ensure_before_deadline(deadline, "before opening quarantine tree for audit")?;
    let directory = root.directory.as_ref();
    verify_linux_mount_for_fd(
        directory.as_raw_fd(),
        expected_mount_id,
        "quarantine audit root",
    )?;
    let root_stat = fstat(directory.as_raw_fd())?;
    let cname = c_string(name)?;
    let child_path_stat = fstatat_no_follow(directory.as_raw_fd(), &cname)?;
    verify_linux_mount_at(
        directory.as_raw_fd(),
        &cname,
        &child_path_stat,
        expected_mount_id,
        "top-level quarantine tree during pre-audit",
    )?;
    let child = openat_directory(directory.as_raw_fd(), &cname)?;
    let child_stat = fstat(child.as_raw_fd())?;
    if child_stat.st_dev != root_stat.st_dev {
        bail!(
            "refusing to cross a filesystem boundary while auditing {}",
            root.path().join(name).display()
        );
    }
    verify_linux_mount_for_fd(
        child.as_raw_fd(),
        expected_mount_id,
        "opened top-level quarantine tree during pre-audit",
    )?;
    if identity_from_stat(&child_stat) != *expected {
        bail!(
            "directory identity changed before deletion audit at {}",
            root.path().join(name).display()
        );
    }
    audit_directory_unix(
        &child,
        child_stat.st_dev,
        expected_mount_id,
        policy,
        MAX_TREE_DEPTH,
        deadline,
    )
}

#[cfg(target_os = "linux")]
fn remove_tree_at_name_linux_with_deadline_on_mount(
    root: &SafeRoot,
    name: &OsStr,
    expected: &FileIdentity,
    policy: TreeLinkPolicy,
    deadline: Option<Instant>,
    expected_mount_id: u64,
    max_depth: usize,
) -> Result<()> {
    ensure_before_deadline(deadline, "before opening quarantined tree")?;
    let stat = fstatat_no_follow(root.directory.as_raw_fd(), &c_string(name)?)?;
    if identity_from_stat(&stat) != *expected {
        let slot = open_container(root, name, None, expected)?;
        if let Some(stat) = &slot.payload {
            validate_private_quarantine_directory(
                &slot.root,
                OsStr::new(PAYLOAD_ENTRY_NAME),
                stat,
                expected,
            )?;
            remove_tree_at_name_linux_with_deadline_on_mount(
                &slot.root,
                OsStr::new(PAYLOAD_ENTRY_NAME),
                expected,
                policy,
                deadline,
                expected_mount_id,
                max_depth,
            )?;
        }
        return remove_empty_container(root, name, slot);
    }
    remove_bound_tree_at_name_linux(
        root,
        name,
        expected,
        policy,
        deadline,
        expected_mount_id,
        max_depth,
        SafeRoot::verify,
    )
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn remove_bound_tree_at_name_linux(
    root: &SafeRoot,
    name: &OsStr,
    expected: &FileIdentity,
    policy: TreeLinkPolicy,
    deadline: Option<Instant>,
    expected_mount_id: u64,
    max_depth: usize,
    verify: fn(&SafeRoot) -> Result<()>,
) -> Result<()> {
    let directory = root.directory.as_ref();
    verify_linux_mount_for_fd(
        directory.as_raw_fd(),
        expected_mount_id,
        "quarantine cleanup root",
    )?;
    let root_stat = fstat(directory.as_raw_fd())?;
    let cname = c_string(name)?;
    let child_path_stat = fstatat_no_follow(directory.as_raw_fd(), &cname)?;
    verify_linux_mount_at(
        directory.as_raw_fd(),
        &cname,
        &child_path_stat,
        expected_mount_id,
        "top-level quarantine tree",
    )?;
    let child = openat_directory(directory.as_raw_fd(), &cname)?;
    let child_stat = fstat(child.as_raw_fd())?;
    if child_stat.st_dev != root_stat.st_dev {
        bail!(
            "refusing to cross a filesystem boundary while deleting {}",
            root.path().join(name).display()
        );
    }
    verify_linux_mount_for_fd(
        child.as_raw_fd(),
        expected_mount_id,
        "opened top-level quarantine tree",
    )?;
    let observed = identity_from_stat(&child_stat);
    if expected != &observed {
        bail!(
            "directory identity changed before deletion at {}",
            root.path().join(name).display()
        );
    }
    audit_directory_unix(
        &child,
        child_stat.st_dev,
        expected_mount_id,
        policy,
        max_depth,
        deadline,
    )?;
    remove_directory_contents_unix(
        &child,
        child_stat.st_dev,
        expected_mount_id,
        policy,
        max_depth,
        deadline,
    )?;
    drop(child);
    ensure_before_deadline(deadline, "before top-level quarantine removal")?;
    let rebound = fstatat_no_follow(directory.as_raw_fd(), &cname)?;
    if rebound.st_mode & libc::S_IFMT != libc::S_IFDIR || identity_from_stat(&rebound) != observed {
        bail!(
            "top-level directory binding changed immediately before removal: {}",
            root.path().join(name).display()
        );
    }
    verify_linux_mount_at(
        directory.as_raw_fd(),
        &cname,
        &rebound,
        expected_mount_id,
        "top-level quarantine tree before removal",
    )?;
    if unsafe { libc::unlinkat(directory.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to remove verified directory {}",
                root.path().join(name).display()
            )
        });
    }
    sync_directory(root)?;
    verify(root)
}

#[cfg(unix)]
struct TreeBudget {
    remaining_entries: usize,
}

struct InventoryBudget {
    remaining_entries: usize,
    total_path_bytes: usize,
    started_at: Instant,
    deadline: Instant,
    current_relative_directory: PathBuf,
    entries_inspected: usize,
    /// Opt-in tolerance for permission-denied directories, set only by the
    /// allow-unreadable walk entry point.
    #[cfg(unix)]
    allow_unreadable_directories: bool,
    /// Repository-relative paths of directories that could not be opened or
    /// listed because of a permission error while the tolerance above was
    /// enabled.
    #[cfg(unix)]
    unreadable_directories: Vec<PathBuf>,
}

impl InventoryBudget {
    fn new(limits: BoundedTreeWalkLimits) -> Result<Self> {
        let started_at = Instant::now();
        let deadline = started_at
            .checked_add(limits.max_duration)
            .context("bounded tree walk deadline overflowed")?;
        Ok(Self {
            remaining_entries: limits.max_entries,
            total_path_bytes: 0,
            started_at,
            deadline,
            current_relative_directory: PathBuf::new(),
            entries_inspected: 0,
            #[cfg(unix)]
            allow_unreadable_directories: false,
            #[cfg(unix)]
            unreadable_directories: Vec::new(),
        })
    }

    /// Enables the opt-in permission-denied directory tolerance for the rest
    /// of this walk.
    #[cfg(unix)]
    fn enable_unreadable_directory_tolerance(&mut self) {
        self.allow_unreadable_directories = true;
    }

    fn consume_entry(&mut self) -> Result<()> {
        self.remaining_entries = self
            .remaining_entries
            .checked_sub(1)
            .context("repository inventory exceeded its global entry limit")?;
        Ok(())
    }

    fn consume_path(&mut self, path: &Path, limits: BoundedTreeWalkLimits) -> Result<()> {
        let bytes = path.as_os_str().len();
        if bytes == 0 || bytes > limits.max_path_bytes {
            bail!(
                "repository inventory path exceeds its {}-byte limit: {}",
                limits.max_path_bytes,
                path.display()
            );
        }
        self.total_path_bytes = self
            .total_path_bytes
            .checked_add(bytes)
            .context("repository inventory path byte count overflowed")?;
        if self.total_path_bytes > limits.max_total_path_bytes {
            bail!(
                "repository inventory paths exceed their {}-byte aggregate limit",
                limits.max_total_path_bytes
            );
        }
        Ok(())
    }

    fn ensure_before_deadline(&self, phase: &str) -> Result<()> {
        if Instant::now() >= self.deadline {
            let relative_directory = if self.current_relative_directory.as_os_str().is_empty() {
                Path::new(".")
            } else {
                &self.current_relative_directory
            };
            bail!(
                "repository inventory exceeded its time limit {phase}; \
                 failure_class=inventory_timeout relative_directory={:?} \
                 elapsed_ms={} entries_inspected={}",
                relative_directory,
                self.started_at.elapsed().as_millis(),
                self.entries_inspected,
            );
        }
        Ok(())
    }
}

#[cfg(unix)]
struct InventoryWalkState<'a, F> {
    root_device: libc::dev_t,
    #[cfg(target_os = "linux")]
    root_mount_id: Option<u64>,
    limits: BoundedTreeWalkLimits,
    options: BoundedTreeWalkOptions,
    budget: &'a mut InventoryBudget,
    action: &'a mut F,
    entries: &'a mut Vec<BoundedTreeEntry>,
    nested_repository_boundaries: &'a mut Vec<PathBuf>,
}

#[cfg(unix)]
pub(crate) fn unsigned_to_u64<T>(value: T) -> u64
where
    T: TryInto<u64>,
{
    value.try_into().unwrap_or(u64::MAX)
}

#[cfg(any(unix, test))]
const fn device_id_bits_to_u64(value: i64) -> u64 {
    value as u64
}

/// Converts `stat::st_dev` to the representation returned by
/// `std::os::unix::fs::MetadataExt::dev`.
///
/// Unix targets vary in the width and signedness of `dev_t`. Converting through
/// `i64` sign-extends signed values, widens narrower unsigned values, and
/// round-trips every `u64` bit pattern before preserving it modulo 2^64.
#[cfg(unix)]
pub(crate) const fn device_id_to_u64(value: libc::dev_t) -> u64 {
    device_id_bits_to_u64(value as i64)
}

// Portable consumers import this conversion API, including non-Unix test builds;
// only Unix metadata paths currently call it in production.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn unsigned_to_u32<T>(value: T) -> u32
where
    T: TryInto<u32>,
{
    value.try_into().unwrap_or(u32::MAX)
}

#[cfg(unix)]
fn inventory_entry_size_bytes(value: libc::off_t) -> Result<u64> {
    u64::try_from(value).context("repository inventory entry size is negative or unrepresentable")
}

#[cfg(target_os = "linux")]
fn stat_mtime_seconds(stat: &libc::stat) -> i64 {
    stat.st_mtime
}

#[cfg(target_os = "linux")]
fn stat_mtime_nanoseconds(stat: &libc::stat) -> i64 {
    stat.st_mtime_nsec
}

#[cfg(target_os = "linux")]
fn stat_ctime_seconds(stat: &libc::stat) -> i64 {
    stat.st_ctime
}

#[cfg(target_os = "linux")]
fn stat_ctime_nanoseconds(stat: &libc::stat) -> i64 {
    stat.st_ctime_nsec
}

#[cfg(all(unix, not(target_os = "linux")))]
fn stat_mtime_seconds(_stat: &libc::stat) -> i64 {
    0
}

#[cfg(all(unix, not(target_os = "linux")))]
fn stat_mtime_nanoseconds(_stat: &libc::stat) -> i64 {
    0
}

#[cfg(all(unix, not(target_os = "linux")))]
fn stat_ctime_seconds(_stat: &libc::stat) -> i64 {
    0
}

#[cfg(all(unix, not(target_os = "linux")))]
fn stat_ctime_nanoseconds(_stat: &libc::stat) -> i64 {
    0
}

#[cfg(unix)]
impl<F> InventoryWalkState<'_, F>
where
    F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
{
    fn walk(&mut self, directory_fd: RawFd, relative_directory: &Path, depth: usize) -> Result<()> {
        self.budget.current_relative_directory = relative_directory.to_path_buf();
        self.budget
            .ensure_before_deadline("before directory enumeration")?;
        if nested_repository_boundary_enabled(depth, self.options)
            && inventory_nested_repository_marker_exists(directory_fd)?
        {
            self.budget
                .ensure_before_deadline("after nested repository marker probe")?;
            self.nested_repository_boundaries
                .push(relative_directory.to_path_buf());
            return Ok(());
        }
        if depth >= self.limits.max_depth {
            bail!(
                "repository inventory refused to descend beyond depth {} at {}",
                self.limits.max_depth,
                relative_directory.display()
            );
        }
        let names = match inventory_directory_entries(directory_fd, self.budget) {
            Ok(names) => names,
            Err(error) => {
                if self.budget.allow_unreadable_directories && is_permission_denied_error(&error) {
                    self.budget
                        .unreadable_directories
                        .push(relative_directory.to_path_buf());
                    return Ok(());
                }
                return Err(error);
            }
        };
        for name in names {
            self.budget
                .ensure_before_deadline("during entry inspection")?;
            let relative = relative_directory.join(&name);
            let entry_depth = depth.saturating_add(1);
            if entry_depth > self.limits.max_depth {
                bail!(
                    "repository inventory exceeded its maximum depth of {} at {}",
                    self.limits.max_depth,
                    relative.display()
                );
            }
            self.budget.consume_path(&relative, self.limits)?;
            let name_c = c_string(&name)?;
            let stat = fstatat_no_follow(directory_fd, &name_c).with_context(|| {
                format!("failed to inspect repository entry {}", relative.display())
            })?;
            if self.limits.same_device && stat.st_dev != self.root_device {
                bail!(
                    "repository inventory refused a cross-device entry: {}",
                    relative.display()
                );
            }
            #[cfg(target_os = "linux")]
            if let Some(root_mount_id) = self.root_mount_id {
                let entry_mount = linux_mount_identity_at(directory_fd, &name_c, &stat)?;
                if entry_mount.mount_id != root_mount_id {
                    bail!(
                        "repository inventory refused a mounted entry: {}",
                        relative.display()
                    );
                }
            }
            let file_kind = stat.st_mode & libc::S_IFMT;
            let kind = if file_kind == libc::S_IFDIR {
                BoundedTreeEntryKind::Directory
            } else if file_kind == libc::S_IFREG {
                BoundedTreeEntryKind::RegularFile
            } else if file_kind == libc::S_IFLNK {
                BoundedTreeEntryKind::Symlink
            } else {
                BoundedTreeEntryKind::Special
            };
            let entry = BoundedTreeEntry {
                relative_path: relative.clone(),
                kind,
                size_bytes: inventory_entry_size_bytes(stat.st_size)?,
                hard_link_count: unsigned_to_u64(stat.st_nlink),
                unix_mode: unsigned_to_u32(stat.st_mode & 0o7777),
                identity: identity_from_stat(&stat),
                modified_seconds: stat_mtime_seconds(&stat),
                modified_nanoseconds: stat_mtime_nanoseconds(&stat),
                changed_seconds: stat_ctime_seconds(&stat),
                changed_nanoseconds: stat_ctime_nanoseconds(&stat),
            };
            // Enumeration already bounds this counter by the global entry limit.
            self.budget.entries_inspected += 1;
            let decision = (self.action)(&entry)?;
            self.budget
                .ensure_before_deadline("after repository inventory callback")?;
            if matches!(
                decision,
                BoundedTreeWalkAction::Record | BoundedTreeWalkAction::RecordAndDescend
            ) {
                self.entries.push(entry.clone());
            }
            if decision == BoundedTreeWalkAction::RecordAndDescend {
                if kind != BoundedTreeEntryKind::Directory {
                    bail!(
                        "bounded tree walk requested descent through a non-directory: {}",
                        relative.display()
                    );
                }
                let child = match openat_directory(directory_fd, &name_c) {
                    Ok(child) => Some(child),
                    Err(error) => {
                        if self.budget.allow_unreadable_directories
                            && is_permission_denied_error(&error)
                        {
                            self.budget.unreadable_directories.push(relative.clone());
                            None
                        } else {
                            return Err(error).with_context(|| {
                                format!(
                                    "failed to open repository directory without following links: {}",
                                    relative.display()
                                )
                            });
                        }
                    }
                };
                if let Some(child) = &child {
                    let opened = fstat(child.as_raw_fd())?;
                    if opened.st_mode & libc::S_IFMT != libc::S_IFDIR
                        || identity_from_stat(&opened) != entry.identity
                        || (self.limits.same_device && opened.st_dev != self.root_device)
                    {
                        bail!(
                            "repository directory changed during bounded traversal: {}",
                            relative.display()
                        );
                    }
                    #[cfg(target_os = "linux")]
                    if let Some(root_mount_id) = self.root_mount_id {
                        if linux_mount_identity_for_fd(child.as_raw_fd())?.mount_id != root_mount_id
                        {
                            bail!(
                                "repository directory crossed a mount boundary while opening: {}",
                                relative.display()
                            );
                        }
                    }
                    self.walk(child.as_raw_fd(), &relative, entry_depth)?;
                    self.budget.current_relative_directory = relative_directory.to_path_buf();
                }
            }
            let rebound = fstatat_no_follow(directory_fd, &name_c).with_context(|| {
                format!(
                    "failed to revalidate repository entry after traversal: {}",
                    relative.display()
                )
            })?;
            if rebound.st_mode & libc::S_IFMT != file_kind
                || identity_from_stat(&rebound) != entry.identity
            {
                bail!(
                    "repository entry changed during bounded traversal: {}",
                    relative.display()
                );
            }
            #[cfg(target_os = "linux")]
            if let Some(root_mount_id) = self.root_mount_id {
                if linux_mount_identity_at(directory_fd, &name_c, &rebound)?.mount_id
                    != root_mount_id
                {
                    bail!(
                        "repository entry crossed a mount boundary during traversal: {}",
                        relative.display()
                    );
                }
            }
        }
        Ok(())
    }
}

/// True only for EACCES/EPERM-class failures, which std maps to
/// `ErrorKind::PermissionDenied`.
#[cfg(unix)]
fn is_permission_denied_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_error| io_error.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

#[cfg(unix)]
fn inventory_nested_repository_marker_exists(fd: RawFd) -> Result<bool> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(fd, c".git".as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::NotFound {
        Ok(false)
    } else {
        Err(error).context("failed to probe nested repository marker without following links")
    }
}

#[cfg(unix)]
fn inventory_directory_entries(fd: RawFd, budget: &mut InventoryBudget) -> Result<Vec<OsString>> {
    budget.ensure_before_deadline("before directory stream open")?;
    let dot = c".";
    let stream_fd = unsafe {
        libc::openat(
            fd,
            dot.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if stream_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to open an independent repository directory stream");
    }
    let directory = unsafe { libc::fdopendir(stream_fd) };
    if directory.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(stream_fd) };
        return Err(error).context("failed to open repository directory stream");
    }
    let mut entries = Vec::new();
    loop {
        if let Err(error) = budget.ensure_before_deadline("during directory enumeration") {
            unsafe { libc::closedir(directory) };
            return Err(error);
        }
        clear_thread_errno()?;
        let raw = unsafe { libc::readdir(directory) };
        if raw.is_null() {
            let errno = std::io::Error::last_os_error();
            unsafe { libc::closedir(directory) };
            if errno.raw_os_error().unwrap_or(0) != 0 {
                return Err(errno).context("failed while reading repository directory stream");
            }
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*raw).d_name.as_ptr()) };
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        if let Err(error) = budget.consume_entry() {
            unsafe { libc::closedir(directory) };
            return Err(error);
        }
        entries.push(OsString::from_vec(name.to_bytes().to_vec()));
    }
    entries.sort();
    budget.ensure_before_deadline("after directory entry sorting")?;
    Ok(entries)
}

#[cfg(unix)]
impl TreeBudget {
    fn new() -> Self {
        Self {
            remaining_entries: MAX_TREE_ENTRIES,
        }
    }

    fn consume(&mut self) -> Result<()> {
        self.remaining_entries = self
            .remaining_entries
            .checked_sub(1)
            .context("recursive deletion exceeded its global entry budget")?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
// One active isolation wrapper at each inclusive logical depth, 0..=MAX_TREE_DEPTH.
const MAX_ISOLATION_WRAPPERS: usize = MAX_TREE_DEPTH + 1;

#[cfg(target_os = "linux")]
struct DeletionTreeBudget {
    entries: TreeBudget,
    remaining_isolation_wrappers: usize,
}

#[cfg(target_os = "linux")]
impl DeletionTreeBudget {
    fn new(max_depth: usize) -> Self {
        Self {
            entries: TreeBudget::new(),
            remaining_isolation_wrappers: max_depth.saturating_add(1),
        }
    }

    fn consume_isolation_wrapper(&mut self, seen: &mut bool) -> Result<()> {
        if *seen {
            bail!("recursive deletion has duplicate entry isolation wrappers");
        }
        self.remaining_isolation_wrappers = self
            .remaining_isolation_wrappers
            .checked_sub(1)
            .context("recursive deletion exceeded its tree-wide isolation wrapper limit")?;
        *seen = true;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
struct VerifiedEntryIsolation {
    directory: File,
    payload_identity: FileIdentity,
    has_payload: bool,
}

#[cfg(target_os = "linux")]
fn verified_entry_isolation(
    fd: RawFd,
    name: &OsStr,
    stat: &libc::stat,
    expected_mount_id: u64,
    deadline: Option<Instant>,
) -> Result<Option<VerifiedEntryIsolation>> {
    if stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        || stat.st_mode & 0o777 != 0o700
        || stat.st_uid != unsafe { libc::geteuid() }
    {
        return Ok(None);
    }
    // Arbitrary payload names are not protocol errors. Keep the strict parser
    // for private residue auditing, but grant exemptions only to verified slots.
    let Some(payload_identity) = entry_quarantine_identity(name).ok().flatten() else {
        return Ok(None);
    };
    let expected = identity_from_stat(stat);
    if payload_identity == expected || payload_identity.device != expected.device {
        return Ok(None);
    }
    let directory = openat_directory(fd, &c_string(name)?)?;
    let opened = fstat(directory.as_raw_fd())?;
    if identity_from_stat(&opened) != expected
        || opened.st_uid != unsafe { libc::geteuid() }
        || opened.st_mode & 0o777 != 0o700
    {
        bail!("entry isolation container changed during verification");
    }
    verify_linux_mount_for_fd(
        directory.as_raw_fd(),
        expected_mount_id,
        "verified entry isolation",
    )?;
    let mut slot_budget = TreeBudget {
        remaining_entries: 2,
    };
    let entries =
        directory_entries_prefix_until(directory.as_raw_fd(), &mut slot_budget, deadline, 2)?;
    if entries.len() > 1 {
        return Ok(None);
    }
    if let Some(payload) = entries.first() {
        if payload != PAYLOAD_ENTRY_NAME {
            return Ok(None);
        }
        let payload_stat = fstatat_no_follow(directory.as_raw_fd(), c"payload")?;
        if identity_from_stat(&payload_stat) != payload_identity {
            return Ok(None);
        }
        verify_linux_mount_at(
            directory.as_raw_fd(),
            c"payload",
            &payload_stat,
            expected_mount_id,
            "verified entry isolation payload",
        )?;
    }
    Ok(Some(VerifiedEntryIsolation {
        directory,
        payload_identity,
        has_payload: !entries.is_empty(),
    }))
}

#[cfg(target_os = "linux")]
struct DeletionFrame {
    directory: File,
    depth: usize,
    names: std::vec::IntoIter<OsString>,
    isolation_wrapper_seen: bool,
}

#[cfg(target_os = "linux")]
impl DeletionFrame {
    fn open(
        directory: File,
        depth: usize,
        max_depth: usize,
        expected_mount_id: u64,
        budget: &mut DeletionTreeBudget,
        deadline: Option<Instant>,
    ) -> Result<Self> {
        ensure_before_deadline(deadline, "during recursive deletion")?;
        verify_linux_mount_for_fd(
            directory.as_raw_fd(),
            expected_mount_id,
            "quarantine directory",
        )?;
        if depth > max_depth {
            bail!("recursive deletion exceeded its maximum depth of {max_depth}");
        }
        let names = directory_entries_until(directory.as_raw_fd(), &mut budget.entries, deadline)?;
        Ok(Self {
            directory,
            depth,
            names: names.into_iter(),
            isolation_wrapper_seen: false,
        })
    }

    fn prioritize_recovery_slots(
        &mut self,
        expected_mount_id: u64,
        deadline: Option<Instant>,
    ) -> Result<()> {
        let fd = self.directory.as_raw_fd();
        let mut recovery = Vec::new();
        let mut ordinary = Vec::new();
        for name in self.names.by_ref() {
            ensure_before_deadline(deadline, "before child recovery classification")?;
            if entry_quarantine_suffix(&name).is_some() {
                let stat = fstatat_no_follow(fd, &c_string(&name)?)?;
                if verified_entry_isolation(fd, &name, &stat, expected_mount_id, deadline)?
                    .is_some()
                {
                    recovery.push(name);
                    continue;
                }
            }
            ordinary.push(name);
        }
        // Finish verified slots before an ordinary sibling can create another.
        recovery.extend(ordinary);
        self.names = recovery.into_iter();
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn audit_directory_unix(
    directory: &File,
    device: libc::dev_t,
    expected_mount_id: u64,
    policy: TreeLinkPolicy,
    max_depth: usize,
    deadline: Option<Instant>,
) -> Result<()> {
    let mut budget = DeletionTreeBudget::new(max_depth);
    let mut stack = vec![(
        DeletionFrame::open(
            directory.try_clone()?,
            0,
            max_depth,
            expected_mount_id,
            &mut budget,
            deadline,
        )?,
        false,
    )];
    while let Some((frame, is_wrapper)) = stack.last_mut() {
        let Some(name) = frame.names.next() else {
            stack.pop();
            continue;
        };
        let fd = frame.directory.as_raw_fd();
        ensure_before_deadline(deadline, "during recursive deletion audit")?;
        let cname = c_string(&name)?;
        let stat = fstatat_no_follow(fd, &cname)?;
        if stat.st_dev != device {
            bail!(
                "refusing to traverse a mounted filesystem entry: {}",
                name.to_string_lossy()
            );
        }
        verify_linux_mount_at(
            fd,
            &cname,
            &stat,
            expected_mount_id,
            "quarantine tree entry during deletion audit",
        )?;
        let kind = stat.st_mode & libc::S_IFMT;
        let child = if let Some(slot) =
            verified_entry_isolation(fd, &name, &stat, expected_mount_id, deadline)?
        {
            budget.consume_isolation_wrapper(&mut frame.isolation_wrapper_seen)?;
            // The payload consumes depth when visited inside the wrapper.
            Some((slot.directory, frame.depth, true))
        } else if kind == libc::S_IFDIR {
            let child = openat_directory(fd, &cname)?;
            let opened = fstat(child.as_raw_fd())?;
            if identity_from_stat(&opened) != identity_from_stat(&stat) {
                bail!(
                    "directory entry changed during deletion preflight: {}",
                    name.to_string_lossy()
                );
            }
            Some((child, frame.depth + 1, false))
        } else {
            if policy == TreeLinkPolicy::RejectLinksAndSpecialFiles {
                match kind {
                    libc::S_IFLNK => bail!(
                        "refusing symbolic link in artifact tree: {}",
                        name.to_string_lossy()
                    ),
                    libc::S_IFREG if stat.st_nlink != 1 => bail!(
                        "refusing hard-linked file in artifact tree: {}",
                        name.to_string_lossy()
                    ),
                    libc::S_IFREG => {}
                    _ => bail!(
                        "refusing special file in artifact tree: {}",
                        name.to_string_lossy()
                    ),
                }
            }
            None
        };
        if let Some((directory, depth, child_is_wrapper)) = child {
            // Once its only payload is opened, a verified wrapper has no work
            // left. Release the descriptor before traversing the payload.
            if *is_wrapper && frame.names.len() == 0 {
                stack.pop();
            }
            let child = DeletionFrame::open(
                directory,
                depth,
                max_depth,
                expected_mount_id,
                &mut budget,
                deadline,
            )?;
            stack.push((child, child_is_wrapper));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct DeletionBinding {
    name: std::ffi::CString,
    identity: FileIdentity,
}

#[cfg(target_os = "linux")]
struct IsolatedDeletionEntry {
    payload: Option<DeletionBinding>,
    slot: Option<DeletionBinding>,
}

#[cfg(target_os = "linux")]
struct RemovalFrame {
    directory: DeletionFrame,
    isolated: Option<IsolatedDeletionEntry>,
}

#[cfg(target_os = "linux")]
fn remove_directory_contents_unix(
    directory: &File,
    device: libc::dev_t,
    expected_mount_id: u64,
    policy: TreeLinkPolicy,
    max_depth: usize,
    deadline: Option<Instant>,
) -> Result<()> {
    let mut budget = DeletionTreeBudget::new(max_depth);
    let mut root = DeletionFrame::open(
        directory.try_clone()?,
        0,
        max_depth,
        expected_mount_id,
        &mut budget,
        deadline,
    )?;
    root.prioritize_recovery_slots(expected_mount_id, deadline)?;
    let mut stack = vec![RemovalFrame {
        directory: root,
        isolated: None,
    }];
    while let Some(frame) = stack.last_mut() {
        let fd = frame.directory.directory.as_raw_fd();
        let Some(name) = frame.directory.names.next() else {
            let frame = stack.pop().context("missing current deletion frame")?;
            drop(frame.directory);
            if let Some(isolated) = frame.isolated {
                let parent = stack.last().context("missing parent deletion frame")?;
                let parent_fd = parent.directory.directory.as_raw_fd();
                let slot = isolated
                    .slot
                    .as_ref()
                    .map(|slot| reopen_deletion_slot(parent_fd, slot, expected_mount_id))
                    .transpose()?;
                let payload_fd = slot.as_ref().map_or(parent_fd, AsRawFd::as_raw_fd);
                let payload = isolated
                    .payload
                    .as_ref()
                    .context("missing isolated directory binding")?;
                unlink_isolated_child_unix(
                    payload_fd,
                    payload,
                    libc::S_IFDIR,
                    expected_mount_id,
                    deadline,
                )?;
                drop(slot);
                isolated.remove_empty_slot(parent_fd, expected_mount_id, deadline)?;
            }
            continue;
        };
        let (isolated, slot) = isolate_deletion_entry(
            &mut frame.directory,
            &name,
            device,
            expected_mount_id,
            &mut budget,
            deadline,
        )?;
        let isolated_fd = slot.as_ref().map_or(fd, AsRawFd::as_raw_fd);
        let child = if let Some(payload) = &isolated.payload {
            open_or_unlink_isolated_child(
                isolated_fd,
                payload,
                expected_mount_id,
                policy,
                deadline,
            )?
        } else {
            None
        };
        // Reopen and verify the slot on return from a directory. This keeps
        // only one held directory per logical depth even on fallback filesystems.
        drop(slot);
        if let Some(child) = child {
            let mut child = DeletionFrame::open(
                child,
                frame.directory.depth + 1,
                max_depth,
                expected_mount_id,
                &mut budget,
                deadline,
            )?;
            child.prioritize_recovery_slots(expected_mount_id, deadline)?;
            stack.push(RemovalFrame {
                directory: child,
                isolated: Some(isolated),
            });
        } else {
            isolated.remove_empty_slot(fd, expected_mount_id, deadline)?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn isolate_deletion_entry(
    frame: &mut DeletionFrame,
    name: &OsStr,
    device: libc::dev_t,
    expected_mount_id: u64,
    budget: &mut DeletionTreeBudget,
    deadline: Option<Instant>,
) -> Result<(IsolatedDeletionEntry, Option<File>)> {
    ensure_before_deadline(deadline, "before child quarantine")?;
    let fd = frame.directory.as_raw_fd();
    let source_name = c_string(name)?;
    let stat = fstatat_no_follow(fd, &source_name)?;
    if stat.st_dev != device {
        bail!(
            "filesystem entry changed across devices during deletion: {}",
            name.to_string_lossy()
        );
    }
    verify_linux_mount_at(
        fd,
        &source_name,
        &stat,
        expected_mount_id,
        "quarantine tree entry before child rename",
    )?;
    let expected = identity_from_stat(&stat);
    // Reuse a slot surviving an interrupted unlink.
    if let Some(slot) = verified_entry_isolation(fd, name, &stat, expected_mount_id, deadline)? {
        budget.consume_isolation_wrapper(&mut frame.isolation_wrapper_seen)?;
        let entry = IsolatedDeletionEntry {
            payload: slot.has_payload.then_some(DeletionBinding {
                name: c"payload".to_owned(),
                identity: slot.payload_identity,
            }),
            slot: Some(DeletionBinding {
                name: source_name,
                identity: expected,
            }),
        };
        return Ok((entry, Some(slot.directory)));
    }
    let quarantine_c = c_string(&entry_quarantine_name(name, &expected))?;
    let (slot, slot_binding, isolated_name) =
        match rename_noreplace_fd(fd, &source_name, &quarantine_c) {
            Ok(()) => (None, None, quarantine_c),
            Err(error) if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) => {
                let slot = private_slot(fd, &quarantine_c, true)?;
                let before = fstatat_no_follow(fd, &source_name)?;
                if identity_from_stat(&before) != expected
                    || before.st_mode & libc::S_IFMT != stat.st_mode & libc::S_IFMT
                {
                    bail!("child entry changed before exclusive-slot isolation");
                }
                verify_linux_mount_at(
                    fd,
                    &source_name,
                    &before,
                    expected_mount_id,
                    "child before isolation",
                )?;
                if unsafe {
                    libc::renameat(
                        fd,
                        source_name.as_ptr(),
                        slot.as_raw_fd(),
                        c"payload".as_ptr(),
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error())
                        .context("failed to isolate deletion entry");
                }
                slot.sync_all()?;
                if fstatat_optional_no_follow(fd, &source_name)?.is_some() {
                    bail!("isolated entry source reappeared");
                }
                let binding = DeletionBinding {
                    name: quarantine_c,
                    identity: identity_from_stat(&fstat(slot.as_raw_fd())?),
                };
                (Some(slot), Some(binding), c"payload".to_owned())
            }
            Err(error) => {
                return Err(error).context("failed to quarantine child entry before deletion")
            }
        };
    let isolated_fd = slot.as_ref().map_or(fd, AsRawFd::as_raw_fd);
    let rebound = fstatat_no_follow(isolated_fd, &isolated_name)?;
    if identity_from_stat(&rebound) != expected
        || rebound.st_mode & libc::S_IFMT != stat.st_mode & libc::S_IFMT
    {
        bail!(
            "child entry identity changed during quarantine: {}",
            name.to_string_lossy()
        );
    }
    verify_linux_mount_at(
        isolated_fd,
        &isolated_name,
        &rebound,
        expected_mount_id,
        "quarantined child after rename",
    )?;
    if fstatat_optional_no_follow(fd, &source_name)?.is_some() {
        bail!("child source name reappeared during quarantine");
    }
    Ok((
        IsolatedDeletionEntry {
            payload: Some(DeletionBinding {
                name: isolated_name,
                identity: expected,
            }),
            slot: slot_binding,
        },
        slot,
    ))
}

#[cfg(target_os = "linux")]
fn verify_deletion_slot(stat: &libc::stat, slot: &DeletionBinding) -> Result<()> {
    if identity_from_stat(stat) != slot.identity
        || stat.st_mode & libc::S_IFMT != libc::S_IFDIR
        || stat.st_mode & 0o777 != 0o700
        || stat.st_uid != unsafe { libc::geteuid() }
    {
        bail!("entry isolation container changed before cleanup");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn reopen_deletion_slot(fd: RawFd, slot: &DeletionBinding, expected_mount_id: u64) -> Result<File> {
    let directory = openat_directory(fd, &slot.name)?;
    verify_deletion_slot(&fstat(directory.as_raw_fd())?, slot)?;
    verify_linux_mount_for_fd(
        directory.as_raw_fd(),
        expected_mount_id,
        "reopened entry isolation",
    )?;
    Ok(directory)
}

#[cfg(target_os = "linux")]
impl IsolatedDeletionEntry {
    fn remove_empty_slot(
        self,
        fd: RawFd,
        expected_mount_id: u64,
        deadline: Option<Instant>,
    ) -> Result<()> {
        if let Some(slot) = self.slot {
            ensure_before_deadline(deadline, "before entry isolation cleanup")?;
            let rebound = fstatat_no_follow(fd, &slot.name)?;
            verify_deletion_slot(&rebound, &slot)?;
            verify_linux_mount_at(
                fd,
                &slot.name,
                &rebound,
                expected_mount_id,
                "entry isolation cleanup",
            )?;
            if unsafe { libc::unlinkat(fd, slot.name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed to remove entry isolation container");
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn open_or_unlink_isolated_child(
    fd: RawFd,
    binding: &DeletionBinding,
    expected_mount_id: u64,
    policy: TreeLinkPolicy,
    deadline: Option<Instant>,
) -> Result<Option<File>> {
    let quarantined = fstatat_no_follow(fd, &binding.name)?;
    if identity_from_stat(&quarantined) != binding.identity {
        bail!("quarantined child identity changed before deletion");
    }
    verify_linux_mount_at(
        fd,
        &binding.name,
        &quarantined,
        expected_mount_id,
        "quarantined child before deletion",
    )?;
    let kind = quarantined.st_mode & libc::S_IFMT;
    if kind == libc::S_IFDIR {
        let child = openat_directory(fd, &binding.name)?;
        if identity_from_stat(&fstat(child.as_raw_fd())?) != binding.identity {
            bail!(
                "directory entry changed during deletion: {:?}",
                binding.name
            );
        }
        // DeletionFrame::open verifies the opened directory's mount before scanning it.
        return Ok(Some(child));
    }
    if policy == TreeLinkPolicy::RejectLinksAndSpecialFiles
        && (kind != libc::S_IFREG || quarantined.st_nlink != 1)
    {
        bail!(
            "artifact entry changed to an unsafe type: {:?}",
            binding.name
        );
    }
    unlink_isolated_child_unix(fd, binding, kind, expected_mount_id, deadline)?;
    Ok(None)
}

#[cfg(target_os = "linux")]
fn unlink_isolated_child_unix(
    fd: RawFd,
    binding: &DeletionBinding,
    kind: libc::mode_t,
    expected_mount_id: u64,
    deadline: Option<Instant>,
) -> Result<()> {
    let directory = kind == libc::S_IFDIR;
    if directory {
        ensure_before_deadline(deadline, "before child directory unlink")?;
    }
    let rebound = fstatat_no_follow(fd, &binding.name)?;
    if identity_from_stat(&rebound) != binding.identity || rebound.st_mode & libc::S_IFMT != kind {
        bail!(
            "child entry binding changed immediately before unlink: {:?}",
            binding.name
        );
    }
    verify_linux_mount_at(
        fd,
        &binding.name,
        &rebound,
        expected_mount_id,
        "quarantine child before removal",
    )?;
    if !directory {
        ensure_before_deadline(deadline, "before child unlink")?;
    }
    let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
    if unsafe { libc::unlinkat(fd, binding.name.as_ptr(), flags) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to unlink child {:?}", binding.name));
    }
    Ok(())
}

#[cfg(unix)]
fn directory_entries(fd: RawFd, budget: &mut TreeBudget) -> Result<Vec<OsString>> {
    directory_entries_until(fd, budget, None)
}

#[cfg(unix)]
fn directory_entries_until(
    fd: RawFd,
    budget: &mut TreeBudget,
    deadline: Option<Instant>,
) -> Result<Vec<OsString>> {
    directory_entries_prefix_until(fd, budget, deadline, usize::MAX)
}

#[cfg(unix)]
fn directory_entries_prefix_until(
    fd: RawFd,
    budget: &mut TreeBudget,
    deadline: Option<Instant>,
    limit: usize,
) -> Result<Vec<OsString>> {
    ensure_before_deadline(deadline, "before directory enumeration")?;
    let dot = c".";
    let stream_fd = unsafe {
        libc::openat(
            fd,
            dot.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if stream_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to open an independent directory stream handle");
    }
    let directory = unsafe { libc::fdopendir(stream_fd) };
    if directory.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(stream_fd) };
        return Err(error).context("failed to open directory stream");
    }
    let mut entries = Vec::new();
    loop {
        if let Err(error) = ensure_before_deadline(deadline, "during directory enumeration") {
            unsafe { libc::closedir(directory) };
            return Err(error);
        }
        clear_thread_errno()?;
        let entry = unsafe { libc::readdir(directory) };
        if entry.is_null() {
            let errno = std::io::Error::last_os_error();
            unsafe { libc::closedir(directory) };
            if errno.raw_os_error().unwrap_or(0) != 0 {
                return Err(errno).context("failed while reading directory stream");
            }
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        if let Err(error) = budget.consume() {
            unsafe { libc::closedir(directory) };
            return Err(error);
        }
        entries.push(OsString::from_vec(name.to_bytes().to_vec()));
        if entries.len() >= limit {
            unsafe { libc::closedir(directory) };
            break;
        }
    }
    entries.sort();
    Ok(entries)
}

fn ensure_before_deadline(deadline: Option<Instant>, phase: &str) -> Result<()> {
    #[cfg(test)]
    {
        let forced = SCAVENGE_DEADLINE_HOOK.with(|slot| {
            let mut slot = slot.borrow_mut();
            let triggered = slot.as_mut().is_some_and(|hook| hook(phase));
            if triggered {
                slot.take();
            }
            triggered
        });
        if forced {
            bail!("private directory scavenging exceeded its total time budget at {phase}");
        }
    }
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        bail!("private directory scavenging exceeded its total time budget at {phase}");
    }
    Ok(())
}

#[cfg(test)]
type ScavengeDeadlineHook = Box<dyn FnMut(&str) -> bool>;

#[cfg(test)]
thread_local! {
    static SCAVENGE_DEADLINE_HOOK: std::cell::RefCell<Option<ScavengeDeadlineHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(crate) fn set_scavenge_deadline_hook(
    hook: impl FnMut(&str) -> bool + 'static,
) -> ScavengeDeadlineHookGuard {
    SCAVENGE_DEADLINE_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    ScavengeDeadlineHookGuard
}

#[cfg(test)]
#[must_use]
pub(crate) struct ScavengeDeadlineHookGuard;

#[cfg(test)]
impl Drop for ScavengeDeadlineHookGuard {
    fn drop(&mut self) {
        SCAVENGE_DEADLINE_HOOK.with(|slot| slot.borrow_mut().take());
    }
}

#[cfg(target_os = "linux")]
fn clear_thread_errno() -> Result<()> {
    unsafe { *libc::__errno_location() = 0 };
    Ok(())
}

#[cfg(target_os = "macos")]
fn clear_thread_errno() -> Result<()> {
    unsafe { *libc::__error() = 0 };
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn clear_thread_errno() -> Result<()> {
    bail!("directory iteration is unsupported for this Unix errno ABI")
}

#[cfg(unix)]
fn openat_directory(fd: RawFd, name: &std::ffi::CStr) -> Result<File> {
    let opened = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if opened < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to open directory entry without following links");
    }
    Ok(unsafe { File::from_raw_fd(opened) })
}

#[cfg(unix)]
fn validate_owned_direct_child_stat(
    stat: &libc::stat,
    expected_identity: &FileIdentity,
    kind: DirectChildType,
) -> Result<()> {
    let observed_kind = stat.st_mode & libc::S_IFMT;
    let kind_is_safe = match kind {
        DirectChildType::SingleLinkRegularFile => {
            observed_kind == libc::S_IFREG && stat.st_nlink == 1
        }
        DirectChildType::Directory => observed_kind == libc::S_IFDIR && stat.st_nlink != 0,
    };
    if !kind_is_safe
        || stat.st_uid != unsafe { libc::geteuid() }
        || identity_from_stat(stat) != *expected_identity
    {
        bail!("bound direct child type, ownership, linkage, or identity changed");
    }
    Ok(())
}

#[cfg(unix)]
fn fstat(fd: RawFd) -> Result<libc::stat> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to inspect file handle");
    }
    Ok(stat)
}

#[cfg(unix)]
fn fstatat_no_follow(fd: RawFd, name: &std::ffi::CStr) -> Result<libc::stat> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(fd, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to inspect directory entry without following links");
    }
    Ok(stat)
}

#[cfg(target_os = "linux")]
fn fstatat_optional_no_follow(fd: RawFd, name: &std::ffi::CStr) -> Result<Option<libc::stat>> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(fd, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
        return Ok(Some(stat));
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::NotFound {
        Ok(None)
    } else {
        Err(error).context("failed to inspect optional directory entry without following links")
    }
}

#[cfg(unix)]
fn identity_from_stat(stat: &libc::stat) -> FileIdentity {
    FileIdentity {
        device: device_id_to_u64(stat.st_dev),
        file: unsigned_to_u64(stat.st_ino),
    }
}
