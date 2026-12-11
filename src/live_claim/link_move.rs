#[cfg(target_os = "linux")]
fn claim_entry_stat(directory: &File, name: &OsStr) -> Result<libc::stat> {
    let name = claim_c_string(name)?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("failed to inspect claim move entry");
    }
    Ok(stat)
}

#[cfg(target_os = "linux")]
fn claim_stat_identity(stat: &libc::stat) -> FileIdentity {
    FileIdentity {
        device: crate::safe_state::device_id_to_u64(stat.st_dev),
        file: crate::safe_state::unsigned_to_u64(stat.st_ino),
    }
}

#[cfg(target_os = "linux")]
fn read_linked_claim(directory: &File, name: &OsStr, links: u64) -> Result<ClaimFileGeneration> {
    use std::io::Read;
    let cname = claim_c_string(name)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            cname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to open claim move generation");
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let before = file.metadata()?;
    if !before.is_file()
        || before.nlink() != links
        || before.uid() != unsafe { libc::geteuid() }
        || before.len() > MAX_CLAIM_BYTES
    {
        bail!("claim move requires an owned bounded regular file with the exact link count");
    }
    let identity = FileIdentity {
        device: before.dev(),
        file: before.ino(),
    };
    let mut bytes = Vec::new();
    (&file).take(MAX_CLAIM_BYTES + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    let rebound = claim_entry_stat(directory, name)?;
    if bytes.len() as u64 > MAX_CLAIM_BYTES
        || before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.len() != after.len()
        || before.len() != bytes.len() as u64
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
        || after.nlink() != links
        || claim_stat_identity(&rebound) != identity
        || rebound.st_mode & libc::S_IFMT != libc::S_IFREG
        || crate::safe_state::unsigned_to_u64(rebound.st_nlink) != links
    {
        bail!("claim move generation changed during bounded read");
    }
    Ok(ClaimFileGeneration { identity, bytes })
}

#[cfg(target_os = "linux")]
fn move_regular_noreplace(directory: &File, source: &OsStr, target: &OsStr) -> Result<()> {
    let source_c = claim_c_string(source)?;
    let target_c = claim_c_string(target)?;
    #[cfg(test)]
    let injected = CLAIM_TEST_NOREPLACE_ERRNO.with(std::cell::Cell::get);
    #[cfg(not(test))]
    let injected: Option<i32> = None;
    let error = if let Some(errno) = injected {
        std::io::Error::from_raw_os_error(errno)
    } else if unsafe {
        libc::renameat2(
            directory.as_raw_fd(),
            source_c.as_ptr(),
            directory.as_raw_fd(),
            target_c.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } == 0
    {
        return Ok(());
    } else {
        std::io::Error::last_os_error()
    };
    if !matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) {
        return Err(error).context("claim no-replace rename was refused");
    }
    let expected = read_linked_claim(directory, source, 1)?;
    let intent = ClaimLinkIntent::new(source, target, &expected);
    let intent_c = claim_c_string(&intent.name)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            intent_c.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to reserve claim link intent");
    }
    let proof = unsafe { File::from_raw_fd(fd) };
    proof.sync_all()?;
    directory.sync_all()?;
    if unsafe {
        libc::linkat(
            directory.as_raw_fd(),
            source_c.as_ptr(),
            directory.as_raw_fd(),
            target_c.as_ptr(),
            0,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        unlink_claim_link_intent(directory, &intent.name)?;
        return Err(error).context("exclusive regular claim link fallback is unavailable or target exists; refusing overwrite");
    }
    if read_linked_claim(directory, target, 2)? != expected
        || read_linked_claim(directory, source, 2)? != expected
    {
        bail!("claim link fallback identity/content changed; preserving both entries");
    }
    directory.sync_all()?;
    maybe_inject_claim_fallback_crash(ClaimFallbackCrashPoint::LinkPublication)?;
    let rebound = claim_entry_stat(directory, source)?;
    if claim_stat_identity(&rebound) != expected.identity
        || rebound.st_mode & libc::S_IFMT != libc::S_IFREG
        || rebound.st_nlink != 2
    {
        bail!("claim link source changed immediately before unlink");
    }
    if unsafe { libc::unlinkat(directory.as_raw_fd(), source_c.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to finish exclusive claim link move");
    }
    directory.sync_all()?;
    if read_linked_claim(directory, target, 1)? != expected {
        bail!("claim link move target changed after source unlink");
    }
    unlink_claim_link_intent(directory, &intent.name)
}

// The empty, exclusively created journal is durable before linkat. Encoding
// the entire authorization in its name avoids a partially written journal.
#[cfg(target_os = "linux")]
const CLAIM_LINK_INTENT_PREFIX: &str = ".mars-live-link-v1.";
#[cfg(target_os = "linux")]
const LEGACY_CLAIM_LINK_INTENT_PREFIX: &str = ".maco-live-link-v1.";

#[cfg(target_os = "linux")]
struct ClaimLinkIntent {
    name: OsString,
    source: String,
    target: String,
    identity: FileIdentity,
    checksum: String,
}

#[cfg(target_os = "linux")]
impl ClaimLinkIntent {
    fn new(source: &OsStr, target: &OsStr, generation: &ClaimFileGeneration) -> Self {
        let source = compact_claim_checksum(source.as_bytes());
        let target = compact_claim_checksum(target.as_bytes());
        let checksum = compact_claim_checksum(&generation.bytes);
        let identity = generation.identity.clone();
        let name = OsString::from(format!(
            "{CLAIM_LINK_INTENT_PREFIX}{source}.{target}.{:016x}.{:016x}.{checksum}{CLAIM_TRANSACTION_SUFFIX}",
            identity.device, identity.file
        ));
        Self {
            name,
            source,
            target,
            identity,
            checksum,
        }
    }

    fn parse(name: &OsStr) -> Result<Option<Self>> {
        let Some(body) = claim_transaction_body(
            name,
            CLAIM_LINK_INTENT_PREFIX,
            LEGACY_CLAIM_LINK_INTENT_PREFIX,
        )?
        else {
            return Ok(None);
        };
        let fields = body.split('.').collect::<Vec<_>>();
        let [source, target, device, file, checksum] = fields.as_slice() else {
            bail!("invalid claim link intent");
        };
        if ![source, target, checksum]
            .iter()
            .all(|s| is_compact_claim_checksum(s))
        {
            bail!("invalid claim link intent checksum");
        }
        if source == target {
            bail!("ambiguous claim link intent binding");
        }
        Ok(Some(Self {
            name: name.to_os_string(),
            source: (*source).into(),
            target: (*target).into(),
            identity: FileIdentity {
                device: parse_fixed_lower_hex_u64(device).context("invalid claim link identity")?,
                file: parse_fixed_lower_hex_u64(file).context("invalid claim link identity")?,
            },
            checksum: (*checksum).into(),
        }))
    }

    fn verify(&self, generation: &ClaimFileGeneration) -> Result<()> {
        if generation.identity != self.identity
            || compact_claim_checksum(&generation.bytes) != self.checksum
        {
            bail!("interrupted claim link move has conflicting identity or contents");
        }
        Ok(())
    }

    // A regular claim is moved to or from its own staged or displaced name.
    // Check that binding even when only one endpoint survived the interruption.
    fn verify_endpoint(&self, name: &OsStr, other_checksum: &str) -> Result<bool> {
        if name
            .to_str()
            .is_some_and(|text| validate_claim_file_name(text).is_ok())
        {
            return Ok(true);
        }
        if let Some(claim) = canonical_claim_temp_target(name) {
            if compact_claim_checksum(claim.as_bytes()) == other_checksum {
                return Ok(false);
            }
        } else if let Some(transaction) = ClaimFallbackTransaction::parse(name)? {
            if transaction.target_checksum == other_checksum
                && transaction.old_identity == self.identity
                && transaction.old_checksum == self.checksum
            {
                return Ok(false);
            }
        }
        bail!("claim link intent endpoint is not bound to its claim");
    }
}

#[cfg(target_os = "linux")]
fn unlink_claim_link_intent(directory: &File, name: &OsStr) -> Result<()> {
    if unsafe { libc::unlinkat(directory.as_raw_fd(), claim_c_string(name)?.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to remove claim link intent");
    }
    directory.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn recover_linked_claim_moves(root: &SafeRoot, lock: &KernelStateLock) -> Result<()> {
    let directory = open_claim_board_directory(root)?;
    let names = raw_claim_entry_names(root, MAX_CLAIM_ENTRIES + MAX_CLAIM_RESIDUE_ENTRIES)?;
    let mut intent = None;
    for name in &names {
        let Some(parsed) = ClaimLinkIntent::parse(name)? else {
            continue;
        };
        if intent.replace(parsed).is_some() {
            bail!("claim board contains duplicate or ambiguous claim link intents");
        }
    }
    if let Some(intent) = intent {
        // Check for competing fallback paths before changing either endpoint or the journal.
        let _ = find_claim_fallback_transaction(&names)?;
        let name = &intent.name;
        let proof = read_linked_claim(&directory, name, 1)?;
        if !proof.bytes.is_empty() || claim_entry_stat(&directory, name)?.st_mode & 0o777 != 0o600 {
            bail!("claim link intent must be empty and owner-private");
        }
        // Old intents hash the full legacy destination name, including its prefix.
        let find = |checksum: &str| -> Result<Option<&OsString>> {
            let mut found = None;
            for candidate in &names {
                if compact_claim_checksum(candidate.as_bytes()) == checksum
                    && root.direct_child_exists(candidate)?
                {
                    if found.is_some() {
                        bail!("ambiguous claim link intent binding");
                    }
                    found = Some(candidate);
                }
            }
            Ok(found)
        };
        let source = find(&intent.source)?;
        let target = find(&intent.target)?;
        let source_is_claim = source
            .map(|name| intent.verify_endpoint(name, &intent.target))
            .transpose()?;
        let target_is_claim = target
            .map(|name| intent.verify_endpoint(name, &intent.source))
            .transpose()?;
        if matches!((source_is_claim, target_is_claim), (Some(source), Some(target)) if source == target)
        {
            bail!("claim link intent must bind a claim to its transaction entry");
        }
        verify_claim_board_lock(root, lock)?;
        match (source, target) {
            (Some(source), Some(target)) => {
                let generation = read_linked_claim(&directory, source, 2)?;
                intent.verify(&generation)?;
                if read_linked_claim(&directory, target, 2)? != generation {
                    bail!("interrupted claim link move has conflicting identity or contents");
                }
                root.verify()?;
                let rebound = claim_entry_stat(&directory, source)?;
                if claim_stat_identity(&rebound) != intent.identity || rebound.st_nlink != 2 {
                    bail!("linked claim source changed before recovery unlink");
                }
                if unsafe {
                    libc::unlinkat(directory.as_raw_fd(), claim_c_string(source)?.as_ptr(), 0)
                } != 0
                {
                    return Err(std::io::Error::last_os_error())
                        .context("failed to finish interrupted claim link");
                }
                directory.sync_all()?;
                intent.verify(&read_linked_claim(&directory, target, 1)?)?;
            }
            (Some(source), None) => intent.verify(&read_linked_claim(&directory, source, 1)?)?,
            (None, Some(target)) => intent.verify(&read_linked_claim(&directory, target, 1)?)?,
            (None, None) => bail!("claim link intent lost both bound generations"),
        }
        if read_linked_claim(&directory, name, 1)? != proof {
            bail!("claim link intent changed during recovery");
        }
        unlink_claim_link_intent(&directory, name)?;
    }
    // Ordinary pre-publication .tmp files have one link and no link intent.
    // They remain subject to the canonical writer-residue scavenger. A stray
    // multi-link file is never treated as uncommitted staging.
    Ok(())
}
