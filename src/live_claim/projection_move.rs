// The manifest lives in authority storage. It authorizes an exclusive
// projection transaction directory before any file is created, then persists
// each inode before writing bytes or displacing the recorded generation.
#[cfg(target_os = "linux")]
fn projection_stage_root(root: &SafeRoot, stage: &ProjectionStage) -> Result<Option<SafeRoot>> {
    if !root.direct_child_exists(&stage.directory)? {
        return Ok(None);
    }
    let binding = root.bind_existing_direct_child_directory(&stage.directory)?;
    if stage
        .directory_identity
        .as_ref()
        .is_some_and(|identity| identity != binding.identity())
    {
        return Err(projection_tampered());
    }
    let slot = SafeRoot::open_existing(binding.path())?;
    let names = slot.direct_child_names_bounded(2)?;
    if names
        .iter()
        .any(|name| name != "next" && name != "previous")
        || (stage.directory_identity.is_none() && !names.is_empty())
    {
        return Err(projection_tampered());
    }
    Ok(Some(slot))
}

#[cfg(target_os = "linux")]
fn read_projection_generation(
    root: &SafeRoot,
    name: &OsStr,
    manifest: &ProjectionManifest,
) -> Result<ClaimFileGeneration> {
    let directory = open_claim_board_directory(root)?;
    let stat = claim_entry_stat(&directory, name)?;
    if stat.st_nlink == 2 {
        let intent = manifest
            .pending
            .as_ref()
            .filter(|intent| name == OsStr::new(&intent.name))
            .context("unbound linked projection")?;
        let stage = intent
            .stage
            .as_ref()
            .context("linked projection has no stage")?;
        let slot =
            projection_stage_root(root, stage)?.context("linked projection lost its stage")?;
        let generation = read_linked_claim(&directory, name, 2)?;
        if stage.identity.as_ref() != Some(&generation.identity)
            || generation.bytes != intent.contents
            || read_linked_claim(&open_claim_board_directory(&slot)?, OsStr::new("next"), 2)?
                != generation
        {
            return Err(projection_tampered());
        }
        return Ok(generation);
    }
    read_entry_generation(root, name, MAX_CLAIM_BYTES)
}

#[cfg(not(target_os = "linux"))]
fn read_projection_generation(
    root: &SafeRoot,
    name: &OsStr,
    _manifest: &ProjectionManifest,
) -> Result<ClaimFileGeneration> {
    read_entry_generation(root, name, MAX_CLAIM_BYTES)
}

#[cfg(target_os = "linux")]
fn inspect_projection_stage(
    root: &SafeRoot,
    manifest: &ProjectionManifest,
    projected: &BTreeMap<String, ClaimFileGeneration>,
) -> Result<()> {
    let Some(intent) = &manifest.pending else {
        return Ok(());
    };
    let Some(stage) = &intent.stage else {
        return Ok(());
    };
    let published = projected.get(&intent.name).is_some_and(|generation| {
        Some(&generation.identity) == stage.identity.as_ref() && generation.bytes == intent.contents
    });
    let Some(slot) = projection_stage_root(root, stage)? else {
        let unchanged = match (
            manifest.records.get(&intent.name),
            projected.get(&intent.name),
        ) {
            (Some(previous), Some(generation)) => *previous == projection_record(generation),
            (None, None) => true,
            _ => false,
        };
        if (published && stage.cleanup_authorized)
            || (stage.directory_identity.is_none() && unchanged)
        {
            return Ok(());
        }
        return Err(projection_tampered());
    };
    if stage.cleanup_authorized && !published {
        return Err(projection_tampered());
    }
    let directory = open_claim_board_directory(&slot)?;
    let mut previous_present = false;
    if slot.direct_child_exists("previous")? {
        let previous = read_linked_claim(&directory, OsStr::new("previous"), 1)?;
        if manifest.records.get(&intent.name) != Some(&projection_record(&previous)) {
            return Err(projection_tampered());
        }
        previous_present = true;
    }
    if slot.direct_child_exists("next")? {
        let links = if published && claim_entry_stat(&directory, OsStr::new("next"))?.st_nlink == 2
        {
            2
        } else {
            1
        };
        let next = read_linked_claim(&directory, OsStr::new("next"), links)?;
        if stage
            .identity
            .as_ref()
            .is_some_and(|identity| identity != &next.identity)
            || (stage.identity.is_none() && !next.bytes.is_empty())
            || if previous_present || published || stage.cleanup_authorized {
                next.bytes != intent.contents
            } else {
                !intent.contents.starts_with(&next.bytes)
            }
        {
            return Err(projection_tampered());
        }
    } else if stage.identity.is_some() && !published {
        return Err(projection_tampered());
    }
    // The recorded generation may remain at the target only before displacement.
    // Once the new generation is published, absence of `previous` is authorized
    // exclusively by the durable cleanup flag, even after the stage unlink.
    if manifest.records.contains_key(&intent.name)
        && !stage.cleanup_authorized
        && (published || !projected.contains_key(&intent.name))
        && !previous_present
    {
        return Err(projection_tampered());
    }
    if previous_present && projected.contains_key(&intent.name) && !published {
        return Err(projection_tampered());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn inspect_projection_stage(
    _root: &SafeRoot,
    manifest: &ProjectionManifest,
    _projected: &BTreeMap<String, ClaimFileGeneration>,
) -> Result<()> {
    if manifest
        .pending
        .as_ref()
        .is_some_and(|intent| intent.stage.is_some())
    {
        bail!("projection transaction recovery requires Linux handle-relative operations");
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
type ProjectionBeforeDisplace = Box<dyn FnOnce()>;

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static PROJECTION_MOVE_CRASH: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    static PROJECTION_WRITE_CRASH: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static PROJECTION_BEFORE_DISPLACE: std::cell::RefCell<Option<ProjectionBeforeDisplace>> = const { std::cell::RefCell::new(None) };
    static PROJECTION_LINK_ERRNO: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

#[cfg(target_os = "linux")]
fn link_projection_stage(
    stage: &File,
    directory: &File,
    target: &std::ffi::CStr,
) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(errno) = PROJECTION_LINK_ERRNO.with(|fault| fault.take()) {
        return Err(std::io::Error::from_raw_os_error(errno));
    }
    if unsafe {
        libc::linkat(
            stage.as_raw_fd(),
            c"next".as_ptr(),
            directory.as_raw_fd(),
            target.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn publish_projection_generation(
    authority: &SafeRoot,
    lock: &KernelStateLock,
    root: &SafeRoot,
    manifest: &mut ProjectionManifest,
) -> Result<()> {
    if manifest
        .pending
        .as_ref()
        .context("missing projection intent")?
        .stage
        .is_none()
    {
        let counter = CLAIM_TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64 ^ counter;
        manifest
            .pending
            .as_mut()
            .context("missing projection intent")?
            .stage = Some(ProjectionStage {
            directory: format!(
                "{}{}-{nonce}.txn",
                manifest.namespace.stage_prefix(),
                std::process::id()
            ),
            directory_identity: None,
            identity: None,
            cleanup_authorized: false,
        });
        write_projection_manifest(authority, lock, manifest)?;
    }
    let mut intent = manifest
        .pending
        .clone()
        .context("missing projection intent")?;
    let mut stage = intent.stage.clone().context("missing projection stage")?;
    let projected = projection_snapshot(root.path(), manifest)?;
    verify_projection_state(&authority_claims(authority)?, &projected, manifest)?;
    let published = projected.get(&intent.name).is_some_and(|generation| {
        stage.identity.as_ref() == Some(&generation.identity) && generation.bytes == intent.contents
    });
    if published && !root.direct_child_exists(&stage.directory)? {
        return Ok(());
    }
    if !root.direct_child_exists(&stage.directory)? {
        let reserved = root.reserve_direct_child_directory(&stage.directory)?;
        root.sync_directory_fenced()?;
        stage.directory_identity = Some(reserved.identity().clone());
    } else if stage.directory_identity.is_none() {
        let reserved = root.bind_existing_direct_child_directory(&stage.directory)?;
        if !reserved.is_empty()? {
            return Err(projection_tampered());
        }
        stage.directory_identity = Some(reserved.identity().clone());
    }
    intent.stage = Some(stage.clone());
    manifest.pending = Some(intent.clone());
    write_projection_manifest(authority, lock, manifest)?;
    let slot = projection_stage_root(root, &stage)?.context("projection stage disappeared")?;
    let directory = open_claim_board_directory(root)?;
    let stage_directory = open_claim_board_directory(&slot)?;
    if !published {
        let flags = if slot.direct_child_exists("next")? {
            0
        } else {
            libc::O_CREAT | libc::O_EXCL
        };
        let fd = unsafe {
            libc::openat(
                stage_directory.as_raw_fd(),
                c"next".as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | flags,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to create projection staging file");
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.sync_all()?;
        slot.sync_directory_fenced()?;
        #[cfg(test)]
        if PROJECTION_WRITE_CRASH.with(|fault| fault.get() == Some(0)) {
            PROJECTION_WRITE_CRASH.with(|fault| fault.set(None));
            bail!("injected crash immediately after projection temp creation");
        }
        let observed = read_linked_claim(&stage_directory, OsStr::new("next"), 1)?;
        if stage
            .identity
            .as_ref()
            .is_some_and(|identity| identity != &observed.identity)
            || (stage.identity.is_none() && !observed.bytes.is_empty())
            || if slot.direct_child_exists("previous")? {
                observed.bytes != intent.contents
            } else {
                !intent.contents.starts_with(&observed.bytes)
            }
            || (FileIdentity {
                device: file.metadata()?.dev(),
                file: file.metadata()?.ino(),
            }) != observed.identity
        {
            return Err(projection_tampered());
        }
        stage.identity = Some(observed.identity);
        intent.stage = Some(stage.clone());
        manifest.pending = Some(intent.clone());
        write_projection_manifest(authority, lock, manifest)?;
        #[cfg(test)]
        if let Some(length) = PROJECTION_WRITE_CRASH.with(|fault| fault.take()) {
            file.write_all(&intent.contents[..length.min(intent.contents.len())])?;
            file.sync_all()?;
            bail!("injected crash during projection staging write");
        }
        file.write_all(&intent.contents)?;
        file.sync_all()?;
        let staged = read_linked_claim(&stage_directory, OsStr::new("next"), 1)?;
        if stage.identity.as_ref() != Some(&staged.identity) || staged.bytes != intent.contents {
            return Err(projection_tampered());
        }
        if let Some(previous) = manifest.records.get(&intent.name) {
            if !slot.direct_child_exists("previous")? {
                #[cfg(test)]
                PROJECTION_BEFORE_DISPLACE.with(|hook| {
                    if let Some(hook) = hook.borrow_mut().take() {
                        hook();
                    }
                });
                // The destination is inside an exclusive, identity-bound slot.
                // Verify the generation actually displaced, including in-place
                // changes after the snapshot, before publishing anything.
                if unsafe {
                    libc::renameat(
                        directory.as_raw_fd(),
                        claim_c_string(OsStr::new(&intent.name))?.as_ptr(),
                        stage_directory.as_raw_fd(),
                        c"previous".as_ptr(),
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error())
                        .context("failed to displace projection generation");
                }
                root.sync_directory_fenced()?;
                slot.sync_directory_fenced()?;
                projection_move_checkpoint("after displacement")?;
            }
            let displaced = read_linked_claim(&stage_directory, OsStr::new("previous"), 1)?;
            if projection_record(&displaced) != *previous {
                return Err(projection_tampered());
            }
        }
        // linkat provides create-only publication without renameat2 flags. The
        // manifest retains both inode coordinates until the source is unlinked.
        if let Err(error) = link_projection_stage(
            &stage_directory,
            &directory,
            &claim_c_string(OsStr::new(&intent.name))?,
        ) {
            let context = if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) {
                "exclusive projection publication is unsupported; staged next and any verified displaced previous are preserved for retry"
            } else {
                "exclusive projection publication failed; staged next and any displaced previous are preserved for inspection or retry"
            };
            return Err(error).context(context);
        }
        root.sync_directory_fenced()?;
        projection_move_checkpoint("after publication")?;
        if read_linked_claim(&directory, OsStr::new(&intent.name), 2)? != staged
            || read_linked_claim(&stage_directory, OsStr::new("next"), 2)? != staged
        {
            return Err(projection_tampered());
        }
    }
    if slot.direct_child_exists("next")? {
        let current = read_linked_claim(&directory, OsStr::new(&intent.name), 2)?;
        if Some(&current.identity) != stage.identity.as_ref()
            || current.bytes != intent.contents
            || read_linked_claim(&stage_directory, OsStr::new("next"), 2)? != current
        {
            return Err(projection_tampered());
        }
        if unsafe { libc::unlinkat(stage_directory.as_raw_fd(), c"next".as_ptr(), 0) } != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to unlink published projection stage");
        }
        slot.sync_directory_fenced()?;
        projection_move_checkpoint("after stage unlink")?;
    }
    let verified = read_entry_generation(root, OsStr::new(&intent.name), MAX_CLAIM_BYTES)?;
    if stage.identity.as_ref() != Some(&verified.identity) || verified.bytes != intent.contents {
        return Err(projection_tampered());
    }
    if !stage.cleanup_authorized {
        if let Some(expected_previous) = manifest.records.get(&intent.name) {
            let previous = read_linked_claim(&stage_directory, OsStr::new("previous"), 1)?;
            if projection_record(&previous) != *expected_previous {
                return Err(projection_tampered());
            }
        }
    }
    // Authorize deletion in authority storage before removing any recovery
    // evidence from the projection transaction directory.
    stage.cleanup_authorized = true;
    intent.stage = Some(stage.clone());
    manifest.pending = Some(intent.clone());
    write_projection_manifest(authority, lock, manifest)?;
    projection_move_checkpoint("after cleanup authorization")?;
    if slot.direct_child_exists("previous")? {
        let previous = read_entry_generation(&slot, OsStr::new("previous"), MAX_CLAIM_BYTES)?;
        if manifest.records.get(&intent.name) != Some(&projection_record(&previous)) {
            return Err(projection_tampered());
        }
        cleanup_claim_temp_if_exact(&slot, &stage_directory, OsStr::new("previous"), &previous)?;
    }
    projection_move_checkpoint("after previous unlink")?;
    slot.verify()?;
    if unsafe {
        libc::unlinkat(
            directory.as_raw_fd(),
            claim_c_string(OsStr::new(&stage.directory))?.as_ptr(),
            libc::AT_REMOVEDIR,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error())
            .context("failed to remove completed projection transaction");
    }
    root.sync_directory_fenced()?;
    projection_move_checkpoint("after directory removal")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn projection_move_checkpoint(_phase: &str) -> Result<()> {
    #[cfg(test)]
    if PROJECTION_MOVE_CRASH.with(|fault| fault.get() == Some(_phase)) {
        PROJECTION_MOVE_CRASH.with(|fault| fault.set(None));
        bail!("injected projection move crash at {_phase}");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn publish_projection_generation(
    _authority: &SafeRoot,
    _lock: &KernelStateLock,
    _root: &SafeRoot,
    _manifest: &mut ProjectionManifest,
) -> Result<()> {
    bail!("generation-bound projection publication requires Linux handle-relative operations")
}
