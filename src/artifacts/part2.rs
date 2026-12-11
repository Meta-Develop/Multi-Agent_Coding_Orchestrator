fn validate_finalization(finalization: &ArtifactFinalization) -> Result<()> {
    if finalization.version != ARTIFACT_FORMAT_VERSION {
        bail!("artifact finalization format version is unsupported");
    }
    validate_producer(&finalization.provenance.producer)?;
    validate_writer_evidence(&finalization.writer_evidence)?;
    if finalization.legacy_residue.as_ref().is_some_and(|residue| {
        finalization.control_placement.is_none()
            || residue.version != 1
            || (!residue
                .marker
                .matches(FINALIZATION_MARKER, MAX_FINALIZATION_BYTES)
                && !residue
                    .marker
                    .matches(RETAINED_FINALIZATION_MARKER, MAX_FINALIZATION_BYTES))
            || residue.marker.bytes == 0
            || !residue
                .lock
                .matches(RUN_LOCK_FILE, MAX_LEGACY_RUN_LOCK_BYTES)
            || residue.marker.identity == residue.lock.identity
            || !is_canonical_lower_hex_64(&residue.directories_sha256)
    }) {
        bail!("artifact legacy control residue binding is malformed");
    }
    if !is_canonical_lower_hex_64(&finalization.mac_key_id)
        || finalization.mac_key_identity.file == 0
    {
        bail!("artifact finalization MAC key evidence is malformed");
    }
    if !is_canonical_lower_hex_64(&finalization.hmac_sha256) {
        bail!("artifact finalization HMAC is malformed");
    }
    let run_id = RunId::new(&finalization.run_id)?;
    if run_id.as_str() != finalization.run_id {
        bail!("artifact finalization run id is not canonical");
    }
    let final_report = validate_artifact_relative_path(&finalization.final_report)?;
    if final_report != finalization.family.final_report_relative_path() {
        bail!("artifact finalization has the wrong final report path");
    }
    if let Some(revision) = &finalization.provenance.source_revision {
        if revision.len() != 40 || !revision.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("artifact source revision is not a full Git object id");
        }
    }
    if finalization.files.is_empty() || finalization.files.len() > MAX_ARTIFACT_FILES {
        bail!(
            "artifact finalization must contain 1 to {} files",
            MAX_ARTIFACT_FILES
        );
    }
    let mut seen = BTreeSet::new();
    let mut total = 0u64;
    for record in &finalization.files {
        if finalization.control_placement.is_some() != record.identity.is_some() {
            bail!("artifact file identity/control placement mismatch");
        }
        let path = validate_artifact_relative_path(&record.path)?;
        if path != record.path || !seen.insert(path) {
            bail!("artifact finalization contains a duplicate or noncanonical path");
        }
        if record.bytes > MAX_ARTIFACT_FILE_BYTES {
            bail!("artifact file record exceeds the per-file byte limit");
        }
        total = total
            .checked_add(record.bytes)
            .context("artifact manifest byte total overflow")?;
        if total > MAX_ARTIFACT_TOTAL_BYTES {
            bail!("artifact manifest exceeds its aggregate byte limit");
        }
        if !is_canonical_lower_hex_64(&record.sha256) {
            bail!("artifact file record has an invalid SHA-256 digest");
        }
    }
    if !seen.contains(&final_report) {
        bail!("artifact final report is missing from the manifest");
    }
    let expected_publishable = finalization.publish_requested
        && finalization.provenance.source_revision.is_some()
        && finalization
            .files
            .iter()
            .all(|file| file.disposition == ArtifactFileDisposition::Publishable);
    if finalization.publishable != expected_publishable {
        bail!("artifact publishability does not match its provenance/file dispositions");
    }
    Ok(())
}

fn validate_writer_evidence(evidence: &ArtifactWriterEvidence) -> Result<()> {
    const PREFIX: &str = "mars-reservation-v1-";
    if evidence.run_root_identity.file == 0
        || evidence.run_identity.file == 0
        || evidence.writer_lock_identity.file == 0
    {
        bail!("artifact writer evidence contains an invalid zero inode identity");
    }
    let suffix = evidence
        .reservation_id
        .strip_prefix(PREFIX)
        .or_else(|| evidence.reservation_id.strip_prefix("maco-reservation-v1-"))
        .context("artifact reservation evidence has an unsupported format")?;
    if suffix.len() != 32
        || !suffix
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("artifact reservation evidence is malformed");
    }
    Ok(())
}

fn verify_writer_evidence(
    evidence: &ArtifactWriterEvidence,
    run_root: &SafeRoot,
    run: &SafeRoot,
) -> Result<()> {
    verify_writer_evidence_at(evidence, run_root, run, run)
}

fn verify_writer_evidence_at(
    evidence: &ArtifactWriterEvidence,
    run_root: &SafeRoot,
    run: &SafeRoot,
    lock_root: &SafeRoot,
) -> Result<()> {
    validate_writer_evidence(evidence)?;
    run_root.verify()?;
    run.verify()?;
    if evidence.run_root_identity != *run_root.identity()
        || evidence.run_identity != *run.identity()
    {
        bail!("artifact writer evidence does not match the reserved run directories");
    }
    let observed_lock = ensure_private_regular_file(&lock_root.path().join(RUN_LOCK_FILE))?;
    if observed_lock != evidence.writer_lock_identity {
        bail!("artifact writer lock identity does not match finalization evidence");
    }
    Ok(())
}

fn reservation_evidence_id(run_id: &str, run_identity: &FileIdentity) -> String {
    let counter = RESERVATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let mut first = RandomState::new().build_hasher();
    run_id.hash(&mut first);
    run_identity.device.hash(&mut first);
    run_identity.file.hash(&mut first);
    process::id().hash(&mut first);
    counter.hash(&mut first);
    now.hash(&mut first);
    let first = first.finish();
    let mut second = RandomState::new().build_hasher();
    first.hash(&mut second);
    now.rotate_left(31).hash(&mut second);
    let second = second.finish();
    format!("mars-reservation-v1-{first:016x}{second:016x}")
}

fn finalization_checksum(finalization: &ArtifactFinalization) -> Result<String> {
    let payload = serde_json::to_vec(&(
        finalization.version,
        &finalization.repository,
        finalization.family,
        &finalization.run_id,
        &finalization.provenance,
        &finalization.writer_evidence,
        &finalization.mac_key_id,
        &finalization.mac_key_identity,
        &finalization.final_report,
        &finalization.files,
        finalization.publish_requested,
        finalization.publishable,
    ))
    .context("failed to encode artifact finalization checksum payload")?;
    let payload = match &finalization.control_placement {
        Some(placement) => {
            serde_json::to_vec(&("external-artifact-control-v1", &payload, placement))?
        }
        None => payload,
    };
    Ok(stable_checksum(&bind_legacy_residue(
        finalization,
        payload,
    )?))
}

fn bind_legacy_residue(finalization: &ArtifactFinalization, payload: Vec<u8>) -> Result<Vec<u8>> {
    match &finalization.legacy_residue {
        Some(residue) => Ok(serde_json::to_vec(&(
            "artifact-control-residue-v1",
            payload,
            residue,
        ))?),
        None => Ok(payload),
    }
}

impl LegacyControlFile {
    fn from_bytes(name: &str, identity: FileIdentity, contents: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            identity,
            bytes: contents.len() as u64,
            sha256: sha256_hex(contents),
        }
    }

    fn matches(&self, name: &str, max_bytes: u64) -> bool {
        self.name == name
            && self.identity.file != 0
            && self.bytes <= max_bytes
            && is_canonical_lower_hex_64(&self.sha256)
    }
}

#[cfg(unix)]
fn read_artifact_control_file(
    run: &SafeRoot,
    name: &str,
    max_bytes: u64,
) -> Result<(Vec<u8>, FileIdentity)> {
    run.verify()?;
    let path = run.direct_child(name)?;
    let mut opened = None;
    let bytes =
        BoundedRegularReader::read_tree_no_follow_validated(&path, max_bytes, |metadata| {
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o777 != 0o600 {
                bail!("artifact control entry is not owner-private: {name}");
            }
            ensure_same_device(metadata, run.identity().device, &path)?;
            opened = Some(FileIdentity {
                device: metadata.dev(),
                file: metadata.ino(),
            });
            Ok(())
        })?;
    let opened = opened.context("artifact control file metadata was not verified")?;
    if verify_private_artifact_read_path(run, Path::new(name))? != opened {
        bail!("artifact control entry changed while reading: {name}");
    }
    run.verify()?;
    Ok((bytes, opened))
}

#[cfg(not(unix))]
fn read_artifact_control_file(
    _run: &SafeRoot,
    _name: &str,
    _max_bytes: u64,
) -> Result<(Vec<u8>, FileIdentity)> {
    bail!("artifact control file validation is unsupported on this platform")
}

fn verify_legacy_residue(run: &SafeRoot, residue: &LegacyArtifactResidue) -> Result<()> {
    verify_legacy_residue_namespace(run)?;
    for (name, expected) in [
        (residue.marker.name.as_str(), &residue.marker),
        (RUN_LOCK_FILE, &residue.lock),
    ] {
        let (bytes, identity) = read_artifact_control_file(run, name, expected.bytes)?;
        if LegacyControlFile::from_bytes(name, identity, &bytes) != *expected {
            bail!("artifact legacy control residue changed: {name}");
        }
    }
    run.verify()
}

fn verify_legacy_residue_namespace(run: &SafeRoot) -> Result<()> {
    let max_entries = MAX_ARTIFACT_FILES.saturating_mul(2).saturating_add(128);
    let names = run.direct_child_names_bounded(max_entries)?;
    let marker =
        finalization_marker_name(run)?.context("artifact legacy residue marker is missing")?;
    let exact = [OsStr::new(marker), OsStr::new(RUN_LOCK_FILE)];
    if exact
        .iter()
        .any(|name| !names.iter().any(|entry| entry.as_os_str() == *name))
        || names
            .iter()
            .any(|name| legacy_control_lookalike(name) && !exact.contains(&name.as_os_str()))
    {
        bail!("artifact legacy control residue has unexpected namespace entries");
    }
    Ok(())
}

fn verify_finalized_artifact_payload(
    run: &SafeRoot,
    finalization: &ArtifactFinalization,
) -> Result<()> {
    if let Some(residue) = &finalization.legacy_residue {
        // Only callers that have authenticated private authority take this path.
        let audited = audit_migrating_artifact_tree(run)?;
        if audited.directory_digest()? != residue.directories_sha256 {
            bail!("artifact payload directory generations changed");
        }
        verify_legacy_residue(run, residue)?;
        return verify_manifest_paths_with_marker(&finalization.files, &audited.files);
    }
    let audited = audit_artifact_payload(run, finalization.control_placement.is_some())?;
    verify_manifest_paths_with_marker(&finalization.files, &audited)
}

fn verify_manifest_paths(
    records: &BTreeMap<PathBuf, ArtifactFileRecord>,
    audited: &BTreeSet<PathBuf>,
) -> Result<()> {
    let expected = records.keys().cloned().collect::<BTreeSet<_>>();
    if &expected != audited {
        bail!("artifact tree does not exactly match its in-memory manifest");
    }
    Ok(())
}

fn verify_manifest_paths_with_marker(
    records: &[ArtifactFileRecord],
    audited: &BTreeSet<PathBuf>,
) -> Result<()> {
    let expected = records
        .iter()
        .map(|record| record.path.clone())
        .collect::<BTreeSet<_>>();
    if &expected != audited {
        bail!("artifact tree does not exactly match its finalized manifest");
    }
    Ok(())
}

fn verify_manifest_contents<'a>(
    run: &SafeRoot,
    records: impl IntoIterator<Item = &'a ArtifactFileRecord>,
) -> Result<()> {
    for record in records {
        read_and_verify_record(run, record)?;
    }
    Ok(())
}

fn read_and_verify_record(run: &SafeRoot, record: &ArtifactFileRecord) -> Result<Vec<u8>> {
    read_and_verify_record_with_limit(run, record, MAX_ARTIFACT_FILE_BYTES)
}

fn verify_private_artifact_read_path(run: &SafeRoot, relative: &Path) -> Result<FileIdentity> {
    ensure_private_directory(run.path())?;
    let mut directory = run.path().to_path_buf();
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            directory.push(component);
            ensure_private_directory(&directory)?;
            ensure_same_device(
                &fs::symlink_metadata(&directory)?,
                run.identity().device,
                &directory,
            )?;
        }
    }
    let path = run.path().join(relative);
    let identity = ensure_private_regular_file(&path)?;
    ensure_same_device(&fs::symlink_metadata(&path)?, run.identity().device, &path)?;
    Ok(identity)
}

fn read_and_verify_record_with_limit(
    run: &SafeRoot,
    record: &ArtifactFileRecord,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let (parent, file_name) = artifact_parent_and_name(run, &record.path, false)?;
    let before = verify_private_artifact_read_path(run, &record.path)?;
    if record
        .identity
        .as_ref()
        .is_some_and(|expected| expected != &before)
    {
        bail!("artifact file identity does not match its manifest");
    }
    let (contents, opened_identity) =
        BoundedRegularReader::read_direct_with_identity(&parent, file_name, max_bytes)?;
    if opened_identity != before {
        bail!("artifact read handle does not match its manifested generation");
    }
    if verify_private_artifact_read_path(run, &record.path)? != before {
        bail!("artifact file identity changed during manifest verification");
    }
    if u64::try_from(contents.len()).unwrap_or(u64::MAX) != record.bytes
        || sha256_hex(&contents) != record.sha256
    {
        bail!(
            "artifact file digest/length does not match its manifest: {}",
            record.path.display()
        );
    }
    Ok(contents)
}

fn audit_artifact_tree(run: &SafeRoot, require_private: bool) -> Result<BTreeSet<PathBuf>> {
    Ok(audit_artifact_tree_inner(run, require_private, false)?.files)
}

fn audit_migrating_artifact_tree(run: &SafeRoot) -> Result<ArtifactTreeAudit> {
    let audit = audit_artifact_tree_inner(run, true, true)?;
    if !audit.marker_seen || !audit.lock_seen {
        bail!("artifact legacy control residue is missing from its exact namespace");
    }
    Ok(audit)
}

#[derive(Default)]
struct ArtifactTreeAudit {
    files: BTreeSet<PathBuf>,
    directories: BTreeMap<PathBuf, FileIdentity>,
    marker_seen: bool,
    lock_seen: bool,
}

impl ArtifactTreeAudit {
    fn directory_digest(&self) -> Result<String> {
        let mut canonical = b"MACO\0artifact-payload-directories\0v1\0".to_vec();
        for (path, identity) in &self.directories {
            let path = filesystem_path_bytes(path);
            let len =
                u32::try_from(path.len()).context("artifact directory path length overflow")?;
            canonical.extend_from_slice(&len.to_be_bytes());
            canonical.extend_from_slice(&path);
            canonical.extend_from_slice(&identity.device.to_be_bytes());
            canonical.extend_from_slice(&identity.file.to_be_bytes());
        }
        Ok(sha256_hex(&canonical))
    }
}

fn legacy_control_lookalike(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    name.eq_ignore_ascii_case(FINALIZATION_MARKER)
        || name.eq_ignore_ascii_case(RETAINED_FINALIZATION_MARKER)
        || name.eq_ignore_ascii_case(RUN_LOCK_FILE)
}

fn audit_artifact_tree_inner(
    run: &SafeRoot,
    require_private: bool,
    migrating: bool,
) -> Result<ArtifactTreeAudit> {
    run.verify()?;
    let _metadata = fs::symlink_metadata(run.path())?;
    #[cfg(unix)]
    let device = _metadata.dev();
    #[cfg(not(unix))]
    let device = 0u64;
    let mut entries = 0usize;
    let mut audit = ArtifactTreeAudit::default();
    audit_artifact_directory(
        run.path(),
        Path::new(""),
        device,
        0,
        &mut entries,
        (require_private, migrating),
        &mut audit,
    )?;
    run.verify()?;
    Ok(audit)
}

fn audit_artifact_directory(
    directory: &Path,
    relative: &Path,
    device: u64,
    depth: usize,
    entries: &mut usize,
    (require_private, migrating): (bool, bool),
    audit: &mut ArtifactTreeAudit,
) -> Result<()> {
    if depth > MAX_ARTIFACT_PATH_COMPONENTS {
        bail!("artifact tree exceeds its maximum depth");
    }
    for entry in fs::read_dir(directory)
        .with_context(|| format!("failed to audit artifact directory {}", directory.display()))?
    {
        *entries = entries
            .checked_add(1)
            .context("artifact tree entry count overflow")?;
        if *entries > MAX_ARTIFACT_FILES.saturating_mul(2).saturating_add(128) {
            bail!("artifact tree exceeds its global entry budget");
        }
        let entry = entry.context("failed to inspect artifact tree entry")?;
        let name = entry.file_name();
        let child_relative = relative.join(&name);
        let metadata = fs::symlink_metadata(entry.path())?;
        ensure_same_device(&metadata, device, &entry.path())?;
        let legacy_marker = child_relative == Path::new(FINALIZATION_MARKER)
            || child_relative == Path::new(RETAINED_FINALIZATION_MARKER);
        let legacy_lock = child_relative == Path::new(RUN_LOCK_FILE);
        if migrating
            && legacy_control_lookalike(&name)
            && (!metadata.is_file() || !(legacy_marker || legacy_lock))
        {
            bail!(
                "unexpected legacy artifact control entry: {}",
                child_relative.display()
            );
        }
        if metadata.file_type().is_symlink() {
            bail!(
                "artifact tree contains a symbolic link: {}",
                child_relative.display()
            );
        }
        if metadata.file_type().is_dir() {
            if require_private {
                let identity = ensure_private_directory(&entry.path())?;
                if migrating {
                    if filesystem_path_bytes(&child_relative).len() > MAX_ARTIFACT_PATH_BYTES {
                        bail!("artifact directory path exceeds its byte limit");
                    }
                    audit.directories.insert(child_relative.clone(), identity);
                }
            }
            audit_artifact_directory(
                &entry.path(),
                &child_relative,
                device,
                depth.saturating_add(1),
                entries,
                (require_private, migrating),
                audit,
            )?;
            if migrating
                && ensure_private_directory(&entry.path())? != audit.directories[&child_relative]
            {
                bail!("artifact directory changed during payload audit");
            }
            continue;
        }
        if !metadata.file_type().is_file() {
            bail!(
                "artifact tree contains a special file: {}",
                child_relative.display()
            );
        }
        if legacy_lock || legacy_marker {
            ensure_private_regular_file(&entry.path())?;
            if legacy_marker && audit.marker_seen {
                bail!("artifact run has ambiguous finalization marker names");
            }
            audit.marker_seen |= legacy_marker;
            audit.lock_seen |= legacy_lock;
            continue;
        }
        if require_private {
            ensure_private_regular_file(&entry.path())?;
        } else {
            ensure_regular_single_link(&entry.path())?;
        }
        validate_artifact_relative_path(&child_relative)?;
        audit.files.insert(child_relative);
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_same_device(metadata: &fs::Metadata, device: u64, path: &Path) -> Result<()> {
    if metadata.dev() != device {
        bail!(
            "artifact tree crosses a filesystem boundary: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_same_device(_metadata: &fs::Metadata, _device: u64, path: &Path) -> Result<()> {
    bail!(
        "artifact device-boundary validation is unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(unix)]
fn ensure_private_directory(path: &Path) -> Result<FileIdentity> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect private directory {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!(
            "artifact directory is not a no-follow directory: {}",
            path.display()
        );
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!(
            "artifact directory is not owned by the current user: {}",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o700 {
        bail!(
            "artifact directory is not owner-private (expected 0700, observed {:04o}): {}",
            mode,
            path.display()
        );
    }
    identity_for_path(path)
}

#[cfg(not(unix))]
fn ensure_private_directory(path: &Path) -> Result<FileIdentity> {
    bail!(
        "artifact directory ACL validation is unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(unix)]
fn ensure_regular_single_link(path: &Path) -> Result<FileIdentity> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect artifact file {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        bail!(
            "artifact entry is not a regular no-follow file: {}",
            path.display()
        );
    }
    if metadata.nlink() != 1 {
        bail!(
            "artifact file must have exactly one hard link (observed {}): {}",
            metadata.nlink(),
            path.display()
        );
    }
    identity_for_path(path)
}

#[cfg(not(unix))]
fn ensure_regular_single_link(path: &Path) -> Result<FileIdentity> {
    bail!(
        "artifact regular-file validation is unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(unix)]
fn ensure_private_regular_file(path: &Path) -> Result<FileIdentity> {
    let identity = ensure_regular_single_link(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!(
            "artifact file is not owned by the current user: {}",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o600 {
        bail!(
            "artifact file is not owner-private (expected 0600, observed {:04o}): {}",
            mode,
            path.display()
        );
    }
    Ok(identity)
}

#[cfg(not(unix))]
fn ensure_private_regular_file(path: &Path) -> Result<FileIdentity> {
    bail!(
        "artifact file ACL validation is unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(unix)]
fn ensure_private_regular_file_handle(file: &File, path: &Path) -> Result<FileIdentity> {
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect opened artifact file {}", path.display()))?;
    if !metadata.file_type().is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o777 != 0o600
    {
        bail!(
            "opened artifact file is not an owner-private single-link regular file: {}",
            path.display()
        );
    }
    Ok(FileIdentity {
        device: metadata.dev(),
        file: metadata.ino(),
    })
}

#[cfg(not(unix))]
fn ensure_private_regular_file_handle(_file: &File, path: &Path) -> Result<FileIdentity> {
    bail!(
        "opened artifact file ACL validation is unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(unix)]
fn open_private_artifact_append_file(
    parent: &SafeRoot,
    file_name: &OsStr,
    create: bool,
) -> Result<File> {
    parent.verify()?;
    let directory = open_safe_root_handle(parent)?;
    let name = CString::new(file_name.as_bytes()).context("artifact file name contains NUL")?;
    let mut flags =
        libc::O_WRONLY | libc::O_APPEND | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if create {
        flags |= libc::O_CREAT | libc::O_EXCL;
    }
    let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags, 0o600) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to open private artifact for append: {}",
                parent.path().join(file_name).display()
            )
        });
    }
    let file = unsafe { File::from_raw_fd(fd) };
    ensure_private_regular_file_handle(&file, &parent.path().join(file_name))?;
    parent.verify()?;
    Ok(file)
}

#[cfg(not(unix))]
fn open_private_artifact_append_file(
    _parent: &SafeRoot,
    file_name: &OsStr,
    _create: bool,
) -> Result<File> {
    bail!(
        "no-follow artifact append is unsupported on this platform: {}",
        Path::new(file_name).display()
    )
}

#[cfg(unix)]
fn filesystem_path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
fn filesystem_path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().to_string_lossy().as_bytes().to_vec()
}

fn retention_item_quarantine_name(
    run_id: &str,
    identity: &FileIdentity,
) -> Result<std::ffi::OsString> {
    retention_item_quarantine_name_with_prefix(run_id, identity, ".mars-retention-")
}

fn retention_item_quarantine_name_with_prefix(
    run_id: &str,
    identity: &FileIdentity,
    prefix: &str,
) -> Result<std::ffi::OsString> {
    let binding = serde_json::to_vec(&("artifact-retention-quarantine-v1", run_id, identity))?;
    Ok(std::ffi::OsString::from(format!(
        "{prefix}{}",
        sha256_hex(&binding)
    )))
}

#[cfg(target_os = "linux")]
fn recover_retention_quarantine_proofs(root: &SafeRoot, quarantine: &SafeRoot) -> Result<()> {
    crate::safe_state::recover_directory_quarantine_proofs(root, quarantine, |source, expected| {
        retention_item_quarantine_name(
            source.to_str().context("non-UTF-8 retention source")?,
            expected,
        )
    })
}

#[cfg(target_os = "linux")]
fn rename_bound_directory(
    source_root: &SafeRoot,
    source_name: &OsStr,
    expected: &FileIdentity,
    destination_root: &SafeRoot,
    destination_name: &OsStr,
) -> Result<()> {
    crate::safe_state::quarantine_directory_between(
        source_root,
        source_name,
        destination_root,
        destination_name,
        expected,
    )
}

#[cfg(not(target_os = "linux"))]
fn rename_bound_directory(
    _source_root: &SafeRoot,
    _source_name: &std::ffi::OsStr,
    _expected: &FileIdentity,
    _destination_root: &SafeRoot,
    _destination_name: &std::ffi::OsStr,
) -> Result<()> {
    bail!("handle-relative artifact quarantine is unsupported on this platform")
}

#[cfg(unix)]
fn open_safe_root_handle(root: &SafeRoot) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.path())
        .with_context(|| format!("failed to open safe root handle {}", root.path().display()))?;
    let metadata = file.metadata()?;
    let identity = FileIdentity {
        device: metadata.dev(),
        file: metadata.ino(),
    };
    if identity != *root.identity() {
        bail!("safe root path changed before handle-relative artifact operation");
    }
    Ok(file)
}

fn finalization_hmac_payload(finalization: &ArtifactFinalization) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(&(
        finalization.version,
        &finalization.checksum,
        &finalization.repository,
        finalization.family,
        &finalization.run_id,
        &finalization.provenance,
        &finalization.writer_evidence,
        &finalization.mac_key_id,
        &finalization.mac_key_identity,
        &finalization.final_report,
        &finalization.files,
        finalization.publish_requested,
        finalization.publishable,
    ))
    .context("failed to encode canonical artifact HMAC payload")?;
    let payload = match &finalization.control_placement {
        Some(placement) => {
            serde_json::to_vec(&("external-artifact-control-v1", &payload, placement))
                .context("failed to encode external artifact HMAC payload")
        }
        None => Ok(payload),
    }?;
    bind_legacy_residue(finalization, payload)
}

fn finalization_hmac(
    authenticator: &RepositoryAuthenticator,
    finalization: &ArtifactFinalization,
) -> Result<String> {
    let payload = finalization_hmac_payload(finalization)?;
    Ok(authenticator
        .sign_legacy_artifact_finalization_v2(&payload)?
        .as_str()
        .to_string())
}

fn verify_finalization_hmac(
    authenticator: &RepositoryAuthenticator,
    finalization: &ArtifactFinalization,
) -> Result<()> {
    let payload = finalization_hmac_payload(finalization)?;
    let tag = AuthenticationTag::parse(finalization.hmac_sha256.clone())?;
    authenticator.verify_legacy_artifact_finalization_v2(&payload, &tag)
}

fn is_canonical_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
