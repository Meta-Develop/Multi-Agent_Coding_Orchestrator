use super::state_auth::BoundStateLock;
use super::*;

#[derive(Clone, Copy)]
pub(crate) enum ArtifactMigrationStep {
    ControlLockReady,
    ControlPublished,
    Rebound,
}

type ControlContextLookup<'a> =
    dyn Fn(&Repository, bool) -> Result<Option<RepositoryStateContext>> + 'a;
type CutoverHook<'a> = dyn FnMut(ArtifactMigrationStep) -> Result<()> + 'a;
type HeldRunLock = (SafeRoot, BoundStateLock);

/// Keep private writer locks through source retirement and completion. A crash
/// may leave pre-cutover runs and authenticated private runs in the same catalog.
pub(crate) fn migrate_finalization_markers(
    repo: &Path,
    source: Option<&RepositoryAuthenticator>,
    target: &RepositoryAuthenticator,
    control_context: &ControlContextLookup<'_>,
    mut on_cutover: impl FnMut(ArtifactMigrationStep) -> Result<()>,
) -> Result<Vec<HeldRunLock>> {
    visit_finalization_markers(
        repo,
        source,
        Some(target),
        control_context,
        Some(&mut on_cutover),
    )
}

pub(crate) fn verify_migration_finalization_markers(
    repo: &Path,
    source: Option<&RepositoryAuthenticator>,
    target: Option<&RepositoryAuthenticator>,
    control_context: &ControlContextLookup<'_>,
) -> Result<()> {
    visit_finalization_markers(repo, source, target, control_context, None)?;
    Ok(())
}

pub(crate) fn verify_completed_migration_finalization_markers(
    repo: &Path,
    target: &RepositoryAuthenticator,
) -> Result<()> {
    let repository = discover_artifact_repository(repo)?;
    target.verify_epoch()?;
    scan_authenticated_finalization_markers(&repository, target, true, &mut 0)
        .context("completed migration artifact verification failed")?;
    target.verify_epoch()
}

fn visit_finalization_markers(
    repo: &Path,
    source: Option<&RepositoryAuthenticator>,
    target: Option<&RepositoryAuthenticator>,
    control_context: &ControlContextLookup<'_>,
    mut on_cutover: Option<&mut CutoverHook<'_>>,
) -> Result<Vec<HeldRunLock>> {
    let repository = discover_artifact_repository(repo)?;
    for auth in [source, target].into_iter().flatten() {
        auth.verify_epoch()?;
    }
    let mut held = Vec::new();
    let mut marker_bytes = 0;
    let mut physical = MarkerReadBudget::default();
    let existing_context = |registered: &ArtifactRepository| {
        if target.is_none() {
            return Ok(None);
        }
        let repo = reopen_bound_artifact_repository(registered)?;
        Ok(control_context(&repo, false)?.map(Arc::new))
    };
    scan_registered_marker_locations(
        &repository,
        &existing_context,
        MarkerScan::Migration,
        |registered, family, location| {
            let MarkerLocation::Live {
                name,
                payload,
                control,
                worktree_context,
                ..
            } = location
            else {
                bail!("unresolved artifact retention quarantine before migration");
            };
            let (root, run) =
                payload.context("artifact migration marker has no bound payload run")?;
            let run_id = name.to_str().context("invalid artifact migration run id")?;
            if let Some(location) = control.as_deref().filter(|location| location.has_marker) {
                let control = &location.control;
                let target =
                    target.context("private artifact marker has no pinned target epoch")?;
                let lock =
                    BoundStateLock::try_acquire_existing_exclusive(&control.run, RUN_LOCK_FILE)?;
                let (finalization, _, len) = read_finalization_marker(&control.run, true)?;
                physical.charge(len)?;
                verify_private_finalization(
                    registered,
                    family,
                    &name,
                    control,
                    &finalization,
                    target,
                )?;
                let residue = finalization
                    .legacy_residue
                    .as_ref()
                    .context("private marker lacks the authenticated legacy residue binding")?;
                charge_finalization_marker_bytes(&mut marker_bytes, residue.marker.bytes)?;
                physical.reserve_residue(residue, 2)?;
                verify_migrated_run(&finalization, root, &run, control, &lock)?;
                if on_cutover.is_some() {
                    sync_control_ancestors(control)?;
                    held.push((control.run.clone(), lock));
                }
                return Ok(());
            }

            let source = source.context("legacy artifact marker has no pinned source epoch")?;
            let legacy = LegacyCutover::open(
                registered,
                family,
                root,
                &run,
                source,
                (&mut marker_bytes, &mut physical),
            )?;
            if legacy.finalization.run_id != run_id {
                bail!("legacy artifact marker does not match its payload run coordinate");
            }
            let staging = control.map(|location| location.control);
            let Some(hook) = on_cutover.as_mut() else {
                if let Some(control) = staging {
                    // A private directory/lock left before publication is
                    // staging only, checked here without creating or cleaning.
                    control.placement()?;
                    lock_existing(&control.run, RUN_LOCK_FILE)?;
                }
                return legacy.preflight(target);
            };
            let target = target.context("missing artifact migration target")?;
            let control = if let Some(control) = staging {
                control
            } else {
                let repo = reopen_bound_artifact_repository(registered)?;
                let context = worktree_context
                    .as_ref()
                    .context("artifact migration scan context missing")?;
                let context = if context.worktree_state_path().is_some() {
                    Arc::clone(context)
                } else {
                    context.revalidate()?;
                    let established = control_context(&repo, true)?
                        .context("artifact migration context missing")?;
                    let established = Arc::new(established);
                    // The scan must use the binding established by this cutover
                    // when it visits the remaining families in this worktree.
                    *worktree_context = Some(Arc::clone(&established));
                    established
                };
                open_artifact_control_at(context, family, run_id, true)?
                    .context("cannot establish private artifact run")?
            };
            held.push(legacy.publish(control, target, *hook, &mut physical)?);
            Ok(())
        },
    )?;
    for auth in [source, target].into_iter().flatten() {
        auth.verify_epoch()?;
    }
    reopen_bound_artifact_repository(&repository)?;
    Ok(held)
}

struct LegacyCutover<'a> {
    root: &'a SafeRoot,
    run: &'a SafeRoot,
    key: &'a RepositoryAuthenticator,
    finalization: ArtifactFinalization,
    marker_lock: KernelStateLock,
    run_lock: KernelStateLock,
}

impl<'a> LegacyCutover<'a> {
    fn open(
        registered: &ArtifactRepository,
        family: RunArtifactFamily,
        root: &'a SafeRoot,
        run: &'a SafeRoot,
        key: &'a RepositoryAuthenticator,
        (marker_bytes, physical): (&mut u64, &mut MarkerReadBudget),
    ) -> Result<Self> {
        let marker_name =
            finalization_marker_name(run)?.context("legacy artifact marker disappeared")?;
        let marker_lock =
            lock_existing(run, marker_name)?.context("legacy artifact marker disappeared")?;
        let run_lock =
            lock_existing(run, RUN_LOCK_FILE)?.context("legacy artifact writer lock is missing")?;
        let (bytes, marker_identity) =
            read_artifact_control_file(run, marker_name, MAX_FINALIZATION_BYTES)?;
        charge_finalization_marker_bytes(marker_bytes, bytes.len() as u64)?;
        physical.charge(bytes.len() as u64)?;
        if &marker_identity != marker_lock.identity() {
            bail!("legacy artifact marker changed while opening");
        }
        let mut finalization = parse_finalization_marker(&bytes, false)?;
        verify_finalization_marker_key_binding(registered, family, &finalization, key)?;
        if finalization.control_placement.is_some() {
            bail!("legacy artifact marker declares private authority");
        }
        verify_writer_evidence(&finalization.writer_evidence, root, run)?;
        let (lock_bytes, lock_identity) =
            read_artifact_control_file(run, RUN_LOCK_FILE, MAX_LEGACY_RUN_LOCK_BYTES)?;
        physical.charge(lock_bytes.len() as u64)?;
        if &lock_identity != run_lock.identity()
            || lock_identity != finalization.writer_evidence.writer_lock_identity
        {
            bail!("legacy artifact lock does not match authenticated writer evidence");
        }
        let audited = audit_migrating_artifact_tree(run)?;
        verify_manifest_paths_with_marker(&finalization.files, &audited.files)?;
        finalization.legacy_residue = Some(LegacyArtifactResidue {
            version: 1,
            marker: LegacyControlFile::from_bytes(marker_name, marker_identity, &bytes),
            lock: LegacyControlFile::from_bytes(RUN_LOCK_FILE, lock_identity, &lock_bytes),
            directories_sha256: audited.directory_digest()?,
        });
        for file in &mut finalization.files {
            file.identity = Some(verify_private_artifact_read_path(run, &file.path)?);
        }
        verify_manifest_contents(run, &finalization.files)?;
        let legacy = Self {
            root,
            run,
            key,
            finalization,
            marker_lock,
            run_lock,
        };
        physical.reserve_residue(legacy.residue()?, 1)?;
        legacy.verify_source()?;
        Ok(legacy)
    }

    fn residue(&self) -> Result<&LegacyArtifactResidue> {
        self.finalization
            .legacy_residue
            .as_ref()
            .context("missing legacy control residue")
    }

    fn verify_source_bindings(&self) -> Result<()> {
        self.root.verify()?;
        self.marker_lock.verify_direct_binding(self.run)?;
        self.run_lock.verify_direct_binding(self.run)?;
        self.key.verify_epoch()
    }

    fn verify_source(&self) -> Result<()> {
        self.verify_source_bindings()?;
        verify_legacy_residue(self.run, self.residue()?)
    }

    fn preflight(mut self, target: Option<&RepositoryAuthenticator>) -> Result<()> {
        // Reserve the maximum decimal widths for inodes that may be allocated
        // after this read-only pass. Both signing outputs have fixed widths.
        self.finalization.control_placement = Some(ArtifactControlPlacement {
            control_root_identity: MAX_DECIMAL_IDENTITY,
            control_run_root_identity: MAX_DECIMAL_IDENTITY,
            control_run_identity: MAX_DECIMAL_IDENTITY,
            control_run_path_checksum: "0".repeat(64),
        });
        self.finalization.writer_evidence.writer_lock_identity = MAX_DECIMAL_IDENTITY;
        self.finalization.mac_key_identity = target.map_or(MAX_DECIMAL_IDENTITY, |key| {
            key.binding().key_identity.clone()
        });
        migrated_marker_bytes(&self.finalization)?;
        Ok(())
    }

    fn publish(
        mut self,
        control: ArtifactControl,
        target: &RepositoryAuthenticator,
        hook: &mut CutoverHook<'_>,
        physical: &mut MarkerReadBudget,
    ) -> Result<HeldRunLock> {
        let lock = KernelStateLock::try_acquire_exclusive_direct(&control.run, RUN_LOCK_FILE)?;
        let lock_identity = lock.identity().clone();
        let lock = BoundStateLock::from_lock(&control.run, lock)?;
        if finalization_marker_name(&control.run)?.is_some() {
            bail!("private artifact marker appeared before migration publication; retry existing-only verification");
        }
        hook(ArtifactMigrationStep::ControlLockReady)?;
        let placement = control.placement()?;
        self.finalization.control_placement = Some(placement.clone());
        self.finalization.writer_evidence.writer_lock_identity = lock_identity;
        rebind_marker(&mut self.finalization, target)?;
        let bytes = migrated_marker_bytes(&self.finalization)?;
        // One residue check on each side of atomic publication and one
        // on each side of the readback manifest-content verification.
        physical.reserve_residue(self.residue()?, 4)?;

        // All writes and temporary-file recovery are confined to the existing
        // private state namespace. Both legacy files stay at their original names.
        AtomicStateWriter::scavenge_direct_temps(&control.run, FINALIZATION_MARKER)?;
        AtomicStateWriter::write_direct_fenced(&control.run, FINALIZATION_MARKER, &bytes, || {
            lock.verify(&control.run)?;
            control.verify(&placement)?;
            target.verify_epoch()?;
            self.verify_source()
        })?;
        sync_control_ancestors(&control)?;
        hook(ArtifactMigrationStep::ControlPublished)?;
        let (staged, _, len) = read_finalization_marker(&control.run, true)?;
        physical.charge(len)?;
        verify_finalization_hmac(target, &staged)?;
        if staged != self.finalization {
            bail!("private artifact marker readback differs from the authenticated migration");
        }
        verify_migrated_run(&staged, self.root, self.run, &control, &lock)?;
        self.verify_source_bindings()?;
        hook(ArtifactMigrationStep::Rebound)?;
        Ok((control.run, lock))
    }
}

fn verify_migrated_run(
    finalization: &ArtifactFinalization,
    root: &SafeRoot,
    run: &SafeRoot,
    control: &ArtifactControl,
    lock: &BoundStateLock,
) -> Result<()> {
    let placement = finalization
        .control_placement
        .as_ref()
        .context("missing artifact control placement")?;
    control.verify(placement)?;
    lock.verify(&control.run)?;
    verify_writer_evidence_at(&finalization.writer_evidence, root, run, &control.run)?;
    verify_finalized_artifact_payload(run, finalization)?;
    verify_manifest_contents(run, &finalization.files)?;
    verify_legacy_residue(
        run,
        finalization
            .legacy_residue
            .as_ref()
            .context("missing legacy control residue")?,
    )?;
    control.verify(placement)?;
    lock.verify(&control.run)
}

fn lock_existing(root: &SafeRoot, name: &str) -> Result<Option<KernelStateLock>> {
    match KernelStateLock::try_acquire_existing_exclusive_direct(root, name)? {
        ExistingExclusiveLock::Acquired(lock) => Ok(Some(lock)),
        ExistingExclusiveLock::Missing => Ok(None),
        ExistingExclusiveLock::Busy => bail!("artifact migration file is active elsewhere: {name}"),
    }
}

fn rebind_marker(
    finalization: &mut ArtifactFinalization,
    target: &RepositoryAuthenticator,
) -> Result<()> {
    finalization.mac_key_id = target.binding().repository_id.clone();
    finalization.mac_key_identity = target.binding().key_identity.clone();
    finalization.checksum = finalization_checksum(finalization)?;
    finalization.hmac_sha256 = finalization_hmac(target, finalization)?;
    validate_finalization(finalization)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn rewrite_legacy_marker_for_test(
    run: &SafeRoot,
    source: &RepositoryAuthenticator,
    target: &RepositoryAuthenticator,
    files: Vec<ArtifactFileRecord>,
) -> Result<Vec<u8>> {
    let (mut finalization, _, _) = read_finalization_marker(run, false)?;
    verify_finalization_hmac(source, &finalization)?;
    finalization.files.extend(files);
    rebind_marker(&mut finalization, target)?;
    Ok(serde_json::to_vec(&finalization)?)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn scan_migrated_marker_budget_for_test(
    repo: &Path,
    key: &RepositoryAuthenticator,
    remaining_bytes: u64,
) -> Result<usize> {
    let repository = discover_artifact_repository(repo)?;
    let mut used = MAX_MARKER_SCAN_TOTAL_BYTES - remaining_bytes;
    scan_authenticated_finalization_markers(&repository, key, true, &mut used)
}

const MAX_DECIMAL_IDENTITY: FileIdentity = FileIdentity {
    device: u64::MAX,
    file: u64::MAX,
};

fn migrated_marker_bytes(finalization: &ArtifactFinalization) -> Result<Vec<u8>> {
    let residue = finalization
        .legacy_residue
        .as_ref()
        .context("missing legacy control residue")?;
    let mut bytes = serde_json::to_vec(finalization)?;
    bytes.push(b'\n');
    if bytes.len() as u64 > migrated_marker_limit(residue.marker.bytes, finalization.files.len()) {
        bail!("migrated artifact finalization marker exceeds its bounded private size");
    }
    Ok(bytes)
}

fn sync_control_ancestors(control: &ArtifactControl) -> Result<()> {
    control.run.sync_directory_fenced()?;
    control.runs.sync_directory_fenced()?;
    control.root.sync_directory_fenced()?;
    let artifacts = control
        .root
        .path()
        .parent()
        .context("artifact control parent missing")?;
    SafeRoot::open_existing(artifacts)?.sync_directory_fenced()?;
    let worktree = control
        .context
        .worktree_state_path()
        .context("artifact worktree control missing")?;
    SafeRoot::open_existing(worktree)?.sync_directory_fenced()
}
