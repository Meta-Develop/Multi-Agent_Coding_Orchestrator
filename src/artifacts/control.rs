const ARTIFACT_CONTROL_DIRECTORY: &str = "artifacts-control-v1";

fn external_artifact_selection(repository: &ArtifactRepository) -> Result<bool> {
    Ok(
        crate::repository_state::control_selection(&repository.common_dir)?
            .is_some_and(|selection| selection.root().is_some()),
    )
}

fn artifact_context(
    repository: &ArtifactRepository,
    write: bool,
) -> Result<Option<crate::repository_state::RepositoryStateContext>> {
    let repo = reopen_bound_artifact_repository(repository)?;
    let context = if write {
        Some(crate::repository_state::RepositoryStateContext::establish_or_open(&repo, None)?)
    } else {
        crate::repository_state::RepositoryStateContext::open_existing(&repo, None)?
    };
    if let Some(context) = &context {
        context.revalidate()?;
    }
    Ok(context)
}

fn control_family_root(
    repository: &ArtifactRepository,
    family: ArtifactRetentionFamily,
    write: bool,
) -> Result<Option<SafeRoot>> {
    let Some(context) = artifact_context(repository, write)? else {
        return Ok(None);
    };
    control_family_root_at(&context, family, write)
}

fn control_family_root_at(
    context: &crate::repository_state::RepositoryStateContext,
    family: ArtifactRetentionFamily,
    write: bool,
) -> Result<Option<SafeRoot>> {
    context.revalidate()?;
    let Some(worktree) = context.worktree_state_path() else {
        if write
            && matches!(
                context,
                crate::repository_state::RepositoryStateContext::External { .. }
            )
        {
            bail!("external artifact worktree control namespace is missing");
        }
        return Ok(None);
    };
    let root = SafeRoot::open_existing(worktree)?;
    let mut names = vec![ARTIFACT_CONTROL_DIRECTORY];
    if family.authenticated().is_none() {
        names.push("retention");
    }
    names.push(family.label());
    let result = descend_artifact_control(root, &names, write)?;
    context.revalidate()?;
    Ok(result)
}

fn descend_artifact_control(
    mut root: SafeRoot,
    names: &[&str],
    write: bool,
) -> Result<Option<SafeRoot>> {
    for name in names {
        let binding = if root.direct_child_exists(name)? {
            root.bind_existing_direct_child_directory(name)?
        } else if write {
            root.reserve_direct_child_directory(name)?
        } else {
            return Ok(None);
        };
        let child = SafeRoot::open_existing(binding.path())?;
        if child.identity() != binding.identity() {
            bail!("artifact control directory changed while opening");
        }
        binding.verify(&root)?;
        root = child;
    }
    Ok(Some(root))
}

fn open_artifact_control(
    repository: &ArtifactRepository,
    family: RunArtifactFamily,
    run_id: &str,
    write: bool,
) -> Result<Option<ArtifactControl>> {
    let Some(context) = artifact_context(repository, write)? else {
        return Ok(None);
    };
    open_artifact_control_at(std::sync::Arc::new(context), family, run_id, write)
}

fn open_artifact_control_at(
    context: std::sync::Arc<crate::repository_state::RepositoryStateContext>,
    family: RunArtifactFamily,
    run_id: &str,
    write: bool,
) -> Result<Option<ArtifactControl>> {
    let Some(root) = control_family_root_at(&context, family.into(), write)? else {
        return Ok(None);
    };
    let Some(runs) = descend_artifact_control(root.clone(), &["runs"], write)? else {
        return Ok(None);
    };
    let Some(run) = descend_artifact_control(runs.clone(), &[run_id], write)? else {
        return Ok(None);
    };
    Ok(Some(ArtifactControl {
        root,
        runs,
        run,
        context,
    }))
}

impl ArtifactControl {
    fn placement(&self) -> Result<ArtifactControlPlacement> {
        self.context.revalidate()?;
        self.root.verify()?;
        self.runs.verify()?;
        self.run.verify()?;
        Ok(ArtifactControlPlacement {
            control_root_identity: self.root.identity().clone(),
            control_run_root_identity: self.runs.identity().clone(),
            control_run_identity: self.run.identity().clone(),
            control_run_path_checksum: stable_checksum(&filesystem_path_bytes(self.run.path())),
        })
    }

    fn verify(&self, expected: &ArtifactControlPlacement) -> Result<()> {
        if self.placement()? != *expected {
            bail!("artifact authoritative control placement changed");
        }
        Ok(())
    }
}

impl ArtifactRunWriter {
    fn verify_lock(&self) -> Result<()> {
        self.run_lock.verify(self.lock_root())?;
        if let Some(control) = &self.control {
            control.placement()?;
        }
        Ok(())
    }
    fn lock_root(&self) -> &SafeRoot {
        self.control
            .as_ref()
            .map_or(&self.run, |control| &control.run)
    }
    fn control_placement(&self) -> Result<Option<ArtifactControlPlacement>> {
        self.control
            .as_ref()
            .map(ArtifactControl::placement)
            .transpose()
    }
    fn audit_payload(&self) -> Result<BTreeSet<PathBuf>> {
        ensure_no_private_invocation_reservations(self.control.as_ref())?;
        audit_artifact_payload(&self.run, self.control.is_some())
    }
    fn verify_evidence(&self) -> Result<()> {
        verify_writer_evidence_at(
            &self.writer_evidence,
            &self.run_root,
            &self.run,
            self.lock_root(),
        )?;
        if let Some(control) = &self.control {
            control.placement()?;
        }
        Ok(())
    }
}

fn audit_artifact_payload(run: &SafeRoot, external: bool) -> Result<BTreeSet<PathBuf>> {
    if external
        && (run.direct_child_exists(RUN_LOCK_FILE)? || finalization_marker_name(run)?.is_some())
    {
        bail!("external artifact payload contains unexpected unmanifested control files");
    }
    audit_artifact_tree(run, true)
}

fn artifact_marker_exists(
    repository: &ArtifactRepository,
    family: RunArtifactFamily,
    run_id: &str,
    payload: &SafeRoot,
) -> Result<bool> {
    match open_artifact_control(repository, family, run_id, false)? {
        Some(control) => Ok(finalization_marker_name(&control.run)?.is_some()),
        None => {
            if external_artifact_selection(repository)? {
                // A payload marker is never authority in the external domain.
                return Ok(false);
            }
            Ok(finalization_marker_name(payload)?.is_some())
        }
    }
}

fn retention_run_lock_root(
    repository: &ArtifactRepository,
    family: ArtifactRetentionFamily,
    run_id: &str,
    payload: &SafeRoot,
) -> Result<SafeRoot> {
    if let Some(family_root) = control_family_root(repository, family, false)? {
        if let Some(run) = descend_artifact_control(family_root, &["runs", run_id], false)? {
            return Ok(run);
        }
    }
    if external_artifact_selection(repository)? {
        bail!("external artifact retention requires its private run lock; refusing payload lock fallback");
    }
    Ok(payload.clone())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetentionFinalizationEvidence {
    marker_present: bool,
    payload_marker_present: bool,
    payload_lock_present: bool,
    private_invocation_pending: bool,
}

impl RetentionFinalizationEvidence {
    fn is_unverifiable(self) -> bool {
        self.marker_present || self.payload_marker_present || self.payload_lock_present
    }
}

fn retention_finalization_evidence(
    repository: &ArtifactRepository,
    family: RunArtifactFamily,
    run_id: &str,
    payload: &SafeRoot,
) -> Result<RetentionFinalizationEvidence> {
    let external = external_artifact_selection(repository)?;
    let private_invocation_pending = if external && family == RunArtifactFamily::Supervise {
        private_invocation_reservations_present(
            open_artifact_control(repository, family, run_id, false)?
                .as_ref()
                .map(|control| &control.run),
        )?
    } else {
        false
    };
    // Payload control names are only presence signals for unfinalized retention.
    Ok(RetentionFinalizationEvidence {
        marker_present: artifact_marker_exists(repository, family, run_id, payload)?,
        payload_marker_present: external && finalization_marker_name(payload)?.is_some(),
        payload_lock_present: external && payload.direct_child_exists(RUN_LOCK_FILE)?,
        private_invocation_pending,
    })
}

const RETENTION_INTENT: &str = ".artifact-retention-pending-v1.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ArtifactRetentionIntent {
    run_id: String,
    payload_root: FileIdentity,
    payload: FileIdentity,
    control_runs: FileIdentity,
    control_run: FileIdentity,
    quarantine: String,
}

fn read_retention_intent(family: &SafeRoot) -> Result<Option<ArtifactRetentionIntent>> {
    if !family.direct_child_exists(RETENTION_INTENT)? {
        return Ok(None);
    }
    let (bytes, _) = read_artifact_control_file(family, RETENTION_INTENT, MAX_FINALIZATION_BYTES)?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn validate_retention_intent_coordinate(intent: &ArtifactRetentionIntent) -> Result<RunId> {
    let run_id = RunId::new(&intent.run_id)?;
    let prefix = if intent.quarantine.starts_with(".maco-retention-") {
        ".maco-retention-"
    } else {
        ".mars-retention-"
    };
    if run_id.as_str() != intent.run_id
        || intent.payload.file == 0
        || intent.control_run.file == 0
        || retention_item_quarantine_name_with_prefix(&intent.run_id, &intent.payload, prefix)?
            != OsStr::new(&intent.quarantine)
    {
        bail!("artifact retention intent has a noncanonical run or quarantine coordinate");
    }
    Ok(run_id)
}

fn bound_retention_payload_root<'a>(
    intent: &ArtifactRetentionIntent,
    payload_roots: &'a [SafeRoot],
    control_runs: Option<&SafeRoot>,
) -> Result<&'a SafeRoot> {
    validate_retention_intent_coordinate(intent)?;
    if control_runs.is_none_or(|root| intent.control_runs != *root.identity()) {
        bail!("artifact retention intent control runs identity changed");
    }
    let mut matching = payload_roots
        .iter()
        .filter(|root| intent.payload_root == *root.identity());
    let root = matching
        .next()
        .context("artifact retention intent has no bound payload root")?;
    if matching.next().is_some() {
        bail!("artifact retention intent has ambiguous payload roots");
    }
    root.verify()?;
    Ok(root)
}

fn finish_retention_intent(
    payload_root: &SafeRoot,
    quarantine: &SafeRoot,
    control_runs: &SafeRoot,
    intent: &ArtifactRetentionIntent,
) -> Result<()> {
    if intent.payload_root != *payload_root.identity()
        || intent.control_runs != *control_runs.identity()
    {
        bail!("artifact retention intent directory identities changed");
    }
    let run_id = validate_retention_intent_coordinate(intent)?;
    let quarantine_name = OsStr::new(&intent.quarantine);
    if payload_root.direct_child_exists(run_id.as_str())? {
        rename_bound_directory(
            payload_root,
            OsStr::new(run_id.as_str()),
            &intent.payload,
            quarantine,
            quarantine_name,
        )?;
    }
    crate::safe_state::remove_quarantined_direct_child_tree(
        quarantine,
        quarantine_name,
        &intent.payload,
        TreeLinkPolicy::RejectLinksAndSpecialFiles,
    )?;
    // The family-level intent survives every unlink inside the control run.
    // Consult cleanup authorization even when both directory coordinates have
    // disappeared. The family intent still owns the expected run identity.
    crate::safe_state::remove_quarantined_direct_child_tree(
        control_runs,
        run_id.as_str(),
        &intent.control_run,
        TreeLinkPolicy::RejectLinksAndSpecialFiles,
    )?;
    Ok(())
}

fn write_retention_intent(
    family: &SafeRoot,
    lock: &BoundArtifactLock,
    intent: Option<&ArtifactRetentionIntent>,
) -> Result<()> {
    AtomicStateWriter::scavenge_direct_temps(family, RETENTION_INTENT)?;
    AtomicStateWriter::write_direct_fenced(
        family,
        RETENTION_INTENT,
        &serde_json::to_vec(&intent)?,
        || lock.verify(family),
    )
}

fn recover_external_artifact_retention(
    repository: &ArtifactRepository,
    family: ArtifactRetentionFamily,
    control_family: &SafeRoot,
    family_lock: &BoundArtifactLock,
) -> Result<()> {
    family_lock.verify(control_family)?;
    AtomicStateWriter::scavenge_direct_temps(control_family, RETENTION_INTENT)?;
    let Some(intent) = read_retention_intent(control_family)? else {
        return Ok(());
    };
    let runs = descend_artifact_control(control_family.clone(), &["runs"], false)?
        .context("retention control runs disappeared")?;
    let roots = artifact_payload_roots(repository, family)?;
    let payload_root = bound_retention_payload_root(&intent, &roots, Some(&runs))?;
    // A source that still exists may have a live holder. Never infer quiescence
    // from the Windows payload's absence alone.
    let cleanup_name = crate::safe_state::quarantined_direct_child_cleanup_name(
        &intent.run_id,
        &intent.control_run,
    )?;
    let held_run = match (
        runs.direct_child_exists(&intent.run_id)?,
        runs.direct_child_exists(&cleanup_name)?,
    ) {
        (true, cleanup_exists) => {
            if cleanup_exists {
                #[cfg(target_os = "linux")]
                crate::safe_state::validate_empty_quarantine_container(
                    &runs,
                    OsStr::new(&intent.run_id),
                    &cleanup_name,
                    &intent.control_run,
                )?;
                #[cfg(not(target_os = "linux"))]
                bail!("external retention cleanup requires Linux quarantine verification");
            }
            let binding = runs.bind_existing_direct_child_directory(&intent.run_id)?;
            let run = SafeRoot::open_existing(binding.path())?;
            binding.verify(&runs)?;
            Some(run)
        }
        (false, true) => {
            #[cfg(target_os = "linux")]
            {
                crate::safe_state::inspect_quarantine_payload_root(&runs, &cleanup_name)?
            }
            #[cfg(not(target_os = "linux"))]
            bail!("external retention cleanup requires Linux quarantine verification");
        }
        (false, false) => None,
    };
    let held = if let Some(run) = held_run {
        if run.identity() != &intent.control_run {
            bail!("retention control run identity changed");
        }
        let name = if family.authenticated().is_some() {
            RUN_LOCK_FILE
        } else {
            RETENTION_LOCK_FILE
        };
        let lock = BoundArtifactLock::acquire(&run, name)?;
        lock.verify(&run)?;
        if family.authenticated() == Some(RunArtifactFamily::Supervise)
            && private_invocation_reservations_present(Some(&run))?
        {
            bail!("retention recovery refuses unresolved private supervisor invocation scratch");
        }
        lock.verify(&run)?;
        Some((run, lock))
    } else {
        None
    };
    let quarantine =
        open_or_create_named_quarantine(payload_root, retention_quarantine_name(family))?;
    finish_retention_intent(payload_root, &quarantine, &runs, &intent)?;
    write_retention_intent(control_family, family_lock, None)?;
    drop(held);
    artifact_context(repository, false)?;
    family_lock.verify(control_family)
}
