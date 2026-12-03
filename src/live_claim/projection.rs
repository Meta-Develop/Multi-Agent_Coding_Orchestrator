const LIVE_CONTROL_DIRECTORY: &str = "live-claims-v1";
const PROJECTION_MANIFEST: &str = ".maco-live-projection-v1.json";
const MAX_PROJECTION_BYTES: u64 = 4 * 1024 * 1024;

struct LivePlacement {
    root: Option<SafeRoot>,
    projection: Option<PathBuf>,
    context: Option<crate::repository_state::RepositoryStateContext>,
}

fn resolve_live_placement(path: &Path, write: bool) -> Result<LivePlacement> {
    let repo = match crate::git_repository::discover(path) {
        Ok(repo) => repo,
        Err(_) => {
            if crate::machine_global::default_repository_state_selection()?
                .as_ref()
                .is_some_and(|selection| selection.root().is_some())
            {
                bail!("external live claims require a Git repository binding");
            }
            return Ok(LivePlacement {
                root: open_claims_root(&claims_dir(path))?,
                projection: None,
                context: None,
            });
        }
    };
    let context = if write {
        Some(crate::repository_state::RepositoryStateContext::establish_or_open(&repo, None)?)
    } else {
        crate::repository_state::RepositoryStateContext::open_existing(&repo, None)?
    };
    if let Some(context) = &context {
        context.revalidate()?;
    }
    let external = matches!(
        &context,
        Some(crate::repository_state::RepositoryStateContext::External { .. })
    ) || crate::repository_state::control_selection(repo.commondir())?
        .is_some_and(|selection| selection.root().is_some());
    if !external {
        return Ok(LivePlacement {
            root: open_claims_root(&claims_dir(path))?,
            projection: None,
            context,
        });
    }
    let projection = claims_dir(repo.workdir().context("live claims require a worktree")?);
    let root = match context
        .as_ref()
        .and_then(|context| context.worktree_state_path())
    {
        Some(worktree) => {
            let parent = SafeRoot::open_existing(worktree)?;
            if parent.direct_child_exists(LIVE_CONTROL_DIRECTORY)? {
                let binding =
                    parent.bind_existing_direct_child_directory(LIVE_CONTROL_DIRECTORY)?;
                Some(SafeRoot::open_existing(binding.path())?)
            } else if write {
                let binding = parent.reserve_direct_child_directory(LIVE_CONTROL_DIRECTORY)?;
                Some(SafeRoot::open_existing(binding.path())?)
            } else {
                None
            }
        }
        None => None,
    };
    if let Some(context) = &context {
        context.revalidate()?;
    }
    Ok(LivePlacement {
        root,
        projection: Some(projection),
        context,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectionRecord {
    sha256: String,
    bytes: u64,
    identity: FileIdentity,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectionIntent {
    name: String,
    contents: Vec<u8>,
    sha256: String,
    #[serde(default)]
    stage: Option<ProjectionStage>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectionStage {
    directory: String,
    directory_identity: Option<FileIdentity>,
    identity: Option<FileIdentity>,
    #[serde(default)]
    cleanup_authorized: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProjectionManifest {
    records: BTreeMap<String, ProjectionRecord>,
    pending: Option<ProjectionIntent>,
}

fn projection_record(generation: &ClaimFileGeneration) -> ProjectionRecord {
    ProjectionRecord {
        sha256: sha256_hex(&generation.bytes),
        bytes: generation.bytes.len() as u64,
        identity: generation.identity.clone(),
    }
}

fn projection_snapshot(
    path: &Path,
    manifest: &ProjectionManifest,
) -> Result<BTreeMap<String, ClaimFileGeneration>> {
    let Some(root) = open_claims_root(path)? else {
        if manifest
            .pending
            .as_ref()
            .is_some_and(|intent| intent.stage.is_some())
        {
            return Err(projection_tampered());
        }
        return Ok(BTreeMap::new());
    };
    let mut entries = BTreeMap::new();
    for name in raw_claim_entry_names(&root, MAX_CLAIM_ENTRIES)? {
        if name == TEMPLATE_FILE || name == BOARD_LOCK_FILE {
            continue;
        }
        if let Some(intent) = &manifest.pending {
            if intent
                .stage
                .as_ref()
                .is_some_and(|stage| name == OsStr::new(&stage.directory))
            {
                continue;
            }
        }
        let text = name.to_str().context("projection entry is not UTF-8")?;
        validate_claim_file_name(text).context("unexpected live claim projection entry")?;
        entries.insert(
            text.to_string(),
            read_projection_generation(&root, &name, manifest)?,
        );
    }
    inspect_projection_stage(&root, manifest, &entries)?;
    root.verify()?;
    Ok(entries)
}

fn authority_claims(root: &SafeRoot) -> Result<BTreeMap<String, ClaimFileGeneration>> {
    capture_claim_board_snapshot(root, None)?
        .entries
        .into_iter()
        .filter(|(name, _)| name != TEMPLATE_FILE && name != BOARD_LOCK_FILE)
        .map(|(name, generation)| {
            name.into_string()
                .map(|name| (name, generation))
                .map_err(|_| anyhow::anyhow!("claim name is not UTF-8"))
        })
        .collect::<Result<_>>()
}

fn read_projection_manifest(root: &SafeRoot) -> Result<ProjectionManifest> {
    if !root.direct_child_exists(PROJECTION_MANIFEST)? {
        return Ok(ProjectionManifest::default());
    }
    let bytes = BoundedRegularReader::read_direct(root, PROJECTION_MANIFEST, MAX_PROJECTION_BYTES)?;
    let manifest: ProjectionManifest =
        serde_json::from_slice(&bytes).context("invalid live projection manifest")?;
    if manifest.records.len() > MAX_CLAIM_ENTRIES {
        bail!("projection manifest exceeds claim capacity");
    }
    for name in manifest.records.keys() {
        validate_claim_file_name(name)?;
    }
    if let Some(pending) = &manifest.pending {
        validate_claim_file_name(&pending.name)?;
        if pending.contents.len() as u64 > MAX_CLAIM_BYTES
            || sha256_hex(&pending.contents) != pending.sha256
        {
            bail!("invalid projection transaction contents");
        }
        if let Some(stage) = &pending.stage {
            let body = stage
                .directory
                .strip_prefix(".maco-projection-v1.")
                .and_then(|s| s.strip_suffix(".txn"))
                .context("invalid projection stage directory")?;
            let (first, second) = body
                .split_once('-')
                .context("invalid projection stage nonce")?;
            if !canonical_decimal_u64(first)
                || !canonical_decimal_u64(second)
                || (stage.identity.is_some() && stage.directory_identity.is_none())
                || (stage.cleanup_authorized && stage.identity.is_none())
            {
                bail!("invalid projection stage identity or name");
            }
        }
    }
    Ok(manifest)
}

fn write_projection_manifest(
    root: &SafeRoot,
    lock: &KernelStateLock,
    manifest: &ProjectionManifest,
) -> Result<()> {
    let bytes = serde_json::to_vec(manifest)?;
    if bytes.len() as u64 > MAX_PROJECTION_BYTES {
        bail!("projection manifest exceeds byte capacity");
    }
    AtomicStateWriter::scavenge_direct_temps(root, PROJECTION_MANIFEST)?;
    AtomicStateWriter::write_direct_fenced(root, PROJECTION_MANIFEST, &bytes, || {
        lock.verify_direct_binding(root)
    })
}

fn projection_tampered() -> anyhow::Error {
    anyhow::anyhow!("live claim Windows projection was modified or tampered with externally; refusing overwrite")
}

// Pending authorizes exactly one next content generation. All other entries
// retain their recorded identities; a stable manifest never adopts a copy.
fn verify_projection_state(
    authority: &BTreeMap<String, ClaimFileGeneration>,
    projected: &BTreeMap<String, ClaimFileGeneration>,
    manifest: &ProjectionManifest,
) -> Result<()> {
    let pending = manifest.pending.as_ref();
    let names = manifest
        .records
        .keys()
        .chain(authority.keys())
        .chain(projected.keys())
        .collect::<BTreeSet<_>>();
    for name in names {
        let previous = manifest.records.get(name);
        let next = pending.filter(|intent| &intent.name == name);
        let authoritative = authority.get(name);
        let projection = projected.get(name);
        let previous_content = |generation: &ClaimFileGeneration| {
            previous.is_some_and(|record| {
                record.sha256 == sha256_hex(&generation.bytes)
                    && record.bytes == generation.bytes.len() as u64
            })
        };
        let next_content = |generation: &ClaimFileGeneration| {
            next.is_some_and(|intent| generation.bytes == intent.contents)
        };
        if !match authoritative {
            Some(generation) => previous_content(generation) || next_content(generation),
            None => previous.is_none(),
        } {
            return Err(projection_tampered());
        }
        if !match projection {
            Some(generation) => {
                previous.is_some_and(|record| projection_record(generation) == *record)
                    || (next_content(generation)
                        && next
                            .and_then(|intent| intent.stage.as_ref())
                            .and_then(|stage| stage.identity.as_ref())
                            == Some(&generation.identity))
            }
            None => previous.is_none() || next.is_some_and(|intent| intent.stage.is_some()),
        } {
            return Err(projection_tampered());
        }
        if next.is_none() && (authoritative.is_some() != projection.is_some()) {
            return Err(projection_tampered());
        }
    }
    Ok(())
}

fn inspect_projection(placement: &LivePlacement) -> Result<()> {
    if let Some(context) = &placement.context {
        context.revalidate()?;
    }
    let Some(path) = &placement.projection else {
        return Ok(());
    };
    let (authority, manifest) = match &placement.root {
        Some(root) => (authority_claims(root)?, read_projection_manifest(root)?),
        None => (BTreeMap::new(), ProjectionManifest::default()),
    };
    let projected = projection_snapshot(path, &manifest)?;
    verify_projection_state(&authority, &projected, &manifest)
}

fn sync_projection(placement: &LivePlacement, lock: &KernelStateLock) -> Result<()> {
    if let Some(context) = &placement.context {
        context.revalidate()?;
    }
    let Some(path) = &placement.projection else {
        return Ok(());
    };
    let root = placement
        .root
        .as_ref()
        .context("external claim control root missing")?;
    lock.verify_direct_binding(root)?;
    let authority = authority_claims(root)?;
    let mut manifest = read_projection_manifest(root)?;
    let projected = projection_snapshot(path, &manifest)?;
    verify_projection_state(&authority, &projected, &manifest)?;
    if let Some(intent) = manifest.pending.clone() {
        let Some(generation) = authority.get(&intent.name) else {
            if manifest.records.contains_key(&intent.name) || projected.contains_key(&intent.name) {
                return Err(projection_tampered());
            }
            manifest.pending = None;
            return write_projection_manifest(root, lock, &manifest);
        };
        if generation.bytes != intent.contents {
            // Authority did not commit the planned mutation. No projection
            // staging can have begun before that commit.
            if intent.stage.is_some() {
                return Err(projection_tampered());
            }
            manifest.pending = None;
            return write_projection_manifest(root, lock, &manifest);
        }
        let projection_root = SafeRoot::open_or_create(path)?;
        publish_projection_generation(root, lock, &projection_root, &mut manifest)?;
        let verified =
            read_entry_generation(&projection_root, OsStr::new(&intent.name), MAX_CLAIM_BYTES)?;
        if verified.bytes != generation.bytes {
            return Err(projection_tampered());
        }
        if manifest
            .pending
            .as_ref()
            .and_then(|intent| intent.stage.as_ref())
            .and_then(|stage| stage.identity.as_ref())
            != Some(&verified.identity)
        {
            return Err(projection_tampered());
        }
        manifest
            .records
            .insert(intent.name.clone(), projection_record(&verified));
        manifest.pending = None;
        write_projection_manifest(root, lock, &manifest)?;
    }
    lock.verify_direct_binding(root)
}

fn is_projection_manifest_temp(name: &OsStr) -> bool {
    let Some(body) = name
        .to_str()
        .and_then(|name| name.strip_prefix(&format!(".{PROJECTION_MANIFEST}.")))
        .and_then(|name| name.strip_suffix(".tmp"))
    else {
        return false;
    };
    let Some((first, second)) = body.split_once('-') else {
        return false;
    };
    canonical_decimal_u64(first) && canonical_decimal_u64(second)
}

fn begin_projection(
    placement: &LivePlacement,
    lock: &KernelStateLock,
    name: &OsStr,
    updated: &[u8],
) -> Result<()> {
    if placement.projection.is_none() {
        return Ok(());
    }
    inspect_projection(placement)?;
    let root = placement
        .root
        .as_ref()
        .context("external claim control root missing")?;
    let mut manifest = read_projection_manifest(root)?;
    if manifest.pending.is_some() {
        bail!("projection transaction must recover before a new mutation");
    }
    manifest.pending = Some(ProjectionIntent {
        name: name
            .to_str()
            .context("claim name is not UTF-8")?
            .to_string(),
        contents: updated.to_vec(),
        sha256: sha256_hex(updated),
        stage: None,
    });
    write_projection_manifest(root, lock, &manifest)
}

fn load_placed_claims(repo: &Path) -> Result<Vec<ParsedClaim>> {
    let placement = resolve_live_placement(repo, false)?;
    if placement.projection.is_none() {
        return load_parsed_claims(&claims_dir(repo));
    }
    inspect_projection(&placement)?;
    let Some(root) = &placement.root else {
        return Ok(Vec::new());
    };
    let before = capture_claim_board_snapshot(root, None)?;
    let claims = parsed_claims_from_snapshot(&before)?;
    if capture_claim_board_snapshot(root, None)? != before {
        bail!("authoritative claim board changed during read");
    }
    inspect_projection(&placement)?;
    Ok(claims)
}
