//! Offline external import. The registry pins the exact source and export plan
//! before any target key or store is initialized. Pending domains are invisible
//! to ordinary readers/writers. Replaying an authenticated prefix makes each
//! durable write forward recoverable without resetting generations or tokens.

use super::*;
use crate::{
    authenticated_snapshot::AuthenticatedSnapshot,
    machine_global::RepositoryStateSelection,
    repository_state::{MigrationBinding, RepositoryStateContext},
    state_journal::{
        CheckpointJournalSpec, MigratedCheckpoint, MigratedJournalRecord, StateJournal,
    },
};
use git2::Repository;
use serde_json::Value;
use std::sync::Arc;

const RETIRED: &str = "state-retired-external-v1";
const RECEIPT: &str = "external-state-migration-v1.json";
const RECEIPT_DOMAIN: AuthenticationDomain =
    AuthenticationDomain::new(b"MACO\0external-state-migration\0v1\0");
const MAX_TREE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RECEIPT_BYTES: u64 = 16 * 1024 * 1024;
const CHECKPOINT_REFERENCES: &str = "migrated-checkpoint-references-v1";
const MAX_CHECKPOINT_REFERENCE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct TreeEntry {
    relative: PathBuf,
    identity: FileIdentity,
    mode: u32,
    size: u64,
    sha256: Option<String>,
}

#[derive(Default, Serialize)]
struct ExportPlan {
    snapshots: BTreeMap<String, Vec<AuthenticatedSnapshot<Value>>>,
    budget: BTreeMap<String, Vec<MigratedJournalRecord>>,
    checkpoints: BTreeMap<String, MigratedCheckpoint>,
    effect_wals: BTreeMap<String, Vec<AuthenticatedSnapshot<Value>>>,
    follow_ups: BTreeMap<String, crate::follow_up_queue::MigratedFollowUpQueue>,
    messaging: Option<crate::supervise::messaging_bridge::MessagingMigrationHistory>,
    ssh: Option<crate::supervise::remote_execution::SshMigrationHistory>,
    retired_publication: Option<FileIdentity>,
    steering: BTreeMap<String, Vec<MigratedJournalRecord>>,
    repair_attempts: BTreeMap<String, Vec<MigratedJournalRecord>>,
    pending_repairs: BTreeMap<String, Vec<MigratedJournalRecord>>,
    entries: Vec<LegacyStateEntry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExternalReceipt {
    source: MigrationBinding,
    target: RepositoryAuthBinding,
    entries: Vec<LegacyStateEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    checkpoint_references: BTreeMap<String, String>,
    mac: AuthenticationTag,
}

// Keep the wire-domain dispatch with the typed specs rather than accepting an
// arbitrary domain or treating an unrecognized authenticated tree as empty.
macro_rules! snapshots {
    ($name:expr, $operation:ident $(, $argument:expr)*) => {
        match $name {
            "authenticated-claims-state-v1" => $operation::<ClaimsSnapshotSpec>($($argument),*),
            "authenticated-semantic-state-v1" => $operation::<SemanticSnapshotSpec>($($argument),*),
            "authenticated-managed-worktrees-v1" => $operation::<ManagedSnapshotSpec>($($argument),*),
            "authenticated-decision-registry-v1" => $operation::<crate::decision_store::DecisionRegistrySnapshotSpec>($($argument),*),
            "authenticated-field-guide-state-v1" => $operation::<crate::field_guide::FieldGuideSnapshotSpec>($($argument),*),
            "authenticated-megafile-history-v1" => $operation::<crate::megafile::MegafileSnapshotSpec>($($argument),*),
            "authenticated-coordination-mode-v1" => $operation::<crate::publication::coordination_mode::CoordinationModeSnapshotSpec>($($argument),*),
            MANIFEST_ROOT_NAME => $operation::<StateMigrationManifestSpec>($($argument),*),
            _ => bail!("unsupported authenticated migration namespace: {}", $name),
        }
    };
}

fn logical_id<S: SnapshotSpec>() -> Result<&'static str> {
    match S::ROOT_NAME {
        "authenticated-claims-state-v1" => Ok("claims"),
        "authenticated-semantic-state-v1" => Ok("semantic-intents"),
        "authenticated-managed-worktrees-v1" => Ok("managed-worktrees"),
        "authenticated-decision-registry-v1" => Ok("decision-registry"),
        "authenticated-field-guide-state-v1" => Ok("field-guide"),
        "authenticated-megafile-history-v1" => Ok("megafile-history"),
        "authenticated-coordination-mode-v1" => Ok("coordination-mode"),
        MANIFEST_ROOT_NAME => Ok(MANIFEST_INSTANCE_ID),
        _ => bail!("unsupported snapshot migration spec"),
    }
}

fn source_auth(common: &Path, state: &SafeRoot) -> Result<RepositoryAuthenticator> {
    RepositoryAuthenticator::open_migration_source(common, state.path())
}

fn export_snapshot<S: SnapshotSpec>(
    common: &Path,
    state: &SafeRoot,
) -> Result<Vec<AuthenticatedSnapshot<Value>>> {
    let auth = source_auth(common, state)?;
    let binding = serde_json::to_value(auth.binding())?;
    let history =
        AuthenticatedSnapshotStore::<S, Value>::migration_export(auth, logical_id::<S>()?)?;
    for snapshot in &history {
        if snapshot.value.get("repository") != Some(&binding) {
            bail!("source snapshot payload belongs to a different repository or key epoch");
        }
    }
    Ok(history)
}

fn import_snapshot<S: SnapshotSpec>(
    context: &Arc<RepositoryStateContext>,
    history: &[AuthenticatedSnapshot<Value>],
) -> Result<()> {
    let state = SafeRoot::open_existing(context.shared_state_path())?;
    if state.direct_child_exists(S::ROOT_NAME)? {
        let root = SafeRoot::open_existing(state.direct_child(S::ROOT_NAME)?)?;
        let root_lock = BoundStateLock::acquire(&root, S::ROOT_LOCK_NAME)?;
        context.revalidate()?;
        AtomicStateWriter::scavenge_direct_temps(&root, RETIREMENT_SIDECAR_FILE)?;
        root_lock.verify(&root)?;
        context.revalidate()?;
    }
    AuthenticatedSnapshotStore::<S, Value>::migration_import(
        || RepositoryAuthenticator::open_migration_context(Arc::clone(context)),
        logical_id::<S>()?,
        history,
    )?;
    let legacy = match S::ROOT_NAME {
        "authenticated-claims-state-v1" => Some(("claims", "claims.json")),
        "authenticated-semantic-state-v1" => Some(("semantic_intents", "semantic_intents.json")),
        "authenticated-managed-worktrees-v1" => {
            Some(("managed_worktrees", "managed_worktrees.json"))
        }
        _ => None,
    };
    if let Some((consumer, file)) = legacy {
        finish_imported_consumer::<S>(context, consumer, file)?;
    }
    Ok(())
}

fn finish_imported_consumer<S: SnapshotSpec>(
    context: &Arc<RepositoryStateContext>,
    consumer: &str,
    file: &str,
) -> Result<()> {
    let store = AuthenticatedSnapshotStore::<S, Value>::open_instance(
        RepositoryAuthenticator::open_migration_context(Arc::clone(context))?,
        logical_id::<S>()?,
    )?;
    let auth = store.authenticator();
    let state = auth.state_root();
    let fence = || context.revalidate();
    let descriptor = if state.direct_child_exists(file)? {
        let tombstone = verify_retirement_tombstone(
            auth,
            consumer,
            file,
            LEGACY_RETIREMENT_DOMAIN,
            &BoundedRegularReader::read_direct(state, file, MAX_LEGACY_STATE_BYTES)?,
        )?;
        if tombstone.phase != LegacyRetirementPhase::Active
            || tombstone.snapshot_identity.as_ref() != Some(store.identity())
            || tombstone.snapshot_generation != Some(store.current().generation)
        {
            bail!("imported retirement marker differs from its authenticated snapshot");
        }
        tombstone.descriptor
    } else {
        let root = AuthenticatedStateJournal::<S>::existing_root(auth)?;
        let root_lock = BoundStateLock::acquire(&root, S::ROOT_LOCK_NAME)?;
        if root.direct_child_exists(RETIREMENT_SIDECAR_FILE)? {
            if !BoundedRegularReader::read_direct(&root, RETIREMENT_SIDECAR_FILE, 0)?.is_empty() {
                bail!("imported retirement sidecar is not empty");
            }
        } else {
            AtomicStateWriter::write_direct_fenced(&root, RETIREMENT_SIDECAR_FILE, &[], || {
                root_lock.verify(&root)?;
                fence()
            })?;
        }
        fault(ExternalFault::RetirementSidecar)?;
        let descriptor = LegacyRetirementDescriptor {
            original_present: false,
            original_identity: None,
            original_sha256: None,
            sidecar_file: RETIREMENT_SIDECAR_FILE.into(),
            sidecar_identity: identity_for_path(root.direct_child(RETIREMENT_SIDECAR_FILE)?)?,
            sidecar_size: 0,
            sidecar_sha256: sha256_hex(&[]),
        };
        let mut tombstone = LegacyRetirementTombstone {
            version: 3,
            phase: LegacyRetirementPhase::Active,
            consumer: consumer.into(),
            file: file.into(),
            repository: auth.binding().clone(),
            descriptor: descriptor.clone(),
            snapshot_identity: Some(store.identity().clone()),
            snapshot_generation: Some(store.current().generation),
            mac: AuthenticationTag::zero(),
        };
        tombstone.mac = auth.sign(
            LEGACY_RETIREMENT_DOMAIN,
            &legacy_retirement_payload(&tombstone)?,
        )?;
        write_pretty_fenced(state, file, &tombstone, || {
            root_lock.verify(&root)?;
            fence()
        })?;
        fault(ExternalFault::RetirementMarker)?;
        descriptor
    };
    cleanup_retirement_sidecar::<S>(
        auth,
        consumer,
        file,
        LEGACY_RETIREMENT_DOMAIN,
        &descriptor,
        &fence,
    )
}

/// Pin every bounded, no-follow source object, including empty directories and
/// the old key/epoch identities. Nothing from this inventory is used as a key.
pub(super) fn inventory(root: &SafeRoot) -> Result<Vec<TreeEntry>> {
    let mut pending = vec![(root.clone(), PathBuf::new(), 0_usize)];
    let mut entries = Vec::new();
    let mut total = 0_u64;
    while let Some((directory, relative, depth)) = pending.pop() {
        if depth > 16 || entries.len() >= MAX_STATE_ENTRIES * 16 {
            bail!("legacy migration tree exceeds its bounded inventory");
        }
        directory.verify()?;
        entries.push(TreeEntry {
            relative: relative.clone(),
            identity: directory.identity().clone(),
            mode: file_mode(&fs::symlink_metadata(directory.path())?),
            size: 0,
            sha256: None,
        });
        for name in directory.direct_child_names_bounded(MAX_STATE_ENTRIES)? {
            let path = directory.direct_child(&name)?;
            let metadata = fs::symlink_metadata(&path)?;
            let child = relative.join(&name);
            if metadata.is_dir() {
                if entries.len().saturating_add(pending.len()) >= MAX_STATE_ENTRIES * 16 {
                    bail!("legacy migration tree exceeds its bounded directory limit");
                }
                validate_owned_directory(&metadata, &path)?;
                pending.push((SafeRoot::open_existing(path)?, child, depth + 1));
            } else {
                validate_owned_regular_file(&metadata, &path, MAX_TREE_BYTES)?;
                total = total
                    .checked_add(metadata.len())
                    .context("legacy inventory overflow")?;
                if total > MAX_TREE_BYTES || entries.len() >= MAX_STATE_ENTRIES * 16 {
                    bail!("legacy migration tree exceeds its bounded byte/entry limit");
                }
                let bytes = BoundedRegularReader::read_direct(&directory, &name, metadata.len())?;
                entries.push(TreeEntry {
                    relative: child,
                    identity: identity_for_path(path)?,
                    mode: file_mode(&metadata),
                    size: metadata.len(),
                    sha256: Some(sha256_hex(&bytes)),
                });
            }
        }
        directory.verify()?;
    }
    entries.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok(entries)
}

fn expected_bindings(common: &SafeRoot) -> Result<ExpectedLegacyBindings> {
    let primary = common
        .path()
        .parent()
        .context("missing primary repository")?;
    let primary = SafeRoot::open_existing(primary)?;
    Ok(ExpectedLegacyBindings {
        repository_state: LegacyRepositoryBinding {
            common_dir_path_checksum: stable_checksum(&filesystem_path_bytes(common.path())),
            common_dir_identity: common.identity().clone(),
        },
        managed_repository: Some(ManagedRepositoryBindingWire {
            common_dir: encode_persisted_path_wire(common.path())?,
            common_dir_identity: common.identity().clone(),
            repository_workdir: encode_persisted_path_wire(primary.path())?,
            repository_workdir_identity: primary.identity().clone(),
        }),
    })
}

/// Journal slots are discovered under the spec's existing root lock. The
/// caller subsequently authenticates every slot; unknown root metadata cannot
/// disappear silently during retirement.
fn journal_instances<S: JournalSpec>(auth: &RepositoryAuthenticator) -> Result<Vec<String>> {
    let root = AuthenticatedStateJournal::<S>::existing_root(auth)?;
    let lock = BoundStateLock::try_acquire_existing_exclusive(&root, S::ROOT_LOCK_NAME)?;
    let mut instances = Vec::new();
    for name in root.direct_child_names_bounded(MAX_STATE_ENTRIES)? {
        let name = name
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid journal migration instance"))?;
        let path = root.direct_child(&name)?;
        if fs::symlink_metadata(&path)?.is_dir() {
            root.bind_existing_direct_child_directory(&name)?
                .verify(&root)?;
            instances.push(name);
        } else if name != S::ROOT_LOCK_NAME {
            bail!("unrecognized journal migration metadata: {name}");
        }
    }
    lock.verify(&root)?;
    auth.verify_epoch()?;
    instances.sort();
    Ok(instances)
}

fn export_plan(
    common: &SafeRoot,
    state: &SafeRoot,
    options: &StateMigrationOptions,
) -> Result<ExportPlan> {
    let mut plan = ExportPlan::default();
    for name in state.direct_child_names_bounded(MAX_STATE_ENTRIES)? {
        let name = name
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid legacy entry name"))?;
        if fs::symlink_metadata(state.direct_child(&name)?)?.is_dir() {
            if name == CheckpointJournalSpec::ROOT_NAME {
                for instance in
                    journal_instances::<CheckpointJournalSpec>(&source_auth(common.path(), state)?)?
                {
                    plan.checkpoints.insert(
                        instance.clone(),
                        StateJournal::checkpoint_migration_export(
                            source_auth(common.path(), state)?,
                            &instance,
                        )?,
                    );
                }
            } else if name == crate::effect_wal::EFFECT_WAL_ROOT_NAME {
                for logical_id in AuthenticatedSnapshotStore::<
                    crate::effect_wal::DefaultEffectWalSpec,
                    Value,
                >::migration_logical_ids(&source_auth(
                    common.path(),
                    state,
                )?)? {
                    let history = crate::effect_wal::DefaultEffectWal::migration_export(
                        source_auth(common.path(), state)?,
                        &logical_id,
                    )?;
                    plan.effect_wals.insert(logical_id, history);
                }
            } else if name == crate::follow_up_queue::GENERATED_FOLLOW_UP_QUEUE_ROOT_NAME {
                for instance in journal_instances::<
                    crate::follow_up_queue::GeneratedFollowUpQueueJournalSpec,
                >(&source_auth(common.path(), state)?)?
                {
                    let history = crate::follow_up_queue::GeneratedFollowUpQueue::migration_export(
                        || source_auth(common.path(), state),
                        &instance,
                    )?;
                    plan.follow_ups.insert(instance, history);
                }
            } else if name == "supervisor-messaging-v1" {
                plan.messaging = Some(crate::supervise::messaging_bridge::migration_export(
                    &source_auth(common.path(), state)?,
                    &options.worker_inbox_bindings,
                )?);
            } else if name == "supervised-ssh-v1" {
                plan.ssh = Some(crate::supervise::remote_execution::migration_export(
                    &source_auth(common.path(), state)?,
                )?);
            } else if name == crate::steering::evidence::SteeringJournalSpec::ROOT_NAME {
                for instance in journal_instances::<crate::steering::evidence::SteeringJournalSpec>(
                    &source_auth(common.path(), state)?,
                )? {
                    let history = crate::steering::evidence::migration_export(
                        source_auth(common.path(), state)?,
                        &instance,
                    )?;
                    plan.steering.insert(instance, history);
                }
            } else if name == crate::inbox::repair_attempts::RepairAttemptJournalSpec::ROOT_NAME {
                for instance in journal_instances::<
                    crate::inbox::repair_attempts::RepairAttemptJournalSpec,
                >(&source_auth(common.path(), state)?)?
                {
                    let history = crate::inbox::repair_attempts::migration_export(
                        source_auth(common.path(), state)?,
                        &instance,
                    )?;
                    plan.repair_attempts.insert(instance, history);
                }
            } else if name == crate::inbox::review_repair_flow::PendingRepairJournalSpec::ROOT_NAME
            {
                for instance in journal_instances::<
                    crate::inbox::review_repair_flow::PendingRepairJournalSpec,
                >(&source_auth(common.path(), state)?)?
                {
                    let history = crate::inbox::review_repair_flow::migration_export(
                        source_auth(common.path(), state)?,
                        &instance,
                    )?;
                    plan.pending_repairs.insert(instance, history);
                }
            } else if name == LEGACY_PUBLICATION_TRANSACTIONS_DIR {
                // These obsolete plaintext journals are evidence only. They
                // must already be retired by an authenticated source manifest;
                // no plaintext operation is imported or made authoritative.
                plan.retired_publication = Some(identity_for_path(state.direct_child(&name)?)?);
            } else if name == crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME {
                let root = SafeRoot::open_existing(state.direct_child(&name)?)?;
                for instance in root.direct_child_names_bounded(MAX_STATE_ENTRIES)? {
                    let path = root.direct_child(&instance)?;
                    if fs::symlink_metadata(&path)?.is_dir() {
                        let instance = instance
                            .into_string()
                            .map_err(|_| anyhow::anyhow!("invalid budget instance"))?;
                        let history = AuthenticatedStateJournal::<
                            crate::budget_ledger::BudgetLedgerJournalSpec,
                        >::migration_export_initialized(
                            source_auth(common.path(), state)?,
                            &instance,
                        )?;
                        plan.budget.insert(instance, history);
                    } else if instance != crate::budget_ledger::BUDGET_LEDGER_ROOT_LOCK {
                        bail!("unrecognized budget migration metadata");
                    }
                }
                if plan.budget.is_empty() {
                    bail!("budget migration source has no initialized instances");
                }
            } else {
                let history = snapshots!(name.as_str(), export_snapshot, common.path(), state)?;
                plan.snapshots.insert(name, history);
            }
        } else if !is_known_state_file(&name) && name != "coordination-mode.lock" {
            bail!("unrecognized legacy migration file: {name}");
        }
    }
    let expected = expected_bindings(common)?;
    for (store, file) in LEGACY_STORES {
        if !state.direct_child_exists(file)? {
            let namespace = match store {
                "claims" => ClaimsSnapshotSpec::ROOT_NAME,
                "semantic_intents" => SemanticSnapshotSpec::ROOT_NAME,
                "managed_worktrees" => ManagedSnapshotSpec::ROOT_NAME,
                _ => bail!("unsupported legacy consumer"),
            };
            if plan.snapshots.contains_key(namespace) {
                bail!("authenticated legacy consumer is missing its retirement marker");
            }
            plan.entries.push(missing_manifest_entry(store, file));
            continue;
        }
        let bytes = BoundedRegularReader::read_direct(state, file, MAX_LEGACY_STATE_BYTES)?;
        let value: Value = serde_json::from_slice(&bytes)?;
        if value.get("version").and_then(Value::as_u64) == Some(3) {
            let tombstone = verify_retirement_tombstone(
                &source_auth(common.path(), state)?,
                store,
                file,
                LEGACY_RETIREMENT_DOMAIN,
                &bytes,
            )?;
            if tombstone.phase != LegacyRetirementPhase::Active {
                bail!(
                    "legacy retirement is incomplete; recover the source before external migration"
                );
            }
            let namespace = match store {
                "claims" => ClaimsSnapshotSpec::ROOT_NAME,
                "semantic_intents" => SemanticSnapshotSpec::ROOT_NAME,
                "managed_worktrees" => ManagedSnapshotSpec::ROOT_NAME,
                _ => bail!("unsupported retired consumer"),
            };
            if !plan.snapshots.contains_key(namespace) {
                bail!("retired legacy consumer has no authenticated replacement");
            }
            let identity = tombstone
                .snapshot_identity
                .as_ref()
                .context("retirement anchor is missing")?;
            let generation = tombstone
                .snapshot_generation
                .context("retirement generation is missing")?;
            let auth = source_auth(common.path(), state)?;
            match store {
                "claims" => AuthenticatedSnapshotStore::<ClaimsSnapshotSpec, Value>::verify_locator_anchor(
                    &auth, "claims", identity, generation,
                )?,
                "semantic_intents" => AuthenticatedSnapshotStore::<SemanticSnapshotSpec, Value>::verify_locator_anchor(
                    &auth, "semantic-intents", identity, generation,
                )?,
                "managed_worktrees" => AuthenticatedSnapshotStore::<ManagedSnapshotSpec, Value>::verify_locator_anchor(
                    &auth, "managed-worktrees", identity, generation,
                )?,
                _ => bail!("unsupported retirement anchor"),
            }
            // The original entry stays source evidence in the migration receipt.
            plan.entries.push(LegacyStateEntry {
                store: store.into(),
                file: file.into(),
                present: tombstone.descriptor.original_present,
                size: tombstone.descriptor.sidecar_size,
                sha256: tombstone.descriptor.original_sha256,
                file_identity: tombstone.descriptor.original_identity,
                legacy_checksum: None,
                provenance: None,
            });
            continue;
        }
        let validation = validate_legacy_state(file, &bytes, &expected, options)?;
        let entry = LegacyStateEntry {
            store: store.into(),
            file: file.into(),
            present: true,
            size: bytes.len() as u64,
            sha256: Some(sha256_hex(&bytes)),
            legacy_checksum: validation.legacy_checksum,
            file_identity: Some(identity_for_path(state.direct_child(file)?)?),
            provenance: validation.provenance,
        };
        if let Some(history) = plan.snapshots.get(MANIFEST_ROOT_NAME) {
            let manifest: StateMigrationManifest = serde_json::from_value(
                history
                    .last()
                    .context("empty source manifest")?
                    .value
                    .clone(),
            )?;
            if !manifest.entries.contains(&entry) {
                bail!("legacy bytes do not match their authenticated migration manifest");
            }
        }
        let (namespace, payload) = legacy_snapshot(store, &bytes)?;
        if plan.snapshots.contains_key(namespace) {
            bail!("legacy bytes coexist with an unretired authenticated replacement");
        }
        plan.snapshots.insert(
            namespace.into(),
            vec![AuthenticatedSnapshot {
                version: 1,
                generation: 1,
                token: 1,
                value: payload,
            }],
        );
        plan.entries.push(entry);
    }
    if let Some(identity) = &plan.retired_publication {
        let manifest: StateMigrationManifest = serde_json::from_value(
            plan.snapshots
                .get(MANIFEST_ROOT_NAME)
                .and_then(|history| history.last())
                .context("plaintext publication evidence requires authenticated source retirement")?
                .value
                .clone(),
        )?;
        if manifest
            .inventoried_directories
            .get(LEGACY_PUBLICATION_TRANSACTIONS_DIR)
            != Some(identity)
        {
            bail!("publication retirement evidence differs from its authenticated source manifest");
        }
    }
    if !options.worker_inbox_bindings.is_empty() && plan.messaging.is_none() {
        bail!("original worker inbox bindings have no source messaging namespace");
    }
    Ok(plan)
}

fn legacy_snapshot(store: &str, bytes: &[u8]) -> Result<(&'static str, Value)> {
    match store {
        "claims" => {
            let (next_token, claims) = match serde_json::from_slice::<LegacyClaimsState>(bytes) {
                Ok(state) => (state.next_token, state.claims),
                Err(_) => {
                    let state = decode_checksumless_legacy_claims_state(bytes)?;
                    (state.next_token, state.claims)
                }
            };
            SyncCoordinator::from_snapshot(SyncSnapshot {
                next_token,
                claims: claims.clone(),
            })?;
            Ok((
                ClaimsSnapshotSpec::ROOT_NAME,
                serde_json::json!({
                    "version": 1, "snapshot_revision": 1, "repository": null,
                    "next_token": next_token, "claims": claims, "run_owners": [],
                    "liveness": [], "supersessions": [], "remote_owners": [],
                }),
            ))
        }
        "semantic_intents" => {
            let (next_token, intents) = match serde_json::from_slice::<LegacySemanticState>(bytes) {
                Ok(state) => (state.next_token, state.intents),
                Err(_) => {
                    let state = decode_checksumless_legacy_semantic_state(bytes)?;
                    (state.next_token, state.intents)
                }
            };
            Ok((
                SemanticSnapshotSpec::ROOT_NAME,
                serde_json::json!({
                    "version": 1, "snapshot_revision": 1, "repository": null,
                    "next_token": next_token, "intents": intents,
                }),
            ))
        }
        "managed_worktrees" => crate::worktree::external_migration_legacy_snapshot(bytes)
            .map(|payload| (ManagedSnapshotSpec::ROOT_NAME, payload)),
        _ => bail!("unsupported legacy consumer"),
    }
}

fn report(
    apply: bool,
    status: StateMigrationStatus,
    entries: Vec<LegacyStateEntry>,
) -> StateMigrationReport {
    let completed = matches!(
        status,
        StateMigrationStatus::Applied | StateMigrationStatus::AlreadyApplied
    );
    StateMigrationReport {
        version: MIGRATION_VERSION,
        mode: migration_mode(apply),
        status,
        legacy_state_root: ".git/maco/state".into(),
        transaction_phase: Some(if completed {
            MigrationPhase::Completed
        } else {
            MigrationPhase::Planned
        }),
        entries,
        hardened: completed,
        manifest_generation: completed.then_some(1),
    }
}

fn receipt_payload(receipt: &ExternalReceipt) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        &receipt.source,
        &receipt.target,
        &receipt.entries,
        &receipt.checkpoint_references,
    ))?)
}

fn verify_checkpoint_references(
    state: &SafeRoot,
    expected: &BTreeMap<String, String>,
) -> Result<()> {
    if expected.is_empty() {
        return Ok(());
    }
    let root = SafeRoot::open_existing(state.direct_child(CHECKPOINT_REFERENCES)?)?;
    for (instance, digest) in expected {
        let bytes = BoundedRegularReader::read_direct(
            &root,
            format!("{instance}.json"),
            MAX_CHECKPOINT_REFERENCE_BYTES,
        )?;
        if sha256_hex(&bytes) != *digest {
            bail!("migrated checkpoint reference differs from its signed receipt");
        }
    }
    root.verify()
}

pub(super) fn migrate(
    repo: &Repository,
    selection: &RepositoryStateSelection,
    apply: bool,
    options: &StateMigrationOptions,
) -> Result<StateMigrationReport> {
    if !cfg!(target_os = "linux") {
        bail!("external repository-state migration requires Linux");
    }
    selection.revalidate()?;
    let common = SafeRoot::open_existing(repo.commondir())?;
    let legacy_path = common.path().join("maco/state");
    let retired_path = common.path().join("maco").join(RETIRED);
    let legacy = fs::symlink_metadata(&legacy_path);
    let retired = fs::symlink_metadata(&retired_path);
    for result in [&legacy, &retired] {
        if let Err(error) = result {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(std::io::Error::new(error.kind(), error.to_string()).into());
            }
        }
    }
    if legacy.is_ok() && retired.is_ok() {
        bail!("legacy state reappeared after retirement; refusing migration replay");
    }
    // A completed external domain is existing-only: never republish its stores.
    if legacy.is_err() {
        if let Ok(Some(context)) = RepositoryStateContext::open_existing(repo, Some(selection)) {
            let state = SafeRoot::open_existing(context.shared_state_path())?;
            if state.direct_child_exists(RECEIPT)? {
                let auth =
                    RepositoryAuthenticator::open_migration_root(common.path(), state.path())?;
                let receipt: ExternalReceipt =
                    serde_json::from_slice(&BoundedRegularReader::read_direct(
                        auth.state_root(),
                        RECEIPT,
                        MAX_RECEIPT_BYTES,
                    )?)?;
                auth.verify_repository_binding(&receipt.target)?;
                auth.verify_tag(RECEIPT_DOMAIN, &receipt_payload(&receipt)?, &receipt.mac)?;
                verify_checkpoint_references(&state, &receipt.checkpoint_references)?;
                auth.verify_epoch()?;
                crate::artifacts::verify_completed_migration_finalization_markers(
                    repo.workdir().context("migration requires a worktree")?,
                    &auth,
                )?;
                context.revalidate()?;
                return Ok(report(
                    apply,
                    StateMigrationStatus::AlreadyApplied,
                    receipt.entries,
                ));
            }
            if retired.is_ok() {
                bail!("retired source has no external migration receipt");
            }
        }
    }
    if legacy.is_err() && retired.is_err() {
        // Preserve invalid/deleted bindings as errors instead of misreporting
        // their loss as an empty repository.
        RepositoryStateContext::open_existing(repo, Some(selection))?;
        return Ok(report(
            apply,
            StateMigrationStatus::NoLegacyState,
            missing_manifest_entries(),
        ));
    }
    let source = SafeRoot::open_existing(if legacy.is_ok() {
        &legacy_path
    } else {
        &retired_path
    })?;
    let before = inventory(&source)?;
    let mut locks = Vec::new();
    for entry in before
        .iter()
        .filter(|entry| entry.relative.components().count() == 1)
    {
        let name = entry.relative.to_str().context("invalid source name")?;
        if is_known_lock_name(name) || name == "coordination-mode.lock" {
            locks.push((
                source.clone(),
                MigrationHeldLock::open_existing(&source, name)?,
            ));
        }
    }
    let plan = export_plan(&common, &source, options)?;
    // Exporters use their existing locks transiently. Freeze every nested
    // consumer lock before the final inventory comparison and retain them
    // through retirement, including budget writers without an outer lock.
    for entry in before
        .iter()
        .filter(|entry| entry.relative.components().count() > 1)
    {
        if entry
            .relative
            .file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with(".lock"))
        {
            let directory = SafeRoot::open_existing(
                source
                    .path()
                    .join(entry.relative.parent().context("missing lock parent")?),
            )?;
            let name = entry
                .relative
                .file_name()
                .and_then(|name| name.to_str())
                .context("invalid source lock")?;
            let held = MigrationHeldLock::open_existing(&directory, name)?;
            locks.push((directory, held));
        }
    }
    if source.direct_child_exists(AUTH_EPOCH_FILE)? && !source.direct_child_exists(AUTH_KEY_FILE)? {
        bail!("legacy authentication key is missing for an existing epoch");
    }
    if inventory(&source)? != before {
        bail!("legacy source changed during authenticated export");
    }
    let source_authenticator = source
        .direct_child_exists(AUTH_KEY_FILE)?
        .then(|| -> Result<_> {
            let auth = source_auth(common.path(), &source)?;
            auth.verify_epoch()?;
            Ok(auth)
        })
        .transpose()?;
    let binding = MigrationBinding {
        source_identity: source.identity().clone(),
        source_sha256: sha256_hex(&serde_json::to_vec(&before)?),
        plan_sha256: sha256_hex(&serde_json::to_vec(&plan)?),
        source_auth: source_authenticator
            .as_ref()
            .map(|auth| auth.binding().clone()),
    };
    let target_authenticator =
        RepositoryStateContext::validate_migration_selection(repo, selection, &binding)?;
    let artifact_control = |worktree: &Repository, write| {
        if write {
            RepositoryStateContext::establish_for_migration(worktree, selection, &binding).map(Some)
        } else {
            RepositoryStateContext::inspect_for_migration(worktree, selection, &binding)
        }
    };
    // Existing-only validation must catch unsupported artifact conversions
    // before establishing a new target registration or pinning its epoch.
    crate::artifacts::verify_migration_finalization_markers(
        repo.workdir().context("migration requires a worktree")?,
        source_authenticator.as_ref(),
        target_authenticator.as_ref(),
        &artifact_control,
    )?;
    if !apply {
        return Ok(report(false, StateMigrationStatus::Ready, plan.entries));
    }
    let context = Arc::new(RepositoryStateContext::establish_for_migration(
        repo, selection, &binding,
    )?);
    let state = SafeRoot::open_existing(context.shared_state_path())?;
    let lock = BoundStateLock::try_acquire_exclusive(&state, "external-state-migration.lock")?;
    let writer = RepositoryAuthWriter::open_migration_target(Arc::clone(&context))?;
    let target = writer.into_authenticator()?.binding().clone();
    context.pin_migration_target(&target)?;
    fault(ExternalFault::Established)?;
    for (name, history) in &plan.snapshots {
        if name == MANIFEST_ROOT_NAME {
            continue;
        }
        let operation_lock = match name.as_str() {
            "authenticated-claims-state-v1" => "claims.lock",
            "authenticated-semantic-state-v1" => "semantic_intents.lock",
            "authenticated-managed-worktrees-v1" => "managed_worktrees.lock",
            "authenticated-decision-registry-v1" => {
                crate::decision_store::DECISION_STORE_OPERATION_LOCK
            }
            "authenticated-field-guide-state-v1" => crate::field_guide::FIELD_GUIDE_OPERATION_LOCK,
            "authenticated-megafile-history-v1" => crate::megafile::MEGAFILE_OPERATION_LOCK,
            "authenticated-coordination-mode-v1" => "coordination-mode.lock",
            _ => bail!("unsupported migration operation lock"),
        };
        let operation = BoundStateLock::acquire(&state, operation_lock)?;
        operation.verify(&state)?;
        context.revalidate()?;
        drop(operation);
        let mut history = history.clone();
        for snapshot in &mut history {
            if let Some(value) = snapshot.value.get_mut("repository") {
                *value = serde_json::to_value(&target)?;
            }
        }
        snapshots!(name.as_str(), import_snapshot, &context, &history)?;
        fault(ExternalFault::Imported)?;
    }
    for (instance, history) in &plan.budget {
        // An initialization-only source has no durable journal identity or
        // accounting events. Its empty history is pinned by the migration plan;
        // the ordinary ledger writer can initialize the destination on demand.
        if history.is_empty() {
            continue;
        }
        AuthenticatedStateJournal::<crate::budget_ledger::BudgetLedgerJournalSpec>::migration_import(
            RepositoryAuthenticator::open_migration_context(Arc::clone(&context))?, instance, history,
        )?;
    }
    let mut checkpoint_references = BTreeMap::new();
    for (instance, history) in &plan.checkpoints {
        let reference = crate::orchestrator::migrate_checkpoint_reference(
            &source_auth(common.path(), &source)?,
            || RepositoryAuthenticator::open_migration_context(Arc::clone(&context)),
            history.source_reference(),
            history,
        )?;
        if reference.len() as u64 > MAX_CHECKPOINT_REFERENCE_BYTES {
            bail!("migrated checkpoint reference exceeds its byte bound");
        }
        let references = SafeRoot::open_or_create(state.direct_child(CHECKPOINT_REFERENCES)?)?;
        let name = format!("{instance}.json");
        AtomicStateWriter::scavenge_direct_temps(&references, &name)?;
        if references.direct_child_exists(&name)? {
            if BoundedRegularReader::read_direct(
                &references,
                &name,
                MAX_CHECKPOINT_REFERENCE_BYTES,
            )? != reference
            {
                bail!("migrated checkpoint reference differs from its pinned source");
            }
        } else {
            AtomicStateWriter::write_direct_fenced(&references, &name, &reference, || {
                lock.verify(&state)?;
                context.revalidate()
            })?;
        }
        checkpoint_references.insert(instance.clone(), sha256_hex(&reference));
        fault(ExternalFault::CheckpointImported)?;
        fault(ExternalFault::Imported)?;
    }
    for (logical_id, history) in &plan.effect_wals {
        crate::effect_wal::DefaultEffectWal::migration_import(
            || RepositoryAuthenticator::open_migration_context(Arc::clone(&context)),
            logical_id,
            history,
        )?;
        fault(ExternalFault::EffectWalImported)?;
        fault(ExternalFault::Imported)?;
    }
    for history in plan.follow_ups.values() {
        crate::follow_up_queue::GeneratedFollowUpQueue::migration_import(
            || RepositoryAuthenticator::open_migration_context(Arc::clone(&context)),
            history,
        )?;
        fault(ExternalFault::FollowUpImported)?;
        fault(ExternalFault::Imported)?;
    }
    if let Some(history) = &plan.messaging {
        crate::supervise::messaging_bridge::migration_import(&context, history)?;
        fault(ExternalFault::MessagingImported)?;
        fault(ExternalFault::Imported)?;
        crate::supervise::messaging_bridge::migration_verify_source(
            &source_auth(common.path(), &source)?,
            history,
        )?;
    }
    if let Some(history) = &plan.ssh {
        crate::supervise::remote_execution::migration_import(&context, history)?;
        fault(ExternalFault::SshImported)?;
        fault(ExternalFault::Imported)?;
    }
    for (instance, history) in &plan.steering {
        crate::steering::evidence::migration_import(
            RepositoryAuthenticator::open_migration_context(Arc::clone(&context))?,
            instance,
            history,
        )?;
        fault(ExternalFault::SteeringImported)?;
    }
    for (instance, history) in &plan.repair_attempts {
        crate::inbox::repair_attempts::migration_import(
            RepositoryAuthenticator::open_migration_context(Arc::clone(&context))?,
            instance,
            history,
        )?;
        fault(ExternalFault::RepairAttemptsImported)?;
    }
    for (instance, history) in &plan.pending_repairs {
        crate::inbox::review_repair_flow::migration_import(
            RepositoryAuthenticator::open_migration_context(Arc::clone(&context))?,
            instance,
            history,
        )?;
        fault(ExternalFault::PendingRepairsImported)?;
    }
    if inventory(&source)? != before {
        bail!("legacy source changed before retirement");
    }
    for (directory, held) in &locks {
        held.verify(directory)?;
    }
    let auth = RepositoryAuthenticator::open_migration_context(Arc::clone(&context))?;
    let artifact_locks = crate::artifacts::migrate_finalization_markers(
        repo.workdir().context("migration requires a worktree")?,
        source_authenticator.as_ref(),
        &auth,
        &artifact_control,
        |step| {
            use crate::artifacts::ArtifactMigrationStep;
            fault(match step {
                ArtifactMigrationStep::ControlLockReady => ExternalFault::ArtifactControlLockReady,
                ArtifactMigrationStep::ControlPublished => ExternalFault::ArtifactControlPublished,
                ArtifactMigrationStep::Rebound => ExternalFault::ArtifactFinalization,
            })
        },
    )?;
    let mut receipt = ExternalReceipt {
        source: binding,
        target,
        entries: plan.entries,
        checkpoint_references,
        mac: AuthenticationTag::zero(),
    };
    receipt.mac = auth.sign(RECEIPT_DOMAIN, &receipt_payload(&receipt)?)?;
    let receipt_bytes = serde_json::to_vec(&receipt)?;
    if receipt_bytes.len() as u64 > MAX_RECEIPT_BYTES {
        bail!("external migration receipt exceeds its authenticated byte bound");
    }
    if state.direct_child_exists(RECEIPT)? {
        let old: ExternalReceipt = serde_json::from_slice(&BoundedRegularReader::read_direct(
            &state,
            RECEIPT,
            MAX_RECEIPT_BYTES,
        )?)?;
        auth.verify_tag(RECEIPT_DOMAIN, &receipt_payload(&old)?, &old.mac)?;
        if receipt_payload(&old)? != receipt_payload(&receipt)? {
            bail!("migration receipt replay mismatch");
        }
    } else {
        AtomicStateWriter::write_direct_fenced(&state, RECEIPT, &receipt_bytes, || {
            lock.verify(&state)?;
            context.revalidate()
        })?;
    }
    fault(ExternalFault::Receipt)?;
    if legacy.is_ok() {
        // Same-parent rename retains the exact original key and directory
        // identities. No cross-filesystem move or credential export occurs.
        common.verify()?;
        source.verify()?;
        if fs::symlink_metadata(&retired_path).is_ok() {
            bail!("retired source destination already exists");
        }
        retire(&common, &source, &before)?;
    }
    fault(ExternalFault::Retired)?;
    for (run, held) in &artifact_locks {
        held.verify(run)?;
    }
    context.complete_migration(auth.binding())?;
    lock.verify(&state)?;
    RepositoryStateContext::open_existing(repo, Some(selection))?
        .context("completed migration disappeared")?
        .revalidate()?;
    Ok(report(true, StateMigrationStatus::Applied, receipt.entries))
}

#[cfg(target_os = "linux")]
fn retire(common: &SafeRoot, source: &SafeRoot, expected: &[TreeEntry]) -> Result<()> {
    let parent = SafeRoot::open_existing(common.direct_child("maco")?)?;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent.path())?;
    let metadata = directory.metadata()?;
    if (FileIdentity {
        device: metadata.dev(),
        file: metadata.ino(),
    }) != *parent.identity()
    {
        bail!("legacy retirement parent changed");
    }
    source.verify()?;
    let target = std::ffi::CString::new(RETIRED)?;
    if unsafe {
        libc::renameat2(
            directory.as_raw_fd(),
            c"state".as_ptr(),
            directory.as_raw_fd(),
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error())
            .context("failed to retire legacy state without replacement");
    }
    directory.sync_all()?;
    parent.verify()?;
    let retired = SafeRoot::open_existing(parent.direct_child(RETIRED)?)?;
    if inventory(&retired)? != expected {
        bail!("retired legacy source changed during migration");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn retire(_common: &SafeRoot, _source: &SafeRoot, _expected: &[TreeEntry]) -> Result<()> {
    bail!("external legacy retirement requires Linux")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExternalFault {
    Established,
    RetirementSidecar,
    RetirementMarker,
    Imported,
    CheckpointImported,
    EffectWalImported,
    FollowUpImported,
    MessagingImported,
    SshImported,
    SteeringImported,
    RepairAttemptsImported,
    PendingRepairsImported,
    ArtifactControlLockReady,
    ArtifactControlPublished,
    ArtifactFinalization,
    Receipt,
    Retired,
}

#[cfg(test)]
thread_local! { static FAULT: std::cell::Cell<Option<ExternalFault>> = const { std::cell::Cell::new(None) }; }

#[cfg(all(test, target_os = "linux"))]
pub(super) fn set_fault(point: ExternalFault) {
    FAULT.with(|slot| slot.set(Some(point)));
}

fn fault(point: ExternalFault) -> Result<()> {
    #[cfg(test)]
    if FAULT.with(|slot| {
        if slot.get() == Some(point) {
            slot.set(None);
            true
        } else {
            false
        }
    }) {
        bail!("injected external migration interruption after {point:?}");
    }
    let _ = point;
    Ok(())
}
