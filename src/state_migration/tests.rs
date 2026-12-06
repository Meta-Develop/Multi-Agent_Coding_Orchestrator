use super::*;
use crate::sync::ClaimToken;
#[cfg(unix)]
use crate::{semantic_coord::SemanticIntentStore, sync_store::SyncStore};
use tempfile::TempDir;

#[cfg(all(test, target_os = "linux"))]
mod external_migration {
    use super::*;
    use crate::artifacts::{
        ArtifactFileDisposition, ArtifactRunReader, ArtifactRunWriter, RunArtifactFamily,
    };
    use crate::budget_ledger::WorkspaceBudgetLedger;
    use crate::machine_global::{
        with_test_repository_state_selection, MachineGlobalConfig, RepositoryStateSelection,
    };
    use crate::repository_state::RepositoryStateContext;
    use serde_json::Value;

    struct Fixture {
        _temp: TempDir,
        path: PathBuf,
        source: SafeRoot,
        selection: RepositoryStateSelection,
    }

    impl Fixture {
        fn raw() -> Result<Option<Self>> {
            let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
                return Ok(None);
            };
            let base = fs::canonicalize(temp.path())?;
            let path = base.join("repo");
            let repo = Repository::init(&path)?;
            let source = SafeRoot::open_or_create(repo.commondir().join("maco/state"))?;
            let binding = expected_bindings_for(&path).repository_state;
            let mut claims = LegacyClaimsState {
                version: 2,
                checksum: String::new(),
                repository: binding,
                next_token: 2,
                claims: vec![PathClaim {
                    token: ClaimToken::from_u64(1),
                    agent_id: "legacy-owner".into(),
                    paths: vec![PathBuf::from("src")],
                }],
            };
            claims.checksum = stable_checksum(&serde_json::to_vec(&(
                claims.version,
                &claims.repository,
                claims.next_token,
                &claims.claims,
            ))?);
            AtomicStateWriter::write_direct(&source, "claims.json", &serde_json::to_vec(&claims)?)?;
            let control = SafeRoot::open_or_create(base.join("control"))?;
            let config = base.join("machine-global.json");
            fs::write(
                &config,
                serde_json::to_vec(&MachineGlobalConfig {
                    version: 1,
                    state_root: base.join("machine-state"),
                    repository_state_root: Some(control.path().to_path_buf()),
                    supervisor_worktree_root: None,
                    roots: Vec::new(),
                })?,
            )?;
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
            let selection = RepositoryStateSelection::load(&config)?
                .with_test_registry(base.join("registrations"));
            Ok(Some(Self {
                _temp: temp,
                path,
                source,
                selection,
            }))
        }

        fn run<T>(&self, body: impl FnOnce() -> T) -> T {
            with_test_repository_state_selection(self.selection.clone(), body)
        }

        fn legacy_selection(&self) -> Result<RepositoryStateSelection> {
            let base = self.path.parent().context("fixture parent")?;
            let config = base.join("legacy-config.json");
            fs::write(
                &config,
                serde_json::to_vec(&MachineGlobalConfig {
                    version: 1,
                    state_root: base.join("machine-state"),
                    repository_state_root: None,
                    supervisor_worktree_root: None,
                    roots: Vec::new(),
                })?,
            )?;
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
            Ok(RepositoryStateSelection::load(&config)?
                .with_test_registry(base.join("registrations")))
        }
    }

    fn read_only_dry_run(fixture: &Fixture) -> Result<StateMigrationReport> {
        let root = SafeRoot::open_existing(fixture.path.parent().context("fixture parent")?)?;
        let before = external::inventory(&root)?;
        let report = migrate_repository_state(&fixture.path, false);
        assert_eq!(
            external::inventory(&root)?,
            before,
            "dry-run must not mutate"
        );
        report
    }

    #[derive(Clone, Copy, Debug)]
    enum HistoryDomain {
        EffectWal,
        FollowUp,
        Messaging,
        Ssh,
        Steering,
        RepairAttempts,
        PendingRepairs,
    }

    impl HistoryDomain {
        const ALL: [Self; 7] = [
            Self::EffectWal,
            Self::FollowUp,
            Self::Messaging,
            Self::Ssh,
            Self::Steering,
            Self::RepairAttempts,
            Self::PendingRepairs,
        ];

        fn namespace(self) -> &'static str {
            match self {
                Self::EffectWal => crate::effect_wal::EFFECT_WAL_ROOT_NAME,
                Self::FollowUp => crate::follow_up_queue::GENERATED_FOLLOW_UP_QUEUE_ROOT_NAME,
                Self::Messaging => "supervisor-messaging-v1",
                Self::Ssh => "supervised-ssh-v1",
                Self::Steering => "authenticated-steering-state-v1",
                Self::RepairAttempts => "inbox-pr-repair-attempts-v1",
                Self::PendingRepairs => "inbox-pr-repair-pending-v1",
            }
        }

        fn imported_fault(self) -> external::ExternalFault {
            match self {
                Self::EffectWal => external::ExternalFault::EffectWalImported,
                Self::FollowUp => external::ExternalFault::FollowUpImported,
                Self::Messaging => external::ExternalFault::MessagingImported,
                Self::Ssh => external::ExternalFault::SshImported,
                Self::Steering => external::ExternalFault::SteeringImported,
                Self::RepairAttempts => external::ExternalFault::RepairAttemptsImported,
                Self::PendingRepairs => external::ExternalFault::PendingRepairsImported,
            }
        }

        fn seed(self, fixture: &Fixture) -> Result<PathBuf> {
            let selection = fixture.legacy_selection()?;
            with_test_repository_state_selection(selection, || -> Result<PathBuf> {
                match self {
                    Self::EffectWal => {
                        let mut wal = crate::effect_wal::DefaultEffectWal::create_planned(
                            repository_auth_writer(&fixture.path)?.into_authenticator()?,
                            "external-history",
                            "effect",
                            &serde_json::json!({"intent": "keep"}),
                        )?;
                        wal.started("effect", &true)?;
                        wal.observed("effect", &true)?;
                        wal.completed("effect", &true)?;
                        Ok(fixture
                            .source
                            .path()
                            .join(self.namespace())
                            .join(&wal.identity().run_id)
                            .join("00000000000000000001.json"))
                    }
                    Self::FollowUp => {
                        let (instance, _) =
                            crate::follow_up_queue::seed_migration_test_queue(&fixture.path)?;
                        Ok(fixture
                            .source
                            .path()
                            .join(self.namespace())
                            .join(instance)
                            .join("00000000000000000001.json"))
                    }
                    Self::Messaging => {
                        crate::supervise::messaging_bridge::seed_migration_test_history(
                            &fixture.path,
                        )
                    }
                    Self::Ssh => crate::supervise::remote_execution::seed_migration_test_history(
                        &fixture.path,
                    ),
                    Self::Steering => {
                        crate::steering::evidence::seed_migration_test_history(&fixture.path)
                    }
                    Self::RepairAttempts => {
                        crate::inbox::repair_attempts::seed_migration_test_history(&fixture.path)
                    }
                    Self::PendingRepairs => {
                        crate::inbox::review_repair_flow::seed_migration_test_history(&fixture.path)
                    }
                }
            })
        }

        fn verify(self, path: &Path) -> Result<()> {
            match self {
                Self::EffectWal => {
                    let wal = crate::effect_wal::DefaultEffectWal::open_instance(
                        repository_authenticator_key_only(path)?,
                        "external-history",
                    )?;
                    assert_eq!(
                        wal.phase("effect"),
                        Some(crate::effect_wal::EffectPhase::Completed)
                    );
                    assert_eq!(wal.events().len(), 4);
                }
                Self::FollowUp => {
                    let queue = crate::follow_up_queue::GeneratedFollowUpQueue::open_existing_for_source_execution(
                        repository_authenticator_key_only(path)?, "source-external-migration", &"1".repeat(64),
                    )?.context("migrated follow-up queue")?;
                    assert_eq!(queue.snapshot().items().len(), 1);
                    assert!(queue.snapshot().items().values().all(|item| item.phase()
                        == crate::follow_up_queue::GeneratedFollowUpQueuePhase::DispatchStarted));
                }
                Self::Messaging => {
                    crate::supervise::messaging_bridge::verify_migration_test_history(path)?
                }
                Self::Ssh => {
                    crate::supervise::remote_execution::verify_migration_test_history(path)?
                }
                Self::Steering => crate::steering::evidence::verify_migration_test_history(path)?,
                Self::RepairAttempts => {
                    crate::inbox::repair_attempts::verify_migration_test_history(path)?
                }
                Self::PendingRepairs => {
                    crate::inbox::review_repair_flow::verify_migration_test_history(path)?
                }
            }
            Ok(())
        }
    }

    fn history_record(root: PathBuf, messaging: bool) -> Result<PathBuf> {
        let wanted = if messaging {
            "messaging.jsonl"
        } else {
            "00000000000000000001.json"
        };
        let mut pending = vec![SafeRoot::open_existing(root)?];
        let mut count = 0_usize;
        while let Some(root) = pending.pop() {
            for name in root.direct_child_names_bounded(4096)? {
                count += 1;
                assert!(count <= 4096, "bounded history fixture");
                let path = root.direct_child(&name)?;
                if name == wanted {
                    return Ok(path);
                }
                if fs::symlink_metadata(&path)?.is_dir() {
                    pending.push(SafeRoot::open_existing(path)?);
                }
            }
        }
        bail!("history fixture has no authenticated record")
    }

    #[test]
    fn history_domains_rebind_external_epochs_and_resume_after_import_and_retirement() -> Result<()>
    {
        for domain in HistoryDomain::ALL {
            for point in [
                domain.imported_fault(),
                external::ExternalFault::Receipt,
                external::ExternalFault::Retired,
            ] {
                let Some(fixture) = Fixture::raw()? else {
                    return Ok(());
                };
                domain.seed(&fixture)?;
                let source_binding = source_binding(&fixture)?;
                fixture.run(|| -> Result<()> {
                    let before = external::inventory(&fixture.source)?;
                    assert_eq!(
                        migrate_repository_state(&fixture.path, false)?.status,
                        StateMigrationStatus::Ready
                    );
                    assert_eq!(external::inventory(&fixture.source)?, before);
                    external::set_fault(point);
                    assert!(
                        migrate_repository_state(&fixture.path, true).is_err(),
                        "{domain:?} {point:?}"
                    );
                    assert_eq!(
                        read_only_dry_run(&fixture)?.status,
                        StateMigrationStatus::Ready
                    );
                    let repo = crate::git_repository::open(&fixture.path)?;
                    assert!(
                        crate::repository_state::RepositoryStateContext::open_existing(&repo, None)
                            .is_err()
                    );
                    assert_eq!(
                        migrate_repository_state(&fixture.path, true)?.status,
                        StateMigrationStatus::Applied
                    );
                    let target = repository_authenticator_key_only(&fixture.path)?;
                    assert_ne!(target.binding().key_identity, source_binding.key_identity);
                    assert_ne!(target.binding().repository_id, source_binding.repository_id);
                    domain.verify(&fixture.path)?;
                    assert_eq!(
                        migrate_repository_state(&fixture.path, true)?.status,
                        StateMigrationStatus::AlreadyApplied
                    );
                    domain.verify(&fixture.path)
                })?;
            }
        }
        Ok(())
    }

    fn source_binding(fixture: &Fixture) -> Result<RepositoryAuthBinding> {
        Ok(RepositoryAuthenticator::open_migration_source(
            crate::git_repository::open(&fixture.path)?.commondir(),
            fixture.source.path(),
        )?
        .binding()
        .clone())
    }

    struct FinalizedRun {
        family: RunArtifactFamily,
        id: crate::orchestrator::RunId,
        marker: PathBuf,
        original: Vec<u8>,
    }

    impl FinalizedRun {
        fn payload(&self) -> Result<SafeRoot> {
            SafeRoot::open_existing(self.marker.parent().context("artifact payload")?)
        }

        fn control_marker(&self, fixture: &Fixture) -> Result<Option<PathBuf>> {
            let root = fixture.selection.root().context("fixture control")?;
            let suffix = Path::new("artifacts-control-v1")
                .join(self.family.label())
                .join("runs")
                .join(self.id.as_str())
                .join(".maco-artifact-final.json");
            let mut found = None;
            for entry in fs::read_dir(root)? {
                let worktrees = entry?.path().join("worktrees");
                if !worktrees.is_dir() {
                    continue;
                }
                for entry in fs::read_dir(worktrees)? {
                    let marker = entry?.path().join(&suffix);
                    if marker.is_file() {
                        assert!(found.replace(marker).is_none());
                    }
                }
            }
            Ok(found)
        }
    }

    fn payload_snapshots(runs: &[FinalizedRun]) -> Result<Vec<Vec<external::TreeEntry>>> {
        runs.iter()
            .map(|run| external::inventory(&run.payload()?))
            .collect()
    }

    fn finalized_runs(fixture: &Fixture) -> Result<Vec<FinalizedRun>> {
        with_test_repository_state_selection(fixture.legacy_selection()?, || {
            // Exercise reopening an existing ledger as well as marker preflight.
            drop(WorkspaceBudgetLedger::open_or_create(&fixture.path)?);
            let mut runs = Vec::new();
            for family in [RunArtifactFamily::Autopilot, RunArtifactFamily::Inbox] {
                let id = crate::orchestrator::RunId::new(format!(
                    "finalized-migration-{}",
                    family.label()
                ))?;
                let mut writer = ArtifactRunWriter::reserve(
                    &fixture.path,
                    family,
                    id.clone(),
                    "migration-regression",
                )?;
                let report = family.final_report_relative_path();
                writer.write_json(
                    &report,
                    &serde_json::json!({"status": "complete"}),
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
                writer.write_bytes(
                    ".artifact.lock.notes",
                    b"signed ordinary evidence",
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
                let marker = writer.run_dir().join(".maco-artifact-final.json");
                writer.finalize(&report, false)?;
                fs::write(
                    marker.with_file_name(".artifact.lock"),
                    b"legacy lock bytes\n",
                )?;
                ArtifactRunReader::open(&fixture.path, family, &id)?;
                runs.push(FinalizedRun {
                    family,
                    id,
                    original: fs::read(&marker)?,
                    marker,
                });
            }
            Ok(runs)
        })
    }

    #[test]
    fn finalized_artifacts_rebind_before_retirement_and_allow_budget_ledger_reopen() -> Result<()> {
        for point in [
            None,
            Some(external::ExternalFault::ArtifactControlLockReady),
            Some(external::ExternalFault::ArtifactControlPublished),
            Some(external::ExternalFault::ArtifactFinalization),
            Some(external::ExternalFault::Receipt),
            Some(external::ExternalFault::Retired),
        ] {
            let Some(fixture) = Fixture::raw()? else {
                return Ok(());
            };
            let runs = finalized_runs(&fixture)?;
            let old_binding = source_binding(&fixture)?;
            fixture.run(|| -> Result<()> {
                let before = external::inventory(&fixture.source)?;
                let payloads = payload_snapshots(&runs)?;
                assert_eq!(
                    read_only_dry_run(&fixture)?.status,
                    StateMigrationStatus::Ready
                );
                assert_eq!(external::inventory(&fixture.source)?, before);
                assert_eq!(payload_snapshots(&runs)?, payloads);
                let mut staged = Vec::new();
                if let Some(point) = point {
                    external::set_fault(point);
                    assert!(migrate_repository_state(&fixture.path, true).is_err());
                    assert!(WorkspaceBudgetLedger::open_or_create(&fixture.path).is_err());
                    assert!(
                        ArtifactRunReader::open(&fixture.path, runs[0].family, &runs[0].id)
                            .is_err()
                    );
                    assert_eq!(payload_snapshots(&runs)?, payloads);
                    for run in &runs {
                        if let Some(marker) = run.control_marker(&fixture)? {
                            staged.push((identity_for_path(&marker)?, marker));
                        }
                    }
                    match point {
                        external::ExternalFault::ArtifactControlLockReady => {
                            assert!(staged.is_empty());
                            let marker = &runs[0].marker;
                            let saved = fixture.path.with_file_name("saved-staged-source");
                            fs::rename(marker, &saved)?;
                            let error = read_only_dry_run(&fixture)
                                .expect_err("staged target must retain its source marker");
                            assert!(format!("{error:#}").contains(
                                "staged private artifact run has lost its legacy marker"
                            ));
                            assert!(migrate_repository_state(&fixture.path, true).is_err());
                            assert!(fixture.source.path().exists());
                            fs::rename(saved, marker)?;
                        }
                        external::ExternalFault::ArtifactControlPublished
                        | external::ExternalFault::ArtifactFinalization => {
                            assert_eq!(staged.len(), 1)
                        }
                        _ => assert_eq!(staged.len(), runs.len()),
                    }
                    assert_eq!(
                        read_only_dry_run(&fixture)?.status,
                        StateMigrationStatus::Ready
                    );
                }
                assert_eq!(
                    migrate_repository_state(&fixture.path, true)?.status,
                    StateMigrationStatus::Applied
                );
                assert!(!fixture.source.path().exists());
                assert_eq!(payload_snapshots(&runs)?, payloads);
                for (id, marker) in staged {
                    assert_eq!(identity_for_path(marker)?, id);
                }

                let repo = crate::git_repository::open(&fixture.path)?;
                let context = RepositoryStateContext::open_existing(&repo, None)?
                    .context("completed context")?;
                let target = RepositoryAuthenticator::open_migration_root(
                    repo.commondir(),
                    &context.shared_state_path(),
                )?;
                assert_ne!(old_binding.repository_id, target.binding().repository_id);
                assert_ne!(old_binding.key_identity, target.binding().key_identity);
                let mut rebound = Vec::new();
                for run in &runs {
                    let reader = ArtifactRunReader::open(&fixture.path, run.family, &run.id)?;
                    assert_eq!(
                        reader.finalization().mac_key_id,
                        target.binding().repository_id
                    );
                    assert_eq!(
                        reader.finalization().mac_key_identity,
                        target.binding().key_identity
                    );
                    let marker = run
                        .control_marker(&fixture)?
                        .context("migrated control marker")?;
                    assert_eq!(fs::read(&run.marker)?, run.original);
                    let private_lock = identity_for_path(marker.with_file_name(".artifact.lock"))?;
                    assert_eq!(
                        reader.finalization().writer_evidence.writer_lock_identity,
                        private_lock
                    );
                    assert_ne!(
                        private_lock,
                        identity_for_path(run.marker.with_file_name(".artifact.lock"))?
                    );
                    assert!(reader.finalization().control_placement.is_some());
                    assert!(reader
                        .finalization()
                        .files
                        .iter()
                        .all(|file| file.identity.is_some()));
                    assert!(reader.read(".maco-artifact-final.json").is_err());
                    assert!(reader.read(".artifact.lock").is_err());
                    assert_eq!(
                        reader.read(".artifact.lock.notes")?,
                        b"signed ordinary evidence"
                    );
                    assert!(!reader
                        .read(run.family.final_report_relative_path())?
                        .is_empty());

                    let bytes = fs::read(&marker)?;
                    let mut original: Value = serde_json::from_slice(&run.original)?;
                    let mut migrated: Value = serde_json::from_slice(&bytes)?;
                    assert_eq!(
                        migrated["legacy_residue"]["marker"]["sha256"].as_str(),
                        Some(sha256_hex(&run.original).as_str())
                    );
                    assert_eq!(migrated["legacy_residue"]["lock"]["name"], ".artifact.lock");
                    for record in [&mut original, &mut migrated] {
                        for field in [
                            "mac_key_id",
                            "mac_key_identity",
                            "checksum",
                            "hmac_sha256",
                            "control_placement",
                            "legacy_residue",
                        ] {
                            record.as_object_mut().context("marker")?.remove(field);
                        }
                        record["writer_evidence"]
                            .as_object_mut()
                            .context("writer evidence")?
                            .remove("writer_lock_identity");
                        for file in record["files"].as_array_mut().context("artifact files")? {
                            file.as_object_mut()
                                .context("artifact file")?
                                .remove("identity");
                        }
                    }
                    assert_eq!(original, migrated, "finalized evidence must be preserved");
                    rebound.push((identity_for_path(&marker)?, marker, bytes));
                }
                assert_eq!(
                    migrate_repository_state(&fixture.path, true)?.status,
                    StateMigrationStatus::AlreadyApplied
                );
                assert_eq!(payload_snapshots(&runs)?, payloads);
                for (identity, marker, bytes) in rebound {
                    assert_eq!(identity_for_path(&marker)?, identity);
                    assert_eq!(fs::read(marker)?, bytes);
                }
                drop(WorkspaceBudgetLedger::open_or_create(&fixture.path)?);
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn finalized_artifact_residue_rebind_and_tamper_preserve_both_stores() -> Result<()> {
        use crate::artifacts::{ArtifactRetentionPolicy, RunArtifactPruneAction};

        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        let runs = finalized_runs(&fixture)?;
        let run = &runs[0];
        let payload = run.payload()?;
        let empty = payload.reserve_direct_child_directory("legacy-empty")?;
        fixture.run(|| -> Result<()> {
            let before = payload_snapshots(&runs)?;
            external::set_fault(external::ExternalFault::ArtifactControlPublished);
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            let staged = run.control_marker(&fixture)?.context("staged authority")?;
            let staged_identity = identity_for_path(&staged)?;
            let staged_bytes = fs::read(&staged)?;
            for name in [".maco-artifact-final.json", ".artifact.lock"] {
                let original = payload.direct_child(name)?;
                let saved = fixture.path.with_file_name("saved-control-residue");
                let bytes = fs::read(&original)?;
                let identity = identity_for_path(&original)?;
                fs::rename(&original, &saved)?;
                AtomicStateWriter::write_direct(&payload, name, &bytes)?;
                let replacement = identity_for_path(&original)?;
                assert_ne!(replacement, identity);
                let changed = payload_snapshots(&runs)?;
                assert!(read_only_dry_run(&fixture).is_err());
                assert!(migrate_repository_state(&fixture.path, true).is_err());
                assert_eq!(payload_snapshots(&runs)?, changed);
                fs::remove_file(&original)?;
                fs::rename(saved, &original)?;
                fs::write(&original, b"changed residue")?;
                assert_eq!(identity_for_path(&original)?, identity);
                assert!(read_only_dry_run(&fixture).is_err());
                fs::write(&original, bytes)?;
            }
            let alias = payload.direct_child(".MACO-ARTIFACT-FINAL.JSON")?;
            AtomicStateWriter::write_direct(&payload, ".MACO-ARTIFACT-FINAL.JSON", b"alias")?;
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            assert_eq!(fs::read(&alias)?, b"alias");
            fs::remove_file(alias)?;
            let saved = fixture.path.with_file_name("saved-empty");
            fs::rename(empty.path(), &saved)?;
            let replacement = payload.reserve_direct_child_directory("legacy-empty")?;
            assert_ne!(replacement.identity(), empty.identity());
            assert!(read_only_dry_run(&fixture).is_err());
            fs::remove_dir(replacement.path())?;
            fs::rename(saved, empty.path())?;
            assert_eq!(payload_snapshots(&runs)?, before);
            assert_eq!(identity_for_path(&staged)?, staged_identity);
            assert_eq!(fs::read(&staged)?, staged_bytes);
            assert!(fixture.source.path().exists());
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::Applied
            );
            assert_eq!(identity_for_path(&staged)?, staged_identity);

            let reader = ArtifactRunReader::open(&fixture.path, run.family, &run.id)?;
            let lock = payload.direct_child(".artifact.lock")?;
            let lock_bytes = fs::read(&lock)?;
            fs::write(&lock, b"bad lock")?;
            assert!(reader
                .read(run.family.final_report_relative_path())
                .is_err());
            assert!(ArtifactRunReader::open(&fixture.path, run.family, &run.id).is_err());
            assert!(WorkspaceBudgetLedger::open_or_create(&fixture.path).is_err());
            let mut policy = ArtifactRetentionPolicy::count_only(0);
            policy.unfinalized_grace = Some(std::time::Duration::ZERO);
            let prune = |policy: &ArtifactRetentionPolicy, dry_run| -> Result<_> {
                let report = crate::artifacts::prune_runs_with_policy(
                    &fixture.path,
                    run.family,
                    policy,
                    dry_run,
                )?;
                assert_eq!(report.entries.len(), 1);
                Ok(report.entries[0].action)
            };
            for dry_run in [true, false] {
                assert_eq!(
                    prune(&policy, dry_run)?,
                    RunArtifactPruneAction::RefuseUnfinalized
                );
                assert_eq!(fs::read(&lock)?, b"bad lock");
            }

            let saved_marker = staged.with_extension("saved");
            fs::rename(&staged, &saved_marker)?;
            assert!(ArtifactRunReader::open(&fixture.path, run.family, &run.id).is_err());
            let saved_residue = fixture.path.with_file_name("saved-retention-residue");
            for residue in [&run.marker, &lock] {
                fs::rename(residue, &saved_residue)?;
                assert_eq!(
                    prune(&policy, false)?,
                    RunArtifactPruneAction::RefuseUnfinalized
                );
                fs::rename(&saved_residue, residue)?;
            }

            policy.reclaim_unverifiable = true;
            assert_eq!(prune(&policy, true)?, RunArtifactPruneAction::WouldDelete);
            let private_lock = staged.with_file_name(".artifact.lock");
            let saved_private_lock = private_lock.with_extension("saved");
            fs::rename(&private_lock, &saved_private_lock)?;
            policy.external_writers_stopped = true;
            assert_eq!(
                prune(&policy, false)?,
                RunArtifactPruneAction::RefuseUnfinalized
            );
            fs::rename(&saved_private_lock, &private_lock)?;
            policy.external_writers_stopped = false;
            fs::rename(&saved_marker, &staged)?;
            assert_eq!(prune(&policy, true)?, RunArtifactPruneAction::WouldDelete);

            fs::write(&lock, lock_bytes)?;
            assert_eq!(payload_snapshots(&runs)?, before);
            assert_eq!(
                crate::artifacts::prune_runs(&fixture.path, run.family, 0, true)?.entries[0].action,
                crate::artifacts::RunArtifactPruneAction::WouldDelete
            );
            crate::safe_state::interrupt_quarantine_container_cleanup(true);
            let fallback = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
            assert!(crate::artifacts::prune_runs(&fixture.path, run.family, 0, false).is_err());
            assert!(!payload.path().exists());
            drop(WorkspaceBudgetLedger::open_or_create(&fixture.path)?);
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::AlreadyApplied
            );
            crate::artifacts::prune_runs(&fixture.path, run.family, 0, false)?;
            assert!(!staged.exists());
            drop(fallback);

            let ordinary_id = crate::orchestrator::RunId::new("ordinary-external-run")?;
            let mut writer = ArtifactRunWriter::reserve(
                &fixture.path,
                run.family,
                ordinary_id.clone(),
                "retention-regression",
            )?;
            let ordinary_payload = writer.run_dir().to_path_buf();
            let report = run.family.final_report_relative_path();
            writer.write_bytes(&report, b"{}", ArtifactFileDisposition::PrivateEvidence)?;
            let finalization = writer.finalize(&report, false)?;
            ArtifactRunReader::open(&fixture.path, run.family, &ordinary_id)?;
            let ordinary_marker = staged
                .parent()
                .and_then(Path::parent)
                .context("private artifact runs")?
                .join(ordinary_id.as_str())
                .join(".maco-artifact-final.json");
            let mut bad_mac = serde_json::to_value(finalization)?;
            bad_mac["hmac_sha256"] = Value::String("0".repeat(64));
            for invalid in [b"not-json".to_vec(), serde_json::to_vec(&bad_mac)?] {
                fs::write(&ordinary_marker, invalid)?;
                policy.reclaim_unverifiable = false;
                assert_eq!(
                    prune(&policy, false)?,
                    RunArtifactPruneAction::RefuseUnfinalized
                );
                policy.reclaim_unverifiable = true;
                assert_eq!(prune(&policy, true)?, RunArtifactPruneAction::WouldDelete);
            }
            let unselected = ArtifactRetentionPolicy {
                max_count: usize::MAX,
                unfinalized_grace: None,
                ..policy.clone()
            };
            assert_eq!(prune(&unselected, false)?, RunArtifactPruneAction::Keep);
            assert_eq!(prune(&policy, false)?, RunArtifactPruneAction::Delete);
            assert!(!ordinary_payload.exists());
            assert!(!ordinary_marker.exists());
            Ok(())
        })
    }

    #[test]
    fn finalized_artifact_unresolved_legacy_retention_is_preserved_before_pin() -> Result<()> {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        let runs = finalized_runs(&fixture)?;
        let run = &runs[0];
        let payload = run.payload()?;
        let root = SafeRoot::open_existing(payload.path().parent().context("artifact run root")?)?;
        let quarantine = root.reserve_direct_child_directory(".quarantine")?;
        fs::rename(payload.path(), quarantine.path().join(run.id.as_str()))?;
        fixture.run(|| -> Result<()> {
            let before = external::inventory(&root)?;
            for apply in [false, true] {
                let error = migrate_repository_state(&fixture.path, apply)
                    .expect_err("legacy retention must recover its own quarantine");
                assert!(format!("{error:#}").contains("unresolved artifact retention quarantine"));
                assert!(!fixture.selection.registry_path()?.exists());
                assert_eq!(external::inventory(&root)?, before);
            }
            Ok(())
        })
    }

    #[test]
    fn near_limit_legacy_artifact_marker_migrates_and_replays_with_one_logical_charge() -> Result<()>
    {
        use crate::artifacts::{
            rewrite_legacy_marker_for_test, scan_migrated_marker_budget_for_test,
            ArtifactFileRecord,
        };

        const MARKER_LIMIT: usize = 512 * 1024;
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        let runs = finalized_runs(&fixture)?;
        let run = &runs[0];
        let payload = run.payload()?;
        let repo = crate::git_repository::open(&fixture.path)?;
        let auth = RepositoryAuthenticator::open_migration_source(
            repo.commondir(),
            fixture.source.path(),
        )?;
        let original: Value = serde_json::from_slice(&run.original)?;
        let mut size = serde_json::to_vec(&original)?.len();
        let prefix: PathBuf = (0..10).map(|_| "p".repeat(180)).collect();
        let directory = SafeRoot::open_or_create(payload.path().join(&prefix))?;
        let mut files = Vec::new();
        for index in 0.. {
            let name = format!("evidence-{index:04}.txt");
            let record = ArtifactFileRecord {
                path: prefix.join(&name),
                bytes: 1,
                sha256: sha256_hex(b"x"),
                disposition: ArtifactFileDisposition::PrivateEvidence,
                identity: None,
            };
            size += 1 + serde_json::to_vec(&record)?.len();
            if size > MARKER_LIMIT {
                break;
            }
            AtomicStateWriter::write_direct(&directory, name, b"x")?;
            files.push(record);
        }
        let bytes = rewrite_legacy_marker_for_test(&payload, &auth, &auth, files)?;
        assert!((MARKER_LIMIT - 2048..=MARKER_LIMIT).contains(&bytes.len()));
        fs::write(&run.marker, &bytes)?;
        with_test_repository_state_selection(fixture.legacy_selection()?, || {
            ArtifactRunReader::open(&fixture.path, run.family, &run.id).map(drop)
        })?;

        fixture.run(|| -> Result<()> {
            let before = payload_snapshots(&runs)?;
            assert_eq!(
                read_only_dry_run(&fixture)?.status,
                StateMigrationStatus::Ready
            );
            external::set_fault(external::ExternalFault::ArtifactControlPublished);
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            let private = run.control_marker(&fixture)?.context("expanded marker")?;
            assert!(fs::metadata(&private)?.len() > MARKER_LIMIT as u64);
            let private_inode = identity_for_path(&private)?;
            assert_eq!(
                read_only_dry_run(&fixture)?.status,
                StateMigrationStatus::Ready
            );
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::Applied
            );
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::AlreadyApplied
            );
            assert_eq!(identity_for_path(private)?, private_inode);
            assert_eq!(payload_snapshots(&runs)?, before);
            ArtifactRunReader::open(&fixture.path, run.family, &run.id)?;
            drop(WorkspaceBudgetLedger::open_or_create(&fixture.path)?);
            let context =
                RepositoryStateContext::open_existing(&repo, None)?.context("completed context")?;
            let target = RepositoryAuthenticator::open_migration_root(
                repo.commondir(),
                &context.shared_state_path(),
            )?;
            let logical_bytes = (bytes.len() + runs[1].original.len()) as u64;
            assert_eq!(
                scan_migrated_marker_budget_for_test(&fixture.path, &target, logical_bytes)?,
                runs.len()
            );
            let error =
                scan_migrated_marker_budget_for_test(&fixture.path, &target, logical_bytes - 1)
                    .expect_err("one fewer byte must exhaust the logical catalog budget");
            assert!(format!("{error:#}").contains("aggregate budget"));
            Ok(())
        })
    }

    #[test]
    fn finalized_artifact_migration_rejects_tampered_source_and_target_markers() -> Result<()> {
        for point in [
            None,
            Some(external::ExternalFault::ArtifactControlPublished),
            Some(external::ExternalFault::ArtifactFinalization),
            Some(external::ExternalFault::Retired),
            Some(external::ExternalFault::Receipt),
        ] {
            let Some(fixture) = Fixture::raw()? else {
                return Ok(());
            };
            let runs = finalized_runs(&fixture)?;
            fixture.run(|| -> Result<()> {
                if let Some(point) = point {
                    external::set_fault(point);
                    assert!(migrate_repository_state(&fixture.path, true).is_err());
                }
                // Alter only the MAC: the existing structural checksum remains
                // valid, so rejecting this requires real authentication.
                let run = &runs[0];
                let marker = run
                    .control_marker(&fixture)?
                    .unwrap_or_else(|| run.marker.clone());
                let mut forged: Value = serde_json::from_slice(&fs::read(&marker)?)?;
                forged["hmac_sha256"] = Value::String("0".repeat(64));
                let bytes = serde_json::to_vec_pretty(&forged)?;
                fs::write(&marker, &bytes)?;
                assert!(read_only_dry_run(&fixture).is_err());
                if point.is_none() {
                    assert!(!fixture.selection.registry_path()?.exists());
                }
                assert!(migrate_repository_state(&fixture.path, true).is_err());
                assert_eq!(fs::read(marker)?, bytes, "never re-sign an invalid marker");
                assert!(WorkspaceBudgetLedger::open_or_create(&fixture.path).is_err());
                let repo = crate::git_repository::open(&fixture.path)?;
                assert!(RepositoryStateContext::open_existing(&repo, None).is_err());
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn completed_artifact_migration_preserves_marker_tamper_rejection() -> Result<()> {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        let runs = finalized_runs(&fixture)?;
        fixture.run(|| -> Result<()> {
            migrate_repository_state(&fixture.path, true)?;
            drop(WorkspaceBudgetLedger::open_or_create(&fixture.path)?);
            let marker = runs[0]
                .control_marker(&fixture)?
                .context("migrated control marker")?;
            let mut forged: Value = serde_json::from_slice(&fs::read(&marker)?)?;
            forged["hmac_sha256"] = Value::String("0".repeat(64));
            fs::write(marker, serde_json::to_vec_pretty(&forged)?)?;
            assert!(WorkspaceBudgetLedger::open_or_create(&fixture.path).is_err());
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            assert!(ArtifactRunReader::open(&fixture.path, runs[0].family, &runs[0].id).is_err());
            Ok(())
        })
    }

    #[test]
    fn completed_migration_refuses_old_payload_only_finalization_even_with_target_mac() -> Result<()>
    {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        let runs = finalized_runs(&fixture)?;
        fixture.run(|| -> Result<()> {
            migrate_repository_state(&fixture.path, true)?;
            let repo = crate::git_repository::open(&fixture.path)?;
            let context =
                RepositoryStateContext::open_existing(&repo, None)?.context("completed context")?;
            let target = RepositoryAuthenticator::open_migration_root(
                repo.commondir(),
                &context.shared_state_path(),
            )?;
            let retired = fixture
                .source
                .path()
                .with_file_name("state-retired-external-v1");
            let source =
                RepositoryAuthenticator::open_migration_source(repo.commondir(), &retired)?;
            let run = &runs[0];
            let legacy = crate::artifacts::rewrite_legacy_marker_for_test(
                &run.payload()?,
                &source,
                &target,
                Vec::new(),
            )?;
            fs::write(&run.marker, legacy)?;
            fs::remove_file(run.control_marker(&fixture)?.context("control marker")?)?;
            let before = payload_snapshots(&runs)?;
            let error = migrate_repository_state(&fixture.path, true)
                .expect_err("live marker must have private authority");
            assert!(format!("{error:#}").contains("outside private control"));
            assert!(ArtifactRunReader::open(&fixture.path, run.family, &run.id).is_err());
            assert!(WorkspaceBudgetLedger::open_or_create(&fixture.path).is_err());
            assert_eq!(payload_snapshots(&runs)?, before);
            assert!(retired.is_dir());
            Ok(())
        })
    }

    #[test]
    fn finalized_artifact_migration_scopes_equal_run_ids_to_registered_worktrees() -> Result<()> {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        let repo = crate::git_repository::open(&fixture.path)?;
        let tree = repo.find_tree(repo.treebuilder(None)?.write()?)?;
        let signature = git2::Signature::now("Fixture", "fixture@example.invalid")?;
        repo.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])?;
        let linked = fixture.path.with_file_name("linked");
        repo.worktree("linked", &linked, None)?;
        let family = RunArtifactFamily::Consult;
        let run_id = crate::orchestrator::RunId::new("shared-run-id")?;
        let report = family.final_report_relative_path();
        with_test_repository_state_selection(fixture.legacy_selection()?, || -> Result<()> {
            for (worktree, bytes) in [(&fixture.path, b"main"), (&linked, b"link")] {
                let mut writer =
                    ArtifactRunWriter::reserve(worktree, family, run_id.clone(), "consult")?;
                writer.write_bytes(&report, bytes, ArtifactFileDisposition::PrivateEvidence)?;
                writer.finalize(&report, false)?;
            }
            Ok(())
        })?;
        fixture.run(|| -> Result<()> {
            migrate_repository_state(&fixture.path, true)?;
            let read =
                |worktree: &Path| ArtifactRunReader::open(worktree, family, &run_id)?.read(&report);
            assert_eq!(read(&fixture.path)?, b"main");
            assert_eq!(read(&linked)?, b"link");
            let marker = |worktree: &Path| {
                crate::artifacts::run_dir(worktree, family, &run_id)
                    .join(".maco-artifact-final.json")
            };
            fs::write(marker(&linked), fs::read(marker(&fixture.path))?)?;
            assert_eq!(read(&fixture.path)?, b"main");
            assert!(read(&linked).is_err());
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            Ok(())
        })
    }

    #[test]
    fn initialization_only_budget_migrates_without_writing_the_source() -> Result<()> {
        use crate::budget_ledger::WorkspaceBudgetLedger;

        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        with_test_repository_state_selection(fixture.legacy_selection()?, || {
            WorkspaceBudgetLedger::open_or_create(&fixture.path).map(drop)
        })?;
        let instance = fixture
            .source
            .path()
            .join(crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME)
            .join("workspace");
        // This is the ordinary base-format fixture: only the instance lock,
        // with no synthetic first record, head, or new-format empty marker.
        assert!(instance.join(".budget-ledger.lock").is_file());
        assert_eq!(fs::read_dir(&instance)?.count(), 1);
        fixture.run(|| -> Result<()> {
            let before = external::inventory(&fixture.source)?;
            assert_eq!(
                migrate_repository_state(&fixture.path, false)?.status,
                StateMigrationStatus::Ready
            );
            assert_eq!(external::inventory(&fixture.source)?, before);
            assert!(!fixture.selection.registry_path()?.exists());
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::Applied
            );
            let retired = SafeRoot::open_existing(
                fixture
                    .source
                    .path()
                    .with_file_name("state-retired-external-v1"),
            )?;
            assert_eq!(external::inventory(&retired)?, before);
            for apply in [false, true] {
                assert_eq!(
                    migrate_repository_state(&fixture.path, apply)?.status,
                    StateMigrationStatus::AlreadyApplied
                );
            }
            let mut ledger = WorkspaceBudgetLedger::open_or_create(&fixture.path)?;
            assert_eq!(ledger.usage_in_window(60, 100)?.tokens, 0);
            ledger.record_consumption("after-migration", 7, None, 100)?;
            drop(ledger);
            assert_eq!(
                WorkspaceBudgetLedger::open_or_create(&fixture.path)?
                    .usage_in_window(60, 100)?
                    .tokens,
                7
            );
            assert_eq!(external::inventory(&retired)?, before);
            Ok(())
        })
    }

    #[test]
    fn budget_empty_export_rejects_publication_residue_and_invalid_authentication() -> Result<()> {
        use crate::budget_ledger::WorkspaceBudgetLedger;

        for damage in [
            "deleted-first",
            "deleted-tail",
            "deleted-records",
            "truncated-record",
            "missing-head",
            "record-temp",
            "head-temp",
            "missing-lock",
            "invalid-epoch",
        ] {
            let Some(fixture) = Fixture::raw()? else {
                return Ok(());
            };
            with_test_repository_state_selection(fixture.legacy_selection()?, || -> Result<()> {
                let mut ledger = WorkspaceBudgetLedger::open_or_create(&fixture.path)?;
                if matches!(
                    damage,
                    "deleted-first"
                        | "deleted-tail"
                        | "deleted-records"
                        | "truncated-record"
                        | "missing-head"
                ) {
                    ledger.record_consumption("before-migration", 3, None, 100)?;
                    ledger.record_consumption("before-migration", 4, None, 101)?;
                }
                Ok(())
            })?;
            let instance = SafeRoot::open_existing(
                fixture
                    .source
                    .path()
                    .join(crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME)
                    .join("workspace"),
            )?;
            let first = instance.direct_child("00000000000000000001.json")?;
            let last = instance.direct_child("00000000000000000002.json")?;
            match damage {
                "deleted-first" => fs::remove_file(first)?,
                "deleted-tail" => fs::remove_file(last)?,
                "deleted-records" => {
                    fs::remove_file(first)?;
                    fs::remove_file(last)?;
                }
                "truncated-record" => fs::write(first, b"{")?,
                "missing-head" => fs::remove_file(instance.direct_child(".head.json")?)?,
                "record-temp" => AtomicStateWriter::write_direct(
                    &instance,
                    format!(".record-00000000000000000001-{}.tmp", "a".repeat(64)),
                    b"unpublished",
                )?,
                "head-temp" => AtomicStateWriter::write_direct(
                    &instance,
                    format!(".head-{}.tmp", "a".repeat(64)),
                    b"unpublished",
                )?,
                "missing-lock" => fs::remove_file(instance.direct_child(".budget-ledger.lock")?)?,
                "invalid-epoch" => {
                    AtomicStateWriter::write_direct(&fixture.source, AUTH_EPOCH_FILE, b"invalid")?
                }
                _ => unreachable!(),
            }
            fixture.run(|| -> Result<()> {
                let before = external::inventory(&fixture.source)?;
                for apply in [false, true] {
                    assert!(
                        migrate_repository_state(&fixture.path, apply).is_err(),
                        "{damage}"
                    );
                    assert_eq!(external::inventory(&fixture.source)?, before, "{damage}");
                    assert!(!fixture.selection.registry_path()?.exists(), "{damage}");
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn messaging_recovers_after_retire_before_completion_with_original_broker_binding() -> Result<()>
    {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        HistoryDomain::Messaging.seed(&fixture)?;
        fixture.run(|| -> Result<()> {
            let before = external::inventory(&fixture.source)?;
            external::set_fault(external::ExternalFault::Retired);
            let error = migrate_repository_state(&fixture.path, true).unwrap_err();
            assert!(error.to_string().contains("after Retired"));
            assert!(!fixture.source.path().exists());
            let retired = SafeRoot::open_existing(
                fixture
                    .source
                    .path()
                    .with_file_name("state-retired-external-v1"),
            )?;
            assert_eq!(external::inventory(&retired)?, before);
            let repository = crate::git_repository::open(&fixture.path)?;
            assert!(
                crate::repository_state::RepositoryStateContext::open_existing(
                    &repository,
                    Some(&fixture.selection),
                )
                .is_err()
            );
            assert_eq!(
                migrate_repository_state(&fixture.path, false)?.status,
                StateMigrationStatus::Ready
            );
            assert_eq!(external::inventory(&retired)?, before);
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::Applied
            );
            HistoryDomain::Messaging.verify(&fixture.path)?;
            assert_eq!(external::inventory(&retired)?, before);
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::AlreadyApplied
            );
            HistoryDomain::Messaging.verify(&fixture.path)
        })
    }

    #[test]
    fn base_76b33710_worker_inbox_migrates_only_with_its_authenticated_original_binding(
    ) -> Result<()> {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        let binding_path = fixture
            .path
            .parent()
            .context("fixture parent")?
            .join("inbox-binding.json");
        with_test_repository_state_selection(fixture.legacy_selection()?, || {
            crate::supervise::messaging_bridge::seed_base_worker_inbox_test_history(
                &fixture.path,
                &binding_path,
            )
        })?;
        let binding_bytes = fs::read(&binding_path)?;
        let original: Value = serde_json::from_slice(&binding_bytes)?;
        let inbox = fixture.source.path().join("supervisor-messaging-v1");
        let journal = fs::read_dir(&inbox)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "jsonl")
            })
            .context("base-format inbox journal")?;
        assert!(!journal.with_extension("binding.json").exists());
        let journal_bytes = fs::read(&journal)?;
        let anchor = journal.with_extension("jsonl.tail-anchor");
        let anchor_bytes = fs::read(&anchor)?;
        let options = StateMigrationOptions {
            worker_inbox_bindings: vec![binding_path.clone()],
            ..StateMigrationOptions::default()
        };
        fixture.run(|| -> Result<()> {
            let before = external::inventory(&fixture.source)?;
            assert!(migrate_repository_state(&fixture.path, false).is_err());
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            // Workers participate in the derived key but not in the filename:
            // a plausible locator for the same journal cannot alter authority.
            let mut wrong = original.clone();
            wrong["workers"] = serde_json::json!(["foreign"]);
            fs::write(&binding_path, serde_json::to_vec(&wrong)?)?;
            assert!(migrate_repository_state_with_options(&fixture.path, true, &options).is_err());
            wrong["workers"] = serde_json::json!(["worker", "coordinator"]);
            fs::write(&binding_path, serde_json::to_vec(&wrong)?)?;
            assert!(migrate_repository_state_with_options(&fixture.path, true, &options).is_err());
            fs::write(&binding_path, &binding_bytes)?;
            // The original binding cannot waive chain or anchor verification.
            fs::write(&journal, b"corrupt")?;
            assert!(migrate_repository_state_with_options(&fixture.path, true, &options).is_err());
            fs::write(&journal, &journal_bytes)?;
            fs::write(&anchor, b"corrupt")?;
            assert!(migrate_repository_state_with_options(&fixture.path, true, &options).is_err());
            fs::write(&anchor, &anchor_bytes)?;
            assert!(!fixture.selection.registry_path()?.exists());
            assert_eq!(external::inventory(&fixture.source)?, before);
            assert_eq!(
                migrate_repository_state_with_options(&fixture.path, false, &options)?.status,
                StateMigrationStatus::Ready
            );
            assert_eq!(external::inventory(&fixture.source)?, before);
            external::set_fault(external::ExternalFault::Retired);
            assert!(migrate_repository_state_with_options(&fixture.path, true, &options).is_err());
            assert_eq!(
                migrate_repository_state_with_options(&fixture.path, true, &options)?.status,
                StateMigrationStatus::Applied
            );
            HistoryDomain::Messaging.verify(&fixture.path)?;
            let retired = SafeRoot::open_existing(
                fixture
                    .source
                    .path()
                    .with_file_name("state-retired-external-v1"),
            )?;
            assert_eq!(external::inventory(&retired)?, before);
            Ok(())
        })
    }

    #[test]
    fn history_domains_reject_corruption_and_changed_source_key_without_external_writes(
    ) -> Result<()> {
        for domain in HistoryDomain::ALL {
            for change_key in [false, true] {
                let Some(fixture) = Fixture::raw()? else {
                    return Ok(());
                };
                let record = domain.seed(&fixture)?;
                if change_key {
                    let key = fixture.source.direct_child(AUTH_KEY_FILE)?;
                    let bytes = fs::read(&key)?;
                    // Keep the old inode alive to rule out inode reuse.
                    let old = File::open(&key)?;
                    fs::remove_file(&key)?;
                    AtomicStateWriter::write_direct(&fixture.source, AUTH_KEY_FILE, &bytes)?;
                    let metadata = old.metadata()?;
                    assert_ne!(
                        identity_for_path(&key)?,
                        FileIdentity {
                            device: metadata.dev(),
                            file: metadata.ino()
                        }
                    );
                } else {
                    fs::write(record, b"corrupt authenticated history")?;
                }
                fixture.run(|| -> Result<()> {
                    let before = external::inventory(&fixture.source)?;
                    for apply in [false, true] {
                        assert!(
                            migrate_repository_state(&fixture.path, apply).is_err(),
                            "{domain:?}"
                        );
                        assert_eq!(external::inventory(&fixture.source)?, before);
                        assert!(!fixture.selection.registry_path()?.exists());
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    #[test]
    fn history_domains_reject_source_epoch_record_replay_into_the_external_target() -> Result<()> {
        for domain in HistoryDomain::ALL {
            let Some(fixture) = Fixture::raw()? else {
                return Ok(());
            };
            let record = domain.seed(&fixture)?;
            let source_bytes = fs::read(record)?;
            fixture.run(|| -> Result<()> {
                migrate_repository_state(&fixture.path, true)?;
                domain.verify(&fixture.path)?;
                let auth = repository_authenticator_key_only(&fixture.path)?;
                let target = history_record(
                    auth.state_root().direct_child(domain.namespace())?,
                    matches!(domain, HistoryDomain::Messaging),
                )?;
                fs::write(target, &source_bytes)?;
                assert!(domain.verify(&fixture.path).is_err(), "{domain:?}");
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn external_raw_migration_is_read_only_until_apply_and_idempotent_after_retirement(
    ) -> Result<()> {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        fixture.run(|| -> Result<()> {
            let before = external::inventory(&fixture.source)?;
            let ready = migrate_repository_state(&fixture.path, false)?;
            assert_eq!(ready.status, StateMigrationStatus::Ready);
            assert_eq!(external::inventory(&fixture.source)?, before);
            assert!(!fixture.selection.registry_path()?.exists());
            assert!(
                fs::read_dir(fixture.selection.root().context("external root")?)?
                    .next()
                    .is_none()
            );
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::Applied
            );
            assert!(!fixture.source.path().exists());
            let claims = SyncStore::query_snapshot(&fixture.path)?;
            assert_eq!(claims.len(), 1);
            assert_eq!(claims[0].agent_id, "legacy-owner");
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::AlreadyApplied
            );
            Ok(())
        })
    }

    #[test]
    fn external_migration_recovers_each_durable_phase_without_reapplying_snapshots() -> Result<()> {
        for point in [
            external::ExternalFault::Established,
            external::ExternalFault::RetirementSidecar,
            external::ExternalFault::RetirementMarker,
            external::ExternalFault::Imported,
            external::ExternalFault::Receipt,
            external::ExternalFault::Retired,
        ] {
            let Some(fixture) = Fixture::raw()? else {
                return Ok(());
            };
            fixture.run(|| -> Result<()> {
                external::set_fault(point);
                assert!(migrate_repository_state(&fixture.path, true).is_err());
                assert_eq!(
                    read_only_dry_run(&fixture)?.status,
                    StateMigrationStatus::Ready
                );
                let repo = crate::git_repository::open(&fixture.path)?;
                assert!(
                    crate::repository_state::RepositoryStateContext::open_existing(&repo, None)
                        .is_err()
                );
                assert_eq!(
                    migrate_repository_state(&fixture.path, true)?.status,
                    StateMigrationStatus::Applied
                );
                assert_eq!(SyncStore::query_snapshot(&fixture.path)?.len(), 1);
                assert_eq!(
                    migrate_repository_state(&fixture.path, true)?.status,
                    StateMigrationStatus::AlreadyApplied
                );
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn external_migration_recovers_an_empty_registry_bootstrap() -> Result<()> {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        let registry = SafeRoot::open_or_create(fixture.selection.registry_path()?)?;
        drop(KernelStateLock::acquire_direct(
            &registry,
            "repository-state-registration-v1.lock",
        )?);
        fixture.run(|| -> Result<()> {
            assert_eq!(
                migrate_repository_state(&fixture.path, true)?.status,
                StateMigrationStatus::Applied
            );
            assert_eq!(SyncStore::query_snapshot(&fixture.path)?.len(), 1);
            Ok(())
        })
    }

    #[test]
    fn external_migration_handles_pre_epoch_keys_but_refuses_malformed_epochs() -> Result<()> {
        for malformed in [false, true] {
            let Some(fixture) = Fixture::raw()? else {
                return Ok(());
            };
            AtomicStateWriter::write_direct(&fixture.source, AUTH_KEY_FILE, &[7; 32])?;
            if malformed {
                AtomicStateWriter::write_direct(&fixture.source, AUTH_EPOCH_FILE, &[8; 31])?;
            }
            fixture.run(|| -> Result<()> {
                if malformed {
                    assert!(migrate_repository_state(&fixture.path, false).is_err());
                    assert!(migrate_repository_state(&fixture.path, true).is_err());
                    assert!(!fixture.selection.registry_path()?.exists());
                } else {
                    assert_eq!(
                        migrate_repository_state(&fixture.path, true)?.status,
                        StateMigrationStatus::Applied
                    );
                    repository_authenticator_key_only(&fixture.path)?.verify_epoch()?;
                    assert_eq!(SyncStore::query_snapshot(&fixture.path)?.len(), 1);
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn external_checksumless_claims_require_exact_operator_acknowledgement() -> Result<()> {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        AtomicStateWriter::write_direct(&fixture.source, "claims.json", ISSUE33_CLAIMS_V1)?;
        fixture.run(|| -> Result<()> {
            assert!(migrate_repository_state(&fixture.path, false).is_err());
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            assert!(!fixture.selection.registry_path()?.exists());
            let mut options = StateMigrationOptions {
                acknowledge_unauthenticated_claims_v1: true,
                expected_claims_v1_sha256: Some("0".repeat(64)),
                ..StateMigrationOptions::default()
            };
            assert!(migrate_repository_state_with_options(&fixture.path, true, &options).is_err());
            options.expected_claims_v1_sha256 = Some(ISSUE33_CLAIMS_V1_SHA256.into());
            let report = migrate_repository_state_with_options(&fixture.path, true, &options)?;
            assert_eq!(report.status, StateMigrationStatus::Applied);
            assert_eq!(
                report.entries[0].provenance,
                Some(LegacyStateProvenance::OperatorAttestedUnauthenticatedImport)
            );
            Ok(())
        })
    }

    #[test]
    fn external_migration_refuses_changed_source_after_interruption_and_orphaned_epoch(
    ) -> Result<()> {
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        fixture.run(|| -> Result<()> {
            external::set_fault(external::ExternalFault::Established);
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            let bytes = BoundedRegularReader::read_direct(
                &fixture.source,
                "claims.json",
                MAX_LEGACY_STATE_BYTES,
            )?;
            let mut value: Value = serde_json::from_slice(&bytes)?;
            value["claims"][0]["agent_id"] = serde_json::json!("replayed-owner");
            AtomicStateWriter::write_direct(
                &fixture.source,
                "claims.json",
                &serde_json::to_vec(&value)?,
            )?;
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            Ok(())
        })?;
        let Some(fixture) = Fixture::raw()? else {
            return Ok(());
        };
        AtomicStateWriter::write_direct(&fixture.source, AUTH_EPOCH_FILE, &[1; 32])?;
        fixture.run(|| -> Result<()> {
            assert!(migrate_repository_state(&fixture.path, true).is_err());
            assert!(!fixture.selection.registry_path()?.exists());
            Ok(())
        })
    }
}

const ISSUE33_CLAIMS_V1: &[u8] =
    include_bytes!("../../tests/fixtures/issue33/agent-files-claims-v1.json");
const ISSUE33_CLAIMS_V1_SHA256: &str =
    "58076fb067d6bbc560926628b8930075d0674eae025b945619f0890000995291";

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn repository_with_claims() -> (TempDir, PathBuf, PathBuf) {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("repo");
    let repository = Repository::init(&path).expect("repository");
    let state = repository.commondir().join("maco/state");
    let state_root = SafeRoot::open_or_create(&state).expect("state root");
    let binding = expected_bindings_for(&path).repository_state;
    let mut claims = LegacyClaimsState {
        version: 2,
        checksum: String::new(),
        repository: binding,
        next_token: 2,
        claims: vec![PathClaim {
            token: ClaimToken::from_u64(1),
            agent_id: "migration-test".to_string(),
            paths: vec![PathBuf::from("src")],
        }],
    };
    claims.checksum = stable_checksum(
        &serde_json::to_vec(&(
            claims.version,
            &claims.repository,
            claims.next_token,
            &claims.claims,
        ))
        .expect("claims checksum payload"),
    );
    AtomicStateWriter::write_direct(
        &state_root,
        "claims.json",
        &serde_json::to_vec_pretty(&claims).expect("claims JSON"),
    )
    .expect("claims state");
    KernelStateLock::acquire_direct(&state_root, "claims.lock").expect("claims lock");
    (temp, path, state)
}

fn empty_repository_state() -> (TempDir, PathBuf, SafeRoot) {
    let temp = TempDir::new().expect("tempdir");
    let path = temp.path().join("repo");
    let repository = Repository::init(&path).expect("repository");
    let state =
        SafeRoot::open_or_create(repository.commondir().join("maco/state")).expect("state root");
    (temp, path, state)
}

#[cfg(unix)]
fn repository_with_checksumless_claims_v1() -> (TempDir, PathBuf, PathBuf) {
    let (temp, path, state) = empty_repository_state();
    AtomicStateWriter::write_direct(&state, "claims.json", ISSUE33_CLAIMS_V1)
        .expect("literal checksum-less claims-v1 fixture");
    (temp, path, state.path().to_path_buf())
}

#[cfg(unix)]
fn repository_with_checksumless_semantic() -> (TempDir, PathBuf, PathBuf, SemanticIntent) {
    let (temp, path, state) = empty_repository_state();
    let intent = SemanticIntent {
        token: SemanticIntentToken::from_u64(1),
        agent_id: "migration-semantic".to_string(),
        paths: vec![PathBuf::from("src/lib.rs")],
        symbols: Vec::new(),
        modules: Vec::new(),
        impacted_files: Vec::new(),
        task_digest: None,
        task_excerpt: None,
        notes: Vec::new(),
        warnings: Vec::new(),
    };
    let bytes = serde_json::to_vec_pretty(&serde_json::json!({
        "version": 1,
        "next_token": 2,
        "intents": [&intent],
    }))
    .expect("checksum-less semantic JSON");
    AtomicStateWriter::write_direct(&state, "semantic_intents.json", &bytes)
        .expect("checksum-less semantic state");
    (temp, path, state.path().to_path_buf(), intent)
}

fn expected_bindings_for(path: &Path) -> ExpectedLegacyBindings {
    let repository = crate::git_repository::open(path).expect("repository");
    let common = SafeRoot::open_existing(repository.commondir()).expect("common root");
    let primary =
        SafeRoot::open_existing(common.path().parent().expect("embedded primary workdir"))
            .expect("primary root");
    ExpectedLegacyBindings {
        repository_state: LegacyRepositoryBinding {
            common_dir_path_checksum: stable_checksum(&filesystem_path_bytes(common.path())),
            common_dir_identity: common.identity().clone(),
        },
        managed_repository: Some(ManagedRepositoryBindingWire {
            common_dir: encode_persisted_path_wire(common.path()).expect("common path"),
            common_dir_identity: common.identity().clone(),
            repository_workdir: encode_persisted_path_wire(primary.path()).expect("primary path"),
            repository_workdir_identity: primary.identity().clone(),
        }),
    }
}

#[cfg(unix)]
fn make_legacy_permissions(state: &Path) {
    fs::set_permissions(state, fs::Permissions::from_mode(0o755)).expect("state mode");
    for name in ["claims.json", "claims.lock"] {
        fs::set_permissions(state.join(name), fs::Permissions::from_mode(0o644))
            .expect("legacy file mode");
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
fn owned_directory_attributes(hard_link_count: u64) -> OwnedDirectoryAttributes {
    OwnedDirectoryAttributes {
        is_symlink: false,
        is_directory: true,
        owner: unsafe { libc::geteuid() },
        hard_link_count,
        mode: 0o700,
    }
}

#[cfg(unix)]
#[test]
fn owned_directory_validation_accepts_drvfs_link_count_one_and_rejects_zero() {
    let owner = unsafe { libc::geteuid() };
    assert!(owned_directory_attributes(1).are_safe_for(owner));
    assert!(!owned_directory_attributes(0).are_safe_for(owner));
}

#[test]
fn literal_issue33_claims_v1_fixture_matches_the_pinned_writer_bytes() {
    assert_eq!(ISSUE33_CLAIMS_V1.len(), 524);
    assert_eq!(sha256_hex(ISSUE33_CLAIMS_V1), ISSUE33_CLAIMS_V1_SHA256);
    assert_eq!(
        include_str!("../../tests/fixtures/issue33/agent-files-claims-v1.sha256"),
        format!("{ISSUE33_CLAIMS_V1_SHA256}  agent-files-claims-v1.json\n")
    );

    let decoded =
        decode_checksumless_legacy_claims_state(ISSUE33_CLAIMS_V1).expect("strict fixture");
    assert_eq!(decoded.next_token, 67);
    assert_eq!(
        decoded
            .claims
            .iter()
            .map(|claim| claim.token.get())
            .collect::<Vec<_>>(),
        vec![20, 44, 66]
    );
}

#[test]
fn claims_v1_migration_options_require_a_coherent_lowercase_digest_pair() {
    assert!(validate_migration_options(&StateMigrationOptions {
        acknowledge_unauthenticated_claims_v1: false,
        expected_claims_v1_sha256: Some(ISSUE33_CLAIMS_V1_SHA256.to_string()),
        ..StateMigrationOptions::default()
    })
    .is_err());
    assert!(validate_migration_options(&StateMigrationOptions {
        acknowledge_unauthenticated_claims_v1: true,
        expected_claims_v1_sha256: None,
        ..StateMigrationOptions::default()
    })
    .is_err());
    assert!(validate_migration_options(&StateMigrationOptions {
        acknowledge_unauthenticated_claims_v1: true,
        expected_claims_v1_sha256: Some(ISSUE33_CLAIMS_V1_SHA256.to_uppercase()),
        ..StateMigrationOptions::default()
    })
    .is_err());
    validate_migration_options(&StateMigrationOptions {
        acknowledge_unauthenticated_claims_v1: true,
        expected_claims_v1_sha256: Some(ISSUE33_CLAIMS_V1_SHA256.to_string()),
        ..StateMigrationOptions::default()
    })
    .expect("coherent acknowledgement and lowercase SHA-256");
}

#[test]
fn checksumless_claims_v1_decoder_rejects_noncanonical_or_ambiguous_state() {
    let mut cases = Vec::new();

    let mut low_next_token: serde_json::Value =
        serde_json::from_slice(ISSUE33_CLAIMS_V1).expect("fixture JSON");
    low_next_token["next_token"] = serde_json::json!(66);
    cases.push(("next token", low_next_token));

    let mut duplicate_token: serde_json::Value =
        serde_json::from_slice(ISSUE33_CLAIMS_V1).expect("fixture JSON");
    duplicate_token["claims"][1]["token"] = serde_json::json!(20);
    cases.push(("duplicate token", duplicate_token));

    let mut noncanonical_path: serde_json::Value =
        serde_json::from_slice(ISSUE33_CLAIMS_V1).expect("fixture JSON");
    noncanonical_path["claims"][0]["paths"][0] = serde_json::json!("src/../README.md");
    cases.push(("noncanonical path", noncanonical_path));

    let mut unknown_field: serde_json::Value =
        serde_json::from_slice(ISSUE33_CLAIMS_V1).expect("fixture JSON");
    unknown_field["claims"][0]["unexpected"] = serde_json::json!(true);
    cases.push(("unknown field", unknown_field));

    for (name, value) in cases {
        let bytes = serde_json::to_vec_pretty(&value).expect("case JSON");
        assert!(
            decode_checksumless_legacy_claims_state(&bytes).is_err(),
            "{name} must fail"
        );
    }
}

#[test]
fn legacy_entry_without_provenance_keeps_the_pre_provenance_wire_shape() {
    let legacy = serde_json::json!({
        "store": "claims",
        "file": "claims.json",
        "present": false,
        "size": 0,
        "sha256": null,
        "legacy_checksum": null,
        "file_identity": null
    });
    let entry: LegacyStateEntry =
        serde_json::from_value(legacy.clone()).expect("pre-provenance entry");
    assert_eq!(entry.provenance, None);
    assert_eq!(
        serde_json::to_value(entry).expect("entry serialization"),
        legacy
    );
}

#[cfg(unix)]
#[test]
fn claims_v1_migration_requires_exact_operator_attestation_and_signs_it() {
    let (_temp, path, state) = repository_with_checksumless_claims_v1();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).expect("state mode");
    fs::set_permissions(state.join("claims.json"), fs::Permissions::from_mode(0o644))
        .expect("claims mode");
    let repository = crate::git_repository::open(&path).expect("repository");
    let transaction_root = repository.commondir().join(TRANSACTION_ROOT_NAME);

    let unauthenticated = migrate_repository_state(&path, false)
        .expect_err("checksum-less claims-v1 needs acknowledgement");
    let unauthenticated_message = format!("{unauthenticated:#}");
    assert!(unauthenticated_message.contains("unauthenticated"));
    assert!(unauthenticated_message.contains(ISSUE33_CLAIMS_V1_SHA256));
    assert_eq!(mode(&state), 0o755);
    assert_eq!(mode(&state.join("claims.json")), 0o644);
    assert!(!transaction_root.exists());
    assert!(!state.join(AUTH_KEY_FILE).exists());

    let wrong = StateMigrationOptions {
        acknowledge_unauthenticated_claims_v1: true,
        expected_claims_v1_sha256: Some("0".repeat(64)),
        ..StateMigrationOptions::default()
    };
    let mismatch = migrate_repository_state_with_options(&path, false, &wrong)
        .expect_err("wrong digest must fail");
    assert!(mismatch.to_string().contains("SHA-256 mismatch"));
    assert!(!transaction_root.exists());
    assert!(!state.join(AUTH_KEY_FILE).exists());

    let options = StateMigrationOptions {
        acknowledge_unauthenticated_claims_v1: true,
        expected_claims_v1_sha256: Some(ISSUE33_CLAIMS_V1_SHA256.to_string()),
        ..StateMigrationOptions::default()
    };
    let dry =
        migrate_repository_state_with_options(&path, false, &options).expect("attested dry run");
    let claims_entry = dry
        .entries
        .iter()
        .find(|entry| entry.store == "claims")
        .expect("claims entry");
    assert_eq!(dry.status, StateMigrationStatus::Ready);
    assert_eq!(
        claims_entry.sha256.as_deref(),
        Some(ISSUE33_CLAIMS_V1_SHA256)
    );
    assert_eq!(claims_entry.legacy_checksum, None);
    assert_eq!(
        claims_entry.provenance,
        Some(LegacyStateProvenance::OperatorAttestedUnauthenticatedImport)
    );
    assert!(!transaction_root.exists());
    assert!(!state.join(AUTH_KEY_FILE).exists());

    let applied =
        migrate_repository_state_with_options(&path, true, &options).expect("attested apply");
    assert_eq!(applied.status, StateMigrationStatus::Applied);
    assert_eq!(applied.manifest_generation, Some(1));
    assert_eq!(
        applied
            .entries
            .iter()
            .find(|entry| entry.store == "claims")
            .expect("applied claims entry")
            .provenance,
        Some(LegacyStateProvenance::OperatorAttestedUnauthenticatedImport)
    );

    let repeated = migrate_repository_state_with_options(&path, true, &options)
        .expect("idempotent attested apply");
    assert_eq!(repeated.status, StateMigrationStatus::AlreadyApplied);
}

#[cfg(unix)]
#[test]
fn signed_claims_v1_without_attested_provenance_is_refused() {
    let (_temp, path, _state) = repository_with_checksumless_claims_v1();
    let options = StateMigrationOptions {
        acknowledge_unauthenticated_claims_v1: true,
        expected_claims_v1_sha256: Some(ISSUE33_CLAIMS_V1_SHA256.to_string()),
        ..StateMigrationOptions::default()
    };
    migrate_repository_state_with_options(&path, true, &options)
        .expect("signed operator-attested migration");

    let authenticator = repository_authenticator_key_only(&path).expect("repository authenticator");
    let mut manifest_store = AuthenticatedSnapshotStore::<
        StateMigrationManifestSpec,
        StateMigrationManifest,
    >::open_instance(authenticator, MANIFEST_INSTANCE_ID)
    .expect("manifest store");
    let mut manifest = manifest_store.current().value.clone();
    manifest
        .entries
        .iter_mut()
        .find(|entry| entry.store == "claims")
        .expect("claims entry")
        .provenance = None;
    manifest_store
        .commit(2, manifest)
        .expect("signed misclassified manifest");
    drop(manifest_store);

    let error = authenticated_legacy_adoption(&path, "claims", "claims.json")
        .expect_err("claims-v1 without provenance must fail closed");
    let chain = format!("{error:#}");
    assert!(
        chain.contains("lacks its operator-attested"),
        "unexpected error: {chain}"
    );
}

#[cfg(unix)]
#[test]
fn migration_preflight_accepts_isolated_legacy_state_directory() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    let repository = crate::git_repository::open(&path).expect("repository");

    let preflight = preflight_legacy_state(
        &path,
        repository.commondir(),
        &state,
        &StateMigrationOptions::default(),
    )
    .expect("isolated legacy state preflight");

    assert_eq!(preflight.state_root.path(), state);
    assert!(preflight.entries.iter().any(|entry| entry.present));
}

#[cfg(unix)]
#[test]
fn dry_run_is_non_mutating_and_apply_is_signed_and_idempotent() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    let repo = crate::git_repository::open(&path).expect("repo");
    let transaction_root = repo.commondir().join(TRANSACTION_ROOT_NAME);

    let dry = migrate_repository_state(&path, false).expect("dry run");
    assert_eq!(dry.status, StateMigrationStatus::Ready);
    assert!(!dry.hardened);
    assert_eq!(mode(&state), 0o755);
    assert_eq!(mode(&state.join("claims.json")), 0o644);
    assert!(!transaction_root.exists());

    let applied = migrate_repository_state(&path, true).expect("apply");
    assert_eq!(applied.status, StateMigrationStatus::Applied);
    assert_eq!(applied.manifest_generation, Some(1));
    assert!(applied
        .entries
        .iter()
        .any(|entry| entry.store == "managed_worktrees" && !entry.present));
    assert_eq!(mode(&state), 0o700);
    for name in [
        "claims.json",
        "claims.lock",
        "semantic_intents.lock",
        "managed_worktrees.lock",
    ] {
        assert_eq!(mode(&state.join(name)), 0o600);
    }
    assert!(transaction_root.join(RECEIPT_FILE).is_file());

    let repeated = migrate_repository_state(&path, true).expect("idempotent apply");
    assert_eq!(repeated.status, StateMigrationStatus::AlreadyApplied);
    assert_eq!(repeated.transaction_phase, Some(MigrationPhase::Completed));
}

#[cfg(unix)]
#[test]
fn registered_authenticated_consumer_roots_and_state_locks_migrate_across_all_modes() {
    let (_temp, path, state) = empty_repository_state();
    let writer = repository_auth_writer(&path).expect("bootstrap repository authentication");
    drop(writer);

    let binding = expected_bindings_for(&path).repository_state;
    let mut claims = LegacyClaimsState {
        version: 2,
        checksum: String::new(),
        repository: binding,
        next_token: 2,
        claims: vec![PathClaim {
            token: ClaimToken::from_u64(1),
            agent_id: "registered-consumer-migration-test".to_string(),
            paths: vec![PathBuf::from("src")],
        }],
    };
    claims.checksum = stable_checksum(
        &serde_json::to_vec(&(
            claims.version,
            &claims.repository,
            claims.next_token,
            &claims.claims,
        ))
        .expect("claims checksum payload"),
    );
    AtomicStateWriter::write_direct(
        &state,
        "claims.json",
        &serde_json::to_vec_pretty(&claims).expect("claims JSON"),
    )
    .expect("claims state");
    KernelStateLock::acquire_direct(&state, "claims.lock").expect("claims lock");

    let sources = crate::artifacts::state_auth::authenticated_state_consumers();
    assert_eq!(sources.len(), 17, "all authenticated consumer sources");
    let registered_roots = sources
        .iter()
        .map(|source| source.root_name)
        .collect::<BTreeSet<_>>();
    for required in [
        "authenticated-field-guide-state-v1",
        "authenticated-megafile-history-v1",
        "authenticated-generated-follow-up-queues-v1",
        "supervisor-messaging-v1",
        "supervised-ssh-v1",
        "authenticated-steering-state-v1",
        "inbox-pr-repair-attempts-v1",
        "inbox-pr-repair-pending-v1",
        "authenticated-coordination-mode-v1",
    ] {
        assert!(
            registered_roots.contains(required),
            "missing authenticated consumer root {required}"
        );
    }
    let registered_state_root_locks = sources
        .iter()
        .flat_map(|source| source.state_root_lock_names.iter().copied())
        .collect::<BTreeSet<_>>();
    for required in [
        ".authenticated-field-guide.lock",
        "field-guide-operation-v1.lock",
        ".authenticated-megafile-history.lock",
        "megafile-history-operation-v1.lock",
        ".generated-follow-up-queues.lock",
        ".supervisor-messaging.lock",
        ".supervised-ssh.lock",
        ".authenticated-steering.lock",
        "steering-operation-v1.lock",
        ".inbox-pr-repair-attempts.lock",
        ".inbox-pr-repair-pending.lock",
    ] {
        assert!(
            registered_state_root_locks.contains(required),
            "missing authenticated consumer state-root lock {required}"
        );
    }

    let mut root_identities = BTreeMap::new();
    let mut lock_identities = BTreeMap::new();
    for source in sources {
        let root = SafeRoot::open_or_create(state.path().join(source.root_name))
            .expect("registered authenticated consumer root");
        root_identities.insert(source.root_name, root.identity().clone());
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755))
            .expect("legacy consumer root mode");
        for lock_name in source.state_root_lock_names {
            KernelStateLock::acquire_direct(&state, lock_name)
                .expect("registered authenticated consumer state-root lock");
            let lock_path = state.path().join(lock_name);
            lock_identities.insert(
                *lock_name,
                identity_for_path(&lock_path).expect("lock identity"),
            );
            fs::set_permissions(lock_path, fs::Permissions::from_mode(0o644))
                .expect("legacy consumer lock mode");
        }
    }
    let ssh_evidence = state.path().join("supervised-ssh-v1/collection-evidence");
    let collected_bytes = b"collected candidate bytes\n";
    fs::write(&ssh_evidence, collected_bytes).expect("opaque SSH collection evidence");
    let evidence_identity = identity_for_path(&ssh_evidence).expect("collection identity");
    let assert_consumers = |root_mode, lock_mode| {
        for (name, identity) in &root_identities {
            let root_path = state.path().join(name);
            assert_eq!(
                identity_for_path(&root_path).expect("consumer root"),
                *identity
            );
            assert_eq!(mode(&root_path), root_mode, "consumer root {name}");
        }
        for (name, identity) in &lock_identities {
            let lock_path = state.path().join(name);
            assert_eq!(
                identity_for_path(&lock_path).expect("consumer lock"),
                *identity
            );
            assert_eq!(mode(&lock_path), lock_mode, "consumer lock {name}");
        }
        assert_eq!(
            fs::read(&ssh_evidence).expect("collection evidence"),
            collected_bytes
        );
        assert_eq!(
            identity_for_path(&ssh_evidence).expect("collection identity"),
            evidence_identity
        );
    };
    make_legacy_permissions(state.path());
    let repository = crate::git_repository::open(&path).expect("repository");
    let transaction_path = repository.commondir().join(TRANSACTION_ROOT_NAME);
    let carrier_identity =
        identity_for_path(&transaction_path).expect("reserved migration carrier");
    assert_eq!(mode(&transaction_path), 0o700);
    assert_eq!(
        fs::read_dir(&transaction_path)
            .expect("carrier entries")
            .count(),
        0
    );

    let dry = migrate_repository_state(&path, false).expect("registered-source dry run");
    assert_eq!(dry.status, StateMigrationStatus::Ready);
    assert_eq!(dry.mode, StateMigrationMode::DryRun);
    assert!(!dry.hardened);
    assert_eq!(
        identity_for_path(&transaction_path).expect("unchanged migration carrier"),
        carrier_identity
    );
    assert_eq!(
        fs::read_dir(&transaction_path)
            .expect("carrier entries")
            .count(),
        0
    );
    assert_eq!(mode(state.path()), 0o755);
    assert_consumers(0o755, 0o644);

    let applied = migrate_repository_state(&path, true).expect("registered-source apply");
    assert_eq!(applied.status, StateMigrationStatus::Applied);
    assert_eq!(applied.mode, StateMigrationMode::Apply);
    assert!(applied.hardened);
    assert_eq!(applied.transaction_phase, Some(MigrationPhase::Completed));
    assert_eq!(mode(state.path()), 0o700);
    assert_consumers(0o700, 0o600);
    let transaction_bytes = fs::read(transaction_path.join(TRANSACTION_FILE)).expect("transaction");
    let transaction: MigrationTransaction =
        serde_json::from_slice(&transaction_bytes).expect("transaction JSON");
    assert_eq!(transaction.phase, MigrationPhase::Completed);
    for name in lock_identities.keys() {
        assert_eq!(transaction.original_file_modes[*name], 0o644);
    }
    let receipt_bytes = fs::read(transaction_path.join(RECEIPT_FILE)).expect("completion receipt");
    let receipt: MigrationReceipt = serde_json::from_slice(&receipt_bytes).expect("receipt JSON");
    assert_eq!(receipt.entries, applied.entries);
    let manifest_store = AuthenticatedSnapshotStore::<
        StateMigrationManifestSpec,
        StateMigrationManifest,
    >::open_instance(
        repository_authenticator_key_only(&path).expect("repository authenticator"),
        MANIFEST_INSTANCE_ID,
    )
    .expect("signed migration manifest");
    let snapshot = manifest_store.current();
    verify_migration_receipt(
        &SafeRoot::open_existing(&transaction_path).expect("transaction root"),
        &snapshot.value,
        snapshot.generation,
        snapshot.token,
    )
    .expect("receipt binds the signed manifest");
    drop(manifest_store);

    let repeated_dry =
        migrate_repository_state(&path, false).expect("registered-source repeated dry run");
    assert_eq!(repeated_dry.status, StateMigrationStatus::AlreadyApplied);
    assert_eq!(repeated_dry.mode, StateMigrationMode::DryRun);
    assert!(repeated_dry.hardened);
    assert_eq!(
        repeated_dry.transaction_phase,
        Some(MigrationPhase::Completed)
    );
    assert_consumers(0o700, 0o600);
    assert_eq!(
        fs::read(transaction_path.join(TRANSACTION_FILE)).expect("transaction"),
        transaction_bytes
    );
    assert_eq!(
        fs::read(transaction_path.join(RECEIPT_FILE)).expect("receipt"),
        receipt_bytes
    );

    let repeated_apply =
        migrate_repository_state(&path, true).expect("registered-source repeated apply");
    assert_eq!(repeated_apply.status, StateMigrationStatus::AlreadyApplied);
    assert_eq!(repeated_apply.mode, StateMigrationMode::Apply);
    assert!(repeated_apply.hardened);
    assert_eq!(
        repeated_apply.transaction_phase,
        Some(MigrationPhase::Completed)
    );
    assert_consumers(0o700, 0o600);
    assert_eq!(
        fs::read(transaction_path.join(TRANSACTION_FILE)).expect("transaction"),
        transaction_bytes
    );
    assert_eq!(
        fs::read(transaction_path.join(RECEIPT_FILE)).expect("receipt"),
        receipt_bytes
    );
}

#[cfg(unix)]
#[test]
fn publication_transaction_journals_are_inventoried_and_retired_across_all_modes() {
    let (_temp, path, state) = repository_with_claims();
    let journals = state
        .join(LEGACY_PUBLICATION_TRANSACTIONS_DIR)
        .join("legacy");
    fs::create_dir_all(&journals).expect("legacy publication journals");
    let record = journals.join("00000000000000000001.json");
    fs::write(&record, b"legacy plaintext must remain untouched\n").expect("legacy record");
    make_legacy_permissions(&state);

    assert!(
        !legacy_publication_journals_are_retired(&path).expect("pre-migration retirement query"),
        "unsigned leftover journals are not retired"
    );

    let dry = migrate_repository_state(&path, false).expect("publication-journal dry run");
    assert_eq!(dry.status, StateMigrationStatus::Ready);
    assert_eq!(dry.mode, StateMigrationMode::DryRun);
    assert!(
        !legacy_publication_journals_are_retired(&path).expect("dry-run retirement query"),
        "dry-run must not retire leftover journals"
    );

    let applied = migrate_repository_state(&path, true).expect("publication-journal apply");
    assert_eq!(applied.status, StateMigrationStatus::Applied);
    assert_eq!(applied.mode, StateMigrationMode::Apply);
    assert!(
        legacy_publication_journals_are_retired(&path).expect("applied retirement query"),
        "signed migration must retire leftover publication journals"
    );
    assert_eq!(
        fs::read(&record).expect("legacy record remains after apply"),
        b"legacy plaintext must remain untouched\n"
    );

    let repeated_dry =
        migrate_repository_state(&path, false).expect("publication-journal repeated dry run");
    assert_eq!(repeated_dry.status, StateMigrationStatus::AlreadyApplied);
    let repeated_apply =
        migrate_repository_state(&path, true).expect("publication-journal repeated apply");
    assert_eq!(repeated_apply.status, StateMigrationStatus::AlreadyApplied);
    assert!(legacy_publication_journals_are_retired(&path).expect("repeated retirement query"));
    assert_eq!(
        fs::read(&record).expect("legacy record remains after re-verify"),
        b"legacy plaintext must remain untouched\n"
    );
}

#[cfg(unix)]
#[test]
fn checksumless_semantic_requires_offline_manifest_then_adopts_authenticated_snapshot() {
    let (_temp, path, state, expected_intent) = repository_with_checksumless_semantic();
    let repository = crate::git_repository::open(&path).expect("repository");
    let transaction_root = repository.commondir().join(TRANSACTION_ROOT_NAME);

    let direct_error = SemanticIntentStore::open(&path)
        .expect_err("normal runtime must reject unmanifested checksum-less state");
    assert!(direct_error
        .to_string()
        .contains("signed migration manifest"));
    assert!(!state.join(SemanticSnapshotSpec::ROOT_NAME).exists());
    // Opening a trusted legacy store reserves the confinement carrier even
    // when its payload is refused. Dry-run must preserve that empty directory.
    let carrier_identity =
        identity_for_path(&transaction_root).expect("reserved migration carrier");
    assert_eq!(mode(&transaction_root), 0o700);
    assert_eq!(
        fs::read_dir(&transaction_root)
            .expect("carrier entries")
            .count(),
        0
    );

    let dry = migrate_repository_state(&path, false).expect("checksum-less dry run");
    assert_eq!(dry.status, StateMigrationStatus::Ready);
    assert_eq!(dry.mode, StateMigrationMode::DryRun);
    assert_eq!(
        identity_for_path(&transaction_root).expect("unchanged migration carrier"),
        carrier_identity
    );
    assert_eq!(
        fs::read_dir(&transaction_root)
            .expect("carrier entries")
            .count(),
        0
    );
    assert!(!state.join(MANIFEST_ROOT_NAME).exists());

    let applied = migrate_repository_state(&path, true).expect("offline migration apply");
    assert_eq!(applied.status, StateMigrationStatus::Applied);
    assert_eq!(applied.manifest_generation, Some(1));

    let store = SemanticIntentStore::open(&path)
        .expect("signed checksum-less state must adopt into authenticated storage");
    assert_eq!(
        store.snapshot().expect("authenticated snapshot"),
        vec![expected_intent]
    );
    assert!(state.join(SemanticSnapshotSpec::ROOT_NAME).is_dir());
    let tombstone: serde_json::Value = serde_json::from_slice(
        &fs::read(state.join("semantic_intents.json")).expect("active tombstone"),
    )
    .expect("tombstone JSON");
    assert_eq!(tombstone["version"], 3);
    assert_eq!(tombstone["phase"], "active");

    let repeated =
        migrate_repository_state(&path, false).expect("post-adoption manifest verification");
    assert_eq!(repeated.status, StateMigrationStatus::AlreadyApplied);
}

#[test]
fn checksumless_semantic_decoder_is_strict_and_bounded() {
    let (_temp, path, state) = empty_repository_state();
    let invalid_states = [
        serde_json::json!({
            "version": 1,
            "next_token": 1,
            "intents": [],
            "unexpected": true,
        }),
        serde_json::json!({
            "version": 1,
            "next_token": 0,
            "intents": [],
        }),
        serde_json::json!({
            "version": 2,
            "next_token": 1,
            "intents": [],
        }),
    ];
    let repository = crate::git_repository::open(&path).expect("repository");
    let transaction_root = repository.commondir().join(TRANSACTION_ROOT_NAME);

    for value in invalid_states {
        AtomicStateWriter::write_direct(
            &state,
            "semantic_intents.json",
            &serde_json::to_vec_pretty(&value).expect("invalid semantic JSON"),
        )
        .expect("replace invalid semantic state");
        assert!(migrate_repository_state(&path, false).is_err());
        assert!(!transaction_root.exists());
        assert!(!state.path().join(MANIFEST_ROOT_NAME).exists());
    }
}

#[test]
fn checksumless_semantic_decoder_rejects_unknown_nested_intent_fields() {
    let (_temp, path, state) = empty_repository_state();
    let intent = serde_json::json!({
        "token": 1,
        "agent_id": "migration-semantic",
        "paths": ["src/lib.rs"],
        "symbols": [],
        "modules": [],
        "impacted_files": [],
        "task_digest": null,
        "task_excerpt": null,
        "notes": [],
        "warnings": [],
        "unexpected": true,
    });
    AtomicStateWriter::write_direct(
        &state,
        "semantic_intents.json",
        &serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "next_token": 2,
            "intents": [intent],
        }))
        .expect("invalid nested semantic JSON"),
    )
    .expect("invalid nested semantic state");

    let error =
        migrate_repository_state(&path, false).expect_err("unknown nested fields must fail closed");
    assert!(error.to_string().contains("strict checksum-less"));
}

#[cfg(unix)]
#[test]
fn post_adoption_dry_run_and_apply_verify_original_manifest_and_active_tombstone() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    migrate_repository_state(&path, true).expect("publish signed migration manifest");

    let store = SyncStore::open(&path).expect("adopt signed legacy claims");
    let claims = store.snapshot().expect("authenticated claims");
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].agent_id, "migration-test");
    let tombstone: serde_json::Value =
        serde_json::from_slice(&fs::read(state.join("claims.json")).expect("active tombstone"))
            .expect("tombstone JSON");
    assert_eq!(tombstone["version"], 3);
    assert_eq!(tombstone["phase"], "active");

    let dry = migrate_repository_state(&path, false).expect("post-adoption dry run");
    assert_eq!(dry.status, StateMigrationStatus::AlreadyApplied);
    assert_eq!(dry.transaction_phase, Some(MigrationPhase::Completed));
    let repeated = migrate_repository_state(&path, true).expect("post-adoption apply");
    assert_eq!(repeated.status, StateMigrationStatus::AlreadyApplied);
    assert_eq!(repeated.transaction_phase, Some(MigrationPhase::Completed));
}

#[cfg(unix)]
#[test]
fn existing_manifest_refuses_transaction_root_replacement_after_preflight() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    migrate_repository_state(&path, true).expect("publish signed migration manifest");
    let repo = crate::git_repository::open(&path).expect("repo");
    let transaction_root = repo.commondir().join(TRANSACTION_ROOT_NAME);
    let original_root = repo.commondir().join("maco-state-migration-v1.original");
    set_migration_after_preflight_hook({
        let transaction_root = transaction_root.clone();
        let original_root = original_root.clone();
        move || {
            fs::rename(&transaction_root, &original_root).expect("move transaction root");
            fs::create_dir(&transaction_root).expect("replacement transaction root");
            fs::set_permissions(&transaction_root, fs::Permissions::from_mode(0o700))
                .expect("replacement root mode");
            for name in [TRANSACTION_FILE, RECEIPT_FILE, TRANSACTION_LOCK] {
                fs::copy(original_root.join(name), transaction_root.join(name))
                    .expect("copy transaction evidence");
                fs::set_permissions(
                    transaction_root.join(name),
                    fs::Permissions::from_mode(0o600),
                )
                .expect("replacement evidence mode");
            }
        }
    });

    let error = migrate_repository_state(&path, false)
        .expect_err("transaction root replacement must fail closed");
    let chain = format!("{error:#}");
    assert!(
        chain.contains("identity changed")
            || chain.contains("no longer identifies")
            || chain.contains("transaction root"),
        "unexpected error: {chain}"
    );
}

#[cfg(unix)]
#[test]
fn initial_apply_refuses_common_directory_replacement_with_same_state_inode() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    let repository = crate::git_repository::open(&path).expect("repository");
    let common_dir = repository.commondir().to_path_buf();
    let displaced_common = path.join("displaced-common-dir");
    let state_identity = identity_for_path(&state).expect("state identity");
    set_migration_after_preflight_hook({
        let common_dir = common_dir.clone();
        let displaced_common = displaced_common.clone();
        move || {
            fs::rename(&common_dir, &displaced_common).expect("displace original common dir");
            fs::create_dir(&common_dir).expect("replacement common dir");
            fs::set_permissions(&common_dir, fs::Permissions::from_mode(0o700))
                .expect("replacement common mode");
            fs::create_dir(common_dir.join("maco")).expect("replacement state parent");
            fs::set_permissions(common_dir.join("maco"), fs::Permissions::from_mode(0o700))
                .expect("replacement state parent mode");
            fs::rename(
                displaced_common.join("maco/state"),
                common_dir.join("maco/state"),
            )
            .expect("return the same state inode under the replacement common dir");
        }
    });

    let error = migrate_repository_state(&path, true)
        .expect_err("common-directory replacement must fail closed");
    let chain = format!("{error:#}");
    assert!(
        chain.contains("common") || chain.contains("safe root path was replaced"),
        "unexpected error: {chain}"
    );
    assert_eq!(
        identity_for_path(common_dir.join("maco/state")).expect("returned state identity"),
        state_identity
    );
    assert!(!common_dir.join(TRANSACTION_ROOT_NAME).exists());
}

#[cfg(unix)]
#[test]
fn completed_apply_refuses_common_replacement_with_same_state_and_transaction_inodes() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    let repository = crate::git_repository::open(&path).expect("repository");
    let common_dir = repository.commondir().to_path_buf();
    let displaced_common = path.join("post-manifest-displaced-common");
    let state_identity = identity_for_path(&state).expect("state identity");
    let transaction_identity = std::rc::Rc::new(std::cell::RefCell::new(None));
    set_migration_before_final_verification_hook({
        let common_dir = common_dir.clone();
        let displaced_common = displaced_common.clone();
        let transaction_identity = std::rc::Rc::clone(&transaction_identity);
        move || {
            *transaction_identity.borrow_mut() = Some(
                identity_for_path(common_dir.join(TRANSACTION_ROOT_NAME))
                    .expect("transaction identity"),
            );
            fs::rename(&common_dir, &displaced_common).expect("displace original common dir");
            fs::create_dir(&common_dir).expect("replacement common dir");
            fs::set_permissions(&common_dir, fs::Permissions::from_mode(0o700))
                .expect("replacement common mode");
            fs::create_dir(common_dir.join("maco")).expect("replacement state parent");
            fs::set_permissions(common_dir.join("maco"), fs::Permissions::from_mode(0o700))
                .expect("replacement state parent mode");
            fs::rename(
                displaced_common.join("maco/state"),
                common_dir.join("maco/state"),
            )
            .expect("return state inode");
            fs::rename(
                displaced_common.join(TRANSACTION_ROOT_NAME),
                common_dir.join(TRANSACTION_ROOT_NAME),
            )
            .expect("return transaction inode");
        }
    });

    let error = migrate_repository_state(&path, true)
        .expect_err("post-manifest common replacement must fail closed");
    let chain = format!("{error:#}");
    assert!(
        chain.contains("safe root path was replaced") || chain.contains("common"),
        "unexpected error: {chain}"
    );
    assert_eq!(
        identity_for_path(common_dir.join("maco/state")).expect("returned state"),
        state_identity
    );
    assert_eq!(
        identity_for_path(common_dir.join(TRANSACTION_ROOT_NAME)).expect("returned transaction"),
        transaction_identity
            .borrow()
            .clone()
            .expect("captured transaction identity")
    );
    let transaction: MigrationTransaction = serde_json::from_slice(
        &fs::read(
            common_dir
                .join(TRANSACTION_ROOT_NAME)
                .join(TRANSACTION_FILE),
        )
        .expect("completed transaction"),
    )
    .expect("transaction JSON");
    assert_eq!(transaction.phase, MigrationPhase::Completed);
    assert!(common_dir
        .join(TRANSACTION_ROOT_NAME)
        .join(RECEIPT_FILE)
        .is_file());
}

#[cfg(unix)]
#[test]
fn hardening_refuses_child_replacement_without_chmodding_replacement() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    let claims = state.join("claims.json");
    let displaced = state.join("claims.json.displaced");
    set_migration_after_child_bind_hook("claims.json", {
        let claims = claims.clone();
        let displaced = displaced.clone();
        move || {
            fs::rename(&claims, &displaced).expect("displace bound claims file");
            fs::write(&claims, b"replacement").expect("replacement claims file");
            fs::set_permissions(&claims, fs::Permissions::from_mode(0o660))
                .expect("replacement claims mode");
        }
    });

    let error = migrate_repository_state(&path, true)
        .expect_err("child pathname replacement must fail closed");
    let chain = format!("{error:#}");
    assert!(
        chain.contains("binding") || chain.contains("identity"),
        "unexpected error: {chain}"
    );
    assert_eq!(mode(&claims), 0o660);
    assert_eq!(mode(&displaced), 0o644);
    assert!(!state.join(AUTH_KEY_FILE).exists());
}

#[cfg(unix)]
#[test]
fn hardened_state_check_rejects_special_or_unknown_entries() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    set_migration_after_preflight_hook({
        let special = state.join("unexpected-special");
        move || {
            let name =
                std::ffi::CString::new(special.as_os_str().as_bytes()).expect("special path");
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        }
    });

    let error =
        migrate_repository_state(&path, false).expect_err("special state entry must fail closed");
    assert!(error.to_string().contains("unknown entry"));
}

#[cfg(unix)]
#[test]
fn existing_manifest_refuses_legacy_lock_rebind_without_advancing_transaction() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    set_migration_fault(
        MigrationFaultPoint::AfterManifest,
        MigrationFaultAction::Crash,
    );
    migrate_repository_state(&path, true).expect_err("crash after manifest publication");
    let repo = crate::git_repository::open(&path).expect("repo");
    let transaction_root = repo.commondir().join(TRANSACTION_ROOT_NAME);
    assert!(!transaction_root.join(RECEIPT_FILE).exists());
    let lock_path = state.join("claims.lock");
    let original_lock = state.join("claims.lock.preflight-original");
    set_migration_after_preflight_hook({
        let lock_path = lock_path.clone();
        let original_lock = original_lock.clone();
        move || {
            fs::rename(&lock_path, &original_lock).expect("move held legacy lock");
            fs::write(&lock_path, b"").expect("replacement legacy lock");
            fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))
                .expect("replacement lock mode");
        }
    });

    let error = migrate_repository_state(&path, true)
        .expect_err("legacy lock rebind must fence manifest completion");
    let chain = format!("{error:#}");
    assert!(
        chain.contains("rebound") || chain.contains("opened descriptor"),
        "unexpected error: {chain}"
    );
    assert!(!transaction_root.join(RECEIPT_FILE).exists());
    let transaction: MigrationTransaction = serde_json::from_slice(
        &fs::read(transaction_root.join(TRANSACTION_FILE)).expect("transaction"),
    )
    .expect("transaction JSON");
    assert_eq!(transaction.phase, MigrationPhase::ManifestPublished);
}

#[cfg(unix)]
#[test]
fn existing_manifest_refuses_tombstone_change_after_preflight_without_rewriting_evidence() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    migrate_repository_state(&path, true).expect("publish manifest");
    drop(SyncStore::open(&path).expect("adopt claims"));
    let repo = crate::git_repository::open(&path).expect("repo");
    let transaction_root = repo.commondir().join(TRANSACTION_ROOT_NAME);
    let transaction_before =
        fs::read(transaction_root.join(TRANSACTION_FILE)).expect("transaction before");
    let receipt_before = fs::read(transaction_root.join(RECEIPT_FILE)).expect("receipt before");
    let tombstone_path = state.join("claims.json");
    set_migration_after_preflight_hook({
        let tombstone_path = tombstone_path.clone();
        move || {
            let mut bytes = fs::read(&tombstone_path).expect("active tombstone");
            bytes.push(b'\n');
            fs::write(&tombstone_path, bytes).expect("change tombstone bytes");
        }
    });

    let error = migrate_repository_state(&path, false)
        .expect_err("post-preflight tombstone change must fail closed");
    assert!(error.to_string().contains("tombstone changed"));
    assert_eq!(
        fs::read(transaction_root.join(TRANSACTION_FILE)).expect("transaction after"),
        transaction_before
    );
    assert_eq!(
        fs::read(transaction_root.join(RECEIPT_FILE)).expect("receipt after"),
        receipt_before
    );
}

#[cfg(unix)]
#[test]
fn signed_nonempty_claims_forward_recover_at_every_retirement_fault() {
    for fault in [
        LegacyRetirementFaultPoint::Sidecar,
        LegacyRetirementFaultPoint::Intent,
        LegacyRetirementFaultPoint::PendingTombstone,
        LegacyRetirementFaultPoint::ActiveTombstone,
    ] {
        let (_temp, path, state) = repository_with_claims();
        make_legacy_permissions(&state);
        migrate_repository_state(&path, true).expect("signed migration manifest");
        set_legacy_retirement_fault(fault);
        let error = SyncStore::open(&path).expect_err("retirement fault");
        assert!(error
            .to_string()
            .contains("injected legacy retirement fault"));

        let bytes = fs::read(state.join("claims.json")).expect("legacy filename");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("state JSON");
        if matches!(
            fault,
            LegacyRetirementFaultPoint::PendingTombstone
                | LegacyRetirementFaultPoint::ActiveTombstone
        ) {
            assert_eq!(value["version"], 3);
            assert!(serde_json::from_slice::<LegacyClaimsState>(&bytes).is_err());
        } else {
            assert_eq!(value["version"], 2);
        }

        let store = SyncStore::open(&path).expect("forward recover signed claims");
        let claims = store.snapshot().expect("recovered claims");
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].agent_id, "migration-test");
        assert_eq!(claims[0].paths, vec![PathBuf::from("src")]);
    }
}

#[cfg(unix)]
#[test]
fn corrupt_checksum_refuses_without_any_change() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    let claims = state.join("claims.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(&claims).expect("claims")).expect("JSON");
    value["next_token"] = serde_json::json!(999);
    fs::write(&claims, serde_json::to_vec_pretty(&value).expect("encode"))
        .expect("tamper checksum");
    fs::set_permissions(&claims, fs::Permissions::from_mode(0o644)).expect("mode");

    let error = migrate_repository_state(&path, false).expect_err("checksum mismatch");
    assert!(error.to_string().contains("checksum mismatch"));
    assert_eq!(mode(&state), 0o755);
    let repo = crate::git_repository::open(&path).expect("repo");
    assert!(!repo.commondir().join(TRANSACTION_ROOT_NAME).exists());
}

#[cfg(unix)]
#[test]
fn active_legacy_lock_refuses_without_changes() {
    let (_temp, path, state) = repository_with_claims();
    let root = SafeRoot::open_existing(&state).expect("state root");
    let _held = KernelStateLock::acquire_direct(&root, "claims.lock").expect("held lock");
    let error = migrate_repository_state(&path, false).expect_err("active lock refusal");
    assert!(error.to_string().contains("active"));
    assert_eq!(mode(&state), 0o700);
}

#[cfg(unix)]
#[test]
fn normal_fault_rolls_back_while_crash_fault_recovers_forward() {
    let (_temp, path, state) = repository_with_claims();
    make_legacy_permissions(&state);
    set_migration_fault(
        MigrationFaultPoint::AfterPermissions,
        MigrationFaultAction::Error,
    );
    migrate_repository_state(&path, true).expect_err("normal injected failure");
    assert_eq!(mode(&state), 0o755);
    assert_eq!(mode(&state.join("claims.json")), 0o644);
    assert!(!state.join(AUTH_KEY_FILE).exists());

    set_migration_fault(
        MigrationFaultPoint::AfterPermissions,
        MigrationFaultAction::Crash,
    );
    migrate_repository_state(&path, true).expect_err("crash injected failure");
    assert_eq!(mode(&state), 0o700);
    assert_eq!(mode(&state.join("claims.json")), 0o600);
    let recovered = migrate_repository_state(&path, true).expect("forward recovery");
    assert_eq!(recovered.status, StateMigrationStatus::Applied);
}

#[test]
fn foreign_claims_state_is_refused_even_with_a_valid_checksum() {
    let (_source_temp, _source_path, source_state) = repository_with_claims();
    let (_target_temp, target_path, target_state) = empty_repository_state();
    AtomicStateWriter::write_direct(
        &target_state,
        "claims.json",
        &fs::read(source_state.join("claims.json")).expect("source claims"),
    )
    .expect("copy foreign claims");
    let error = migrate_repository_state(&target_path, false)
        .expect_err("foreign claims binding must fail");
    assert!(error.to_string().contains("repository binding"));
}

#[test]
fn foreign_semantic_state_is_refused_even_with_a_valid_checksum() {
    let (_source_temp, source_path, _source_state) = repository_with_claims();
    let source_binding = expected_bindings_for(&source_path).repository_state;
    let mut foreign = LegacySemanticState {
        version: 2,
        checksum: String::new(),
        repository: source_binding,
        next_token: 1,
        intents: Vec::new(),
    };
    foreign.checksum = stable_checksum(
        &serde_json::to_vec(&(
            foreign.version,
            &foreign.repository,
            foreign.next_token,
            &foreign.intents,
        ))
        .expect("semantic checksum payload"),
    );
    let (_target_temp, target_path, target_state) = empty_repository_state();
    AtomicStateWriter::write_direct(
        &target_state,
        "semantic_intents.json",
        &serde_json::to_vec_pretty(&foreign).expect("semantic state"),
    )
    .expect("write foreign semantic state");
    let error = migrate_repository_state(&target_path, false)
        .expect_err("foreign semantic binding must fail");
    assert!(error.to_string().contains("repository binding"));
}

#[test]
fn foreign_managed_registry_is_refused_even_with_a_valid_checksum() {
    let (_source_temp, source_path, _source_state) = repository_with_claims();
    let source_repository = expected_bindings_for(&source_path)
        .managed_repository
        .expect("managed source binding");
    let mut foreign = ManagedWorktreeRegistryWire {
        version: 2,
        checksum: String::new(),
        repository: source_repository,
        records: BTreeMap::new(),
        operations: BTreeMap::new(),
    };
    foreign.checksum = stable_checksum(
        &serde_json::to_vec(&(
            foreign.version,
            &foreign.repository,
            &foreign.records,
            &foreign.operations,
        ))
        .expect("managed checksum payload"),
    );
    let (_target_temp, target_path, target_state) = empty_repository_state();
    AtomicStateWriter::write_direct(
        &target_state,
        "managed_worktrees.json",
        &serde_json::to_vec_pretty(&foreign).expect("managed state"),
    )
    .expect("write foreign managed registry");
    let error = migrate_repository_state(&target_path, false)
        .expect_err("foreign managed binding must fail");
    assert!(error.to_string().contains("repository binding"));
}
