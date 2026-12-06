use super::*;
use crate::{
    artifacts::{repository_auth_writer, repository_authenticator_key_only},
    machine_global::{
        with_test_repository_state_selection, MachineGlobalConfig, RepositoryStateSelection,
    },
    orchestrator::{
        checkpoint_path, migrate_checkpoint_reference, read_run_checkpoint, RunCheckpoint,
        RunCheckpointStage, RunId, SemanticCoordinationMode, WorktreeReusePolicy,
    },
    state_migration::migrate_repository_state,
};
use git2::Repository;
use tempfile::TempDir;

struct Fixture {
    _temp: TempDir,
    repo: PathBuf,
    source: PathBuf,
    selection: RepositoryStateSelection,
    checkpoint: RunCheckpoint,
    export: MigratedCheckpoint,
}

impl Fixture {
    fn new() -> Result<Option<Self>> {
        Self::with_linked_worktree(false)
    }

    fn with_linked_worktree(linked: bool) -> Result<Option<Self>> {
        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return Ok(None);
        };
        let base = fs::canonicalize(temp.path())?;
        let mut repo = base.join("repository");
        let repository = Repository::init(&repo)?;
        let source = repository.commondir().join("maco/state");
        if linked {
            let tree_id = repository.index()?.write_tree()?;
            let tree = repository.find_tree(tree_id)?;
            let signature = git2::Signature::now("Fixture", "fixture@example.invalid")?;
            repository.commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])?;
            let worktree = base.join("linked");
            repository.worktree("linked", &worktree, None)?;
            repo = fs::canonicalize(worktree)?;
        }
        let config_path = base.join("machine-global.json");
        let mut config = MachineGlobalConfig {
            version: 1,
            state_root: base.join("machine-state"),
            repository_state_root: None,
            supervisor_worktree_root: None,
            roots: Vec::new(),
        };
        fs::write(&config_path, serde_json::to_vec(&config)?)?;
        fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))?;
        let registry = base.join("registrations");
        let local_selection =
            RepositoryStateSelection::load(&config_path)?.with_test_registry(registry.clone());
        let checkpoint = RunCheckpoint {
            version: 3,
            run_id: RunId::new("checkpoint-transfer")?,
            stage: RunCheckpointStage::WorktreesSelected,
            repo: repo.clone(),
            repo_head: None,
            plan_file: PathBuf::from("plan.json"),
            plan_snapshot: None,
            keep_claims: false,
            worktree_reuse_policy: WorktreeReusePolicy::Clean,
            semantic_coordination: SemanticCoordinationMode::Off,
            success: false,
            agents: Vec::new(),
            repo_validation: Vec::new(),
            repo_validation_target: None,
            released_claims: Vec::new(),
            release_errors: Vec::new(),
            released_semantic_intents: Vec::new(),
            semantic_release_errors: Vec::new(),
            updated_unix_ms: 1,
        };
        let export = with_test_repository_state_selection(local_selection, || -> Result<_> {
            let auth = repository_auth_writer(&repo)?.into_authenticator()?;
            let mut journal = StateJournal::create(auth, checkpoint.run_id.as_str())?;
            journal.append(
                "snapshot_worktrees_selected",
                None,
                &crate::checkpoint_wire::encode_run_checkpoint(&checkpoint)?,
            )?;
            // Preserve more than the final snapshot, including a normal typed
            // consumer transition, so migration cannot silently collapse history.
            journal.append("claim_acquired", Some("agent"), &true)?;
            let auth = journal.into_authenticator()?;
            StateJournal::checkpoint_migration_export(auth, checkpoint.run_id.as_str())
        })?;
        let control = SafeRoot::open_or_create(base.join("control"))?;
        config.repository_state_root = Some(control.path().to_path_buf());
        fs::write(&config_path, serde_json::to_vec(&config)?)?;
        let selection = RepositoryStateSelection::load(&config_path)?.with_test_registry(registry);
        Ok(Some(Self {
            _temp: temp,
            repo,
            source,
            selection,
            checkpoint,
            export,
        }))
    }

    fn run<T>(&self, body: impl FnOnce() -> T) -> T {
        with_test_repository_state_selection(self.selection.clone(), body)
    }

    fn source_auth(&self) -> Result<RepositoryAuthenticator> {
        let repository = crate::git_repository::open(&self.repo)?;
        let source = if self.source.exists() {
            self.source.clone()
        } else {
            self.source.with_file_name("state-retired-external-v1")
        };
        RepositoryAuthenticator::open_migration_source(repository.commondir(), &source)
    }

    fn source_record(&self) -> PathBuf {
        self.source
            .join(JOURNAL_ROOT_NAME)
            .join(self.checkpoint.run_id.as_str())
            .join(record_file_name(1))
    }
}

#[test]
fn external_checkpoint_migration_preserves_the_authenticated_linked_worktree() -> Result<()> {
    let Some(fixture) = Fixture::with_linked_worktree(true)? else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let source_reference: serde_json::Value =
            serde_json::from_slice(fixture.export.source_reference())?;
        let expected_worktree = Repository::open(&fixture.repo)?
            .workdir()
            .ok_or_else(|| anyhow::anyhow!("linked worktree workdir"))?
            .to_path_buf();
        assert_eq!(expected_worktree, fixture.repo);
        let expected_hint = serde_json::to_value(crate::checkpoint_wire::LosslessPath::from_path(
            &expected_worktree,
        )?)?;
        assert_eq!(source_reference["repository_hint"], expected_hint);
        assert_eq!(
            migrate_repository_state(&fixture.repo, false)?.status,
            crate::state_migration::StateMigrationStatus::Ready
        );
        migrate_repository_state(&fixture.repo, true)?;
        let target = repository_authenticator_key_only(&fixture.repo)?;
        let reference = fs::read(
            target
                .state_root()
                .path()
                .join("migrated-checkpoint-references-v1")
                .join(format!("{}.json", fixture.checkpoint.run_id.as_str())),
        )?;
        let value: serde_json::Value = serde_json::from_slice(&reference)?;
        assert_eq!(value["repository_hint"], expected_hint);
        let outputs = SafeRoot::open_or_create(
            fixture
                .repo
                .parent()
                .context("fixture parent")?
                .join("checkpoints"),
        )?;
        let path = checkpoint_path(outputs.path(), &fixture.checkpoint.run_id);
        fs::write(&path, &reference)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert_eq!(read_run_checkpoint(&path)?, fixture.checkpoint);
        assert_eq!(
            migrate_repository_state(&fixture.repo, true)?.status,
            crate::state_migration::StateMigrationStatus::AlreadyApplied
        );
        Ok(())
    })
}

#[test]
fn checkpoint_migration_rejects_foreign_or_changed_originating_worktrees() -> Result<()> {
    for foreign in [false, true] {
        let Some(fixture) = Fixture::with_linked_worktree(true)? else {
            return Ok(());
        };
        let other = fixture
            .repo
            .parent()
            .context("fixture parent")?
            .join("other");
        if foreign {
            Repository::init(&other)?;
        } else {
            let repository = crate::git_repository::open(&fixture.repo)?;
            repository.worktree("other", &other, None)?;
        }
        let mut checkpoint = fixture.checkpoint.clone();
        checkpoint.repo = fs::canonicalize(other)?;
        let mut journal =
            StateJournal::open(fixture.source_auth()?, fixture.export.source_identity())?;
        journal.append(
            "snapshot_worktrees_selected",
            None,
            &crate::checkpoint_wire::encode_run_checkpoint(&checkpoint)?,
        )?;
        let auth = journal.into_authenticator()?;
        assert!(StateJournal::checkpoint_migration_export(
            auth,
            fixture.checkpoint.run_id.as_str(),
        )
        .is_err());
    }
    Ok(())
}

#[test]
fn external_checkpoint_migration_resigns_references_and_recovers_interrupted_publication(
) -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        set_journal_head_write_fault();
        let error = migrate_repository_state(&fixture.repo, true)
            .expect_err("interrupt the first imported checkpoint publication");
        assert!(format!("{error:#}").contains("injected checkpoint journal head write failure"));
        migrate_repository_state(&fixture.repo, true)?;
        migrate_repository_state(&fixture.repo, true)?;
        let target = repository_authenticator_key_only(&fixture.repo)?;
        assert_ne!(
            target.binding().key_identity,
            fixture.export.source.repository.key_identity
        );
        assert_ne!(
            target.binding().repository_id,
            fixture.export.source.repository.repository_id
        );
        let target_journal =
            StateJournal::open_instance_read_only(target, fixture.checkpoint.run_id.as_str())?;
        assert_eq!(target_journal.records().len(), fixture.export.records.len());
        assert_ne!(target_journal.identity(), fixture.export.source_identity());
        drop(target_journal);

        let source_auth = fixture.source_auth()?;
        let replacement = migrate_checkpoint_reference(
            &source_auth,
            || repository_authenticator_key_only(&fixture.repo),
            fixture.export.source_reference(),
            &fixture.export,
        )?;
        let outputs = fixture
            .repo
            .parent()
            .context("fixture parent")?
            .join("checkpoints");
        let outputs = SafeRoot::open_or_create(outputs)?;
        let reference = checkpoint_path(outputs.path(), &fixture.checkpoint.run_id);
        fs::write(&reference, fixture.export.source_reference())?;
        fs::set_permissions(&reference, fs::Permissions::from_mode(0o600))?;
        assert!(
            read_run_checkpoint(&reference).is_err(),
            "old epoch reference must fail"
        );
        fs::write(&reference, &replacement)?;
        assert_eq!(read_run_checkpoint(&reference)?, fixture.checkpoint);
        let mut tampered: serde_json::Value = serde_json::from_slice(&replacement)?;
        tampered["journal"]["run_id"] = serde_json::json!("substituted");
        fs::write(&reference, serde_json::to_vec(&tampered)?)?;
        assert!(read_run_checkpoint(&reference).is_err());
        let mut unsigned_source: serde_json::Value =
            serde_json::from_slice(fixture.export.source_reference())?;
        unsigned_source["journal"]["journal_id"] = serde_json::json!("a".repeat(32));
        assert!(migrate_checkpoint_reference(
            &source_auth,
            || repository_authenticator_key_only(&fixture.repo),
            &serde_json::to_vec(&unsigned_source)?,
            &fixture.export,
        )
        .is_err());
        Ok(())
    })
}

#[test]
fn external_checkpoint_migration_rejects_tampered_source_and_cross_epoch_record_replay(
) -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let source_path = fixture.source_record();
        let original = fs::read(&source_path)?;
        let mut tampered: serde_json::Value = serde_json::from_slice(&original)?;
        tampered["payload"]["success"] = serde_json::json!(true);
        fs::write(&source_path, serde_json::to_vec(&tampered)?)?;
        assert!(StateJournal::checkpoint_migration_export(
            fixture.source_auth()?,
            fixture.checkpoint.run_id.as_str(),
        )
        .is_err());
        assert!(migrate_repository_state(&fixture.repo, false).is_err());
        assert!(migrate_repository_state(&fixture.repo, true).is_err());
        fs::write(&source_path, &original)?;
        migrate_repository_state(&fixture.repo, true)?;
        let target_auth = repository_authenticator_key_only(&fixture.repo)?;
        let target_path = target_auth
            .state_root()
            .path()
            .join(JOURNAL_ROOT_NAME)
            .join(fixture.checkpoint.run_id.as_str())
            .join(record_file_name(1));
        let target_original = fs::read(&target_path)?;
        fs::write(&target_path, &original)?;
        assert!(
            StateJournal::checkpoint_migration_export(
                repository_authenticator_key_only(&fixture.repo)?,
                fixture.checkpoint.run_id.as_str(),
            )
            .is_err(),
            "old epoch record cannot be replayed into target"
        );
        fs::write(&target_path, &target_original)?;
        let mut substituted = fixture.export.clone();
        substituted.records[0].payload["success"] = serde_json::json!(true);
        assert!(
            StateJournal::checkpoint_migration_import(
                repository_authenticator_key_only(&fixture.repo)?,
                fixture.checkpoint.run_id.as_str(),
                &substituted,
            )
            .is_err(),
            "resume cannot accept a changed source prefix"
        );
        let mut target_tampered: serde_json::Value = serde_json::from_slice(&target_original)?;
        target_tampered["payload"]["success"] = serde_json::json!(true);
        fs::write(&target_path, serde_json::to_vec(&target_tampered)?)?;
        assert!(
            StateJournal::checkpoint_migration_import(
                repository_authenticator_key_only(&fixture.repo)?,
                fixture.checkpoint.run_id.as_str(),
                &fixture.export,
            )
            .is_err(),
            "resume authenticates existing target records"
        );
        Ok(())
    })
}
