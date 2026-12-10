use super::*;
use crate::{
    agent_lifecycle::{AgentLaunchMetadata, AgentListFilter, AgentRegistry},
    artifacts::{repository_auth_writer, repository_authenticator_key_only},
    budget_ledger::WorkspaceBudgetLedger,
    decision_store::DecisionStore,
    field_guide::{FieldGuideLimits, FieldGuideStore},
    machine_global::{with_test_repository_state_selection, MachineGlobalConfig},
    megafile::MegafileStore,
    semantic_coord::{SemanticIntentRequest, SemanticIntentStore},
    sync_store::SyncStore,
    worktree::{load_lane_rebuild_cost, record_lane_rebuild_cost},
};
use clap::Parser;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

struct Fixture {
    temp: TempDir,
    repo: Repository,
    config: PathBuf,
    selection: RepositoryStateSelection,
}

impl Fixture {
    fn new(external: bool) -> Option<Self> {
        let temp = eligible_control_tempdir()?;
        let base = fs::canonicalize(temp.path()).expect("physical fixture root");
        let repo = Repository::init(base.join("repo")).expect("repository");
        fs::write(base.join("repo/source.rs"), "pub fn sample() {}\n").expect("source fixture");
        let control = base.join("control");
        SafeRoot::open_or_create(&control).expect("control root");
        let config = base.join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: base.join("machine-state"),
                repository_state_root: external.then_some(control),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })
            .expect("configuration JSON"),
        )
        .expect("configuration");
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))
            .expect("private configuration");
        let selection = RepositoryStateSelection::load(&config)
            .expect("selection")
            .with_test_registry(base.join("registrations"));
        Some(Self {
            temp,
            repo,
            config,
            selection,
        })
    }

    fn run<T>(&self, body: impl FnOnce() -> T) -> T {
        with_test_repository_state_selection(self.selection.clone(), body)
    }

    fn path(&self) -> &Path {
        self.repo.workdir().expect("worktree")
    }

    fn select_external(&mut self) -> Result<()> {
        let registry = self.selection.registry_path()?;
        let mut config: MachineGlobalConfig = serde_json::from_slice(&fs::read(&self.config)?)?;
        config.repository_state_root = Some(fs::canonicalize(self.temp.path())?.join("control"));
        fs::write(&self.config, serde_json::to_vec(&config)?)?;
        self.selection = RepositoryStateSelection::load(&self.config)?.with_test_registry(registry);
        Ok(())
    }

    fn linked(&self) -> Result<Repository> {
        let tree = self.repo.find_tree(self.repo.index()?.write_tree()?)?;
        let signature = git2::Signature::now("Fixture", "fixture@example.invalid")?;
        self.repo
            .commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])?;
        let path = self.temp.path().join("linked");
        self.repo.worktree("linked", &path, None)?;
        Ok(crate::git_repository::open(path)?)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    path: PathBuf,
    inode: u64,
    mode: u32,
    modified: (i64, i64),
    digest: String,
}

fn inventory(root: &Path) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)?;
        assert!(!metadata.file_type().is_symlink());
        let digest = if metadata.is_dir() {
            for child in fs::read_dir(&path)? {
                pending.push(child?.path());
            }
            String::new()
        } else {
            sha256_hex(&fs::read(&path)?)
        };
        entries.push(Entry {
            path,
            inode: metadata.ino(),
            mode: metadata.mode(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            digest,
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

#[test]
fn external_control_stores_round_trip_without_repository_local_state() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let path = fixture.path();
        let claims = SyncStore::open(path)?;
        let claim = claims.claim_paths("owner", ["source.rs"])?;
        assert_eq!(
            claims.owner_of("source.rs")?.owner.as_deref(),
            Some("owner")
        );
        let semantic = SemanticIntentStore::open(path)?;
        let mut request = SemanticIntentRequest::new("owner");
        request.paths.push("source.rs".into());
        semantic.claim(request)?;
        let decisions = DecisionStore::open(path)?;
        decisions.claim_open("storage", "Where is control state stored?", "assignment")?;
        FieldGuideStore::open(path, FieldGuideLimits::default())?;
        MegafileStore::open(path)?;
        let mut budget = WorkspaceBudgetLedger::open_or_create(path)?;
        budget.record_consumption("run", 17, Some(0.01), 100)?;
        drop(budget);
        let registry = AgentRegistry::open(path)?;
        let metadata = AgentLaunchMetadata::new(path, "worker", "run", "assignment")?;
        registry.register(
            &metadata,
            std::process::id(),
            vec!["runtime".into(), "--version".into()],
        )?;
        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
            .context("completed namespace")?;
        let shared = context.shared_state_path();
        assert!(registry.registry_path().starts_with(&shared));
        for name in [
            "authenticated-claims-state-v1",
            "authenticated-semantic-state-v1",
            crate::decision_store::DECISION_STORE_STATE_NAMESPACE,
            crate::field_guide::FIELD_GUIDE_STATE_NAMESPACE,
            crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME,
        ] {
            assert!(shared.join(name).is_dir(), "missing control store {name}");
        }
        assert!(!fixture.repo.commondir().join("maco").exists());
        assert!(!path.join(".mars").exists());
        let before = inventory(fixture.temp.path())?;
        assert!(DecisionStore::open_existing(path)?.is_some());
        assert!(FieldGuideStore::open_existing(path, FieldGuideLimits::default())?.is_some());
        assert!(MegafileStore::open_existing(path)?.is_some());
        assert_eq!(inventory(fixture.temp.path())?, before);
        claims.release(claim.token)?;
        assert!(claims.snapshot()?.is_empty());
        Ok(())
    })
}

#[test]
fn shared_stores_cross_linked_worktrees_but_isolate_other_repositories() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    let linked = fixture.linked()?;
    let other = Repository::init(fixture.temp.path().join("different/repo"))?;
    fixture.run(|| -> Result<()> {
        let primary = fixture.path();
        let linked_path = linked.workdir().context("linked worktree")?;
        let other_path = other.workdir().context("other worktree")?;
        let claims = SyncStore::open(primary)?;
        claims.claim_paths("owner", ["shared.rs"])?;
        assert_eq!(SyncStore::open(linked_path)?.snapshot()?.len(), 1);
        assert!(SyncStore::open(other_path)?.snapshot()?.is_empty());
        let registry = AgentRegistry::open(primary)?;
        registry.register(
            &AgentLaunchMetadata::new(primary, "worker", "run", "assignment")?,
            std::process::id(),
            vec!["runtime".into(), "--version".into()],
        )?;
        let linked_registry = AgentRegistry::open(linked_path)?;
        assert_eq!(registry.registry_path(), linked_registry.registry_path());
        assert_eq!(linked_registry.list(&AgentListFilter::default())?.len(), 1);
        assert!(AgentRegistry::open(other_path)?
            .list(&AgentListFilter::default())?
            .is_empty());
        DecisionStore::open(primary)?.claim_open("storage", "Shared?", "assignment")?;
        assert!(DecisionStore::open_existing(linked_path)?.is_some());
        assert!(DecisionStore::open_existing(other_path)?.is_none());
        let mut budget = WorkspaceBudgetLedger::open_or_create(primary)?;
        budget.record_consumption("run", 17, Some(0.01), 100)?;
        drop(budget);
        assert_eq!(
            WorkspaceBudgetLedger::open_or_create(linked_path)?
                .usage_in_window(60, 100)?
                .tokens,
            17
        );
        assert_eq!(
            WorkspaceBudgetLedger::open_or_create(other_path)?
                .usage_in_window(60, 100)?
                .tokens,
            0
        );
        record_lane_rebuild_cost(primary, 10)?;
        assert_eq!(load_lane_rebuild_cost(linked_path), None);
        record_lane_rebuild_cost(linked_path, 20)?;
        assert_eq!(load_lane_rebuild_cost(primary), Some(10));
        assert_eq!(load_lane_rebuild_cost(linked_path), Some(20));
        assert!(!primary.join(".mars").exists());
        assert!(!linked_path.join(".mars").exists());
        Ok(())
    })
}

#[test]
fn absent_queries_and_deleted_completed_namespaces_never_bootstrap() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let path = fixture.path();
        let before = inventory(fixture.temp.path())?;
        assert!(DecisionStore::open_existing(path)?.is_none());
        assert!(FieldGuideStore::open_existing(path, FieldGuideLimits::default())?.is_none());
        assert!(MegafileStore::open_existing(path)?.is_none());
        assert_eq!(inventory(fixture.temp.path())?, before);
        let claims = SyncStore::open(path)?;
        let registry = AgentRegistry::open(path)?;
        let authenticator = repository_authenticator_key_only(path)?;
        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
            .context("completed namespace")?;
        let shared = context.shared_state_path();
        fs::rename(&shared, shared.with_extension("retained"))?;
        let before = inventory(fixture.temp.path())?;
        assert!(claims.snapshot().is_err());
        assert!(registry.list(&AgentListFilter::default()).is_err());
        assert!(authenticator.verify_epoch().is_err());
        assert!(SyncStore::open(path).is_err());
        assert!(DecisionStore::open_existing(path).is_err());
        assert!(WorkspaceBudgetLedger::open_or_create(path).is_err());
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert!(!shared.exists());
        assert!(!fixture.repo.commondir().join("maco").exists());
        Ok(())
    })
}

#[test]
fn external_key_loss_and_unmigrated_payload_operations_fail_closed() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let path = fixture.path();
        WorkspaceBudgetLedger::open_or_create(path)?;
        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
            .context("external control state")?;
        let shared = context.shared_state_path();
        assert!(shared
            .join(crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME)
            .is_dir());
        let registry_lock = shared.join("managed_worktrees.lock");
        assert!(!registry_lock.try_exists()?);
        let manager = crate::worktree::WorktreeManager::new(path);
        assert!(manager.list()?.is_empty());
        assert!(registry_lock.is_file());

        let before = inventory(fixture.temp.path())?;
        let error = crate::worktree::install_primary_worktree_guard(path)
            .expect_err("external worktree guard installation must remain gated");
        assert!(error
            .to_string()
            .contains("external repository-state runtime execution is unsupported"));
        assert_eq!(inventory(fixture.temp.path())?, before);
        // A missing draft still fails; external live claims are admitted and
        // their separate projection contract is exercised below.
        let draft = fixture.temp.path().join("draft.md");
        assert!(crate::live_claim::apply(path, &draft, "owner").is_err());
        assert_eq!(
            crate::state_migration::migrate_repository_state(path, true)?.status,
            crate::state_migration::StateMigrationStatus::NoLegacyState
        );
        let authenticator = repository_authenticator_key_only(path)?;
        let key = authenticator
            .state_root()
            .direct_child(crate::artifacts::state_auth::authentication_key_file_name())?;
        let epoch = authenticator
            .state_root()
            .direct_child("repository_auth_epoch_v1")?;
        fs::remove_file(&key)?;
        fs::remove_file(&epoch)?;
        assert!(repository_auth_writer(path).is_err());
        assert!(manager.list().is_err());
        assert!(!key.try_exists()?);
        assert!(!epoch.try_exists()?);
        assert!(!path.join(".mars").exists());
        assert!(!fixture.repo.commondir().join("maco").exists());
        Ok(())
    })
}

#[test]
fn external_live_claim_projection_round_trip_and_tampering_refusal() -> Result<()> {
    for tamper in ["modified", "extra", "missing", "identity"] {
        let Some(fixture) = Fixture::new(true) else {
            return Ok(());
        };
        fixture.run(|| -> Result<()> {
            let now = crate::live_claim::LiveClock::now();
            let before = inventory(fixture.temp.path())?;
            assert_eq!(crate::live_claim::status(fixture.path(), &now)?.claim_count, 0);
            assert!(crate::live_claim::validate(fixture.path(), &now)?.valid);
            assert_eq!(inventory(fixture.temp.path())?, before);
            let draft = fixture.temp.path().join("draft.md");
            fs::write(&draft, format!("# Claim: external-claim\n\n- Claim ID: external-claim\n- Owner: owner\n- Status: active\n- Created: {}\n- Updated: {}\n- Heartbeat: {}\n- Stale after minutes: 60\n- Owned files, regions, devices, or services:\n  - source.rs: bounded surface\n", now.raw(), now.raw(), now.raw()))?;
            crate::live_claim::apply(fixture.path(), &draft, "owner")?;
            crate::live_claim::heartbeat(fixture.path(), "external-claim", "owner")?;
            crate::live_claim::release(fixture.path(), "external-claim", "owner", "done", "finished")?;
            let context = RepositoryStateContext::open_existing(&fixture.repo, None)?.context("external context")?;
            let control = context.worktree_state_path().context("worktree state")?.join("live-claims-v1");
            let projection = fixture.path().join(".agents/live/claims");
            let projected = projection.join("external-claim.md");
            assert!(control.join(".maco-live-claims.lock").is_file());
            assert!(control.join(".mars-live-projection-v1.json").is_file());
            assert!(!projection.join(".maco-live-claims.lock").exists());
            assert_eq!(fs::read(&projected)?, fs::read(control.join("external-claim.md"))?);
            let before = inventory(fixture.temp.path())?;
            assert_eq!(crate::live_claim::status(fixture.path(), &now)?.claims[0].status.as_deref(), Some("done"));
            assert!(crate::live_claim::validate(fixture.path(), &now)?.valid);
            assert_eq!(inventory(fixture.temp.path())?, before);
            match tamper {
                "modified" => fs::write(&projected, "untrusted")?,
                "extra" => fs::write(projection.join("unexpected.md"), "untrusted")?,
                "missing" => fs::remove_file(&projected)?,
                "identity" => {
                    let bytes = fs::read(&projected)?;
                    AtomicStateWriter::write_direct(&SafeRoot::open_existing(&projection)?, "external-claim.md", &bytes)?;
                }
                _ => unreachable!(),
            }
            let before = inventory(fixture.temp.path())?;
            assert!(crate::live_claim::status(fixture.path(), &now).is_err());
            assert!(crate::live_claim::validate(fixture.path(), &now).is_err());
            assert_eq!(inventory(fixture.temp.path())?, before);
            assert!(crate::live_claim::heartbeat(fixture.path(), "external-claim", "owner").is_err());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn external_artifacts_keep_control_off_payload_and_bind_file_identities() -> Result<()> {
    use crate::artifacts::{
        ArtifactFileDisposition, ArtifactRunReader, ArtifactRunWriter, RunArtifactFamily,
    };
    use crate::orchestrator::RunId;
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("external-artifact")?;
        let before = inventory(fixture.temp.path())?;
        assert!(ArtifactRunReader::open(fixture.path(), family, &run_id).is_err());
        crate::artifacts::resolve_run_id(fixture.path(), family, Some(run_id.as_str()))?;
        assert_eq!(inventory(fixture.temp.path())?, before);
        let mut writer =
            ArtifactRunWriter::reserve(fixture.path(), family, run_id.clone(), "consult")?;
        let report = family.final_report_relative_path();
        let record =
            writer.write_bytes(&report, b"{}", ArtifactFileDisposition::PrivateEvidence)?;
        assert!(record.identity.is_some());
        let payload = writer.run_dir().to_path_buf();
        let binding = writer.resume_binding()?;
        drop(writer);
        let writer = ArtifactRunWriter::reopen_unfinalized(fixture.path(), &binding)?;
        let marker = writer.finalize(&report, false)?;
        assert!(marker.control_placement.is_some());
        let reader = ArtifactRunReader::open(fixture.path(), family, &run_id)?;
        assert_eq!(reader.read(&report)?, b"{}");
        assert!(!payload.join(".artifact.lock").exists());
        assert!(!payload.join(".mars-artifact-final.json").exists());
        assert!(!payload
            .parent()
            .context("payload root")?
            .join(".runs.lock")
            .exists());
        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
            .context("external context")?;
        let control = context
            .worktree_state_path()
            .context("worktree state")?
            .join("artifacts-control-v1/consult/runs/external-artifact");
        assert!(control.join(".artifact.lock").is_file());
        assert!(control.join(".mars-artifact-final.json").is_file());
        let before = inventory(fixture.temp.path())?;
        ArtifactRunReader::open(fixture.path(), family, &run_id)?;
        assert_eq!(inventory(fixture.temp.path())?, before);
        AtomicStateWriter::write_direct(
            &SafeRoot::open_existing(payload.join("trusted"))?,
            "consultant-report.json",
            b"{}",
        )?;
        assert!(reader.read(&report).is_err());
        assert!(ArtifactRunReader::open(fixture.path(), family, &run_id).is_err());
        Ok(())
    })
}

#[test]
fn external_artifact_control_authority_never_falls_back_to_a_planted_marker() -> Result<()> {
    use crate::artifacts::{
        ArtifactFileDisposition, ArtifactRunReader, ArtifactRunWriter, RunArtifactFamily,
    };
    use crate::orchestrator::RunId;
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("authority-selection")?;
        let mut writer =
            ArtifactRunWriter::reserve(fixture.path(), family, run_id.clone(), "consult")?;
        let payload = writer.run_dir().to_path_buf();
        writer.write_bytes(
            family.final_report_relative_path(),
            b"{}",
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        let marker = writer.finalize(family.final_report_relative_path(), false)?;
        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
            .context("external context")?;
        let control = context
            .worktree_state_path()
            .context("worktree state")?
            .join("artifacts-control-v1/consult/runs/authority-selection");
        AtomicStateWriter::write_direct(
            &SafeRoot::open_existing(&payload)?,
            ".mars-artifact-final.json",
            &serde_json::to_vec(&marker)?,
        )?;
        assert!(ArtifactRunReader::open(fixture.path(), family, &run_id).is_err());
        fs::rename(
            control.join(".mars-artifact-final.json"),
            control.join("retained-marker"),
        )?;
        let error = ArtifactRunReader::open(fixture.path(), family, &run_id)
            .err()
            .context("unfinalized control run must fail")?;
        assert!(error.to_string().contains("unfinalized"));
        fs::rename(&control, fixture.temp.path().join("retained-control"))?;
        assert!(ArtifactRunReader::open(fixture.path(), family, &run_id).is_err());
        Ok(())
    })
}

#[test]
fn external_artifact_retention_recovers_after_payload_deletion_before_control_deletion(
) -> Result<()> {
    use crate::artifacts::{ArtifactFileDisposition, ArtifactRunWriter, RunArtifactFamily};
    use crate::orchestrator::RunId;
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let family = RunArtifactFamily::Consult;
        let run_id = RunId::new("retention-recovery")?;
        let mut writer = ArtifactRunWriter::reserve(fixture.path(), family, run_id.clone(), "consult")?;
        let payload = writer.run_dir().to_path_buf();
        writer.write_bytes(family.final_report_relative_path(), b"{}", ArtifactFileDisposition::PrivateEvidence)?;
        writer.finalize(family.final_report_relative_path(), false)?;
        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?.context("external context")?;
        let control_runs = SafeRoot::open_existing(context.worktree_state_path().context("worktree state")?.join("artifacts-control-v1/consult/runs"))?;
        let control_run = SafeRoot::open_existing(control_runs.path().join(run_id.as_str()))?;
        let root = SafeRoot::open_existing(payload.parent().context("payload parent")?)?;
        let identity = crate::safe_state::identity_for_path(&payload)?;
        let binding = serde_json::to_vec(&("artifact-retention-quarantine-v1", run_id.as_str(), &identity))?;
        let quarantine = format!(".mars-retention-{}", sha256_hex(&binding));
        let pending = serde_json::json!({ "run_id": run_id.as_str(), "payload_root": root.identity(), "payload": identity,
            "control_runs": control_runs.identity(), "control_run": control_run.identity(), "quarantine": quarantine });
        AtomicStateWriter::write_direct(&SafeRoot::open_existing(control_runs.path().parent().context("control family")?)?, ".artifact-retention-pending-v1.json", &serde_json::to_vec(&pending)?)?;
        crate::safe_state::remove_direct_child_tree(&root, run_id.as_str(), Some(&identity), crate::safe_state::TreeLinkPolicy::RejectLinksAndSpecialFiles)?;
        crate::artifacts::prune_runs(fixture.path(), family, 0, false)?;
        assert!(!control_run.path().exists());
        assert!(!payload.exists());
        let next_id = RunId::new("retention-complete")?;
        let mut writer = ArtifactRunWriter::reserve(fixture.path(), family, next_id.clone(), "consult")?;
        writer.write_bytes(family.final_report_relative_path(), b"{}", ArtifactFileDisposition::PrivateEvidence)?;
        writer.finalize(family.final_report_relative_path(), false)?;
        let _errno = crate::safe_state::inject_rename_noreplace_errno(libc::EINVAL);
        assert_eq!(crate::artifacts::prune_runs(fixture.path(), family, 0, false)?.deleted_count, 1);
        assert!(!root.path().join(next_id.as_str()).exists());
        assert!(!control_runs.path().join(next_id.as_str()).exists());
        Ok(())
    })
}

#[test]
fn unconfigured_stores_preserve_legacy_locations_and_round_trips() -> Result<()> {
    let Some(fixture) = Fixture::new(false) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let path = fixture.path();
        let claims = SyncStore::open(path)?;
        claims.claim_paths("owner", ["source.rs"])?;
        assert_eq!(SyncStore::open(path)?.snapshot()?.len(), 1);
        SemanticIntentStore::open(path)?;
        DecisionStore::open(path)?;
        FieldGuideStore::open(path, FieldGuideLimits::default())?;
        MegafileStore::open(path)?;
        WorkspaceBudgetLedger::open_or_create(path)?;
        let registry = AgentRegistry::open(path)?;
        registry.list(&AgentListFilter::default())?;
        assert_eq!(
            registry.registry_path(),
            path.join(".mars/agents/registry.json")
        );
        record_lane_rebuild_cost(path, 30)?;
        assert_eq!(load_lane_rebuild_cost(path), Some(30));
        assert!(path.join(".mars/lane-rebuild-cost.json").is_file());
        assert!(fixture.repo.commondir().join("maco/state").is_dir());
        assert!(!fixture.selection.registry_path()?.exists());
        Ok(())
    })
}

#[test]
fn authenticated_legacy_stores_migrate_to_a_new_external_epoch_idempotently() -> Result<()> {
    let Some(mut fixture) = Fixture::new(false) else {
        return Ok(());
    };
    let (source_binding, source_key, expected_claims, expected_intents) =
        fixture.run(|| -> Result<_> {
            let path = fixture.path();
            let claims = SyncStore::open(path)?;
            let released = claims.claim_paths("former", ["source.rs"])?;
            claims.release(released.token)?;
            claims.claim_paths("owner", ["source.rs"])?;
            let semantic = SemanticIntentStore::open(path)?;
            let mut request = SemanticIntentRequest::new("owner");
            request.paths.push("source.rs".into());
            semantic.claim(request)?;
            DecisionStore::open(path)?.claim_open("storage", "External?", "assignment")?;
            FieldGuideStore::open(path, FieldGuideLimits::default())?;
            MegafileStore::open(path)?;
            let mut budget = WorkspaceBudgetLedger::open_or_create(path)?;
            budget.record_consumption("run", 17, Some(0.01), 100)?;
            drop(budget);
            let auth = repository_authenticator_key_only(path)?;
            let key = auth
                .state_root()
                .direct_child(crate::artifacts::state_auth::authentication_key_file_name())?;
            Ok((
                auth.binding().clone(),
                fs::read(key)?,
                claims.snapshot()?,
                semantic.snapshot()?,
            ))
        })?;
    fixture.select_external()?;
    fixture.run(|| -> Result<()> {
        let legacy = fixture.repo.commondir().join("maco/state");
        let retired = fixture
            .repo
            .commondir()
            .join("maco/state-retired-external-v1");
        let before = inventory(fixture.temp.path())?;
        assert_eq!(
            crate::state_migration::migrate_repository_state(fixture.path(), false)?.status,
            crate::state_migration::StateMigrationStatus::Ready
        );
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert_eq!(
            crate::state_migration::migrate_repository_state(fixture.path(), true)?.status,
            crate::state_migration::StateMigrationStatus::Applied
        );
        assert!(!legacy.exists());
        assert!(retired.is_dir());
        let key_name = crate::artifacts::state_auth::authentication_key_file_name();
        assert_eq!(fs::read(retired.join(key_name))?, source_key);
        let retired_key = fs::metadata(retired.join(key_name))?;
        assert_eq!(
            FileIdentity {
                device: retired_key.dev(),
                file: retired_key.ino()
            },
            source_binding.key_identity
        );
        let target = repository_authenticator_key_only(fixture.path())?;
        assert_ne!(target.binding().key_identity, source_binding.key_identity);
        assert_ne!(target.binding().repository_id, source_binding.repository_id);
        assert_eq!(
            target.binding().common_dir_identity,
            source_binding.common_dir_identity
        );
        target.verify_epoch()?;
        let before = inventory(fixture.temp.path())?;
        assert_eq!(
            crate::state_migration::migrate_repository_state(fixture.path(), true)?.status,
            crate::state_migration::StateMigrationStatus::AlreadyApplied
        );
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert_eq!(SyncStore::query_snapshot(fixture.path())?, expected_claims);
        assert_eq!(
            SemanticIntentStore::query_status(fixture.path())?,
            expected_intents
        );
        assert!(DecisionStore::open_existing(fixture.path())?.is_some());
        assert!(
            FieldGuideStore::open_existing(fixture.path(), FieldGuideLimits::default())?.is_some()
        );
        assert!(MegafileStore::open_existing(fixture.path())?.is_some());
        assert_eq!(
            WorkspaceBudgetLedger::open_or_create(fixture.path())?
                .usage_in_window(60, 100)?
                .tokens,
            17
        );
        let next = SyncStore::open(fixture.path())?.claim_paths("next", ["next.rs"])?;
        assert!(next.token > expected_claims[0].token);
        assert_eq!(fs::read(retired.join(key_name))?, source_key);
        assert!(!fixture.path().join(".mars").exists());
        Ok(())
    })
}

#[test]
fn changed_legacy_key_identity_cannot_initialize_an_external_target() -> Result<()> {
    let Some(mut fixture) = Fixture::new(false) else {
        return Ok(());
    };
    let key = fixture.run(|| -> Result<_> {
        SyncStore::open(fixture.path())?.claim_paths("owner", ["source.rs"])?;
        repository_authenticator_key_only(fixture.path())?
            .state_root()
            .direct_child(crate::artifacts::state_auth::authentication_key_file_name())
    })?;
    let replacement = fixture.temp.path().join("replacement.key");
    fs::write(&replacement, fs::read(&key)?)?;
    fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600))?;
    assert_ne!(fs::metadata(&key)?.ino(), fs::metadata(&replacement)?.ino());
    fs::rename(replacement, key)?;
    fixture.select_external()?;
    fixture.run(|| -> Result<()> {
        let before = inventory(fixture.temp.path())?;
        assert!(crate::state_migration::migrate_repository_state(fixture.path(), true).is_err());
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert!(
            fs::read_dir(fixture.selection.root().context("external root")?)?
                .next()
                .is_none()
        );
        assert!(!fixture.selection.registry_path()?.exists());
        Ok(())
    })
}

#[test]
fn tampered_authenticated_legacy_record_is_rejected_before_external_writes() -> Result<()> {
    let Some(mut fixture) = Fixture::new(false) else {
        return Ok(());
    };
    fixture.run(|| SyncStore::open(fixture.path())?.claim_paths("owner", ["source.rs"]))?;
    let claims_root = fixture
        .repo
        .commondir()
        .join("maco/state/authenticated-claims-state-v1");
    let record = inventory(&claims_root)?
        .into_iter()
        .find(|entry| {
            entry
                .path
                .file_name()
                .is_some_and(|name| name == "00000000000000000001.json")
        })
        .context("first authenticated claims record")?
        .path;
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&record)?)?;
    value["payload"]["value"]["next_token"] = serde_json::json!(99);
    fs::write(record, serde_json::to_vec(&value)?)?;
    fixture.select_external()?;
    fixture.run(|| -> Result<()> {
        let before = inventory(fixture.temp.path())?;
        assert!(crate::state_migration::migrate_repository_state(fixture.path(), true).is_err());
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert!(
            fs::read_dir(fixture.selection.root().context("external root")?)?
                .next()
                .is_none()
        );
        assert!(!fixture.selection.registry_path()?.exists());
        Ok(())
    })
}

#[test]
fn completed_external_migration_rejects_same_identity_legacy_replay() -> Result<()> {
    let Some(mut fixture) = Fixture::new(false) else {
        return Ok(());
    };
    fixture.run(|| SyncStore::open(fixture.path())?.claim_paths("owner", ["source.rs"]))?;
    fixture.select_external()?;
    fixture.run(|| -> Result<()> {
        crate::state_migration::migrate_repository_state(fixture.path(), true)?;
        let legacy = fixture.repo.commondir().join("maco/state");
        let retired = fixture
            .repo
            .commondir()
            .join("maco/state-retired-external-v1");
        fs::rename(retired, &legacy)?;
        let before = inventory(fixture.temp.path())?;
        assert!(RepositoryStateContext::open_existing(&fixture.repo, None).is_err());
        assert!(SyncStore::query_status(fixture.path()).is_err());
        assert!(crate::state_migration::migrate_repository_state(fixture.path(), true).is_err());
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert!(legacy.is_dir());
        Ok(())
    })
}

#[test]
fn missing_source_retirement_marker_cannot_authorize_external_migration() -> Result<()> {
    let Some(mut fixture) = Fixture::new(false) else {
        return Ok(());
    };
    fixture.run(|| SyncStore::open(fixture.path())?.claim_paths("owner", ["source.rs"]))?;
    let marker = fixture.repo.commondir().join("maco/state/claims.json");
    fs::remove_file(&marker)?;
    fixture.select_external()?;
    fixture.run(|| -> Result<()> {
        let before = inventory(fixture.temp.path())?;
        for apply in [false, true] {
            assert!(
                crate::state_migration::migrate_repository_state(fixture.path(), apply).is_err()
            );
            assert_eq!(inventory(fixture.temp.path())?, before);
            assert!(!marker.exists());
            assert!(!fixture.selection.registry_path()?.exists());
            assert!(
                fs::read_dir(fixture.selection.root().context("external root")?)?
                    .next()
                    .is_none()
            );
        }
        Ok(())
    })
}

#[test]
fn signed_source_history_behind_retirement_high_watermark_cannot_migrate() -> Result<()> {
    let Some(mut fixture) = Fixture::new(false) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let claims = SyncStore::open(fixture.path())?;
        claims.claim_paths("owner", ["source.rs"])?;
        let namespace = fixture
            .repo
            .commondir()
            .join("maco/state/authenticated-claims-state-v1");
        let mut saved = std::collections::BTreeMap::new();
        for entry in inventory(&namespace)? {
            if fs::symlink_metadata(&entry.path)?.is_file() {
                let bytes = crate::safe_state::BoundedRegularReader::read_tree_no_follow(
                    &entry.path,
                    1024 * 1024,
                )?;
                saved.insert(entry.path, bytes);
                assert!(
                    saved.len() <= 32,
                    "fixture namespace exceeds its file bound"
                );
            }
        }
        claims.claim_paths("next", ["next.rs"])?;
        drop(claims);
        let marker = fixture.repo.commondir().join("maco/state/claims.json");
        let marker_bytes = fs::read(&marker)?;
        let tombstone: serde_json::Value = serde_json::from_slice(&marker_bytes)?;
        assert_eq!(tombstone["snapshot_generation"], serde_json::json!(3));
        let mut removed = 0;
        for entry in inventory(&namespace)? {
            if fs::symlink_metadata(&entry.path)?.is_file() && !saved.contains_key(&entry.path) {
                assert_eq!(
                    entry.path.file_name(),
                    Some(std::ffi::OsStr::new("00000000000000000003.json"))
                );
                fs::remove_file(entry.path)?;
                removed += 1;
            }
        }
        assert_eq!(removed, 1);
        // Restore authentic signed bytes in place. The physical namespace,
        // journal directories, and immutable retained records stay in place.
        for (path, bytes) in saved {
            fs::write(path, bytes)?;
        }
        assert_eq!(fs::read(&marker)?, marker_bytes);
        let snapshot = crate::authenticated_snapshot::AuthenticatedSnapshotStore::<
            crate::sync_store::ClaimsSnapshotSpec,
            serde_json::Value,
        >::read_existing_current(
            repository_authenticator_key_only(fixture.path())?, "claims"
        )?;
        assert_eq!(snapshot.generation, 2);
        assert!(SyncStore::query_status(fixture.path()).is_err());
        Ok(())
    })?;
    fixture.select_external()?;
    fixture.run(|| -> Result<()> {
        let before = inventory(fixture.temp.path())?;
        for apply in [false, true] {
            assert!(
                crate::state_migration::migrate_repository_state(fixture.path(), apply).is_err()
            );
            assert_eq!(inventory(fixture.temp.path())?, before);
            assert!(!fixture.selection.registry_path()?.exists());
            assert!(
                fs::read_dir(fixture.selection.root().context("external root")?)?
                    .next()
                    .is_none()
            );
        }
        Ok(())
    })
}

#[test]
fn incomplete_or_deleted_external_migration_target_never_bootstraps_from_retired_state(
) -> Result<()> {
    for delete_namespace in [false, true] {
        let Some(mut fixture) = Fixture::new(false) else {
            return Ok(());
        };
        fixture.run(|| SyncStore::open(fixture.path())?.claim_paths("owner", ["source.rs"]))?;
        fixture.select_external()?;
        fixture.run(|| -> Result<()> {
            crate::state_migration::migrate_repository_state(fixture.path(), true)?;
            let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
                .context("completed migration")?;
            let shared = context.shared_state_path();
            if delete_namespace {
                fs::rename(&shared, fixture.temp.path().join("retained-target"))?;
            } else {
                let RepositoryStateContext::External {
                    root,
                    common_binding,
                    ..
                } = &context
                else {
                    anyhow::bail!("migration did not establish an external context");
                };
                fs::remove_file(
                    root.authority
                        .direct_child(migration_completion_name(common_binding)?)?,
                )?;
            }
            let before = inventory(fixture.temp.path())?;
            assert!(context.revalidate().is_err());
            assert!(RepositoryStateContext::open_existing(&fixture.repo, None).is_err());
            assert!(SyncStore::query_status(fixture.path()).is_err());
            assert!(SemanticIntentStore::query_status(fixture.path()).is_err());
            assert!(
                AgentRegistry::query_list(fixture.path(), &AgentListFilter::default()).is_err()
            );
            assert!(SyncStore::open(fixture.path()).is_err());
            if delete_namespace {
                assert!(
                    crate::state_migration::migrate_repository_state(fixture.path(), true).is_err()
                );
                assert!(!shared.exists());
            }
            assert_eq!(inventory(fixture.temp.path())?, before);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn legacy_process_registry_is_never_silently_replaced_by_an_empty_external_one() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fs::create_dir_all(fixture.path().join(".mars/agents"))?;
    let before = inventory(fixture.temp.path())?;
    fixture.run(|| assert!(AgentRegistry::open(fixture.path()).is_err()));
    assert_eq!(inventory(fixture.temp.path())?, before);
    assert!(fixture.config.is_file());
    Ok(())
}

#[test]
fn deleted_worktree_namespace_refuses_shared_store_access_from_that_worktree() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    let linked = fixture.linked()?;
    fixture.run(|| -> Result<()> {
        let linked_path = linked.workdir().context("linked worktree")?;
        let claims = SyncStore::open(linked_path)?;
        let context =
            RepositoryStateContext::open_existing(&linked, None)?.context("linked context")?;
        let per_worktree = context
            .worktree_state_path()
            .context("worktree namespace")?;
        fs::rename(per_worktree, per_worktree.with_extension("retained"))?;
        let before = inventory(fixture.temp.path())?;
        assert!(claims.snapshot().is_err());
        assert!(SyncStore::open(linked_path).is_err());
        assert!(repository_authenticator_key_only(linked_path).is_err());
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert!(SyncStore::open(fixture.path())?.snapshot()?.is_empty());
        Ok(())
    })
}

#[test]
fn registered_authority_survives_default_config_override_and_refuses_unbinding() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| SyncStore::open(fixture.path())?.claim_paths("owner", ["shared.rs"]))?;
    let alternate_config = fixture.config.with_file_name("alternate.json");
    let alternate_root = fixture.temp.path().join("alternate-control");
    SafeRoot::open_or_create(&alternate_root)?;
    fs::write(
        &alternate_config,
        serde_json::to_vec(&MachineGlobalConfig {
            version: 1,
            state_root: fixture.temp.path().join("machine-state"),
            repository_state_root: Some(alternate_root.clone()),
            supervisor_worktree_root: None,
            roots: Vec::new(),
        })?,
    )?;
    fs::set_permissions(&alternate_config, fs::Permissions::from_mode(0o600))?;
    let alternate = RepositoryStateSelection::load(&alternate_config)?
        .with_test_registry(fixture.selection.registry_path()?);
    with_test_repository_state_selection(alternate.clone(), || -> Result<()> {
        assert_eq!(SyncStore::open(fixture.path())?.snapshot()?.len(), 1);
        assert!(
            RepositoryStateContext::establish_or_open(&fixture.repo, Some(&alternate)).is_err()
        );
        assert!(fs::read_dir(&alternate_root)?.next().is_none());
        Ok(())
    })?;
    let mut config: MachineGlobalConfig = serde_json::from_slice(&fs::read(&fixture.config)?)?;
    config.repository_state_root = None;
    fs::write(&fixture.config, serde_json::to_vec(&config)?)?;
    let unbound = RepositoryStateSelection::load(&fixture.config)?
        .with_test_registry(fixture.selection.registry_path()?);
    let before = inventory(fixture.temp.path())?;
    with_test_repository_state_selection(unbound, || {
        assert!(SyncStore::open(fixture.path()).is_err());
        assert!(AgentRegistry::open(fixture.path()).is_err());
        assert!(DecisionStore::open_existing(fixture.path()).is_err());
    });
    assert_eq!(inventory(fixture.temp.path())?, before);
    assert!(!fixture.repo.commondir().join("maco").exists());
    Ok(())
}

#[test]
fn shared_registry_maintains_records_after_worktree_disappears() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    let linked = fixture.linked()?;
    fixture.run(|| -> Result<()> {
        let primary = AgentRegistry::open(fixture.path())?;
        let linked_path = linked.workdir().context("linked worktree")?;
        let registry = AgentRegistry::open(linked_path)?;
        let record = registry.register(
            &AgentLaunchMetadata::new(linked_path, "worker", "run", "assignment")?,
            std::process::id(),
            vec!["runtime".into(), "--version".into()],
        )?;
        let (prefix, ticks) = record
            .process_start_time
            .rsplit_once(':')
            .context("start ticks")?;
        let ticks = ticks
            .parse::<u64>()?
            .checked_add(1)
            .context("start tick overflow")?;
        let stale_token = format!("{prefix}:{ticks}");
        let mut state: serde_json::Value =
            serde_json::from_slice(&fs::read(registry.registry_path())?)?;
        state["processes"][0]["process_start_time"] =
            serde_json::Value::String(stale_token.clone());
        let stale_bytes = serde_json::to_vec(&state)?;
        fs::write(registry.registry_path(), &stale_bytes)?;
        fs::rename(linked_path, linked_path.with_extension("retained"))?;
        let reopened = AgentRegistry::open(fixture.path())?;
        state["processes"][0]["process_start_time"] = serde_json::json!("unsupported-incarnation");
        fs::write(primary.registry_path(), serde_json::to_vec(&state)?)?;
        let inspections = reopened.inspect()?;
        assert_eq!(inspections.len(), 1);
        assert_eq!(
            inspections[0].identity,
            crate::agent_lifecycle::AgentIdentityLiveness::Uncertain
        );
        assert!(reopened.list(&AgentListFilter::default()).is_err());
        fs::write(primary.registry_path(), &stale_bytes)?;
        reopened.unregister(record.pid, &stale_token)?;
        fs::write(primary.registry_path(), stale_bytes)?;
        assert!(reopened.list(&AgentListFilter::default())?.is_empty());
        assert!(primary.list(&AgentListFilter::default())?.is_empty());
        Ok(())
    })
}

fn run_cli(fixture: &Fixture, args: &[&str]) -> Result<()> {
    let mut argv = vec![std::ffi::OsString::from("mars")];
    argv.extend(args.iter().map(|arg| std::ffi::OsString::from(*arg)));
    argv.push("--repo".into());
    argv.push(fixture.path().as_os_str().to_owned());
    crate::cli::Cli::try_parse_from(argv)?.run()
}

#[test]
fn migrated_cli_commands_use_external_stores_and_keep_execution_gated() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        for args in [
            vec!["repo", "megafile", "query"],
            vec!["sync", "claim", "owner", "source.rs"],
            vec!["sync", "status"],
            vec!["sync", "owner", "source.rs"],
            vec!["sync", "liveness"],
            vec!["sync", "history"],
            vec!["sync", "release", "1"],
            vec!["coord", "claim", "owner", "--path", "source.rs"],
            vec!["coord", "status"],
            vec!["coord", "release", "1"],
            vec!["agents", "list"],
            vec!["worktree", "list"],
            vec!["worktree", "pending"],
            vec!["state", "migrate"],
        ] {
            run_cli(&fixture, &args)?;
        }
        let store = MegafileStore::open(fixture.path())?;
        store.record_file_samples([crate::megafile::FileSizeSample {
            path: "source.rs".into(),
            bytes: fs::metadata(fixture.path().join("source.rs"))?.len(),
            lines: 1,
        }])?;
        run_cli(&fixture, &["repo", "megafile", "query"])?;
        run_cli(&fixture, &["repo", "query", "risk", "--path", "source.rs"])?;
        assert!(store.assess_path(Path::new("source.rs"))?.is_some());
        // Store-only queries are available, but seeding also spawns a
        // trusted-best-effort Git scan. External state requires verified
        // containment; migrating the store does not authorize that execution.
        let before = inventory(fixture.temp.path())?;
        let error =
            run_cli(&fixture, &["repo", "megafile", "seed"]).expect_err("Git scan remains gated");
        assert!(
            format!("{error:#}").contains("external bounded status requires verified containment")
        );
        assert_eq!(inventory(fixture.temp.path())?, before);
        let before = inventory(fixture.temp.path())?;
        run_cli(&fixture, &["supervise", "status", "run"])?;
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert!(!fixture.path().join(".mars").exists());
        assert!(!fixture.repo.commondir().join("maco").exists());
        Ok(())
    })
}

#[test]
fn supervisor_control_permission_preserves_the_private_git_gate_and_root_pins() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let before = inventory(fixture.temp.path())?;
        inspect_supervisor_plan_state(&fixture.repo, false)?;
        assert!(inspect_supervisor_plan_state(&fixture.repo, true).is_err());
        assert_eq!(inventory(fixture.temp.path())?, before);
        let context = establish_supervisor_state(&fixture.repo, Some(&fixture.selection))?;
        context.require_supervisor_runtime(false)?;
        assert!(context.require_supervisor_runtime(true).is_err());
        assert!(
            context.require_runtime().is_err(),
            "private Git projection stays gated"
        );
        assert!(require_supervisor_runtime_binding(&context, None).is_err());
        let wrong = crate::machine_global::MachineGlobalRetentionBinding {
            config: fixture.temp.path().join("another.json"),
            root_id: "runtime".to_string(),
            owner: "test".to_string(),
            correction_correlation_id: "test".to_string(),
        };
        assert!(require_supervisor_runtime_binding(&context, Some(&wrong)).is_err());
        assert!(!fixture.repo.commondir().join("maco/state").exists());
        let root = fixture.selection.root().context("state root")?;
        fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        assert!(context.require_supervisor_runtime(false).is_err());
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        context.require_supervisor_runtime(false)?;
        {
            let _fault = crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS);
            assert!(context.require_supervisor_runtime(false).is_err());
        }
        context.require_supervisor_runtime(false)?;
        let metadata = fs::metadata(root)?;
        assert!(
            validate_private_unix_metadata(&metadata, true, metadata.uid().wrapping_add(1))
                .is_err()
        );
        let retained = fixture.temp.path().join("retained-control");
        fs::rename(root, &retained)?;
        std::os::unix::fs::symlink(&retained, root)?;
        assert!(context.require_supervisor_runtime(false).is_err());
        assert!(RepositoryStateContext::open_existing(&fixture.repo, None).is_err());
        Ok(())
    })
}

#[test]
fn external_control_cannot_be_nested_in_the_canonical_repository() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    let nested = SafeRoot::open_or_create(fixture.path().join("private-control"))?;
    let mut config: MachineGlobalConfig = serde_json::from_slice(&fs::read(&fixture.config)?)?;
    config.repository_state_root = Some(nested.path().to_path_buf());
    fs::write(&fixture.config, serde_json::to_vec(&config)?)?;
    let selection = RepositoryStateSelection::load(&fixture.config)?
        .with_test_registry(fixture.temp.path().join("registrations"));
    let before = inventory(fixture.temp.path())?;
    assert!(establish_supervisor_state(&fixture.repo, Some(&selection)).is_err());
    assert_eq!(inventory(fixture.temp.path())?, before);
    assert!(!fixture.temp.path().join("registrations").exists());
    assert!(!fixture.repo.commondir().join("maco/state").exists());
    Ok(())
}

#[test]
fn supervisor_state_dir_mismatch_is_refused_before_any_state_writes() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let before = inventory(fixture.temp.path())?;
        let argv = vec![
            std::ffi::OsString::from("mars"),
            "supervise".into(),
            "run".into(),
            "--literal-goal".into(),
            "review source.rs".into(),
            "--repo".into(),
            fixture.path().as_os_str().to_owned(),
            "--machine-global-config".into(),
            fixture.config.as_os_str().to_owned(),
            "--machine-global-runtime-root-id".into(),
            "runtime".into(),
            "--state-dir".into(),
            fixture.temp.path().join("unregistered").into_os_string(),
        ];
        let error = crate::cli::Cli::try_parse_from(argv)?
            .run()
            .expect_err("root mismatch");
        assert!(error.to_string().contains("must exactly match"));
        assert_eq!(inventory(fixture.temp.path())?, before);
        Ok(())
    })
}

#[test]
fn managed_registry_control_initialization_uses_only_the_external_namespace() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    // Give the lifecycle reader a normal committed source repository.
    let _linked = fixture.linked()?;
    fixture.run(|| -> Result<()> {
        let manager = crate::worktree::WorktreeManager::new(fixture.path());
        manager.list()?;
        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
            .context("external registry context")?;
        assert!(context
            .shared_state_path()
            .join("managed_worktrees.lock")
            .is_file());
        assert!(!fixture.repo.commondir().join("maco/state").exists());
        assert!(context.require_runtime().is_err());
        let before = inventory(fixture.temp.path())?;
        manager.query_list()?;
        manager.pending_operations()?;
        assert_eq!(inventory(fixture.temp.path())?, before);
        Ok(())
    })
}

#[test]
fn supervisor_status_recovers_pinned_authority_over_an_unrelated_legacy_default() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        establish_supervisor_state(&fixture.repo, Some(&fixture.selection))?;
        let config = fixture.temp.path().join("legacy-default.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: fixture.temp.path().join("unused-machine-state"),
                repository_state_root: None,
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let legacy_default = RepositoryStateSelection::load(&config)?
            .with_test_registry(fixture.selection.registry_path()?);
        let before = inventory(fixture.temp.path())?;
        with_test_repository_state_selection(legacy_default, || -> Result<()> {
            run_cli(&fixture, &["supervise", "status", "missing-run"])?;
            let recovered =
                control_selection(fixture.repo.commondir())?.context("pinned selection")?;
            assert_eq!(
                recovered.config_authority(),
                fixture.selection.config_authority()
            );
            run_cli(
                &fixture,
                &[
                    "supervise",
                    "status",
                    "missing-run",
                    "--state-dir",
                    fixture
                        .selection
                        .root()
                        .context("root")?
                        .to_str()
                        .context("fixture UTF-8")?,
                ],
            )?;
            Ok(())
        })?;
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert!(!fixture.repo.commondir().join("maco/state").exists());
        Ok(())
    })
}

#[test]
fn external_supervisor_and_machine_global_store_reject_tmpfs_durable_claims() -> Result<()> {
    let Some(fixture) = Fixture::new(true) else {
        return Ok(());
    };
    let Ok(volatile) = tempfile::Builder::new()
        .prefix("mars-claims-test-")
        .tempdir_in("/dev/shm")
    else {
        eprintln!("SKIP: tmpfs fixture is unavailable");
        return Ok(());
    };
    fs::set_permissions(volatile.path(), fs::Permissions::from_mode(0o700))?;
    let root = SafeRoot::open_existing(volatile.path())?;
    if validate_control_mount(&root).is_ok() {
        eprintln!("SKIP: /dev/shm is not a rejected transient filesystem");
        return Ok(());
    }
    let mut config: MachineGlobalConfig = serde_json::from_slice(&fs::read(&fixture.config)?)?;
    config.state_root = volatile.path().to_path_buf();
    config.roots = vec![crate::machine_global::DeclaredGlobalRootConfig {
        id: "runtime".to_string(),
        path: fixture.path().to_path_buf(),
        protected_paths: Vec::new(),
        quarantine_grace_seconds: 60,
    }];
    fs::write(&fixture.config, serde_json::to_vec(&config)?)?;
    let selection = RepositoryStateSelection::load(&fixture.config)?
        .with_test_registry(fixture.temp.path().join("registrations"));
    let before = inventory(fixture.temp.path())?;
    let error =
        inspect_supervisor_runtime_selection(&selection, "runtime").expect_err("tmpfs claims root");
    assert!(format!("{error:#}").contains("persistent Linux storage"));
    assert!(crate::machine_global::MachineGlobalStore::open_config(&fixture.config).is_err());
    assert_eq!(inventory(fixture.temp.path())?, before);
    assert!(root.direct_child_names_bounded(1)?.is_empty());
    Ok(())
}
