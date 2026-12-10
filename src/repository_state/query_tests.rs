use super::*;
use crate::{
    agent_lifecycle::{AgentListFilter, AgentRegistry},
    machine_global::{with_test_repository_state_selection, MachineGlobalConfig},
    semantic_coord::{SemanticIntentRequest, SemanticIntentStore},
    state_journal::JournalSpec,
    sync_store::SyncStore,
    worktree::WorktreeManager,
};
use clap::Parser;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

struct Fixture {
    temp: TempDir,
    repo: Repository,
    selection: RepositoryStateSelection,
}

impl Fixture {
    fn new() -> Option<Self> {
        let temp = eligible_control_tempdir()?;
        let base = fs::canonicalize(temp.path()).expect("physical fixture root");
        let repo = Repository::init(base.join("repo")).expect("repository");
        fs::write(base.join("repo/source.rs"), "pub fn sample() {}\n").expect("source");
        let control = base.join("control");
        SafeRoot::open_or_create(&control).expect("control root");
        let config = base.join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: base.join("machine-state"),
                repository_state_root: Some(control),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })
            .expect("configuration JSON"),
        )
        .expect("configuration");
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).expect("private config");
        let selection = RepositoryStateSelection::load(&config)
            .expect("selection")
            .with_test_registry(base.join("registrations"));
        Some(Self {
            temp,
            repo,
            selection,
        })
    }

    fn path(&self) -> &Path {
        self.repo.workdir().expect("worktree")
    }

    fn run<T>(&self, body: impl FnOnce() -> T) -> T {
        with_test_repository_state_selection(self.selection.clone(), body)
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
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(entries)
}

#[test]
fn fresh_external_queries_return_empty_without_initializing_any_state() -> Result<()> {
    let Some(fixture) = Fixture::new() else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let before = inventory(fixture.temp.path())?;
        assert!(SyncStore::query_snapshot(fixture.path())?.is_empty());
        assert!(SyncStore::query_status(fixture.path())?.is_empty());
        assert!(SyncStore::query_liveness(fixture.path())?.is_empty());
        assert!(SyncStore::query_history(fixture.path())?.is_empty());
        assert!(SyncStore::query_owner(fixture.path(), "source.rs")?
            .owner
            .is_none());
        assert!(SemanticIntentStore::query_status(fixture.path())?.is_empty());
        let mut request = SemanticIntentRequest::new("owner");
        request.paths.push("source.rs".into());
        let preview = SemanticIntentStore::query_preview(fixture.path(), request)?;
        assert!(!preview.persisted);
        assert_eq!(preview.active_intent_count, 0);
        assert!(AgentRegistry::query_list(fixture.path(), &AgentListFilter::default())?.is_empty());
        let worktrees = WorktreeManager::new(fixture.path());
        assert!(worktrees.query_list()?.is_empty());
        assert!(worktrees.pending_operations()?.is_empty());
        // The mutating lifecycle API `list` may establish separated control
        // state; CLI/read-only callers deliberately use `query_list` above.
        assert_eq!(inventory(fixture.temp.path())?, before);
        assert!(RepositoryStateContext::open_existing(&fixture.repo, None)?.is_none());
        Ok(())
    })
}

#[test]
fn every_migrated_cli_query_leaves_a_fresh_external_repository_unbound() -> Result<()> {
    for args in [
        vec!["sync", "status"],
        vec!["sync", "owner", "source.rs"],
        vec!["sync", "liveness"],
        vec!["sync", "history"],
        vec!["coord", "status"],
        vec!["coord", "preview", "owner", "--path", "source.rs"],
        vec!["agents", "list"],
        vec!["worktree", "list"],
        vec!["worktree", "pending"],
        vec!["repo", "megafile", "query"],
        vec!["repo", "megafile", "query", "source.rs"],
        vec!["repo", "query", "risk", "--path", "source.rs"],
    ] {
        for absent_root in [false, true] {
            let Some(fixture) = Fixture::new() else {
                return Ok(());
            };
            let root = fixture.selection.root().expect("external root");
            if absent_root {
                fs::remove_dir(root)?;
            }
            fixture.run(|| -> Result<()> {
                let before = inventory(fixture.temp.path())?;
                let mut argv = vec![std::ffi::OsString::from("mars")];
                argv.extend(args.iter().map(|arg| std::ffi::OsString::from(*arg)));
                argv.push("--repo".into());
                argv.push(fixture.path().as_os_str().to_owned());
                argv.push("--json".into());
                crate::cli::Cli::try_parse_from(argv)?.run()?;
                assert_eq!(
                    inventory(fixture.temp.path())?,
                    before,
                    "query: {args:?}, absent root: {absent_root}"
                );
                assert!(RepositoryStateContext::open_existing(&fixture.repo, None)?.is_none());
                assert_eq!(root.exists(), !absent_root);
                assert!(!fixture.temp.path().join("registrations").exists());
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn existing_query_reads_and_missing_substores_never_publish_files() -> Result<()> {
    let Some(fixture) = Fixture::new() else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let claims = SyncStore::open(fixture.path())?;
        claims.claim_paths("owner", ["source.rs"])?;
        let before = inventory(fixture.temp.path())?;
        assert_eq!(SyncStore::query_status(fixture.path())?.len(), 1);
        assert_eq!(SyncStore::query_liveness(fixture.path())?.len(), 1);
        assert_eq!(SyncStore::query_snapshot(fixture.path())?.len(), 1);
        assert!(SyncStore::query_history(fixture.path())?.is_empty());
        assert_eq!(
            SyncStore::query_owner(fixture.path(), "source.rs")?
                .owner
                .as_deref(),
            Some("owner")
        );
        assert!(SemanticIntentStore::query_status(fixture.path())?.is_empty());
        assert!(AgentRegistry::query_list(fixture.path(), &AgentListFilter::default())?.is_empty());
        let worktrees = WorktreeManager::new(fixture.path());
        assert!(worktrees.query_list()?.is_empty());
        assert!(worktrees.pending_operations()?.is_empty());
        assert_eq!(inventory(fixture.temp.path())?, before);
        let semantic = SemanticIntentStore::open(fixture.path())?;
        let mut request = SemanticIntentRequest::new("owner");
        request.paths.push("source.rs".into());
        semantic.claim(request.clone())?;
        let before = inventory(fixture.temp.path())?;
        assert_eq!(SemanticIntentStore::query_status(fixture.path())?.len(), 1);
        assert_eq!(
            SemanticIntentStore::query_preview(fixture.path(), request)?.active_intent_count,
            1
        );
        assert_eq!(inventory(fixture.temp.path())?, before);
        Ok(())
    })
}

#[test]
fn managed_worktree_queries_read_migrated_registry_without_recovery() -> Result<()> {
    let Some(fixture) = Fixture::new() else {
        return Ok(());
    };
    let base = fs::canonicalize(fixture.temp.path())?;
    let legacy_config = base.join("legacy-machine-global.json");
    fs::write(
        &legacy_config,
        serde_json::to_vec(&MachineGlobalConfig {
            version: 1,
            state_root: base.join("legacy-machine-state"),
            repository_state_root: None,
            supervisor_worktree_root: None,
            roots: Vec::new(),
        })?,
    )?;
    fs::set_permissions(&legacy_config, fs::Permissions::from_mode(0o600))?;
    let legacy_selection = RepositoryStateSelection::load(&legacy_config)?
        .with_test_registry(base.join("registrations"));
    with_test_repository_state_selection(legacy_selection, || -> Result<()> {
        assert!(WorktreeManager::new(fixture.path()).list()?.is_empty());
        Ok(())
    })?;
    fixture.run(|| -> Result<()> {
        crate::state_migration::migrate_repository_state(fixture.path(), true)?;
        let worktrees = WorktreeManager::new(fixture.path());
        let before = inventory(fixture.temp.path())?;
        assert!(worktrees.query_list()?.is_empty());
        assert!(worktrees.pending_operations()?.is_empty());
        assert_eq!(inventory(fixture.temp.path())?, before);

        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
            .expect("completed external binding");
        let namespace = context
            .shared_state_path()
            .join(crate::worktree::ManagedSnapshotSpec::ROOT_NAME);
        let mut removed_head = false;
        for entry in fs::read_dir(namespace)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                let head = entry.path().join(".head.json");
                if head.is_file() {
                    fs::remove_file(head)?;
                    removed_head = true;
                    break;
                }
            }
        }
        assert!(removed_head);
        let before = inventory(fixture.temp.path())?;
        assert!(worktrees.query_list().is_err());
        assert!(worktrees.pending_operations().is_err());
        assert_eq!(inventory(fixture.temp.path())?, before);
        Ok(())
    })
}
