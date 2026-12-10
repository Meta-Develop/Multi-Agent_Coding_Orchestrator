use super::*;
use crate::{
    artifacts::repository_auth_writer,
    authenticated_snapshot::AuthenticatedSnapshotStore,
    machine_global::{with_test_repository_state_selection, MachineGlobalConfig},
    publication::coordination_mode::{
        remote_coordination_authority_observation, remote_coordination_status,
        CoordinationModeSnapshotSpec,
    },
    state_journal::JournalSpec,
    sync_store::SyncStore,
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
        let root = base.join("control");
        SafeRoot::open_or_create(&root).expect("control root");
        let config = base.join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: base.join("machine-state"),
                repository_state_root: Some(root),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })
            .expect("config JSON"),
        )
        .expect("config");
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

    fn command(&self, command: &str) -> Result<()> {
        let argv = [
            std::ffi::OsString::from("mars"),
            "sync".into(),
            "coordination".into(),
            command.into(),
            "--repo".into(),
            self.path().as_os_str().to_owned(),
            "--json".into(),
        ];
        crate::cli::Cli::try_parse_from(argv)?.run()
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
fn unbound_and_absent_coordination_queries_never_initialize_state() -> Result<()> {
    for establish_claims in [false, true] {
        let Some(fixture) = Fixture::new() else {
            return Ok(());
        };
        fixture.run(|| -> Result<()> {
            if establish_claims {
                SyncStore::open(fixture.path())?;
            }
            let before = inventory(fixture.temp.path())?;
            assert!(!remote_coordination_status(fixture.path())?.selected);
            let error = remote_coordination_authority_observation(fixture.path())
                .expect_err("unconfigured observation must report absence");
            assert!(error.to_string().contains("not configured"));
            fixture.command("status")?;
            let error = fixture
                .command("observe")
                .expect_err("unconfigured CLI observation");
            assert!(error.to_string().contains("not configured"));
            assert_eq!(inventory(fixture.temp.path())?, before);
            if !establish_claims {
                assert!(RepositoryStateContext::open_existing(&fixture.repo, None)?.is_none());
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn coordination_queries_refuse_missing_existing_locks_without_recreation() -> Result<()> {
    for remove_root_lock in [false, true] {
        let Some(fixture) = Fixture::new() else {
            return Ok(());
        };
        fixture.run(|| -> Result<()> {
            let writer = repository_auth_writer(fixture.path())?;
            let payload = serde_json::json!({
                "version": 1,
                "snapshot_revision": 1,
                "repository": writer.authenticator().binding(),
                "selection": null,
            });
            let store = AuthenticatedSnapshotStore::<
                CoordinationModeSnapshotSpec,
                serde_json::Value,
            >::create(
                writer.into_authenticator()?,
                "coordination-mode",
                1,
                payload,
            )?;
            drop(store);
            assert!(!remote_coordination_status(fixture.path())?.selected);
            let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
                .context("completed namespace")?;
            let root = context
                .shared_state_path()
                .join(CoordinationModeSnapshotSpec::ROOT_NAME);
            let name = if remove_root_lock {
                CoordinationModeSnapshotSpec::ROOT_LOCK_NAME.to_string()
            } else {
                format!(".snapshot-store-{}.lock", sha256_hex(b"coordination-mode"))
            };
            let missing = root.join(name);
            fs::remove_file(&missing)?;
            let before = inventory(fixture.temp.path())?;
            assert!(remote_coordination_status(fixture.path()).is_err());
            assert!(remote_coordination_authority_observation(fixture.path()).is_err());
            assert!(fixture.command("status").is_err());
            assert!(fixture.command("observe").is_err());
            assert!(!missing.exists());
            assert_eq!(inventory(fixture.temp.path())?, before);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn incomplete_coordination_namespace_is_not_treated_as_an_empty_selection() -> Result<()> {
    let Some(fixture) = Fixture::new() else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        SyncStore::open(fixture.path())?;
        let context = RepositoryStateContext::open_existing(&fixture.repo, None)?
            .context("completed namespace")?;
        SafeRoot::open_or_create(
            context
                .shared_state_path()
                .join(CoordinationModeSnapshotSpec::ROOT_NAME),
        )?;
        let before = inventory(fixture.temp.path())?;
        assert!(remote_coordination_status(fixture.path()).is_err());
        assert!(fixture.command("status").is_err());
        assert!(fixture.command("observe").is_err());
        assert_eq!(inventory(fixture.temp.path())?, before);
        Ok(())
    })
}
