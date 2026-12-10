struct RelativeFixture {
    _temp: TempDir,
    repo: Repository,
    manager: WorktreeManager,
    root: PathBuf,
}

impl RelativeFixture {
    fn new() -> Result<Self> {
        Self::new_named("repository spaces 作業")
    }

    fn new_named(repo_dir_name: &str) -> Result<Self> {
        let temp = TempDir::new()?;
        let repo_path = temp.path().join(repo_dir_name);
        WorktreeManager::init_repository(&repo_path, "main")?;
        let repo = crate::git_repository::open(&repo_path)?;
        commit_readme(&repo)?;
        let root = repo_path.join(".mars/worktrees/作業/ワークツリー spaces");
        let manager = WorktreeManager::new(&repo_path).with_relative_paths(true);
        Ok(Self {
            _temp: temp,
            repo,
            manager,
            root,
        })
    }

    fn create(&self) -> Result<WorktreeRecord> {
        self.manager.create_for_test(WorktreeCreateOptions {
            agent_id: "portable".to_string(),
            branch: Some("portable/worker".to_string()),
            base: None,
            worktree_root: Some(self.root.clone()),
        })
    }

    fn operation(&self) -> Result<ManagedWorktreeOperation> {
        let store = ManagedWorktreeRegistryStore::open(&self.repo)?;
        let lock = store.lock()?;
        let registry = store.load(&lock)?;
        Ok(registry
            .operations
            .get("portable")
            .context("interrupted relative create must stay journaled")?
            .clone())
    }

    fn recover(&self) -> Result<()> {
        let store = ManagedWorktreeRegistryStore::open(&self.repo)?;
        let lock = store.lock()?;
        let mut registry = store.load(&lock)?;
        recover_pending_operations(&self.repo, &store, &lock, &mut registry)
    }

    fn assert_published(&self) -> Result<ManagedWorktreeBinding> {
        let store = ManagedWorktreeRegistryStore::open(&self.repo)?;
        let lock = store.lock()?;
        let registry = store.load(&lock)?;
        assert!(registry.operations.is_empty());
        let binding = registry
            .records
            .get("portable")
            .context("published binding")?;
        let worktree_git = binding.path.join(".git");
        let metadata_gitdir = binding.metadata_dir.join("gitdir");
        let forward =
            relative_links::compute_relative_git_path(&binding.path, &binding.metadata_dir)?;
        let backward =
            relative_links::compute_relative_git_path(&binding.metadata_dir, &worktree_git)?;
        verify_exact_relative_link(&worktree_git, true, &forward)?;
        verify_exact_relative_link(&metadata_gitdir, false, &backward)?;
        verify_gitdir_backlinks(
            &worktree_git,
            &binding.metadata_dir,
            &metadata_gitdir,
            &binding.path,
        )?;
        verify_relative_worktree_common_dir(&binding.metadata_dir, &store.repository)?;
        assert_eq!(
            binding.worktree_git_file_identity,
            BoundedRegularReader::identity(worktree_git)?
        );
        assert_eq!(
            binding.metadata_gitdir_file_identity,
            BoundedRegularReader::identity(metadata_gitdir)?
        );
        assert!(crate::git_repository::repository_has_relative_worktrees_enabled(&self.repo)?);
        let config = self.repo.config()?.open_level(git2::ConfigLevel::Local)?;
        assert_eq!(config.get_i64("core.repositoryformatversion")?, 1);
        assert!(config.get_bool("extensions.relativeworktrees")?);
        Ok(binding.clone())
    }
}

struct PublicationInterruptGuard(Option<RelativeLinkPublicationPoint>);

impl PublicationInterruptGuard {
    fn at(point: RelativeLinkPublicationPoint) -> Self {
        Self(RELATIVE_LINK_PUBLICATION_INTERRUPT.with(|pending| pending.replace(Some(point))))
    }
}

impl Drop for PublicationInterruptGuard {
    fn drop(&mut self) {
        RELATIVE_LINK_PUBLICATION_INTERRUPT.with(|pending| pending.set(self.0));
    }
}

#[test]
fn relative_creation_publishes_both_links_with_spaces_and_unicode() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    let fixture = RelativeFixture::new()?;
    let created = fixture.create()?;
    let binding = fixture.assert_published()?;
    assert_eq!(created.path, binding.path);
    assert!(created.path.join("README.md").is_file());
    Ok(())
}

#[test]
fn enabled_repository_uses_relative_links_without_manager_opt_in() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    let mut fixture = RelativeFixture::new()?;
    crate::git_repository::ensure_relative_worktrees_extension_enabled(&fixture.repo)?;
    fixture.manager = fixture.manager.with_relative_paths(false);
    fixture.create()?;
    fixture.assert_published()?;
    Ok(())
}

#[test]
fn unsupported_git_leaves_config_and_worktrees_unchanged() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.43.0");
    let fixture = RelativeFixture::new()?;
    let config_path = fixture.repo.path().join("config");
    let before = fs::read(&config_path)?;
    let error = fixture
        .create()
        .expect_err("old Git must refuse relative creation");
    assert!(format!("{error:#}").contains("2.48.0"));
    assert_eq!(fs::read(config_path)?, before);
    assert!(!fixture.root.exists());
    assert!(!fixture.repo.path().join("worktrees").exists());
    assert!(!fixture.repo.path().join("maco").exists());
    assert!(fixture
        .repo
        .find_branch("portable/worker", BranchType::Local)
        .is_err());
    let store = ManagedWorktreeRegistryStore::open(&fixture.repo)?;
    let lock = store.lock()?;
    let registry = store.load(&lock)?;
    assert!(registry.operations.is_empty());
    assert!(registry.records.is_empty());
    Ok(())
}

#[test]
fn relative_recovery_completes_all_post_rename_crash_windows() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    for point in [
        RelativeLinkPublicationPoint::AfterFinalRename,
        RelativeLinkPublicationPoint::AfterWorktreeGitRewrite,
        RelativeLinkPublicationPoint::AfterMetadataGitdirRewrite,
    ] {
        let fixture = RelativeFixture::new()?;
        let _interrupt = PublicationInterruptGuard::at(point);
        let error = fixture
            .create()
            .expect_err("simulated interruption must stop publication");
        assert!(format!("{error:#}").contains("interrupted relative link publication"));
        let operation = fixture.operation()?;
        assert!(operation.relative_paths);
        assert_eq!(operation.phase, ManagedWorktreeOperationPhase::CreateStaged);
        assert!(!operation
            .staging_path
            .as_ref()
            .context("staging path")?
            .exists());
        let staged = operation
            .staged_metadata
            .as_ref()
            .context("staged identities")?;
        let forward_identity = BoundedRegularReader::identity(operation.path.join(".git"))?;
        let backward_identity =
            BoundedRegularReader::identity(staged.metadata_dir.join("gitdir"))?;
        assert_eq!(
            forward_identity == staged.worktree_git_file_identity,
            point == RelativeLinkPublicationPoint::AfterFinalRename
        );
        assert_eq!(
            backward_identity == staged.metadata_gitdir_file_identity,
            point != RelativeLinkPublicationPoint::AfterMetadataGitdirRewrite
        );
        // Recovery's off-lock scan must recognize the same interrupted states.
        allow_recorded_gitdir_after_final_rename(
            &operation,
            &ManagedWorktreeRegistryStore::open(&fixture.repo)?.repository,
            &operation.path,
            &operation.branch,
        )?;
        fixture.recover()?;
        let binding = fixture.assert_published()?;
        assert_ne!(binding.worktree_git_file_identity, forward_identity);
        assert_ne!(binding.metadata_gitdir_file_identity, backward_identity);
        // A second recovery observes a completed, stable registry.
        fixture.recover()?;
        assert_eq!(fixture.assert_published()?, binding);
    }
    Ok(())
}

fn off_volume_tempdir(reference: &Path) -> Result<Option<TempDir>> {
    let reference_device = fs::metadata(reference)?.dev();
    let candidates = [
        Some(PathBuf::from("/var/tmp")),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        Some(PathBuf::from("/tmp")),
    ];
    for candidate in candidates.into_iter().flatten() {
        let Ok(candidate) = candidate.canonicalize() else {
            continue;
        };
        if candidate.starts_with("/dev") {
            continue;
        }
        let Ok(metadata) = fs::metadata(&candidate) else {
            continue;
        };
        if !metadata.is_dir() || metadata.dev() == reference_device {
            continue;
        }
        if let Ok(temp) = TempDir::new_in(&candidate) {
            return Ok(Some(temp));
        }
    }
    Ok(None)
}

#[cfg(target_os = "linux")]
#[test]
fn configured_off_volume_root_recovers_relative_links_and_removes_worktree() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    let mut fixture = RelativeFixture::new()?;
    let Some(fast) = off_volume_tempdir(fixture.repo.commondir())? else {
        eprintln!(
            "skipping configured_off_volume_root_recovers_relative_links_and_removes_worktree: \
             no non-/dev off-volume temp root available"
        );
        return Ok(());
    };
    let root = SafeRoot::open_existing(fast.path())?;
    let common = SafeRoot::open_existing(fixture.repo.commondir())?;
    assert_ne!(common.identity().device, root.identity().device);
    fixture.manager = fixture.manager.with_supervisor_root(Some(root.clone()));
    let _interrupt = PublicationInterruptGuard::at(RelativeLinkPublicationPoint::AfterFinalRename);
    let error = fixture
        .manager
        .create_for_test(WorktreeCreateOptions {
            agent_id: "portable".to_string(),
            branch: Some("portable/worker".to_string()),
            base: None,
            worktree_root: None,
        })
        .expect_err("publication interruption");
    assert!(format!("{error:#}").contains("interrupted relative link publication"));
    assert_eq!(fixture.operation()?.root, root.path());
    fixture.recover()?;
    let binding = fixture.assert_published()?;
    assert_eq!(binding.path.parent(), Some(root.path()));
    assert!(!fixture.root.exists());

    let status_root = worktree_local_bounded_status_runtime_root(&binding.path, None)?;
    assert_eq!(status_root.parent(), Some(root.path()));
    let reopened = WorktreeManager::new(fixture.repo.workdir().context("fixture workdir")?);
    assert_eq!(reopened.list_managed_verified()?[0].path, binding.path);
    reopened.remove("portable", true, true)?;
    assert!(!binding.path.exists());
    assert!(!binding.metadata_dir.exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn configured_supervisor_worktree_root_finalizes_after_bounded_status() -> Result<()> {
    skip_without_containment!(ok);
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    let mut fixture = RelativeFixture::new_named("repository-作業")?;
    let common_objects = fixture.repo.commondir().join("objects");
    let Some(fast) = off_volume_tempdir(&common_objects)? else {
        eprintln!(
            "skipping configured_supervisor_worktree_root_finalizes_after_bounded_status: \
             no non-/dev off-volume temp root available"
        );
        return Ok(());
    };
    let root = SafeRoot::open_existing(fast.path())?;
    assert!(!existing_paths_share_device(&common_objects, root.path()));
    fixture.manager = fixture.manager.with_supervisor_root(Some(root.clone()));
    let cleanliness = fixture.manager.acquire_repository_cleanliness()?;
    let created = fixture.manager.create_with_repository_cleanliness(
        WorktreeCreateOptions {
            agent_id: "portable".to_string(),
            branch: Some("portable/worker".to_string()),
            base: None,
            worktree_root: None,
        },
        &cleanliness,
    )?;
    assert_eq!(created.path.parent(), Some(root.path()));
    assert_eq!(fixture.assert_published()?.path, created.path);
    let status_root = worktree_local_bounded_status_runtime_root(&created.path, None)?;
    assert_eq!(status_root.parent(), Some(root.path()));
    assert!(status_root.join(WORKTREE_STATUS_RUNTIME_LOCK).is_file());
    let mut remaining = root.direct_child_names_bounded(8)?;
    remaining.retain(|name| !crate::lane_build::is_lane_build_config_directory(name));
    remaining.sort();
    let mut expected = vec![
        created.path.file_name().context("created name")?.to_os_string(),
        status_root.file_name().context("status root name")?.to_os_string(),
    ];
    expected.sort();
    assert_eq!(remaining, expected);

    let inspected = std::rc::Rc::new(std::cell::Cell::new(false));
    let observed = inspected.clone();
    let clean = bounded_worktree_is_clean_in_runtime(
        &created.path,
        MAX_WORKTREE_STATUS_ENTRIES,
        MAX_WORKTREE_STATUS_OUTPUT_BYTES,
        WORKTREE_STATUS_TIMEOUT,
        &SafeRoot::open_existing(&status_root)?,
        |runtime| {
            let objects = runtime.path().join("git/objects");
            WORKTREE_STATUS_TEST_HOOK.with(|hook| {
                hook.replace(Some(Box::new(move |phase| {
                    if phase == "after_bounded_git_validation" && !observed.replace(true) {
                        assert!(fs::symlink_metadata(&objects).expect("private objects").is_dir());
                        assert!(objects.join("info/alternates").is_file());
                    }
                })));
            });
            Ok(())
        },
    );
    WORKTREE_STATUS_TEST_HOOK.with(std::cell::RefCell::take);
    assert!(clean?);
    assert!(inspected.get(), "bounded Git did not observe the object projection");
    Ok(())
}

#[test]
fn configured_supervisor_worktree_root_refuses_primary_checkout_overlap() -> Result<()> {
    let fixture = RelativeFixture::new()?;
    let workdir = fixture.repo.workdir().context("fixture workdir")?.canonicalize()?;
    let inside = workdir.join("child-worktrees");
    fs::create_dir(&inside)?;
    for root in [inside.as_path(), workdir.as_path(), workdir.parent().context("fixture parent")?] {
        let error = WorktreeManager::resolve_supervisor_root(&fixture.repo, None, Some(root))
            .expect_err("configured worktree roots must be outside the primary checkout");
        assert!(format!("{error:#}").contains("overlaps the repository or its Git metadata"));
    }
    assert_eq!(fs::read_dir(&inside)?.count(), 0);
    assert!(!fixture.repo.commondir().join("worktrees").exists());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn replaced_supervisor_root_refuses_before_worktree_creation() -> Result<()> {
    let mut fixture = RelativeFixture::new()?;
    let root_path = fixture._temp.path().join("configured-root");
    fs::create_dir(&root_path)?;
    let root = SafeRoot::open_existing(&root_path)?;
    fixture.manager = fixture.manager.with_supervisor_root(Some(root));
    fs::rename(&root_path, root_path.with_extension("retired"))?;
    fs::create_dir(&root_path)?;

    let error = fixture
        .manager
        .create_for_test(WorktreeCreateOptions {
            agent_id: "portable".to_string(),
            branch: None,
            base: None,
            worktree_root: None,
        })
        .expect_err("substituted root");
    assert!(format!("{error:#}").contains("safe root path was replaced"));
    assert!(!fixture.repo.commondir().join("worktrees").exists());
    assert_eq!(fs::read_dir(root_path)?.count(), 0);
    Ok(())
}

#[test]
fn relative_metadata_binding_remains_verifiable_after_worktree_removal() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    let fixture = RelativeFixture::new()?;
    fixture.create()?;
    let binding = fixture.assert_published()?;
    // Model the post-removal state without running unrelated cleanup policy.
    fs::remove_file(binding.path.join(".git"))?;
    verify_metadata_binding_after_worktree_removal(
        &ManagedWorktreeRegistryStore::open(&fixture.repo)?.repository,
        &binding,
    )?;
    Ok(())
}

#[test]
fn relative_recovery_refuses_replaced_git_file_before_final_rename() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    let fixture = RelativeFixture::new()?;
    let _interrupt = PublicationInterruptGuard::at(RelativeLinkPublicationPoint::BeforeFinalRename);
    assert!(fixture.create().is_err());
    let operation = fixture.operation()?;
    let staging = operation.staging_path.as_ref().context("staging path")?;
    let original = fs::read(staging.join(".git"))?;
    let root = SafeRoot::open_existing(staging)?;
    AtomicStateWriter::write_direct(&root, ".git", &original)?;
    let error = fixture
        .recover()
        .expect_err("even a same-content replacement during staging must fail");
    assert!(format!("{error:#}").contains("metadata file identity changed"));
    assert_eq!(fixture.operation()?, operation);
    assert!(staging.exists());
    assert!(fixture.root.join("portable").is_dir());
    Ok(())
}

#[test]
fn relative_recovery_refuses_unexpected_post_rename_links() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    for tamper in [
        "absolute forward",
        "alternate forward",
        "backward",
        "commondir",
        "HEAD",
    ] {
        let fixture = RelativeFixture::new()?;
        let _before =
            PublicationInterruptGuard::at(RelativeLinkPublicationPoint::BeforeFinalRename);
        assert!(fixture.create().is_err());
        let prepared = fixture.operation()?;
        // Retain the original inodes so this test cannot recycle their IDs
        // while deliberately replacing a link more than once.
        let _original_git = fs::File::open(
            prepared
                .staging_path
                .as_ref()
                .context("staging path")?
                .join(".git"),
        )?;
        let _original_backlink = fs::File::open(
            prepared
                .staged_metadata
                .as_ref()
                .context("staged metadata")?
                .metadata_dir
                .join("gitdir"),
        )?;
        let _interrupt =
            PublicationInterruptGuard::at(RelativeLinkPublicationPoint::AfterWorktreeGitRewrite);
        assert!(fixture.recover().is_err());
        let operation = fixture.operation()?;
        let staged = operation
            .staged_metadata
            .as_ref()
            .context("staged metadata")?;
        let worktree = SafeRoot::open_existing(&operation.path)?;
        let metadata = SafeRoot::open_existing(&staged.metadata_dir)?;
        match tamper {
            "absolute forward" => {
                let bytes = format!("gitdir: {}\n", staged.metadata_dir.display());
                AtomicStateWriter::write_direct(&worktree, ".git", bytes.as_bytes())?;
            }
            "alternate forward" => {
                let target = relative_links::compute_relative_git_path(
                    &operation.path,
                    &staged.metadata_dir,
                )?;
                let bytes = format!("gitdir: ./{target}\n");
                AtomicStateWriter::write_direct(&worktree, ".git", bytes.as_bytes())?;
            }
            "backward" => {
                AtomicStateWriter::write_direct(&metadata, "gitdir", b"../../../foreign/.git\n")?
            }
            "commondir" => AtomicStateWriter::write_direct(&metadata, "commondir", b"..\n")?,
            "HEAD" => {
                AtomicStateWriter::write_direct(&metadata, "HEAD", b"ref: refs/heads/foreign\n")?
            }
            _ => unreachable!(),
        }
        assert!(
            fixture.recover().is_err(),
            "must reject tampering of {tamper}"
        );
        assert_eq!(fixture.operation()?, operation);
    }
    Ok(())
}

#[test]
fn relative_recovery_refuses_in_place_link_tampering() -> Result<()> {
    let _git = crate::git_repository::set_git_version_for_test("git version 2.48.0");
    for tamper in ["forward", "backward"] {
        let fixture = RelativeFixture::new()?;
        let _interrupt = PublicationInterruptGuard::at(RelativeLinkPublicationPoint::AfterFinalRename);
        assert!(fixture.create().is_err());
        let operation = fixture.operation()?;
        let staged = operation
            .staged_metadata
            .as_ref()
            .context("staged metadata")?;
        let foreign = fixture.repo.path().join("worktrees/foreign");
        fs::create_dir_all(&foreign)?;
        fs::write(foreign.join(".git"), b"gitdir: /foreign\n")?;
        match tamper {
            "forward" => {
                fs::write(
                    operation.path.join(".git"),
                    format!("gitdir: {}\n", foreign.display()),
                )?;
            }
            "backward" => {
                fs::write(
                    staged.metadata_dir.join("gitdir"),
                    format!("{}\n", foreign.join(".git").display()),
                )?;
            }
            _ => unreachable!(),
        }
        assert!(
            fixture.recover().is_err(),
            "must reject in-place tampering of {tamper}"
        );
        assert_eq!(fixture.operation()?, operation);
    }
    Ok(())
}
