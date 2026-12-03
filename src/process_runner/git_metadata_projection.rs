//! Preserve public paths without a live host carrier for absent private state.
use super::*;
use crate::safe_state::SafeRoot;

pub(super) struct GitMetadataProjection {
    pub(super) target: PathBuf,
    pub(super) synthetic_only: bool,
    backing: tempfile::TempDir,
    source_root: SafeRoot,
    common: SafeRoot,
    common_mount: u64,
}

impl GitMetadataProjection {
    pub(super) fn source(&self) -> PathBuf {
        self.backing.path().join("git")
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        self.common
            .verify_linux_mount_id(self.common_mount)
            .and_then(|()| self.source_root.verify())
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
thread_local! {
    static TEST_RUNTIME_ROOT: std::cell::RefCell<Option<SafeRoot>> = const { std::cell::RefCell::new(None) };
}

fn projection_runtime_root() -> io::Result<PathBuf> {
    #[cfg(test)]
    if let Some(root) = TEST_RUNTIME_ROOT.with(|slot| slot.borrow().clone()) {
        root.verify().map_err(io::Error::other)?;
        return Ok(root.path().to_path_buf());
    }
    trusted_linux_runtime_root()
}

pub(super) fn prepare(
    workspace: &Path,
    hidden: &[PathBuf],
    read_only_roots: &mut Vec<PathBuf>,
    read_only_files: &mut Vec<PathBuf>,
    read_write_roots: &mut Vec<PathBuf>,
    read_write_files: &mut Vec<PathBuf>,
    writable: impl Iterator<Item = PathBuf>,
) -> io::Result<Vec<GitMetadataProjection>> {
    // Synthetic carrier roots are mount scaffolding, not new authority to
    // enumerate siblings or override an existing read-only capability.
    let read_only_inputs = read_only_roots
        .iter()
        .chain(read_only_files.iter())
        .cloned()
        .collect::<Vec<_>>();
    let writable = writable
        .chain(read_write_roots.iter().cloned())
        .chain(read_write_files.iter().cloned())
        .collect::<Vec<_>>();
    let mut carriers = BTreeMap::new();
    for path in hidden {
        let registry = path.file_name().and_then(OsStr::to_str)
            == Some(".maco-repository-state-registrations-v1");
        // These absent children require a private carrier instead of hiding
        // their parent, which may contain the repository itself.
        if !matches!(
            path.file_name().and_then(OsStr::to_str),
            Some("maco" | "maco-state-migration-v1" | ".maco-repository-state-registrations-v1")
        ) {
            continue;
        }
        match fs::symlink_metadata(path) {
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing Git carrier"))?;
        if !registry
            && !["maco", "maco-state-migration-v1"]
                .iter()
                .all(|name| hidden.contains(&parent.join(name)))
        {
            continue;
        }
        if hidden.iter().any(|mask| parent.starts_with(mask)) {
            continue;
        }
        carriers.insert(parent.to_path_buf(), registry);
    }
    let mut projections = Vec::new();
    for (target, registry) in carriers {
        if target == workspace
            || (!registry && workspace.starts_with(&target))
            || writable.iter().any(|path| {
                path == &target
                    || (!registry
                        && path.starts_with(&target)
                        && hidden
                            .iter()
                            .any(|mask| path.starts_with(mask) || mask.starts_with(path)))
            })
        {
            return Err(io::Error::other(
                "Git metadata projection overlaps writable workspace inputs",
            ));
        }
        let common = SafeRoot::open_existing(&target).map_err(io::Error::other)?;
        let common_mount = common.linux_mount_id().map_err(io::Error::other)?;
        if !registry {
            let repository = crate::git_repository::open(&target).map_err(io::Error::other)?;
            if fs::canonicalize(repository.commondir())? != target {
                return Err(io::Error::other(
                    "private state mask has no validated Git common directory",
                ));
            }
        }
        let backing = tempfile::Builder::new()
            .prefix("git-metadata-view-")
            // Ambient TMPDIR may be inside the writable repository. Keep the
            // carrier in the trusted containment runtime, outside that input.
            .tempdir_in(projection_runtime_root()?)?;
        if backing.path().starts_with(workspace)
            || writable.iter().any(|path| backing.path().starts_with(path))
        {
            return Err(io::Error::other(
                "Git metadata carrier is inside a child-writable root",
            ));
        }
        let source = backing.path().join("git");
        validate_systemd_path_syntax(&source, "private Git metadata carrier")?;
        fs::create_dir(&source)?;
        let broad_visibility = target.starts_with(workspace)
            || read_only_inputs.iter().any(|root| target.starts_with(root));
        if broad_visibility {
            for name in common
                .direct_child_names_bounded(4096)
                .map_err(io::Error::other)?
            {
                let child = target.join(&name);
                // Exclude the entire private direct child, even when a more
                // specific hidden path is the only one currently present.
                if hidden
                    .iter()
                    .any(|mask| mask.starts_with(&child) || child.starts_with(mask))
                {
                    continue;
                }
                let writable_child = registry
                    && writable.iter().any(|root| {
                        child.starts_with(root)
                            && !read_only_inputs
                                .iter()
                                .any(|input| child.starts_with(input) && input.starts_with(root))
                    });
                let metadata = fs::symlink_metadata(&child)?;
                if metadata.file_type().is_symlink() || (!metadata.is_dir() && !metadata.is_file())
                {
                    return Err(io::Error::other(
                        "Git metadata projection contains an unsafe entry",
                    ));
                }
                if metadata.is_dir() {
                    validate_systemd_path_syntax(&child, "Git metadata directory")?;
                    let root = SafeRoot::open_existing(&child).map_err(io::Error::other)?;
                    root.verify_linux_mount_id(common_mount)
                        .map_err(io::Error::other)?;
                    if writable_child {
                        read_write_roots.push(child);
                    } else {
                        read_only_roots.push(child);
                    }
                } else {
                    let canonical = canonical_sandbox_file(&child, "Git metadata file")?;
                    if canonical != child {
                        return Err(io::Error::other(
                            "Git metadata file changed its association",
                        ));
                    }
                    if writable_child {
                        read_write_files.push(canonical);
                    } else {
                        read_only_files.push(canonical);
                    }
                }
            }
        }
        // Exact existing capabilities remain exact. Do not expose siblings of
        // a linked worktree's administration or of another public Git input.
        for path in std::iter::once(workspace)
            .chain(read_only_roots.iter().map(PathBuf::as_path))
            .chain(read_only_files.iter().map(PathBuf::as_path))
            .chain(read_write_roots.iter().map(PathBuf::as_path))
            .chain(read_write_files.iter().map(PathBuf::as_path))
            .chain(writable.iter().map(PathBuf::as_path))
        {
            let Ok(relative) = path.strip_prefix(&target) else {
                continue;
            };
            if relative.as_os_str().is_empty() {
                continue;
            }
            let placeholder = source.join(relative);
            if fs::symlink_metadata(path)?.is_dir() {
                fs::create_dir_all(&placeholder)?;
            } else {
                fs::create_dir_all(
                    placeholder
                        .parent()
                        .ok_or_else(|| io::Error::other("missing projection parent"))?,
                )?;
                File::create(&placeholder)?;
            }
        }
        // Retain alias checks for an existing host-backed capability at this
        // target; a newly added carrier grants no authority over its host tree.
        let synthetic_only = !read_only_roots.contains(&target);
        read_only_roots.push(target.clone());
        let source_root = SafeRoot::open_existing(&source).map_err(io::Error::other)?;
        let projection = GitMetadataProjection {
            target,
            synthetic_only,
            backing,
            source_root,
            common,
            common_mount,
        };
        projection.verify()?;
        projections.push(projection);
    }
    read_only_roots.sort();
    read_only_roots.dedup();
    read_only_files.sort();
    read_only_files.dedup();
    read_write_roots.sort();
    read_write_roots.dedup();
    read_write_files.sort();
    read_write_files.dedup();
    Ok(projections)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    // Scoped and thread-local so parallel unit tests need neither /run/user
    // nor process-wide environment changes. Production keeps its strict root.
    struct TestRuntimeRoot {
        previous: Option<SafeRoot>,
        _directory: tempfile::TempDir,
    }

    impl TestRuntimeRoot {
        fn new() -> io::Result<Self> {
            let directory = tempfile::tempdir()?;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
            let path = fs::canonicalize(directory.path())?;
            let root = SafeRoot::open_existing(path).map_err(io::Error::other)?;
            root.verify().map_err(io::Error::other)?;
            let previous = TEST_RUNTIME_ROOT.with(|slot| slot.replace(Some(root)));
            Ok(Self {
                previous,
                _directory: directory,
            })
        }
    }

    impl Drop for TestRuntimeRoot {
        fn drop(&mut self) {
            TEST_RUNTIME_ROOT.with(|slot| {
                *slot.borrow_mut() = self.previous.take();
            });
        }
    }

    #[test]
    fn prepare_preserves_the_production_runtime_prerequisite() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let workspace = fs::canonicalize(temp.path())?.join("workspace");
        let repository = git2::Repository::init(&workspace).map_err(io::Error::other)?;
        let common = fs::canonicalize(repository.commondir())?;
        let hidden = vec![common.join("maco"), common.join("maco-state-migration-v1")];
        let projections = prepare(
            &workspace,
            &hidden,
            &mut vec![common],
            &mut Vec::new(),
            &mut Vec::new(),
            &mut Vec::new(),
            std::iter::empty(),
        );
        match trusted_linux_runtime_root() {
            Ok(root) => {
                let projections = projections?;
                assert_eq!(projections.len(), 1);
                assert_eq!(projections[0].backing.path().parent(), Some(root.as_path()));
            }
            Err(expected) => {
                let error = projections
                    .err()
                    .expect("untrusted runtime must be refused");
                assert_eq!(error.kind(), expected.kind());
                assert_eq!(error.to_string(), expected.to_string());
            }
        }
        Ok(())
    }

    #[test]
    fn absent_private_children_use_an_independent_read_only_carrier() -> io::Result<()> {
        let _runtime = TestRuntimeRoot::new()?;
        for existing in [None, Some("maco"), Some("maco-state-migration-v1")] {
            let temp = tempfile::tempdir()?;
            let workspace = temp.path().join("workspace");
            let repository = git2::Repository::init(&workspace).map_err(io::Error::other)?;
            let common = fs::canonicalize(repository.commondir())?;
            if let Some(name) = existing {
                fs::create_dir(common.join(name))?;
            }
            let hidden = vec![common.join("maco"), common.join("maco-state-migration-v1")];
            let mut roots = vec![common.clone()];
            let mut files = Vec::new();
            let projections = prepare(
                &workspace,
                &hidden,
                &mut roots,
                &mut files,
                &mut Vec::new(),
                &mut Vec::new(),
                std::iter::empty(),
            )?;
            assert_eq!(projections.len(), 1);
            let projection = &projections[0];
            assert_ne!(projection.source(), common);
            assert!(projection.source().join("HEAD").is_file());
            assert!(files.contains(&common.join("HEAD")));
            for path in &hidden {
                assert_eq!(
                    path.exists(),
                    path.file_name().and_then(OsStr::to_str) == existing
                );
                assert!(!projection.source().join(path.file_name().unwrap()).exists());
                assert!(!roots.contains(path));
                fs::create_dir_all(path)?;
                fs::write(path.join("sentinel"), "private after projection")?;
            }
            // Creating host-side state cannot add entries to the carrier.
            projection.verify()?;
            assert!(!projection.source().join("maco").exists());
            assert!(!projection.source().join("maco-state-migration-v1").exists());
        }
        Ok(())
    }

    #[test]
    fn exact_git_inputs_do_not_expose_unrequested_siblings() -> io::Result<()> {
        let _runtime = TestRuntimeRoot::new()?;
        let temp = tempfile::tempdir()?;
        let home = fs::canonicalize(temp.path())?;
        let workspace = home.join("workspace");
        fs::create_dir(&workspace)?;
        let repository =
            git2::Repository::init(temp.path().join("primary")).map_err(io::Error::other)?;
        let common = fs::canonicalize(repository.commondir())?;
        let hidden = vec![
            common.join("maco"),
            common.join("maco-state-migration-v1"),
            home.join(".maco-repository-state-registrations-v1"),
        ];
        let mut roots = vec![common.join("objects")];
        let mut files = vec![common.join("HEAD")];
        let private_git = common.join("worktrees/child/private");
        fs::create_dir_all(&private_git)?;
        let projections = prepare(
            &workspace,
            &hidden,
            &mut roots,
            &mut files,
            &mut Vec::new(),
            &mut Vec::new(),
            std::iter::once(private_git),
        )?;
        assert_eq!(projections.len(), 2);
        let projection = projections
            .iter()
            .find(|projection| projection.target == common)
            .unwrap();
        assert!(projection.source().join("objects").is_dir());
        assert!(projection.source().join("worktrees/child/private").is_dir());
        assert!(!projection.source().join("refs").exists());
        assert!(!files.contains(&common.join("config")));
        Ok(())
    }

    #[test]
    fn absent_account_registry_preserves_workspace_mounts_and_later_masking() -> io::Result<()> {
        let _runtime = TestRuntimeRoot::new()?;
        for layout in [
            "repository-under-home",
            "home-outside-workspace",
            "home-in-workspace",
        ] {
            for writable in [false, true] {
                let temp = tempfile::tempdir()?;
                let base = fs::canonicalize(temp.path())?;
                let (home, workspace) = match layout {
                    "repository-under-home" => (base.join("home"), base.join("home/repo")),
                    "home-outside-workspace" => (base.join("home"), base.join("repo")),
                    _ => (base.join("repo/home"), base.join("repo")),
                };
                fs::create_dir_all(&home)?;
                let repository = git2::Repository::init(&workspace).map_err(io::Error::other)?;
                let common = fs::canonicalize(repository.commondir())?;
                let public = home.join("public");
                fs::create_dir(&public)?;
                fs::write(public.join("sentinel"), "public")?;
                let registry = home.join(".maco-repository-state-registrations-v1");
                let profile = if writable {
                    StrictOfflineWorkspaceProfile::read_write(&workspace)
                } else {
                    StrictOfflineWorkspaceProfile::read_only(&workspace)
                }
                .with_visible_read_only_root(&common)
                .with_hidden_root(common.join("maco"))
                .with_hidden_root(common.join("maco-state-migration-v1"))
                .with_hidden_root(&registry);
                let spec = ProcessSpec::direct(
                    "account registry projection",
                    "/usr/bin/true",
                    Vec::<OsString>::new(),
                    &workspace,
                    1024,
                )
                .with_side_effect_confinement(
                    SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
                );
                let sandbox = resolve_systemd_sandbox(&spec)?
                    .ok_or_else(|| io::Error::other("missing resolved confinement"))?;
                assert!(!sandbox.hidden_roots.contains(&home));
                assert!(sandbox.hidden_roots.contains(&registry));
                let source = sandbox.read_only_root_source(&home);
                assert_ne!(source, home);
                assert!(!registry.exists());
                assert!(!source.join(registry.file_name().unwrap()).exists());
                assert!(sandbox.mount_checks.iter().any(|check| {
                    check.path == workspace
                        && check.access
                            == if writable {
                                SandboxMountAccess::ReadWrite
                            } else {
                                SandboxMountAccess::ReadOnly
                            }
                }));
                if home.starts_with(&workspace) {
                    assert!(source.join("public").is_dir());
                    let roots = if writable {
                        &sandbox.visible_read_write_roots
                    } else {
                        &sandbox.visible_read_only_roots
                    };
                    assert!(roots.contains(&public));
                } else if workspace.starts_with(&home) {
                    assert!(source.join("repo").is_dir());
                }
                let mut command = Command::new("systemd-run");
                apply_systemd_sandbox_properties(&mut command, &sandbox, &base.join("runtime"));
                let binding = systemd_path_binding_property("BindReadOnlyPaths=", &source, &home);
                assert!(command.get_args().any(|argument| argument == binding));
                fs::create_dir(&registry)?;
                fs::write(registry.join("sentinel"), "private after projection")?;
                sandbox.verify_path_identities()?;
                assert!(!source.join(registry.file_name().unwrap()).exists());
            }
        }
        Ok(())
    }

    #[test]
    fn resolved_git_carrier_verifies_the_projected_source_and_inode() -> io::Result<()> {
        let _runtime = TestRuntimeRoot::new()?;
        let temp = tempfile::tempdir()?;
        let workspace = temp.path().join("workspace");
        let repository = git2::Repository::init(&workspace).map_err(io::Error::other)?;
        let common = fs::canonicalize(repository.commondir())?;
        let profile = StrictOfflineWorkspaceProfile::read_only(&workspace)
            .with_visible_read_only_root(&common)
            .with_hidden_root(common.join("maco"))
            .with_hidden_root(common.join("maco-state-migration-v1"));
        let spec = ProcessSpec::direct(
            "Git metadata projection",
            "/usr/bin/true",
            Vec::<OsString>::new(),
            &workspace,
            1024,
        )
        .with_side_effect_confinement(
            SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
        );
        let sandbox = resolve_systemd_sandbox(&spec)?
            .ok_or_else(|| io::Error::other("missing resolved confinement"))?;
        let source = sandbox.read_only_root_source(&common);
        assert_ne!(source, common);
        let identity = capture_sandbox_path_identity(&source)?;
        let check = sandbox
            .mount_checks
            .iter()
            .find(|check| check.path == common)
            .unwrap();
        assert_eq!(
            (check.device, check.inode),
            (identity.device, identity.inode)
        );
        assert_eq!(check.access, SandboxMountAccess::ReadOnly);
        let mut command = Command::new("systemd-run");
        apply_systemd_sandbox_properties(&mut command, &sandbox, &temp.path().join("runtime"));
        let binding = systemd_path_binding_property("BindReadOnlyPaths=", &source, &common);
        assert!(command.get_args().any(|argument| argument == binding));
        assert!(!common.join("maco").exists());
        assert!(!common.join("maco-state-migration-v1").exists());
        Ok(())
    }
}
