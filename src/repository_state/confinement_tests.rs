use super::*;
use crate::machine_global::{with_test_repository_state_selection, MachineGlobalConfig};
use std::os::unix::fs::{symlink, PermissionsExt};

struct Fixture {
    _temp: TempDir,
    base: PathBuf,
    repo: Repository,
    selection: RepositoryStateSelection,
}

impl Fixture {
    fn new() -> Result<Option<Self>> {
        let Some(temp) = eligible_control_tempdir() else {
            eprintln!("no eligible persistent Linux control filesystem");
            return Ok(None);
        };
        let base = fs::canonicalize(temp.path())?;
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700))?;
        let repo = Repository::init(base.join("repo"))?;
        let config_root = SafeRoot::open_or_create(base.join("config"))?;
        let control = SafeRoot::open_or_create(base.join("private/control"))?;
        SafeRoot::open_or_create(base.join("authority"))?;
        let config = config_root.path().join("machine-global.json");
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
            .with_test_registry(base.join("authority/registrations"));
        Ok(Some(Self {
            _temp: temp,
            base,
            repo,
            selection,
        }))
    }

    fn run<T>(&self, body: impl FnOnce() -> T) -> T {
        with_test_repository_state_selection(self.selection.clone(), body)
    }

    fn linked(&self) -> Result<Repository> {
        let tree = self.repo.find_tree(self.repo.index()?.write_tree()?)?;
        let signature = git2::Signature::now("Fixture", "fixture@example.invalid")?;
        self.repo
            .commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])?;
        let path = self.base.join("linked");
        self.repo.worktree("linked", &path, None)?;
        Ok(crate::git_repository::open(path)?)
    }
}

#[test]
fn absent_account_registry_does_not_hide_a_repository_under_home() -> Result<()> {
    for external in [false, true] {
        let Some(fixture) = Fixture::new()? else {
            return Ok(());
        };
        let registry = fixture
            .base
            .join(crate::machine_global::REPOSITORY_STATE_REGISTRY_BASENAME);
        let selection = if external {
            fixture.selection.clone()
        } else {
            let config = fixture.selection.config_path();
            fs::write(
                config,
                serde_json::to_vec(&MachineGlobalConfig {
                    version: 1,
                    state_root: fixture.base.join("machine-state"),
                    repository_state_root: None,
                    supervisor_worktree_root: None,
                    roots: Vec::new(),
                })?,
            )?;
            RepositoryStateSelection::load(config)?
        }
        .with_test_registry(registry.clone());
        with_test_repository_state_selection(selection, || -> Result<()> {
            let binding = ConfinementStateBinding::bind(&fixture.repo)?;
            assert!(binding.hidden_roots().contains(&registry));
            assert!(!binding.hidden_roots().contains(&fixture.base));
            assert!(!unbound_control_masks()?.contains(&fixture.base));
            assert!(!registry.exists());
            binding.verify()?;
            // The account authority is still pinned until child launch.
            SafeRoot::open_or_create(&registry)?;
            assert!(binding.verify().is_err());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn absent_control_masks_are_existing_only_and_do_not_disappear() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let binding = ConfinementStateBinding::bind(&fixture.repo)?;
        for path in [
            fixture.base.join("private/control"),
            fixture.base.join("authority/registrations"),
            fixture.base.join("config"),
            fixture.repo.commondir().join("maco/state"),
        ] {
            assert!(binding.hidden_roots().contains(&path));
        }
        assert!(!fixture.base.join("authority/registrations").exists());
        assert_eq!(
            fs::read_dir(fixture.base.join("private/control"))?.count(),
            0
        );
        assert!(!fixture.repo.commondir().join("maco").exists());
        assert!(!binding
            .hidden_roots()
            .contains(&fixture.repo.commondir().to_path_buf()));
        SafeRoot::open_or_create(fixture.repo.commondir().join("maco/state"))?;
        assert!(binding.verify().is_err());
        assert!(ConfinementStateBinding::bind(&fixture.repo).is_err());
        Ok(())
    })
}

#[test]
fn uninitialized_external_binding_rejects_legacy_state_even_when_root_is_absent() -> Result<()> {
    for absent_root in [false, true] {
        let Some(fixture) = Fixture::new()? else {
            return Ok(());
        };
        if absent_root {
            fs::remove_dir(fixture.selection.root().context("external root")?)?;
        }
        SafeRoot::open_or_create(fixture.repo.commondir().join("maco/state"))?;
        fixture.run(|| -> Result<()> {
            assert!(RepositoryStateContext::open_existing(&fixture.repo, None).is_err());
            assert!(ConfinementStateBinding::bind(&fixture.repo).is_err());
            assert!(!fixture.selection.registry_path()?.exists());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn uninitialized_external_root_is_masked_without_creating_legacy_state() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let root = fixture.selection.root().context("external root")?;
    fs::remove_dir(root)?;
    fixture.run(|| -> Result<()> {
        let binding = ConfinementStateBinding::bind(&fixture.repo)?;
        assert!(binding.hidden_roots().contains(&root.to_path_buf()));
        assert!(binding
            .hidden_roots()
            .contains(&fixture.base.join("private")));
        assert!(!root.exists());
        assert!(!fixture.repo.commondir().join("maco").exists());
        SafeRoot::open_or_create(root)?;
        assert!(binding.verify().is_err());
        Ok(())
    })
}

#[test]
fn roots_created_after_child_start_remain_inaccessible() -> Result<()> {
    skip_without_containment!(ok);
    check_roots_created_after_child_start(None)
}

#[test]
fn account_registry_created_after_child_start_remains_inaccessible() -> Result<()> {
    skip_without_containment!(ok);
    for layout in [
        "repository-under-home",
        "home-outside-workspace",
        "home-in-workspace",
    ] {
        check_roots_created_after_child_start(Some(layout))?;
    }
    Ok(())
}

fn check_roots_created_after_child_start(registry_layout: Option<&str>) -> Result<()> {
    use crate::process_runner::{
        run_process, EnvironmentMode, ProcessSpec, SideEffectConfinementProfile, StdinMode,
        StrictOfflineWorkspaceProfile,
    };
    use std::time::{Duration, Instant};

    let Some(mut fixture) = Fixture::new()? else {
        return Ok(());
    };
    let home = registry_layout.map(|layout| match layout {
        "repository-under-home" => fixture.base.clone(),
        "home-in-workspace" => fixture.base.join("repo/home"),
        _ => fixture.base.join("home"),
    });
    if let Some(home) = &home {
        SafeRoot::open_or_create(home)?;
        fixture.selection = fixture.selection.clone().with_test_registry(
            home.join(crate::machine_global::REPOSITORY_STATE_REGISTRY_BASENAME),
        );
    }
    let root = fixture
        .selection
        .root()
        .context("external root")?
        .to_path_buf();
    fs::remove_dir(&root)?;
    fixture.run(|| -> Result<()> {
        let worktree = fixture.repo.workdir().context("worktree")?;
        let registry = fixture.selection.registry_path()?;
        let profile = hide_control_state(
            StrictOfflineWorkspaceProfile::read_write(worktree)
                .with_visible_read_only_root(&fixture.base),
            &fixture.repo,
        )?;
        assert!(profile
            .hidden_roots()
            .contains(&fixture.base.join("private")));
        if let Some(home) = &home {
            assert!(!profile.hidden_roots().contains(home));
        } else {
            assert!(profile
                .hidden_roots()
                .contains(&fixture.base.join("authority")));
        }
        assert!(!registry.exists());
        let spec = ProcessSpec::direct(
            "post-start control mask probe",
            crate::process_runner::trusted_system_executable(
                "sh",
                &["/run/current-system/sw/bin/sh", "/usr/bin/sh", "/bin/sh"],
            )?,
            vec![
                "-c".into(),
                concat!(
                    ": > \"$1/ready\"; ",
                    "while [ ! -f \"$1/release\" ]; do sleep 0.02; done; ",
                    "test -f \"$4/HEAD\" || exit 2; ",
                    "for root in \"$2\" \"$3\" \"$4/maco\" \"$4/maco-state-migration-v1\"; do ",
                    "if mkdir \"$root\" 2>/dev/null; then exit 3; fi; ",
                    "if cat \"$root/sentinel\"; then exit 1; fi; done; exit 0"
                )
                .into(),
                "mask-probe".into(),
                worktree.as_os_str().to_os_string(),
                root.as_os_str().to_os_string(),
                registry.as_os_str().to_os_string(),
                fixture.repo.commondir().as_os_str().to_os_string(),
            ],
            worktree,
            4096,
        )
        .with_environment(EnvironmentMode::ClearAndSet(
            crate::merge::minimal_network_environment()?,
        ))
        .with_stdin(StdinMode::Null)
        .with_timeout(Some(Duration::from_secs(20)))
        .with_private_runtime_home(true)
        .with_side_effect_confinement(
            SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
        );
        let signals = worktree.to_path_buf();
        let new_roots = [
            root.clone(),
            registry.clone(),
            fixture.repo.commondir().join("maco"),
            fixture.repo.commondir().join("maco-state-migration-v1"),
        ];
        let creator = std::thread::spawn(move || -> Result<()> {
            let creation = (|| -> Result<()> {
                let deadline = Instant::now() + Duration::from_secs(20);
                while !signals.join("ready").exists() {
                    if Instant::now() >= deadline {
                        bail!("child did not reach the post-start barrier");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                for path in &new_roots {
                    SafeRoot::open_or_create(path)?;
                    fs::write(path.join("sentinel"), b"private-after-start")?;
                }
                Ok(())
            })();
            let release = fs::write(signals.join("release"), b"release");
            creation?;
            release?;
            Ok(())
        });
        let output = run_process(spec);
        creator
            .join()
            .map_err(|_| anyhow::anyhow!("mask probe panicked"))??;
        let output = output?;
        assert!(output.safety_evidence_verified());
        assert!(output.status.is_some_and(|status| status.success()));
        assert!(output.stdout.as_bytes().is_empty());
        Ok(())
    })
}

#[test]
fn masks_cover_sibling_namespaces_and_other_registered_roots() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        RepositoryStateContext::establish_or_open(&fixture.repo, None)?;
        let binding = ConfinementStateBinding::bind(&fixture.repo)?;
        let other = Repository::init(fixture.base.join("other-repo"))?;
        let other_root = SafeRoot::open_or_create(fixture.base.join("other-control"))?;
        let config_root = SafeRoot::open_or_create(fixture.base.join("other-config"))?;
        let config = config_root.path().join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: fixture.base.join("other-machine-state"),
                repository_state_root: Some(other_root.path().to_path_buf()),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let selection = RepositoryStateSelection::load(&config)?
            .with_test_registry(fixture.selection.registry_path()?);
        RepositoryStateContext::establish_or_open(&other, Some(&selection))?;
        assert!(binding.verify().is_err());
        let rebound = ConfinementStateBinding::bind(&fixture.repo)?;
        assert!(rebound
            .hidden_roots()
            .contains(&other_root.path().to_path_buf()));
        assert!(rebound
            .hidden_roots()
            .contains(&config_root.path().to_path_buf()));
        assert!(!fixture.repo.commondir().join("maco").exists());
        Ok(())
    })
}

#[test]
fn primary_and_linked_state_identity_swaps_never_fall_back() -> Result<()> {
    for linked in [false, true] {
        let Some(fixture) = Fixture::new()? else {
            return Ok(());
        };
        let repo = if linked {
            fixture.linked()?
        } else {
            crate::git_repository::open(fixture.repo.path())?
        };
        fixture.run(|| -> Result<()> {
            let context = RepositoryStateContext::establish_or_open(&repo, None)?;
            let binding = ConfinementStateBinding::bind(&repo)?;
            let path = context.shared_state_path();
            fs::rename(&path, path.with_extension("displaced"))?;
            SafeRoot::open_or_create(&path)?;
            assert!(binding.verify().is_err());
            assert!(ConfinementStateBinding::bind(&repo).is_err());
            assert!(!repo.commondir().join("maco").exists());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn linked_git_association_and_legacy_symlink_swaps_are_rejected() -> Result<()> {
    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    let linked = fixture.linked()?;
    fixture.run(|| -> Result<()> {
        RepositoryStateContext::establish_or_open(&linked, None)?;
        let binding = ConfinementStateBinding::bind(&linked)?;
        let other = Repository::init(fixture.base.join("other"))?;
        fs::write(
            fixture.base.join("linked/.git"),
            format!("gitdir: {}\n", other.path().display()),
        )?;
        assert!(binding.verify().is_err());
        let mars = fixture.repo.commondir().join("maco");
        symlink(fixture.selection.root().context("external root")?, &mars)?;
        assert!(ConfinementStateBinding::bind(&fixture.repo).is_err());
        Ok(())
    })
}

#[test]
fn workers_and_reviewers_cannot_read_external_keys_or_neighbor_state() -> Result<()> {
    skip_without_containment!(ok);
    use crate::process_runner::{
        run_process, EnvironmentMode, ProcessSpec, SideEffectConfinementProfile, StdinMode,
        StrictOfflineWorkspaceProfile,
    };

    let Some(fixture) = Fixture::new()? else {
        return Ok(());
    };
    fixture.run(|| -> Result<()> {
        let worktree = fixture.repo.workdir().context("worktree")?;
        let context = RepositoryStateContext::establish_or_open(&fixture.repo, None)?;
        crate::artifacts::repository_auth_writer(worktree)?;
        let other = Repository::init(fixture.base.join("neighbor"))?;
        let neighbor = RepositoryStateContext::establish_or_open(&other, None)?;
        let neighbor_root = SafeRoot::open_existing(neighbor.shared_state_path())?;
        AtomicStateWriter::write_direct(&neighbor_root, "sentinel", b"neighbor-private")?;
        let key = context
            .shared_state_path()
            .join(crate::artifacts::state_auth::authentication_key_file_name());
        let public = worktree.join("public-sentinel");
        fs::write(&public, b"public")?;
        let neighbor_sentinel = neighbor_root.path().join("sentinel");
        for writable in [false, true] {
            for secret in [&public, &key, &neighbor_sentinel] {
                let profile = if writable {
                    StrictOfflineWorkspaceProfile::read_write(worktree)
                } else {
                    StrictOfflineWorkspaceProfile::read_only(worktree)
                };
                let profile = hide_control_state(
                    profile.with_visible_read_only_root(&fixture.base),
                    &fixture.repo,
                )?;
                let output = run_process(
                    ProcessSpec::direct(
                        "external control-state read refusal",
                        crate::merge::resolve_trusted_executable("git")?,
                        vec![
                            std::ffi::OsString::from("hash-object"),
                            secret.as_os_str().to_os_string(),
                        ],
                        worktree,
                        4096,
                    )
                    .with_environment(EnvironmentMode::ClearAndSet(
                        crate::merge::minimal_network_environment()?,
                    ))
                    .with_stdin(StdinMode::Null)
                    .with_timeout(Some(std::time::Duration::from_secs(20)))
                    .with_private_runtime_home(true)
                    .with_side_effect_confinement(
                        SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
                    ),
                )?;
                assert!(output.safety_evidence_verified());
                let public_read = secret == &public;
                assert!(output
                    .status
                    .is_some_and(|status| status.success() == public_read));
                assert_eq!(output.stdout.as_bytes().is_empty(), !public_read);
            }
        }
        Ok(())
    })
}
