//! Explicit operator-reviewed inputs, never a mount of an ambient Cargo/Rustup home.
use super::*;
use crate::safe_state::BoundedRegularReader;
use anyhow::ensure;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CargoDependencies {
    pub root: PathBuf,
    /// The operator attests that every listed byte is public build input.
    pub non_sensitive: bool,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DependencyManifest {
    files: BTreeMap<String, DependencyFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DependencyFile {
    pub sha256: String,
    pub executable: bool,
}

impl CargoDependencies {
    #[cfg(unix)]
    pub(crate) fn validate(&self, repo: &Path, executable: &Path) -> Result<String> {
        self.visit(repo, executable, None)
    }

    fn stage(&self, repo: &Path, executable: &Path, destination: &Path) -> Result<()> {
        fs::create_dir(destination)?;
        fs::create_dir(destination.join("vendor"))?;
        fs::create_dir_all(destination.join("toolchain/lib/pkgconfig"))?;
        self.visit(repo, executable, Some(destination)).map(|_| ())
    }

    fn visit(&self, repo: &Path, executable: &Path, destination: Option<&Path>) -> Result<String> {
        ensure!(cfg!(unix), "pinned Cargo inputs require Unix");
        let repo = fs::canonicalize(repo)?;
        ensure!(
            self.non_sensitive
                && self.root.is_absolute()
                && fs::canonicalize(&self.root)? == self.root
                && !self.root.starts_with(&repo)
                && !repo.starts_with(&self.root)
                && !self.root.starts_with("/home")
                && !self.root.starts_with("/root")
                && env::var_os("HOME").is_none_or(|home| !self.root.starts_with(home))
                && executable == self.root.join("toolchain/bin/cargo"),
            "Cargo requires an explicit non-sensitive standalone dependency bundle"
        );
        let manifest_bytes = BoundedRegularReader::read_tree_no_follow(
            self.root.join("manifest.json"),
            16 * 1024 * 1024,
        )?;
        ensure!(
            sha256_hex(&manifest_bytes) == self.manifest_sha256,
            "Cargo input manifest changed"
        );
        let manifest: DependencyManifest = serde_json::from_slice(&manifest_bytes)?;
        ensure!(
            !manifest.files.is_empty() && manifest.files.len() <= 65536,
            "Cargo input manifest size is invalid"
        );
        for required in [
            "toolchain/bin/cargo",
            "toolchain/bin/rustc",
            "toolchain/bin/rustdoc",
        ] {
            ensure!(
                manifest.files.get(required).is_some_and(|f| f.executable),
                "missing pinned native Cargo toolchain input"
            );
        }
        let mut total = 0u64;
        for (name, pin) in &manifest.files {
            ensure!(
                (name.starts_with("vendor/") || name.starts_with("toolchain/"))
                    && name
                        .split('/')
                        .all(|p| !p.is_empty() && p != "." && p != "..")
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_./+-".contains(&c))
                    && pin.sha256.len() == 64
                    && pin
                        .sha256
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
                "invalid pinned Cargo input path or digest"
            );
            // No symlinks, devices, pipes or sockets at any component. Read only
            // listed files; ambient config/credentials/cache entries are never copied.
            let bytes =
                BoundedRegularReader::read_tree_no_follow(self.root.join(name), 256 * 1024 * 1024)?;
            total = total
                .checked_add(bytes.len() as u64)
                .context("Cargo input size overflow")?;
            ensure!(total <= 2 * 1024 * 1024 * 1024, "Cargo inputs exceed 2 GiB");
            ensure!(
                crate::artifacts::state_auth::sha256_hex(&bytes) == pin.sha256,
                "pinned Cargo input bytes changed"
            );
            if [
                "toolchain/bin/cargo",
                "toolchain/bin/rustc",
                "toolchain/bin/rustdoc",
            ]
            .contains(&name.as_str())
            {
                ensure!(
                    bytes
                        .get(..4)
                        .is_some_and(|b| is_native_executable_magic(b.try_into().unwrap())),
                    "Cargo toolchain input must be native, never a script or command wrapper"
                );
            }
            if let Some(destination) = destination {
                let path = destination.join(name);
                fs::create_dir_all(path.parent().context("Cargo input parent missing")?)?;
                write_private_file(&path, &bytes)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(
                        path,
                        fs::Permissions::from_mode(if pin.executable { 0o500 } else { 0o400 }),
                    )?;
                }
            }
        }
        Ok(manifest.files["toolchain/bin/cargo"].sha256.clone())
    }
}

/// Construct only parent-owned Cargo options and a cleared environment. Mutable
/// output lives in a private run directory; immutable inputs get a separate RO mount.
pub(super) fn prepare_cargo(
    dependencies: &CargoDependencies,
    preview: &MergeApplyPreview,
    argv: &[String],
    workspace: &Path,
    control: &Path,
    environment: &mut BTreeMap<String, String>,
    profile: StrictOfflineWorkspaceProfile,
) -> Result<(Vec<String>, StrictOfflineWorkspaceProfile)> {
    prepare_cargo_inputs(
        dependencies,
        &preview.candidate.metadata.primary_repo_root,
        argv,
        workspace,
        control,
        environment,
        profile,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_cargo_inputs(
    dependencies: &CargoDependencies,
    repo: &Path,
    argv: &[String],
    workspace: &Path,
    control: &Path,
    environment: &mut BTreeMap<String, String>,
    profile: StrictOfflineWorkspaceProfile,
) -> Result<(Vec<String>, StrictOfflineWorkspaceProfile)> {
    ensure!(
        argv.len() == 6 && argv[1..5] == ["test", "--offline", "--locked", "--lib"],
        "unexpected bounded Cargo argv"
    );
    // --locked must have an actual candidate lockfile, not generate one implicitly.
    BoundedRegularReader::read_tree_no_follow(workspace.join("Cargo.lock"), 16 * 1024 * 1024)?;
    let inputs = control.join("cargo-inputs");
    dependencies.stage(repo, Path::new(&argv[0]), &inputs)?;
    let environment_root = control.join("validation-environment");
    let cargo_home = environment_root.join("cargo-home");
    let target = environment_root.join("cargo-target");
    create_private_directory(&cargo_home)?;
    create_private_directory(&target)?;
    // JSON strings are also valid TOML strings; paths cannot become config text.
    let config = environment_root.join("cargo-config.toml");
    write_private_file(&config, format!(
        "[source.crates-io]\nreplace-with = \"mars-vendored\"\n[source.mars-vendored]\ndirectory = {}\n[net]\noffline = true\n",
        serde_json::to_string(&path_environment_value(&inputs.join("vendor"))?)?
    ).as_bytes())?;
    for (key, path) in [
        ("CARGO_HOME", cargo_home),
        ("CARGO_TARGET_DIR", target),
        ("RUSTC", inputs.join("toolchain/bin/rustc")),
        ("RUSTDOC", inputs.join("toolchain/bin/rustdoc")),
        ("PKG_CONFIG_LIBDIR", inputs.join("toolchain/lib/pkgconfig")),
        ("PKG_CONFIG_PATH", inputs.join("toolchain/lib/pkgconfig")),
        ("CMAKE_PREFIX_PATH", inputs.join("toolchain")),
        ("LIBRARY_PATH", inputs.join("toolchain/lib")),
        ("CPATH", inputs.join("toolchain/include")),
    ] {
        environment.insert(key.into(), path_environment_value(&path)?);
    }
    environment.insert("RUSTC_WRAPPER".into(), String::new());
    environment.insert("RUSTC_WORKSPACE_WRAPPER".into(), String::new());
    environment.insert("CARGO_NET_OFFLINE".into(), "true".into());
    let mut paths = vec![inputs.join("toolchain/bin")];
    paths.extend(env::split_paths(OsStr::new(&trusted_path_text()?)));
    environment.insert(
        "PATH".into(),
        env::join_paths(paths)?
            .into_string()
            .map_err(|_| anyhow::anyhow!("Cargo PATH is not UTF-8"))?,
    );
    let mut command = argv.to_vec();
    command[0] = path_environment_value(&inputs.join("toolchain/bin/cargo"))?;
    command.extend(["--config".into(), path_environment_value(&config)?]);
    Ok((command, profile.with_visible_read_only_root(inputs)))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn fixture(root: &Path) -> Result<CargoDependencies> {
        fs::create_dir_all(root.join("toolchain/bin"))?;
        fs::create_dir_all(root.join("vendor/demo"))?;
        let mut files = BTreeMap::new();
        for (name, bytes, executable) in [
            ("toolchain/bin/cargo", &b"\x7fELF fixture cargo"[..], true),
            ("toolchain/bin/rustc", &b"\x7fELF fixture rustc"[..], true),
            (
                "toolchain/bin/rustdoc",
                &b"\x7fELF fixture rustdoc"[..],
                true,
            ),
            (
                "vendor/demo/Cargo.toml",
                &b"[package]\nname='demo'\nversion='0.1.0'\n"[..],
                false,
            ),
        ] {
            fs::write(root.join(name), bytes)?;
            files.insert(
                name.into(),
                DependencyFile {
                    sha256: sha256_hex(bytes),
                    executable,
                },
            );
        }
        let bytes = serde_json::to_vec(&DependencyManifest { files })?;
        fs::write(root.join("manifest.json"), &bytes)?;
        Ok(CargoDependencies {
            root: fs::canonicalize(root)?,
            non_sensitive: true,
            manifest_sha256: sha256_hex(&bytes),
        })
    }

    #[test]
    fn bounded_cargo_pins_and_stages_only_declared_non_sensitive_regular_inputs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        fs::create_dir(&repo)?;
        let deps = fixture(&temp.path().join("public-inputs"))?;
        let cargo = deps.root.join("toolchain/bin/cargo");
        deps.validate(&repo, &cargo)?;
        // Unlisted ambient data is neither read nor staged.
        fs::write(deps.root.join("credentials.toml"), b"fixture-not-a-secret")?;
        let staged = temp.path().join("staged");
        deps.stage(&repo, &cargo, &staged)?;
        assert!(!staged.join("credentials.toml").exists());
        assert_eq!(
            fs::read(staged.join("toolchain/bin/cargo"))?,
            b"\x7fELF fixture cargo"
        );
        assert_eq!(
            fs::metadata(staged.join("toolchain/bin/cargo"))?
                .permissions()
                .mode()
                & 0o777,
            0o500
        );
        assert_eq!(
            fs::metadata(staged.join("vendor/demo/Cargo.toml"))?
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        let mut bad = deps.clone();
        bad.non_sensitive = false;
        assert!(bad.validate(&repo, &cargo).is_err());
        bad = deps.clone();
        bad.manifest_sha256 = "0".repeat(64);
        assert!(bad.validate(&repo, &cargo).is_err());
        let original = fs::read(deps.root.join("manifest.json"))?;
        for path in [
            "../escape",
            "vendor/../../escape",
            "credentials.toml",
            "vendor//bad",
        ] {
            let mut manifest: DependencyManifest = serde_json::from_slice(&original)?;
            manifest
                .files
                .insert(path.into(), manifest.files["toolchain/bin/cargo"].clone());
            let bytes = serde_json::to_vec(&manifest)?;
            fs::write(deps.root.join("manifest.json"), &bytes)?;
            bad = deps.clone();
            bad.manifest_sha256 = sha256_hex(&bytes);
            assert!(bad.validate(&repo, &cargo).is_err(), "{path}");
        }
        fs::write(deps.root.join("manifest.json"), &original)?;
        fs::write(deps.root.join("vendor/demo/Cargo.toml"), b"changed")?;
        assert!(deps.validate(&repo, &cargo).is_err());
        fs::remove_file(deps.root.join("vendor/demo/Cargo.toml"))?;
        symlink(
            staged.join("vendor/demo/Cargo.toml"),
            deps.root.join("vendor/demo/Cargo.toml"),
        )?;
        assert!(deps.validate(&repo, &cargo).is_err());
        Ok(())
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn bounded_cargo_preparation_has_private_state_locked_vendor_and_read_only_inputs() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        fs::create_dir(&repo)?;
        fs::write(repo.join("Cargo.lock"), b"# benign fixture lockfile")?;
        let deps = fixture(&temp.path().join("public-inputs"))?;
        let control = temp.path().join("control");
        fs::create_dir(&control)?;
        let environment_root = control.join("validation-environment");
        let mut environment = validation_command_environment(&environment_root)?;
        let argv = vec![
            path_environment_value(&deps.root.join("toolchain/bin/cargo"))?,
            "test".into(),
            "--offline".into(),
            "--locked".into(),
            "--lib".into(),
            "demo::tests".into(),
        ];
        // Only metadata is used from a preview by preparation; share the production helper.
        let (command, profile) = prepare_cargo_inputs(
            &deps,
            &repo,
            &argv,
            &repo,
            &control,
            &mut environment,
            isolated_check_profile(&repo, &environment_root, &control)?,
        )?;
        assert_eq!(
            command[0],
            path_environment_value(&control.join("cargo-inputs/toolchain/bin/cargo"))?
        );
        assert_eq!(&command[1..6], &argv[1..6]);
        assert_eq!(command[6], "--config");
        assert!(profile.isolated_host_view());
        assert_eq!(
            profile.workspace_access(),
            crate::process_runner::WorkspaceAccess::ReadOnly
        );
        assert_eq!(
            profile.writable_artifact_roots(),
            std::slice::from_ref(&environment_root)
        );
        let cargo_inputs = control.join("cargo-inputs");
        let read_only_roots = profile.visible_read_only_roots();
        assert!(read_only_roots.contains(&control));
        assert!(read_only_roots.contains(&cargo_inputs));
        assert!(!read_only_roots.contains(&deps.root));
        assert!(profile.visible_read_write_roots().is_empty());
        for root in read_only_roots {
            // TMPDIR can be under /run. Only the exact fixture roots are approved.
            if root == &control || root == &cargo_inputs {
                continue;
            }
            assert!(
                !["/home", "/root", "/run", "/etc"]
                    .iter()
                    .any(|p| root.starts_with(p)),
                "unexpected read-only root: {}",
                root.display()
            );
        }
        for key in ["CARGO_HOME", "CARGO_TARGET_DIR", "HOME", "TMPDIR"] {
            assert!(
                Path::new(&environment[key]).starts_with(&environment_root),
                "{key}"
            );
        }
        for key in [
            "RUSTC",
            "PKG_CONFIG_LIBDIR",
            "PKG_CONFIG_PATH",
            "CMAKE_PREFIX_PATH",
            "LIBRARY_PATH",
            "CPATH",
        ] {
            assert!(
                Path::new(&environment[key]).starts_with(control.join("cargo-inputs")),
                "{key}"
            );
        }
        for key in [
            "RUSTUP_HOME",
            "CARGO_ENCODED_RUSTFLAGS",
            "AWS_PROFILE",
            "SSH_AUTH_SOCK",
            "RUSTFLAGS",
        ] {
            assert!(!environment.contains_key(key), "{key}");
        }
        let config = fs::read_to_string(&command[7])?;
        assert!(config.contains("replace-with = \"mars-vendored\""));
        assert!(config.contains("offline = true"));
        // The copied bytes are independent of later operator pathname mutation.
        fs::write(deps.root.join("vendor/demo/Cargo.toml"), b"later change")?;
        assert!(
            fs::read_to_string(control.join("cargo-inputs/vendor/demo/Cargo.toml"))?
                .contains("name='demo'")
        );
        Ok(())
    }
}
