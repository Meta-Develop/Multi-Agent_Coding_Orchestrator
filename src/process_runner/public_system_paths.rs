//! Fixed public usr-merge compatibility for the empty strict offline host view.
use super::*;
use std::os::unix::fs::MetadataExt;

const ALIASES: &[(&str, &str)] = &[
    ("/bin", "/usr/bin"),
    ("/lib", "/usr/lib"),
    ("/lib64", "/usr/lib64"),
];

fn approved_link(source: &Path, link: &Path) -> bool {
    link.as_os_str() == source.as_os_str()
        || source
            .strip_prefix("/")
            .is_ok_and(|relative| link.as_os_str() == relative.as_os_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifiedUsrMergeAlias {
    pub source: PathBuf,
    pub target: PathBuf,
    link: PathBuf,
    device: u64,
    inode: u64,
}

impl VerifiedUsrMergeAlias {
    fn capture(target: &Path, source: &Path) -> io::Result<Self> {
        if !ALIASES
            .iter()
            .any(|(a, s)| target == Path::new(a) && source == Path::new(s))
        {
            return Err(io::Error::other("unapproved public system alias"));
        }
        // Never canonicalize an alias: validate its literal target first, then
        // validate the approved source without following any symlink component.
        let metadata = fs::symlink_metadata(target)?;
        let link = fs::read_link(target)?;
        if !metadata.file_type().is_symlink() || !approved_link(source, &link) {
            return Err(io::Error::other("unexpected usr-merge alias target"));
        }
        canonical_sandbox_directory(source, "public usr-merge source")?;
        Ok(Self {
            source: source.into(),
            target: target.into(),
            link,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        if Self::capture(&self.target, &self.source)? != *self {
            return Err(io::Error::other(
                "public system alias changed before release",
            ));
        }
        Ok(())
    }
}

pub(super) fn configure(
    mut profile: StrictOfflineWorkspaceProfile,
) -> io::Result<StrictOfflineWorkspaceProfile> {
    if !profile.config.isolated_host_view {
        return Err(io::Error::other(
            "public system aliases require the isolated host view",
        ));
    }
    for root in [
        "/nix/store",
        "/usr/bin",
        "/usr/lib",
        "/usr/lib64",
        "/usr/include",
    ] {
        match fs::symlink_metadata(root) {
            Ok(_) => {
                let root = canonical_sandbox_directory(Path::new(root), "public system root")?;
                profile.config.visible_read_only_roots.push(root);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    for (target, source) in ALIASES {
        match fs::symlink_metadata(target) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let alias = VerifiedUsrMergeAlias::capture(Path::new(target), Path::new(source))?;
                if !profile
                    .config
                    .visible_read_only_roots
                    .contains(&alias.source)
                {
                    return Err(io::Error::other(
                        "usr-merge alias lacks its public source binding",
                    ));
                }
                profile.config.public_system_aliases.push(alias);
            }
            Ok(_) => {
                let root = canonical_sandbox_directory(Path::new(target), "public system root")?;
                profile.config.visible_read_only_roots.push(root);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_system_aliases_are_fixed_and_literal() {
        for (target, source) in [
            ("/tmp/bin", "/usr/bin"),
            ("/bin", "/tmp/bin"),
            ("/lib", "/usr/lib64"),
        ] {
            assert!(VerifiedUsrMergeAlias::capture(Path::new(target), Path::new(source)).is_err());
        }
        assert!(StrictOfflineWorkspaceProfile::read_only("/tmp")
            .with_public_system_directories()
            .is_err());
        for (_, source) in ALIASES {
            assert!(approved_link(Path::new(source), Path::new(source)));
            assert!(approved_link(
                Path::new(source),
                Path::new(source.strip_prefix('/').unwrap())
            ));
            for link in [
                "/tmp/private",
                "../usr/lib",
                "usr/../usr/lib",
                "/usr/lib/",
                "usr/lib64/../lib",
                "/home/operator/lib",
            ] {
                assert!(!approved_link(Path::new(source), Path::new(link)));
            }
        }
    }

    #[test]
    fn public_system_view_verifies_alias_mounts_and_keeps_source_read_only() -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;
        if !Path::new("/nix/store").is_dir() {
            eprintln!("SKIP public system view fixture: native Nix runtime unavailable");
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let view = temp.path().join("view");
        let state = temp.path().join("state");
        fs::create_dir(&view)?;
        fs::create_dir(&state)?;
        fs::write(view.join("source"), b"immutable fixture")?;
        let profile = StrictOfflineWorkspaceProfile::read_only(&view)
            .with_writable_artifact_root(&state)
            .with_isolated_host_view()
            .with_public_system_directories()?;
        let spec = ProcessSpec::direct(
            "public-system fixture",
            "/usr/bin/fixture",
            Vec::<String>::new(),
            &view,
            128,
        )
        .with_side_effect_confinement(
            SideEffectConfinementProfile::StrictOfflineWorkspace(profile.clone()),
        );
        let sandbox = resolve_systemd_sandbox(&spec)?.unwrap();
        assert_eq!(sandbox.workspace_access, WorkspaceAccess::ReadOnly);
        assert_eq!(
            sandbox.writable_artifact_roots.as_slice(),
            std::slice::from_ref(&state)
        );
        assert!(sandbox.visible_read_write_roots.is_empty());
        assert!(sandbox.visible_read_write_files.is_empty());
        assert!(sandbox
            .mount_checks
            .iter()
            .any(|c| c.path == view && c.access == SandboxMountAccess::ReadOnly));
        for alias in &sandbox.public_system_aliases {
            alias.verify()?;
            let metadata = fs::symlink_metadata(&alias.source)?;
            assert!(sandbox.mount_checks.iter().any(|c| c.path == alias.target
                && c.access == SandboxMountAccess::ReadOnly
                && c.device == metadata.dev()
                && c.inode == metadata.ino()));
            assert!(!sandbox.visible_read_only_roots.contains(&alias.target));
            let mut stale = alias.clone();
            stale.inode ^= 1;
            assert!(stale.verify().is_err());
        }
        let mut command = Command::new("systemd-run");
        apply_systemd_sandbox_properties(&mut command, &sandbox, &state);
        let mut properties = BTreeMap::<String, String>::new();
        for arg in command.get_args().filter_map(|a| a.to_str()) {
            if let Some((name, value)) = arg
                .strip_prefix("--property=")
                .and_then(|p| p.split_once('='))
            {
                let entry = properties.entry(name.into()).or_default();
                if !entry.is_empty() {
                    entry.push(' ');
                }
                entry.push_str(value);
            }
        }
        verify_isolated_host_view_property(&sandbox, &properties)?;
        verify_exact_systemd_path_properties(&sandbox, &properties, &state)?;
        for alias in &sandbox.public_system_aliases {
            let mut missing = properties.clone();
            let binding = format!("{}:{}", alias.source.display(), alias.target.display());
            let value = missing.get_mut("BindReadOnlyPaths").unwrap();
            *value = value
                .split_whitespace()
                .filter(|p| *p != binding)
                .collect::<Vec<_>>()
                .join(" ");
            assert!(verify_exact_systemd_path_properties(&sandbox, &missing, &state).is_err());
        }
        let mut widened = properties;
        widened
            .get_mut("BindReadOnlyPaths")
            .unwrap()
            .push_str(" /etc");
        assert!(verify_exact_systemd_path_properties(&sandbox, &widened, &state).is_err());
        // Ordinary mount paths retain the existing no-symlink contract.
        let arbitrary = temp.path().join("alias");
        symlink(&view, &arbitrary)?;
        let mut bad = spec;
        bad.side_effects = SideEffectConfinementProfile::StrictOfflineWorkspace(
            profile.with_visible_read_only_root(arbitrary),
        );
        assert!(resolve_systemd_sandbox(&bad).is_err());
        Ok(())
    }
}
