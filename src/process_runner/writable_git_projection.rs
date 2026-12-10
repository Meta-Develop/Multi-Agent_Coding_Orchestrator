//! A hidden persistent private Git directory projected into a separate child path.
use super::*;
use crate::safe_state::{
    BoundedTreeEntryKind, BoundedTreeWalkLimits, BoundedTreeWalker, RegularFileBindingGuard,
    SafeRoot,
};
use std::os::unix::fs::MetadataExt;

/// Internal mount capability. The caller must authenticate `source` against its
/// retained repository/worktree storage binding; this type enforces filesystem
/// containment, not repository registration or Git configuration semantics.
#[derive(Clone)]
pub(crate) struct WritablePrivateGitProjection {
    source: SafeRoot,
    target: SafeRoot,
    source_mount: u64,
    target_mount: u64,
    ancestry: Vec<(SafeRoot, u64)>,
    fixed: [Arc<RegularFileBindingGuard>; 2],
}

impl fmt::Debug for WritablePrivateGitProjection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritablePrivateGitProjection")
            .field("source", &self.source.path())
            .field("target", &self.target.path())
            .finish_non_exhaustive()
    }
}

impl PartialEq for WritablePrivateGitProjection {
    fn eq(&self, other: &Self) -> bool {
        self.source.path() == other.source.path()
            && self.source.identity() == other.source.identity()
            && self.target.path() == other.target.path()
            && self.target.identity() == other.target.identity()
            && self.source_mount == other.source_mount
            && self.target_mount == other.target_mount
            && self.ancestry.len() == other.ancestry.len()
            && self
                .ancestry
                .iter()
                .zip(&other.ancestry)
                .all(|((a, am), (b, bm))| {
                    a.path() == b.path() && a.identity() == b.identity() && am == bm
                })
            && self
                .fixed
                .iter()
                .zip(&other.fixed)
                .all(|(a, b)| a.identity() == b.identity() && a.contents() == b.contents())
    }
}
impl Eq for WritablePrivateGitProjection {}

impl WritablePrivateGitProjection {
    pub(crate) fn new(source: SafeRoot, target: SafeRoot) -> io::Result<Self> {
        validate_systemd_path_syntax(source.path(), "private Git projection source")?;
        validate_systemd_path_syntax(target.path(), "private Git projection target")?;
        // Never accept a whole authority parent as the writable capability.
        if source.path().file_name() != Some(OsStr::new("mars-private-git-v1"))
            || overlaps(source.path(), target.path())
        {
            return Err(denied(
                "private Git projection requires a distinct private Git child",
            ));
        }
        require_private_directory(&source)?;
        let runtime = runtime_root()?;
        if target.path() == runtime
            || !target.path().starts_with(&runtime)
            || overlaps(source.path(), &runtime)
        {
            return Err(denied(
                "private Git projection target is outside its trusted runtime",
            ));
        }
        let mut ancestry = Vec::new();
        let mut path = target.path().to_path_buf();
        loop {
            let root = SafeRoot::open_existing(&path).map_err(io::Error::other)?;
            require_private_directory(&root)?;
            let mount = root.linux_mount_id().map_err(io::Error::other)?;
            ancestry.push((root, mount));
            if path == runtime {
                break;
            }
            path = path
                .parent()
                .ok_or_else(|| denied("missing projection runtime ancestor"))?
                .to_path_buf();
        }
        // The child must not be able to rename its own mountpoint via a
        // separately writable parent. Resolution checks all other write grants.
        let source_mount = source.linux_mount_id().map_err(io::Error::other)?;
        let target_mount = target.linux_mount_id().map_err(io::Error::other)?;
        if ancestry.iter().any(|(_, mount)| *mount != target_mount) {
            return Err(denied(
                "private Git projection target crosses a runtime mount boundary",
            ));
        }
        let fixed = ["HEAD", "config"].map(|name| {
            RegularFileBindingGuard::bind(source.path().join(name), 2 * 1024 * 1024)
                .map(Arc::new)
                .map_err(io::Error::other)
        });
        let [head, config] = fixed;
        let projection = Self {
            source,
            target,
            source_mount,
            target_mount,
            ancestry,
            fixed: [head?, config?],
        };
        projection.verify()?;
        Ok(projection)
    }

    pub(crate) fn source(&self) -> &Path {
        self.source.path()
    }
    pub(crate) fn target(&self) -> &Path {
        self.target.path()
    }

    pub(super) fn fixed_bindings(&self) -> impl Iterator<Item = (PathBuf, PathBuf)> + '_ {
        ["HEAD", "config"]
            .into_iter()
            .map(|name| (self.source().join(name), self.target().join(name)))
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        self.source
            .verify_linux_mount_id(self.source_mount)
            .map_err(io::Error::other)?;
        self.target
            .verify_linux_mount_id(self.target_mount)
            .map_err(io::Error::other)?;
        require_private_directory(&self.source)?;
        for (root, mount) in &self.ancestry {
            root.verify_linux_mount_id(*mount)
                .map_err(io::Error::other)?;
            require_private_directory(root)?;
        }
        if !self.target.is_empty().map_err(io::Error::other)? {
            return Err(denied("private Git projection target is not empty"));
        }
        for file in &self.fixed {
            file.verify().map_err(io::Error::other)?;
        }
        self.verify_source_tree()
    }

    fn verify_source_tree(&self) -> io::Result<()> {
        // Descriptor-relative walk retains openat2/NO_XDEV checks even for
        // same-device bind mounts. Do not replace this with a pathname walk.
        let entries = BoundedTreeWalker::walk(
            self.source(),
            BoundedTreeWalkLimits {
                max_depth: 128,
                max_entries: MAX_SANDBOX_ENTRY_SCAN,
                max_path_bytes: 4096,
                max_total_path_bytes: 16 * 1024 * 1024,
                max_duration: Duration::from_secs(10),
                same_device: true,
            },
        )
        .map_err(io::Error::other)?;
        let uid = effective_uid();
        for entry in entries {
            if !matches!(
                entry.kind,
                BoundedTreeEntryKind::Directory | BoundedTreeEntryKind::RegularFile
            ) || (entry.kind == BoundedTreeEntryKind::RegularFile && entry.hard_link_count != 1)
                || entry.unix_mode & 0o6022 != 0
            {
                return Err(denied("private Git projection contains an unsafe entry"));
            }
            let metadata = fs::symlink_metadata(self.source().join(&entry.relative_path))?;
            if metadata.uid() != uid
                || metadata.dev() != entry.identity.device
                || metadata.ino() != entry.identity.file
                || metadata.file_type().is_symlink()
                || (metadata.is_file() && metadata.nlink() != 1)
                || metadata.mode() & 0o6022 != 0
            {
                return Err(denied(
                    "private Git projection entry changed or has unsafe ownership",
                ));
            }
        }
        self.source
            .verify_linux_mount_id(self.source_mount)
            .map_err(io::Error::other)
    }

    pub(super) fn mount_checks(&self) -> io::Result<Vec<SandboxMountCheck>> {
        self.verify()?;
        let mut checks = vec![SandboxMountCheck {
            path: self.target().to_path_buf(),
            device: self.source.identity().device,
            inode: self.source.identity().file,
            access: SandboxMountAccess::ReadWrite,
            optional: false,
        }];
        for ((_, target), fixed) in self.fixed_bindings().zip(&self.fixed) {
            checks.push(SandboxMountCheck {
                path: target,
                device: fixed.identity().device,
                inode: fixed.identity().file,
                access: SandboxMountAccess::ReadOnly,
                optional: false,
            });
        }
        Ok(checks)
    }
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    unsafe { libc::geteuid() }
}

fn require_private_directory(root: &SafeRoot) -> io::Result<()> {
    root.verify().map_err(io::Error::other)?;
    let metadata = fs::symlink_metadata(root.path())?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != effective_uid()
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(denied(
            "private Git projection requires owner-private directories",
        ));
    }
    Ok(())
}

pub(super) fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

pub(super) fn validate_boundaries(
    projections: &[WritablePrivateGitProjection],
    hidden: &[PathBuf],
    ordinary: &[PathBuf],
) -> io::Result<()> {
    if projections.len() > MAX_SANDBOX_PATHS_PER_CLASS {
        return Err(denied(
            "private Git projection vector exceeds its safety bound",
        ));
    }
    for (i, projection) in projections.iter().enumerate() {
        projection.verify()?;
        if !hidden
            .iter()
            .any(|p| p != projection.source() && projection.source().starts_with(p))
            || hidden
                .iter()
                .any(|p| p.starts_with(projection.source()) || overlaps(p, projection.target()))
            || ordinary
                .iter()
                .any(|p| overlaps(p, projection.source()) || overlaps(p, projection.target()))
        {
            return Err(denied(
                "private Git projection lacks its source mask or overlaps sandbox boundaries",
            ));
        }
        for other in &projections[..i] {
            if [projection.source(), projection.target()].iter().any(|p| {
                [other.source(), other.target()]
                    .iter()
                    .any(|q| overlaps(p, q))
            }) {
                return Err(denied("private Git projection capabilities overlap"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    static TEST_RUNTIME_ROOT: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}
fn runtime_root() -> io::Result<PathBuf> {
    #[cfg(test)]
    if let Some(root) = TEST_RUNTIME_ROOT.with(|r| r.borrow().clone()) {
        return Ok(root);
    }
    trusted_linux_runtime_root()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Fixture {
        _temp: tempfile::TempDir,
        previous_runtime: Option<PathBuf>,
        runtime: PathBuf,
        authority: PathBuf,
        source: PathBuf,
        target: PathBuf,
        workspace: PathBuf,
    }

    fn private_dir(path: &Path) -> io::Result<()> {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }
    fn private_file(path: &Path, contents: &str) -> io::Result<()> {
        fs::write(path, contents)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }

    impl Fixture {
        fn new() -> io::Result<Self> {
            let temp = tempfile::tempdir()?;
            let base = fs::canonicalize(temp.path())?;
            let runtime = base.join("runtime");
            let authority = base.join("authority");
            let source = authority.join("mars-private-git-v1");
            let carrier = runtime.join("view");
            let target = carrier.join("git");
            let workspace = base.join("workspace");
            for path in [&runtime, &authority, &source, &carrier, &target, &workspace] {
                private_dir(path)?;
            }
            private_file(&source.join("HEAD"), "ref: refs/heads/mars-managed-child\n")?;
            private_file(&source.join("config"), "[core]\n\tbare = false\n")?;
            private_file(&source.join("index"), "private index")?;
            private_dir(&source.join("objects"))?;
            private_file(&authority.join("secret-key"), "not projected")?;
            private_dir(&authority.join("neighbor"))?;
            let previous_runtime =
                TEST_RUNTIME_ROOT.with(|slot| slot.replace(Some(runtime.clone())));
            Ok(Self {
                _temp: temp,
                previous_runtime,
                runtime,
                authority,
                source,
                target,
                workspace,
            })
        }

        fn projection(&self) -> io::Result<WritablePrivateGitProjection> {
            WritablePrivateGitProjection::new(
                SafeRoot::open_existing(&self.source).map_err(io::Error::other)?,
                SafeRoot::open_existing(&self.target).map_err(io::Error::other)?,
            )
        }

        fn resolve(
            &self,
            projection: WritablePrivateGitProjection,
        ) -> io::Result<ResolvedSystemdSandbox> {
            let profile = StrictOfflineWorkspaceProfile::read_only(&self.workspace)
                .with_hidden_root(&self.authority)
                .with_writable_private_git_projection(projection);
            let spec = ProcessSpec::direct(
                "private Git projection",
                "true",
                Vec::<OsString>::new(),
                &self.workspace,
                1024,
            )
            .with_side_effect_confinement(
                SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
            );
            resolve_systemd_sandbox(&spec)?.ok_or_else(|| io::Error::other("missing sandbox"))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            TEST_RUNTIME_ROOT.with(|slot| {
                slot.replace(self.previous_runtime.take());
            });
        }
    }

    #[test]
    fn separated_private_git_uses_source_identity_and_preserves_authority_masks() -> io::Result<()>
    {
        let fixture = Fixture::new()?;
        let projection = fixture.projection()?;
        assert_ne!(projection.source(), projection.target());
        let sandbox = fixture.resolve(projection)?;
        assert!(sandbox.hidden_roots.contains(&fixture.authority));
        assert!(sandbox.visible_read_write_roots.is_empty());
        assert!(sandbox.writable_artifact_roots.is_empty());
        assert!(sandbox.visible_read_only_files.is_empty());
        assert_eq!(
            sandbox.effective_path_access(&fixture.target.join("index"))?,
            Some(SandboxMountAccess::ReadWrite)
        );
        assert_eq!(
            sandbox.effective_path_access(&fixture.target.join("HEAD"))?,
            Some(SandboxMountAccess::ReadOnly)
        );
        assert_eq!(
            sandbox.effective_path_access(&fixture.target.join("config"))?,
            Some(SandboxMountAccess::ReadOnly)
        );
        assert_eq!(
            sandbox.effective_host_path_access(&fixture.source.join("index"))?,
            Some(SandboxMountAccess::ReadWrite)
        );
        assert_eq!(
            sandbox.effective_host_path_access(&fixture.authority.join("secret-key"))?,
            None
        );
        let check = sandbox
            .mount_checks
            .iter()
            .find(|c| c.path == fixture.target)
            .unwrap();
        let source = fs::metadata(&fixture.source)?;
        let placeholder = fs::metadata(&fixture.target)?;
        assert_eq!((check.device, check.inode), (source.dev(), source.ino()));
        assert_ne!(check.inode, placeholder.ino());
        for name in ["HEAD", "config"] {
            let check = sandbox
                .mount_checks
                .iter()
                .find(|c| c.path == fixture.target.join(name))
                .unwrap();
            assert_eq!(check.access, SandboxMountAccess::ReadOnly);
            assert_eq!(check.inode, fs::metadata(fixture.source.join(name))?.ino());
        }
        // New neighboring authority after resolution remains behind the same
        // required ancestor mask; no enumeration of that parent is authorized.
        private_dir(&fixture.authority.join("late-neighbor"))?;
        sandbox.verify_path_identities()?;
        Ok(())
    }

    fn emitted_path_properties(
        sandbox: &ResolvedSystemdSandbox,
        runtime: &Path,
    ) -> BTreeMap<String, String> {
        let mut command = Command::new("systemd-run");
        apply_systemd_sandbox_properties(&mut command, sandbox, runtime);
        let names = [
            "BindPaths",
            "ReadWritePaths",
            "BindReadOnlyPaths",
            "ReadOnlyPaths",
            "InaccessiblePaths",
        ];
        let mut properties = BTreeMap::<String, String>::new();
        for argument in command.get_args() {
            if let Some((name, value)) = argument
                .to_str()
                .unwrap()
                .strip_prefix("--property=")
                .and_then(|property| property.split_once('='))
            {
                if names.contains(&name) {
                    let entry = properties.entry(name.to_string()).or_default();
                    if !entry.is_empty() {
                        entry.push(' ');
                    }
                    entry.push_str(value);
                }
            }
        }
        // The runner adds its private runtime bind separately from this helper.
        for name in ["BindPaths", "ReadWritePaths"] {
            let entry = properties.entry(name.to_string()).or_default();
            if !entry
                .split_whitespace()
                .any(|p| p == runtime.to_str().unwrap())
            {
                entry.push(' ');
                entry.push_str(runtime.to_str().unwrap());
            }
        }
        properties
    }

    #[test]
    fn exact_projection_bindings_reject_remap_missing_masks_and_writable_fixed_files(
    ) -> io::Result<()> {
        let fixture = Fixture::new()?;
        let sandbox = fixture.resolve(fixture.projection()?)?;
        let runtime = fixture.runtime.join("unit-runtime");
        let exact = emitted_path_properties(&sandbox, &runtime);
        verify_exact_systemd_path_properties(&sandbox, &exact, &runtime)?;
        let pair = format!("{}:{}", fixture.source.display(), fixture.target.display());
        assert!(exact["BindPaths"].split_whitespace().any(|p| p == pair));
        assert!(!exact["ReadWritePaths"]
            .split_whitespace()
            .any(|p| p == fixture.source.to_str().unwrap()));
        for name in [
            "BindPaths",
            "ReadWritePaths",
            "BindReadOnlyPaths",
            "ReadOnlyPaths",
            "InaccessiblePaths",
        ] {
            let mut missing = exact.clone();
            missing.insert(name.into(), String::new());
            assert!(
                verify_exact_systemd_path_properties(&sandbox, &missing, &runtime).is_err(),
                "missing {name}"
            );
            let mut extra = exact.clone();
            extra.get_mut(name).unwrap().push_str(" /unexpected");
            assert!(
                verify_exact_systemd_path_properties(&sandbox, &extra, &runtime).is_err(),
                "extra {name}"
            );
        }
        let mut remapped = exact.clone();
        remapped.insert(
            "BindPaths".into(),
            exact["BindPaths"].replace(
                &pair,
                &format!(
                    "{}:{}",
                    fixture.authority.display(),
                    fixture.target.display()
                ),
            ),
        );
        assert!(verify_exact_systemd_path_properties(&sandbox, &remapped, &runtime).is_err());
        let mut writable_head = exact;
        writable_head
            .get_mut("ReadWritePaths")
            .unwrap()
            .push_str(&format!(" {}/HEAD", fixture.target.display()));
        assert!(verify_exact_systemd_path_properties(&sandbox, &writable_head, &runtime).is_err());
        Ok(())
    }

    #[test]
    fn projection_requires_hidden_source_and_rejects_all_boundary_collisions() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let projection = fixture.projection()?;
        let masks = vec![fixture.authority.clone()];
        assert!(validate_boundaries(std::slice::from_ref(&projection), &[], &[]).is_err());
        assert!(validate_boundaries(
            std::slice::from_ref(&projection),
            std::slice::from_ref(&fixture.source),
            &[],
        )
        .is_err());
        for path in [
            fixture.source.clone(),
            fixture.source.join("objects"),
            fixture.authority.clone(),
            fixture.target.clone(),
            fixture.target.join("index"),
            fixture.target.parent().unwrap().to_path_buf(),
        ] {
            assert!(
                validate_boundaries(std::slice::from_ref(&projection), &masks, &[path]).is_err()
            );
        }
        for path in [
            fixture.target.clone(),
            fixture.target.join("future"),
            fixture.runtime.clone(),
            fixture.source.join("config"),
        ] {
            let mut hidden = masks.clone();
            hidden.push(path);
            assert!(validate_boundaries(std::slice::from_ref(&projection), &hidden, &[]).is_err());
        }
        assert!(validate_boundaries(&[projection.clone(), projection], &masks, &[]).is_err());
        Ok(())
    }

    #[test]
    fn minimized_source_ancestor_mask_cannot_erase_a_protected_source_descendant() -> io::Result<()>
    {
        let fixture = Fixture::new()?;
        let profile = StrictOfflineWorkspaceProfile::read_only(&fixture.workspace)
            .with_hidden_root(&fixture.authority)
            .with_hidden_root(fixture.source.join("future-private-key"))
            .with_writable_private_git_projection(fixture.projection()?);
        let spec = ProcessSpec::direct(
            "protected source descendant",
            "true",
            Vec::<OsString>::new(),
            &fixture.workspace,
            1024,
        )
        .with_side_effect_confinement(
            SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
        );
        let error = resolve_systemd_sandbox(&spec)
            .err()
            .expect("source descendant mask must survive minimization");
        assert!(error.to_string().contains("overlaps sandbox boundaries"));
        Ok(())
    }

    #[test]
    fn projection_rejects_same_source_at_another_target_and_target_at_another_source(
    ) -> io::Result<()> {
        let fixture = Fixture::new()?;
        let projection = fixture.projection()?;
        let other_target = fixture.runtime.join("other-target");
        private_dir(&other_target)?;
        let other = WritablePrivateGitProjection::new(
            SafeRoot::open_existing(&fixture.source).map_err(io::Error::other)?,
            SafeRoot::open_existing(&other_target).map_err(io::Error::other)?,
        )?;
        assert!(validate_boundaries(
            &[projection.clone(), other],
            std::slice::from_ref(&fixture.authority),
            &[]
        )
        .is_err());
        let parent = fixture.authority.join("other");
        private_dir(&parent)?;
        let other_source = parent.join("mars-private-git-v1");
        private_dir(&other_source)?;
        for name in ["HEAD", "config"] {
            private_file(&other_source.join(name), "fixed")?;
        }
        let other = WritablePrivateGitProjection::new(
            SafeRoot::open_existing(&other_source).map_err(io::Error::other)?,
            SafeRoot::open_existing(&fixture.target).map_err(io::Error::other)?,
        )?;
        assert!(validate_boundaries(
            &[projection, other],
            std::slice::from_ref(&fixture.authority),
            &[],
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn projection_refuses_parent_sources_same_path_and_unsafe_target_ancestry() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let root = |path: &Path| SafeRoot::open_existing(path).map_err(io::Error::other);
        assert!(
            WritablePrivateGitProjection::new(root(&fixture.source)?, root(&fixture.source)?)
                .is_err()
        );
        assert!(WritablePrivateGitProjection::new(
            root(&fixture.authority)?,
            root(&fixture.target)?
        )
        .is_err());
        let outside = fixture.workspace.join("alias");
        private_dir(&outside)?;
        assert!(
            WritablePrivateGitProjection::new(root(&fixture.source)?, root(&outside)?).is_err()
        );
        fs::set_permissions(
            fixture.target.parent().unwrap(),
            fs::Permissions::from_mode(0o755),
        )?;
        assert!(fixture.projection().is_err());
        fs::set_permissions(
            fixture.target.parent().unwrap(),
            fs::Permissions::from_mode(0o700),
        )?;
        let link = fixture.runtime.join("symlink-parent");
        symlink(fixture.target.parent().unwrap(), &link)?;
        assert!(SafeRoot::open_existing(link.join("git")).is_err());
        private_file(
            &fixture.target.join("unexpected"),
            "no replacement of populated trees",
        )?;
        assert!(fixture.projection().is_err());
        Ok(())
    }

    #[test]
    fn pre_release_rejects_replaced_source_target_and_carrier() -> io::Result<()> {
        for replace in ["source", "target", "carrier"] {
            let fixture = Fixture::new()?;
            let sandbox = fixture.resolve(fixture.projection()?)?;
            let path = match replace {
                "source" => fixture.source.clone(),
                "target" => fixture.target.clone(),
                _ => fixture.target.parent().unwrap().to_path_buf(),
            };
            let saved = path.with_extension("saved");
            fs::rename(&path, &saved)?;
            private_dir(&path)?;
            assert!(
                sandbox.verify_path_identities().is_err(),
                "replaced {replace}"
            );
        }
        Ok(())
    }

    #[test]
    fn pre_release_rejects_fixed_content_replacement_modes_and_mount_rebinding() -> io::Result<()> {
        for name in ["HEAD", "config"] {
            let fixture = Fixture::new()?;
            let projection = fixture.projection()?;
            private_file(&fixture.source.join(name), "changed fixed policy")?;
            assert!(projection.verify().is_err(), "modified {name}");
        }
        for name in ["HEAD", "config"] {
            let fixture = Fixture::new()?;
            let projection = fixture.projection()?;
            let path = fixture.source.join(name);
            let contents = fs::read_to_string(&path)?;
            fs::rename(&path, path.with_extension("saved"))?;
            private_file(&path, &contents)?;
            assert!(projection.verify().is_err(), "replaced {name}");
        }
        let fixture = Fixture::new()?;
        let projection = fixture.projection()?;
        fs::set_permissions(&fixture.source, fs::Permissions::from_mode(0o755))?;
        assert!(projection.verify().is_err());
        fs::set_permissions(&fixture.source, fs::Permissions::from_mode(0o700))?;
        let mut rebound = projection.clone();
        rebound.source_mount = rebound.source_mount.wrapping_add(1);
        assert!(rebound.verify().is_err());
        let mut rebound = projection;
        rebound.target_mount = rebound.target_mount.wrapping_add(1);
        assert!(rebound.verify().is_err());
        Ok(())
    }

    #[test]
    fn source_scan_rejects_symlinks_external_hardlinks_and_special_files_before_release(
    ) -> io::Result<()> {
        for kind in ["symlink", "hardlink", "fifo", "writable-mode"] {
            let fixture = Fixture::new()?;
            let sandbox = fixture.resolve(fixture.projection()?)?;
            let path = fixture.source.join("unsafe");
            match kind {
                "symlink" => symlink(fixture.authority.join("secret-key"), &path)?,
                "hardlink" => fs::hard_link(fixture.authority.join("secret-key"), &path)?,
                "fifo" => {
                    use std::os::unix::ffi::OsStrExt;
                    let path_c = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
                    // SAFETY: path_c is a live NUL-terminated pathname and mode is valid.
                    if unsafe { libc::mkfifo(path_c.as_ptr(), 0o600) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                _ => {
                    private_file(&path, "unsafe mode")?;
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
                }
            }
            assert!(
                sandbox.verify_path_identities().is_err(),
                "unsafe source {kind}"
            );
        }
        Ok(())
    }

    fn write_report(
        path: &Path,
        checks: &[SandboxMountCheck],
        corrupt: Option<(usize, u64, u64, &str)>,
    ) -> io::Result<()> {
        let mut text = String::from(
            "security 0000000000000000 0000000000000000 0000000000000000 0000000000000000 1 2\n",
        );
        for (i, check) in checks.iter().enumerate() {
            let (device, inode, access) = match corrupt {
                Some((index, device, inode, access)) if index == i => (device, inode, access),
                _ => (
                    check.device,
                    check.inode,
                    if check.access == SandboxMountAccess::ReadOnly {
                        "ro"
                    } else {
                        "rw"
                    },
                ),
            };
            text.push_str(&format!("mounted {device} {inode} {access}\n"));
        }
        private_file(path, &text)
    }

    #[test]
    fn mount_report_requires_source_inode_and_readonly_fixed_overlays() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let projection = fixture.projection()?;
        let checks = projection.mount_checks()?;
        let report = fixture.runtime.join("report");
        write_report(&report, &checks, None)?;
        verify_sandbox_mount_report(&report, &checks)?;
        let placeholder = fs::metadata(&fixture.target)?;
        write_report(
            &report,
            &checks,
            Some((0, placeholder.dev(), placeholder.ino(), "rw")),
        )?;
        assert!(verify_sandbox_mount_report(&report, &checks).is_err());
        for i in 0..checks.len() {
            let c = &checks[i];
            write_report(
                &report,
                &checks,
                Some((i, c.device, c.inode, if i == 0 { "ro" } else { "rw" })),
            )?;
            assert!(verify_sandbox_mount_report(&report, &checks).is_err());
            write_report(&report, &checks, Some((i, c.device, c.inode, "ro,rw")))?;
            assert!(verify_sandbox_mount_report(&report, &checks).is_err());
        }
        Ok(())
    }

    #[test]
    fn projected_source_mount_alias_to_protected_tree_is_rejected() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let mut sandbox = fixture.resolve(fixture.projection()?)?;
        let protected = fixture.workspace.parent().unwrap().join("protected");
        private_dir(&protected)?;
        sandbox.visible_read_only_roots.push(protected.clone());
        let entries = vec![
            SandboxMountInfo {
                mount_id: 1,
                device_major: 8,
                device_minor: 1,
                root: PathBuf::from("/"),
                mount_point: PathBuf::from("/"),
            },
            SandboxMountInfo {
                mount_id: 2,
                device_major: 8,
                device_minor: 1,
                root: fixture.source.clone(),
                mount_point: protected,
            },
        ];
        assert!(verify_sandbox_mount_alias_conflicts(&sandbox, &entries).is_err());
        Ok(())
    }

    #[test]
    fn private_unit_runtime_cannot_make_projection_carrier_writable() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let mut sandbox = fixture.resolve(fixture.projection()?)?;
        assert!(sandbox
            .add_private_runtime_root(fixture.target.parent().unwrap())
            .is_err());
        let unit = fixture.runtime.join("unit");
        private_dir(&unit)?;
        sandbox.add_private_runtime_root(&unit)?;
        Ok(())
    }

    #[test]
    fn legacy_same_path_writable_artifact_behavior_is_unchanged() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let artifacts = fixture.workspace.parent().unwrap().join("artifacts");
        private_dir(&artifacts)?;
        let profile = StrictOfflineWorkspaceProfile::read_only(&fixture.workspace)
            .with_writable_artifact_root(&artifacts);
        let spec = ProcessSpec::direct(
            "legacy writable artifact",
            "true",
            Vec::<OsString>::new(),
            &fixture.workspace,
            1024,
        )
        .with_side_effect_confinement(
            SideEffectConfinementProfile::StrictOfflineWorkspace(profile),
        );
        let sandbox = resolve_systemd_sandbox(&spec)?.unwrap();
        assert!(sandbox.writable_private_git_projections.is_empty());
        assert_eq!(sandbox.writable_artifact_roots, vec![artifacts.clone()]);
        let properties = emitted_path_properties(&sandbox, &fixture.runtime.join("unit"));
        assert!(properties["BindPaths"]
            .split_whitespace()
            .any(|p| p == artifacts.to_str().unwrap()));
        assert!(!properties["BindPaths"]
            .split_whitespace()
            .any(|p| p.contains(':')));
        Ok(())
    }
}
