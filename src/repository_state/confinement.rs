//! One existing-only inventory for confinement, including roots not yet created.
//! Mask the whole external domain, not just this repository's namespace: sibling
//! namespaces and the registration key are equally private.

use super::*;
use crate::machine_global::REPOSITORY_STATE_REGISTRY_BASENAME;
use crate::process_runner::StrictOfflineWorkspaceProfile;

#[derive(Debug)]
enum DirectoryPin {
    Present(SafeRoot),
    Absent { parent: SafeRoot, child: PathBuf },
}

impl DirectoryPin {
    fn bind(path: &Path) -> Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(Self::Present(SafeRoot::open_existing(path)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut missing = path;
                loop {
                    let parent = missing.parent().context("mask has no directory parent")?;
                    match fs::symlink_metadata(parent) {
                        Ok(_) => {
                            let parent = SafeRoot::open_existing(parent)?;
                            let child = PathBuf::from(
                                missing.file_name().context("mask has no child name")?,
                            );
                            parent.ensure_direct_child_absent(&child)?;
                            return Ok(Self::Absent { parent, child });
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            missing = parent;
                        }
                        Err(error) => return Err(error).context("cannot bind absent mask parent"),
                    }
                }
            }
            Err(error) => Err(error).context("cannot inspect control-state mask"),
        }
    }

    fn verify(&self) -> Result<()> {
        match self {
            Self::Present(root) => root.verify(),
            Self::Absent { parent, child } => {
                parent.verify()?;
                parent.ensure_direct_child_absent(child)
            }
        }
    }

    fn mask_root(&self) -> &SafeRoot {
        match self {
            Self::Present(root) => root,
            // An optional mask of the missing child would disappear at launch.
            // Mask the existing carrier instead, including future children.
            Self::Absent { parent, .. } => parent,
        }
    }

    fn needs_registry_projection(&self) -> bool {
        // Its parent is the account home and may contain the workspace. The
        // Linux backend projects public inputs over a read-only private carrier
        // instead of masking that parent or creating the missing registry.
        cfg!(target_os = "linux")
            && matches!(self, Self::Absent { child, .. }
                if child == Path::new(REPOSITORY_STATE_REGISTRY_BASENAME))
    }
}

/// Retained identity evidence, never authority to expose a state directory.
#[derive(Debug)]
pub(crate) struct ConfinementStateBinding {
    common: SafeRoot,
    worktree: SafeRoot,
    git: SafeRoot,
    selection: Option<RepositoryStateSelection>,
    context: Option<RepositoryStateContext>,
    pins: Vec<DirectoryPin>,
    hidden: Vec<PathBuf>,
    hook_metadata: Option<SafeRoot>,
    state_identity: Option<FileIdentity>,
    #[cfg(target_os = "linux")]
    mounts: Vec<(SafeRoot, u64)>,
}

impl ConfinementStateBinding {
    pub(crate) fn bind(repo: &Repository) -> Result<Self> {
        let (common, worktree) = repository_directories(repo)?;
        let git = SafeRoot::open_existing(fs::canonicalize(repo.path())?)?;
        let selection = control_selection(common.path())?;
        let context = RepositoryStateContext::open_existing(repo, selection.as_ref())?;
        // Preserve the legacy review boundary's same-device child checks.
        if common.direct_child_exists("maco")? {
            let mars = common.bind_existing_managed_direct_child_directory("maco")?;
            let mars = SafeRoot::open_existing(mars.path())?;
            if mars.direct_child_exists("state")? {
                mars.bind_existing_managed_direct_child_directory("state")?
                    .verify(&mars)?;
            }
        }
        let mut hidden = vec![
            common.path().join("maco"),
            common.path().join("maco/state"),
            common.path().join("maco-state-migration-v1"),
        ];
        let hook_metadata = crate::worktree::public_worktree_guard_metadata(common.path())?
            .map(SafeRoot::open_existing)
            .transpose()?;
        if let Some(selection) = &selection {
            selection.revalidate()?;
            if let Some(root) = selection.root() {
                // A missing unbound root still needs an absent-path mask. A
                // missing completed root has already failed open_existing.
                if let Some(root) = existing_control_root(root)? {
                    root.verify()?;
                }
                hidden.push(root.to_path_buf());
                hidden.push(selection.registry_path()?);
                // Mask the directory, so replacement config files cannot leak
                // the root or binding through an otherwise visible parent.
                let config = selection.config_path();
                hidden.push(
                    config
                        .parent()
                        .context("config has no parent")?
                        .to_path_buf(),
                );
            }
        }
        hidden.extend(account_masks(selection.as_ref())?);
        hidden.sort();
        hidden.dedup();
        let pins = hidden
            .iter()
            .map(|path| DirectoryPin::bind(path))
            .collect::<Result<Vec<_>>>()?;
        hidden.extend(pins.iter().filter_map(|pin| {
            // Git readers need the common directory itself. The confinement
            // backend projects its existing public entries over a private
            // read-only carrier when a hidden child is absent. A read-only
            // host bind alone would still reveal later host-side creations.
            match pin {
                pin if pin.needs_registry_projection() => None,
                DirectoryPin::Absent { parent, child }
                    if parent.path() == common.path()
                        && matches!(child.to_str(), Some("maco" | "maco-state-migration-v1")) =>
                {
                    None
                }
                _ => Some(pin.mask_root().path().to_path_buf()),
            }
        }));
        hidden.sort();
        hidden.dedup();
        #[cfg(target_os = "linux")]
        let mounts = [&common, &worktree, &git]
            .into_iter()
            .chain(pins.iter().map(|pin| match pin {
                DirectoryPin::Present(root) => root,
                DirectoryPin::Absent { parent, .. } => parent,
            }))
            .map(|root| Ok((root.clone(), root.linux_mount_id()?)))
            .collect::<Result<_>>()?;
        let state_identity = context
            .as_ref()
            .map(|context| SafeRoot::open_existing(context.shared_state_path()))
            .transpose()?
            .map(|root| root.identity().clone());
        let binding = Self {
            common,
            worktree,
            git,
            selection,
            context,
            pins,
            hidden,
            hook_metadata,
            state_identity,
            #[cfg(target_os = "linux")]
            mounts,
        };
        binding.verify()?;
        Ok(binding)
    }

    pub(crate) fn verify(&self) -> Result<()> {
        self.common.verify()?;
        self.worktree.verify()?;
        self.git.verify()?;
        if let Some(root) = &self.hook_metadata {
            root.verify()?;
        }
        if crate::worktree::public_worktree_guard_metadata(self.common.path())?.as_deref()
            != self.hook_metadata.as_ref().map(SafeRoot::path)
        {
            bail!("worktree guard metadata changed during confinement");
        }
        #[cfg(target_os = "linux")]
        for (root, mount) in &self.mounts {
            root.verify_linux_mount_id(*mount)?;
        }
        for pin in &self.pins {
            pin.verify()?;
        }
        if let Some(selection) = &self.selection {
            selection.revalidate()?;
        }
        let selection = control_selection(self.common.path())?;
        if selection
            .as_ref()
            .map(RepositoryStateSelection::config_authority)
            != self
                .selection
                .as_ref()
                .map(RepositoryStateSelection::config_authority)
            || selection.as_ref().and_then(RepositoryStateSelection::root)
                != self
                    .selection
                    .as_ref()
                    .and_then(RepositoryStateSelection::root)
        {
            bail!("repository control-state selection changed during confinement");
        }
        if let Some(context) = &self.context {
            context.revalidate()?;
        }
        for root in account_masks(selection.as_ref())? {
            if !self.hidden.contains(&root) {
                bail!("account control-state domains changed during confinement");
            }
        }
        let repo = crate::git_repository::open(self.worktree.path())?;
        let (common, worktree) = repository_directories(&repo)?;
        let git = SafeRoot::open_existing(fs::canonicalize(repo.path())?)?;
        if common.identity() != self.common.identity()
            || worktree.identity() != self.worktree.identity()
            || git.identity() != self.git.identity()
        {
            bail!("repository Git association changed during confinement");
        }
        Ok(())
    }

    pub(crate) fn hidden_roots(&self) -> &[PathBuf] {
        &self.hidden
    }

    pub(crate) fn has_external_selection(&self) -> bool {
        self.selection.as_ref().is_some_and(|s| s.root().is_some())
    }

    pub(crate) fn state_identity(&self) -> Option<FileIdentity> {
        self.state_identity.clone()
    }

    pub(crate) fn public_read_only_roots(&self) -> impl Iterator<Item = &Path> {
        self.hook_metadata.iter().map(SafeRoot::path)
    }
}

/// A repository can select a different registered root from its neighbors.
/// Enumerate only bounded, authenticated registration metadata, never payloads.
#[cfg(target_os = "linux")]
fn account_masks(selection: Option<&RepositoryStateSelection>) -> Result<Vec<PathBuf>> {
    use std::os::unix::ffi::OsStringExt;

    let registry = match selection {
        Some(selection) => selection.registry_path()?,
        None => crate::machine_global::repository_state_registry_path()?,
    };
    let mut masks = vec![registry.clone()];
    if let Some(authority) = existing_directory(&registry)? {
        verify_control_root(&authority)?;
        let mount = authority.linux_mount_id()?;
        read_mount_fenced(&authority, REGISTRY_LOCK, 0)?;
        let auth = RepositoryBindingAuthenticator::open(&authority, false)?;
        for name in authority.direct_child_names_bounded(4096)? {
            let Some(name) = name.to_str() else {
                bail!("invalid registration filename")
            };
            let Some(digest) = name.strip_suffix(".json") else {
                continue;
            };
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                continue;
            }
            let registration: Registration = read_authenticated(&authority, name, &auth)?;
            if name != registration_name(&registration.common)? {
                bail!("registration filename does not match its repository identity");
            }
            let root = PathBuf::from(std::ffi::OsString::from_vec(
                registration.state_root.canonical_path_bytes,
            ));
            let config = PathBuf::from(std::ffi::OsString::from_vec(
                registration.config_authority.0,
            ));
            for path in [&root, &config] {
                if !path.is_absolute()
                    || path.parent().is_none()
                    || path.components().any(|c| {
                        matches!(
                            c,
                            std::path::Component::CurDir | std::path::Component::ParentDir
                        )
                    })
                {
                    bail!("registered control-state mask is not an absolute physical path");
                }
            }
            masks.push(root);
            masks.push(
                config
                    .parent()
                    .context("registered config has no parent")?
                    .to_path_buf(),
            );
        }
        authority.verify_linux_mount_id(mount)?;
    }
    Ok(masks)
}

#[cfg(not(target_os = "linux"))]
fn account_masks(_selection: Option<&RepositoryStateSelection>) -> Result<Vec<PathBuf>> {
    Ok(Vec::new())
}

/// Non-Git workspaces still must not expose the account's registered domains.
pub(crate) fn unbound_control_masks() -> Result<Vec<PathBuf>> {
    let selection = crate::machine_global::default_repository_state_selection()?;
    let mut masks = account_masks(selection.as_ref())?;
    if let Some(selection) = &selection {
        selection.revalidate()?;
        if let Some(root) = selection.root() {
            existing_control_root(root)?;
            masks.push(root.to_path_buf());
            masks.push(
                selection
                    .config_path()
                    .parent()
                    .context("config has no parent")?
                    .to_path_buf(),
            );
        }
    }
    masks.sort();
    masks.dedup();
    let pins = masks
        .iter()
        .map(|path| DirectoryPin::bind(path))
        .collect::<Result<Vec<_>>>()?;
    for pin in pins {
        pin.verify()?;
        if !pin.needs_registry_projection() {
            masks.push(pin.mask_root().path().to_path_buf());
        }
    }
    masks.sort();
    masks.dedup();
    Ok(masks)
}

pub(crate) fn hide_control_state(
    mut profile: StrictOfflineWorkspaceProfile,
    repo: &Repository,
) -> Result<StrictOfflineWorkspaceProfile> {
    let binding = ConfinementStateBinding::bind(repo)?;
    for root in binding.hidden_roots() {
        profile = profile.with_hidden_root(root);
    }
    for root in binding.public_read_only_roots() {
        profile = profile.with_visible_read_only_root(root);
    }
    binding.verify()?;
    Ok(profile)
}
