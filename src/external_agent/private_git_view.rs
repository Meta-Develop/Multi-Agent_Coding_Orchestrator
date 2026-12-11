//! Authenticated physical private Git storage and a disposable child pathname.
//! The runtime carrier never contains durable Git data or authority descriptors.

use super::*;
use crate::{process_runner::WritablePrivateGitProjection, safe_state::SafeRoot};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize},
    Arc, Mutex,
};

#[derive(Debug)]
struct Carrier {
    runtime: SafeRoot,
    root: SafeRoot,
    reservations: Mutex<Option<(ReservedDirectory, ReservedDirectory)>>,
    preserve: AtomicBool,
    active: AtomicUsize,
    uncertain: AtomicBool,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        if self.preserve.load(Ordering::SeqCst)
            || self.active.load(Ordering::SeqCst) != 0
            || self.uncertain.load(Ordering::SeqCst)
        {
            tracing::warn!(path = %self.root.path().display(), "preserved private Git view carrier: child quiescence is unverified");
            return;
        }
        let Ok(reservations) = self.reservations.get_mut() else {
            return;
        };
        let Some((carrier, target)) = reservations.take() else {
            return;
        };
        // Remove only our identity-bound empty scaffolding. Unexpected entries,
        // replacement, or a surviving mount retain it; never recursively delete.
        if carrier.verify(&self.runtime).is_err()
            || target.verify(&self.root).is_err()
            || self
                .root
                .remove_empty_reserved_direct_child_directory(target)
                .is_err()
        {
            return;
        }
        let _ = self
            .runtime
            .remove_empty_reserved_direct_child_directory(carrier);
    }
}

#[derive(Debug, Clone)]
pub(super) struct ManagedChildGitView {
    storage: ManagedChildGitStorageBinding,
    masks: Arc<crate::repository_state::ConfinementStateBinding>,
    projection: WritablePrivateGitProjection,
    carrier: Arc<Carrier>,
}

impl PartialEq for ManagedChildGitView {
    fn eq(&self, other: &Self) -> bool {
        self.storage == other.storage
            && self.projection == other.projection
            && self.masks.hidden_roots() == other.masks.hidden_roots()
    }
}
impl Eq for ManagedChildGitView {}

impl ManagedChildGitView {
    pub(super) fn new(
        git: &ManagedWorktreeGitMetadata,
        hidden: &[PathBuf],
        output: Option<&Path>,
    ) -> Result<Self> {
        git.storage_binding.verify()?;
        let storage = &git.storage_binding;
        let context = storage
            .external
            .as_ref()
            .context("private Git view requires an external registered worktree")?;
        context.revalidate()?;
        let repository = crate::git_repository::open(storage.workspace.path())?;
        let masks = Arc::new(crate::repository_state::ConfinementStateBinding::bind(
            &repository,
        )?);
        if masks
            .hidden_roots()
            .iter()
            .any(|root| !hidden.contains(root))
        {
            bail!("private Git view is missing a complete physical account-domain mask");
        }
        if storage.private.path() != storage.parent.path().join(MANAGED_CHILD_PRIVATE_GIT_DIR)
            || git.private_git_dir != storage.private.path()
            || git.private_object_dir != storage.private_objects.path()
        {
            bail!("private Git projection source is not the exact registered private Git child");
        }
        let child = storage
            .parent
            .bind_existing_direct_child_directory(MANAGED_CHILD_PRIVATE_GIT_DIR)?;
        if child.identity() != storage.private.identity() {
            bail!("private Git source changed before projection authorization");
        }
        child.verify(&storage.parent)?;
        if !hidden
            .iter()
            .any(|root| storage.private.path() != root && storage.private.path().starts_with(root))
        {
            bail!("private Git projection must retain a complete physical authority mask");
        }
        let runtime =
            SafeRoot::open_existing(crate::process_runner::trusted_linux_runtime_root()?)?;
        let carrier = runtime.reserve_random_direct_child_directory("mars-private-git-view")?;
        let root = SafeRoot::open_existing(carrier.path())?;
        let target = root.reserve_direct_child_directory("git")?;
        let target_root = SafeRoot::open_existing(target.path())?;
        let carrier = Arc::new(Carrier {
            runtime,
            root,
            reservations: Mutex::new(Some((carrier, target))),
            preserve: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            uncertain: AtomicBool::new(false),
        });
        let overlaps = |path: &Path| {
            target_root.path().starts_with(path) || path.starts_with(target_root.path())
        };
        if hidden.iter().any(|path| overlaps(path))
            || overlaps(storage.workspace.path())
            || overlaps(storage.common.path())
            || output.is_some_and(overlaps)
        {
            bail!("private Git child view overlaps workspace, output, or hidden authority");
        }
        let projection = WritablePrivateGitProjection::new(storage.private.clone(), target_root)?;
        let view = Self {
            storage: storage.clone(),
            masks,
            projection,
            carrier,
        };
        view.verify(git)?;
        Ok(view)
    }

    pub(super) fn verify(&self, git: &ManagedWorktreeGitMetadata) -> Result<()> {
        git.storage_binding.verify()?;
        self.storage.verify()?;
        self.masks.verify()?;
        if self.storage != git.storage_binding || self.projection.source() != git.private_git_dir {
            bail!("private Git child view belongs to another storage binding");
        }
        let reservations = self
            .carrier
            .reservations
            .lock()
            .map_err(|_| anyhow::anyhow!("private Git carrier lock is poisoned"))?;
        let (carrier, target) = reservations
            .as_ref()
            .context("private Git carrier was released")?;
        carrier.verify(&self.carrier.runtime)?;
        target.verify(&self.carrier.root)?;
        if target.path() != self.projection.target() {
            bail!("private Git child target changed");
        }
        Ok(())
    }

    pub(super) fn git_dir(&self) -> &Path {
        self.projection.target()
    }
    pub(super) fn object_dir(&self) -> PathBuf {
        self.git_dir().join("objects")
    }
    pub(super) fn projection(&self) -> WritablePrivateGitProjection {
        self.projection.clone()
    }
    pub(super) fn before_launch(&self) {
        self.carrier.active.fetch_add(1, Ordering::SeqCst);
        self.carrier.preserve.store(true, Ordering::SeqCst);
    }
    pub(super) fn record_quiescence(&self, verified: bool) {
        if !verified {
            self.carrier.uncertain.store(true, Ordering::SeqCst);
        }
        let _ = self
            .carrier
            .active
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |active| {
                active.checked_sub(1)
            });
        self.carrier.preserve.store(
            self.carrier.active.load(Ordering::SeqCst) != 0
                || self.carrier.uncertain.load(Ordering::SeqCst),
            Ordering::SeqCst,
        );
    }
    pub(super) fn begin_use(&self) -> ViewUse<'_> {
        self.before_launch();
        ViewUse {
            view: self,
            settled: false,
        }
    }
}

/// Unknown outcomes (including a return/panic before result handling) are
/// sticky across all probes and the target. A later clean use cannot erase one.
pub(super) struct ViewUse<'a> {
    view: &'a ManagedChildGitView,
    settled: bool,
}
impl ViewUse<'_> {
    pub(super) fn settle(mut self, verified_empty_or_never_spawned: bool) {
        self.view.record_quiescence(verified_empty_or_never_spawned);
        self.settled = true;
    }
}
impl Drop for ViewUse<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.view.record_quiescence(false);
        }
    }
}
