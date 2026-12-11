//! Typed repository-state placement. External bindings support separated control
//! stores and isolated supervision. Namespace digests are locators;
//! authenticated descriptors are proof.
//!
//! One OS-account-scoped registry pins the trusted config, root, and completed
//! namespace identities. Config/XDG overrides cannot establish another domain.
//! Shared control stores retain this context throughout protected operations.
//! Bulk artifact payloads remain in the worktree; their authority lives here.

use crate::{
    artifacts::state_auth::{
        filesystem_path_bytes, random_identifier, read_mount_fenced, sha256_hex, AuthenticationTag,
        BoundStateLock, RepositoryBindingAuthenticator,
    },
    machine_global::RepositoryStateSelection,
    safe_state::{AtomicStateWriter, FileIdentity, SafeRoot},
};
use anyhow::{bail, Context, Result};
use git2::Repository;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
mod confinement;
pub(crate) use confinement::{hide_control_state, unbound_control_masks, ConfinementStateBinding};
#[cfg(all(test, target_os = "linux"))]
use tempfile::TempDir;

const VERSION: u32 = 1;
const DESCRIPTOR: &str = "repository-state-binding-v1.json";
const WORKTREE_DESCRIPTOR: &str = "worktree-state-binding-v1.json";
const REGISTRY_LOCK: &str = "repository-state-registration-v1.lock";
const MAX_DESCRIPTOR: u64 = 64 * 1024;
#[cfg(any(target_os = "linux", test))]
const MAX_MOUNTINFO: u64 = 4 * 1024 * 1024;

#[cfg(test)]
std::thread_local! {
    static COMPLETED_SHARED_VERIFICATION_HOOK: std::cell::Cell<Option<fn(&Path)>> =
        const { std::cell::Cell::new(None) };
}

/// Runtime permission is deliberately independent of whether a binding is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionGate {
    LegacyRepoLocal,
    UnsupportedUntilMigrationComplete,
}

impl ExecutionGate {
    pub fn require_runtime(self) -> Result<()> {
        match self {
            Self::LegacyRepoLocal => Ok(()),
            Self::UnsupportedUntilMigrationComplete => bail!(
                "external repository-state runtime execution is unsupported until PR-B2, PR-B3, and PR-B4 complete store, lock, confinement, and worktree lifecycle migration"
            ),
        }
    }
}

/// Exact filesystem bytes and object identity, rather than a display spelling.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryBinding {
    canonical_path_bytes: Vec<u8>,
    identity: FileIdentity,
}

impl DirectoryBinding {
    fn from_root(root: &SafeRoot) -> Self {
        Self {
            canonical_path_bytes: filesystem_path_bytes(root.path()),
            identity: root.identity().clone(),
        }
    }

    pub fn canonical_path_bytes(&self) -> &[u8] {
        &self.canonical_path_bytes
    }
    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    fn namespace(&self) -> Result<String> {
        Ok(sha256_hex(&serde_json::to_vec(self)?))
    }
}

/// Retained capabilities for external state. Paths alone confer no authority.
#[derive(Debug)]
pub struct ExternalRepositoryState {
    selection: RepositoryStateSelection,
    authority: SafeRoot,
    root: SafeRoot,
    common: SafeRoot,
    worktree: SafeRoot,
    shared: SafeRoot,
    worktrees: SafeRoot,
    per_worktree: Option<SafeRoot>,
    mounts: Vec<(SafeRoot, u64)>,
    registration: Registration,
    descriptor: BindingDescriptor,
    worktree_descriptor: Option<WorktreeDescriptor>,
    worktree_registration: Option<WorktreeRegistration>,
    migration_access: bool,
}

/// External mode never initializes or falls back to `C/maco/state`.
#[derive(Debug)]
pub enum RepositoryStateContext {
    LegacyRepoLocal {
        common_binding: DirectoryBinding,
        worktree_binding: DirectoryBinding,
        common: SafeRoot,
        worktree: SafeRoot,
    },
    External {
        root: Box<ExternalRepositoryState>,
        common_binding: DirectoryBinding,
        worktree_binding: DirectoryBinding,
        mode: ExecutionGate,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    version: u32,
    common: DirectoryBinding,
    state_root: DirectoryBinding,
    authority: DirectoryBinding,
    config_authority: (Vec<u8>, FileIdentity),
    epoch: String,
    completed: Option<NamespaceCompletion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    migration: Option<MigrationBinding>,
}

/// Immutable source pin. It survives completion and prevents importing a
/// different legacy tree or epoch into an interrupted external namespace.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MigrationBinding {
    pub source_identity: FileIdentity,
    pub source_sha256: String,
    pub plan_sha256: String,
    pub source_auth: Option<crate::artifacts::state_auth::RepositoryAuthBinding>,
}

const MIGRATION_COMPLETION: &str = "repository-state-migration-completed-v1.json";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct MigrationCompletion {
    registration: Registration,
    target_auth: crate::artifacts::state_auth::RepositoryAuthBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NamespaceCompletion {
    directory: DirectoryBinding,
    canonical_path_sha256: String,
}

impl NamespaceCompletion {
    fn from_root(root: &SafeRoot) -> Self {
        Self {
            directory: DirectoryBinding::from_root(root),
            canonical_path_sha256: sha256_hex(&filesystem_path_bytes(root.path())),
        }
    }
}

impl Registration {
    fn verify_selection(
        &self,
        common: &SafeRoot,
        root: &SafeRoot,
        authority: &SafeRoot,
        selection: &RepositoryStateSelection,
    ) -> Result<()> {
        if self.version != VERSION
            || self.common != DirectoryBinding::from_root(common)
            || self.state_root != DirectoryBinding::from_root(root)
            || self.authority != DirectoryBinding::from_root(authority)
            || self.config_authority != selection.config_authority()
            || self.epoch.len() != 64
            || !self
                .epoch
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            bail!("repository already has a different recorded repository, configuration authority, or state root; refusing alternate-root split brain");
        }
        Ok(())
    }

    fn verify_completed(&self, shared: &SafeRoot) -> Result<()> {
        if self.completed.as_ref() != Some(&NamespaceCompletion::from_root(shared)) {
            bail!("completed repository-state namespace is missing, moved, or replaced");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BindingDescriptor {
    registration: Registration,
    directory: DirectoryBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorktreeDescriptor {
    binding: BindingDescriptor,
    worktree: DirectoryBinding,
    directory: DirectoryBinding,
}

/// The canonical authority retains this pin even if the child namespace is
/// removed. Keeping it separate leaves shared descriptors stable as lanes join.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WorktreeRegistration {
    binding: BindingDescriptor,
    worktree: DirectoryBinding,
    completed: Option<NamespaceCompletion>,
}

impl WorktreeRegistration {
    fn verify(&self, descriptor: &BindingDescriptor, worktree: &DirectoryBinding) -> Result<()> {
        if self.binding != *descriptor || self.worktree != *worktree {
            bail!("worktree registration does not match this repository and worktree identity");
        }
        Ok(())
    }

    fn verify_completed(&self, directory: &SafeRoot) -> Result<()> {
        if self.completed.as_ref() != Some(&NamespaceCompletion::from_root(directory)) {
            bail!("completed worktree-state namespace is missing, moved, or replaced");
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Authenticated<T> {
    payload: T,
    tag: AuthenticationTag,
}

impl RepositoryStateContext {
    /// Establishes binding metadata only. This does not enable external stores.
    /// Existing legacy state requires migration and cannot be silently replaced.
    pub fn establish_or_open(
        repo: &Repository,
        selection: Option<&RepositoryStateSelection>,
    ) -> Result<Self> {
        Self::establish(repo, selection, None)
    }

    pub(crate) fn establish_for_migration(
        repo: &Repository,
        selection: &RepositoryStateSelection,
        migration: &MigrationBinding,
    ) -> Result<Self> {
        Self::establish(repo, Some(selection), Some(migration))
    }

    /// Open the already pinned migration capability for a registered worktree.
    pub(crate) fn inspect_for_migration(
        repo: &Repository,
        selection: &RepositoryStateSelection,
        migration: &MigrationBinding,
    ) -> Result<Option<Self>> {
        Self::inspect(repo, Some(selection), Some(migration))
    }

    /// Validate the source pin without recovery or writes, returning only an
    /// existing destination authenticator whose epoch is pinned by the registry.
    pub(crate) fn validate_migration_selection(
        repo: &Repository,
        selection: &RepositoryStateSelection,
        migration: &MigrationBinding,
    ) -> Result<Option<crate::artifacts::state_auth::RepositoryAuthenticator>> {
        let mut target = None;
        selection.revalidate()?;
        let (common, _) = repository_directories(repo)?;
        let root = open_control_root(selection.root().context("missing external state root")?)?;
        let registry_path = selection.registry_path()?;
        open_registry_parent(&registry_path)?;
        if let Some(authority) = existing_directory(&registry_path)? {
            verify_control_root(&authority)?;
            let name = registration_name(&DirectoryBinding::from_root(&common))?;
            if authority.direct_child_exists(&name)? {
                let auth = RepositoryBindingAuthenticator::open(&authority, false)?;
                let registration: Registration = read_authenticated(&authority, &name, &auth)?;
                registration.verify_selection(&common, &root, &authority, selection)?;
                if registration.migration.as_ref() != Some(migration) {
                    bail!("external migration source or key epoch differs from its durable pin");
                }
                if authority
                    .direct_child_exists(migration_completion_name(&registration.common)?)?
                {
                    bail!("legacy source reappeared after completed external migration; refusing replay");
                }
                if registration.completed.is_some() {
                    let context = Self::inspect(repo, Some(selection), Some(migration))?
                        .context("pinned migration disappeared")?;
                    context.revalidate()?;
                    let target_name = migration_target_name(&registration.common)?;
                    if authority.direct_child_exists(&target_name)? {
                        let binding = read_authenticated(&authority, &target_name, &auth)?;
                        let authenticator = crate::artifacts::state_auth::RepositoryAuthenticator::open_migration_context(Arc::new(context))?;
                        authenticator.verify_repository_binding(&binding)?;
                        authenticator.verify_epoch()?;
                        target = Some(authenticator);
                    }
                }
            } else if root.direct_child_exists(DirectoryBinding::from_root(&common).namespace()?)? {
                bail!("external namespace has no trusted registration");
            }
        } else if root.direct_child_exists(DirectoryBinding::from_root(&common).namespace()?)? {
            bail!("external namespace has no trusted registration");
        }
        selection.revalidate()?;
        Ok(target)
    }

    fn establish(
        repo: &Repository,
        selection: Option<&RepositoryStateSelection>,
        migration: Option<&MigrationBinding>,
    ) -> Result<Self> {
        let (common, worktree) = repository_directories(repo)?;
        let default_selection = selection_when_unset(common.path(), selection)?;
        let selection = selection.or(default_selection.as_ref());
        let Some(selection) = selection else {
            ensure_legacy_allowed(common.path(), None)?;
            return legacy(common, worktree);
        };
        selection.revalidate()?;
        let Some(root_path) = selection.root() else {
            ensure_legacy_allowed(common.path(), Some(selection))?;
            return legacy(common, worktree);
        };
        require_linux()?;
        // No new authoritative domain may coexist with an unmigrated store.
        if migration.is_none() && legacy_state_exists(&common)? {
            bail!("legacy repository state exists; explicit authenticated migration is required");
        }
        let root = open_control_root(root_path)?;
        validate_external_repository_placement(&common, &worktree, &root)?;
        let registry_path = selection.registry_path()?;
        let registry_existed = existing_directory(&registry_path)?.is_some();
        // Validate the backing mount BEFORE any directory or lock creation.
        let parent = open_registry_parent(&registry_path)?;
        let parent_mount = parent.linux_mount_id()?;
        let authority = create_registry(&parent, &registry_path)?;
        parent.verify_linux_mount_id(parent_mount)?;
        let lock = BoundStateLock::acquire_mount_fenced(&authority, REGISTRY_LOCK)?;
        // A crash may leave only the freshly created authority and bootstrap
        // lock/key temp. Recover that empty bootstrap only while the selected
        // root has no namespace; existing domains never get a replacement key.
        let initialize = !registry_existed
            || (RepositoryBindingAuthenticator::is_interrupted_bootstrap(
                &authority,
                REGISTRY_LOCK,
            )? && root.direct_child_names_bounded(1)?.is_empty());
        let auth = RepositoryBindingAuthenticator::open(&authority, initialize)?;
        let mut registration = Registration {
            version: VERSION,
            common: DirectoryBinding::from_root(&common),
            state_root: DirectoryBinding::from_root(&root),
            authority: DirectoryBinding::from_root(&authority),
            config_authority: selection.config_authority(),
            epoch: random_identifier()?,
            completed: None,
            migration: migration.cloned(),
        };
        let name = registration_name(&registration.common)?;
        if authority.direct_child_exists(&name)? {
            let recorded: Registration = read_authenticated(&authority, &name, &auth)?;
            recorded.verify_selection(&common, &root, &authority, selection)?;
            if migration.is_some() && recorded.migration.as_ref() != migration {
                bail!("external migration source or key epoch differs from its durable pin");
            }
            if migration.is_none() && recorded.migration.is_some() {
                let completion: MigrationCompletion = read_authenticated(
                    &authority,
                    &migration_completion_name(&recorded.common)?,
                    &auth,
                )
                .context("external migration is incomplete; rerun state migrate --apply")?;
                if completion.registration != recorded {
                    bail!("external migration completion epoch mismatch");
                }
            }
            registration = recorded;
        } else {
            if root.direct_child_exists(registration.common.namespace()?)? {
                bail!("external namespace exists without a trusted registration; refusing a new binding");
            }
            // Pin the root before creating its namespace. Interrupted bootstrap
            // is denied by readers; a writer may complete only this exact pin.
            write_authenticated(&authority, &name, &registration, &auth, &authority, &lock)?;
        }
        let shared_name = registration.common.namespace()?;
        // A completed pin never permits creation, even when the old directory
        // was removed or renamed. Only an interrupted initial pin may recover.
        let completed = registration.completed.is_some();
        let shared = if completed {
            let shared = open_control_child(&root, &shared_name)
                .context("completed repository-state namespace is missing or unsafe")?;
            registration.verify_completed(&shared)?;
            shared
        } else {
            create_control_child(&root, &shared_name)?
        };
        #[cfg(test)]
        if completed {
            COMPLETED_SHARED_VERIFICATION_HOOK.with(|hook| {
                if let Some(callback) = hook.take() {
                    callback(shared.path());
                }
            });
        }
        if completed && !shared.direct_child_exists(DESCRIPTOR)? {
            bail!("existing external namespace is missing its binding descriptor");
        }
        registration.completed = Some(NamespaceCompletion::from_root(&shared));
        let descriptor = BindingDescriptor {
            registration: registration.clone(),
            directory: DirectoryBinding::from_root(&shared),
        };
        if completed {
            if read_authenticated::<BindingDescriptor>(&shared, DESCRIPTOR, &auth)? != descriptor {
                bail!("existing repository-state descriptor does not match its binding");
            }
        } else {
            ensure_descriptor(&shared, DESCRIPTOR, &descriptor, &auth, &authority, &lock)?;
        }
        let worktrees = if completed {
            open_control_child(&shared, "worktrees")?
        } else {
            create_control_child(&shared, "worktrees")?
        };
        let worktree_binding = DirectoryBinding::from_root(&worktree);
        let worktree_name = worktree_binding.namespace()?;
        let worktree_pin_name =
            worktree_registration_name(&registration.common, &worktree_binding)?;
        let mut worktree_registration = if authority.direct_child_exists(&worktree_pin_name)? {
            let recorded: WorktreeRegistration =
                read_authenticated(&authority, &worktree_pin_name, &auth)?;
            recorded.verify(&descriptor, &worktree_binding)?;
            recorded
        } else {
            if completed && worktrees.direct_child_exists(&worktree_name)? {
                bail!("worktree namespace exists without a trusted registration");
            }
            let pin = WorktreeRegistration {
                binding: descriptor.clone(),
                worktree: worktree_binding.clone(),
                completed: None,
            };
            write_authenticated(
                &authority,
                &worktree_pin_name,
                &pin,
                &auth,
                &authority,
                &lock,
            )?;
            pin
        };
        let worktree_completed = worktree_registration.completed.is_some();
        let per_worktree = if worktree_completed {
            let directory = open_control_child(&worktrees, &worktree_name)
                .context("completed worktree-state namespace is missing or unsafe")?;
            worktree_registration.verify_completed(&directory)?;
            directory
        } else {
            create_control_child(&worktrees, &worktree_name)?
        };
        if worktree_completed && !per_worktree.direct_child_exists(WORKTREE_DESCRIPTOR)? {
            bail!("existing worktree namespace is missing its binding descriptor");
        }
        let worktree_descriptor = WorktreeDescriptor {
            binding: descriptor,
            worktree: worktree_binding,
            directory: DirectoryBinding::from_root(&per_worktree),
        };
        if worktree_completed {
            if read_authenticated::<WorktreeDescriptor>(&per_worktree, WORKTREE_DESCRIPTOR, &auth)?
                != worktree_descriptor
            {
                bail!("existing worktree-state descriptor does not match its binding");
            }
        } else {
            ensure_descriptor(
                &per_worktree,
                WORKTREE_DESCRIPTOR,
                &worktree_descriptor,
                &auth,
                &authority,
                &lock,
            )?;
        }
        worktree_registration.completed = Some(NamespaceCompletion::from_root(&per_worktree));
        write_authenticated(
            &authority,
            &worktree_pin_name,
            &worktree_registration,
            &auth,
            &authority,
            &lock,
        )?;
        // Publish completion after initial namespace descriptors are durable.
        // The bootstrap epoch is retained across interrupted establishment.
        write_authenticated(&authority, &name, &registration, &auth, &authority, &lock)?;
        lock.verify(&authority)?;
        selection.revalidate()?;
        drop(lock);
        Self::inspect(repo, Some(selection), migration)?
            .context("established repository binding disappeared")
    }

    /// Strictly read-only: absence returns `None`; partial/invalid bindings are
    /// errors. No directories, keys, locks, or recovery files are created.
    pub fn open_existing(
        repo: &Repository,
        selection: Option<&RepositoryStateSelection>,
    ) -> Result<Option<Self>> {
        Self::inspect(repo, selection, None)
    }

    fn inspect(
        repo: &Repository,
        selection: Option<&RepositoryStateSelection>,
        migration: Option<&MigrationBinding>,
    ) -> Result<Option<Self>> {
        let (common, worktree) = repository_directories(repo)?;
        let default_selection = selection_when_unset(common.path(), selection)?;
        let selection = selection.or(default_selection.as_ref());
        let Some(selection) = selection else {
            ensure_legacy_allowed(common.path(), None)?;
            return if legacy_state_exists(&common)? {
                legacy(common, worktree).map(Some)
            } else {
                Ok(None)
            };
        };
        selection.revalidate()?;
        let Some(root_path) = selection.root() else {
            ensure_legacy_allowed(common.path(), Some(selection))?;
            return if legacy_state_exists(&common)? {
                legacy(common, worktree).map(Some)
            } else {
                Ok(None)
            };
        };
        require_linux()?;
        // An external selection must never hide a revived legacy domain behind
        // an uninitialized root or a missing registration. Migration alone may
        // inspect the source state while establishing its authenticated pin.
        if migration.is_none() && legacy_state_exists(&common)? {
            bail!("external binding conflicts with legacy repository state");
        }
        let key = DirectoryBinding::from_root(&common).namespace()?;
        let authority = existing_directory(&selection.registry_path()?)?;
        if let Some(authority) = &authority {
            verify_control_root(authority)?;
        }
        let name = registration_name(&DirectoryBinding::from_root(&common))?;
        let Some(root) = existing_control_root(root_path)? else {
            if let Some(authority) = &authority {
                if authority.direct_child_exists(&name)? {
                    bail!("recorded repository-state root is missing");
                }
            }
            selection.revalidate()?;
            return Ok(None);
        };
        validate_external_repository_placement(&common, &worktree, &root)?;
        let Some(authority) = authority else {
            if root.direct_child_exists(&key)? {
                bail!("external namespace has no trusted registration");
            }
            selection.revalidate()?;
            return Ok(None);
        };
        if !authority.direct_child_exists(&name)? {
            if root.direct_child_exists(&key)? {
                bail!("external namespace has no trusted registration");
            }
            selection.revalidate()?;
            return Ok(None);
        }
        read_mount_fenced(&authority, REGISTRY_LOCK, 0)?;
        let auth = RepositoryBindingAuthenticator::open(&authority, false)?;
        let registration: Registration = read_authenticated(&authority, &name, &auth)?;
        registration.verify_selection(&common, &root, &authority, selection)?;
        let migration_access = migration.is_some();
        if migration_access && registration.migration.as_ref() != migration {
            bail!("external migration source differs from its durable pin");
        }
        if !migration_access && legacy_state_exists(&common)? {
            bail!("external binding conflicts with legacy repository state");
        }
        let shared = open_control_child(&root, &key)?;
        registration.verify_completed(&shared)?;
        let descriptor: BindingDescriptor = read_authenticated(&shared, DESCRIPTOR, &auth)?;
        if descriptor
            != (BindingDescriptor {
                registration: registration.clone(),
                directory: DirectoryBinding::from_root(&shared),
            })
        {
            bail!("repository-state binding descriptor was copied, swapped, or replaced");
        }
        let worktrees = open_control_child(&shared, "worktrees")?;
        let worktree_binding = DirectoryBinding::from_root(&worktree);
        let worktree_key = worktree_binding.namespace()?;
        let worktree_pin_name =
            worktree_registration_name(&registration.common, &worktree_binding)?;
        let worktree_registration: Option<WorktreeRegistration> = authority
            .direct_child_exists(&worktree_pin_name)?
            .then(|| read_authenticated(&authority, &worktree_pin_name, &auth))
            .transpose()?;
        let (per_worktree, worktree_descriptor) = if let Some(pin) = &worktree_registration {
            pin.verify(&descriptor, &worktree_binding)?;
            let per_worktree = open_control_child(&worktrees, &worktree_key)?;
            pin.verify_completed(&per_worktree)?;
            let worktree_descriptor: WorktreeDescriptor =
                read_authenticated(&per_worktree, WORKTREE_DESCRIPTOR, &auth)?;
            if worktree_descriptor
                != (WorktreeDescriptor {
                    binding: descriptor.clone(),
                    worktree: worktree_binding.clone(),
                    directory: DirectoryBinding::from_root(&per_worktree),
                })
            {
                bail!("worktree-state binding descriptor does not match this worktree");
            }
            (Some(per_worktree), Some(worktree_descriptor))
        } else {
            if worktrees.direct_child_exists(&worktree_key)? {
                bail!("worktree namespace exists without a trusted registration");
            }
            // Shared claims/history remain visible from a newly linked worktree.
            // Inspection must not create a child namespace just to read them.
            (None, None)
        };
        let mounts = [&authority, &root, &common, &worktree, &shared, &worktrees]
            .into_iter()
            .chain(per_worktree.iter())
            .map(|r| Ok((r.clone(), r.linux_mount_id()?)))
            .collect::<Result<Vec<_>>>()?;
        let context = Self::External {
            common_binding: registration.common.clone(),
            worktree_binding,
            mode: ExecutionGate::UnsupportedUntilMigrationComplete,
            root: Box::new(ExternalRepositoryState {
                selection: selection.clone(),
                authority,
                root,
                common,
                worktree,
                shared,
                worktrees,
                per_worktree,
                mounts,
                registration,
                descriptor,
                worktree_descriptor,
                worktree_registration,
                migration_access,
            }),
        };
        context.revalidate()?;
        selection.revalidate()?;
        Ok(Some(context))
    }

    pub fn execution_gate(&self) -> ExecutionGate {
        match self {
            Self::LegacyRepoLocal { .. } => ExecutionGate::LegacyRepoLocal,
            Self::External { .. } => ExecutionGate::UnsupportedUntilMigrationComplete,
        }
    }

    pub fn require_runtime(&self) -> Result<()> {
        self.revalidate()?;
        self.execution_gate().require_runtime()
    }

    /// Shared control-store location; payload execution needs separate admission.
    pub fn shared_state_path(&self) -> PathBuf {
        match self {
            Self::LegacyRepoLocal { common, .. } => common.path().join("maco/state"),
            Self::External { root, .. } => root.shared.path().to_path_buf(),
        }
    }

    pub fn worktree_state_path(&self) -> Option<&Path> {
        match self {
            Self::LegacyRepoLocal { .. } => None,
            Self::External { root, .. } => root.per_worktree.as_ref().map(SafeRoot::path),
        }
    }

    /// The read-only status sandbox needs a stable runtime coordinate during
    /// staged checkout validation, before the final linked path is registered.
    /// Computing this name does not grant authority to create durable state.
    #[cfg(target_os = "linux")]
    pub(crate) fn worktree_status_coordinate(&self) -> Result<PathBuf> {
        let Self::External {
            root,
            worktree_binding,
            ..
        } = self
        else {
            bail!("the external status coordinate requires a shared repository registration");
        };
        Ok(root.worktrees.path().join(worktree_binding.namespace()?))
    }

    pub(crate) fn common_dir(&self) -> &Path {
        match self {
            Self::LegacyRepoLocal { common, .. } => common.path(),
            Self::External { root, .. } => root.common.path(),
        }
    }

    pub fn revalidate(&self) -> Result<()> {
        match self {
            Self::LegacyRepoLocal {
                common,
                worktree,
                common_binding,
                worktree_binding,
            } => {
                common.verify()?;
                worktree.verify()?;
                if DirectoryBinding::from_root(common) != *common_binding
                    || DirectoryBinding::from_root(worktree) != *worktree_binding
                {
                    bail!("legacy repository binding changed");
                }
                Ok(())
            }
            Self::External {
                root,
                common_binding,
                worktree_binding,
                ..
            } => {
                root.selection.revalidate()?;
                validate_external_repository_placement(&root.common, &root.worktree, &root.root)?;
                for (safe, mount) in &root.mounts {
                    safe.verify_linux_mount_id(*mount)?;
                }
                for safe in [&root.authority, &root.root, &root.shared, &root.worktrees]
                    .into_iter()
                    .chain(root.per_worktree.iter())
                {
                    verify_private_root(safe)?;
                    validate_control_mount(safe)?;
                }
                if DirectoryBinding::from_root(&root.common) != *common_binding
                    || DirectoryBinding::from_root(&root.worktree) != *worktree_binding
                {
                    bail!("external repository identity changed");
                }
                read_mount_fenced(&root.authority, REGISTRY_LOCK, 0)?;
                let auth = RepositoryBindingAuthenticator::open(&root.authority, false)?;
                let registration: Registration = read_authenticated(
                    &root.authority,
                    &registration_name(common_binding)?,
                    &auth,
                )?;
                let descriptor: BindingDescriptor =
                    read_authenticated(&root.shared, DESCRIPTOR, &auth)?;
                let worktree_descriptor: Option<WorktreeDescriptor> = root
                    .per_worktree
                    .as_ref()
                    .map(|directory| read_authenticated(directory, WORKTREE_DESCRIPTOR, &auth))
                    .transpose()?;
                let worktree_pin_name =
                    worktree_registration_name(common_binding, worktree_binding)?;
                let worktree_registration: Option<WorktreeRegistration> = root
                    .authority
                    .direct_child_exists(&worktree_pin_name)?
                    .then(|| read_authenticated(&root.authority, &worktree_pin_name, &auth))
                    .transpose()?;
                if registration != root.registration
                    || descriptor != root.descriptor
                    || worktree_descriptor != root.worktree_descriptor
                    || worktree_registration != root.worktree_registration
                {
                    bail!("external repository-state binding changed");
                }
                if !root.migration_access && legacy_state_exists(&root.common)? {
                    bail!("legacy state appeared beside an external binding");
                }
                if root.registration.migration.is_some() {
                    let target_name = migration_target_name(common_binding)?;
                    if root.authority.direct_child_exists(&target_name)? {
                        let target_binding: crate::artifacts::state_auth::RepositoryAuthBinding =
                            read_authenticated(&root.authority, &target_name, &auth)?;
                        let target = crate::artifacts::state_auth::RepositoryAuthenticator::open_migration_root(
                            root.common.path(), root.shared.path(),
                        )?;
                        target.verify_repository_binding(&target_binding)?;
                        target.verify_epoch()?;
                    } else if !root.migration_access {
                        bail!("external migration target epoch pin is missing");
                    }
                }
                if root.registration.migration.is_some() && !root.migration_access {
                    let completion: MigrationCompletion = read_authenticated(
                        &root.authority,
                        &migration_completion_name(common_binding)?,
                        &auth,
                    ).context("external repository-state migration is incomplete; rerun state migrate --apply")?;
                    if completion.registration != root.registration {
                        bail!("external migration completion belongs to a different epoch");
                    }
                    let target =
                        crate::artifacts::state_auth::RepositoryAuthenticator::open_migration_root(
                            root.common.path(),
                            root.shared.path(),
                        )?;
                    target.verify_repository_binding(&completion.target_auth)?;
                    target.verify_epoch()?;
                }
                if root.registration.migration.is_none() {
                    for consumer in crate::artifacts::state_auth::authenticated_state_consumers() {
                        if root.shared.direct_child_exists(consumer.root_name)? {
                            // Ordinary external stores have no migration receipt.
                            // Their presence still requires an existing MAC key
                            // and epoch; inspection must never bootstrap either.
                            crate::artifacts::state_auth::RepositoryAuthenticator::open_migration_root(
                                root.common.path(), root.shared.path(),
                            )?.verify_epoch()?;
                            break;
                        }
                    }
                }
                root.selection.revalidate()
            }
        }
    }

    pub(crate) fn complete_migration(
        &self,
        target_auth: &crate::artifacts::state_auth::RepositoryAuthBinding,
    ) -> Result<()> {
        self.revalidate()?;
        let Self::External {
            root,
            common_binding,
            ..
        } = self
        else {
            bail!("migration completion requires an external binding");
        };
        if !root.migration_access || root.registration.migration.is_none() {
            bail!("migration completion requires its pinned migration capability");
        }
        if legacy_state_exists(&root.common)? {
            bail!("legacy state must be retired before migration completion");
        }
        let lock = BoundStateLock::acquire_mount_fenced(&root.authority, REGISTRY_LOCK)?;
        let auth = RepositoryBindingAuthenticator::open(&root.authority, false)?;
        let completion = MigrationCompletion {
            registration: root.registration.clone(),
            target_auth: target_auth.clone(),
        };
        ensure_descriptor(
            &root.authority,
            &migration_completion_name(common_binding)?,
            &completion,
            &auth,
            &root.authority,
            &lock,
        )?;
        self.revalidate()
    }

    pub(crate) fn pin_migration_target(
        &self,
        target: &crate::artifacts::state_auth::RepositoryAuthBinding,
    ) -> Result<()> {
        self.revalidate()?;
        let Self::External {
            root,
            common_binding,
            ..
        } = self
        else {
            bail!("migration target requires external state");
        };
        if !root.migration_access {
            bail!("migration target requires a pinned migration capability");
        }
        let lock = BoundStateLock::acquire_mount_fenced(&root.authority, REGISTRY_LOCK)?;
        let auth = RepositoryBindingAuthenticator::open(&root.authority, false)?;
        ensure_descriptor(
            &root.authority,
            &migration_target_name(common_binding)?,
            target,
            &auth,
            &root.authority,
            &lock,
        )?;
        self.revalidate()
    }
}

fn migration_completion_name(common: &DirectoryBinding) -> Result<String> {
    Ok(format!("{}-{MIGRATION_COMPLETION}", common.namespace()?))
}

fn migration_target_name(common: &DirectoryBinding) -> Result<String> {
    Ok(format!("{}-migration-target-v1.json", common.namespace()?))
}

fn require_linux() -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("external repository-state binding requires Linux mount and owner validation");
    }
    Ok(())
}

/// Pin an explicit supervisor configuration before downstream stores recover
/// selection from the account registry. This does not grant writable execution.
pub(crate) fn establish_supervisor_state(
    repo: &Repository,
    selection: Option<&RepositoryStateSelection>,
) -> Result<RepositoryStateContext> {
    let context = RepositoryStateContext::establish_or_open(repo, selection)?;
    context.revalidate()?;
    Ok(context)
}

/// Existing-only admission runs before catalog acquisition as well as at the
/// scheduler seam. A writable plan must not launch even a preflight provider.
pub(crate) fn inspect_supervisor_plan_selection(
    repo: &Repository,
    selection: Option<&RepositoryStateSelection>,
    writable: bool,
    worktree_root: Option<&SafeRoot>,
) -> Result<()> {
    if let Some(context) = RepositoryStateContext::open_existing(repo, selection)? {
        context.revalidate()?;
    }
    if let Some(selection) = selection.filter(|s| s.root().is_some()) {
        let Some(worktree_root) = worktree_root else {
            if writable {
                bail!("writable external supervision requires an explicit owner-private Linux supervisor_worktree_root");
            }
            return Ok(());
        };
        verify_supervisor_worktree_mount(worktree_root)?;
        let (_, repository_worktree) = repository_directories(repo)?;
        let control = open_control_root(selection.root().context("missing external state root")?)?;
        let registry = selection.registry_path()?;
        let config_parent = selection
            .config_path()
            .parent()
            .context("missing config parent")?;
        for other in [
            control.path(),
            &registry,
            config_parent,
            repository_worktree.path(),
        ] {
            if paths_overlap(worktree_root.path(), other) {
                bail!("external supervisor worktree root overlaps its repository or control authority");
            }
        }
        selection.revalidate()?;
    }
    Ok(())
}

pub(crate) fn verify_supervisor_worktree_mount(root: &SafeRoot) -> Result<()> {
    require_linux()?;
    verify_private_root(root)?;
    validate_linux_private_mount(root, true)
}

/// Verified supervision must use the existing declared machine-global runtime
/// domain, separately from durable control state. No /tmp or repository fallback.
pub(crate) fn require_supervisor_runtime_binding(
    context: &RepositoryStateContext,
    binding: Option<&crate::machine_global::MachineGlobalRetentionBinding>,
    worktree_root: Option<&SafeRoot>,
) -> Result<Option<SafeRoot>> {
    let RepositoryStateContext::External { root, .. } = context else {
        return Ok(None);
    };
    let roots = validate_external_supervisor_runtime(&root.selection, binding, worktree_root)?;
    context.revalidate()?;
    roots.revalidate()?;
    #[cfg(target_os = "linux")]
    {
        Ok(Some(roots.runtime))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(None)
    }
}

pub(crate) fn validate_external_supervisor_runtime(
    selection: &RepositoryStateSelection,
    binding: Option<&crate::machine_global::MachineGlobalRetentionBinding>,
    worktree_root: Option<&SafeRoot>,
) -> Result<SupervisorRuntimeRoots> {
    let binding =
        binding.context("external supervision requires a machine-global runtime binding")?;
    if filesystem_path_bytes(&binding.config) != filesystem_path_bytes(selection.config_path()) {
        bail!("supervisor runtime config differs from its repository-state authority");
    }
    let roots = inspect_supervisor_runtime_selection(selection, &binding.root_id)?
        .context("external runtime selection disappeared")?;
    if let Some(worktree_root) = worktree_root {
        roots.verify_worktree_separation(worktree_root)?;
    }
    Ok(roots)
}

/// Retained, existing-only prerequisites. CLI keeps these capabilities alive
/// while registering/dispatching so a typo or unreadable operand never pins a
/// permanent account authority first.
#[derive(Debug)]
pub(crate) struct SupervisorRuntimeRoots {
    selection: RepositoryStateSelection,
    durable: SafeRoot,
    control: SafeRoot,
    #[cfg(target_os = "linux")]
    runtime: SafeRoot,
    #[cfg(target_os = "linux")]
    trusted: SafeRoot,
    #[cfg(target_os = "linux")]
    runtime_mount: u64,
}

impl SupervisorRuntimeRoots {
    pub(crate) fn verify_worktree_separation(&self, worktree_root: &SafeRoot) -> Result<()> {
        #[cfg(target_os = "linux")]
        if paths_overlap(worktree_root.path(), self.runtime.path()) {
            bail!("external supervisor worktree root overlaps the declared invocation runtime");
        }
        if paths_overlap(worktree_root.path(), self.durable.path()) {
            bail!("external supervisor worktree root overlaps machine-global durable state");
        }
        verify_supervisor_worktree_mount(worktree_root)
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        self.selection.revalidate()?;
        verify_control_root(&self.durable)?;
        verify_control_root(&self.control)?;
        #[cfg(target_os = "linux")]
        {
            verify_private_root(&self.runtime)?;
            verify_private_root(&self.trusted)?;
            self.runtime.verify_linux_mount_id(self.runtime_mount)?;
            self.trusted.verify_linux_mount_id(self.runtime_mount)?;
        }
        self.selection.revalidate()
    }
}

pub(crate) fn inspect_supervisor_runtime_selection(
    selection: &RepositoryStateSelection,
    runtime_id: &str,
) -> Result<Option<SupervisorRuntimeRoots>> {
    let Some(control) = selection.root() else {
        return Ok(None);
    };
    selection.revalidate()?;
    let bytes = crate::safe_state::BoundedRegularReader::read_tree_no_follow(
        selection.config_path(),
        1024 * 1024,
    )?;
    let config: crate::machine_global::MachineGlobalConfig = serde_json::from_slice(&bytes)?;
    let mut declared = config.roots.iter().filter(|r| r.id == runtime_id);
    let runtime = &declared
        .next()
        .context("supervisor runtime root is not declared")?
        .path;
    if declared.next().is_some() {
        bail!("supervisor runtime root id is ambiguous");
    }
    let control = open_control_root(control)?;
    let durable = open_control_root(&config.state_root).context(
        "machine-global state_root requires existing owner-private persistent Linux storage",
    )?;
    if paths_overlap(control.path(), durable.path()) {
        bail!("machine-global durable state must be separate from repository control state");
    }
    // External configuration now opens this store existing-only. Reuse its
    // complete root-id, grace, protected-path and physical-overlap validation
    // before recording permanent repository authority; no lock/state is opened.
    let _declared_roots =
        crate::machine_global::MachineGlobalStore::open_config(selection.config_path())?;
    #[cfg(target_os = "linux")]
    let roots = {
        let trusted =
            SafeRoot::open_existing(crate::process_runner::trusted_linux_runtime_root()?)?;
        verify_private_root(&trusted)?;
        validate_runtime_location(runtime, trusted.path(), control.path())?;
        validate_runtime_location(runtime, trusted.path(), durable.path())?;
        if filesystem_path_bytes(&fs::canonicalize(runtime)?) != filesystem_path_bytes(runtime) {
            bail!("supervisor runtime root must use its exact canonical spelling");
        }
        let runtime = SafeRoot::open_existing(runtime)?;
        verify_private_root(&runtime)?;
        let mount = trusted.linux_mount_id()?;
        runtime.verify_linux_mount_id(mount)?;
        trusted.verify_linux_mount_id(mount)?;
        SupervisorRuntimeRoots {
            selection: selection.clone(),
            durable,
            control,
            runtime,
            trusted,
            runtime_mount: mount,
        }
    };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = runtime;
        let _ = (durable, control);
        bail!("external runtime roots require Linux");
    }
    #[cfg(target_os = "linux")]
    {
        roots.revalidate()?;
        Ok(Some(roots))
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn validate_runtime_location(runtime: &Path, trusted: &Path, control: &Path) -> Result<()> {
    if !runtime.is_absolute()
        || runtime == trusted
        || !runtime.starts_with(trusted)
        || runtime.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
        || paths_overlap(runtime, control)
    {
        bail!(
            "supervisor runtime must be a separate canonical descendant of trusted /run/user/<uid>"
        );
    }
    Ok(())
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn validate_external_repository_placement(
    common: &SafeRoot,
    worktree: &SafeRoot,
    control: &SafeRoot,
) -> Result<()> {
    if paths_overlap(control.path(), common.path())
        || paths_overlap(control.path(), worktree.path())
    {
        bail!(
            "external repository control state must be separate from the repository and worktree"
        );
    }
    #[cfg(target_os = "linux")]
    {
        let bytes = read_mountinfo()?;
        for directory in [common, worktree] {
            let mount = directory.linux_mount_id()?;
            validate_repository_mountinfo(&bytes, mount, directory.path())?;
            directory.verify_linux_mount_id(mount)?;
        }
    }
    control.verify()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_mountinfo() -> Result<Vec<u8>> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open("/proc/self/mountinfo")?;
    let mut bytes = Vec::new();
    file.take(MAX_MOUNTINFO + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MOUNTINFO {
        bail!("repository-state mountinfo exceeds its bounded read");
    }
    Ok(bytes)
}

/// Payloads may use DrvFs; control state may never do so. Select by the pinned
/// mount ID and visible topology, not by a plausible /mnt path alone.
#[cfg(any(target_os = "linux", test))]
fn validate_repository_mountinfo(bytes: &[u8], mount: u64, path: &Path) -> Result<()> {
    let records = crate::host_storage::parse_mountinfo(bytes)?;
    let selected = crate::host_storage::mount_for(&records, path)
        .filter(|m| m.mount_id == mount)
        .context("repository pathname and descriptor disagree on their visible mount")?;
    if !selected.drvfs() {
        return Ok(());
    }
    let mut components = path.components();
    let canonical_drive = components.next() == Some(std::path::Component::RootDir)
        && components.next().is_some_and(|c| c.as_os_str() == "mnt")
        && components.next().is_some_and(|c| {
            let drive = c.as_os_str().to_string_lossy();
            drive.len() == 1 && drive.as_bytes()[0].is_ascii_lowercase()
        });
    if !canonical_drive {
        bail!("DrvFs repositories and worktrees must use canonical /mnt/<drive> paths");
    }
    // The shared parser validates record structure and unique IDs first. WSL
    // transports options both as comma tokens and semicolon aname parameters.
    let text = std::str::from_utf8(bytes)?;
    let line = text
        .lines()
        .find(|line| {
            line.split_ascii_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                == Some(mount)
        })
        .context("repository mount record disappeared")?;
    let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
    let separator = fields
        .iter()
        .position(|v| *v == "-")
        .context("invalid mount record")?;
    let options = [fields[5], fields[separator + 3]]
        .into_iter()
        .flat_map(|v| v.split([',', ';']))
        .collect::<Vec<_>>();
    let masks = options
        .iter()
        .filter_map(|v| v.strip_prefix("umask="))
        .collect::<Vec<_>>();
    if !options.contains(&"metadata")
        || options.contains(&"nometadata")
        || masks.is_empty()
        || masks
            .iter()
            .any(|v| u32::from_str_radix(v, 8).ok() != Some(0o077))
        || options
            .iter()
            .any(|v| v.starts_with("fmask=") || v.starts_with("dmask="))
    {
        bail!("DrvFs repository/worktree mounts require metadata,umask=077 without fmask/dmask overrides");
    }
    Ok(())
}

fn selection_when_unset(
    common: &Path,
    selection: Option<&RepositoryStateSelection>,
) -> Result<Option<RepositoryStateSelection>> {
    if selection.is_none() {
        return control_selection(common);
    }
    Ok(None)
}

/// Subprocesses recover selection from the authenticated account registry, not
/// from mutable process-global flags. An override cannot create a second domain.
pub(crate) fn control_selection(common: &Path) -> Result<Option<RepositoryStateSelection>> {
    let default = crate::machine_global::default_repository_state_selection()?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStringExt;
        let common = SafeRoot::open_existing(common)?;
        let registry = match &default {
            Some(selection) => selection.registry_path()?,
            None => crate::machine_global::repository_state_registry_path()?,
        };
        if let Some(authority) = existing_directory(&registry)? {
            verify_control_root(&authority)?;
            let name = registration_name(&DirectoryBinding::from_root(&common))?;
            if authority.direct_child_exists(&name)? {
                read_mount_fenced(&authority, REGISTRY_LOCK, 0)?;
                let auth = RepositoryBindingAuthenticator::open(&authority, false)?;
                let pin: Registration = read_authenticated(&authority, &name, &auth)?;
                let path = PathBuf::from(std::ffi::OsString::from_vec(pin.config_authority.0));
                let selection = RepositoryStateSelection::load(&path)?;
                #[cfg(test)]
                let selection = selection.with_test_registry(registry);
                selection.revalidate()?;
                return Ok(Some(selection));
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = common;
    Ok(default)
}

/// Central store opener. Legacy callers need not reopen Git (including offline
/// authentication fixtures); external callers retain the completed binding.
pub(crate) fn open_shared_control(
    common: &Path,
    create: bool,
) -> Result<(SafeRoot, Option<Arc<RepositoryStateContext>>)> {
    let selection = control_selection(common)?;
    if selection.as_ref().is_some_and(|s| s.root().is_some()) {
        let repo = crate::git_repository::open(common)?;
        return open_shared_control_for(&repo, create);
    }
    ensure_legacy_allowed(common, selection.as_ref())?;
    let common = SafeRoot::open_existing(common)?;
    let path = common.path().join("maco/state");
    let root = if create {
        let state = SafeRoot::open_or_create(path)?;
        // Trusted legacy initialization reserves an empty migration carrier so
        // confinement can mount it inaccessible even before a migration starts.
        // Existing-only inspection never creates carriers or initializes state.
        let migration = SafeRoot::open_or_create(common.path().join("maco-state-migration-v1"))?;
        common
            .bind_existing_direct_child_directory("maco-state-migration-v1")?
            .verify(&common)?;
        migration.verify()?;
        state
    } else {
        SafeRoot::open_existing(path)?
    };
    common.verify()?;
    Ok((root, None))
}

/// Retain the selected worktree's completion evidence even for shared stores.
pub(crate) fn open_shared_control_for(
    repo: &Repository,
    create: bool,
) -> Result<(SafeRoot, Option<Arc<RepositoryStateContext>>)> {
    let selection = control_selection(repo.commondir())?;
    if selection.as_ref().is_some_and(|s| s.root().is_some()) {
        let context = if create {
            RepositoryStateContext::establish_or_open(repo, selection.as_ref())?
        } else {
            RepositoryStateContext::open_existing(repo, selection.as_ref())?
                .context("external repository-state binding is absent")?
        };
        let root = SafeRoot::open_existing(context.shared_state_path())?;
        context.revalidate()?;
        return Ok((root, Some(Arc::new(context))));
    }
    open_shared_control(repo.commondir(), create)
}

/// Existing-only presence checks must distinguish an absent unbound namespace
/// from a deleted completed one, and must never initialize or recover state.
pub(crate) fn existing_shared_path(repo: &Repository) -> Result<Option<PathBuf>> {
    let selection = control_selection(repo.commondir())?;
    if selection.as_ref().is_none_or(|s| s.root().is_none()) {
        ensure_legacy_allowed(repo.commondir(), selection.as_ref())?;
        let common = SafeRoot::open_existing(repo.commondir())?;
        return Ok(legacy_state_exists(&common)?.then(|| common.path().join("maco/state")));
    }
    RepositoryStateContext::open_existing(repo, selection.as_ref())?
        .map(|context| {
            context.revalidate()?;
            Ok(context.shared_state_path())
        })
        .transpose()
}

fn repository_directories(repo: &Repository) -> Result<(SafeRoot, SafeRoot)> {
    let common = fs::canonicalize(repo.commondir())?;
    let worktree = fs::canonicalize(
        repo.workdir()
            .context("repository state requires a worktree")?,
    )?;
    // Git supplies these paths; canonicalize its relative linked-worktree
    // spellings, then retain no-follow capabilities for the actual objects.
    Ok((
        SafeRoot::open_existing(common)?,
        SafeRoot::open_existing(worktree)?,
    ))
}

fn legacy(common: SafeRoot, worktree: SafeRoot) -> Result<RepositoryStateContext> {
    common.verify()?;
    worktree.verify()?;
    Ok(RepositoryStateContext::LegacyRepoLocal {
        common_binding: DirectoryBinding::from_root(&common),
        worktree_binding: DirectoryBinding::from_root(&worktree),
        common,
        worktree,
    })
}

fn legacy_state_exists(common: &SafeRoot) -> Result<bool> {
    if !common.direct_child_exists("maco")? {
        return Ok(false);
    }
    let mars = SafeRoot::open_existing(common.direct_child("maco")?)?;
    let exists = mars.direct_child_exists("state")?;
    if exists {
        SafeRoot::open_existing(mars.direct_child("state")?)?.verify()?;
    }
    common.verify()?;
    Ok(exists)
}

pub(crate) fn ensure_legacy_allowed(
    common_dir: &Path,
    selection: Option<&RepositoryStateSelection>,
) -> Result<()> {
    if let Some(selection) = selection {
        selection.revalidate()?;
    }
    if selection.is_some_and(|s| s.root().is_some()) {
        require_linux()?;
        ExecutionGate::UnsupportedUntilMigrationComplete.require_runtime()?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = common_dir;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let common = SafeRoot::open_existing(common_dir)?;
        let mount = common.linux_mount_id()?;
        let bytes = read_mountinfo()?;
        refuse_legacy_drvfs(&bytes, mount, common.path())?;
        common.verify_linux_mount_id(mount)?;
        let registry_path = match selection {
            Some(selection) => selection.registry_path()?,
            None => crate::machine_global::repository_state_registry_path()?,
        };
        if let Some(registry) = existing_directory(&registry_path)? {
            verify_control_root(&registry)?;
            if registry
                .direct_child_exists(registration_name(&DirectoryBinding::from_root(&common))?)?
            {
                bail!("repository has a recorded external binding; removing repository_state_root does not unbind it");
            }
        }
        if let Some(selection) = selection {
            selection.revalidate()?;
        }
        Ok(())
    }
}

#[cfg(any(target_os = "linux", test))]
fn refuse_legacy_drvfs(bytes: &[u8], mount: u64, common: &Path) -> Result<()> {
    let records = crate::host_storage::parse_mountinfo(bytes)?;
    let selected = crate::host_storage::mount_for(&records, common)
        .filter(|m| m.mount_id == mount)
        .context("legacy repository pathname and descriptor disagree on their visible mount")?;
    if selected.drvfs() {
        bail!("DrvFs repositories require configured external persistent Linux repository_state_root; refusing repository-local control state");
    }
    Ok(())
}

/// Workspace sweep checks the repositories its bounded root discovery will
/// execute against. Nested repositories outside that scope do not participate.
pub(crate) fn ensure_legacy_workspace_allowed(
    workspace: &Path,
    selection: Option<&RepositoryStateSelection>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let path = match selection {
            Some(selection) => selection.registry_path()?,
            None => crate::machine_global::repository_state_registry_path()?,
        };
        let Some(registry) = existing_directory(&path)? else {
            return Ok(());
        };
        verify_control_root(&registry)?;
        for repository in crate::worktree::workspace_sweep_repositories(workspace)? {
            let repo = crate::git_repository::open(&repository)?;
            ensure_legacy_allowed(repo.commondir(), selection)?;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (workspace, selection);
    }
    Ok(())
}

fn open_registry_parent(path: &Path) -> Result<SafeRoot> {
    require_linux()?;
    let parent_path = path.parent().context("registry has no parent")?;
    if fs::canonicalize(parent_path)? != parent_path {
        bail!("repository-state authority parent is not an exact physical path");
    }
    let parent = SafeRoot::open_existing(parent_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(parent.path())?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            bail!("repository-state authority parent must be owner-controlled");
        }
    }
    validate_control_mount(&parent)?;
    parent.verify()?;
    Ok(parent)
}

fn create_registry(parent: &SafeRoot, path: &Path) -> Result<SafeRoot> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid registry name")?;
    if !parent.direct_child_exists(name)? {
        parent
            .reserve_direct_child_directory(name)?
            .verify(parent)?;
        parent.sync_directory_fenced()?;
    }
    open_control_child(parent, name)
}

fn registration_name(common: &DirectoryBinding) -> Result<String> {
    // Index the object independently of spelling: a moved common directory or
    // a bind alias must find its old pin and fail the full path-byte comparison,
    // rather than silently establishing a second domain under a new path hash.
    Ok(format!(
        "{}.json",
        sha256_hex(&serde_json::to_vec(&common.identity)?)
    ))
}

fn worktree_registration_name(
    common: &DirectoryBinding,
    worktree: &DirectoryBinding,
) -> Result<String> {
    // Identity-based indexing finds the old pin after a path rename and then
    // rejects the changed full binding, instead of creating a second namespace.
    let digest = sha256_hex(&serde_json::to_vec(&(
        &common.identity,
        &worktree.identity,
    ))?);
    Ok(format!("worktree-{digest}.json"))
}

fn existing_directory(path: &Path) -> Result<Option<SafeRoot>> {
    match fs::symlink_metadata(path) {
        Ok(_) => SafeRoot::open_existing(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).context("failed to inspect repository-state directory"),
    }
}

fn existing_control_root(path: &Path) -> Result<Option<SafeRoot>> {
    match existing_directory(path)? {
        Some(_) => open_control_root(path).map(Some),
        None => {
            open_registry_parent(path)?;
            Ok(None)
        }
    }
}

fn open_control_root(path: &Path) -> Result<SafeRoot> {
    require_linux()?;
    if filesystem_path_bytes(&fs::canonicalize(path)?) != filesystem_path_bytes(path) {
        bail!("repository-state root must use an exact canonical spelling");
    }
    let root = SafeRoot::open_existing(path)?;
    verify_control_root(&root)?;
    Ok(root)
}

pub(crate) fn verify_control_root(root: &SafeRoot) -> Result<()> {
    require_linux()?;
    verify_private_root(root)?;
    validate_control_mount(root)
}

fn verify_private_root(root: &SafeRoot) -> Result<()> {
    root.verify()?;
    #[cfg(target_os = "linux")]
    let metadata = root.linux_pinned_root_metadata()?;
    #[cfg(not(target_os = "linux"))]
    let metadata = fs::symlink_metadata(root.path())?;
    validate_private_metadata(&metadata, true)?;
    root.verify()
}

fn validate_private_metadata(metadata: &fs::Metadata, directory: bool) -> Result<()> {
    #[cfg(unix)]
    {
        validate_private_unix_metadata(metadata, directory, unsafe { libc::geteuid() })
    }
    #[cfg(not(unix))]
    {
        let _ = (metadata, directory);
        bail!("repository-state owner validation requires Linux");
    }
}

#[cfg(unix)]
fn validate_private_unix_metadata(
    metadata: &fs::Metadata,
    directory: bool,
    owner: u32,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if metadata.uid() != owner
        || metadata.mode() & 0o7777 != if directory { 0o700 } else { 0o600 }
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        bail!(
            "repository-state metadata must be owner-private with a single-link regular descriptor"
        );
    }
    Ok(())
}

fn open_control_child(parent: &SafeRoot, name: &str) -> Result<SafeRoot> {
    let binding = parent.bind_existing_direct_child_directory(name)?;
    let child = open_control_root(&parent.direct_child(name)?)?;
    binding.verify(parent)?;
    if parent.direct_child_linux_mount_id(name)? != Some(parent.linux_mount_id()?)
        || child.linux_mount_id()? != parent.linux_mount_id()?
    {
        bail!("repository-state child crosses the bound mount");
    }
    Ok(child)
}

fn create_control_child(parent: &SafeRoot, name: &str) -> Result<SafeRoot> {
    verify_control_root(parent)?;
    let mount = parent.linux_mount_id()?;
    if !parent.direct_child_exists(name)? {
        parent
            .reserve_direct_child_directory(name)?
            .verify(parent)?;
        parent.sync_directory_fenced()?;
    }
    parent.verify_linux_mount_id(mount)?;
    open_control_child(parent, name)
}

fn read_authenticated<T: DeserializeOwned + Serialize>(
    root: &SafeRoot,
    name: &str,
    auth: &RepositoryBindingAuthenticator,
) -> Result<T> {
    root.verify()?;
    if root.direct_child_linux_mount_id(name)? != Some(root.linux_mount_id()?) {
        bail!("repository-state descriptor crosses its mount or is missing");
    }
    let bytes = read_mount_fenced(root, name, MAX_DESCRIPTOR)?;
    let envelope: Authenticated<T> = serde_json::from_slice(&bytes)?;
    auth.verify_tag(&serde_json::to_vec(&envelope.payload)?, &envelope.tag)?;
    root.verify()?;
    Ok(envelope.payload)
}

fn write_authenticated<T: Serialize>(
    root: &SafeRoot,
    name: &str,
    payload: &T,
    auth: &RepositoryBindingAuthenticator,
    authority: &SafeRoot,
    lock: &BoundStateLock,
) -> Result<()> {
    // The registration lock belongs to the authority, including when the
    // descriptor itself is in a different root.
    let tag = auth.sign(&serde_json::to_vec(payload)?)?;
    let bytes = serde_json::to_vec(&Authenticated { payload, tag })?;
    if bytes.len() as u64 > MAX_DESCRIPTOR {
        bail!("repository-state descriptor exceeds its bound");
    }
    AtomicStateWriter::write_direct_fenced(root, name, &bytes, || {
        verify_control_root(root)?;
        if root.direct_child_exists(name)? {
            read_mount_fenced(root, name, MAX_DESCRIPTOR)?;
        }
        lock.verify(authority)
    })?;
    read_mount_fenced(root, name, MAX_DESCRIPTOR)?;
    lock.verify(authority)
}

fn ensure_descriptor<T: Serialize + DeserializeOwned + PartialEq>(
    root: &SafeRoot,
    name: &str,
    payload: &T,
    auth: &RepositoryBindingAuthenticator,
    authority: &SafeRoot,
    lock: &BoundStateLock,
) -> Result<()> {
    if root.direct_child_exists(name)? {
        if read_authenticated::<T>(root, name, auth)? != *payload {
            bail!("existing repository-state descriptor does not match its binding");
        }
    } else {
        write_authenticated(root, name, payload, auth, authority, lock)?;
    }
    lock.verify(authority)
}

pub(crate) fn validate_control_mount(root: &SafeRoot) -> Result<()> {
    validate_linux_private_mount(root, false)
}

fn validate_linux_private_mount(root: &SafeRoot, allow_tmpfs: bool) -> Result<()> {
    let mount = root.linux_mount_id()?;
    // Kernel procfs files report length zero, so ordinary bounded-state readers
    // cannot read mountinfo. Bound the stream explicitly and never follow links.
    #[cfg(target_os = "linux")]
    {
        let bytes = read_mountinfo()?;
        validate_private_mountinfo(&bytes, mount, allow_tmpfs)?;
        let mounts = crate::host_storage::parse_mountinfo(&bytes)?;
        if crate::host_storage::mount_for(&mounts, root.path()).map(|m| m.mount_id) != Some(mount) {
            bail!("repository-state pathname and descriptor disagree on their visible mount");
        }
        root.verify_linux_mount_id(mount)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mount, allow_tmpfs);
        bail!("external repository state requires Linux mount topology");
    }
}

/// Select by kernel mount ID, rather than guessing from a `/mnt` pathname.
/// Conservative alias rejection also covers whole-filesystem bind mounts.
#[cfg(test)]
fn validate_mountinfo(bytes: &[u8], mount_id: u64) -> Result<()> {
    validate_private_mountinfo(bytes, mount_id, false)
}

#[cfg(any(target_os = "linux", test))]
fn validate_private_mountinfo(bytes: &[u8], mount_id: u64, allow_tmpfs: bool) -> Result<()> {
    let records = crate::host_storage::parse_mountinfo(bytes)?;
    let selected = records
        .iter()
        .find(|m| m.mount_id == mount_id)
        .context("bound mount is absent from mountinfo")?;
    if selected.drvfs() {
        bail!("DrvFs cannot hold authoritative repository control state");
    }
    // Known Linux filesystems with native owner/mode/inode semantics. Unknown,
    // virtual, Windows, FUSE, and network filesystems fail closed. Native 9p is
    // explicitly admitted separately from WSL DrvFs by Mount::drvfs().
    if !(allow_tmpfs && selected.filesystem == "tmpfs")
        && !matches!(
            selected.filesystem.as_str(),
            "ext2"
                | "ext3"
                | "ext4"
                | "xfs"
                | "btrfs"
                | "zfs"
                | "f2fs"
                | "jfs"
                | "reiserfs"
                | "nilfs2"
                | "bcachefs"
                | "overlay"
                | "9p"
        )
    {
        bail!("virtual, unsafe, or unsupported filesystem cannot hold authoritative repository control state");
    }
    if selected.root != Path::new("/")
        || records
            .iter()
            .any(|m| m.mount_id != mount_id && m.device == selected.device)
    {
        bail!("repository-state root has an ambiguous bind-mount alias");
    }
    Ok(())
}

/// Keep external-binding coverage when the default temporary directory is tmpfs.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn eligible_control_tempdir() -> Option<TempDir> {
    [
        Some(std::env::temp_dir()),
        Some(PathBuf::from("/var/tmp")),
        std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf)),
    ]
    .into_iter()
    .flatten()
    .find_map(|staging| {
        let temp = TempDir::new_in(staging).ok()?;
        let probe =
            SafeRoot::open_or_create(fs::canonicalize(temp.path()).ok()?.join("probe")).ok()?;
        validate_control_mount(&probe).is_ok().then_some(temp)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::err_expect)]
    use super::*;

    #[test]
    fn execution_gate_never_authorizes_external_runtime() {
        assert!(ExecutionGate::LegacyRepoLocal.require_runtime().is_ok());
        assert!(ExecutionGate::UnsupportedUntilMigrationComplete
            .require_runtime()
            .is_err());
    }

    #[test]
    fn repository_drvfs_requires_canonical_drive_and_private_metadata_options() {
        let record = |options: &str| {
            format!(
            "1 0 8:1 / / rw - ext4 disk rw\n2 1 0:2 / /mnt/d rw - 9p drive rw,aname=drvfs;{options}\n"
        )
        };
        for options in [
            "metadata;umask=077",
            "metadata;umask=0077",
            "metadata,umask=077",
        ] {
            assert!(validate_repository_mountinfo(
                record(options).as_bytes(),
                2,
                Path::new("/mnt/d/repo/.git")
            )
            .is_ok());
        }
        for options in [
            "umask=077",
            "metadata",
            "metadata;nometadata;umask=077",
            "nometadata,metadata,umask=077",
            "metadata;umask=022",
            "metadata;umask=077;umask=000",
            "metadata;umask=077;fmask=000",
            "metadata;umask=077;dmask=000",
        ] {
            assert!(
                validate_repository_mountinfo(
                    record(options).as_bytes(),
                    2,
                    Path::new("/mnt/d/repo")
                )
                .is_err(),
                "{options}"
            );
        }
        let valid = record("metadata;umask=077");
        assert!(refuse_legacy_drvfs(valid.as_bytes(), 2, Path::new("/mnt/d/repo/.git")).is_err());
        assert!(
            refuse_legacy_drvfs(valid.as_bytes(), 1, Path::new("/home/owner/repo/.git")).is_ok()
        );
        assert!(
            validate_repository_mountinfo(valid.as_bytes(), 1, Path::new("/mnt/d/repo")).is_err()
        );
        assert!(validate_repository_mountinfo(
            valid.replace("/mnt/d", "/drive").as_bytes(),
            2,
            Path::new("/drive/repo")
        )
        .is_err());
        assert!(validate_repository_mountinfo(
            valid.replace("/mnt/d", "/mnt/drive").as_bytes(),
            2,
            Path::new("/mnt/drive/repo")
        )
        .is_err());
        let overmount = format!("{valid}3 2 8:3 / /mnt/d/repo rw - ext4 other rw\n");
        assert!(
            validate_repository_mountinfo(overmount.as_bytes(), 2, Path::new("/mnt/d/repo"))
                .is_err()
        );
        assert!(validate_repository_mountinfo(b"broken", 2, Path::new("/mnt/d/repo")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn transient_runtime_cannot_replace_or_overlap_persistent_control() {
        let trusted = Path::new("/run/user/1000");
        let control = Path::new("/home/owner/control");
        assert!(validate_runtime_location(
            Path::new("/run/user/1000/mars/runtime"),
            trusted,
            control
        )
        .is_ok());
        for runtime in [
            "/run/user/1000",
            "/run/user/1001/runtime",
            "/tmp/runtime",
            "/home/owner/control/runtime",
            "/run/user/1000/../1001/runtime",
            "relative/runtime",
        ] {
            assert!(
                validate_runtime_location(Path::new(runtime), trusted, control).is_err(),
                "{runtime}"
            );
        }
        assert!(validate_runtime_location(
            Path::new("/run/user/1000/mars/runtime"),
            trusted,
            Path::new("/run/user/1000/mars")
        )
        .is_err());
    }

    #[test]
    fn state_dir_is_a_global_rust_option_with_explicit_service_distinction() {
        use clap::{CommandFactory, Parser};
        for args in [
            vec!["mars", "--state-dir", "/control", "doctor"],
            vec!["mars", "doctor", "--state-dir", "/control"],
        ] {
            assert!(crate::cli::Cli::try_parse_from(args).is_ok());
        }
        let help = crate::cli::Cli::command().render_long_help().to_string();
        assert!(help.contains("not Python workbench state"));
        #[cfg(not(target_os = "linux"))]
        assert!(
            crate::cli::Cli::try_parse_from(["mars", "--state-dir", "/control", "doctor"])
                .expect("global option")
                .run()
                .is_err()
        );
    }

    #[test]
    fn v1_config_without_selection_keeps_its_serialized_bytes() {
        let bytes = br#"{"version":1,"state_root":"/state","roots":[]}"#;
        let config: crate::machine_global::MachineGlobalConfig =
            serde_json::from_slice(bytes).expect("legacy v1 config");
        assert!(config.repository_state_root.is_none());
        assert_eq!(
            serde_json::to_vec(&config).expect("unchanged config"),
            bytes
        );
    }

    #[test]
    fn mount_topology_rejects_drvfs_and_aliases_outside_mnt() {
        let native = b"1 0 8:1 / / rw - ext4 disk rw\n";
        assert!(validate_mountinfo(native, 1).is_ok());
        // Native 9p is distinct from WSL's aname=drvfs 9p transport.
        assert!(validate_mountinfo(b"1 0 0:1 / / rw - 9p native rw,aname=linux\n", 1).is_ok());
        for filesystem in ["proc", "sysfs", "tmpfs", "cifs", "fuse.sshfs"] {
            assert!(validate_mountinfo(
                format!("1 0 0:1 / / rw - {filesystem} source rw\n").as_bytes(),
                1
            )
            .is_err());
        }
        for text in [
            "1 0 8:1 / / rw - ext4 disk rw\n2 1 0:2 / /control rw - drvfs drive rw\n",
            "1 0 8:1 / / rw - ext4 disk rw\n2 1 0:2 / /control rw - 9p drive rw,aname=drvfs\n",
            "1 0 8:1 / / rw - ext4 disk rw\n2 1 0:2 /sub /control rw - 9p drive rw,aname=drvfs\n",
            "1 0 8:1 / / rw - ext4 disk rw\n2 1 8:1 /sub /control rw - ext4 disk rw\n",
            "1 0 8:1 / / rw - ext4 disk rw\n2 1 8:1 / /control rw - ext4 disk rw\n",
        ] {
            assert!(validate_mountinfo(text.as_bytes(), 2).is_err(), "{text}");
        }
        assert!(validate_mountinfo(native, 99).is_err());
        assert!(validate_mountinfo(
            b"1 0 8:1 / / rw - ext4 disk rw\n1 0 8:1 / /other rw - ext4 disk rw\n",
            1
        )
        .is_err());
        assert!(validate_mountinfo(&vec![b' '; MAX_MOUNTINFO as usize + 1], 1).is_err());
        assert!(validate_mountinfo(b"broken", 1).is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn external_binding_is_explicitly_unsupported_off_linux() {
        assert!(require_linux().is_err());
        let temp = tempfile::TempDir::new().expect("temporary directory");
        assert!(open_control_root(temp.path()).is_err());
        assert!(fs::read_dir(temp.path())
            .expect("read directory")
            .next()
            .is_none());
        let config = temp.path().join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&crate::machine_global::MachineGlobalConfig {
                version: 1,
                state_root: temp.path().join("global"),
                repository_state_root: Some(temp.path().join("external")),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })
            .expect("config JSON"),
        )
        .expect("configuration");
        for error in [
            crate::machine_global::repository_state_selection_for_config(&config)
                .err()
                .expect("selection refusal"),
            RepositoryStateSelection::load(&config)
                .err()
                .expect("explicit selection refusal"),
        ] {
            assert!(error.to_string().contains("requires Linux"), "{error:#}");
        }
    }

    #[cfg(target_os = "linux")]
    mod linux {
        use super::*;
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

        struct Fixture {
            temp: TempDir,
            repo: Repository,
            root: PathBuf,
            config: PathBuf,
        }

        impl Fixture {
            fn try_new() -> Option<Self> {
                let temp = eligible_control_tempdir()?;
                let base = fs::canonicalize(temp.path()).expect("physical tempdir");
                let repo = Repository::init(base.join("repo")).expect("repository");
                let root = base.join("control");
                SafeRoot::open_or_create(&root).expect("private state root");
                let config_dir = base.join("configuration");
                SafeRoot::open_or_create(&config_dir).expect("private configuration directory");
                let config = config_dir.join("machine-global.json");
                let fixture = Self {
                    temp,
                    repo,
                    root,
                    config,
                };
                fixture.configure(Some(&fixture.root));
                Some(fixture)
            }

            fn configure(&self, root: Option<&Path>) {
                let config = crate::machine_global::MachineGlobalConfig {
                    version: VERSION,
                    state_root: self.temp.path().join("machine-state"),
                    repository_state_root: root.map(Path::to_path_buf),
                    supervisor_worktree_root: None,
                    roots: Vec::new(),
                };
                fs::write(
                    &self.config,
                    serde_json::to_vec(&config).expect("config JSON"),
                )
                .expect("config write");
                fs::set_permissions(&self.config, fs::Permissions::from_mode(0o600))
                    .expect("private config");
            }

            fn selection(&self) -> RepositoryStateSelection {
                RepositoryStateSelection::load(&self.config)
                    .expect("trusted selection")
                    .with_test_registry(
                        self.config
                            .parent()
                            .expect("config directory")
                            .join("repository-state-registrations-v1"),
                    )
            }

            fn establish(&self) -> RepositoryStateContext {
                RepositoryStateContext::establish_or_open(&self.repo, Some(&self.selection()))
                    .expect("establish binding")
            }

            fn registry(&self) -> PathBuf {
                self.selection().registry_path().expect("registry path")
            }
        }

        fn snapshot(path: &Path) -> Vec<(PathBuf, u64, u64, u32, Vec<u8>)> {
            let mut entries = Vec::new();
            let mut pending = vec![path.to_path_buf()];
            while let Some(directory) = pending.pop() {
                for entry in fs::read_dir(directory).expect("read snapshot directory") {
                    let entry = entry.expect("snapshot entry");
                    let path = entry.path();
                    let metadata = fs::symlink_metadata(&path).expect("snapshot metadata");
                    let bytes = if metadata.is_file() {
                        fs::read(&path).expect("snapshot file")
                    } else {
                        Vec::new()
                    };
                    if metadata.is_dir() {
                        pending.push(path.clone());
                    }
                    entries.push((path, metadata.dev(), metadata.ino(), metadata.mode(), bytes));
                }
            }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            entries
        }

        #[test]
        fn absent_and_existing_inspection_perform_zero_writes() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let before = snapshot(fixture.temp.path());
            assert!(RepositoryStateContext::open_existing(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .expect("absent lookup")
            .is_none());
            assert_eq!(snapshot(fixture.temp.path()), before);
            fs::remove_dir(&fixture.root).expect("remove empty unbound root");
            let before = snapshot(fixture.temp.path());
            assert!(RepositoryStateContext::open_existing(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .expect("missing root lookup")
            .is_none());
            assert_eq!(snapshot(fixture.temp.path()), before);
            SafeRoot::open_or_create(&fixture.root).expect("restore root");
            let binding = fixture.establish();
            assert!(!fixture.repo.commondir().join("maco/state").exists());
            assert!(binding.require_runtime().is_err());
            let before = snapshot(fixture.temp.path());
            RepositoryStateContext::open_existing(&fixture.repo, Some(&fixture.selection()))
                .expect("existing lookup")
                .expect("binding")
                .revalidate()
                .expect("revalidate");
            assert_eq!(snapshot(fixture.temp.path()), before);
        }

        #[test]
        fn same_names_are_distinct_and_linked_worktrees_share_common_state() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let first = fixture.establish();
            let other = Repository::init(fixture.temp.path().join("different/repo"))
                .expect("same name repository");
            let second =
                RepositoryStateContext::establish_or_open(&other, Some(&fixture.selection()))
                    .expect("different binding");
            assert_ne!(first.shared_state_path(), second.shared_state_path());
            let tree_id = fixture
                .repo
                .index()
                .expect("index")
                .write_tree()
                .expect("empty tree");
            let tree = fixture.repo.find_tree(tree_id).expect("tree");
            let signature =
                git2::Signature::now("Test User", "test@example.invalid").expect("signature");
            fixture
                .repo
                .commit(Some("HEAD"), &signature, &signature, "initial", &tree, &[])
                .expect("initial commit");
            let linked_path = fixture.temp.path().join("linked");
            fixture
                .repo
                .worktree("linked", &linked_path, None)
                .expect("linked worktree");
            let linked = Repository::open(&linked_path).expect("linked repository");
            let before = snapshot(fixture.temp.path());
            let read_only =
                RepositoryStateContext::open_existing(&linked, Some(&fixture.selection()))
                    .expect("unregistered worktree read")
                    .expect("shared repository state");
            assert_eq!(first.shared_state_path(), read_only.shared_state_path());
            assert!(read_only.worktree_state_path().is_none());
            assert_eq!(snapshot(fixture.temp.path()), before);
            let third =
                RepositoryStateContext::establish_or_open(&linked, Some(&fixture.selection()))
                    .expect("linked binding");
            assert_eq!(first.shared_state_path(), third.shared_state_path());
            assert_ne!(first.worktree_state_path(), third.worktree_state_path());
            let reopened =
                RepositoryStateContext::establish_or_open(&linked, Some(&fixture.selection()))
                    .expect("idempotent linked binding");
            assert_eq!(third.worktree_state_path(), reopened.worktree_state_path());
            let original = fixture.establish();
            assert_eq!(first.worktree_state_path(), original.worktree_state_path());
            first.revalidate().expect("original binding still valid");
        }

        #[test]
        fn copied_swapped_and_tampered_descriptors_are_rejected() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let first = fixture.establish();
            let other =
                Repository::init(fixture.temp.path().join("other")).expect("other repository");
            let second =
                RepositoryStateContext::establish_or_open(&other, Some(&fixture.selection()))
                    .expect("other binding");
            let first_path = first.shared_state_path().join(DESCRIPTOR);
            let second_path = second.shared_state_path().join(DESCRIPTOR);
            let first_bytes = fs::read(&first_path).expect("first descriptor");
            let second_bytes = fs::read(&second_path).expect("second descriptor");
            fs::write(&second_path, &first_bytes).expect("copy descriptor");
            let before = snapshot(fixture.temp.path());
            assert!(
                RepositoryStateContext::open_existing(&other, Some(&fixture.selection())).is_err()
            );
            assert_eq!(snapshot(fixture.temp.path()), before);
            fs::write(&first_path, &second_bytes).expect("swap descriptor");
            assert!(first.revalidate().is_err());
            fs::write(&first_path, &first_bytes).expect("restore descriptor");
            let mut value: serde_json::Value = serde_json::from_slice(&first_bytes).expect("JSON");
            value["payload"]["registration"]["version"] = serde_json::json!(99);
            fs::write(
                &first_path,
                serde_json::to_vec(&value).expect("tampered JSON"),
            )
            .expect("tamper descriptor");
            assert!(RepositoryStateContext::open_existing(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
        }

        #[test]
        fn alternate_root_and_removing_selection_do_not_unbind() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let first = fixture.establish();
            let alternate = fixture.temp.path().join("alternate");
            SafeRoot::open_or_create(&alternate).expect("alternate root");
            assert!(fixture
                .selection()
                .require_registered_root(&alternate)
                .is_err());
            fixture.configure(Some(&alternate));
            let selection = fixture.selection();
            assert!(
                RepositoryStateContext::open_existing(&fixture.repo, Some(&selection)).is_err()
            );
            assert!(
                RepositoryStateContext::establish_or_open(&fixture.repo, Some(&selection)).is_err()
            );
            assert!(fs::read_dir(&alternate)
                .expect("alternate empty")
                .next()
                .is_none());
            assert!(first.revalidate().is_err());
            fixture.configure(None);
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert!(!fixture.repo.commondir().join("maco").exists());
        }

        #[test]
        fn default_registry_keeps_the_persisted_account_path() {
            let path = crate::machine_global::repository_state_registry_path()
                .expect("canonical account registry path");
            assert_eq!(
                path.file_name(),
                Some(std::ffi::OsStr::new(
                    ".maco-repository-state-registrations-v1"
                ))
            );
        }

        #[test]
        fn persisted_registry_prevents_reopening_stale_local_state() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let registry = fixture
                .config
                .parent()
                .expect("configuration directory")
                .join(".maco-repository-state-registrations-v1");
            let selection = fixture.selection().with_test_registry(registry.clone());
            let external =
                RepositoryStateContext::establish_or_open(&fixture.repo, Some(&selection))
                    .expect("persisted external binding");

            let new_default_config = fixture.config.with_file_name("new-machine-global.json");
            let local_only = crate::machine_global::MachineGlobalConfig {
                version: VERSION,
                state_root: fixture.temp.path().join("machine-state"),
                repository_state_root: None,
                supervisor_worktree_root: None,
                roots: Vec::new(),
            };
            fs::write(
                &new_default_config,
                serde_json::to_vec(&local_only).expect("local-only config JSON"),
            )
            .expect("write local-only config");
            fs::set_permissions(&new_default_config, fs::Permissions::from_mode(0o600))
                .expect("private config");
            let new_default = RepositoryStateSelection::load(&new_default_config)
                .expect("local-only selection")
                .with_test_registry(registry);
            crate::machine_global::with_test_repository_state_selection(new_default, || {
                let (shared, _) =
                    open_shared_control_for(&fixture.repo, false).expect("reopen external state");
                assert_eq!(shared.path(), external.shared_state_path());

                let common = fixture.repo.commondir();
                let local =
                    SafeRoot::open_or_create(common.join("maco/state")).expect("stale local state");
                fs::write(local.path().join("stale"), b"old state").expect("stale data");
                let before = snapshot(fixture.temp.path());
                for create in [false, true] {
                    assert!(open_shared_control_for(&fixture.repo, create).is_err());
                }
                assert_eq!(snapshot(fixture.temp.path()), before);

                fs::rename(&fixture.config, fixture.config.with_extension("old"))
                    .expect("remove pinned config from its registered path");
                let before = snapshot(fixture.temp.path());
                for create in [false, true] {
                    assert!(open_shared_control_for(&fixture.repo, create).is_err());
                }
                assert_eq!(snapshot(fixture.temp.path()), before);
            });
        }

        #[test]
        fn alternate_config_and_xdg_authority_cannot_create_an_empty_registration_domain() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            fixture.establish();
            let other_dir = fixture.temp.path().join("other-xdg-mars");
            SafeRoot::open_or_create(&other_dir).expect("alternate config directory");
            let other_config = other_dir.join("machine-global.json");
            fs::copy(&fixture.config, &other_config).expect("alternate config");
            let original = RepositoryStateSelection::load(&fixture.config).expect("config A");
            let other = RepositoryStateSelection::load(&other_config).expect("config B");
            assert_eq!(
                original.registry_path().expect("canonical A"),
                other.registry_path().expect("canonical B")
            );
            let selection = other.with_test_registry(fixture.registry());
            let before = snapshot(fixture.temp.path());
            assert!(
                RepositoryStateContext::open_existing(&fixture.repo, Some(&selection)).is_err()
            );
            assert!(
                RepositoryStateContext::establish_or_open(&fixture.repo, Some(&selection)).is_err()
            );
            assert_eq!(snapshot(fixture.temp.path()), before);
            let alternate = other_dir.join("alternate-control");
            SafeRoot::open_or_create(&alternate).expect("alternate root");
            let mut config: crate::machine_global::MachineGlobalConfig =
                serde_json::from_slice(&fs::read(&other_config).expect("alternate config bytes"))
                    .expect("alternate config JSON");
            config.repository_state_root = Some(alternate.clone());
            fs::write(
                &other_config,
                serde_json::to_vec(&config).expect("alternate config JSON"),
            )
            .expect("select root B from config B");
            let selection = RepositoryStateSelection::load(&other_config)
                .expect("config B/root B")
                .with_test_registry(fixture.registry());
            let before = snapshot(fixture.temp.path());
            assert!(
                RepositoryStateContext::establish_or_open(&fixture.repo, Some(&selection)).is_err()
            );
            assert_eq!(snapshot(fixture.temp.path()), before);
            // An unrelated repository still uses legacy state in this account.
            let unrelated =
                Repository::init(fixture.temp.path().join("legacy-repo")).expect("legacy repo");
            fixture.configure(None);
            assert!(
                ensure_legacy_allowed(unrelated.commondir(), Some(&fixture.selection())).is_ok()
            );
            fs::create_dir(fixture.repo.workdir().expect("worktree").join(".worktrees"))
                .expect("discoverable sweep root");
            assert!(ensure_legacy_workspace_allowed(
                fixture.temp.path(),
                Some(&fixture.selection())
            )
            .is_err());
        }

        #[test]
        fn workspace_admission_ignores_nested_repositories_outside_sweep_discovery() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let repository = fixture.temp.path().join("unrelated/nested");
            let nested = Repository::init(&repository).expect("nested repository");
            fs::create_dir(repository.join(".worktrees")).expect("nested sweep root");
            RepositoryStateContext::establish_or_open(&nested, Some(&fixture.selection()))
                .expect("nested external binding");
            fixture.configure(None);
            let before = snapshot(fixture.temp.path());
            ensure_legacy_workspace_allowed(fixture.temp.path(), Some(&fixture.selection()))
                .expect("nested repository is outside sweep discovery");
            assert_eq!(snapshot(fixture.temp.path()), before);
            assert!(ensure_legacy_workspace_allowed(
                repository.parent().expect("direct-child workspace"),
                Some(&fixture.selection())
            )
            .is_err());
        }

        #[test]
        fn completed_namespace_is_never_recreated_after_rename_or_removal() {
            for remove in [false, true] {
                let Some(fixture) = Fixture::try_new() else {
                    return;
                };
                let context = fixture.establish();
                let shared = context.shared_state_path();
                if remove {
                    fs::remove_dir_all(&shared).expect("remove completed namespace");
                } else {
                    fs::rename(&shared, fixture.temp.path().join("renamed-namespace"))
                        .expect("rename completed namespace");
                }
                let before = snapshot(fixture.temp.path());
                assert!(RepositoryStateContext::establish_or_open(
                    &fixture.repo,
                    Some(&fixture.selection())
                )
                .is_err());
                assert!(RepositoryStateContext::open_existing(
                    &fixture.repo,
                    Some(&fixture.selection())
                )
                .is_err());
                assert!(!shared.exists());
                assert_eq!(snapshot(fixture.temp.path()), before);
            }
        }

        #[test]
        fn completed_namespace_removed_after_verification_is_never_recreated() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let context = fixture.establish();
            let shared = context.shared_state_path();
            COMPLETED_SHARED_VERIFICATION_HOOK.with(|hook| {
                hook.set(Some(|path| {
                    fs::remove_dir_all(path)
                        .expect("remove namespace after completed verification");
                }));
            });
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert!(!shared.exists(), "completed namespace was recreated");
            assert!(context.revalidate().is_err());
        }

        #[test]
        fn completed_worktree_namespace_is_never_recreated_after_removal_rename_or_replacement() {
            for replace in [0, 1, 2] {
                let Some(fixture) = Fixture::try_new() else {
                    return;
                };
                let context = fixture.establish();
                let directory = context.worktree_state_path().expect("worktree namespace");
                let descriptor =
                    fs::read(directory.join(WORKTREE_DESCRIPTOR)).expect("worktree descriptor");
                if replace == 0 {
                    fs::remove_dir_all(directory).expect("remove completed worktree namespace");
                } else {
                    fs::rename(
                        directory,
                        fixture.temp.path().join("old-worktree-namespace"),
                    )
                    .expect("rename completed worktree namespace");
                    if replace == 2 {
                        SafeRoot::open_or_create(directory).expect("replacement namespace");
                        let descriptor_path = directory.join(WORKTREE_DESCRIPTOR);
                        fs::write(&descriptor_path, &descriptor).expect("copy descriptor");
                        fs::set_permissions(&descriptor_path, fs::Permissions::from_mode(0o600))
                            .expect("private replacement descriptor");
                    }
                }
                let before = snapshot(fixture.temp.path());
                assert!(RepositoryStateContext::establish_or_open(
                    &fixture.repo,
                    Some(&fixture.selection())
                )
                .is_err());
                assert!(RepositoryStateContext::open_existing(
                    &fixture.repo,
                    Some(&fixture.selection())
                )
                .is_err());
                assert!(context.revalidate().is_err());
                assert_eq!(snapshot(fixture.temp.path()), before);
                if replace != 2 {
                    assert!(!directory.exists());
                }
            }
        }

        #[test]
        fn interrupted_initial_pin_can_complete_its_original_epoch() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let selection = fixture.selection();
            let path = fixture.registry();
            let parent = open_registry_parent(&path).expect("authority parent");
            let authority = create_registry(&parent, &path).expect("authority");
            let lock =
                BoundStateLock::acquire_mount_fenced(&authority, REGISTRY_LOCK).expect("lock");
            let auth = RepositoryBindingAuthenticator::open(&authority, true).expect("key");
            let (common, worktree) =
                repository_directories(&fixture.repo).expect("repository directories");
            let root = open_control_root(&fixture.root).expect("root");
            let registration = Registration {
                version: VERSION,
                common: DirectoryBinding::from_root(&common),
                state_root: DirectoryBinding::from_root(&root),
                authority: DirectoryBinding::from_root(&authority),
                config_authority: selection.config_authority(),
                epoch: random_identifier().expect("epoch"),
                completed: None,
                migration: None,
            };
            let name = registration_name(&registration.common).expect("registration name");
            write_authenticated(&authority, &name, &registration, &auth, &authority, &lock)
                .expect("initial pin");
            let shared =
                create_control_child(&root, &registration.common.namespace().expect("namespace"))
                    .expect("interrupted shared directory");
            let worktrees = create_control_child(&shared, "worktrees").expect("worktrees");
            create_control_child(
                &worktrees,
                &DirectoryBinding::from_root(&worktree)
                    .namespace()
                    .expect("worktree namespace"),
            )
            .expect("interrupted worktree directory");
            drop(lock);
            assert!(
                RepositoryStateContext::open_existing(&fixture.repo, Some(&selection)).is_err()
            );
            fixture.establish().revalidate().expect("completed binding");
            let completed: Registration =
                read_authenticated(&authority, &name, &auth).expect("completion record");
            assert_eq!(completed.epoch, registration.epoch);
            assert!(completed.completed.is_some());
        }

        #[test]
        fn moved_common_directory_cannot_create_a_new_claim_domain() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            fixture.establish();
            let moved = fixture.temp.path().join("moved-repository");
            fs::rename(fixture.repo.workdir().expect("worktree"), &moved).expect("move repository");
            let repo = Repository::open(&moved).expect("moved repository");
            let before = snapshot(fixture.temp.path());
            assert!(
                RepositoryStateContext::open_existing(&repo, Some(&fixture.selection())).is_err()
            );
            assert!(
                RepositoryStateContext::establish_or_open(&repo, Some(&fixture.selection()))
                    .is_err()
            );
            assert_eq!(snapshot(fixture.temp.path()), before);
        }

        #[test]
        fn partial_binding_is_denied_without_reader_or_writer_recovery() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let context = fixture.establish();
            fs::remove_file(context.shared_state_path().join(DESCRIPTOR))
                .expect("remove descriptor");
            let before = snapshot(fixture.temp.path());
            assert!(RepositoryStateContext::open_existing(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert_eq!(snapshot(fixture.temp.path()), before);
        }

        #[test]
        fn configuration_aliases_unknown_fields_and_versions_are_rejected() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let alias = fixture.config.with_file_name("config-alias.json");
            symlink(&fixture.config, &alias).expect("configuration alias");
            assert!(RepositoryStateSelection::load(&alias).is_err());
            for bytes in [
                br#"{"version":2,"state_root":"/state","roots":[]}"#.as_slice(),
                br#"{"version":1,"state_root":"/state","roots":[],"unknown":true}"#.as_slice(),
            ] {
                fs::write(&fixture.config, bytes).expect("invalid configuration");
                assert!(RepositoryStateSelection::load(&fixture.config).is_err());
            }
            assert!(fixture
                .root
                .read_dir()
                .expect("state root")
                .next()
                .is_none());
        }

        #[test]
        fn replaced_root_or_namespace_is_rejected_even_with_copied_contents() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let first = fixture.establish();
            let old_root = fixture.temp.path().join("previous-control");
            fs::rename(&fixture.root, &old_root).expect("replace root");
            SafeRoot::open_or_create(&fixture.root).expect("new root");
            assert!(first.revalidate().is_err());
            assert!(RepositoryStateContext::open_existing(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            fs::remove_dir(&fixture.root).expect("empty replacement root");
            fs::rename(&old_root, &fixture.root).expect("restore root");
            let shared = first.shared_state_path();
            let descriptor = fs::read(shared.join(DESCRIPTOR)).expect("descriptor");
            let moved = fixture.temp.path().join("previous-namespace");
            fs::rename(&shared, moved).expect("move namespace");
            SafeRoot::open_or_create(&shared).expect("replacement namespace");
            fs::write(shared.join(DESCRIPTOR), descriptor).expect("copied descriptor");
            fs::set_permissions(shared.join(DESCRIPTOR), fs::Permissions::from_mode(0o600))
                .expect("private descriptor");
            assert!(RepositoryStateContext::open_existing(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
        }

        #[test]
        fn symlinks_unsafe_modes_and_multiple_links_fail_closed() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let alias = fixture.temp.path().join("root-alias");
            symlink(&fixture.root, &alias).expect("symlink root");
            fixture.configure(Some(&alias));
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert!(!fixture.registry().exists());
            fixture.configure(Some(&fixture.root));
            let context = fixture.establish();
            let descriptor = context.shared_state_path().join(DESCRIPTOR);
            for mode in [0o644, 0o777] {
                fs::set_permissions(&descriptor, fs::Permissions::from_mode(mode))
                    .expect("unsafe descriptor");
                assert!(RepositoryStateContext::open_existing(
                    &fixture.repo,
                    Some(&fixture.selection())
                )
                .is_err());
            }
            fs::set_permissions(&descriptor, fs::Permissions::from_mode(0o600))
                .expect("restore private descriptor");
            let link = fixture.temp.path().join("descriptor-link");
            fs::hard_link(&descriptor, &link).expect("second link");
            assert!(context.revalidate().is_err());
            fs::remove_file(link).expect("remove second link");
            let bytes = fs::read(&descriptor).expect("descriptor bytes");
            let saved = fixture.temp.path().join("saved-descriptor");
            fs::write(&saved, bytes).expect("save descriptor");
            fs::remove_file(&descriptor).expect("unlink descriptor");
            symlink(&saved, &descriptor).expect("descriptor symlink");
            assert!(context.revalidate().is_err());
            fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o777))
                .expect("unsafe root");
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
        }

        #[test]
        fn foreign_uid_and_unsafe_private_metadata_are_rejected_without_privilege() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let metadata = fs::symlink_metadata(&fixture.root).expect("root metadata");
            let owner = unsafe { libc::geteuid() };
            assert!(validate_private_unix_metadata(&metadata, true, owner).is_ok());
            // Inject the expected owner to exercise the foreign-UID boundary
            // without requiring chown/root in CI.
            assert!(validate_private_unix_metadata(&metadata, true, owner ^ 1).is_err());
            fs::set_permissions(&fixture.root, fs::Permissions::from_mode(0o755))
                .expect("non-private root");
            assert!(open_control_root(&fixture.root).is_err());
        }

        #[test]
        fn v1_selection_read_preserves_the_exact_config_content_binding() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            let bytes = b"{ \n  \"version\": 1, \"state_root\": \"/state\", \"roots\": []\n}\n";
            fs::write(&fixture.config, bytes).expect("legacy bytes");
            let before =
                crate::machine_global::machine_global_config_content_binding(&fixture.config)
                    .expect("content binding");
            let selection = fixture.selection();
            assert!(selection.root().is_none());
            selection.revalidate().expect("same config");
            assert_eq!(fs::read(&fixture.config).expect("config bytes"), bytes);
            assert_eq!(
                crate::machine_global::machine_global_config_content_binding(&fixture.config)
                    .expect("unchanged binding"),
                before
            );
            let before = snapshot(fixture.temp.path());
            assert!(
                RepositoryStateContext::open_existing(&fixture.repo, Some(&selection))
                    .expect("legacy absent")
                    .is_none()
            );
            assert_eq!(snapshot(fixture.temp.path()), before);
            let legacy = RepositoryStateContext::establish_or_open(&fixture.repo, Some(&selection))
                .expect("legacy context");
            assert_eq!(legacy.execution_gate(), ExecutionGate::LegacyRepoLocal);
            assert!(!fixture.repo.commondir().join("maco").exists());
        }

        #[test]
        fn missing_registry_key_is_not_recreated_and_legacy_state_is_not_migrated() {
            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            fixture.establish();
            let key = fixture.registry().join("repository-state-binding-v1.key");
            fs::remove_file(&key).expect("remove key");
            let before = snapshot(fixture.temp.path());
            assert!(RepositoryStateContext::open_existing(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert_eq!(snapshot(fixture.temp.path()), before);

            let Some(fixture) = Fixture::try_new() else {
                return;
            };
            SafeRoot::open_or_create(fixture.repo.commondir().join("maco/state"))
                .expect("legacy state");
            let before = snapshot(fixture.temp.path());
            assert!(RepositoryStateContext::establish_or_open(
                &fixture.repo,
                Some(&fixture.selection())
            )
            .is_err());
            assert_eq!(snapshot(fixture.temp.path()), before);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "repository_state/store_tests.rs"]
mod store_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "repository_state/query_tests.rs"]
mod query_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "repository_state/coordination_query_tests.rs"]
mod coordination_query_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "repository_state/confinement_tests.rs"]
mod confinement_tests;
