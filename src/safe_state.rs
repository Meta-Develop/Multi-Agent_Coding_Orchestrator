//! Filesystem primitives for security-sensitive local state.
//!
//! These helpers deliberately reject filesystem features that cannot be
//! validated without following an attacker-controlled link. State files are
//! regular, single-link files inside an owner-private directory; replacement
//! is atomic and durable; locks use a stable kernel-locked inode.

use anyhow::{bail, Context, Result};
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::{
    collections::{hash_map::RandomState, BTreeSet},
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    hash::{BuildHasher, Hash, Hasher},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::{
    ffi::{OsStrExt, OsStringExt},
    fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    io::{AsRawFd, FromRawFd, RawFd},
};

#[cfg(windows)]
use std::os::windows::{
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawHandle,
};

pub const DEFAULT_MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_MAX_TEXT_BYTES: u64 = 2 * 1024 * 1024;

/// An observed entry violates a state file or directory content bound.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct StateContentViolation(pub String);

#[cfg(target_os = "linux")]
const MAX_TREE_DEPTH: usize = 128;
#[cfg(unix)]
const MAX_TREE_ENTRIES: usize = 1_000_000;
#[cfg(target_os = "linux")]
const ENTRY_QUARANTINE_PREFIX: &str = ".mars-entry-quarantine-";
#[cfg(target_os = "linux")]
const LEGACY_ENTRY_QUARANTINE_PREFIX: &str = ".maco-entry-quarantine-";
#[cfg(unix)]
const TEMP_QUARANTINE_PREFIX: &str = ".mars-temp-quarantine-";
#[cfg(unix)]
const LEGACY_TEMP_QUARANTINE_PREFIX: &str = ".maco-temp-quarantine-";
#[cfg(unix)]
const TEMP_QUARANTINE_V2_PREFIX: &str = ".mars-temp-quarantine-v2-";
#[cfg(unix)]
const LEGACY_TEMP_QUARANTINE_V2_PREFIX: &str = ".maco-temp-quarantine-v2-";
#[cfg(unix)]
const TEMP_QUARANTINE_V2_DOMAIN: &[u8] = b"MACO\0temp-quarantine\0v2\0";
#[cfg(target_os = "linux")]
const DELETION_QUARANTINE_PREFIX: &str = ".mars-delete-";
#[cfg(unix)]
const DELETION_QUARANTINE_V2_PREFIX: &str = ".mars-delete-v2-";
#[cfg(target_os = "linux")]
const LEGACY_DELETION_QUARANTINE_PREFIX: &str = ".maco-delete-";
#[cfg(unix)]
const LEGACY_DELETION_QUARANTINE_V2_PREFIX: &str = ".maco-delete-v2-";
#[cfg(unix)]
const DELETION_QUARANTINE_V2_DOMAIN: &[u8] = b"MACO\0deletion-quarantine\0v2\0";
const LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(10);

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileIdentity {
    pub device: u64,
    pub file: u64,
}

#[derive(Debug, Clone)]
pub struct SafeRoot {
    path: PathBuf,
    identity: FileIdentity,
    directory: Arc<File>,
    policy: RootPolicy,
    #[cfg(unix)]
    parent: Option<Arc<SafeRoot>>,
}

#[derive(Debug)]
pub struct ReservedDirectory {
    path: PathBuf,
    #[cfg(unix)]
    name: OsString,
    identity: FileIdentity,
    #[cfg(unix)]
    directory: File,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectChildType {
    SingleLinkRegularFile,
    Directory,
}

#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct DirectChildBinding {
    name: OsString,
    identity: FileIdentity,
    root_identity: FileIdentity,
    kind: DirectChildType,
    file: File,
}

#[cfg(unix)]
impl DirectChildBinding {
    pub(crate) fn verify(&self, root: &SafeRoot) -> Result<()> {
        root.verify()?;
        if self.root_identity != *root.identity() {
            bail!("direct child binding was presented with a different root inode");
        }
        #[cfg(unix)]
        {
            let handle = fstat(self.file.as_raw_fd())?;
            validate_owned_direct_child_stat(&handle, &self.identity, self.kind)?;
            let name = c_string(&self.name)?;
            let rebound = fstatat_no_follow(root.directory.as_raw_fd(), &name)?;
            validate_owned_direct_child_stat(&rebound, &self.identity, self.kind)?;
            Ok(())
        }
        #[cfg(not(unix))]
        bail!("identity-bound direct child verification is unsupported on this platform")
    }

    pub(crate) fn set_permissions_fenced(&self, root: &SafeRoot, mode: u32) -> Result<()> {
        self.verify(root)?;
        #[cfg(unix)]
        {
            self.file
                .set_permissions(fs::Permissions::from_mode(mode))
                .with_context(|| {
                    format!(
                        "failed to set permissions on bound direct child {}",
                        root.path().join(&self.name).display()
                    )
                })?;
            let after = fstat(self.file.as_raw_fd())?;
            if unsigned_to_u32(after.st_mode & 0o777) != mode & 0o777 {
                bail!("bound direct child permissions did not reach the requested mode");
            }
            self.verify(root)
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            bail!("descriptor-relative permission changes are unsupported on this platform")
        }
    }

    pub(crate) fn unlink_fenced(self, root: &SafeRoot) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.verify(root)?;
            let root_stat = fstat(root.directory.as_raw_fd())?;
            validate_owned_direct_child_stat(
                &root_stat,
                root.identity(),
                DirectChildType::Directory,
            )?;
            if root_stat.st_mode & 0o777 != 0o700 {
                bail!("direct child quarantine requires an owner-private root");
            }
            let handle_before = fstat(self.file.as_raw_fd())?;
            if handle_before.st_mode & 0o777 != 0o600 {
                bail!("direct child must be owner-private before quarantine unlink");
            }
            let quarantine_name = entry_quarantine_name(&self.name, &self.identity);
            quarantine_regular_file(root, &self.name, &quarantine_name, &self.identity)?;
            sync_directory(root)?;
            run_direct_child_before_quarantine_unlink_hook();

            let source = c_string(&self.name)?;
            if fstatat_optional_no_follow(root.directory.as_raw_fd(), &source)?.is_some() {
                bail!("direct child source name reappeared after quarantine");
            }
            let quarantine = c_string(&quarantine_name)?;
            unlink_quarantined_regular(root, &quarantine_name, &self.identity)?;
            if fstatat_optional_no_follow(root.directory.as_raw_fd(), &quarantine)?.is_some() {
                bail!("quarantined direct child pathname still exists after unlink");
            }
            if fstatat_optional_no_follow(root.directory.as_raw_fd(), &source)?.is_some() {
                bail!("direct child source name reappeared during quarantine unlink");
            }
            let handle = fstat(self.file.as_raw_fd())?;
            if identity_from_stat(&handle) != self.identity
                || handle.st_mode & libc::S_IFMT != libc::S_IFREG
                || handle.st_uid != unsafe { libc::geteuid() }
                || handle.st_nlink != 0
            {
                bail!("unlinked direct child descriptor changed unexpectedly");
            }
            sync_directory(root)?;
            root.verify()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self, root);
            bail!("atomic quarantine direct child unlink is unsupported on this platform")
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
type DirectoryTestHook = Option<Box<dyn FnOnce()>>;

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static DIRECT_CHILD_BEFORE_QUARANTINE_UNLINK_HOOK: std::cell::RefCell<DirectoryTestHook> =
        std::cell::RefCell::new(None);
}

#[cfg(all(test, target_os = "linux"))]
fn set_direct_child_before_quarantine_unlink_hook(hook: impl FnOnce() + 'static) {
    DIRECT_CHILD_BEFORE_QUARANTINE_UNLINK_HOOK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(all(test, target_os = "linux"))]
fn run_direct_child_before_quarantine_unlink_hook() {
    let hook = DIRECT_CHILD_BEFORE_QUARANTINE_UNLINK_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

#[cfg(all(not(test), target_os = "linux"))]
fn run_direct_child_before_quarantine_unlink_hook() {}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static FAIL_DIRECTORY_SYNC: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    static BEFORE_FAILED_RENAME_ROLLBACK: std::cell::RefCell<DirectoryTestHook> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn fail_next_directory_sync(path: &Path) {
    FAIL_DIRECTORY_SYNC.with(|slot| slot.replace(Some(path.to_path_buf())));
}

/// One-shot injected directory sync failure for the directory at `path`.
#[cfg(all(test, target_os = "linux"))]
fn check_injected_directory_sync_failure(path: &Path) -> Result<()> {
    let injected = FAIL_DIRECTORY_SYNC.with(|slot| {
        let mut armed = slot.borrow_mut();
        if armed.as_deref() == Some(path) {
            armed.take();
            true
        } else {
            false
        }
    });
    if injected {
        return Err(std::io::Error::from_raw_os_error(libc::EIO))
            .context("injected directory sync failure");
    }
    Ok(())
}

impl ReservedDirectory {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn bind_owner_private_pinned(&self, root: &SafeRoot) -> Result<SafeRoot> {
        self.bind_owner_private_pinned_at(root, &self.name)
    }

    #[cfg(target_os = "linux")]
    fn bind_owner_private_pinned_at(&self, root: &SafeRoot, name: &OsStr) -> Result<SafeRoot> {
        let child = SafeRoot {
            path: root.path.join(name),
            identity: self.identity.clone(),
            directory: Arc::new(self.directory.try_clone()?),
            policy: RootPolicy::OwnerPrivate,
            parent: Some(Arc::new(root.clone())),
        };
        child.verify_descriptor_pinned()?;
        Ok(child)
    }

    pub fn verify(&self, root: &SafeRoot) -> Result<()> {
        root.verify()?;
        #[cfg(unix)]
        {
            let handle = fstat(self.directory.as_raw_fd())?;
            if identity_from_stat(&handle) != self.identity {
                bail!(
                    "reserved directory handle identity changed: {}",
                    self.path.display()
                );
            }
            let name = c_string(&self.name)?;
            let rebound = fstatat_no_follow(root.directory.as_raw_fd(), &name)?;
            if rebound.st_mode & libc::S_IFMT != libc::S_IFDIR
                || identity_from_stat(&rebound) != self.identity
            {
                bail!(
                    "reserved directory name no longer identifies its opened inode: {}",
                    self.path.display()
                );
            }
            Ok(())
        }
        #[cfg(not(unix))]
        bail!("identity-bound directory reservations are unsupported on this platform")
    }

    pub fn is_empty(&self) -> Result<bool> {
        #[cfg(unix)]
        {
            let mut budget = TreeBudget::new();
            Ok(directory_entries(self.directory.as_raw_fd(), &mut budget)?.is_empty())
        }
        #[cfg(not(unix))]
        bail!("handle-relative directory inspection is unsupported on this platform")
    }
}

#[derive(Debug, Clone, Copy)]
enum RootPolicy {
    OwnerPrivate,
    Managed,
}

impl SafeRoot {
    /// Creates or opens an owner-private directory without traversing links.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_or_create_with_policy(path.as_ref(), RootPolicy::OwnerPrivate, false)
    }

    /// Creates or opens an owner-private directory, requiring the containing
    /// directory of every walked component to be flushed successfully.
    pub(crate) fn open_or_create_and_flush_parents(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_or_create_with_policy(path.as_ref(), RootPolicy::OwnerPrivate, true)
    }

    /// Creates or opens a current-user-owned managed directory. Existing 0700
    /// and 0755-style roots are accepted, but group/world-writable roots are
    /// refused and existing permissions are never changed.
    pub fn open_or_create_managed(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_or_create_with_policy(path.as_ref(), RootPolicy::Managed, false)
    }

    fn open_or_create_with_policy(
        path: &Path,
        policy: RootPolicy,
        strict_parent_flush: bool,
    ) -> Result<Self> {
        let path = absolute_normalized(path)?;
        let directory = secure_create_directory(&path, policy, strict_parent_flush)?;
        let metadata = directory
            .metadata()
            .with_context(|| format!("failed to inspect safe root handle {}", path.display()))?;
        ensure_directory_metadata(&path, &metadata)?;
        ensure_root_policy(&path, &metadata, policy)?;
        #[cfg(windows)]
        let identity = identity_from_open_handle(&directory, &path)?;
        #[cfg(not(windows))]
        let identity = identity_from_metadata(&metadata);
        Ok(Self {
            path,
            identity,
            directory: Arc::new(directory),
            policy,
            #[cfg(unix)]
            parent: None,
        })
    }

    /// Opens an existing directory and verifies it without changing it.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self> {
        let path = absolute_normalized(path.as_ref())?;
        let directory = open_existing_directory(&path)?;
        Self::from_opened_directory(path, directory, RootPolicy::Managed)
    }

    /// Validates an already opened existing directory under the requested root policy.
    fn from_opened_directory(path: PathBuf, directory: File, policy: RootPolicy) -> Result<Self> {
        let metadata = directory
            .metadata()
            .with_context(|| format!("failed to inspect safe root handle {}", path.display()))?;
        ensure_directory_metadata(&path, &metadata)?;
        ensure_root_policy(&path, &metadata, policy)?;
        #[cfg(windows)]
        let identity = identity_from_open_handle(&directory, &path)?;
        #[cfg(not(windows))]
        let identity = identity_from_metadata(&metadata);
        Ok(Self {
            path,
            identity,
            directory: Arc::new(directory),
            policy,
            #[cfg(unix)]
            parent: None,
        })
    }

    /// Opens an existing directory without creating anything, flushing the
    /// containing directory of every walked component. A failed parent
    /// open or flush is returned to the caller.
    /// A missing component fails with a downcastable `NotFound` io error.
    #[cfg(unix)]
    pub(crate) fn open_existing_and_flush_parents(path: impl AsRef<Path>) -> Result<Self> {
        let path = absolute_normalized(path.as_ref())?;
        let directory = open_unix_directory_with(&path, DirectoryWalk::FlushParents)?;
        Self::from_opened_directory(path, directory, RootPolicy::Managed)
    }

    /// Opens an existing directory; non-unix platforms have no parent flush.
    #[cfg(not(unix))]
    pub(crate) fn open_existing_and_flush_parents(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_existing(path)
    }

    /// Opens an owner-private directory through root- or current-user-owned ancestors.
    /// Ancestors with group or world write permission must have the sticky bit set.
    #[cfg(unix)]
    pub(crate) fn open_existing_owner_private_with_safe_ancestors(
        path: impl AsRef<Path>,
    ) -> Result<Self> {
        let path = path.as_ref();
        // Normalization would otherwise skip the component before `..`.
        if path.components().any(|part| part == Component::ParentDir) {
            bail!(
                "safe root path contains a parent component: {}",
                path.display()
            );
        }
        let path = absolute_normalized(path)?;
        let directory = open_unix_directory_with(&path, DirectoryWalk::SafeAncestors)?;
        Self::from_opened_directory(path, directory, RootPolicy::OwnerPrivate)
    }

    #[cfg(not(unix))]
    pub(crate) fn open_existing_owner_private_with_safe_ancestors(
        path: impl AsRef<Path>,
    ) -> Result<Self> {
        Self::open_existing(path)
    }

    /// Checks an existing scratch base and its ancestors before creating a child.
    #[cfg(target_os = "linux")]
    pub(crate) fn check_safe_scratch_base(path: &Path) -> Result<()> {
        let directory = open_unix_directory_with(path, DirectoryWalk::SafeAncestors)?;
        check_safe_ancestor(&directory, path)
    }

    /// Requires the pinned directory to satisfy the owner-private policy.
    #[cfg(target_os = "linux")]
    pub(crate) fn require_owner_private(mut self) -> Result<Self> {
        self.policy = RootPolicy::OwnerPrivate;
        self.verify()?;
        Ok(self)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    /// Inspect the retained directory through a mount-confined openat2 lookup.
    /// External control-root validation requires openat2 even for an existing pin.
    #[cfg(target_os = "linux")]
    pub(crate) fn linux_pinned_root_metadata(&self) -> Result<fs::Metadata> {
        let directory = open_relative_openat2(
            self.directory.as_raw_fd(),
            Path::new("."),
            libc::O_RDONLY | libc::O_DIRECTORY,
            true,
        )
        .with_context(|| {
            format!(
                "failed to reopen pinned root with openat2: {}",
                self.path.display()
            )
        })?;
        let metadata = directory.metadata()?;
        if identity_from_metadata(&metadata) != self.identity {
            bail!(
                "safe root descriptor identity changed at {}",
                self.path.display()
            );
        }
        Ok(metadata)
    }

    /// Returns the Linux mount id shared by the held directory descriptor and its current
    /// pathname binding.
    ///
    /// Bind mounts can preserve device/inode identity while changing the kernel mount domain, so
    /// callers that treat one configured path as a physical authority boundary must retain this
    /// value for the lifetime of the live binding and recheck it as well as [`FileIdentity`].
    pub fn linux_mount_id(&self) -> Result<u64> {
        self.verify()?;
        #[cfg(target_os = "linux")]
        {
            Ok(linux_mount_identity_for_fd(self.directory.as_raw_fd())?.mount_id)
        }
        #[cfg(not(target_os = "linux"))]
        bail!(
            "safe-root mount identity verification requires Linux statx: {}",
            self.path.display()
        )
    }

    /// Verifies that both the held descriptor and rebound pathname remain on `expected_mount_id`.
    pub fn verify_linux_mount_id(&self, expected_mount_id: u64) -> Result<()> {
        let observed = self.linux_mount_id()?;
        if observed != expected_mount_id {
            bail!(
                "safe root mount id changed at {} (expected {}, observed {})",
                self.path.display(),
                expected_mount_id,
                observed
            );
        }
        Ok(())
    }

    /// Returns the mount id of an existing direct child without following a symbolic link.
    ///
    /// `None` denotes an absent child. The statx result is identity-checked against the same
    /// descriptor-relative `fstatat` observation before it is returned.
    pub fn direct_child_linux_mount_id(&self, name: impl AsRef<OsStr>) -> Result<Option<u64>> {
        let name = name.as_ref();
        validate_single_component(name)?;
        let _root_mount_id = self.linux_mount_id()?;
        #[cfg(target_os = "linux")]
        {
            let name_c = c_string(name)?;
            let Some(stat) = fstatat_optional_no_follow(self.directory.as_raw_fd(), &name_c)?
            else {
                self.verify_linux_mount_id(_root_mount_id)?;
                return Ok(None);
            };
            let mount =
                linux_mount_identity_at(self.directory.as_raw_fd(), &name_c, &stat)?.mount_id;
            self.verify_linux_mount_id(_root_mount_id)?;
            Ok(Some(mount))
        }
        #[cfg(not(target_os = "linux"))]
        bail!(
            "direct-child mount identity verification requires Linux statx: {}",
            self.path.join(name).display()
        )
    }

    pub fn verify(&self) -> Result<()> {
        let handle_metadata = self.directory.metadata().with_context(|| {
            format!(
                "failed to revalidate safe root handle {}",
                self.path.display()
            )
        })?;
        ensure_directory_metadata(&self.path, &handle_metadata)?;
        ensure_root_policy(&self.path, &handle_metadata, self.policy)?;
        #[cfg(windows)]
        let observed = identity_from_open_handle(&self.directory, &self.path)?;
        #[cfg(not(windows))]
        let observed = identity_from_metadata(&handle_metadata);
        if observed != self.identity {
            bail!(
                "safe root identity changed at {} (expected {:?}, observed {:?})",
                self.path.display(),
                self.identity,
                observed
            );
        }
        let path_handle = self.reopen_directory_binding().with_context(|| {
            format!(
                "safe root path is no longer reachable: {}",
                self.path.display()
            )
        })?;
        let path_metadata = path_handle.metadata().with_context(|| {
            format!(
                "failed to inspect safe root path handle {}",
                self.path.display()
            )
        })?;
        ensure_directory_metadata(&self.path, &path_metadata)?;
        ensure_root_policy(&self.path, &path_metadata, self.policy)?;
        #[cfg(windows)]
        let path_identity = identity_from_open_handle(&path_handle, &self.path)?;
        #[cfg(not(windows))]
        let path_identity = identity_from_metadata(&path_metadata);
        if path_identity != self.identity {
            bail!(
                "safe root path was replaced at {} (expected {:?}, observed {:?})",
                self.path.display(),
                self.identity,
                path_identity
            );
        }
        #[cfg(target_os = "linux")]
        {
            let held_mount = linux_mount_identity_for_fd(self.directory.as_raw_fd())?.mount_id;
            verify_linux_mount_for_fd(path_handle.as_raw_fd(), held_mount, "safe root path")?;
            if let Some(parent) = &self.parent {
                self.verify_child_mount(parent, &path_handle)?;
            }
        }
        Ok(())
    }

    /// Validates the held directory and its parent-relative binding. The
    /// caller checks the top-level pathname at its transaction boundaries.
    #[cfg(unix)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn verify_descriptor_pinned(&self) -> Result<()> {
        let held = fstat(self.directory.as_raw_fd())?;
        if held.st_nlink == 0 || identity_from_stat(&held) != self.identity {
            bail!(
                "safe root descriptor is unlinked or changed at {}",
                self.path.display()
            );
        }
        let metadata = self.directory.metadata()?;
        ensure_directory_metadata(&self.path, &metadata)?;
        ensure_root_policy(&self.path, &metadata, self.policy)?;
        if let Some(parent) = &self.parent {
            parent.verify_descriptor_pinned()?;
            let name = self.path.file_name().context("missing safe child name")?;
            let rebound = openat_directory(parent.directory.as_raw_fd(), &c_string(name)?)?;
            let stat = fstat(rebound.as_raw_fd())?;
            if stat.st_nlink == 0 || identity_from_stat(&stat) != self.identity {
                bail!("safe root child binding changed at {}", self.path.display());
            }
            #[cfg(target_os = "linux")]
            self.verify_child_mount(parent, &rebound)?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    #[allow(dead_code)]
    pub(crate) fn verify_descriptor_pinned(&self) -> Result<()> {
        self.verify()
    }

    #[cfg(target_os = "linux")]
    fn verify_child_mount(&self, parent: &SafeRoot, rebound: &File) -> Result<()> {
        let parent_mount = linux_mount_identity_for_fd(parent.directory.as_raw_fd())?.mount_id;
        verify_linux_mount_for_fd(
            self.directory.as_raw_fd(),
            parent_mount,
            "safe child directory",
        )?;
        verify_linux_mount_for_fd(rebound.as_raw_fd(), parent_mount, "rebound child directory")
    }

    fn reopen_directory_binding(&self) -> Result<File> {
        #[cfg(unix)]
        if let Some(parent) = &self.parent {
            parent.verify()?;
            let name = self.path.file_name().context("missing safe child name")?;
            return openat_directory(parent.directory.as_raw_fd(), &c_string(name)?);
        }
        open_existing_directory(&self.path)
    }

    pub fn direct_child(&self, name: impl AsRef<OsStr>) -> Result<PathBuf> {
        let name = name.as_ref();
        validate_single_component(name)?;
        Ok(self.path.join(name))
    }

    pub fn ensure_direct_child_absent(&self, name: impl AsRef<OsStr>) -> Result<()> {
        self.ensure_direct_child_absent_with(name.as_ref(), Self::verify)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn ensure_direct_child_absent_pinned(&self, name: impl AsRef<OsStr>) -> Result<()> {
        self.ensure_direct_child_absent_with(name.as_ref(), Self::verify_descriptor_pinned)
    }

    fn ensure_direct_child_absent_with(
        &self,
        name: &OsStr,
        verify: fn(&Self) -> Result<()>,
    ) -> Result<()> {
        validate_single_component(name)?;
        verify(self)?;
        #[cfg(unix)]
        {
            let name_c = c_string(name)?;
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    self.directory.as_raw_fd(),
                    name_c.as_ptr(),
                    &mut stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
            {
                bail!(StateContentViolation(format!(
                    "managed direct child must not already exist: {}",
                    self.path.join(name).display()
                )));
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error).with_context(|| {
                    format!(
                        "failed to inspect direct child {}",
                        self.path.join(name).display()
                    )
                });
            }
            Ok(())
        }
        #[cfg(not(unix))]
        bail!("handle-relative direct-child inspection is unsupported on this platform")
    }

    pub fn direct_child_exists(&self, name: impl AsRef<OsStr>) -> Result<bool> {
        self.direct_child_exists_with(name.as_ref(), Self::verify)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn direct_child_exists_pinned(&self, name: impl AsRef<OsStr>) -> Result<bool> {
        self.direct_child_exists_with(name.as_ref(), Self::verify_descriptor_pinned)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn direct_child_kind_pinned(
        &self,
        name: &OsStr,
    ) -> Result<Option<BoundedTreeEntryKind>> {
        validate_single_component(name)?;
        self.verify_descriptor_pinned()?;
        let stat = fstatat_optional_no_follow(self.directory.as_raw_fd(), &c_string(name)?)?;
        Ok(stat.map(|stat| match stat.st_mode & libc::S_IFMT {
            libc::S_IFDIR => BoundedTreeEntryKind::Directory,
            libc::S_IFREG => BoundedTreeEntryKind::RegularFile,
            libc::S_IFLNK => BoundedTreeEntryKind::Symlink,
            _ => BoundedTreeEntryKind::Special,
        }))
    }

    fn direct_child_exists_with(
        &self,
        name: &OsStr,
        verify: fn(&Self) -> Result<()>,
    ) -> Result<bool> {
        validate_single_component(name)?;
        verify(self)?;
        #[cfg(unix)]
        {
            let name_c = c_string(name)?;
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    self.directory.as_raw_fd(),
                    name_c.as_ptr(),
                    &mut stat,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
            {
                return Ok(true);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(false);
            }
            Err(error).with_context(|| {
                format!(
                    "failed to inspect direct child {}",
                    self.path.join(name).display()
                )
            })
        }
        #[cfg(not(unix))]
        bail!("handle-relative direct-child inspection is unsupported on this platform")
    }

    #[cfg(unix)]
    pub(crate) fn bind_owned_direct_child(
        &self,
        name: impl AsRef<OsStr>,
        expected_identity: &FileIdentity,
        kind: DirectChildType,
    ) -> Result<DirectChildBinding> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify()?;
        #[cfg(unix)]
        {
            let name_c = c_string(name)?;
            let flags = match kind {
                DirectChildType::SingleLinkRegularFile => {
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
                }
                DirectChildType::Directory => {
                    libc::O_RDONLY
                        | libc::O_DIRECTORY
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC
                        | libc::O_NONBLOCK
                }
            };
            let fd = unsafe { libc::openat(self.directory.as_raw_fd(), name_c.as_ptr(), flags) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed to bind direct child without following links: {}",
                        self.path.join(name).display()
                    )
                });
            }
            let binding = DirectChildBinding {
                name: name.to_os_string(),
                identity: expected_identity.clone(),
                root_identity: self.identity.clone(),
                kind,
                file: unsafe { File::from_raw_fd(fd) },
            };
            binding.verify(self)?;
            Ok(binding)
        }
        #[cfg(not(unix))]
        {
            let _ = (expected_identity, kind);
            bail!("identity-bound direct child opens are unsupported on this platform")
        }
    }

    #[cfg(unix)]
    pub(crate) fn set_directory_permissions_fenced(&self, mode: u32) -> Result<()> {
        self.set_directory_permissions_with(mode, Self::verify)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn set_directory_permissions_pinned(&self, mode: u32) -> Result<()> {
        self.set_directory_permissions_with(mode, Self::verify_descriptor_pinned)
    }

    #[cfg(unix)]
    fn set_directory_permissions_with(
        &self,
        mode: u32,
        verify: fn(&Self) -> Result<()>,
    ) -> Result<()> {
        verify(self)?;
        let before = fstat(self.directory.as_raw_fd())?;
        validate_owned_direct_child_stat(&before, &self.identity, DirectChildType::Directory)?;
        self.directory
            .set_permissions(fs::Permissions::from_mode(mode))
            .with_context(|| {
                format!(
                    "failed to set permissions on bound directory {}",
                    self.path.display()
                )
            })?;
        verify(self)?;
        let after = fstat(self.directory.as_raw_fd())?;
        validate_owned_direct_child_stat(&after, &self.identity, DirectChildType::Directory)?;
        if unsigned_to_u32(after.st_mode & 0o777) != mode & 0o777 {
            bail!("bound directory permissions did not reach the requested mode");
        }
        Ok(())
    }

    pub(crate) fn sync_directory_fenced(&self) -> Result<()> {
        self.sync_directory_with(Self::verify)
    }

    #[cfg(unix)]
    pub(crate) fn sync_directory_and_parent_fenced(&self) -> Result<()> {
        if let Some(parent) = self.parent.as_ref() {
            parent.sync_directory_fenced()?;
            return self.sync_directory_fenced();
        }
        // Directly opened root: no-follow open the parent path, rebind the
        // child by name, require the same identity and mount, and sync only
        // the direct parent descriptor.
        self.verify()?;
        let parent_path = self.path.parent().with_context(|| {
            format!(
                "directly opened root has no parent: {}",
                self.path.display()
            )
        })?;
        let name = self.path.file_name().with_context(|| {
            format!(
                "directly opened root has no final name: {}",
                self.path.display()
            )
        })?;
        let parent = open_existing_directory(parent_path)?;
        let rebound =
            openat_directory(parent.as_raw_fd(), &c_string(name)?).with_context(|| {
                format!(
                    "failed to rebind directly opened root: {}",
                    self.path.display()
                )
            })?;
        if identity_from_stat(&fstat(rebound.as_raw_fd())?) != self.identity {
            bail!(
                "directly opened root changed while syncing parent: {}",
                self.path.display()
            );
        }
        #[cfg(target_os = "linux")]
        {
            let held_mount = linux_mount_identity_for_fd(self.directory.as_raw_fd())?.mount_id;
            verify_linux_mount_for_fd(
                parent.as_raw_fd(),
                held_mount,
                "directly opened root parent",
            )?;
            verify_linux_mount_for_fd(
                rebound.as_raw_fd(),
                held_mount,
                "directly opened root rebound",
            )?;
        }
        #[cfg(all(test, target_os = "linux"))]
        check_injected_directory_sync_failure(parent_path)?;
        parent.sync_all().with_context(|| {
            format!("failed to sync parent directory {}", parent_path.display())
        })?;
        self.sync_directory_fenced()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn sync_directory_pinned(&self) -> Result<()> {
        self.sync_directory_with(Self::verify_descriptor_pinned)
    }

    fn sync_directory_with(&self, verify: fn(&Self) -> Result<()>) -> Result<()> {
        verify(self)?;
        #[cfg(all(test, target_os = "linux"))]
        check_injected_directory_sync_failure(self.path())?;
        sync_directory(self)?;
        verify(self)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn sync_direct_child_regular_file_pinned(
        &self,
        name: impl AsRef<OsStr>,
        mode_override: Option<u32>,
    ) -> Result<()> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify_descriptor_pinned()?;
        let file = open_regular_file_at(self, name, false)?;
        let stat = fstat(file.as_raw_fd())?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || stat.st_nlink != 1
            || stat.st_uid != unsafe { libc::geteuid() }
            || device_id_to_u64(stat.st_dev) != self.identity.device
        {
            bail!(
                "direct child is not an owned single-link regular file on the root filesystem: {}",
                self.path.join(name).display()
            );
        }
        if let Some(mode) = mode_override {
            file.set_permissions(fs::Permissions::from_mode(mode))?;
            let stat = fstat(file.as_raw_fd())?;
            if unsigned_to_u32(stat.st_mode & 0o777) != mode & 0o777 {
                bail!("bound regular file permissions did not reach the requested mode");
            }
        }
        file.sync_all()?;
        self.verify_descriptor_pinned()
    }

    pub fn reserve_direct_child_directory(
        &self,
        name: impl AsRef<OsStr>,
    ) -> Result<ReservedDirectory> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify()?;
        #[cfg(unix)]
        {
            let name_c = c_string(name)?;
            if unsafe { libc::mkdirat(self.directory.as_raw_fd(), name_c.as_ptr(), 0o700) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed to reserve managed directory {}",
                        self.path.join(name).display()
                    )
                });
            }
            let directory = openat_directory(self.directory.as_raw_fd(), &name_c).with_context(|| {
                format!(
                    "reserved directory could not be opened safely; preserving it for inspection: {}",
                    self.path.join(name).display()
                )
            })?;
            if unsafe { libc::fchmod(directory.as_raw_fd(), 0o700) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed to secure reserved directory {}",
                        self.path.join(name).display()
                    )
                });
            }
            let reserved = self.validate_child_directory(name, directory, true)?;
            reserved.verify(self)?;
            Ok(reserved)
        }
        #[cfg(not(unix))]
        bail!("identity-bound directory reservations are unsupported on this platform")
    }

    pub(crate) fn remove_empty_reserved_direct_child_directory(
        &self,
        reserved: ReservedDirectory,
    ) -> Result<()> {
        reserved.verify(self)?;
        if !reserved.is_empty()? {
            bail!("refusing to remove a non-empty reserved directory");
        }
        #[cfg(unix)]
        {
            let name = c_string(&reserved.name)?;
            if unsafe {
                libc::unlinkat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::AT_REMOVEDIR,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed to remove empty reserved directory {}",
                        reserved.path.display()
                    )
                });
            }
            self.verify()
        }
        #[cfg(not(unix))]
        bail!("identity-bound directory removal is unsupported on this platform")
    }

    /// Removes a private staging tree through its original parent capability.
    /// An absent staging name can indicate either a completed publication or
    /// a previous cleanup that stopped after renaming to quarantine.
    #[cfg(target_os = "linux")]
    pub(crate) fn remove_reserved_direct_child_tree_pinned(
        &self,
        reserved: &ReservedDirectory,
        max_depth: usize,
    ) -> Result<()> {
        let quarantine = deletion_quarantine_name(&reserved.name, &reserved.identity);
        match reserved.bind_owner_private_pinned(self) {
            Ok(child) => {
                self.rename_direct_child_directory_noreplace(&child, &reserved.name, &quarantine)?;
            }
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                self.verify_descriptor_pinned()?;
                if fstatat_optional_no_follow(self.directory.as_raw_fd(), &c_string(&quarantine)?)?
                    .is_none()
                {
                    return Ok(());
                }
                if !matches!(self.policy, RootPolicy::OwnerPrivate) {
                    bail!("bound directory cleanup requires an owner-private parent");
                }
                reserved.bind_owner_private_pinned_at(self, &quarantine)?;
                // A prior rename may have reached quarantine without a successful parent sync.
                self.sync_directory_pinned()?;
            }
            Err(error) => return Err(error),
        }
        self.remove_bound_deletion_quarantine(&quarantine, &reserved.identity, max_depth)
    }

    /// Sweeps a random staging namespace while its caller holds the namespace lock.
    /// Resumes matching v2 quarantines in place before removing live staging trees.
    #[cfg(target_os = "linux")]
    pub(crate) fn sweep_private_random_staging_directories(
        &self,
        lock: &KernelStateLock,
        seed: impl AsRef<OsStr>,
        max_depth: usize,
    ) -> Result<()> {
        let seed = seed.as_ref();
        validate_single_component(seed)?;
        if !matches!(self.policy, RootPolicy::OwnerPrivate) {
            bail!("staging sweep requires an owner-private parent");
        }
        lock.verify_direct_binding(self)?;
        let names = self.direct_child_names_bounded(MAX_TREE_ENTRIES)?;
        for name in &names {
            let Ok(Some(binding)) = deletion_quarantine_binding(name) else {
                continue;
            };
            if !is_canonical_random_temp_name(seed, &binding.source) {
                continue;
            }
            lock.verify_direct_binding(self)?;
            let quarantined = self
                .open_direct_child_directory(name)?
                .require_owner_private()?;
            if quarantined.identity() != &binding.identity {
                bail!("staging deletion quarantine does not match its directory identity");
            }
            self.sync_directory_pinned()?;
            self.remove_bound_deletion_quarantine(name, &binding.identity, max_depth)?;
        }
        for name in &names {
            if is_canonical_random_temp_name(seed, name) {
                lock.verify_direct_binding(self)?;
                // A former staging name can now belong to a non-directory entry.
                if self.direct_child_kind_pinned(name)? != Some(BoundedTreeEntryKind::Directory) {
                    continue;
                }
                let reserved = self.bind_existing_direct_child_directory(name)?;
                self.remove_reserved_direct_child_tree_pinned(&reserved, max_depth)?;
            }
        }
        lock.verify_direct_binding(self)
    }

    /// Removes an identity-bound quarantine after its rename has been synced.
    #[cfg(target_os = "linux")]
    fn remove_bound_deletion_quarantine(
        &self,
        name: &OsStr,
        identity: &FileIdentity,
        max_depth: usize,
    ) -> Result<()> {
        self.verify_descriptor_pinned()?;
        let mount_id = linux_mount_identity_for_fd(self.directory.as_raw_fd())?.mount_id;
        remove_bound_tree_at_name_linux(
            self,
            name,
            identity,
            TreeLinkPolicy::UnlinkLinks,
            None,
            mount_id,
            max_depth,
            Self::verify_descriptor_pinned,
        )
    }

    pub fn reserve_random_direct_child_directory(
        &self,
        prefix: impl AsRef<OsStr>,
    ) -> Result<ReservedDirectory> {
        let prefix = prefix.as_ref();
        for _ in 0..128 {
            let candidate = random_temp_name(prefix);
            match self.reserve_direct_child_directory(&candidate) {
                Ok(reserved) => return Ok(reserved),
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io_error| {
                            io_error.kind() == std::io::ErrorKind::AlreadyExists
                        }) => {}
                Err(error) => return Err(error),
            }
        }
        bail!("failed to reserve a collision-free random managed directory")
    }

    pub fn random_direct_child_name(&self, prefix: impl AsRef<OsStr>) -> Result<OsString> {
        let prefix = prefix.as_ref();
        for _ in 0..128 {
            let candidate = random_temp_name(prefix);
            match self.ensure_direct_child_absent(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(error) if error.to_string().contains("must not already exist") => {}
                Err(error) => return Err(error),
            }
        }
        bail!("failed to choose a collision-free random managed directory name")
    }

    pub fn bind_existing_direct_child_directory(
        &self,
        name: impl AsRef<OsStr>,
    ) -> Result<ReservedDirectory> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify()?;
        #[cfg(unix)]
        {
            let name_c = c_string(name)?;
            let directory = openat_directory(self.directory.as_raw_fd(), &name_c)?;
            let reserved = self.validate_child_directory(name, directory, true)?;
            reserved.verify(self)?;
            Ok(reserved)
        }
        #[cfg(not(unix))]
        bail!("identity-bound directory binding is unsupported on this platform")
    }

    pub fn bind_existing_managed_direct_child_directory(
        &self,
        name: impl AsRef<OsStr>,
    ) -> Result<ReservedDirectory> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify()?;
        #[cfg(unix)]
        {
            let name_c = c_string(name)?;
            let directory = openat_directory(self.directory.as_raw_fd(), &name_c)?;
            let reserved = self.validate_child_directory(name, directory, false)?;
            reserved.verify(self)?;
            Ok(reserved)
        }
        #[cfg(not(unix))]
        bail!("identity-bound directory binding is unsupported on this platform")
    }

    /// Opens a managed directory relative to this root and retains its parent binding.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn open_direct_child_directory(&self, name: impl AsRef<OsStr>) -> Result<SafeRoot> {
        self.open_direct_child_directory_with(name.as_ref(), Self::verify)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn open_direct_child_directory_pinned(
        &self,
        name: impl AsRef<OsStr>,
    ) -> Result<SafeRoot> {
        self.open_direct_child_directory_with(name.as_ref(), Self::verify_descriptor_pinned)
    }

    /// Creates a fresh directory relative to the held parent descriptor.
    #[cfg(target_os = "linux")]
    pub(crate) fn create_direct_child_directory_pinned(
        &self,
        name: impl AsRef<OsStr>,
    ) -> Result<SafeRoot> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify_descriptor_pinned()?;
        let name_c = c_string(name)?;
        if unsafe { libc::mkdirat(self.directory.as_raw_fd(), name_c.as_ptr(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("create {}", self.path.join(name).display()));
        }
        let child = self.open_direct_child_directory_pinned(name)?;
        self.verify_descriptor_pinned()?;
        Ok(child)
    }

    /// Writes bytes through a newly created private file descriptor.
    #[cfg(target_os = "linux")]
    pub(crate) fn create_private_direct_child_file_pinned(
        &self,
        name: impl AsRef<OsStr>,
        bytes: &[u8],
    ) -> Result<()> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify_descriptor_pinned()?;
        let mut file = open_new_private_file_at(self, name)?;
        let stat = fstat(file.as_raw_fd())?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || stat.st_nlink != 1
            || stat.st_uid != unsafe { libc::geteuid() }
            || device_id_to_u64(stat.st_dev) != self.identity.device
            || stat.st_mode & 0o7077 != 0
        {
            bail!(
                "created direct child is not a private owned single-link regular file: {}",
                self.path.join(name).display()
            );
        }
        let root_mount = linux_mount_identity_for_fd(self.directory.as_raw_fd())?.mount_id;
        verify_linux_mount_for_fd(file.as_raw_fd(), root_mount, "created private file")?;
        file.write_all(bytes)?;
        self.verify_descriptor_pinned()?;
        Ok(())
    }

    fn open_direct_child_directory_with(
        &self,
        name: &OsStr,
        verify: fn(&Self) -> Result<()>,
    ) -> Result<SafeRoot> {
        validate_single_component(name)?;
        verify(self)?;
        #[cfg(unix)]
        {
            let name = Path::new(name)
                .file_name()
                .context("missing safe child name")?;
            let name_c = c_string(name)?;
            let directory = openat_directory(self.directory.as_raw_fd(), &name_c)?;
            self.bind_direct_child_directory(name, directory, RootPolicy::Managed, verify)
        }
        #[cfg(not(unix))]
        bail!("handle-relative directory opens are unsupported on this platform")
    }

    #[cfg(unix)]
    fn bind_direct_child_directory(
        &self,
        name: &OsStr,
        directory: File,
        policy: RootPolicy,
        verify: fn(&Self) -> Result<()>,
    ) -> Result<SafeRoot> {
        let reserved = self.validate_child_directory(name, directory, false)?;
        let child = Self {
            path: reserved.path,
            identity: reserved.identity,
            directory: Arc::new(reserved.directory),
            policy,
            parent: Some(Arc::new(self.clone())),
        };
        verify(&child)?;
        Ok(child)
    }

    pub(crate) fn open_or_create_direct_child_directory_pinned(
        &self,
        name: impl AsRef<OsStr>,
    ) -> Result<SafeRoot> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify()?;
        #[cfg(unix)]
        {
            let name = Path::new(name)
                .file_name()
                .context("missing safe child name")?;
            let name_c = c_string(name)?;
            if unsafe { libc::mkdirat(self.directory.as_raw_fd(), name_c.as_ptr(), 0o700) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(error)
                        .with_context(|| format!("create {}", self.path.join(name).display()));
                }
            }
            let child = self
                .open_direct_child_directory_if_present_pinned(name)?
                .with_context(|| {
                    format!("directory disappeared: {}", self.path.join(name).display())
                })?;
            child.sync_directory_and_parent_fenced()?;
            Ok(child)
        }
        #[cfg(not(unix))]
        bail!("handle-relative directory creation is unsupported on this platform")
    }

    pub(crate) fn open_direct_child_directory_if_present_pinned(
        &self,
        name: impl AsRef<OsStr>,
    ) -> Result<Option<SafeRoot>> {
        let name = name.as_ref();
        validate_single_component(name)?;
        self.verify()?;
        #[cfg(unix)]
        {
            let name = Path::new(name)
                .file_name()
                .context("missing safe child name")?;
            let directory = match openat_directory(self.directory.as_raw_fd(), &c_string(name)?) {
                Ok(directory) => directory,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    self.verify()?;
                    return Ok(None);
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("open {}", self.path.join(name).display()))
                }
            };
            self.bind_direct_child_directory(
                name,
                directory,
                RootPolicy::OwnerPrivate,
                Self::verify,
            )
            .map(Some)
        }
        #[cfg(not(unix))]
        bail!("handle-relative directory opens are unsupported on this platform")
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn rename_direct_child_directory_noreplace(
        &self,
        child: &SafeRoot,
        source_name: impl AsRef<OsStr>,
        target_name: impl AsRef<OsStr>,
    ) -> Result<()> {
        let source_name = source_name.as_ref();
        let target_name = target_name.as_ref();
        validate_single_component(source_name)?;
        validate_single_component(target_name)?;
        if !matches!(self.policy, RootPolicy::OwnerPrivate) {
            bail!("bound directory rename requires an owner-private parent");
        }
        self.verify_descriptor_pinned()?;
        child.verify_descriptor_pinned()?;
        let source_name = Path::new(source_name)
            .file_name()
            .context("missing source directory name")?;
        let target_name = Path::new(target_name)
            .file_name()
            .context("missing target directory name")?;
        if self
            .open_direct_child_directory_pinned(source_name)?
            .identity()
            != child.identity()
        {
            bail!("bound directory rename source identity changed");
        }
        let source_c = c_string(source_name)?;
        let target_c = c_string(target_name)?;
        // Both names are single components relative to the held directory.
        let fd = self.directory.as_raw_fd();
        if unsafe {
            libc::renameat2(
                fd,
                source_c.as_ptr(),
                fd,
                target_c.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error())
                .context("failed to rename bound directory without replacement");
        }
        if self
            .open_direct_child_directory_pinned(target_name)?
            .identity()
            != child.identity()
        {
            bail!("bound directory rename target identity changed");
        }
        if let Err(sync_error) = self.sync_directory_pinned() {
            #[cfg(test)]
            if let Some(hook) = BEFORE_FAILED_RENAME_ROLLBACK.with(|slot| slot.borrow_mut().take())
            {
                hook();
            }
            // The failed sync and test hook may have allowed the target binding
            // to change. Only move the original child back to its staging name.
            let rollback_binding = (|| -> Result<()> {
                self.verify_descriptor_pinned()?;
                let target = self.open_direct_child_directory_pinned(target_name)?;
                if target.identity() != child.identity() {
                    bail!("bound directory rollback target identity changed");
                }
                Ok(())
            })();
            if let Err(error) = rollback_binding {
                tracing::warn!(
                    error = %error,
                    "refusing to roll back changed bound directory after directory sync failed"
                );
                return Err(sync_error);
            }
            // Restore the staging name so its owner can remove or retry it.
            if unsafe {
                libc::renameat2(
                    fd,
                    target_c.as_ptr(),
                    fd,
                    source_c.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } != 0
            {
                tracing::warn!(
                    error = %std::io::Error::last_os_error(),
                    "failed to roll back bound directory rename after directory sync failed"
                );
            }
            return Err(sync_error);
        }
        Ok(())
    }

    #[cfg(unix)]
    fn validate_child_directory(
        &self,
        name: &OsStr,
        directory: File,
        require_private: bool,
    ) -> Result<ReservedDirectory> {
        let stat = fstat(directory.as_raw_fd())?;
        let root_stat = fstat(self.directory.as_raw_fd())?;
        if stat.st_dev != root_stat.st_dev || stat.st_uid != unsafe { libc::geteuid() } {
            bail!(
                "reserved directory ownership or filesystem binding is unsafe: {}",
                self.path.join(name).display()
            );
        }
        let mode = stat.st_mode & 0o777;
        if (require_private && mode != 0o700) || (!require_private && mode & 0o022 != 0) {
            bail!(
                "managed child directory has unsafe mode {:04o}: {}",
                mode,
                self.path.join(name).display()
            );
        }
        Ok(ReservedDirectory {
            path: self.path.join(name),
            name: name.to_os_string(),
            identity: identity_from_stat(&stat),
            directory,
        })
    }

    pub fn is_empty(&self) -> Result<bool> {
        self.verify()?;
        #[cfg(unix)]
        {
            let mut budget = TreeBudget::new();
            Ok(directory_entries(self.directory.as_raw_fd(), &mut budget)?.is_empty())
        }
        #[cfg(not(unix))]
        bail!("handle-relative directory inspection is unsupported on this platform")
    }

    pub(crate) fn direct_child_names_bounded(&self, max_entries: usize) -> Result<Vec<OsString>> {
        self.direct_child_names_bounded_with(max_entries, Self::verify)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn direct_child_names_bounded_pinned(
        &self,
        max_entries: usize,
    ) -> Result<Vec<OsString>> {
        self.direct_child_names_bounded_with(max_entries, Self::verify_descriptor_pinned)
    }

    fn direct_child_names_bounded_with(
        &self,
        max_entries: usize,
        verify: fn(&Self) -> Result<()>,
    ) -> Result<Vec<OsString>> {
        verify(self)?;
        if max_entries == 0 {
            bail!("direct child inventory requires a positive entry bound");
        }
        #[cfg(unix)]
        {
            let limit = max_entries.saturating_add(1);
            let mut budget = TreeBudget {
                remaining_entries: limit,
            };
            let entries = directory_entries_prefix_until(
                self.directory.as_raw_fd(),
                &mut budget,
                None,
                limit,
            )?;
            if entries.len() > max_entries {
                bail!(StateContentViolation(
                    "safe root exceeds its bounded direct child count".into()
                ));
            }
            verify(self)?;
            Ok(entries)
        }
        #[cfg(not(unix))]
        bail!("handle-relative directory inventory is unsupported on this platform")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedTreeEntryKind {
    Directory,
    RegularFile,
    Symlink,
    Special,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedTreeEntry {
    pub relative_path: PathBuf,
    pub kind: BoundedTreeEntryKind,
    pub size_bytes: u64,
    pub hard_link_count: u64,
    pub unix_mode: u32,
    pub identity: FileIdentity,
    pub modified_seconds: i64,
    pub modified_nanoseconds: i64,
    pub changed_seconds: i64,
    pub changed_nanoseconds: i64,
}

impl BoundedTreeEntry {
    pub fn is_safe_regular_file(&self) -> bool {
        self.kind == BoundedTreeEntryKind::RegularFile
            && self.hard_link_count == 1
            && self.unix_mode & 0o6000 == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedTreeWalkLimits {
    pub max_depth: usize,
    pub max_entries: usize,
    pub max_path_bytes: usize,
    pub max_total_path_bytes: usize,
    pub max_duration: Duration,
    pub same_device: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BoundedTreeWalkOptions {
    pub stop_at_nested_repositories: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundedTreeWalkResult {
    pub entries: Vec<BoundedTreeEntry>,
    pub nested_repository_boundaries: Vec<PathBuf>,
    /// Repository-relative paths of directories that could not be opened or
    /// listed because of a permission error. Only the
    /// `walk_bound_with_options_detailed_allowing_unreadable` entry point can
    /// populate this; every other walk keeps permission errors fatal.
    pub unreadable_directories: Vec<PathBuf>,
}

impl BoundedTreeWalkLimits {
    fn validate(self) -> Result<Self> {
        if self.max_depth == 0
            || self.max_entries == 0
            || self.max_path_bytes == 0
            || self.max_total_path_bytes == 0
            || self.max_duration.is_zero()
        {
            bail!("bounded tree walk limits must all be greater than zero");
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedTreeWalkAction {
    Skip,
    Record,
    RecordAndDescend,
}

pub struct BoundedTreeWalker;

/// Binds a directory pathname to the exact opened filesystem object.  The
/// descriptor is retained so callers can fence multi-phase, path-based work
/// against a concurrent rename/replacement of the directory. Directory entry
/// churn is allowed because it changes directory timestamps without changing
/// the bound object or its pathname association.
#[derive(Debug)]
pub struct DirectoryBindingGuard {
    path: PathBuf,
    directory: File,
    identity: FileIdentity,
}

/// Retains an opened regular file and its exact bounded contents so a caller
/// can fence pathname-based association metadata (for example Git gitfiles
/// and `commondir`) across a multi-phase operation.
#[derive(Debug)]
pub struct RegularFileBindingGuard {
    path: PathBuf,
    file: File,
    identity: FileIdentity,
    generation: fs::Metadata,
    contents: Vec<u8>,
    max_bytes: u64,
}

impl RegularFileBindingGuard {
    pub fn bind(path: impl AsRef<Path>, max_bytes: u64) -> Result<Self> {
        let path = absolute_normalized(path.as_ref())?;
        let mut file = open_regular_no_follow(&path, false)?;
        let contents = read_bounded_file(&mut file, &path, max_bytes)?;
        let generation = file.metadata()?;
        let identity = identity_from_file(&file, &path)?;
        Ok(Self {
            path,
            file,
            identity,
            generation,
            contents,
            max_bytes,
        })
    }

    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    pub fn contents(&self) -> &[u8] {
        &self.contents
    }

    pub fn verify(&self) -> Result<()> {
        let held = self.file.metadata()?;
        if identity_from_file(&self.file, &self.path)? != self.identity
            || !same_file_generation(&self.generation, &held)
        {
            bail!("held regular-file binding changed: {}", self.path.display());
        }
        let mut rebound = open_regular_no_follow(&self.path, false).with_context(|| {
            format!(
                "regular-file pathname binding disappeared: {}",
                self.path.display()
            )
        })?;
        let rebound_contents = read_bounded_file(&mut rebound, &self.path, self.max_bytes)?;
        let rebound_generation = rebound.metadata()?;
        if identity_from_file(&rebound, &self.path)? != self.identity
            || !same_file_generation(&self.generation, &rebound_generation)
            || rebound_contents != self.contents
        {
            bail!(
                "regular-file pathname binding changed: {}",
                self.path.display()
            );
        }
        Ok(())
    }
}

impl DirectoryBindingGuard {
    pub fn bind(path: impl AsRef<Path>) -> Result<Self> {
        let path = absolute_normalized(path.as_ref())?;
        #[cfg(unix)]
        {
            let directory = open_unix_directory(&path)?;
            let stat = fstat(directory.as_raw_fd())?;
            if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                bail!(
                    "directory binding target is not a directory: {}",
                    path.display()
                );
            }
            Ok(Self {
                path,
                identity: identity_from_stat(&stat),
                directory,
            })
        }
        #[cfg(windows)]
        {
            let directory = open_windows_directory(&path)?;
            let metadata = directory.metadata().with_context(|| {
                format!("failed to inspect directory binding {}", path.display())
            })?;
            if !metadata.file_type().is_dir() {
                bail!(
                    "directory binding target is not a directory: {}",
                    path.display()
                );
            }
            ensure_not_link_or_reparse(&path, &metadata)?;
            let identity = identity_from_open_handle(&directory, &path)?;
            Ok(Self {
                path,
                identity,
                directory,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            bail!("verified directory pathname bindings are unsupported on this platform")
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    pub(crate) fn read_relative(&self, relative: &Path, max_bytes: u64) -> Result<Vec<u8>> {
        let relative = validated_relative_path(relative)?;
        #[cfg(target_os = "linux")]
        {
            let mut file =
                open_repository_relative_linux_fd(self.directory.as_raw_fd(), &relative)?;
            read_bounded_file_with_reopen(&mut file, &self.path.join(&relative), max_bytes, || {
                open_repository_relative_linux_fd(self.directory.as_raw_fd(), &relative)
            })
        }
        #[cfg(not(target_os = "linux"))]
        BoundedRegularReader::read_relative(&self.path, relative, max_bytes)
    }

    pub(crate) fn read_relative_optional(
        &self,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        #[cfg(target_os = "linux")]
        {
            self.read_relative_optional_with_metadata(relative, max_bytes)
                .map(|value| value.map(|(contents, _)| contents))
        }
        #[cfg(not(target_os = "linux"))]
        BoundedRegularReader::read_relative_optional(&self.path, relative, max_bytes)
    }

    /// Content and mode come from the same held, no-follow descriptor.
    #[cfg(target_os = "linux")]
    pub(crate) fn read_relative_optional_with_metadata(
        &self,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<Option<(Vec<u8>, fs::Metadata)>> {
        let relative = validated_relative_path(relative)?;
        let mut file =
            match open_repository_relative_linux_fd(self.directory.as_raw_fd(), &relative) {
                Ok(file) => file,
                Err(error)
                    if error
                        .root_cause()
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(error),
            };
        let metadata = file.metadata()?;
        if metadata.is_dir() {
            return Ok(None);
        }
        ensure_regular_single_link_metadata(&self.path.join(&relative), &metadata)?;
        let contents = read_bounded_file_with_reopen(
            &mut file,
            &self.path.join(&relative),
            max_bytes,
            || open_repository_relative_linux_fd(self.directory.as_raw_fd(), &relative),
        )?;
        if !same_file_generation(&metadata, &file.metadata()?) {
            bail!("observed file mode or generation changed during content capture");
        }
        Ok(Some((contents, metadata)))
    }

    pub fn verify(&self) -> Result<()> {
        #[cfg(unix)]
        {
            let held = fstat(self.directory.as_raw_fd())?;
            if held.st_mode & libc::S_IFMT != libc::S_IFDIR
                || identity_from_stat(&held) != self.identity
            {
                bail!("held directory binding changed: {}", self.path.display());
            }
            let rebound_directory = open_unix_directory(&self.path).with_context(|| {
                format!(
                    "directory pathname binding disappeared: {}",
                    self.path.display()
                )
            })?;
            let rebound = fstat(rebound_directory.as_raw_fd())?;
            if rebound.st_mode & libc::S_IFMT != libc::S_IFDIR
                || identity_from_stat(&rebound) != self.identity
            {
                bail!(
                    "directory pathname binding changed: {}",
                    self.path.display()
                );
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            let held = self.directory.metadata().with_context(|| {
                format!(
                    "failed to inspect held directory binding {}",
                    self.path.display()
                )
            })?;
            if !held.file_type().is_dir()
                || identity_from_open_handle(&self.directory, &self.path)? != self.identity
            {
                bail!("held directory binding changed: {}", self.path.display());
            }
            let rebound_directory = open_windows_directory(&self.path).with_context(|| {
                format!(
                    "directory pathname binding disappeared: {}",
                    self.path.display()
                )
            })?;
            let rebound = rebound_directory.metadata().with_context(|| {
                format!(
                    "failed to inspect rebound directory binding {}",
                    self.path.display()
                )
            })?;
            if !rebound.file_type().is_dir()
                || identity_from_open_handle(&rebound_directory, &self.path)? != self.identity
            {
                bail!(
                    "directory pathname binding changed: {}",
                    self.path.display()
                );
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        bail!("verified directory pathname bindings are unsupported on this platform")
    }
}

impl BoundedTreeWalker {
    pub fn walk(
        root: impl AsRef<Path>,
        limits: BoundedTreeWalkLimits,
    ) -> Result<Vec<BoundedTreeEntry>> {
        Self::walk_with(root, limits, |entry| {
            Ok(if entry.kind == BoundedTreeEntryKind::Directory {
                BoundedTreeWalkAction::RecordAndDescend
            } else {
                BoundedTreeWalkAction::Record
            })
        })
    }

    pub fn walk_with<F>(
        root: impl AsRef<Path>,
        limits: BoundedTreeWalkLimits,
        action: F,
    ) -> Result<Vec<BoundedTreeEntry>>
    where
        F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
    {
        let root = absolute_normalized(root.as_ref())?;
        let root_binding = DirectoryBindingGuard::bind(&root)?;
        Self::walk_bound_with(&root_binding, limits, action)
    }

    pub(crate) fn walk_bound_with<F>(
        root_binding: &DirectoryBindingGuard,
        limits: BoundedTreeWalkLimits,
        action: F,
    ) -> Result<Vec<BoundedTreeEntry>>
    where
        F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
    {
        Self::walk_bound_with_options(
            root_binding,
            limits,
            BoundedTreeWalkOptions::default(),
            action,
        )
    }

    pub(crate) fn walk_bound_with_options<F>(
        root_binding: &DirectoryBindingGuard,
        limits: BoundedTreeWalkLimits,
        options: BoundedTreeWalkOptions,
        action: F,
    ) -> Result<Vec<BoundedTreeEntry>>
    where
        F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
    {
        Ok(Self::walk_bound_with_options_detailed(root_binding, limits, options, action)?.entries)
    }

    pub(crate) fn walk_bound_with_options_detailed<F>(
        root_binding: &DirectoryBindingGuard,
        limits: BoundedTreeWalkLimits,
        options: BoundedTreeWalkOptions,
        action: F,
    ) -> Result<BoundedTreeWalkResult>
    where
        F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
    {
        Self::walk_bound_with_options_detailed_mode(root_binding, limits, options, action, false)
    }

    /// Walks with permission-denied directories recorded instead of fatal: the
    /// directory entry itself is still recorded, its contents are skipped, and
    /// its repository-relative path is returned in
    /// [`BoundedTreeWalkResult::unreadable_directories`]. Every other error
    /// keeps its strict treatment in this mode too.
    pub(crate) fn walk_bound_with_options_detailed_allowing_unreadable<F>(
        root_binding: &DirectoryBindingGuard,
        limits: BoundedTreeWalkLimits,
        options: BoundedTreeWalkOptions,
        action: F,
    ) -> Result<BoundedTreeWalkResult>
    where
        F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
    {
        Self::walk_bound_with_options_detailed_mode(root_binding, limits, options, action, true)
    }

    fn walk_bound_with_options_detailed_mode<F>(
        root_binding: &DirectoryBindingGuard,
        limits: BoundedTreeWalkLimits,
        options: BoundedTreeWalkOptions,
        action: F,
        allow_unreadable_directories: bool,
    ) -> Result<BoundedTreeWalkResult>
    where
        F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
    {
        let limits = limits.validate()?;

        #[cfg(unix)]
        {
            let mut action = action;
            let root_stat = fstat(root_binding.directory.as_raw_fd())?;
            #[cfg(target_os = "linux")]
            let root_mount_id = if limits.same_device {
                Some(linux_mount_identity_for_fd(root_binding.directory.as_raw_fd())?.mount_id)
            } else {
                None
            };
            let mut budget = InventoryBudget::new(limits)?;
            if allow_unreadable_directories {
                budget.enable_unreadable_directory_tolerance();
            }
            let mut entries = Vec::new();
            let mut nested_repository_boundaries = Vec::new();
            let mut walker = InventoryWalkState {
                root_device: root_stat.st_dev,
                #[cfg(target_os = "linux")]
                root_mount_id,
                limits,
                options,
                budget: &mut budget,
                action: &mut action,
                entries: &mut entries,
                nested_repository_boundaries: &mut nested_repository_boundaries,
            };
            walker.walk(root_binding.directory.as_raw_fd(), Path::new(""), 0)?;
            budget.ensure_before_deadline("after repository traversal")?;
            root_binding.verify()?;
            nested_repository_boundaries.sort();
            let mut unreadable_directories = std::mem::take(&mut budget.unreadable_directories);
            unreadable_directories.sort();
            unreadable_directories.dedup();
            Ok(BoundedTreeWalkResult {
                entries,
                nested_repository_boundaries,
                unreadable_directories,
            })
        }

        #[cfg(windows)]
        {
            let _ = allow_unreadable_directories;
            walk_bound_windows(root_binding, limits, options, action)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (root_binding, limits, action);
            bail!("descriptor-relative bounded tree walks are unsupported on this platform")
        }
    }
}

#[cfg(windows)]
fn walk_bound_windows<F>(
    root_binding: &DirectoryBindingGuard,
    limits: BoundedTreeWalkLimits,
    options: BoundedTreeWalkOptions,
    mut action: F,
) -> Result<BoundedTreeWalkResult>
where
    F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
{
    let limits = limits.validate()?;
    let mut budget = InventoryBudget::new(limits)?;
    let mut entries = Vec::new();
    let mut nested_repository_boundaries = Vec::new();
    walk_bound_windows_dir(
        root_binding,
        Path::new(""),
        0,
        root_binding.identity.device,
        limits,
        options,
        &mut budget,
        &mut action,
        &mut entries,
        &mut nested_repository_boundaries,
    )?;
    budget.ensure_before_deadline("after repository traversal")?;
    root_binding.verify()?;
    nested_repository_boundaries.sort();
    Ok(BoundedTreeWalkResult {
        entries,
        nested_repository_boundaries,
        unreadable_directories: Vec::new(),
    })
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn walk_bound_windows_dir<F>(
    root_binding: &DirectoryBindingGuard,
    relative_directory: &Path,
    depth: usize,
    root_device: u64,
    limits: BoundedTreeWalkLimits,
    options: BoundedTreeWalkOptions,
    budget: &mut InventoryBudget,
    action: &mut F,
    entries: &mut Vec<BoundedTreeEntry>,
    nested_repository_boundaries: &mut Vec<PathBuf>,
) -> Result<()>
where
    F: FnMut(&BoundedTreeEntry) -> Result<BoundedTreeWalkAction>,
{
    budget.current_relative_directory = relative_directory.to_path_buf();
    budget.ensure_before_deadline("before directory enumeration")?;
    let current_path = if relative_directory.as_os_str().is_empty() {
        root_binding.path.clone()
    } else {
        root_binding.path.join(relative_directory)
    };
    if nested_repository_boundary_enabled(depth, options)
        && windows_nested_repository_marker_exists(&current_path, budget)?
    {
        nested_repository_boundaries.push(relative_directory.to_path_buf());
        return Ok(());
    }
    if depth >= limits.max_depth {
        bail!(
            "repository inventory refused to descend beyond depth {} at {}",
            limits.max_depth,
            relative_directory.display()
        );
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&current_path).with_context(|| {
        format!(
            "failed to enumerate repository directory {}",
            current_path.display()
        )
    })? {
        budget.ensure_before_deadline("during directory enumeration")?;
        budget.consume_entry()?;
        names.push(entry?.file_name());
    }
    names.sort();
    for name in names {
        budget.ensure_before_deadline("during entry inspection")?;
        let relative = relative_directory.join(&name);
        let entry_depth = depth.saturating_add(1);
        if entry_depth > limits.max_depth {
            bail!(
                "repository inventory exceeded its maximum depth of {} at {}",
                limits.max_depth,
                relative.display()
            );
        }
        budget.consume_path(&relative, limits)?;
        let full_path = root_binding.path.join(&relative);
        let snapshot =
            crate::file_identity::open_windows_path_identity(&full_path).with_context(|| {
                format!("failed to inspect repository entry {}", relative.display())
            })?;
        if limits.same_device && snapshot.identity.device != root_device {
            bail!(
                "repository inventory refused a cross-device entry: {}",
                relative.display()
            );
        }
        let file_type = snapshot.metadata.file_type();
        let reparse = snapshot.metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0;
        let kind =
            if file_type.is_symlink() || (reparse && !file_type.is_dir() && !file_type.is_file()) {
                BoundedTreeEntryKind::Symlink
            } else if file_type.is_dir() && !reparse {
                BoundedTreeEntryKind::Directory
            } else if file_type.is_file() && !reparse {
                BoundedTreeEntryKind::RegularFile
            } else if reparse {
                BoundedTreeEntryKind::Symlink
            } else {
                BoundedTreeEntryKind::Special
            };
        let (modified_seconds, modified_nanoseconds) =
            system_time_parts(snapshot.metadata.modified().ok());
        let (changed_seconds, changed_nanoseconds) =
            system_time_parts(snapshot.metadata.created().ok());
        let entry = BoundedTreeEntry {
            relative_path: relative.clone(),
            kind,
            size_bytes: snapshot.metadata.len(),
            hard_link_count: u64::from(snapshot.number_of_links),
            unix_mode: 0,
            identity: FileIdentity {
                device: snapshot.identity.device,
                file: snapshot.identity.file,
            },
            modified_seconds,
            modified_nanoseconds,
            changed_seconds,
            changed_nanoseconds,
        };
        // Enumeration already bounds this counter by the global entry limit.
        budget.entries_inspected += 1;
        let decision = (action)(&entry)?;
        budget.ensure_before_deadline("after repository inventory callback")?;
        if matches!(
            decision,
            BoundedTreeWalkAction::Record | BoundedTreeWalkAction::RecordAndDescend
        ) {
            entries.push(entry.clone());
        }
        if decision == BoundedTreeWalkAction::RecordAndDescend {
            if kind != BoundedTreeEntryKind::Directory {
                bail!(
                    "bounded tree walk requested descent through a non-directory: {}",
                    relative.display()
                );
            }
            walk_bound_windows_dir(
                root_binding,
                &relative,
                entry_depth,
                root_device,
                limits,
                options,
                budget,
                action,
                entries,
                nested_repository_boundaries,
            )?;
            budget.current_relative_directory = relative_directory.to_path_buf();
        }
        let rebound =
            crate::file_identity::open_windows_path_identity(&full_path).with_context(|| {
                format!(
                    "failed to revalidate repository entry after traversal: {}",
                    relative.display()
                )
            })?;
        if (FileIdentity {
            device: rebound.identity.device,
            file: rebound.identity.file,
        }) != entry.identity
        {
            bail!(
                "repository entry changed during bounded traversal: {}",
                relative.display()
            );
        }
    }
    Ok(())
}

fn nested_repository_boundary_enabled(depth: usize, options: BoundedTreeWalkOptions) -> bool {
    options.stop_at_nested_repositories && depth > 0
}

#[cfg(windows)]
fn windows_nested_repository_marker_exists(
    directory: &Path,
    budget: &InventoryBudget,
) -> Result<bool> {
    for entry in fs::read_dir(directory).with_context(|| {
        format!(
            "failed to probe nested repository directory {}",
            directory.display()
        )
    })? {
        budget.ensure_before_deadline("during nested repository marker probe")?;
        if entry?.file_name().as_os_str() == OsStr::new(".git") {
            return Ok(true);
        }
    }
    budget.ensure_before_deadline("after nested repository marker probe")?;
    Ok(false)
}

#[cfg(windows)]
fn system_time_parts(time: Option<SystemTime>) -> (i64, i64) {
    let Some(time) = time else {
        return (0, 0);
    };
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => (
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
            i64::from(duration.subsec_nanos()),
        ),
        Err(_) => (0, 0),
    }
}

pub struct BoundedRegularReader;

impl BoundedRegularReader {
    pub fn read(path: impl AsRef<Path>, max_bytes: u64) -> Result<Vec<u8>> {
        let path = path.as_ref();
        let mut file = open_regular_no_follow(path, false)?;
        read_bounded_file(&mut file, path, max_bytes)
    }

    pub fn read_utf8(path: impl AsRef<Path>, max_bytes: u64) -> Result<String> {
        let path = path.as_ref();
        let bytes = Self::read(path, max_bytes)?;
        String::from_utf8(bytes)
            .with_context(|| format!("file is not valid UTF-8: {}", path.display()))
    }

    /// Reads an arbitrary filesystem path component-by-component while
    /// refusing symbolic links in both ancestors and the final leaf. The
    /// opened descriptor is identity-stable for the full bounded read.
    pub fn read_tree_no_follow(path: impl AsRef<Path>, max_bytes: u64) -> Result<Vec<u8>> {
        let absolute = absolute_normalized(path.as_ref())?;
        #[cfg(unix)]
        {
            let root = Path::new(std::path::MAIN_SEPARATOR_STR);
            let relative = absolute.strip_prefix(root).with_context(|| {
                format!("failed to make path root-relative: {}", absolute.display())
            })?;
            let mut file = open_relative_regular_unix_allow_mounts(root, relative)?;
            read_bounded_file_with_reopen(&mut file, &absolute, max_bytes, || {
                open_relative_regular_unix_allow_mounts(root, relative)
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (absolute, max_bytes);
            bail!("component-wise no-follow reads are unsupported on this platform")
        }
    }

    /// Reads a no-follow tree path while validating metadata from the exact opened descriptor
    /// before and after the bounded read.
    ///
    /// The validator is intended for policy beyond the regular/single-link invariant, such as
    /// current-user ownership and mode checks on security-sensitive configuration.
    pub fn read_tree_no_follow_validated<F>(
        path: impl AsRef<Path>,
        max_bytes: u64,
        mut validate: F,
    ) -> Result<Vec<u8>>
    where
        F: FnMut(&fs::Metadata) -> Result<()>,
    {
        let absolute = absolute_normalized(path.as_ref())?;
        #[cfg(unix)]
        {
            let root = Path::new(std::path::MAIN_SEPARATOR_STR);
            let relative = absolute.strip_prefix(root).with_context(|| {
                format!("failed to make path root-relative: {}", absolute.display())
            })?;
            let mut file = open_relative_regular_unix_allow_mounts(root, relative)?;
            read_bounded_file_with_validator_and_hook(
                &mut file,
                &absolute,
                max_bytes,
                &mut validate,
                || {},
                || open_relative_regular_unix_allow_mounts(root, relative),
            )
        }
        #[cfg(not(unix))]
        {
            let _ = (absolute, max_bytes, &mut validate);
            bail!("component-wise validated no-follow reads are unsupported on this platform")
        }
    }

    /// Reads an arbitrary UTF-8 filesystem input without following symbolic
    /// links in any ancestor or in the final leaf.
    pub fn read_tree_no_follow_utf8(path: impl AsRef<Path>, max_bytes: u64) -> Result<String> {
        let path = path.as_ref();
        let bytes = Self::read_tree_no_follow(path, max_bytes)?;
        String::from_utf8(bytes)
            .with_context(|| format!("file is not valid UTF-8: {}", path.display()))
    }

    pub fn read_direct(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        Self::read_direct_validated(root, file_name, max_bytes, |_| Ok(()))
    }

    /// Validates metadata on the descriptor opened relative to the held root.
    pub(crate) fn read_direct_validated<F>(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        max_bytes: u64,
        validate: F,
    ) -> Result<Vec<u8>>
    where
        F: FnMut(&fs::Metadata) -> Result<()>,
    {
        Self::read_direct_validated_with(
            root,
            file_name.as_ref(),
            max_bytes,
            validate,
            SafeRoot::verify,
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read_direct_validated_pinned<F>(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        max_bytes: u64,
        validate: F,
    ) -> Result<Vec<u8>>
    where
        F: FnMut(&fs::Metadata) -> Result<()>,
    {
        Self::read_direct_validated_with(
            root,
            file_name.as_ref(),
            max_bytes,
            validate,
            SafeRoot::verify_descriptor_pinned,
        )
    }

    fn read_direct_validated_with<F>(
        root: &SafeRoot,
        file_name: &OsStr,
        max_bytes: u64,
        mut validate: F,
        verify: fn(&SafeRoot) -> Result<()>,
    ) -> Result<Vec<u8>>
    where
        F: FnMut(&fs::Metadata) -> Result<()>,
    {
        validate_single_component(file_name)?;
        verify(root)?;
        let path = root.direct_child(file_name)?;
        let mut file = open_regular_file_at(root, file_name, false)?;
        let contents = read_bounded_file_with_validator_and_hook(
            &mut file,
            &path,
            max_bytes,
            &mut validate,
            || {},
            || open_regular_file_at(root, file_name, false),
        )?;
        verify(root)?;
        Ok(contents)
    }

    /// Returns bytes and identity from the same verified opened generation.
    pub(crate) fn read_direct_with_identity(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        max_bytes: u64,
    ) -> Result<(Vec<u8>, FileIdentity)> {
        let file_name = file_name.as_ref();
        validate_single_component(file_name)?;
        root.verify()?;
        let path = root.direct_child(file_name)?;
        let mut file = open_regular_file_at(root, file_name, false)?;
        let identity = identity_from_file(&file, &path)?;
        let contents = read_bounded_file_with_reopen(&mut file, &path, max_bytes, || {
            open_regular_file_at(root, file_name, false)
        })?;
        if identity_from_file(&file, &path)? != identity {
            bail!("bounded file identity changed during read");
        }
        root.verify()?;
        Ok((contents, identity))
    }

    /// Reads a journal publication interrupted between hard-linking its final
    /// name and removing its temp. Both distinct names must account for exactly
    /// two links to the same owner-private inode, before and after the read.
    /// The caller must hold the journal lock, validate the publication names,
    /// and authenticate the returned bytes before recovering either entry.
    #[cfg(unix)]
    pub(crate) fn read_direct_published_pair(
        root: &SafeRoot,
        record_name: &OsStr,
        temp_name: &OsStr,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        validate_single_component(record_name)?;
        validate_single_component(temp_name)?;
        if record_name == temp_name {
            bail!("journal publication must have distinct record and temp names");
        }
        root.verify()?;
        // This exception is confined to this pair reader. Normal state readers
        // continue to require exactly one hard link.
        let open = |name: &OsStr| -> Result<File> {
            let name = c_string(name)?;
            let fd = unsafe {
                libc::openat(
                    root.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error())
                    .context("failed to open journal publication pair");
            }
            Ok(unsafe { File::from_raw_fd(fd) })
        };
        let validate = |record: &fs::Metadata, temp: &fs::Metadata| -> Result<()> {
            for metadata in [record, temp] {
                if !metadata.is_file()
                    || metadata.nlink() != 2
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o777 != 0o600
                    || metadata.len() > max_bytes
                {
                    bail!("journal publication pair is not bounded owner-private two-link state");
                }
            }
            if !same_file_generation(record, temp) {
                bail!("journal publication pair does not share the same inode and generation");
            }
            Ok(())
        };
        let mut record = open(record_name)?;
        let temp = open(temp_name)?;
        let before = record.metadata()?;
        validate(&before, &temp.metadata()?)?;
        let mut contents = Vec::with_capacity(
            usize::try_from(before.len()).context("journal record length overflowed")?,
        );
        (&mut record)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut contents)
            .context("failed to read journal publication pair")?;
        let after = record.metadata()?;
        validate(&after, &temp.metadata()?)?;
        if !same_file_generation(&before, &after)
            || u64::try_from(contents.len()).unwrap_or(u64::MAX) != before.len()
        {
            bail!("journal publication pair changed during bounded read");
        }
        // Reopen both names through the retained directory capability so a
        // moved or replaced pathname cannot authorize the opened descriptor.
        let rebound_record = open(record_name)?.metadata()?;
        let rebound_temp = open(temp_name)?.metadata()?;
        validate(&rebound_record, &rebound_temp)?;
        if !same_file_generation(&after, &rebound_record) {
            bail!("journal publication pair identity changed during bounded read");
        }
        root.verify()?;
        Ok(contents)
    }

    /// Opens a repository-relative file component-by-component without
    /// following a link in any descendant of `root`.
    pub fn read_relative(
        root: impl AsRef<Path>,
        relative: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let root = absolute_normalized(root.as_ref())?;
        let relative = validated_relative_path(relative.as_ref())?;

        #[cfg(target_os = "linux")]
        {
            let mut file = open_repository_relative_regular_linux(&root, &relative)?;
            read_bounded_file_with_reopen(&mut file, &root.join(&relative), max_bytes, || {
                open_repository_relative_regular_linux(&root, &relative)
            })
        }

        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let mut file = open_relative_regular_unix_allow_mounts(&root, &relative)?;
            read_bounded_file_with_reopen(&mut file, &root.join(&relative), max_bytes, || {
                open_relative_regular_unix_allow_mounts(&root, &relative)
            })
        }

        #[cfg(not(unix))]
        Self::read(root.join(relative), max_bytes)
    }

    /// Reads a repository-relative regular file, returning `None` only when
    /// the initial open reports absence. A directory or a failure after open,
    /// including a missing path at identity revalidation, is an error.
    pub(crate) fn read_relative_if_present(
        root: &Path,
        relative: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        let root = absolute_normalized(root)?;
        let relative = validated_relative_path(relative.as_ref())?;
        let path = root.join(&relative);
        let opened = open_repository_relative_file_if_present(&root, &relative)?;
        #[cfg(test)]
        run_after_initial_relative_open_hook(&path);
        let Some(mut file) = opened else {
            return Ok(None);
        };
        read_bounded_file_with_reopen(&mut file, &path, max_bytes, || {
            #[cfg(target_os = "linux")]
            {
                open_repository_relative_regular_linux(&root, &relative)
            }
            #[cfg(all(unix, not(target_os = "linux")))]
            {
                open_relative_regular_unix_allow_mounts(&root, &relative)
            }
            #[cfg(not(unix))]
            open_regular_no_follow(&path, false)
        })
        .map(Some)
    }

    pub fn read_relative_utf8(
        root: impl AsRef<Path>,
        relative: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<String> {
        let relative_ref = relative.as_ref();
        let bytes = Self::read_relative(root, relative_ref, max_bytes)?;
        String::from_utf8(bytes).with_context(|| {
            format!(
                "repository-relative file is not valid UTF-8: {}",
                relative_ref.display()
            )
        })
    }

    /// Reads a repository-relative UTF-8 regular file when it exists. A
    /// missing path or a safely opened directory is represented as `None`, so
    /// callers may retain directory and planned-file scopes without weakening
    /// the no-follow boundary. Links, special files, and multiply-linked
    /// regular files are rejected.
    pub fn read_relative_optional_utf8(
        root: impl AsRef<Path>,
        relative: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Option<String>> {
        let relative = relative.as_ref();
        let Some(bytes) = Self::read_relative_optional(root, relative, max_bytes)? else {
            return Ok(None);
        };
        String::from_utf8(bytes)
            .with_context(|| {
                format!(
                    "repository-relative file is not valid UTF-8: {}",
                    relative.display()
                )
            })
            .map(Some)
    }

    pub fn read_relative_optional(
        root: impl AsRef<Path>,
        relative: impl AsRef<Path>,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        let root = absolute_normalized(root.as_ref())?;
        let relative = validated_relative_path(relative.as_ref())?;

        #[cfg(target_os = "linux")]
        {
            let Some(mut file) = open_repository_relative_optional_regular_linux(&root, &relative)?
            else {
                return Ok(None);
            };
            read_bounded_file_with_reopen(&mut file, &root.join(&relative), max_bytes, || {
                open_repository_relative_regular_linux(&root, &relative)
            })
            .map(Some)
        }

        #[cfg(not(target_os = "linux"))]
        read_relative_optional_portable(&root, &relative, max_bytes)
    }

    pub fn identity(path: impl AsRef<Path>) -> Result<FileIdentity> {
        let path = path.as_ref();
        let file = open_regular_no_follow(path, false)?;
        identity_from_file(&file, path)
    }
}

#[cfg(test)]
type InitialRelativeOpenHook = Option<(PathBuf, Box<dyn FnOnce()>)>;

#[cfg(test)]
thread_local! {
    static AFTER_INITIAL_RELATIVE_OPEN: std::cell::RefCell<InitialRelativeOpenHook> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_after_initial_relative_open_hook(path: PathBuf, hook: impl FnOnce() + 'static) {
    let path = absolute_normalized(&path).expect("normalize hook path");
    AFTER_INITIAL_RELATIVE_OPEN.with(|slot| *slot.borrow_mut() = Some((path, Box::new(hook))));
}

#[cfg(test)]
fn run_after_initial_relative_open_hook(path: &Path) {
    let hook = AFTER_INITIAL_RELATIVE_OPEN.with(|slot| {
        let mut entry = slot.borrow_mut();
        if entry.as_ref().is_some_and(|(target, _)| target == path) {
            entry.take()
        } else {
            None
        }
    });
    if let Some((_, hook)) = hook {
        hook();
    }
}

fn open_repository_relative_file_if_present(root: &Path, relative: &Path) -> Result<Option<File>> {
    #[cfg(unix)]
    let directory = open_unix_directory(root)?;
    #[cfg(target_os = "linux")]
    {
        let root_fd = directory.as_raw_fd();
        let opened = match open_relative_openat2(root_fd, relative, libc::O_RDONLY, true) {
            Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => {
                open_relative_no_follow_components_impl(
                    root_fd,
                    relative,
                    libc::O_RDONLY,
                    true,
                    true,
                )
            }
            result => initial_open_if_present(result.map_err(Into::into)),
        };
        opened.with_context(|| {
            format!(
                "failed to open mount-confined repository-relative path {}",
                relative.display()
            )
        })
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        open_relative_no_follow_components_impl(
            directory.as_raw_fd(),
            relative,
            libc::O_RDONLY,
            false,
            true,
        )
    }
    #[cfg(not(unix))]
    {
        let metadata = fs::metadata(root)
            .with_context(|| format!("failed to inspect repository root {}", root.display()))?;
        if !metadata.is_dir() {
            bail!("repository root {} is not a directory", root.display());
        }
        initial_open_if_present(open_without_following(&root.join(relative), false))
    }
}

#[cfg(any(target_os = "linux", not(unix)))]
fn initial_open_if_present(opened: Result<File>) -> Result<Option<File>> {
    match opened {
        Ok(file) => Ok(Some(file)),
        Err(error)
            if error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn strict_relative_read_propagates_missing_mount_identity() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let repo = temp.path().canonicalize()?;
    fs::write(repo.join("config.json"), "{}")?;
    let _fault = LinuxOpenat2Error::force(libc::ENOSYS);
    LINUX_STATX_ERROR.with(|slot| slot.set(Some(libc::ENOENT)));

    let error = BoundedRegularReader::read_relative_if_present(&repo, "config.json", 64)
        .expect_err("failed mount identity check must block fallback");
    assert!(format!("{error:#}").contains("injected statx error"));
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn read_relative_optional_portable(
    root: &Path,
    relative: &Path,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    match BoundedRegularReader::read_relative(root, relative, max_bytes) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error)
            if error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => {
            let path = root.join(relative);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => Ok(None),
                _ => Err(error),
            }
        }
    }
}

pub struct AtomicStateWriter;

impl AtomicStateWriter {
    pub(crate) fn canonical_direct_temp_target_in(
        root: &SafeRoot,
        name: &OsStr,
    ) -> Result<Option<OsString>> {
        #[cfg(target_os = "linux")]
        if empty_container_proof_prefix(name).is_some() {
            let proof = inspect_empty_container_proof(
                root,
                name,
                &root.direct_child_names_bounded(MAX_TREE_ENTRIES)?,
            )?
            .context("missing cleanup proof")?;
            let source = OsStr::from_bytes(&proof.sentinel.source);
            let Some(target) = bound_temp_source_target(source, &proof.sentinel.expected)? else {
                return Ok(None);
            };
            temp_cleanup_coordinate(name, &target, &proof)?;
            return Ok(Some(target));
        }
        #[cfg(target_os = "linux")]
        if is_preparation_proof_name(name) {
            let proof = inspect_preparation_proof_with_entries(
                root,
                name,
                &root.direct_child_names_bounded(MAX_TREE_ENTRIES)?,
            )?
            .context("missing preparation proof")?;
            inspect_prepared_slot(root, &proof)?;
            let target = preparation_temp_namespace(&proof)?;
            if target.is_some() {
                let source = c_string(OsStr::from_bytes(&proof.source))?;
                let stat = fstatat_no_follow(root.directory.as_raw_fd(), &source)?;
                validate_private_regular_quarantine(&stat, &proof.expected)?;
            }
            return Ok(target);
        }
        #[cfg(target_os = "linux")]
        if let Some(binding) = canonical_temp_quarantine_binding(name)? {
            inspect_temp_quarantine(root, name, &binding)?;
            return Ok(Some(binding.target));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = root;
        Self::canonical_direct_temp_target(name)
    }

    pub(crate) fn canonical_direct_temp_target(name: &OsStr) -> Result<Option<OsString>> {
        #[cfg(unix)]
        {
            if let Some(target) = canonical_random_temp_target(name) {
                return Ok(Some(target));
            }
            Ok(canonical_temp_quarantine_binding(name)?.map(|binding| binding.target))
        }
        #[cfg(not(unix))]
        {
            let _ = name;
            Ok(None)
        }
    }

    pub fn write(path: impl AsRef<Path>, contents: &[u8]) -> Result<()> {
        let path = absolute_normalized(path.as_ref())?;
        let parent = path
            .parent()
            .context("state path must have a parent directory")?;
        let file_name = path
            .file_name()
            .context("state path must have a file name")?;
        validate_single_component(file_name)?;
        let root = SafeRoot::open_or_create(parent)?;
        Self::write_direct(&root, file_name, contents)
    }

    pub fn write_direct(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        contents: &[u8],
    ) -> Result<()> {
        Self::write_direct_fenced(root, file_name, contents, || root.verify())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn write_direct_pinned(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        contents: &[u8],
    ) -> Result<()> {
        Self::write_direct_with(
            root,
            file_name.as_ref(),
            contents,
            SafeRoot::verify_descriptor_pinned,
            || root.verify_descriptor_pinned(),
        )
    }

    /// Stages a complete private file, then consults `fence` immediately
    /// before and after the atomic destination replacement. Callers protecting
    /// a state file with a pathname-bound kernel lock use this to prevent a
    /// stale lock domain from committing after its lock name was rebound.
    pub(crate) fn write_direct_fenced<F>(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        contents: &[u8],
        fence: F,
    ) -> Result<()>
    where
        F: FnMut() -> Result<()>,
    {
        Self::write_direct_with(root, file_name.as_ref(), contents, SafeRoot::verify, fence)
    }

    fn write_direct_with(
        root: &SafeRoot,
        file_name: &OsStr,
        contents: &[u8],
        verify: fn(&SafeRoot) -> Result<()>,
        mut fence: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        validate_single_component(file_name)?;
        verify(root)?;
        validate_direct_state_target(root, file_name)?;

        let temp_name = random_temp_name(file_name);
        let temp_path = root.direct_child(&temp_name)?;
        let result = (|| -> Result<()> {
            let mut file = open_new_private_file_at(root, &temp_name)?;
            file.write_all(contents).with_context(|| {
                format!("failed to write temporary state {}", temp_path.display())
            })?;
            file.sync_all().with_context(|| {
                format!("failed to flush temporary state {}", temp_path.display())
            })?;
            drop(file);
            fence().context("state mutation fence failed before atomic replacement")?;
            atomic_replace_at(root, &temp_name, file_name)?;
            sync_directory(root)?;
            fence().context("state mutation fence failed after atomic replacement")?;
            Ok(())
        })();
        // A failed write deliberately leaves its random temporary name for
        // lock-held scavenging. Name-only best-effort unlink here would reopen
        // an ABA window against a concurrent same-UID writer.
        result
    }

    /// Removes bounded crash residue for this exact state-file namespace.
    /// Callers must hold the corresponding stable `KernelStateLock` for the
    /// same `SafeRoot` and ensure every writer has stopped or honors that lock;
    /// otherwise a live same-UID writer could be mistaken for residue.
    pub(crate) fn scavenge_direct_temps(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
    ) -> Result<usize> {
        Self::scavenge_direct_temps_bounded(root, file_name, 4096)
    }

    /// Removes crash residue for one exact state-file namespace while allowing
    /// the caller to bind directory-enumeration work to its own finite root
    /// capacity. Large shared authenticated namespaces must not inherit the
    /// legacy 4,096-entry scan ceiling from single-file state stores.
    pub(crate) fn scavenge_direct_temps_bounded(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        max_root_entries: usize,
    ) -> Result<usize> {
        let file_name = file_name.as_ref();
        validate_single_component(file_name)?;
        let file_name = file_name.to_os_string();
        Self::scavenge_direct_temp_namespaces_bounded(root, max_root_entries, move |_| {
            Ok(BTreeSet::from([file_name]))
        })
    }

    /// Enumerates a shared state root once, derives every exact state-file
    /// namespace from that immutable entry list, and removes only canonical
    /// atomic-writer temps or resumable quarantines for those namespaces.
    /// Callers must hold the root-wide writer lock for every derived target.
    pub(crate) fn scavenge_direct_temp_namespaces_bounded<F>(
        root: &SafeRoot,
        max_root_entries: usize,
        derive_file_names: F,
    ) -> Result<usize>
    where
        F: FnOnce(&[OsString]) -> Result<BTreeSet<OsString>>,
    {
        if max_root_entries == 0 {
            bail!("state temp scavenging entry budget must be positive");
        }
        root.verify()?;
        #[cfg(target_os = "linux")]
        {
            let mut budget = TreeBudget {
                remaining_entries: max_root_entries.saturating_add(4),
            };
            let entries = directory_entries(root.directory.as_raw_fd(), &mut budget)?;
            // Namespace discovery also sees the original temp coordinate for
            // each verified proof, including proofs whose slot is already gone.
            let mut namespace_entries = Vec::with_capacity(entries.len());
            let mut preparations = BTreeMap::new();
            let mut protocol_proofs = BTreeSet::new();
            for entry in &entries {
                if let Some(proof) = inspect_empty_container_proof(root, entry, &entries)? {
                    let source = OsStr::from_bytes(&proof.sentinel.source);
                    if let Some(target) =
                        bound_temp_source_target(source, &proof.sentinel.expected)?
                    {
                        temp_cleanup_coordinate(entry, &target, &proof)?;
                        protocol_proofs.insert(entry.clone());
                        namespace_entries.push(OsString::from_vec(proof.sentinel.source));
                    } else {
                        namespace_entries.push(entry.clone());
                    }
                } else if let Some(proof) =
                    inspect_preparation_proof_with_entries(root, entry, &entries)?
                {
                    inspect_prepared_slot(root, &proof)?;
                    if preparation_temp_namespace(&proof)?.is_some() {
                        let source = c_string(OsStr::from_bytes(&proof.source))?;
                        let stat = fstatat_no_follow(root.directory.as_raw_fd(), &source)?;
                        validate_private_regular_quarantine(&stat, &proof.expected)?;
                        protocol_proofs.insert(entry.clone());
                        namespace_entries.push(OsString::from_vec(proof.source.clone()));
                    } else {
                        namespace_entries.push(entry.clone());
                    }
                    preparations.insert(entry.clone(), proof);
                } else {
                    namespace_entries.push(entry.clone());
                }
            }
            // Only a verified empty wrapper paired with its still-live temp
            // represents overhead rather than another root entry. Validate
            // all headroom before completing preparations or deleting temps.
            let mut paired_containers = BTreeSet::new();
            for entry in &entries {
                let Some(binding) = canonical_temp_quarantine_binding(entry)? else {
                    continue;
                };
                if let Some(suffix) = entry
                    .as_bytes()
                    .strip_prefix(LEGACY_TEMP_QUARANTINE_V2_PREFIX.as_bytes())
                {
                    let mut current = TEMP_QUARANTINE_V2_PREFIX.as_bytes().to_vec();
                    current.extend_from_slice(suffix);
                    if entries.binary_search(&OsString::from_vec(current)).is_ok() {
                        bail!("ambiguous state temp quarantine coordinates");
                    }
                }
                let stat = fstatat_no_follow(root.directory.as_raw_fd(), &c_string(entry)?)?;
                if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                    continue;
                }
                let proof_name = preparation_proof_name(entry);
                let source = if let Some(proof) = preparations.get(&proof_name) {
                    if preparation_temp_namespace(proof)?.as_ref() != Some(&binding.target)
                        || proof.expected != binding.identity
                        || proof.container != entry.as_bytes()
                    {
                        bail!("prepared temp container namespace mismatch");
                    }
                    inspect_prepared_slot(root, proof)?;
                    OsString::from_vec(proof.source.clone())
                } else {
                    let slot = open_container_with_entries(
                        root,
                        entry,
                        None,
                        &binding.identity,
                        &entries,
                    )?;
                    let source = OsStr::from_bytes(&slot.sentinel.source);
                    validate_temp_container_source(entry, source, &binding)?;
                    if !root.direct_child_exists(source)? {
                        continue;
                    }
                    if slot.payload.is_some() || slot.cleanup_authorized {
                        bail!("in-flight temp container is not an empty prepared slot");
                    }
                    source.to_os_string()
                };
                let source_stat =
                    fstatat_no_follow(root.directory.as_raw_fd(), &c_string(&source)?)?;
                validate_private_regular_quarantine(&source_stat, &binding.identity)?;
                paired_containers.insert(entry.clone());
            }
            if paired_containers.len() > 1 {
                bail!("state temp root has multiple in-flight preparation pairs");
            }
            let non_protocol_entries = entries
                .len()
                .saturating_sub(protocol_proofs.len())
                .saturating_sub(paired_containers.len());
            if non_protocol_entries > max_root_entries {
                bail!("state temp root exceeded its non-protocol entry budget");
            }
            let file_names = derive_file_names(&namespace_entries)?;
            for file_name in &file_names {
                validate_single_component(file_name)?;
            }
            // Recover only selected namespaces, before their live sources can
            // be removed. A partial proof requires its source for exact binding.
            for proof in preparations.values() {
                if !preparation_temp_namespace(proof)?
                    .is_some_and(|target| file_names.contains(&target))
                {
                    continue;
                }
                let container = OsStr::from_bytes(&proof.container);
                if root.direct_child_exists(container)? {
                    open_container_with_entries(
                        root,
                        container,
                        Some(OsStr::from_bytes(&proof.source)),
                        &proof.expected,
                        &entries,
                    )?;
                } else {
                    remove_preparation_proof(root, proof)?;
                }
            }
            let mut removed = 0usize;
            let mut completed_entries = BTreeSet::new();
            // Recover preparing wrappers before visiting a live
            // source they may consume, including a previously isolated file.
            for entry in paired_containers.iter().chain(
                entries
                    .iter()
                    .filter(|entry| !paired_containers.contains(*entry)),
            ) {
                if completed_entries.contains(entry) || !root.direct_child_exists(entry)? {
                    continue;
                }
                if preparations.contains_key(entry) {
                    continue;
                }
                if let Some(proof) = inspect_empty_container_proof(root, entry, &entries)? {
                    let source = OsStr::from_bytes(&proof.sentinel.source);
                    let Some(target) = bound_temp_source_target(source, &proof.sentinel.expected)?
                    else {
                        continue;
                    };
                    if !file_names.contains(&target) {
                        continue;
                    }
                    let container = temp_cleanup_coordinate(entry, &target, &proof)?;
                    remove_empty_container_proof(root, entry, &entries)?;
                    completed_entries.insert(container);
                    removed = removed.saturating_add(1);
                    continue;
                }
                let live_target = canonical_random_temp_target(entry)
                    .filter(|target| file_names.contains(target));
                let quarantine_binding = canonical_temp_quarantine_binding(entry)?;
                let quarantine_target = quarantine_binding
                    .as_ref()
                    .map(|binding| &binding.target)
                    .filter(|target| file_names.contains(*target));
                let Some(file_name) = live_target.as_ref().or(quarantine_target) else {
                    continue;
                };
                let name = c_string(entry)?;
                let stat = fstatat_no_follow(root.directory.as_raw_fd(), &name)?;
                if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                    let binding = quarantine_binding
                        .as_ref()
                        .context("unbound directory in state temp namespace")?;
                    let slot = open_container_with_entries(
                        root,
                        entry,
                        None,
                        &binding.identity,
                        &entries,
                    )?;
                    let source = OsStr::from_bytes(&slot.sentinel.source);
                    validate_temp_container_source(entry, source, binding)?;
                    let source_present = root.direct_child_exists(source)?;
                    if source_present {
                        quarantine_regular_file(root, source, entry, &binding.identity)?;
                        completed_entries.insert(source.to_os_string());
                    }
                    if !source_present && slot.payload.is_none() {
                        remove_empty_container(root, entry, slot)?;
                    } else {
                        unlink_quarantined_regular(root, entry, &binding.identity)?;
                    }
                    completed_entries.insert(entry.clone());
                    removed = removed.saturating_add(1);
                    continue;
                }
                if stat.st_mode & libc::S_IFMT != libc::S_IFREG
                    || stat.st_nlink != 1
                    || stat.st_uid != unsafe { libc::geteuid() }
                    || stat.st_mode & 0o777 != 0o600
                {
                    bail!(
                        "unsafe matching state temp residue requires manual inspection: {}",
                        root.path().join(entry).display()
                    );
                }
                let expected = identity_from_stat(&stat);
                if quarantine_binding
                    .as_ref()
                    .is_some_and(|binding| binding.identity != expected)
                {
                    bail!(
                        "state temp quarantine identity is malformed or changed: {}",
                        root.path().join(entry).display()
                    );
                }
                let quarantine = temp_quarantine_name(file_name, entry, &expected);
                quarantine_regular_file(root, entry, &quarantine, &expected)?;
                sync_directory(root)?;
                if take_temp_scavenge_after_quarantine_fault() {
                    bail!("injected state temp scavenging crash after quarantine");
                }
                unlink_quarantined_regular(root, &quarantine, &expected)?;
                completed_entries.insert(quarantine);
                removed = removed.saturating_add(1);
            }
            if removed > 0 {
                sync_directory(root)?;
            }
            Ok(removed)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = derive_file_names;
            bail!("safe state temp scavenging is unsupported on this platform")
        }
    }

    pub fn write_json<T: Serialize>(path: impl AsRef<Path>, value: &T) -> Result<()> {
        let mut contents = serde_json::to_vec_pretty(value).context("failed to serialize state")?;
        contents.push(b'\n');
        Self::write(path, &contents)
    }
}

#[cfg(test)]
thread_local! {
    static TEMP_SCAVENGE_AFTER_QUARANTINE_FAULT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_temp_scavenge_after_quarantine_fault() {
    TEMP_SCAVENGE_AFTER_QUARANTINE_FAULT.with(|fault| fault.set(true));
}

#[cfg(all(test, target_os = "linux"))]
fn take_temp_scavenge_after_quarantine_fault() -> bool {
    TEMP_SCAVENGE_AFTER_QUARANTINE_FAULT.with(|fault| fault.replace(false))
}

#[cfg(all(not(test), target_os = "linux"))]
fn take_temp_scavenge_after_quarantine_fault() -> bool {
    false
}

/// Distinguishes owner-private state locks from the persistent empty
/// coordination lock used by the live claim board.
///
/// `OwnerPrivate` keeps the exact mode `0600` contract for state payloads and
/// secrets. `EmptyCoordination` still requires no-follow access, current-user
/// ownership, a regular single-link empty file, no group or world write, no
/// setuid/setgid bits, stable inode and `flock` handling, and parent binding.
/// It accepts filesystems that synthesize a non-`0600` mode such as `0755`
/// after a `0600` creation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockFilePolicy {
    OwnerPrivate,
    EmptyCoordination,
}

/// A stable lock file guarded by the operating system. The file is never
/// unlinked on release, so a waiter cannot lock a different inode by racing a
/// stale-file cleanup path.
#[derive(Debug)]
pub struct KernelStateLock {
    file: File,
    path: PathBuf,
    file_name: OsString,
    identity: FileIdentity,
    root_identity: FileIdentity,
    policy: LockFilePolicy,
}

pub(crate) enum ExistingExclusiveLock {
    Missing,
    Busy,
    Acquired(KernelStateLock),
}

#[derive(Debug, Clone, Copy)]
enum KernelLockOperation {
    Shared,
    Exclusive,
}

impl KernelStateLock {
    pub fn acquire(path: impl AsRef<Path>) -> Result<Self> {
        let path = absolute_normalized(path.as_ref())?;
        let parent = path
            .parent()
            .context("lock path must have a parent directory")?;
        let file_name = path
            .file_name()
            .context("lock path must have a file name")?;
        validate_single_component(file_name)?;
        let root = SafeRoot::open_or_create(parent)?;
        Self::acquire_direct(&root, file_name)
    }

    pub fn acquire_direct(root: &SafeRoot, file_name: impl AsRef<OsStr>) -> Result<Self> {
        Self::acquire_direct_with_timeout(root, file_name, LOCK_ACQUIRE_TIMEOUT)
    }

    /// Acquires the persistent empty coordination lock used by the live claim
    /// board. This must not be used for state payloads or secrets.
    pub(crate) fn acquire_direct_empty_coordination(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
    ) -> Result<Self> {
        Self::acquire_direct_with_timeout_and_policy(
            root,
            file_name,
            LOCK_ACQUIRE_TIMEOUT,
            LockFilePolicy::EmptyCoordination,
        )
    }

    pub(crate) fn acquire_direct_with_timeout(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        timeout: Duration,
    ) -> Result<Self> {
        Self::acquire_direct_with_timeout_and_policy(
            root,
            file_name,
            timeout,
            LockFilePolicy::OwnerPrivate,
        )
    }

    fn acquire_direct_with_timeout_and_policy(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
        timeout: Duration,
        policy: LockFilePolicy,
    ) -> Result<Self> {
        let file_name = file_name.as_ref();
        validate_single_component(file_name)?;
        root.verify()?;
        let path = root.direct_child(file_name)?;
        let file = open_stable_private_file_at(root, file_name, policy)?;
        let identity = verify_open_lock_binding(root, file_name, &file, None, &path, policy)?;
        lock_file(&file, &path, timeout)?;
        run_kernel_lock_after_flock_hook(&path);
        let lock = Self {
            file,
            path,
            file_name: file_name.to_os_string(),
            identity,
            root_identity: root.identity().clone(),
            policy,
        };
        lock.verify_direct_binding(root)?;
        Ok(lock)
    }

    /// Acquires an already-existing stable lock without creating a pathname.
    /// Offline verification paths use this to remain strictly non-mutating.
    pub(crate) fn acquire_existing_direct(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
    ) -> Result<Self> {
        let file_name = file_name.as_ref();
        validate_single_component(file_name)?;
        root.verify()?;
        let path = root.direct_child(file_name)?;
        let file = open_existing_stable_private_file_at(root, file_name)?.with_context(|| {
            format!("required kernel state lock is missing: {}", path.display())
        })?;
        let identity = verify_open_lock_binding(
            root,
            file_name,
            &file,
            None,
            &path,
            LockFilePolicy::OwnerPrivate,
        )?;
        lock_file(&file, &path, LOCK_ACQUIRE_TIMEOUT)?;
        run_kernel_lock_after_flock_hook(&path);
        let lock = Self {
            file,
            path,
            file_name: file_name.to_os_string(),
            identity,
            root_identity: root.identity().clone(),
            policy: LockFilePolicy::OwnerPrivate,
        };
        lock.verify_direct_binding(root)?;
        Ok(lock)
    }

    /// Attempts an exclusive lock only when the exact pathname already
    /// exists. Missing paths return `None`; no cleanup candidate is created.
    pub(crate) fn try_acquire_existing_exclusive_direct(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
    ) -> Result<ExistingExclusiveLock> {
        let file_name = file_name.as_ref();
        validate_single_component(file_name)?;
        root.verify()?;
        let path = root.direct_child(file_name)?;
        let Some(file) = open_existing_stable_private_file_at(root, file_name)? else {
            return Ok(ExistingExclusiveLock::Missing);
        };
        let identity = verify_open_lock_binding(
            root,
            file_name,
            &file,
            None,
            &path,
            LockFilePolicy::OwnerPrivate,
        )?;
        if !try_lock_file_if_idle(&file, &path)? {
            return Ok(ExistingExclusiveLock::Busy);
        }
        run_kernel_lock_after_flock_hook(&path);
        let lock = Self {
            file,
            path,
            file_name: file_name.to_os_string(),
            identity,
            root_identity: root.identity().clone(),
            policy: LockFilePolicy::OwnerPrivate,
        };
        lock.verify_direct_binding(root)?;
        Ok(ExistingExclusiveLock::Acquired(lock))
    }

    pub(crate) fn try_acquire_shared_direct(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
    ) -> Result<Self> {
        Self::try_acquire_direct_with_operation(
            root,
            file_name.as_ref(),
            KernelLockOperation::Shared,
        )
    }

    pub(crate) fn try_acquire_exclusive_direct(
        root: &SafeRoot,
        file_name: impl AsRef<OsStr>,
    ) -> Result<Self> {
        Self::try_acquire_direct_with_operation(
            root,
            file_name.as_ref(),
            KernelLockOperation::Exclusive,
        )
    }

    fn try_acquire_direct_with_operation(
        root: &SafeRoot,
        file_name: &OsStr,
        operation: KernelLockOperation,
    ) -> Result<Self> {
        validate_single_component(file_name)?;
        root.verify()?;
        let path = root.direct_child(file_name)?;
        let file = open_stable_private_file_at(root, file_name, LockFilePolicy::OwnerPrivate)?;
        let identity = verify_open_lock_binding(
            root,
            file_name,
            &file,
            None,
            &path,
            LockFilePolicy::OwnerPrivate,
        )?;
        try_lock_file(&file, &path, operation)?;
        run_kernel_lock_after_flock_hook(&path);
        let lock = Self {
            file,
            path,
            file_name: file_name.to_os_string(),
            identity,
            root_identity: root.identity().clone(),
            policy: LockFilePolicy::OwnerPrivate,
        };
        lock.verify_direct_binding(root)?;
        Ok(lock)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    /// Revalidates both the held descriptor and the direct pathname that must
    /// still name it. This check is intentionally usable before and after each
    /// protected state operation, not only during acquisition.
    pub(crate) fn verify_direct_binding(&self, root: &SafeRoot) -> Result<()> {
        if self.root_identity != *root.identity() {
            bail!("kernel state lock was presented with a different root inode");
        }
        let observed = verify_open_lock_binding(
            root,
            &self.file_name,
            &self.file,
            Some(&self.identity),
            &self.path,
            self.policy,
        )?;
        if observed != self.identity {
            bail!(
                "kernel state lock descriptor identity changed unexpectedly: {}",
                self.path.display()
            );
        }
        Ok(())
    }

    /// The exact descriptor carrying the kernel lock, for mount confinement.
    #[cfg(target_os = "linux")]
    pub(crate) fn held_file(&self) -> &File {
        &self.file
    }

    /// Unlinks the exact pathname named by this exclusively held descriptor
    /// and durably records the parent-directory change. A rebound pathname is
    /// refused before unlink and the opened inode remains locked until return.
    pub(crate) fn unlink_exact_direct(self, root: &SafeRoot) -> Result<()> {
        self.verify_direct_binding(root)?;
        #[cfg(unix)]
        {
            let name = c_string(&self.file_name)?;
            if unsafe { libc::unlinkat(root.directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed to unlink inactive state lock {}",
                        self.path.display()
                    )
                });
            }
            sync_directory(root)?;
            let descriptor = fstat(self.file.as_raw_fd())?;
            if descriptor.st_mode & libc::S_IFMT != libc::S_IFREG
                || descriptor.st_uid != unsafe { libc::geteuid() }
                || descriptor.st_nlink != 0
                || identity_from_stat(&descriptor) != self.identity
            {
                bail!("unlinked state lock descriptor changed unexpectedly");
            }
            root.verify()?;
            Ok(())
        }
        #[cfg(not(unix))]
        bail!(
            "identity-bound state lock unlink is unsupported on this platform: {}",
            self.path.display()
        )
    }
}

#[cfg(unix)]
fn verify_open_lock_binding(
    root: &SafeRoot,
    file_name: &OsStr,
    file: &File,
    expected: Option<&FileIdentity>,
    path: &Path,
    policy: LockFilePolicy,
) -> Result<FileIdentity> {
    root.verify()?;
    let descriptor = fstat(file.as_raw_fd())?;
    validate_lock_stat(&descriptor, path, policy)?;
    let name = c_string(file_name)?;
    let pathname = fstatat_no_follow(root.directory.as_raw_fd(), &name)?;
    validate_lock_stat(&pathname, path, policy)?;
    let descriptor_identity = identity_from_stat(&descriptor);
    let pathname_identity = identity_from_stat(&pathname);
    if descriptor_identity != pathname_identity {
        bail!(
            "kernel state lock path does not name its opened descriptor: {}",
            path.display()
        );
    }
    if expected.is_some_and(|expected| expected != &descriptor_identity) {
        bail!(
            "kernel state lock path was rebound while its original inode remained locked: {}",
            path.display()
        );
    }
    root.verify()?;
    Ok(descriptor_identity)
}

#[cfg(not(unix))]
fn verify_open_lock_binding(
    _root: &SafeRoot,
    _file_name: &OsStr,
    _file: &File,
    _expected: Option<&FileIdentity>,
    path: &Path,
    _policy: LockFilePolicy,
) -> Result<FileIdentity> {
    bail!(
        "descriptor/path lock binding verification is unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(unix)]
fn validate_lock_stat(stat: &libc::stat, path: &Path, policy: LockFilePolicy) -> Result<()> {
    match policy {
        LockFilePolicy::OwnerPrivate => validate_private_lock_stat(stat, path),
        LockFilePolicy::EmptyCoordination => validate_empty_coordination_lock_stat(stat, path),
    }
}

#[cfg(unix)]
fn validate_private_lock_stat(stat: &libc::stat, path: &Path) -> Result<()> {
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_nlink != 1
        || stat.st_uid != unsafe { libc::geteuid() }
        || stat.st_mode & 0o777 != 0o600
    {
        bail!(
            "kernel state lock is not an owner-private single-link regular file: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn validate_empty_coordination_lock_stat(stat: &libc::stat, path: &Path) -> Result<()> {
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG
        || stat.st_nlink != 1
        || stat.st_uid != unsafe { libc::geteuid() }
    {
        bail!(
            "empty coordination lock is not a current-user single-link regular file: {}",
            path.display()
        );
    }
    let mode = unsigned_to_u32(stat.st_mode & 0o7777);
    if mode & 0o022 != 0 || mode & 0o6000 != 0 {
        bail!(
            "empty coordination lock has group/world write or special bits {:04o}: {}",
            mode,
            path.display()
        );
    }
    if stat.st_size != 0 {
        bail!(
            "empty coordination lock must remain empty: {}",
            path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
type KernelLockAfterFlockHook = Box<dyn FnMut(&Path) -> bool>;

#[cfg(test)]
thread_local! {
    static KERNEL_LOCK_AFTER_FLOCK_HOOK: std::cell::RefCell<Option<KernelLockAfterFlockHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(crate) fn set_kernel_lock_after_flock_hook(hook: impl FnMut(&Path) -> bool + 'static) {
    KERNEL_LOCK_AFTER_FLOCK_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_kernel_lock_after_flock_hook(path: &Path) {
    let hook = KERNEL_LOCK_AFTER_FLOCK_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(mut hook) = hook {
        if !hook(path) {
            KERNEL_LOCK_AFTER_FLOCK_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(hook);
            });
        }
    }
}

#[cfg(not(test))]
fn run_kernel_lock_after_flock_hook(_path: &Path) {}

impl Drop for KernelStateLock {
    fn drop(&mut self) {
        let _ = unlock_file(&self.file);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeLinkPolicy {
    /// Links are unlinked as entries and are never followed.
    UnlinkLinks,
    /// Any symbolic link, reparse point, hard-linked regular file, or special
    /// file observed during the bounded preflight is refused. Every unlink is
    /// rebound to the inspected inode, but a concurrent same-owner writer can
    /// still cause a safe partial deletion followed by refusal.
    RejectLinksAndSpecialFiles,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PrivateDirectoryScavengeLimits {
    // Keep the shared limits shape for callers of the fail-closed non-Linux API.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub max_root_entries: usize,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub max_directories: usize,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub max_tree_entries: usize,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub max_total_bytes: u64,
    pub max_duration: Duration,
}

/// Removes bounded owner-private crash directories created through
/// [`SafeRoot::reserve_random_direct_child_directory`]. The caller must hold
/// `stable_lock_file` for the entire scan and cleanup. The root is validated in
/// two phases before mutation: the stable lock is the only accepted file, and
/// every other entry must be either a canonical random directory for
/// `random_name_seed` or a canonical identity-bound deletion quarantine.
///
/// Live directories are atomically quarantined before recursive deletion.
/// Existing deletion quarantines are resumed in place, so an interrupted
/// cleanup remains recoverable on the next lock-held invocation.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn scavenge_private_random_directories(
    root: &SafeRoot,
    stable_lock_file: impl AsRef<OsStr>,
    random_name_seed: impl AsRef<OsStr>,
    limits: PrivateDirectoryScavengeLimits,
) -> Result<usize> {
    if limits.max_duration.is_zero() {
        bail!("private directory scavenging limits must be non-zero");
    }
    let deadline = Instant::now()
        .checked_add(limits.max_duration)
        .context("private directory scavenging deadline overflowed")?;
    scavenge_private_random_directories_until(
        root,
        stable_lock_file,
        random_name_seed,
        limits,
        deadline,
    )
}

pub(crate) fn scavenge_private_random_directories_until(
    root: &SafeRoot,
    stable_lock_file: impl AsRef<OsStr>,
    random_name_seed: impl AsRef<OsStr>,
    limits: PrivateDirectoryScavengeLimits,
    outer_deadline: Instant,
) -> Result<usize> {
    let stable_lock_file = stable_lock_file.as_ref();
    let random_name_seed = random_name_seed.as_ref();
    validate_single_component(stable_lock_file)?;
    validate_single_component(random_name_seed)?;
    root.verify()?;
    let local_deadline = Instant::now()
        .checked_add(limits.max_duration)
        .context("private directory scavenging deadline overflowed")?;
    let deadline = std::cmp::min(local_deadline, outer_deadline);
    ensure_before_deadline(Some(deadline), "before private directory scavenging")?;

    #[cfg(target_os = "linux")]
    {
        scavenge_private_random_directories_linux(
            root,
            stable_lock_file,
            random_name_seed,
            limits,
            deadline,
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = limits;
        bail!(
            "private random-directory scavenging is unsupported on this platform: {}",
            root.path().display()
        )
    }
}

/// Moves an identity-bound direct-child directory to a caller-supplied
/// quarantine name using a no-replace move. The source process must
/// already be stopped and no writer may mutate the tree during quarantine or
/// cleanup. Linux first tries `renameat2(RENAME_NOREPLACE)`. On `EINVAL` or
/// `ENOSYS`, it exclusively reserves a private container, persists a sentinel,
/// and moves the source into its `payload` slot. Other platforms fail closed.
///
/// `expected` and the returned identity always describe the payload, never
/// the container inode. A direct quarantine retains that identity at its
/// top-level name. `ContainerPrepared` has a verified sentinel and no payload;
/// the original source may still exist and the move can resume. A populated
/// container has the expected payload and an absent original source. Only
/// these identity-bound states are adopted; conflicting states fail closed.
pub fn quarantine_direct_child_directory(
    root: &SafeRoot,
    child_name: impl AsRef<OsStr>,
    quarantine_name: impl AsRef<OsStr>,
    expected: &FileIdentity,
) -> Result<FileIdentity> {
    let child_name = child_name.as_ref();
    let quarantine_name = quarantine_name.as_ref();
    validate_single_component(child_name)?;
    validate_single_component(quarantine_name)?;
    if child_name == quarantine_name {
        bail!("source and quarantine directory names must differ");
    }
    root.verify()?;

    #[cfg(target_os = "linux")]
    {
        quarantine_direct_child_directory_linux(root, child_name, quarantine_name, expected)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected;
        bail!(
            "atomic no-replace directory quarantine is unsupported on this platform; refusing to mutate {}",
            root.path().join(child_name).display()
        )
    }
}

/// Restores an identity-bound direct-child directory from a caller-supplied
/// quarantine name using an atomic no-replace rename.
///
/// An already-restored source with the expected identity is accepted
/// idempotently, including cleanup of its verified empty container. Conflicting
/// payloads, both-absent states, and identity mismatches fail closed. Restore
/// requires `renameat2(RENAME_NOREPLACE)` support even for container payloads.
/// `expected` and the returned identity refer to the restored payload. A
/// `ContainerPrepared` slot can be removed while accepting its still-present
/// source; a populated container must first move `payload` back to that source.
/// Durable parent proofs allow empty-container cleanup to resume after its
/// sentinel or directory has been removed.
pub fn restore_quarantined_direct_child_directory(
    root: &SafeRoot,
    child_name: impl AsRef<OsStr>,
    quarantine_name: impl AsRef<OsStr>,
    expected: &FileIdentity,
) -> Result<FileIdentity> {
    let child_name = child_name.as_ref();
    let quarantine_name = quarantine_name.as_ref();
    validate_single_component(child_name)?;
    validate_single_component(quarantine_name)?;
    if child_name == quarantine_name {
        bail!("source and quarantine directory names must differ");
    }
    root.verify()?;

    #[cfg(target_os = "linux")]
    {
        restore_quarantined_direct_child_directory_linux(
            root,
            child_name,
            quarantine_name,
            expected,
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected;
        bail!(
            "atomic no-replace directory restore is unsupported on this platform; refusing to mutate {}",
            root.path().join(quarantine_name).display()
        )
    }
}

/// Resumably removes an already-durable quarantine directory. Absence of both
/// the durable name and its deterministic cleanup name means cleanup already
/// completed. The stopped-child/no-active-writer precondition from
/// [`quarantine_direct_child_directory`] continues to apply.
/// Both direct quarantines and fallback containers are supported. `expected`
/// identifies the payload, whose inode differs from a container's inode.
/// `ContainerPrepared` has no payload to delete; populated containers are
/// audited and emptied before their sentinel and container are removed.
/// A durable parent proof authorizes only the identity-bound empty-container
/// cleanup and is removed after successful directory removal.
pub fn remove_quarantined_direct_child_tree(
    root: &SafeRoot,
    quarantine_name: impl AsRef<OsStr>,
    expected: &FileIdentity,
    policy: TreeLinkPolicy,
) -> Result<bool> {
    let quarantine_name = quarantine_name.as_ref();
    validate_single_component(quarantine_name)?;
    root.verify()?;

    #[cfg(target_os = "linux")]
    {
        remove_quarantined_direct_child_tree_linux(root, quarantine_name, expected, policy)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (expected, policy);
        bail!(
            "secure quarantine cleanup is unsupported on this platform; refusing to delete {}",
            root.path().join(quarantine_name).display()
        )
    }
}

/// Returns the deterministic direct-child name used while a durable quarantine tree is audited
/// and removed.
///
/// Callers that gate destructive work must include this coordinate in their complete preflight
/// and reservation set before invoking [`remove_quarantined_direct_child_tree`].
pub fn quarantined_direct_child_cleanup_name(
    quarantine_name: impl AsRef<OsStr>,
    expected: &FileIdentity,
) -> Result<OsString> {
    let quarantine_name = quarantine_name.as_ref();
    validate_single_component(quarantine_name)?;
    #[cfg(unix)]
    {
        if is_legacy_named_deletion_source(quarantine_name) {
            Ok(deletion_quarantine_name_with_prefix(
                LEGACY_DELETION_QUARANTINE_V2_PREFIX,
                quarantine_name,
                expected,
            ))
        } else {
            Ok(deletion_quarantine_name(quarantine_name, expected))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = expected;
        bail!("secure quarantine cleanup names are unsupported on this platform")
    }
}

/// Atomically replaces an empty reserved final directory with a verified
/// staged directory. Both names are rebound to their opened inodes immediately
/// before and after `renameat`.
pub fn replace_reserved_directory_from(
    final_root: &SafeRoot,
    final_reserved: &ReservedDirectory,
    staging_root: &SafeRoot,
    staged: &ReservedDirectory,
) -> Result<FileIdentity> {
    final_reserved.verify(final_root)?;
    staged.verify(staging_root)?;
    if !final_reserved.is_empty()? {
        bail!(
            "reserved final directory is no longer empty: {}",
            final_reserved.path().display()
        );
    }
    #[cfg(unix)]
    {
        let final_stat = fstat(final_reserved.directory.as_raw_fd())?;
        let staged_stat = fstat(staged.directory.as_raw_fd())?;
        if final_stat.st_dev != staged_stat.st_dev {
            bail!("staged and final worktree directories are on different filesystems");
        }
        let final_name = c_string(&final_reserved.name)?;
        let staged_name = c_string(&staged.name)?;
        if unsafe {
            libc::renameat(
                staging_root.directory.as_raw_fd(),
                staged_name.as_ptr(),
                final_root.directory.as_raw_fd(),
                final_name.as_ptr(),
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed to atomically move staged directory {} to {}",
                    staged.path().display(),
                    final_reserved.path().display()
                )
            });
        }
        let rebound = fstatat_no_follow(final_root.directory.as_raw_fd(), &final_name)?;
        let expected = identity_from_stat(&staged_stat);
        if rebound.st_mode & libc::S_IFMT != libc::S_IFDIR
            || identity_from_stat(&rebound) != expected
        {
            bail!("final directory binding does not match the staged inode after rename");
        }
        sync_directory(final_root)?;
        sync_directory(staging_root)?;
        Ok(expected)
    }
    #[cfg(not(unix))]
    bail!("handle-relative staged directory replacement is unsupported on this platform")
}

/// Removes one direct child of a previously verified root. The caller must
/// first stop every process that can mutate the tree and hold its coordination
/// lock. Linux deletion first moves the bound inode to a deterministic
/// no-replace quarantine name, verifies the post-rename identity, and then
/// performs a complete no-follow preflight. Platforms without the required
/// atomic quarantine primitive fail closed.
pub fn remove_direct_child_tree(
    root: &SafeRoot,
    child_name: impl AsRef<OsStr>,
    expected: Option<&FileIdentity>,
    policy: TreeLinkPolicy,
) -> Result<()> {
    let child_name = child_name.as_ref();
    validate_single_component(child_name)?;
    root.verify()?;

    #[cfg(target_os = "linux")]
    {
        remove_direct_child_tree_unix(root, child_name, expected, policy)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (expected, policy);
        bail!(
            "secure handle-relative recursive deletion is unsupported on this platform; refusing to delete {}",
            root.path().join(child_name).display()
        );
    }
}

pub fn identity_for_path(path: impl AsRef<Path>) -> Result<FileIdentity> {
    let path = path.as_ref();
    #[cfg(windows)]
    {
        let snapshot = crate::file_identity::open_windows_path_identity(path)
            .with_context(|| format!("failed to open identity handle for {}", path.display()))?;
        ensure_not_link_or_reparse(path, &snapshot.metadata)?;
        Ok(FileIdentity {
            device: snapshot.identity.device,
            file: snapshot.identity.file,
        })
    }
    #[cfg(not(windows))]
    {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("failed to inspect identity for {}", path.display()))?;
        ensure_not_link_or_reparse(path, &metadata)?;
        Ok(identity_from_metadata(&metadata))
    }
}

/// Returns a deterministic accidental-corruption checksum. This is not a MAC
/// and must not be treated as attacker-controlled integrity; the security
/// boundary is the owner-private root, no-follow handles, and file identity.
pub fn stable_checksum(bytes: &[u8]) -> String {
    let mut first = 0xcbf29ce484222325_u64;
    let mut second = 0x84222325cbf29ce4_u64;
    for byte in bytes {
        first ^= u64::from(*byte);
        first = first.wrapping_mul(0x100000001b3);
        second ^= u64::from(*byte).rotate_left(1);
        second = second.wrapping_mul(0x9e3779b185ebca87);
    }
    format!("maco-v1-{first:016x}{second:016x}-{}", bytes.len())
}

fn absolute_normalized(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("failed to resolve current directory")?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(Path::new(std::path::MAIN_SEPARATOR_STR)),
            Component::CurDir => {}
            Component::Normal(segment) => normalized.push(segment),
            Component::ParentDir => {
                if !normalized.pop() {
                    bail!("path escapes its filesystem root: {}", path.display());
                }
            }
        }
    }
    Ok(normalized)
}

fn validated_relative_path(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        bail!("path must be a non-empty relative path: {}", path.display());
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(segment) => normalized.push(segment),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "path must not escape or use an absolute prefix: {}",
                    path.display()
                )
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        bail!("path must contain a normal component: {}", path.display());
    }
    Ok(normalized)
}

fn validate_single_component(name: &OsStr) -> Result<()> {
    let path = Path::new(name);
    let mut components = path.components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        bail!("expected one safe path component: {}", path.display());
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum DirectoryOpenIntent {
    /// Search-only ancestor handle. Linux uses `O_PATH` (execute/search), not
    /// `O_RDONLY`, so a directory the caller can traverse but not list is accepted.
    /// World-execute is not required; a symlink or missing search permission fails closed.
    Traverse,
    /// Usable directory handle for the leaf being created or bound.
    Operate,
}

#[cfg(unix)]
fn directory_component_open_flags(intent: DirectoryOpenIntent) -> libc::c_int {
    let mut flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    match intent {
        DirectoryOpenIntent::Operate => flags |= libc::O_RDONLY,
        DirectoryOpenIntent::Traverse => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                flags |= libc::O_PATH;
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                flags |= libc::O_RDONLY;
            }
        }
    }
    flags
}

#[cfg(unix)]
fn directory_component_intent(is_final: bool) -> DirectoryOpenIntent {
    if is_final {
        DirectoryOpenIntent::Operate
    } else {
        DirectoryOpenIntent::Traverse
    }
}

#[cfg(unix)]
fn open_directory_component_at(
    parent: &File,
    name: &std::ffi::CStr,
    intent: DirectoryOpenIntent,
) -> std::io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            directory_component_open_flags(intent),
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

#[cfg(unix)]
fn flush_directory_creation_parent(
    parent: &File,
    parent_owned: bool,
    child_path: &Path,
    strict_parent_flush: bool,
) -> Result<()> {
    let opened = open_directory_component_at(parent, c".", DirectoryOpenIntent::Operate);
    #[cfg(all(test, target_os = "linux"))]
    let (opened, parent_owned) = if TEST_UNOWNED_UNREADABLE_CREATION_PARENT
        .with(|path| path.borrow().as_deref() == Some(child_path))
    {
        (Err(std::io::Error::from_raw_os_error(libc::EACCES)), false)
    } else {
        (opened, parent_owned)
    };
    let parent = match opened {
        // A searchable foreign directory can permit creation without permitting a read open.
        Err(error)
            if !strict_parent_flush
                && !parent_owned
                && error.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            return Ok(());
        }
        result => result,
    }
    .with_context(|| {
        format!(
            "failed to open parent directory for {}",
            child_path.display()
        )
    })?;
    #[cfg(test)]
    if FAIL_CREATION_PARENT_FLUSH.with(|path| path.borrow().as_deref() == Some(child_path)) {
        bail!(
            "injected parent directory flush failure for {}",
            child_path.display()
        );
    }
    #[cfg(all(test, target_os = "linux"))]
    if let Some(containing) = child_path.parent() {
        check_injected_directory_sync_failure(containing)?;
    }
    parent.sync_all().with_context(|| {
        format!(
            "failed to flush parent directory for {}",
            child_path.display()
        )
    })
}

#[cfg(all(test, unix))]
thread_local! {
    static FAIL_CREATION_PARENT_FLUSH: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    pub(crate) static TEST_UNOWNED_UNREADABLE_CREATION_PARENT: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(unix)]
fn secure_create_directory(
    path: &Path,
    policy: RootPolicy,
    strict_parent_flush: bool,
) -> Result<File> {
    let segments = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(segment) => Some(segment.to_os_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut current = open_filesystem_root()?;
    let mut walked = PathBuf::from(std::path::MAIN_SEPARATOR_STR);
    let mut final_created = false;
    for (index, segment) in segments.iter().enumerate() {
        walked.push(segment);
        let name = c_string(segment)?;
        let is_final = index + 1 == segments.len();
        let intent = directory_component_intent(is_final);
        match open_directory_component_at(&current, &name, intent) {
            Ok(opened) => {
                let parent = fstat(current.as_raw_fd())?;
                let parent_owned = parent.st_uid == unsafe { libc::geteuid() };
                if strict_parent_flush
                    || is_final
                    || (parent_owned && parent.st_mode & 0o300 == 0o300)
                {
                    flush_directory_creation_parent(
                        &current,
                        parent_owned,
                        &walked,
                        strict_parent_flush,
                    )?;
                }
                current = opened;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let result = unsafe { libc::mkdirat(current.as_raw_fd(), name.as_ptr(), 0o700) };
                let created = result == 0;
                if result != 0 {
                    let mkdir_error = std::io::Error::last_os_error();
                    if mkdir_error.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(mkdir_error).with_context(|| {
                            format!(
                                "failed to create safe directory component {}",
                                walked.display()
                            )
                        });
                    }
                }
                let parent_owned = fstat(current.as_raw_fd())?.st_uid == unsafe { libc::geteuid() };
                flush_directory_creation_parent(
                    &current,
                    parent_owned,
                    &walked,
                    strict_parent_flush,
                )?;
                current =
                    open_directory_component_at(&current, &name, intent).with_context(|| {
                        format!(
                            "failed to re-open safe directory component {}",
                            walked.display()
                        )
                    })?;
                if is_final {
                    final_created = created;
                }
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "failed to open safe directory component {}",
                        walked.display()
                    )
                });
            }
        }
    }
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(current.as_raw_fd(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to stat safe directory");
    }
    if stat.st_uid != unsafe { libc::geteuid() } {
        bail!(
            "safe state directory is not owned by the current user: {}",
            path.display()
        );
    }
    let observed_mode = unsigned_to_u32(stat.st_mode & 0o777);
    if final_created {
        if unsafe { libc::fchmod(current.as_raw_fd(), 0o700) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed to set private mode on {}", path.display()));
        }
    } else {
        ensure_unix_mode_policy(path, observed_mode, policy)?;
    }
    current
        .sync_all()
        .with_context(|| format!("failed to flush safe directory {}", path.display()))?;
    Ok(current)
}

#[cfg(all(test, unix))]
#[test]
fn secure_create_directory_retries_existing_parent_flush() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().canonicalize()?;
    for (component, leaf) in [("private", "private"), ("nested", "nested/private")] {
        let component = base.join(component);
        let path = base.join(leaf);
        FAIL_CREATION_PARENT_FLUSH.with(|slot| slot.replace(Some(component.clone())));
        let first = SafeRoot::open_or_create(&path);
        let exists_after_failure = component.is_dir();
        let retry = SafeRoot::open_or_create(&path);
        FAIL_CREATION_PARENT_FLUSH.with(|slot| slot.replace(None));

        assert!(exists_after_failure);
        for attempt in [first, retry] {
            assert!(attempt
                .unwrap_err()
                .to_string()
                .contains("injected parent directory flush failure"));
        }
        SafeRoot::open_or_create(&path)?.verify()?;
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn secure_create_directory_accepts_unowned_parent_without_read_access() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().canonicalize()?.join("private");
    // Inject the UID and denied read-open of an unowned searchable parent
    // so the test works with either ordinary or privileged credentials.
    TEST_UNOWNED_UNREADABLE_CREATION_PARENT.with(|slot| slot.replace(Some(path.clone())));
    let created = SafeRoot::open_or_create(&path);
    let retry = SafeRoot::open_or_create(&path);
    TEST_UNOWNED_UNREADABLE_CREATION_PARENT.with(|slot| slot.replace(None));

    let created = created?;
    let retry = retry?;
    assert_eq!(created.identity(), retry.identity());
    retry.verify()
}

#[cfg(windows)]
fn secure_create_directory(
    path: &Path,
    _policy: RootPolicy,
    _strict_parent_flush: bool,
) -> Result<File> {
    // std cannot establish or verify a private Windows ACL. Refuse rather
    // than claiming the Unix mode invariant on a platform where it is false.
    let _ = path;
    bail!("owner-private safe-state directories require a verified Windows ACL and are not yet supported")
}

#[cfg(not(any(unix, windows)))]
fn secure_create_directory(
    path: &Path,
    _policy: RootPolicy,
    _strict_parent_flush: bool,
) -> Result<File> {
    let _ = path;
    bail!("owner-private safe-state directories are unsupported on this platform")
}

#[cfg(unix)]
fn open_existing_directory(path: &Path) -> Result<File> {
    open_unix_directory(path)
}

#[cfg(not(unix))]
fn open_existing_directory(path: &Path) -> Result<File> {
    bail!(
        "verified no-follow safe-root handles are unsupported on this platform: {}",
        path.display()
    )
}

#[cfg(unix)]
fn open_unix_directory(path: &Path) -> Result<File> {
    open_unix_directory_with(path, DirectoryWalk::Plain)
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum DirectoryWalk {
    Plain,
    FlushParents,
    SafeAncestors,
}

#[cfg(unix)]
fn check_safe_ancestor(directory: &File, path: &Path) -> Result<()> {
    let ancestor = fstat(directory.as_raw_fd())
        .with_context(|| format!("failed to inspect directory ancestor {}", path.display()))?;
    if ancestor.st_uid != 0 && ancestor.st_uid != unsafe { libc::geteuid() } {
        bail!(
            "directory ancestor is not owned by root or the current user: {}",
            path.display()
        );
    }
    if ancestor.st_mode & 0o022 != 0 && ancestor.st_mode & 0o1000 == 0 {
        bail!(
            "directory ancestor is group/world-writable without the sticky bit: {}",
            path.display()
        );
    }
    Ok(())
}

/// Walks directory components without following links, with optional checks on their parents.
#[cfg(unix)]
fn open_unix_directory_with(path: &Path, walk: DirectoryWalk) -> Result<File> {
    let path = absolute_normalized(path)?;
    let mut current = open_filesystem_root()?;
    let mut walked = PathBuf::from(std::path::MAIN_SEPARATOR_STR);
    let segments = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(segment) => Some(segment),
            _ => None,
        })
        .collect::<Vec<_>>();
    for (index, segment) in segments.iter().enumerate() {
        if walk == DirectoryWalk::SafeAncestors {
            check_safe_ancestor(&current, &walked)?;
        }
        walked.push(segment);
        let name = c_string(segment)?;
        let intent = directory_component_intent(
            walk == DirectoryWalk::SafeAncestors || index + 1 == segments.len(),
        );
        let opened = open_directory_component_at(&current, &name, intent).with_context(|| {
            format!(
                "failed to open directory component without following links: {}",
                walked.display()
            )
        })?;
        if walk == DirectoryWalk::FlushParents {
            let parent = fstat(current.as_raw_fd())?;
            let parent_owned = parent.st_uid == unsafe { libc::geteuid() };
            flush_directory_creation_parent(&current, parent_owned, &walked, true)?;
        }
        current = opened;
    }
    Ok(current)
}

#[cfg(windows)]
fn open_windows_directory(path: &Path) -> Result<File> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let path = absolute_normalized(path)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let directory = options.open(&path).with_context(|| {
        format!(
            "failed to open directory without following reparse points: {}",
            path.display()
        )
    })?;
    let metadata = directory
        .metadata()
        .with_context(|| format!("failed to inspect directory {}", path.display()))?;
    if !metadata.file_type().is_dir() {
        bail!(
            "directory open target is not a directory: {}",
            path.display()
        );
    }
    ensure_not_link_or_reparse(&path, &metadata)?;
    Ok(directory)
}

#[cfg(unix)]
fn open_filesystem_root() -> Result<File> {
    let cpath = c"/";
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open filesystem root");
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn c_string(value: &OsStr) -> Result<std::ffi::CString> {
    std::ffi::CString::new(value.as_bytes()).context("filesystem path contains a NUL byte")
}

fn ensure_directory_metadata(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    ensure_not_link_or_reparse(path, metadata)?;
    if !metadata.file_type().is_dir() {
        bail!("safe root is not a directory: {}", path.display());
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_root_policy(path: &Path, metadata: &fs::Metadata, policy: RootPolicy) -> Result<()> {
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!(
            "safe state directory is not owned by the current user: {}",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o777;
    ensure_unix_mode_policy(path, mode, policy)
}

/// Read-only managed-directory policy check. Reuses the root policy that
/// `SafeRoot::open_existing` enforces, including the group/world-writable refusal.
#[cfg(unix)]
pub(crate) fn inspect_managed_directory_mode(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect managed directory {}", path.display()))?;
    ensure_directory_metadata(path, &metadata)?;
    ensure_root_policy(path, &metadata, RootPolicy::Managed)
}

#[cfg(unix)]
fn ensure_unix_mode_policy(path: &Path, mode: u32, policy: RootPolicy) -> Result<()> {
    match policy {
        RootPolicy::OwnerPrivate if mode != 0o700 => bail!(
            "safe state directory is not owner-private (expected 0700, observed {:04o}): {}",
            mode,
            path.display()
        ),
        RootPolicy::Managed if mode & 0o022 != 0 => bail!(
            "managed directory is group/world-writable (observed {:04o}): {}",
            mode,
            path.display()
        ),
        _ => Ok(()),
    }
}

#[cfg(not(unix))]
fn ensure_root_policy(path: &Path, _metadata: &fs::Metadata, _policy: RootPolicy) -> Result<()> {
    bail!(
        "safe-root ownership and ACL verification is unsupported on this platform: {}",
        path.display()
    )
}

fn ensure_not_link_or_reparse(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() {
        bail!("refusing symbolic link: {}", path.display());
    }
    #[cfg(windows)]
    if metadata.file_attributes()
        & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        != 0
    {
        bail!("refusing Windows reparse point: {}", path.display());
    }
    Ok(())
}

fn ensure_regular_single_link_metadata(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    ensure_not_link_or_reparse(path, metadata)?;
    if !metadata.file_type().is_file() {
        bail!(StateContentViolation(format!(
            "state input is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    if metadata.nlink() != 1 {
        bail!(StateContentViolation(format!(
            "state input must have exactly one hard link (observed {}): {}",
            metadata.nlink(),
            path.display()
        )));
    }
    Ok(())
}

fn ensure_regular_single_link_open_file(
    path: &Path,
    file: &File,
    metadata: &fs::Metadata,
) -> Result<()> {
    ensure_regular_single_link_metadata(path, metadata)?;
    #[cfg(windows)]
    {
        let link_count =
            crate::file_identity::windows_file_link_count(file).with_context(|| {
                format!(
                    "failed to inspect open Windows hard-link count for {}",
                    path.display()
                )
            })?;
        if link_count != 1 {
            bail!(
                "state input must have exactly one hard link (observed {}): {}",
                link_count,
                path.display()
            );
        }
    }
    #[cfg(not(windows))]
    let _ = file;
    Ok(())
}

#[cfg(unix)]
fn identity_from_metadata(metadata: &fs::Metadata) -> FileIdentity {
    FileIdentity {
        device: metadata.dev(),
        file: metadata.ino(),
    }
}

#[cfg(not(any(unix, windows)))]
fn identity_from_metadata(_metadata: &fs::Metadata) -> FileIdentity {
    FileIdentity { device: 0, file: 0 }
}

#[cfg(windows)]
fn identity_from_open_handle(file: &File, path: &Path) -> Result<FileIdentity> {
    let identity = crate::file_identity::windows_file_identity(file)
        .with_context(|| format!("failed to inspect file identity for {}", path.display()))?;
    Ok(FileIdentity {
        device: identity.device,
        file: identity.file,
    })
}

fn identity_from_file(file: &File, path: &Path) -> Result<FileIdentity> {
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect opened file {}", path.display()))?;
    ensure_regular_single_link_open_file(path, file, &metadata)?;
    #[cfg(windows)]
    {
        identity_from_open_handle(file, path)
    }
    #[cfg(not(windows))]
    {
        Ok(identity_from_metadata(&metadata))
    }
}

fn open_regular_no_follow(path: &Path, writable: bool) -> Result<File> {
    let file = open_without_following(path, writable)?;
    identity_from_file(&file, path)?;
    Ok(file)
}

#[cfg(unix)]
fn open_without_following(path: &Path, writable: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(writable)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    options.open(path).with_context(|| {
        format!(
            "failed to open regular file without following links: {}",
            path.display()
        )
    })
}

#[cfg(unix)]
fn open_regular_file_at(root: &SafeRoot, file_name: &OsStr, writable: bool) -> Result<File> {
    let name = c_string(file_name)?;
    let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if writable {
        flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    }
    let fd = unsafe { libc::openat(root.directory.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to open direct regular file without following links: {}",
                root.path().join(file_name).display()
            )
        });
    }
    let file = unsafe { File::from_raw_fd(fd) };
    identity_from_file(&file, &root.path().join(file_name))?;
    #[cfg(target_os = "linux")]
    {
        // Fence the descriptor before reads, permission changes or sync, including
        // the rebound descriptor used to verify the generation after a read.
        let root_mount = linux_mount_identity_for_fd(root.directory.as_raw_fd())?.mount_id;
        verify_linux_mount_for_fd(file.as_raw_fd(), root_mount, "pinned regular file")?;
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_regular_file_at(root: &SafeRoot, file_name: &OsStr, _writable: bool) -> Result<File> {
    bail!(
        "handle-relative regular file opens are unsupported on this platform: {}",
        root.path().join(file_name).display()
    )
}

#[cfg(windows)]
fn open_without_following(path: &Path, writable: bool) -> Result<File> {
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(writable)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    options.open(path).with_context(|| {
        format!(
            "failed to open regular file without following links: {}",
            path.display()
        )
    })
}

#[cfg(not(any(unix, windows)))]
fn open_without_following(path: &Path, _writable: bool) -> Result<File> {
    bail!(
        "no-follow regular file opens are unsupported: {}",
        path.display()
    )
}

fn read_bounded_file(file: &mut File, path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    read_bounded_file_with_reopen(file, path, max_bytes, || {
        open_regular_no_follow(path, false)
    })
}

fn read_bounded_file_with_reopen(
    file: &mut File,
    path: &Path,
    max_bytes: u64,
    reopen: impl FnOnce() -> Result<File>,
) -> Result<Vec<u8>> {
    let mut validate = |_: &fs::Metadata| Ok(());
    read_bounded_file_with_validator_and_hook(file, path, max_bytes, &mut validate, || {}, reopen)
}

#[cfg(all(test, unix))]
fn read_bounded_file_with_hook(
    file: &mut File,
    path: &Path,
    max_bytes: u64,
    after_initial_metadata: impl FnOnce(),
) -> Result<Vec<u8>> {
    let mut validate = |_: &fs::Metadata| Ok(());
    read_bounded_file_with_validator_and_hook(
        file,
        path,
        max_bytes,
        &mut validate,
        after_initial_metadata,
        || open_regular_no_follow(path, false),
    )
}

fn read_bounded_file_with_validator_and_hook(
    file: &mut File,
    path: &Path,
    max_bytes: u64,
    validate: &mut impl FnMut(&fs::Metadata) -> Result<()>,
    after_initial_metadata: impl FnOnce(),
    reopen: impl FnOnce() -> Result<File>,
) -> Result<Vec<u8>> {
    let before = file
        .metadata()
        .with_context(|| format!("failed to inspect opened file {}", path.display()))?;
    ensure_regular_single_link_open_file(path, file, &before)?;
    validate(&before)
        .with_context(|| format!("opened file metadata policy rejected {}", path.display()))?;
    if before.len() > max_bytes {
        bail!(StateContentViolation(format!(
            "file exceeds bounded read limit of {} bytes (observed {}): {}",
            max_bytes,
            before.len(),
            path.display()
        )));
    }
    let capacity = usize::try_from(before.len().min(max_bytes))
        .context("bounded read size does not fit in memory address space")?;
    #[cfg(windows)]
    let before_identity = crate::file_identity::windows_file_identity(file)
        .with_context(|| format!("failed to inspect opened file identity {}", path.display()))?;
    after_initial_metadata();
    let mut contents = Vec::with_capacity(capacity);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut contents)
        .with_context(|| format!("failed to read bounded file {}", path.display()))?;
    if u64::try_from(contents.len()).unwrap_or(u64::MAX) > max_bytes {
        bail!(
            "file changed while reading and exceeded the {} byte limit: {}",
            max_bytes,
            path.display()
        );
    }
    if u64::try_from(contents.len()).unwrap_or(u64::MAX) != before.len() {
        bail!(
            "file changed or was truncated during bounded read: {}",
            path.display()
        );
    }
    let after = file
        .metadata()
        .with_context(|| format!("failed to revalidate opened file {}", path.display()))?;
    ensure_regular_single_link_open_file(path, file, &after)?;
    validate(&after)
        .with_context(|| format!("opened file metadata policy changed for {}", path.display()))?;
    #[cfg(windows)]
    let same_generation = before_identity
        == crate::file_identity::windows_file_identity(file).with_context(|| {
            format!(
                "failed to revalidate opened file identity {}",
                path.display()
            )
        })?
        && same_file_generation(&before, &after);
    #[cfg(not(windows))]
    let same_generation = same_file_generation(&before, &after);
    if !same_generation {
        bail!(
            "file identity changed during bounded read: {}",
            path.display()
        );
    }
    // Reopen through the caller's original authority: a diagnostic pathname is
    // not necessarily the path of a retained directory handle after a rename.
    let rebound = reopen().with_context(|| {
        format!(
            "file identity changed during bounded read: {}",
            path.display()
        )
    })?;
    if identity_from_file(&rebound, path)? != identity_from_file(file, path)?
        || !same_file_generation(&after, &rebound.metadata()?)
    {
        bail!(
            "file identity changed during bounded read: {}",
            path.display()
        );
    }
    Ok(contents)
}

#[cfg(unix)]
fn same_file_generation(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.mode() == after.mode()
        && before.nlink() == after.nlink()
        && before.uid() == after.uid()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

#[cfg(windows)]
fn same_file_generation(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    before.file_attributes() == after.file_attributes()
        && before.file_size() == after.file_size()
        && before.creation_time() == after.creation_time()
        && before.last_write_time() == after.last_write_time()
}

#[cfg(not(any(unix, windows)))]
fn same_file_generation(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    identity_from_metadata(before) == identity_from_metadata(after) && before.len() == after.len()
}

#[cfg(unix)]
fn open_relative_regular_unix_allow_mounts(root: &Path, relative: &Path) -> Result<File> {
    let directory = open_unix_directory(root)?;
    open_relative_regular_no_follow_allow_mounts(&directory, relative, false)
}

/// Walk from a held directory without following any path component. Mounts are
/// allowed; callers must separately verify the expected file identity and policy.
#[cfg(unix)]
pub(crate) fn open_relative_regular_no_follow_allow_mounts(
    root: &File,
    relative: &Path,
    append: bool,
) -> Result<File> {
    let flags = if append {
        libc::O_WRONLY | libc::O_APPEND
    } else {
        libc::O_RDONLY
    };
    let opened = open_relative_no_follow_components(root.as_raw_fd(), relative, flags, false)?;
    identity_from_file(&opened, relative)?;
    Ok(opened)
}

/// The ENOSYS fallback shares this walker with journal opens. Every lookup is
/// one normal component relative to a held directory, never a following open.
#[cfg(unix)]
fn open_relative_no_follow_components(
    root_fd: RawFd,
    relative: &Path,
    flags: libc::c_int,
    same_mount: bool,
) -> Result<File> {
    open_relative_no_follow_components_impl(root_fd, relative, flags, same_mount, false)?
        .context("required repository-relative lookup returned no file")
}

#[cfg(unix)]
fn open_relative_no_follow_components_impl(
    root_fd: RawFd,
    relative: &Path,
    flags: libc::c_int,
    same_mount: bool,
    allow_missing: bool,
) -> Result<Option<File>> {
    let components = relative.components().collect::<Vec<_>>();
    if components.is_empty()
        || !components
            .iter()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        bail!("expected a nonempty relative path without traversal");
    }
    let root_device = fstat(root_fd)?.st_dev;
    #[cfg(target_os = "linux")]
    let root_mount = same_mount
        .then(|| linux_mount_identity_for_fd(root_fd))
        .transpose()?;
    let mut directory = None::<File>;
    let mut walked = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(segment) = component else {
            bail!("invalid relative component in {}", relative.display());
        };
        walked.push(segment);
        let name = c_string(segment)?;
        let is_final = index + 1 == components.len();
        let parent_fd = directory.as_ref().map_or(root_fd, AsRawFd::as_raw_fd);
        // SAFETY: parent_fd is held; name is one NUL-terminated normal component.
        // Neither the leaf nor any ancestor can follow a symlink.
        let fd = unsafe {
            libc::openat(
                parent_fd,
                name.as_ptr(),
                if is_final {
                    flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
                } else {
                    directory_component_open_flags(DirectoryOpenIntent::Traverse)
                },
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if allow_missing && error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error).with_context(|| {
                format!(
                    "failed to open repository-relative component {} without following links",
                    walked.display()
                )
            });
        }
        // SAFETY: successful openat returned a new descriptor owned here.
        let opened = unsafe { File::from_raw_fd(fd) };
        if same_mount && fstat(opened.as_raw_fd())?.st_dev != root_device {
            return Err(std::io::Error::from_raw_os_error(libc::EXDEV))
                .context("refusing filesystem device crossing in component walk");
        }
        #[cfg(target_os = "linux")]
        if let Some(root_mount) = root_mount {
            // st_dev also checked above. Mount IDs additionally refuse bind
            // mounts of the same filesystem, as RESOLVE_NO_XDEV requires.
            let observed = linux_mount_identity_for_fd(opened.as_raw_fd())?;
            let observed = apply_linux_mount_test_observation("component walk", observed.mount_id);
            if observed != root_mount.mount_id {
                return Err(std::io::Error::from_raw_os_error(libc::EXDEV))
                    .context("refusing filesystem mount crossing in component walk");
            }
        }
        if is_final {
            return Ok(Some(opened));
        }
        directory = Some(opened);
    }
    bail!(
        "relative path has no final component: {}",
        relative.display()
    )
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxOpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_XDEV: u64 = 0x01;
#[cfg(target_os = "linux")]
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LinuxMountIdentity {
    mount_id: u64,
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static TEST_DIRECTORY_MOUNT_ID: std::cell::RefCell<Option<(FileIdentity, u64)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn with_test_directory_mount_id(
    directory: &SafeRoot,
    mount_id: u64,
    test: impl FnOnce(),
) {
    struct Restore(Option<(FileIdentity, u64)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_DIRECTORY_MOUNT_ID.with(|slot| slot.replace(self.0.take()));
        }
    }
    let _restore = Restore(
        TEST_DIRECTORY_MOUNT_ID
            .with(|slot| slot.replace(Some((directory.identity().clone(), mount_id)))),
    );
    test();
}

#[cfg(target_os = "linux")]
fn linux_mount_identity_for_fd(fd: RawFd) -> Result<LinuxMountIdentity> {
    let expected = fstat(fd)?;
    #[cfg(test)]
    if let Some(mount_id) = TEST_DIRECTORY_MOUNT_ID.with(|slot| {
        slot.borrow().as_ref().and_then(|(identity, mount_id)| {
            (*identity == identity_from_stat(&expected)).then_some(*mount_id)
        })
    }) {
        return Ok(LinuxMountIdentity { mount_id });
    }
    match linux_mount_identity(
        fd,
        c"",
        libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        &expected,
    ) {
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.raw_os_error() == Some(libc::ENOSYS)) =>
        {
            linux_mount_identity_from_fdinfo(fd)
        }
        result => result,
    }
}

/// Older kernels/seccomp may also deny statx. The kernel's fdinfo exposes the
/// same mount ID without traversing the target FD's procfs magic link.
#[cfg(target_os = "linux")]
fn linux_mount_identity_from_fdinfo(fd: RawFd) -> Result<LinuxMountIdentity> {
    let proc_root = open_unix_directory(Path::new("/proc"))?;
    // SAFETY: proc_root is live and filesystem is writable C-layout storage.
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(proc_root.as_raw_fd(), &mut filesystem) } != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to inspect procfs");
    }
    if filesystem.f_type != libc::PROC_SUPER_MAGIC {
        bail!("mount identity fallback requires kernel procfs");
    }
    let relative = PathBuf::from(format!("{}/fdinfo/{fd}", std::process::id()));
    let file = open_relative_regular_no_follow_allow_mounts(&proc_root, &relative, false)?;
    if file.metadata()?.dev() != proc_root.metadata()?.dev() {
        bail!("mount identity fdinfo left its kernel procfs");
    }
    let mut contents = String::new();
    file.take(4097).read_to_string(&mut contents)?;
    if contents.len() > 4096 {
        bail!("mount identity fdinfo exceeded its byte limit");
    }
    let mut ids = contents
        .lines()
        .filter_map(|line| line.strip_prefix("mnt_id:"));
    let mount_id = ids
        .next()
        .context("fdinfo omitted its mount identity")?
        .trim()
        .parse::<u64>()
        .context("fdinfo mount identity was invalid")?;
    if mount_id == 0 || ids.next().is_some() {
        bail!("fdinfo mount identity was zero or duplicated");
    }
    Ok(LinuxMountIdentity { mount_id })
}

#[cfg(target_os = "linux")]
fn linux_mount_identity_at(
    directory_fd: RawFd,
    name: &std::ffi::CStr,
    expected: &libc::stat,
) -> Result<LinuxMountIdentity> {
    linux_mount_identity(
        directory_fd,
        name,
        libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
        expected,
    )
}

#[cfg(target_os = "linux")]
fn linux_mount_identity(
    directory_fd: RawFd,
    name: &std::ffi::CStr,
    flags: libc::c_int,
    expected: &libc::stat,
) -> Result<LinuxMountIdentity> {
    #[cfg(test)]
    if let Some(errno) = LINUX_STATX_ERROR.with(|slot| slot.get()) {
        return Err(std::io::Error::from_raw_os_error(errno)).context("injected statx error");
    }
    let mut observed = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // Use the syscall directly: a libc emulation can hide ENOSYS while omitting
    // STATX_MNT_ID, preventing the descriptor-based compatibility path.
    let result = unsafe {
        libc::syscall(
            libc::SYS_statx,
            directory_fd,
            name.as_ptr(),
            flags,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            observed.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to inspect filesystem mount identity with statx");
    }
    let observed = unsafe { observed.assume_init() };
    if observed.stx_mask & libc::STATX_MNT_ID == 0 {
        bail!("statx did not report a filesystem mount identity");
    }
    if observed.stx_mnt_id == 0 {
        bail!("statx reported an invalid zero filesystem mount identity");
    }
    if observed.stx_ino != unsigned_to_u64(expected.st_ino)
        || observed.stx_dev_major != libc::major(expected.st_dev)
        || observed.stx_dev_minor != libc::minor(expected.st_dev)
    {
        bail!("filesystem entry changed while its mount identity was inspected");
    }
    Ok(LinuxMountIdentity {
        mount_id: observed.stx_mnt_id,
    })
}

#[cfg(target_os = "linux")]
fn require_linux_mount_id(expected: u64, observed: u64, subject: &str) -> Result<()> {
    if observed != expected {
        bail!(
            "refusing filesystem mount crossing for {subject}: expected mount {expected}, observed {observed}"
        );
    }
    Ok(())
}

#[cfg(all(target_os = "linux", test))]
thread_local! {
    static NEXT_LINUX_MOUNT_MISMATCH_SUBJECT: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(all(target_os = "linux", test))]
fn inject_next_linux_mount_mismatch(subject: &'static str) {
    NEXT_LINUX_MOUNT_MISMATCH_SUBJECT.with(|slot| slot.set(Some(subject)));
}

#[cfg(all(target_os = "linux", test))]
fn apply_linux_mount_test_observation(subject: &str, observed: u64) -> u64 {
    NEXT_LINUX_MOUNT_MISMATCH_SUBJECT.with(|slot| {
        if slot.get().is_some_and(|requested| requested == subject) {
            slot.set(None);
            observed
                .checked_add(1)
                .unwrap_or(observed.saturating_sub(1))
        } else {
            observed
        }
    })
}

#[cfg(all(target_os = "linux", not(test)))]
fn apply_linux_mount_test_observation(_subject: &str, observed: u64) -> u64 {
    observed
}

#[cfg(target_os = "linux")]
fn verify_linux_mount_at(
    directory_fd: RawFd,
    name: &std::ffi::CStr,
    stat: &libc::stat,
    expected_mount_id: u64,
    subject: &str,
) -> Result<()> {
    let observed = linux_mount_identity_at(directory_fd, name, stat)?.mount_id;
    let observed = apply_linux_mount_test_observation(subject, observed);
    require_linux_mount_id(expected_mount_id, observed, subject)
}

#[cfg(target_os = "linux")]
fn verify_linux_mount_for_fd(fd: RawFd, expected_mount_id: u64, subject: &str) -> Result<()> {
    let observed = linux_mount_identity_for_fd(fd)?.mount_id;
    let observed = apply_linux_mount_test_observation(subject, observed);
    require_linux_mount_id(expected_mount_id, observed, subject)
}

#[cfg(target_os = "linux")]
fn open_repository_relative_linux(root: &Path, relative: &Path) -> Result<File> {
    let root = open_unix_directory(root)?;
    open_repository_relative_linux_fd(root.as_raw_fd(), relative)
}

#[cfg(target_os = "linux")]
fn open_repository_relative_linux_fd(root_fd: RawFd, relative: &Path) -> Result<File> {
    open_relative_no_follow_linux(root_fd, relative, libc::O_RDONLY, true).with_context(|| {
        format!(
            "failed to open mount-confined repository-relative path {}",
            relative.display()
        )
    })
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static LINUX_OPENAT2_ERROR: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    static LINUX_STATX_ERROR: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

/// Scoped across every openat2 reached by journal execute/observe, including
/// append/reopen and snapshot/reopen. Thread-local so parallel tests are isolated.
#[cfg(all(test, target_os = "linux"))]
pub(crate) struct LinuxOpenat2Error {
    previous: Option<i32>,
    previous_statx: Option<i32>,
}

#[cfg(all(test, target_os = "linux"))]
impl LinuxOpenat2Error {
    pub(crate) fn force(errno: i32) -> Self {
        Self {
            previous: LINUX_OPENAT2_ERROR.with(|slot| slot.replace(Some(errno))),
            previous_statx: LINUX_STATX_ERROR.with(|slot| slot.get()),
        }
    }

    pub(crate) fn with_statx_enosys(self) -> Self {
        LINUX_STATX_ERROR.with(|slot| slot.set(Some(libc::ENOSYS)));
        self
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for LinuxOpenat2Error {
    fn drop(&mut self) {
        LINUX_OPENAT2_ERROR.with(|slot| slot.set(self.previous));
        LINUX_STATX_ERROR.with(|slot| slot.set(self.previous_statx));
    }
}

/// Existing-object lookup only. ENOSYS is the sole reason to use the walker;
/// denied, invalid, raced, or crossing lookups must retain their original error.
#[cfg(target_os = "linux")]
pub(crate) fn open_relative_no_follow_linux(
    root_fd: RawFd,
    relative: &Path,
    flags: libc::c_int,
    same_mount: bool,
) -> Result<File> {
    let relative = validated_relative_path(relative)?;
    if flags & (libc::O_CREAT | libc::O_TRUNC) != 0 || flags & libc::O_TMPFILE == libc::O_TMPFILE {
        bail!("no-follow lookup refuses creation or truncation flags");
    }
    let result = open_relative_openat2(root_fd, &relative, flags, same_mount);
    match result {
        Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => {
            open_relative_no_follow_components(root_fd, &relative, flags, same_mount)
        }
        result => result.map_err(Into::into),
    }
}

#[cfg(target_os = "linux")]
fn open_relative_openat2(
    root_fd: RawFd,
    relative: &Path,
    flags: libc::c_int,
    same_mount: bool,
) -> std::io::Result<File> {
    #[cfg(test)]
    if let Some(errno) = LINUX_OPENAT2_ERROR.with(|slot| slot.get()) {
        return Err(std::io::Error::from_raw_os_error(errno));
    }
    let relative = std::ffi::CString::new(relative.as_os_str().as_bytes())?;
    let how = LinuxOpenHow {
        flags: (flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH
            | RESOLVE_NO_MAGICLINKS
            | RESOLVE_NO_SYMLINKS
            | if same_mount { RESOLVE_NO_XDEV } else { 0 },
    };
    // SAFETY: root_fd is held by the caller; relative and how remain live with
    // the kernel ABI layout throughout this synchronous call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd,
            relative.as_ptr(),
            &how as *const LinuxOpenHow,
            std::mem::size_of::<LinuxOpenHow>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: successful openat2 returned one new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd as RawFd) })
}

#[cfg(target_os = "linux")]
fn open_repository_relative_regular_linux(root: &Path, relative: &Path) -> Result<File> {
    let file = open_repository_relative_linux(root, relative)?;
    identity_from_file(&file, &root.join(relative))?;
    Ok(file)
}

#[cfg(target_os = "linux")]
fn open_repository_relative_optional_regular_linux(
    root: &Path,
    relative: &Path,
) -> Result<Option<File>> {
    let file = match open_repository_relative_linux(root, relative) {
        Ok(file) => file,
        Err(error)
            if error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata().with_context(|| {
        format!(
            "failed to inspect mount-confined repository-relative path {}",
            relative.display()
        )
    })?;
    if metadata.file_type().is_dir() {
        return Ok(None);
    }
    ensure_regular_single_link_metadata(&root.join(relative), &metadata)?;
    Ok(Some(file))
}

fn random_temp_name(file_name: &OsStr) -> OsString {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let mut first = RandomState::new().build_hasher();
    file_name.hash(&mut first);
    counter.hash(&mut first);
    now.hash(&mut first);
    std::process::id().hash(&mut first);
    let mut second = RandomState::new().build_hasher();
    first.finish().hash(&mut second);
    now.rotate_left(17).hash(&mut second);
    OsString::from(format!(
        ".{}.{}-{}.tmp",
        file_name.to_string_lossy(),
        first.finish(),
        second.finish()
    ))
}

#[cfg(unix)]
fn validate_direct_state_target(root: &SafeRoot, file_name: &OsStr) -> Result<()> {
    let name = c_string(file_name)?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            root.directory.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(error).with_context(|| {
            format!(
                "failed to inspect direct state target {}",
                root.path().join(file_name).display()
            )
        });
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG || stat.st_nlink != 1 {
        bail!(
            "state target is not a single-link regular file: {}",
            root.path().join(file_name).display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_direct_state_target(root: &SafeRoot, file_name: &OsStr) -> Result<()> {
    bail!(
        "handle-relative state target validation is unsupported on this platform: {}",
        root.path().join(file_name).display()
    )
}

#[cfg(unix)]
fn open_new_private_file_at(root: &SafeRoot, file_name: &OsStr) -> Result<File> {
    let name = c_string(file_name)?;
    let fd = unsafe {
        libc::openat(
            root.directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to create private temporary file {}",
                root.path().join(file_name).display()
            )
        });
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(not(unix))]
fn open_new_private_file_at(root: &SafeRoot, file_name: &OsStr) -> Result<File> {
    bail!(
        "handle-relative private file creation is unsupported on this platform: {}",
        root.path().join(file_name).display()
    )
}

#[cfg(unix)]
fn open_stable_private_file_at(
    root: &SafeRoot,
    file_name: &OsStr,
    policy: LockFilePolicy,
) -> Result<File> {
    let name = c_string(file_name)?;
    let exclusive_fd = unsafe {
        libc::openat(
            root.directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    let (fd, created) = if exclusive_fd >= 0 {
        (exclusive_fd, true)
    } else {
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error).with_context(|| {
                format!(
                    "failed to create stable lock file {}",
                    root.path().join(file_name).display()
                )
            });
        }
        let existing_fd = unsafe {
            libc::openat(
                root.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        (existing_fd, false)
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed to open stable lock file {}",
                root.path().join(file_name).display()
            )
        });
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let path = root.path().join(file_name);
    let metadata = file.metadata()?;
    ensure_regular_single_link_metadata(&path, &metadata)?;
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!(
            "stable lock file is not owned by the current user: {}",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o777;
    // O_CREAT publishes the empty coordination inode with mode 0600 (or a
    // stricter umask). A second opener can lock and snapshot it immediately;
    // post-publication fchmod would change ctime during that bounded read.
    if created && policy != LockFilePolicy::EmptyCoordination {
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            let chmod_error = std::io::Error::last_os_error();
            return Err(chmod_error)
                .with_context(|| format!("failed to set private lock mode on {}", path.display()));
        }
    } else if policy == LockFilePolicy::OwnerPrivate && mode != 0o600 {
        bail!(
            "existing stable lock file has unsafe mode {:04o}; refusing to change it: {}",
            mode,
            path.display()
        );
    }
    if policy == LockFilePolicy::EmptyCoordination {
        validate_empty_coordination_lock_metadata(&path, &file.metadata()?)?;
    }
    Ok(file)
}

#[cfg(unix)]
fn validate_empty_coordination_lock_metadata(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    ensure_regular_single_link_metadata(path, metadata)?;
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!(
            "empty coordination lock is not owned by the current user: {}",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 || mode & 0o6000 != 0 {
        bail!(
            "empty coordination lock has group/world write or special bits {:04o}: {}",
            mode,
            path.display()
        );
    }
    if metadata.len() != 0 {
        bail!(
            "empty coordination lock must remain empty: {}",
            path.display()
        );
    }
    Ok(())
}

include!("safe_state/part2.rs");
#[cfg(target_os = "linux")]
include!("safe_state/quarantine.rs");

#[cfg(test)]
mod tests;

#[cfg(all(test, unix))]
#[test]
fn owner_private_open_checks_every_ancestor() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let base = temp.path().canonicalize()?;
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700))?;
    let ancestor = base.join("ancestor");
    let parent = ancestor.join("parent");
    let target = parent.join("target");
    fs::create_dir_all(&target)?;
    for path in [&ancestor, &parent, &target] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }

    for mode in [0o700, 0o1777] {
        fs::set_permissions(&ancestor, fs::Permissions::from_mode(mode))?;
        let root = SafeRoot::open_existing_owner_private_with_safe_ancestors(&target)?;
        assert_eq!(root.path(), target.as_path());
        assert!(matches!(root.policy, RootPolicy::OwnerPrivate));
    }

    fs::set_permissions(&target, fs::Permissions::from_mode(0o755))?;
    SafeRoot::open_existing_owner_private_with_safe_ancestors(&target)
        .expect_err("the target must be owner-private");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;

    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o775))?;
    let error = SafeRoot::open_existing_owner_private_with_safe_ancestors(&target)
        .expect_err("a writable non-sticky ancestor must be rejected");
    assert!(error.to_string().contains("group/world-writable"));
    fs::set_permissions(&ancestor, fs::Permissions::from_mode(0o700))?;

    let link = base.join("ancestor-link");
    symlink(&ancestor, &link)?;
    let linked_target = link.join("parent/target");
    let error = SafeRoot::open_existing_owner_private_with_safe_ancestors(linked_target)
        .expect_err("a symlink ancestor must be rejected");
    assert!(error.to_string().contains("without following links"));
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn parentless_safe_root_verify_rejects_rebound_mount_mismatch() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(temp.path().canonicalize()?.join("root"))?;
    assert!(root.parent.is_none());

    inject_next_linux_mount_mismatch("safe root path");
    let error = root
        .verify()
        .expect_err("pathname mount differs from held fd");
    assert!(error
        .to_string()
        .contains("mount crossing for safe root path:"));
    root.verify()
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn pinned_staging_cleanup_retries_after_post_rename_sync_failure() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(temp.path().canonicalize()?.join("root"))?;
    let reserved = root.reserve_direct_child_directory("staging")?;
    fs::write(reserved.path().join("payload"), b"staged")?;
    let quarantine = root.path().join(deletion_quarantine_name(
        &reserved.name,
        reserved.identity(),
    ));

    fail_next_directory_sync(root.path());
    let staging = reserved.path().to_path_buf();
    BEFORE_FAILED_RENAME_ROLLBACK.with(|slot| {
        slot.replace(Some(Box::new(move || {
            fs::write(staging, b"block the no-replace rollback").expect("rollback blocker");
        })));
    });
    let failed = root.remove_reserved_direct_child_tree_pinned(&reserved, MAX_TREE_DEPTH);
    BEFORE_FAILED_RENAME_ROLLBACK.with(|slot| slot.replace(None));
    assert!(failed
        .expect_err("post-rename parent sync must fail")
        .to_string()
        .contains("injected directory sync failure"));
    assert_eq!(fs::read_to_string(quarantine.join("payload"))?, "staged");
    fs::remove_file(reserved.path())?;

    // A replacement at the derived name cannot satisfy the reservation proof.
    let saved = root.path().join("saved");
    fs::rename(&quarantine, &saved)?;
    fs::create_dir(&quarantine)?;
    fs::set_permissions(&quarantine, fs::Permissions::from_mode(0o700))?;
    fs::write(quarantine.join("payload"), b"foreign")?;
    root.remove_reserved_direct_child_tree_pinned(&reserved, MAX_TREE_DEPTH)
        .expect_err("substitute quarantine must be preserved");
    assert_eq!(fs::read_to_string(quarantine.join("payload"))?, "foreign");
    fs::rename(&quarantine, root.path().join("foreign"))?;
    fs::rename(&saved, &quarantine)?;

    fail_next_directory_sync(root.path());
    let retry_error = root
        .remove_reserved_direct_child_tree_pinned(&reserved, MAX_TREE_DEPTH)
        .expect_err("retry must sync the parent before removing the quarantine");
    assert!(retry_error
        .to_string()
        .contains("injected directory sync failure"));
    assert_eq!(fs::read_to_string(quarantine.join("payload"))?, "staged");
    assert!(!reserved.path().try_exists()?);

    root.remove_reserved_direct_child_tree_pinned(&reserved, MAX_TREE_DEPTH)?;
    assert!(!quarantine.try_exists()?);
    assert!(!reserved.path().try_exists()?);
    assert_eq!(
        fs::read_to_string(root.path().join("foreign/payload"))?,
        "foreign"
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn pinned_child_creation_rejects_symlinks() -> Result<()> {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(temp.path().canonicalize()?.join("root"))?;
    let outside = temp.path().join("outside");
    fs::create_dir(&outside)?;
    let outside_file = outside.join("payload");
    fs::write(&outside_file, b"unchanged")?;
    symlink(&outside, root.path().join("directory-link"))?;
    symlink(&outside_file, root.path().join("file-link"))?;

    for name in ["directory-link", "file-link"] {
        root.create_direct_child_directory_pinned(name)
            .expect_err("directory creation must refuse an existing symlink");
        root.create_private_direct_child_file_pinned(name, b"payload")
            .expect_err("file creation must refuse an existing symlink");
        assert!(fs::symlink_metadata(root.path().join(name))?
            .file_type()
            .is_symlink());
    }
    assert_eq!(fs::read(outside_file)?, b"unchanged");
    assert_eq!(fs::read_dir(outside)?.count(), 1);
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn pinned_child_creation_rejects_substituted_parent() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(temp.path().canonicalize()?.join("root"))?;
    let parent = root.create_direct_child_directory_pinned("parent")?;
    let displaced = root.path().join("displaced");
    fs::rename(parent.path(), &displaced)?;
    let replacement = root.create_direct_child_directory_pinned("parent")?;

    parent
        .create_direct_child_directory_pinned("directory")
        .expect_err("directory creation must refuse a substituted parent binding");
    parent
        .create_private_direct_child_file_pinned("file", b"payload")
        .expect_err("file creation must refuse a substituted parent binding");
    assert_eq!(fs::read_dir(displaced)?.count(), 0);
    assert_eq!(fs::read_dir(replacement.path())?.count(), 0);
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn pinned_child_creation_uses_private_descriptors_and_checks_mount() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(temp.path().canonicalize()?.join("root"))?;
    let directory = root.create_direct_child_directory_pinned("directory")?;
    assert_eq!(directory.directory.metadata()?.mode() & 0o777, 0o700);
    directory.create_private_direct_child_file_pinned("payload", b"descriptor payload")?;
    assert_eq!(
        fs::metadata(directory.path().join("payload"))?.mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read(directory.path().join("payload"))?,
        b"descriptor payload"
    );

    inject_next_linux_mount_mismatch("created private file");
    let error = directory
        .create_private_direct_child_file_pinned("mount-mismatch", b"payload")
        .expect_err("file descriptor must stay on the pinned parent's mount");
    assert!(error
        .to_string()
        .contains("mount crossing for created private file:"));
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn pinned_rename_rollback_preserves_substituted_target() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = SafeRoot::open_or_create(temp.path().canonicalize()?.join("root"))?
        .require_owner_private()?;
    let child = root.create_direct_child_directory_pinned("source")?;
    child.create_private_direct_child_file_pinned("payload", b"original")?;
    let target = root.path().join("target");
    let saved = root.path().join("saved");
    let hook_target = target.clone();
    let hook_saved = saved.clone();
    BEFORE_FAILED_RENAME_ROLLBACK.with(|slot| {
        slot.replace(Some(Box::new(move || {
            fs::rename(&hook_target, &hook_saved).expect("preserve original target");
            fs::create_dir(&hook_target).expect("replace target");
            fs::set_permissions(&hook_target, fs::Permissions::from_mode(0o700))
                .expect("private replacement");
            fs::write(hook_target.join("payload"), b"replacement").expect("replacement payload");
        })));
    });
    fail_next_directory_sync(root.path());
    let result = root.rename_direct_child_directory_noreplace(&child, "source", "target");
    BEFORE_FAILED_RENAME_ROLLBACK.with(|slot| slot.replace(None));
    assert!(result
        .expect_err("return the original sync failure")
        .to_string()
        .contains("injected directory sync failure"));
    assert!(!root.path().join("source").try_exists()?);
    assert_eq!(fs::read(target.join("payload"))?, b"replacement");
    assert_eq!(fs::read(saved.join("payload"))?, b"original");
    assert_eq!(
        identity_from_metadata(&fs::metadata(saved)?),
        *child.identity()
    );
    Ok(())
}
