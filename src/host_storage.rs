//! Bounded, read-only storage observations. No readiness probes or state stores are created.

// Linux collectors are exercised through portable fixtures on other targets.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use crate::doctor::{check, Check, Status};
use serde::Serialize;
use std::{
    fs,
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

const BUDGET_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const MAX_READ: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 6;
pub(crate) const STORAGE_IDS: [&str; 10] = [
    "wsl_environment",
    "repository_mount",
    "worktree_mount",
    "drvfs_permissions",
    "repo_state_location",
    "filesystem_capabilities",
    "wsl_root_budget",
    "lingering_footprints",
    "worktree_interop",
    "build_output_location",
];

fn serialize_path<S: serde::Serializer>(path: &Path, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

fn serialize_opt_path<S: serde::Serializer>(
    path: &Option<PathBuf>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match path {
        Some(path) => serializer.serialize_some(&path.to_string_lossy()),
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct StorageReport {
    pub(crate) has_failures: bool,
    pub(crate) checks: Vec<Check>,
    pub(crate) observations: StorageObservations,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct StorageObservations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) wsl_route: Option<WslRoute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) macos_route: Option<MacOsRoute>,
    wsl_detected: Option<bool>,
    repository_mount: Option<RepositoryMount>,
    worktree_mount: Option<WorktreeMount>,
    drvfs_permissions: Option<DrvfsPermissions>,
    repo_state_location: Option<StateLocation>,
    root_budget: Option<RootBudget>,
    lingering_footprints: Option<Footprints>,
    worktree_interop: Option<Interop>,
    build_output_location: Option<BuildOutput>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct WslRoute {
    pub(crate) distro: Option<String>,
    pub(crate) version_parity: Check,
    pub(crate) systemd: Option<bool>,
    pub(crate) cgroup_v2: Option<bool>,
    pub(crate) guest_mars: Option<String>,
    pub(crate) guest_codex: Option<String>,
    pub(crate) login_separation: Check,
    pub(crate) checks: Vec<Check>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MacOsRoute {
    pub(crate) arch: String,
    pub(crate) trusted_git: Check,
    pub(crate) trusted_gh: Check,
    pub(crate) containment_status: Check,
    pub(crate) interim_routes: Vec<Check>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct Mount {
    pub(crate) mount_id: u64,
    parent_id: u64,
    pub(crate) device: String,
    #[serde(serialize_with = "serialize_path")]
    pub(crate) root: PathBuf,
    #[serde(serialize_with = "serialize_path")]
    mount_point: PathBuf,
    pub(crate) filesystem: String,
    mount_options: Vec<String>,
    superblock_options: Vec<String>,
}
impl Mount {
    fn options(&self) -> impl Iterator<Item = &str> {
        self.mount_options
            .iter()
            .chain(&self.superblock_options)
            .map(String::as_str)
    }
    pub(crate) fn drvfs(&self) -> bool {
        self.filesystem == "drvfs"
            || (self.filesystem == "9p"
                && self
                    .options()
                    .flat_map(|v| v.split(';'))
                    .any(|v| v == "aname=drvfs"))
    }
}
#[derive(Debug, Clone, Serialize)]
struct RepositoryMount {
    repository: Location,
    common_dir: Location,
}
#[derive(Debug, Clone, Serialize)]
struct WorktreeMount {
    location: Location,
    same_mount: Option<bool>,
    same_device: Option<bool>,
}
#[derive(Debug, Clone, Serialize)]
struct Location {
    #[serde(serialize_with = "serialize_path")]
    path: PathBuf,
    exists: Option<bool>,
    mount: Option<Mount>,
    error: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
struct StateLocation {
    #[serde(flatten)]
    location: Location,
    selection: &'static str,
    #[serde(serialize_with = "serialize_opt_path")]
    external_state_path: Option<PathBuf>,
    authoritative_on_drvfs: Option<bool>,
    legacy_state: Location,
    binding_status: &'static str,
    binding_error: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
struct ModeObservation {
    #[serde(serialize_with = "serialize_path")]
    path: PathBuf,
    mode: Option<u32>,
    error: Option<String>,
}
#[derive(Debug, Clone, Serialize)]
struct DrvfsOptions {
    mount_id: u64,
    metadata: bool,
    uid: Option<String>,
    gid: Option<String>,
    umask: Option<String>,
    fmask: Option<String>,
    dmask: Option<String>,
}
#[derive(Debug, Clone, Default, Serialize)]
struct DrvfsPermissions {
    mounts: Vec<DrvfsOptions>,
    modes: Vec<ModeObservation>,
}
#[derive(Debug, Clone, Serialize)]
struct RootBudget {
    budget_bytes: u64,
    total_bytes: Option<u64>,
    used_bytes: Option<u64>,
    available_bytes: Option<u64>,
    exceeds_budget: Option<bool>,
    error: Option<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Completeness {
    Complete,
    Truncated,
    PermissionDenied,
    Error,
}
impl Completeness {
    fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Truncated => "truncated",
            Self::PermissionDenied => "permission_denied",
            Self::Error => "error",
        }
    }
}
#[derive(Debug, Clone, Serialize)]
struct FootprintEntry {
    location: Location,
    count: u64,
    total_bytes: Option<u64>,
    observed_bytes_lower_bound: u64,
    completeness: Completeness,
}
#[derive(Debug, Clone, Serialize)]
struct Footprints {
    entries: Vec<FootprintEntry>,
    count: u64,
    total_bytes: Option<u64>,
    observed_bytes_lower_bound: u64,
    completeness: Completeness,
    max_depth: usize,
    max_entries: usize,
}
impl Footprints {
    fn mark(&mut self, completeness: Completeness) {
        self.completeness = combine(self.completeness, completeness);
        self.total_bytes = (self.completeness == Completeness::Complete)
            .then_some(self.observed_bytes_lower_bound);
    }
}
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
enum LinkKind {
    Relative,
    AbsoluteLinux,
    ForeignPlatform,
}
#[derive(Debug, Clone, Serialize)]
struct LinkObservation {
    #[serde(serialize_with = "serialize_path")]
    file: PathBuf,
    target: String,
    kind: LinkKind,
    #[serde(serialize_with = "serialize_opt_path")]
    resolved: Option<PathBuf>,
    exists: bool,
}
#[derive(Debug, Clone, Default, Serialize)]
struct Interop {
    linked: bool,
    links: Vec<LinkObservation>,
    errors: Vec<String>,
}
#[derive(Debug, Clone, Serialize)]
struct BuildOutput {
    location: Location,
    source: &'static str,
    consumes_root_budget: Option<bool>,
}

#[cfg(any(not(target_os = "linux"), test))]
pub(crate) fn not_checked() -> StorageReport {
    StorageReport {
        has_failures: false,
        checks: STORAGE_IDS
            .iter()
            .map(|id| {
                check(
                    id,
                    Status::Warn,
                    "not checked on this platform",
                    "verify separately",
                )
            })
            .collect(),
        observations: StorageObservations::default(),
    }
}

fn bounded_read(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    // Refuse special files; bounded byte reads must not block on a FIFO.
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "observation is not a regular file",
        ));
    }
    let mut open = fs::OpenOptions::new();
    open.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = open.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "observation changed file type",
        ));
    }
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "observation exceeds byte limit",
        ));
    }
    Ok(bytes)
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid bounded mountinfo")
}

// Mirrors the containment parser's byte/line/entry bounds and four kernel escapes;
// storage also needs filesystem and option fields that containment does not retain.
fn decode_path(field: &[u8]) -> io::Result<PathBuf> {
    let mut result = Vec::new();
    let mut i = 0;
    while i < field.len() {
        if field[i] == b'\\' {
            let escape = field.get(i + 1..i + 4).ok_or_else(invalid)?;
            result.push(match escape {
                b"040" => b' ',
                b"011" => b'\t',
                b"012" => b'\n',
                b"134" => b'\\',
                _ => return Err(invalid()),
            });
            i += 4;
        } else {
            result.push(field[i]);
            i += 1;
        }
    }
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(result))
    };
    #[cfg(not(unix))]
    let path = PathBuf::from(String::from_utf8(result).map_err(|_| invalid())?);
    if !field.starts_with(b"/")
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(invalid());
    }
    Ok(path)
}
pub(crate) fn parse_mountinfo(bytes: &[u8]) -> io::Result<Vec<Mount>> {
    if bytes.len() > MAX_READ {
        return Err(invalid());
    }
    let mut mounts = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        if line.len() > 64 * 1024 || mounts.len() >= MAX_ENTRIES {
            return Err(invalid());
        }
        let f: Vec<_> = line.split(|b| *b == b' ').collect();
        let sep = f.iter().position(|f| *f == b"-").ok_or_else(invalid)?;
        if sep < 6 || f.len() != sep + 4 {
            return Err(invalid());
        }
        let text = |n: usize| std::str::from_utf8(f[n]).map_err(|_| invalid());
        let mount_id = text(0)?.parse().map_err(|_| invalid())?;
        if mount_id == 0 || !ids.insert(mount_id) {
            return Err(invalid());
        }
        let device = text(2)?;
        let (major, minor) = device.split_once(':').ok_or_else(invalid)?;
        major.parse::<u64>().map_err(|_| invalid())?;
        minor.parse::<u64>().map_err(|_| invalid())?;
        mounts.push(Mount {
            mount_id,
            parent_id: text(1)?.parse().map_err(|_| invalid())?,
            device: device.to_owned(),
            root: decode_path(f[3])?,
            mount_point: decode_path(f[4])?,
            filesystem: text(sep + 1)?.to_owned(),
            mount_options: text(5)?.split(',').map(str::to_owned).collect(),
            superblock_options: text(sep + 3)?.split(',').map(str::to_owned).collect(),
        });
    }
    if mounts.is_empty() {
        return Err(invalid());
    }
    Ok(mounts)
}
pub(crate) fn mount_for<'a>(mounts: &'a [Mount], path: &Path) -> Option<&'a Mount> {
    // Cross mount boundaries from the namespace root. A child belongs to its
    // parent mount ID, not merely to a pathname: an ancestor overmount hides
    // children attached to the covered mount, even at longer path prefixes.
    let mut current = mounts.iter().rev().find(|m| {
        m.mount_point == Path::new("/")
            && (m.parent_id == m.mount_id
                || !mounts.iter().any(|parent| parent.mount_id == m.parent_id))
    })?;
    for _ in 0..mounts.len() {
        let next = mounts
            .iter()
            .filter(|m| {
                m.mount_id != current.mount_id
                    && m.parent_id == current.mount_id
                    && m.mount_point.starts_with(&current.mount_point)
                    && path.starts_with(&m.mount_point)
            })
            // First cross the shallowest boundary; the last sibling at the
            // same point is the visible overmount in mountinfo order.
            .rev()
            .min_by_key(|m| m.mount_point.components().count());
        match next {
            Some(m) => current = m,
            None => return Some(current),
        }
    }
    None // Malformed cyclic topology must not produce an authoritative mount.
}
fn normalize(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for c in path.components() {
        if c == Component::ParentDir {
            result.pop();
        } else if c != Component::CurDir {
            result.push(c);
        }
    }
    result
}
fn resolve(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    // Resolve the closest existing ancestor when the final location is unplaced.
    for ancestor in absolute.ancestors() {
        if let Ok(canonical) = fs::canonicalize(ancestor) {
            return normalize(
                &canonical.join(absolute.strip_prefix(ancestor).unwrap_or(Path::new(""))),
            );
        }
    }
    normalize(&absolute)
}
fn location(path: &Path, mounts: &[Mount]) -> Location {
    observed_location(resolve(path), mounts)
}
fn observed_location(path: PathBuf, mounts: &[Mount]) -> Location {
    let (exists, error) = match fs::symlink_metadata(&path) {
        Ok(_) => (Some(true), None),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (Some(false), None),
        Err(e) => (None, Some(e.to_string())),
    };
    Location {
        mount: mount_for(mounts, &path).cloned(),
        path,
        exists,
        error,
    }
}
fn location_status(l: &Location) -> Status {
    if l.mount.is_some() && l.error.is_none() {
        Status::Pass
    } else {
        Status::Warn
    }
}
fn location_reason(l: &Location) -> String {
    format!(
        "{}; exists={:?}; filesystem={}; mount_id={:?}; device={}; error={}",
        l.path.display(),
        l.exists,
        l.mount
            .as_ref()
            .map_or("unknown", |m| m.filesystem.as_str()),
        l.mount.as_ref().map(|m| m.mount_id),
        l.mount.as_ref().map_or("unknown", |m| m.device.as_str()),
        l.error.as_deref().unwrap_or("none")
    )
}
fn options(m: &Mount) -> DrvfsOptions {
    let value = |key: &str| {
        m.options()
            .flat_map(|o| o.split(';'))
            .find_map(|o| o.strip_prefix(key))
            .map(str::to_owned)
    };
    DrvfsOptions {
        mount_id: m.mount_id,
        metadata: m
            .options()
            .flat_map(|o| o.split(';'))
            .any(|o| o == "metadata"),
        uid: value("uid="),
        gid: value("gid="),
        umask: value("umask="),
        fmask: value("fmask="),
        dmask: value("dmask="),
    }
}
fn permission_status(p: &DrvfsPermissions) -> Status {
    if p.mounts.is_empty() {
        return Status::Pass;
    }
    if p.mounts.iter().any(|m| !m.metadata)
        || p.modes
            .iter()
            .any(|m| m.mode.is_some_and(|v| v & 0o022 != 0))
    {
        return Status::Fail;
    }
    let restrictive = |value: &Option<String>| {
        value
            .as_ref()
            .and_then(|v| u32::from_str_radix(v, 8).ok())
            .is_some_and(|v| v & 0o077 == 0o077)
    };
    if p.modes
        .iter()
        .any(|m| m.error.is_some() || m.mode.is_none())
        || p.mounts
            .iter()
            .any(|m| !(restrictive(&m.umask) || (restrictive(&m.fmask) && restrictive(&m.dmask))))
    {
        Status::Warn
    } else {
        Status::Pass
    }
}
fn budget(blocks: u64, free: u64, available: u64, fragment: u64) -> RootBudget {
    if blocks == 0 || fragment == 0 || free > blocks || available > free {
        return budget_error("statvfs reported invalid block ordering or zero sizes");
    }
    let values = blocks
        .checked_mul(fragment)
        .zip(
            blocks
                .checked_sub(free)
                .and_then(|v| v.checked_mul(fragment)),
        )
        .zip(available.checked_mul(fragment));
    match values {
        Some(((total, used), available)) => RootBudget {
            budget_bytes: BUDGET_BYTES,
            total_bytes: Some(total),
            used_bytes: Some(used),
            available_bytes: Some(available),
            exceeds_budget: Some(used > BUDGET_BYTES),
            error: None,
        },
        None => RootBudget {
            budget_bytes: BUDGET_BYTES,
            total_bytes: None,
            used_bytes: None,
            available_bytes: None,
            exceeds_budget: None,
            error: Some("statvfs byte arithmetic overflow or invalid free blocks".to_owned()),
        },
    }
}
fn statvfs_u64(value: impl TryInto<u64>) -> Option<u64> {
    value.try_into().ok()
}
fn budget_error(error: impl ToString) -> RootBudget {
    RootBudget {
        budget_bytes: BUDGET_BYTES,
        total_bytes: None,
        used_bytes: None,
        available_bytes: None,
        exceeds_budget: None,
        error: Some(error.to_string()),
    }
}
#[cfg(target_os = "linux")]
fn statvfs_budget(stat: &libc::statvfs) -> RootBudget {
    let values = statvfs_u64(stat.f_blocks)
        .zip(statvfs_u64(stat.f_bfree))
        .zip(statvfs_u64(stat.f_bavail))
        .zip(statvfs_u64(stat.f_frsize))
        .zip(statvfs_u64(stat.f_bsize));
    match values {
        Some(((((blocks, free), available), fragment), block_size)) => {
            let fragment = if fragment > 0 { fragment } else { block_size };
            if fragment == 0 {
                budget_error("statvfs reported zero fragment and block sizes")
            } else {
                budget(blocks, free, available, fragment)
            }
        }
        None => budget_error("statvfs field cannot be represented as u64"),
    }
}
fn budget_status(wsl: bool, b: &RootBudget) -> Status {
    // The public exceeds_budget field retains its literal `>` meaning.
    // WSL's policy is stricter: usage must remain below the limit.
    if wsl && (b.error.is_some() || b.used_bytes.is_none_or(|used| used >= b.budget_bytes)) {
        Status::Warn
    } else {
        Status::Pass
    }
}

fn combine(a: Completeness, b: Completeness) -> Completeness {
    use Completeness::*;
    match (a, b) {
        (Error, _) | (_, Error) => Error,
        (PermissionDenied, _) | (_, PermissionDenied) => PermissionDenied,
        (Truncated, _) | (_, Truncated) => Truncated,
        _ => Complete,
    }
}
fn error_completeness(error: &io::Error) -> Completeness {
    if error.kind() == io::ErrorKind::PermissionDenied {
        Completeness::PermissionDenied
    } else {
        Completeness::Error
    }
}
struct Scanner {
    remaining: usize,
    max_depth: usize,
}
#[cfg(not(target_os = "linux"))]
fn no_symlink_ancestors(path: &Path) -> io::Result<()> {
    for (depth, ancestor) in path.ancestors().skip(1).enumerate() {
        if depth >= 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "inventory ancestor depth limit",
            ));
        }
        match fs::symlink_metadata(ancestor) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "inventory ancestor is a symlink; not followed",
                ))
            }
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn inventory_location(path: &Path, mounts: &[Mount]) -> Location {
    // The final symlink itself belongs to its containing mount, not its target's.
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    if let Err(e) = no_symlink_ancestors(&path) {
        return Location {
            path,
            exists: None,
            mount: None,
            error: Some(e.to_string()),
        };
    }
    observed_location(path, mounts)
}
#[cfg(target_os = "linux")]
fn inventory_location(path: &Path, mounts: &[Mount]) -> Location {
    inventory_location_verified(path, mounts, None)
}
#[cfg(target_os = "linux")]
fn inventory_location_verified(
    path: &Path,
    mounts: &[Mount],
    expected: Option<&libc::stat>,
) -> Location {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    let (exists, error) =
        match InventoryDirectory::parent(&path).and_then(|(parent, name)| parent.stat(&name)) {
            Ok(stat) if stat.st_mode & libc::S_IFMT == libc::S_IFLNK => (
                Some(true),
                Some("inventory target is a symlink; not followed".to_owned()),
            ),
            Ok(stat)
                if expected.is_some_and(|opened| {
                    opened.st_dev != stat.st_dev || opened.st_ino != stat.st_ino
                }) =>
            {
                (
                    Some(true),
                    Some("inventory target identity changed during scan".to_owned()),
                )
            }
            Ok(_) => (Some(true), None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (Some(false), None),
            Err(e) => (None, Some(e.to_string())),
        };
    Location {
        mount: if error.is_none() {
            mount_for(mounts, &path).cloned()
        } else {
            None
        },
        path,
        exists,
        error,
    }
}

#[cfg(target_os = "linux")]
fn inventory_before_open(_path: &Path) {
    #[cfg(test)]
    INVENTORY_OPEN_HOOK.with(|slot| {
        let matches = slot
            .borrow()
            .as_ref()
            .is_some_and(|(path, _)| path == _path);
        if matches {
            let (_, hook) = slot.borrow_mut().take().unwrap();
            hook();
        }
    });
}
#[cfg(all(test, target_os = "linux"))]
type InventoryOpenHook = (PathBuf, Box<dyn FnOnce()>);
#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static INVENTORY_OPEN_HOOK: std::cell::RefCell<Option<InventoryOpenHook>> = const { std::cell::RefCell::new(None) };
}
// Inventory uses held directories throughout. Neither a checked ancestor nor a
// child pathname is reopened through the ambient filesystem during traversal.
#[cfg(target_os = "linux")]
struct InventoryDirectory(std::ptr::NonNull<libc::DIR>);

#[cfg(target_os = "linux")]
impl Drop for InventoryDirectory {
    fn drop(&mut self) {
        // SAFETY: fdopendir transferred one owned descriptor to this stream.
        unsafe { libc::closedir(self.0.as_ptr()) };
    }
}

#[cfg(target_os = "linux")]
impl InventoryDirectory {
    fn from_file(file: fs::File) -> io::Result<Self> {
        use std::os::fd::{FromRawFd, IntoRawFd};
        let fd = file.into_raw_fd();
        // SAFETY: fd is an owned, open directory descriptor.
        match std::ptr::NonNull::new(unsafe { libc::fdopendir(fd) }) {
            Some(stream) => Ok(Self(stream)),
            None => {
                let error = io::Error::last_os_error();
                // SAFETY: fdopendir failed, so ownership remains with us.
                drop(unsafe { fs::File::from_raw_fd(fd) });
                Err(error)
            }
        }
    }

    fn fd(&self) -> std::os::fd::RawFd {
        // SAFETY: self owns a live directory stream.
        unsafe { libc::dirfd(self.0.as_ptr()) }
    }

    fn open(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = inventory_path(path)?;
        let mut directory = Self::from_file(
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open("/")?,
        )?;
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => (),
                Component::Normal(name) => directory = directory.open_child(&entry_name(name)?)?,
                _ => return Err(invalid()),
            }
        }
        Ok(directory)
    }

    fn parent(path: &Path) -> io::Result<(Self, std::ffi::CString)> {
        let path = inventory_path(path)?;
        match path.file_name() {
            Some(name) => Ok((
                Self::open(path.parent().ok_or_else(invalid)?)?,
                entry_name(name)?,
            )),
            None => Ok((Self::open(&path)?, std::ffi::CString::new(".").unwrap())),
        }
    }

    fn stat(&self, name: &std::ffi::CStr) -> io::Result<libc::stat> {
        let mut stat = std::mem::MaybeUninit::uninit();
        // SAFETY: name is terminated and stat is writable; self holds the parent.
        if unsafe {
            libc::fstatat(
                self.fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful fstatat initialized stat.
        Ok(unsafe { stat.assume_init() })
    }

    fn open_child(&self, name: &std::ffi::CStr) -> io::Result<Self> {
        use std::os::fd::FromRawFd;
        // SAFETY: parent is held and name is terminated. O_NOFOLLOW rejects a
        // symlink substituted after fstatat, including directory symlinks.
        let fd = unsafe {
            libc::openat(
                self.fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned one new owned descriptor.
        Self::from_file(unsafe { fs::File::from_raw_fd(fd) })
    }

    fn next_name(&mut self) -> io::Result<Option<std::ffi::OsString>> {
        use std::os::unix::ffi::OsStringExt;
        loop {
            // SAFETY: errno is thread-local and self exclusively owns the live
            // stream. Copy d_name before the next readdir can invalidate it.
            unsafe {
                *libc::__errno_location() = 0;
                let entry = libc::readdir(self.0.as_ptr());
                if entry.is_null() {
                    let error = io::Error::last_os_error();
                    return if error.raw_os_error() == Some(0) {
                        Ok(None)
                    } else {
                        Err(error)
                    };
                }
                let name = std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()).to_bytes();
                if name != b"." && name != b".." {
                    return Ok(Some(std::ffi::OsString::from_vec(name.to_vec())));
                }
            }
        }
    }
}

fn inventory_path(path: &Path) -> io::Result<PathBuf> {
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    // Do not collapse '..': doing so across a symlink changes its meaning.
    if path.components().count() > 256 || path.components().any(|c| c == Component::ParentDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "inventory path has parent components or exceeds depth limit",
        ));
    }
    Ok(path)
}

#[cfg(target_os = "linux")]
fn entry_name(name: &std::ffi::OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(name.as_bytes()).map_err(|_| invalid())
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct InventoryScan {
    count: u64,
    bytes: u64,
    root_identity: Option<libc::stat>,
}

#[cfg(target_os = "linux")]
impl Scanner {
    fn visit_at(
        &mut self,
        parent: &InventoryDirectory,
        name: &std::ffi::CStr,
        path: &Path,
        depth: usize,
        scan: &mut InventoryScan,
    ) -> Completeness {
        if self.remaining == 0 {
            return Completeness::Truncated;
        }
        self.remaining -= 1;
        let metadata = match parent.stat(name) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound && depth == 0 => {
                return Completeness::Complete
            }
            Err(e) => return error_completeness(&e),
        };
        if depth == 0 {
            scan.root_identity = Some(metadata);
        }
        scan.count += 1;
        let kind = metadata.st_mode & libc::S_IFMT;
        if kind == libc::S_IFREG {
            match u64::try_from(metadata.st_size)
                .ok()
                .and_then(|len| scan.bytes.checked_add(len))
            {
                Some(n) => scan.bytes = n,
                None => return Completeness::Error,
            }
        }
        if kind != libc::S_IFDIR {
            return if self.remaining == 0 {
                Completeness::Truncated
            } else {
                Completeness::Complete
            };
        }
        inventory_before_open(path);
        let mut directory = match parent.open_child(name) {
            Ok(e) => e,
            Err(e) => return error_completeness(&e),
        };
        let mut opened = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: directory holds a live fd and opened points to writable storage.
        if unsafe { libc::fstat(directory.fd(), opened.as_mut_ptr()) } != 0 {
            return error_completeness(&io::Error::last_os_error());
        }
        // SAFETY: successful fstat initialized opened.
        let opened = unsafe { opened.assume_init() };
        if opened.st_dev != metadata.st_dev || opened.st_ino != metadata.st_ino {
            return Completeness::Error;
        }
        let mut completeness = Completeness::Complete;
        loop {
            if self.remaining == 0 {
                return combine(completeness, Completeness::Truncated);
            }
            let entry = match directory.next_name() {
                Ok(Some(name)) => name,
                Ok(None) => break,
                Err(e) => return combine(completeness, error_completeness(&e)),
            };
            if depth >= self.max_depth {
                return combine(completeness, Completeness::Truncated);
            }
            let name = match entry_name(&entry) {
                Ok(name) => name,
                Err(e) => return combine(completeness, error_completeness(&e)),
            };
            completeness = combine(
                completeness,
                self.visit_at(&directory, &name, &path.join(entry), depth + 1, scan),
            );
        }
        completeness
    }
    fn matching(&mut self, directory: &Path, mounts: &[Mount], report: &mut Footprints) {
        inventory_before_open(directory);
        let mut held = match InventoryDirectory::open(directory) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                report.mark(error_completeness(&e));
                return;
            }
        };
        loop {
            if self.remaining == 0 {
                report.mark(Completeness::Truncated);
                break;
            }
            let entry = match held.next_name() {
                Ok(Some(name)) => name,
                Ok(None) => break,
                Err(e) => {
                    report.mark(error_completeness(&e));
                    break;
                }
            };
            self.remaining -= 1;
            if entry.as_encoded_bytes().starts_with(b"mars-") {
                match entry_name(&entry) {
                    Ok(name) => self.add_at(&held, &name, &directory.join(entry), mounts, report),
                    Err(e) => report.mark(error_completeness(&e)),
                }
            }
        }
    }
    fn add(&mut self, path: &Path, mounts: &[Mount], report: &mut Footprints) {
        match InventoryDirectory::parent(path) {
            Ok((parent, name)) => self.add_at(&parent, &name, path, mounts, report),
            Err(e) => {
                let completeness = if e.kind() == io::ErrorKind::NotFound {
                    Completeness::Complete
                } else {
                    error_completeness(&e)
                };
                self.record(inventory_location(path, mounts), report, 0, 0, completeness);
            }
        }
    }

    fn add_at(
        &mut self,
        parent: &InventoryDirectory,
        name: &std::ffi::CStr,
        path: &Path,
        mounts: &[Mount],
        report: &mut Footprints,
    ) {
        let mut scan = InventoryScan::default();
        let completeness = self.visit_at(parent, name, path, 0, &mut scan);
        // Match the location's no-follow lookup to the root lstat used by the
        // traversal (and verified against fstat when a directory is opened).
        let location = inventory_location_verified(path, mounts, scan.root_identity.as_ref());
        self.record(location, report, scan.count, scan.bytes, completeness);
    }
}

#[cfg(not(target_os = "linux"))]
impl Scanner {
    fn add(&mut self, path: &Path, mounts: &[Mount], report: &mut Footprints) {
        self.record(
            inventory_location(path, mounts),
            report,
            0,
            0,
            Completeness::Error,
        );
    }
    fn matching(&mut self, _directory: &Path, _mounts: &[Mount], report: &mut Footprints) {
        report.mark(Completeness::Error);
    }
}

impl Scanner {
    fn record(
        &self,
        location: Location,
        report: &mut Footprints,
        count: u64,
        bytes: u64,
        mut completeness: Completeness,
    ) {
        // A complete zero-entry scan observed an absent root. If it now exists,
        // its contents were never inventoried and the zero total is not complete.
        if location.error.is_some()
            || (count > 0 && location.exists != Some(true))
            || (completeness == Completeness::Complete
                && count == 0
                && location.exists == Some(true))
        {
            completeness = combine(completeness, Completeness::Error);
        }
        report.count += count;
        match report.observed_bytes_lower_bound.checked_add(bytes) {
            Some(n) => report.observed_bytes_lower_bound = n,
            None => report.mark(Completeness::Error),
        }
        report.mark(completeness);
        report.entries.push(FootprintEntry {
            location,
            count,
            total_bytes: (completeness == Completeness::Complete).then_some(bytes),
            observed_bytes_lower_bound: bytes,
            completeness,
        });
    }
}
fn empty_footprints() -> Footprints {
    Footprints {
        entries: Vec::new(),
        count: 0,
        total_bytes: Some(0),
        observed_bytes_lower_bound: 0,
        completeness: Completeness::Complete,
        max_depth: MAX_DEPTH,
        max_entries: MAX_ENTRIES,
    }
}
fn footprint_status(f: &Footprints, wsl: bool, root: Option<&Mount>) -> Status {
    if f.completeness != Completeness::Complete
        || (wsl && root.is_none())
        || (wsl
            && f.entries.iter().any(|e| {
                e.observed_bytes_lower_bound >= 1024 * 1024 * 1024
                    && e.location
                        .mount
                        .as_ref()
                        .zip(root)
                        .is_some_and(|(a, b)| a.device == b.device)
            }))
    {
        Status::Warn
    } else {
        Status::Pass
    }
}
fn link(file: &Path, target: &str) -> LinkObservation {
    let foreign = foreign_path(target);
    let kind = if foreign {
        LinkKind::ForeignPlatform
    } else if target.starts_with('/') {
        LinkKind::AbsoluteLinux
    } else {
        LinkKind::Relative
    };
    let resolved =
        (!foreign).then(|| resolve(&file.parent().unwrap_or(Path::new(".")).join(target)));
    let exists = resolved
        .as_ref()
        .is_some_and(|p| fs::symlink_metadata(p).is_ok());
    LinkObservation {
        file: file.to_owned(),
        target: target.to_owned(),
        kind,
        resolved,
        exists,
    }
}
fn foreign_path(target: &str) -> bool {
    target.starts_with("\\\\")
        || target.starts_with("//")
        || (target.as_bytes().get(1) == Some(&b':') && target.as_bytes()[0].is_ascii_alphabetic())
}
fn read_link_file(file: &Path, prefix: &str) -> io::Result<LinkObservation> {
    let bytes = bounded_read(file, 16 * 1024)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let target = text.trim().strip_prefix(prefix).ok_or_else(invalid)?.trim();
    if target.is_empty() || target.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(link(file, target))
}
fn interop(root: &Path) -> (Interop, PathBuf, PathBuf) {
    let dotgit = root.join(".git");
    let mut report = Interop::default();
    let mut gitdir = dotgit.clone();
    match fs::symlink_metadata(&dotgit) {
        Ok(m) if m.is_dir() => (),
        Ok(m) if m.is_file() => {
            report.linked = true;
            match read_link_file(&dotgit, "gitdir:") {
                Ok(l) => {
                    if let Some(p) = &l.resolved {
                        gitdir = p.clone();
                    }
                    report.links.push(l);
                }
                Err(e) => report.errors.push(e.to_string()),
            }
        }
        Ok(_) => report
            .errors
            .push(".git is not a regular file or directory".to_owned()),
        Err(e) => report.errors.push(e.to_string()),
    }
    let mut common = gitdir.clone();
    if report.linked && report.links.first().is_some_and(|l| l.exists) {
        match read_link_file(&gitdir.join("commondir"), "") {
            Ok(l) => {
                if let Some(p) = &l.resolved {
                    common = p.clone();
                }
                report.links.push(l);
            }
            Err(e) => report.errors.push(e.to_string()),
        }
        match read_link_file(&gitdir.join("gitdir"), "") {
            Ok(l) => {
                if l.resolved.as_ref() != Some(&resolve(&dotgit)) {
                    report
                        .errors
                        .push("worktree backlink does not match selected .git file".to_owned());
                }
                report.links.push(l);
            }
            Err(e) => report.errors.push(e.to_string()),
        }
        if gitdir.parent() != Some(common.join("worktrees").as_path()) {
            report
                .errors
                .push("linked gitdir is outside common directory worktrees metadata".to_owned());
        }
    }
    (report, common, gitdir)
}
fn interop_status(i: &Interop) -> Status {
    if !i.errors.is_empty()
        || i.links
            .iter()
            .any(|l| !l.exists || matches!(l.kind, LinkKind::ForeignPlatform))
    {
        Status::Warn
    } else {
        Status::Pass
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn collect(_repo: &Path) -> StorageReport {
    not_checked()
}

#[cfg(target_os = "linux")]
pub(crate) fn collect(repo: &Path) -> StorageReport {
    let version = bounded_read(Path::new("/proc/version"), 64 * 1024);
    let wsl = version.as_ref().is_ok_and(|v| {
        String::from_utf8_lossy(v)
            .to_ascii_lowercase()
            .contains("microsoft")
    }) || std::env::var_os("WSL_DISTRO_NAME").is_some()
        || std::env::var_os("WSL_INTEROP").is_some();
    let mount_result =
        bounded_read(Path::new("/proc/self/mountinfo"), MAX_READ).and_then(|b| parse_mountinfo(&b));
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the path is NUL terminated and stat points at writable statvfs storage.
    let root_budget = if unsafe { libc::statvfs(c"/".as_ptr(), stat.as_mut_ptr()) } == 0 {
        // SAFETY: successful statvfs initialized the complete structure.
        let stat = unsafe { stat.assume_init() };
        statvfs_budget(&stat)
    } else {
        budget_error(io::Error::last_os_error())
    };
    // SAFETY: geteuid has no preconditions.
    let runtime = PathBuf::from(format!("/run/user/{}", unsafe { libc::geteuid() }));
    inspect(
        repo,
        mount_result,
        wsl,
        root_budget,
        std::env::var_os("HOME").map(PathBuf::from),
        runtime,
        std::env::var_os("CARGO_TARGET_DIR"),
    )
}

#[cfg(unix)]
fn posix_mode(metadata: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(metadata.permissions().mode() & 0o7777)
}
#[cfg(not(unix))]
fn posix_mode(_metadata: &fs::Metadata) -> Option<u32> {
    None
}

fn inspect_state_location(repo: &Path, common: &Path, mounts: &[Mount]) -> StateLocation {
    let legacy_state = location(&common.join("maco/state"), mounts);
    let mut state = StateLocation {
        location: legacy_state.clone(),
        selection: "repository_local",
        external_state_path: None,
        authoritative_on_drvfs: None,
        legacy_state,
        binding_status: "not_configured",
        binding_error: None,
    };
    let validation = (|| -> anyhow::Result<()> {
        let Some(selection) = crate::repository_state::control_selection(common)? else {
            return Ok(());
        };
        let Some(external_root) = selection.root() else {
            return Ok(());
        };
        state.selection = "external";
        state.external_state_path = Some(external_root.to_path_buf());
        state.location = location(external_root, mounts);
        let repo = crate::git_repository::open(repo)?;
        // Existing-only inspection also validates registration/key/epoch and
        // mount identities. Never establish a domain or repair missing state.
        match crate::repository_state::RepositoryStateContext::open_existing(
            &repo,
            Some(&selection),
        )? {
            Some(context) => {
                context.revalidate()?;
                state.location = location(&context.shared_state_path(), mounts);
                state.external_state_path = Some(state.location.path.clone());
                state.binding_status = "validated";
            }
            None => state.binding_status = "unbound",
        }
        Ok(())
    })();
    if let Err(error) = validation {
        state.binding_status = "invalid";
        state.binding_error = Some(format!("{error:#}"));
    }
    state.authoritative_on_drvfs = state
        .location
        .exists
        .zip(state.location.mount.as_ref())
        .map(|(exists, mount)| exists && mount.drvfs());
    state
}

fn inspect(
    repo: &Path,
    mount_result: io::Result<Vec<Mount>>,
    wsl: bool,
    root_budget: RootBudget,
    home: Option<PathBuf>,
    runtime: PathBuf,
    target_value: Option<std::ffi::OsString>,
) -> StorageReport {
    let mut checks = Vec::new();
    checks.push(check(
        STORAGE_IDS[0],
        Status::Pass,
        if wsl {
            "Linux inside WSL; installation alone does not establish readiness"
        } else {
            "native Linux (no WSL environment detected)"
        },
        "verify separately",
    ));
    let mounts = mount_result.as_ref().map(Vec::as_slice).unwrap_or(&[]);
    let root = crate::artifacts::discover_repo_root(repo).unwrap_or_else(|_| resolve(repo));
    let (interop, common, gitdir) = interop(&root);
    let repository = location(&root, mounts);
    let common_dir = location(&common, mounts);
    let gitdir_location = location(&gitdir, mounts);
    let worktree = location(&root, mounts);
    checks.push(check(
        STORAGE_IDS[1],
        if location_status(&repository) == Status::Pass
            && location_status(&common_dir) == Status::Pass
        {
            Status::Pass
        } else {
            Status::Warn
        },
        &format!(
            "repository: {}; common dir: {}; mountinfo error={}",
            location_reason(&repository),
            location_reason(&common_dir),
            mount_result
                .as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_else(|| "none".to_owned())
        ),
        "verify repository mount metadata",
    ));
    let same_mount = worktree
        .mount
        .as_ref()
        .zip(common_dir.mount.as_ref())
        .map(|(a, b)| a.mount_id == b.mount_id);
    let same_device = worktree
        .mount
        .as_ref()
        .zip(common_dir.mount.as_ref())
        .map(|(a, b)| a.device == b.device);
    checks.push(check(
        STORAGE_IDS[2],
        if same_mount.is_none() || same_device.is_none() {
            Status::Warn
        } else {
            location_status(&worktree)
        },
        &format!(
            "{}; same_mount={same_mount:?}; same_device={same_device:?}; {}",
            location_reason(&worktree),
            if same_mount == Some(false) {
                "cross-mount"
            } else {
                "same mount or unknown"
            }
        ),
        "verify worktree and common directory mounts",
    ));
    let mut permissions = DrvfsPermissions::default();
    for m in [
        common_dir.mount.as_ref(),
        worktree.mount.as_ref(),
        gitdir_location.mount.as_ref(),
    ]
    .into_iter()
    .flatten()
    .filter(|m| m.drvfs())
    {
        if !permissions.mounts.iter().any(|o| o.mount_id == m.mount_id) {
            permissions.mounts.push(options(m));
        }
    }
    if !permissions.mounts.is_empty() {
        for path in [
            &common,
            &root,
            &gitdir,
            &gitdir.join("index"),
            &common.join("index"),
        ] {
            let (mode, error) = match fs::symlink_metadata(path) {
                Ok(m) => (posix_mode(&m), None),
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && path.file_name() == Some(std::ffi::OsStr::new("index")) =>
                {
                    continue
                }
                Err(e) => (None, Some(e.to_string())),
            };
            permissions.modes.push(ModeObservation {
                path: path.clone(),
                mode,
                error,
            });
        }
    }
    let observed_permissions = permission_status(&permissions);
    let p_status = if observed_permissions == Status::Fail {
        Status::Fail
    } else if common_dir.mount.is_none()
        || worktree.mount.is_none()
        || gitdir_location.mount.is_none()
    {
        Status::Warn
    } else {
        observed_permissions
    };
    checks.push(check(STORAGE_IDS[3], p_status, &if permissions.mounts.is_empty() && p_status == Status::Pass { "not applicable: repository and worktree are on native Linux filesystem (non-DrvFs)".to_owned() } else { format!("DrvFs requires metadata and no group/other write bits; restrictive defaults require umask=077 or fmask/dmask=077; observations={permissions:?}") }, "enable DrvFs metadata, remove unsafe write bits and set restrictive mount defaults"));
    let state = inspect_state_location(&root, &common, mounts);
    let state_status = if state.binding_error.is_some()
        || state.authoritative_on_drvfs == Some(true)
        || (state.legacy_state.exists == Some(true)
            && state.legacy_state.mount.as_ref().is_some_and(Mount::drvfs))
    {
        Status::Fail
    } else if state.binding_status != "unbound"
        && state.location.exists == Some(true)
        && state.location.mount.is_some()
        && state.location.error.is_none()
    {
        Status::Pass
    } else {
        Status::Warn
    };
    checks.push(check(
        STORAGE_IDS[4],
        state_status,
        &format!(
            "authoritative control state: {}; selection={}; binding={}; binding_error={}; legacy state: {}",
            location_reason(&state.location),
            state.selection,
            state.binding_status,
            state.binding_error.as_deref().unwrap_or("none"),
            location_reason(&state.legacy_state)
        ),
        "place authoritative control state on a native Linux filesystem",
    ));
    checks.push(check(STORAGE_IDS[5], Status::Warn, if !permissions.mounts.is_empty() { "DrvFs: renameat2 RENAME_NOREPLACE/RENAME_EXCHANGE and O_TMPFILE unverified/unsupported without explicit live qualification; no files probed" } else { "renameat2 RENAME_NOREPLACE/RENAME_EXCHANGE and O_TMPFILE semantics were not probed in read-only doctor mode" }, "qualify filesystem semantics separately"));
    checks.push(check(STORAGE_IDS[6], budget_status(wsl, &root_budget), &if wsl { format!("stateless WSL root budget: required used_bytes < {} (5 GiB); used_bytes={:?}; total_bytes={:?}; available_bytes={:?}; exceeds_budget={:?}; error={:?}", BUDGET_BYTES, root_budget.used_bytes, root_budget.total_bytes, root_budget.available_bytes, root_budget.exceeds_budget, root_budget.error) } else { "not checked: host is not WSL".to_owned() }, "reduce WSL root usage below the 5 GiB stateless budget"));
    let invalid_target = target_value.as_ref().is_some_and(|p| {
        p.is_empty() || p.as_encoded_bytes().contains(&0) || foreign_path(&p.to_string_lossy())
    });
    let target = target_value
        .as_ref()
        .filter(|_| !invalid_target)
        .map(|p| {
            let path = Path::new(p);
            if path.is_absolute() {
                path.to_owned()
            } else {
                std::env::current_dir().unwrap_or_default().join(path)
            }
        })
        .unwrap_or_else(|| root.join("target"));
    // Preserve the configured spelling. Canonicalization would hide a symlink
    // and could move the inventory into home or across a mount boundary.
    let invalid_target = invalid_target || inventory_path(&target).is_err();
    #[cfg(target_os = "linux")]
    let invalid_target = invalid_target
        || InventoryDirectory::parent(&target)
            .and_then(|(parent, name)| parent.stat(&name))
            .is_ok_and(|stat| stat.st_mode & libc::S_IFMT != libc::S_IFDIR);
    #[cfg(not(target_os = "linux"))]
    let invalid_target = invalid_target || fs::symlink_metadata(&target).is_ok_and(|m| !m.is_dir());
    let build_location = inventory_location(&target, mounts);
    let root_mount = mount_for(mounts, Path::new("/"));
    let consumes_root = build_location
        .mount
        .as_ref()
        .zip(root_mount)
        .map(|(a, b)| wsl && a.device == b.device);
    let mut footprints = empty_footprints();
    let mut scanner = Scanner {
        remaining: MAX_ENTRIES,
        max_depth: MAX_DEPTH,
    };
    for path in [
        root.join(".agents/temp"),
        root.join(".worktrees"),
        root.join(".mars/worktrees"),
        target.clone(),
    ] {
        scanner.add(&path, mounts, &mut footprints);
    }
    if let Some(home) = home.filter(|h| h.is_absolute()) {
        scanner.add(&home.join("agent-work"), mounts, &mut footprints);
        scanner.matching(&home, mounts, &mut footprints);
        scanner.matching(&home.join(".cache"), mounts, &mut footprints);
    } else {
        footprints.mark(Completeness::Error);
    }
    scanner.add(&runtime.join("mars"), mounts, &mut footprints);
    scanner.matching(&runtime, mounts, &mut footprints);
    let total_bytes = footprints
        .total_bytes
        .map_or_else(|| "unknown".to_owned(), |bytes| bytes.to_string());
    checks.push(check(STORAGE_IDS[7], footprint_status(&footprints, wsl, root_mount), &format!("bounded no-follow inventory: count={}, total_bytes={total_bytes}; observed_bytes_lower_bound={}; completeness={}; max_depth={MAX_DEPTH}; max_entries={MAX_ENTRIES}; large WSL root footprints require review", footprints.count, footprints.observed_bytes_lower_bound, footprints.completeness.as_str()), "review residue and any incomplete inventory separately; doctor never removes it"));
    checks.push(check(
        STORAGE_IDS[8],
        interop_status(&interop),
        &format!("read-only linked worktree metadata: {interop:?}"),
        "verify gitdir, commondir and backlink paths without repairing during doctor",
    ));
    let build_status = if invalid_target
        || location_status(&build_location) == Status::Warn
        || consumes_root.is_none()
        || consumes_root == Some(true)
    {
        Status::Warn
    } else {
        Status::Pass
    };
    checks.push(check(
        STORAGE_IDS[9],
        build_status,
        &format!(
            "{}; consumes WSL root VHD budget={consumes_root:?}; invalid CARGO_TARGET_DIR={}",
            location_reason(&build_location),
            invalid_target
        ),
        "place build output outside the WSL root filesystem",
    ));
    StorageReport {
        has_failures: checks.iter().any(|c| c.status == Status::Fail),
        checks,
        observations: StorageObservations {
            wsl_route: None,
            macos_route: None,
            wsl_detected: Some(wsl),
            repository_mount: Some(RepositoryMount {
                repository,
                common_dir,
            }),
            worktree_mount: Some(WorktreeMount {
                location: worktree,
                same_mount,
                same_device,
            }),
            drvfs_permissions: Some(permissions),
            repo_state_location: Some(state),
            root_budget: Some(root_budget),
            lingering_footprints: Some(footprints),
            worktree_interop: Some(interop),
            build_output_location: Some(BuildOutput {
                location: build_location,
                source: if target_value.is_some() {
                    "CARGO_TARGET_DIR"
                } else {
                    "repository_default"
                },
                consumes_root_budget: consumes_root,
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    fn state_inventory(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        let mut inventory = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(path) = pending.pop() {
            let metadata = fs::symlink_metadata(&path).unwrap();
            let content = if metadata.is_dir() {
                for entry in fs::read_dir(&path).unwrap() {
                    pending.push(entry.unwrap().path());
                }
                None
            } else {
                Some(fs::read(&path).unwrap())
            };
            inventory.push((path, content));
        }
        inventory.sort();
        inventory
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_external_binding_validation_is_existing_only() {
        use crate::{
            machine_global::{
                with_test_repository_state_selection, MachineGlobalConfig, RepositoryStateSelection,
            },
            repository_state::{eligible_control_tempdir, RepositoryStateContext},
        };
        use std::os::unix::fs::PermissionsExt;

        for damage in [
            "unbound",
            "deleted_namespace",
            "deleted_root",
            "tampered",
            "incomplete",
        ] {
            let Some(temp) = eligible_control_tempdir() else {
                return;
            };
            let base = fs::canonicalize(temp.path()).unwrap();
            let path = base.join("repo");
            let repo = git2::Repository::init(&path).unwrap();
            let external = base.join("control");
            let config = base.join("machine-global.json");
            fs::write(
                &config,
                serde_json::to_vec(&MachineGlobalConfig {
                    version: 1,
                    state_root: base.join("machine-state"),
                    repository_state_root: Some(external.clone()),
                    supervisor_worktree_root: None,
                    roots: Vec::new(),
                })
                .unwrap(),
            )
            .unwrap();
            fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
            let selection = RepositoryStateSelection::load(&config)
                .unwrap()
                .with_test_registry(base.join("registrations"));
            with_test_repository_state_selection(selection.clone(), || {
                let observe = || {
                    inspect(
                        &path,
                        Ok(vec![mount("ext4", "rw")]),
                        false,
                        budget(1, 0, 0, 1),
                        Some(base.join("home")),
                        base.join("runtime"),
                        None,
                    )
                };
                if damage != "unbound" {
                    crate::safe_state::SafeRoot::open_or_create(&external).unwrap();
                    let context =
                        RepositoryStateContext::establish_or_open(&repo, Some(&selection)).unwrap();
                    let shared = context.shared_state_path();
                    drop(context);
                    let before = state_inventory(&base);
                    let valid = observe();
                    assert_eq!(valid.checks[4].status, Status::Pass);
                    assert_eq!(state_inventory(&base), before);
                    match damage {
                        "deleted_namespace" => fs::remove_dir_all(&shared).unwrap(),
                        "deleted_root" => fs::remove_dir_all(&external).unwrap(),
                        "tampered" => {
                            let descriptor = shared.join("repository-state-binding-v1.json");
                            let mut value: serde_json::Value =
                                serde_json::from_slice(&fs::read(&descriptor).unwrap()).unwrap();
                            value["payload"]["registration"]["epoch"] =
                                serde_json::Value::String("tampered".to_owned());
                            fs::write(descriptor, serde_json::to_vec(&value).unwrap()).unwrap();
                        }
                        "incomplete" => {
                            fs::remove_file(shared.join("repository-state-binding-v1.json"))
                                .unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
                let before = state_inventory(&base);
                let report = observe();
                assert_eq!(state_inventory(&base), before, "{damage}");
                let json = serde_json::to_value(&report).unwrap();
                let state = &json["observations"]["repo_state_location"];
                assert_eq!(state["selection"], "external");
                if damage == "unbound" {
                    assert!(!external.exists());
                    assert!(!base.join("registrations").exists());
                    assert!(!repo.path().join("maco").exists());
                    assert_eq!(report.checks[4].status, Status::Warn);
                    assert_eq!(state["binding_status"], "unbound");
                    assert!(state["binding_error"].is_null());
                } else {
                    assert!(report.has_failures);
                    assert_eq!(report.checks[4].status, Status::Fail, "{damage}");
                    assert_eq!(state["binding_status"], "invalid");
                    assert!(!state["binding_error"].as_str().unwrap().is_empty());
                    assert!(report.checks[4].reason.contains("binding_error="));
                }
            });
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_detects_ordinary_external_store_key_and_epoch_damage_without_repair() {
        use crate::{
            machine_global::{
                with_test_repository_state_selection, MachineGlobalConfig, RepositoryStateSelection,
            },
            repository_state::{eligible_control_tempdir, RepositoryStateContext},
            sync_store::SyncStore,
        };
        use std::os::unix::fs::PermissionsExt;

        for file in [
            crate::artifacts::state_auth::authentication_key_file_name(),
            "repository_auth_epoch_v1",
        ] {
            for truncate in [false, true] {
                let Some(temp) = eligible_control_tempdir() else {
                    return;
                };
                let base = fs::canonicalize(temp.path()).unwrap();
                let path = base.join("repo");
                let repo = git2::Repository::init(&path).unwrap();
                let external = base.join("control");
                crate::safe_state::SafeRoot::open_or_create(&external).unwrap();
                let config = base.join("machine-global.json");
                fs::write(
                    &config,
                    serde_json::to_vec(&MachineGlobalConfig {
                        version: 1,
                        state_root: base.join("machine-state"),
                        repository_state_root: Some(external),
                        supervisor_worktree_root: None,
                        roots: Vec::new(),
                    })
                    .unwrap(),
                )
                .unwrap();
                fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
                let selection = RepositoryStateSelection::load(&config)
                    .unwrap()
                    .with_test_registry(base.join("registrations"));
                with_test_repository_state_selection(selection.clone(), || {
                    drop(SyncStore::open(&path).unwrap());
                    let context = RepositoryStateContext::open_existing(&repo, Some(&selection))
                        .unwrap()
                        .unwrap();
                    let shared = context.shared_state_path();
                    let observe = || {
                        inspect(
                            &path,
                            Ok(vec![mount("ext4", "rw")]),
                            false,
                            budget(1, 0, 0, 1),
                            Some(base.join("home")),
                            base.join("runtime"),
                            None,
                        )
                    };
                    let before = state_inventory(&base);
                    assert_eq!(observe().checks[4].status, Status::Pass);
                    assert_eq!(state_inventory(&base), before);
                    let damaged = shared.join(file);
                    if truncate {
                        fs::write(&damaged, b"short").unwrap();
                    } else {
                        fs::remove_file(&damaged).unwrap();
                    }
                    let before = state_inventory(&base);
                    assert!(context.revalidate().is_err());
                    let report = observe();
                    assert!(report.has_failures, "{file} truncate={truncate}");
                    assert_eq!(report.checks[4].status, Status::Fail);
                    let json = serde_json::to_value(report).unwrap();
                    let state = &json["observations"]["repo_state_location"];
                    assert_eq!(state["binding_status"], "invalid");
                    assert!(!state["binding_error"].as_str().unwrap().is_empty());
                    assert_eq!(state_inventory(&base), before);
                });
            }
        }
    }

    fn mount(filesystem: &str, opts: &str) -> Mount {
        parse_mountinfo(format!("1 0 0:1 / / rw - {filesystem} source {opts}\n").as_bytes())
            .unwrap()
            .remove(0)
    }

    #[cfg(unix)]
    #[test]
    fn host_storage_non_utf8_paths_serialize_in_doctor_report() {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let home = resolve(temp.path()).join("home");
        let entry = home.join(OsString::from_vec(b"mars-\xff".to_vec()));
        fs::create_dir_all(&entry).unwrap();
        git2::Repository::init(&entry).unwrap();
        let runtime = resolve(temp.path()).join("runtime");
        fs::create_dir(&runtime).unwrap();
        let report = inspect(
            &entry,
            Ok(vec![mount("ext4", "rw")]),
            false,
            budget(1, 0, 0, 1),
            Some(home),
            runtime,
            None,
        );
        #[cfg(target_os = "linux")]
        assert!(report
            .observations
            .lingering_footprints
            .as_ref()
            .unwrap()
            .entries
            .iter()
            .any(|observation| observation.location.path == entry));

        let evaluated = crate::doctor::tests::evaluate_storage(report);
        let encoded = serde_json::to_vec(&evaluated).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            json["storage"]["observations"]["repository_mount"]["repository"]["path"],
            entry.to_string_lossy().as_ref()
        );
        #[cfg(target_os = "linux")]
        assert!(
            json["storage"]["observations"]["lingering_footprints"]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|observation| observation["location"]["path"]
                    == entry.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn host_storage_mountinfo_escapes_overmounts_and_custom_roots() {
        let mounts = parse_mountinfo(b"1 0 0:1 / / rw - ext4 root rw\n2 1 0:2 / /custom/drive\\040space rw - 9p source rw,aname=drvfs\n3 2 0:3 / /custom/drive\\040space/nested rw - ext4 root rw\n4 3 0:4 / /custom/drive\\040space/nested rw - tmpfs tmp rw\n5 1 0:5 / /tab\\011line\\012slash\\134 rw - ext4 root rw\n").unwrap();
        assert!(mounts[1].drvfs());
        assert_eq!(
            mount_for(&mounts, Path::new("/custom/drive space/nested/repo"))
                .unwrap()
                .mount_id,
            4
        );
        assert_eq!(
            mount_for(&mounts, Path::new("/custom/drive space-other"))
                .unwrap()
                .mount_id,
            1
        );
        assert_eq!(
            mounts[4].mount_point.to_string_lossy(),
            "/tab\tline\nslash\\"
        );
        assert_eq!(mounts[1].parent_id, 1);
    }
    #[test]
    fn host_storage_ancestor_overmount_hides_old_submounts() {
        let mut mounts = parse_mountinfo(b"1 0 0:1 / / rw - ext4 root rw\n2 1 0:2 / /repo/sub rw - drvfs old rw\n3 1 0:3 / /repo rw - ext4 new rw\n4 1 0:4 / /repo/late-hidden rw - drvfs hidden rw\n").unwrap();
        for path in ["/repo/sub/file", "/repo/late-hidden/file"] {
            assert_eq!(mount_for(&mounts, Path::new(path)).unwrap().mount_id, 3);
        }
        mounts.extend(parse_mountinfo(b"5 3 0:5 / /repo/sub rw - tmpfs visible rw\n6 5 0:6 / /repo/sub rw - ext4 stacked rw\n7 3 0:7 / /repo/sibling rw - ext4 sibling rw\n").unwrap());
        assert_eq!(
            mount_for(&mounts, Path::new("/repo/sub/file"))
                .unwrap()
                .mount_id,
            6
        );
        assert_eq!(
            mount_for(&mounts, Path::new("/repo/sibling/file"))
                .unwrap()
                .mount_id,
            7
        );
        // A sibling overmount hides the old mount and all of its children.
        mounts.extend(parse_mountinfo(b"8 1 0:8 / /repo rw - tmpfs over rw\n").unwrap());
        assert_eq!(
            mount_for(&mounts, Path::new("/repo/sub/file"))
                .unwrap()
                .mount_id,
            8
        );
        assert_eq!(
            mount_for(&mounts, Path::new("/repository/file"))
                .unwrap()
                .mount_id,
            1
        );
    }
    #[test]
    fn host_storage_mountinfo_rejects_malformed_or_unbounded_data() {
        for text in [
            "",
            "1 0 0:1 / /bad\\777 rw - ext4 s rw\n",
            "1 0 0:1 / / rw - ext4 s rw\n1 0 0:2 / / rw - ext4 s rw\n",
            "1 0 invalid / / rw - ext4 s rw\n",
        ] {
            assert!(parse_mountinfo(text.as_bytes()).is_err());
        }
        assert!(parse_mountinfo(&vec![b' '; MAX_READ + 1]).is_err());
        let many = (1..=MAX_ENTRIES + 1)
            .map(|id| format!("{id} 0 0:1 / / rw - ext4 s rw\n"))
            .collect::<String>();
        assert!(parse_mountinfo(many.as_bytes()).is_err());
    }
    #[test]
    fn host_storage_only_drvfs_tagged_9p_is_drvfs() {
        assert!(!mount("9p", "rw,aname=shared").drvfs());
        assert!(!mount("9p", "rw,aname=drvfs-other").drvfs());
        assert!(mount("9p", "rw,aname=drvfs;path=drive;metadata").drvfs());
        assert!(mount("drvfs", "rw").drvfs());
        let mut m = mount("9p", "rw");
        m.mount_options.push("aname=drvfs".to_owned());
        assert!(m.drvfs());
    }
    fn permissions(mode: u32, opts: &str) -> DrvfsPermissions {
        DrvfsPermissions {
            mounts: vec![options(&mount("drvfs", opts))],
            modes: vec![ModeObservation {
                path: PathBuf::from("/repo/.git/index"),
                mode: Some(mode),
                error: None,
            }],
        }
    }
    #[test]
    fn host_storage_drvfs_options_and_safe_index_permissions() {
        let p = permissions(
            0o644,
            "rw,metadata,uid=1000,gid=1001,umask=077,fmask=177,dmask=077",
        );
        let o = &p.mounts[0];
        assert!(o.metadata);
        assert_eq!(o.uid.as_deref(), Some("1000"));
        assert_eq!(o.gid.as_deref(), Some("1001"));
        assert_eq!(o.umask.as_deref(), Some("077"));
        assert_eq!(o.fmask.as_deref(), Some("177"));
        assert_eq!(o.dmask.as_deref(), Some("077"));
        assert_eq!(permission_status(&p), Status::Pass);
        assert_eq!(
            permission_status(&permissions(0o664, "metadata,umask=077")),
            Status::Fail
        );
        assert_eq!(
            permission_status(&permissions(0o644, "umask=077")),
            Status::Fail
        );
        assert_eq!(
            permission_status(&permissions(0o644, "metadata")),
            Status::Warn
        );
        assert_eq!(
            permission_status(&permissions(0o644, "metadata,fmask=177,dmask=077")),
            Status::Pass
        );
        assert_eq!(
            permission_status(&DrvfsPermissions::default()),
            Status::Pass
        );
        let mut p = permissions(0o700, "metadata,umask=077");
        p.modes[0].mode = None;
        p.modes[0].error = Some("unreadable".to_owned());
        assert_eq!(permission_status(&p), Status::Warn);
    }
    #[test]
    fn host_storage_budget_exact_boundary_and_overflow() {
        let below = budget(BUDGET_BYTES - 1, 0, 0, 1);
        let at = budget(BUDGET_BYTES, 0, 0, 1);
        let over = budget(BUDGET_BYTES + 1, 0, 0, 1);
        assert_eq!(at.budget_bytes, 5_368_709_120);
        assert_eq!(at.used_bytes, Some(BUDGET_BYTES));
        assert_eq!(budget_status(true, &below), Status::Pass);
        assert_eq!(budget_status(true, &at), Status::Warn);
        assert_eq!(budget_status(true, &over), Status::Warn);
        assert_eq!(below.exceeds_budget, Some(false));
        assert_eq!(at.exceeds_budget, Some(false));
        assert_eq!(over.exceeds_budget, Some(true));
        assert_eq!(serde_json::to_value(&at).unwrap()["exceeds_budget"], false);
        assert_eq!(budget_status(false, &below), Status::Pass);
        assert_eq!(budget_status(false, &at), Status::Pass);
        assert_eq!(budget_status(false, &over), Status::Pass);
        let mut unknown = at.clone();
        unknown.used_bytes = None;
        unknown.exceeds_budget = None;
        assert_eq!(budget_status(true, &unknown), Status::Warn);
        assert_eq!(budget_status(false, &unknown), Status::Pass);
        let free = budget(BUDGET_BYTES * 2, BUDGET_BYTES, 1, 1);
        assert_eq!(free.used_bytes, Some(BUDGET_BYTES));
        assert_eq!(free.available_bytes, Some(1));
        for b in [
            budget(u64::MAX, 0, 0, 2),
            budget(1, 2, 0, 1),
            budget(1, 0, u64::MAX, 2),
            budget(10, 4, 5, 1),
            budget(10, 4, 3, 0),
            budget(0, 0, 0, 1),
        ] {
            assert!(b.error.is_some());
            assert_eq!(b.used_bytes, None);
            assert_eq!(b.exceeds_budget, None);
            assert_eq!(budget_status(true, &b), Status::Warn);
            assert_eq!(budget_status(false, &b), Status::Pass);
        }
    }
    #[test]
    fn host_storage_statvfs_conversion_is_checked_and_width_independent() {
        assert_eq!(statvfs_u64(7_u32), Some(7));
        assert_eq!(statvfs_u64(u64::MAX), Some(u64::MAX));
        assert_eq!(statvfs_u64(7_i64), Some(7));
        assert_eq!(statvfs_u64(-1_i64), None);
        assert_eq!(statvfs_u64(u128::MAX), None);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_statvfs_fragment_fallback_and_zero_sizes() {
        // SAFETY: zero is valid for every integer field of statvfs.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        stat.f_blocks = 10;
        stat.f_bfree = 2;
        stat.f_bavail = 1;
        stat.f_bsize = 4096;
        assert_eq!(statvfs_budget(&stat).total_bytes, Some(40960));
        stat.f_frsize = 512;
        assert_eq!(statvfs_budget(&stat).total_bytes, Some(5120));
        stat.f_bavail = 3;
        assert!(statvfs_budget(&stat).error.is_some());
        stat.f_bavail = 1;
        stat.f_bfree = 11;
        assert!(statvfs_budget(&stat).error.is_some());
        stat.f_bfree = 2;
        stat.f_frsize = 0;
        stat.f_bsize = 0;
        assert!(statvfs_budget(&stat).total_bytes.is_none());
        assert_eq!(budget_status(true, &statvfs_budget(&stat)), Status::Warn);
    }
    #[test]
    fn host_storage_incomplete_totals_are_null_even_with_observed_bytes() {
        for completeness in [
            Completeness::Truncated,
            Completeness::PermissionDenied,
            Completeness::Error,
        ] {
            for observed_bytes in [0, 123] {
                let mut f = empty_footprints();
                f.observed_bytes_lower_bound = observed_bytes;
                f.mark(completeness);
                assert!(f.total_bytes.is_none());
                assert_eq!(footprint_status(&f, false, None), Status::Warn);
                let json = serde_json::to_value(&f).unwrap();
                assert!(json["total_bytes"].is_null());
                assert_eq!(json["observed_bytes_lower_bound"], observed_bytes);
            }
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_inventory_incomplete_never_passes() {
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        fs::create_dir(temp.path().join("nested")).unwrap();
        fs::write(temp.path().join("nested/file"), b"123").unwrap();
        for (remaining, max_depth) in [(1, MAX_DEPTH), (100, 0)] {
            let mut scanner = Scanner {
                remaining,
                max_depth,
            };
            let mut f = empty_footprints();
            scanner.add(&resolve(temp.path()), &[], &mut f);
            assert_eq!(f.completeness, Completeness::Truncated);
            assert!(f.total_bytes.is_none());
            assert!(f.entries[0].total_bytes.is_none());
            assert_eq!(footprint_status(&f, false, None), Status::Warn);
        }
        let mut scanner = Scanner {
            remaining: 100,
            max_depth: MAX_DEPTH,
        };
        let mut f = empty_footprints();
        scanner.add(&resolve(temp.path()), &[], &mut f);
        assert_eq!(f.completeness, Completeness::Complete);
        assert_eq!(f.total_bytes, Some(3));
        assert_eq!(footprint_status(&f, false, None), Status::Pass);
        assert_eq!(footprint_status(&f, true, None), Status::Warn);
        for error in [io::ErrorKind::PermissionDenied, io::ErrorKind::Other] {
            f.mark(error_completeness(&io::Error::from(error)));
            assert!(f.total_bytes.is_none());
            assert_eq!(footprint_status(&f, false, None), Status::Warn);
        }
        fs::write(temp.path().join("ordinary"), b"x").unwrap();
        scanner.matching(&temp.path().join("ordinary"), &[], &mut f);
        assert_eq!(f.completeness, Completeness::Error);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_inventory_absent_to_present_root_warns() {
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = resolve(temp.path()).join("new-root");
        let (parent, name) = InventoryDirectory::parent(&root).unwrap();
        let mut scanner = Scanner {
            remaining: 100,
            max_depth: MAX_DEPTH,
        };
        let mut scan = InventoryScan::default();
        let completeness = scanner.visit_at(&parent, &name, &root, 0, &mut scan);
        assert_eq!(completeness, Completeness::Complete);
        assert!(scan.root_identity.is_none());
        assert_eq!(scan.count, 0);

        let mut absent = empty_footprints();
        scanner.record(
            inventory_location_verified(&root, &[], scan.root_identity.as_ref()),
            &mut absent,
            scan.count,
            scan.bytes,
            completeness,
        );
        assert_eq!(absent.completeness, Completeness::Complete);
        assert_eq!(absent.total_bytes, Some(0));
        assert_eq!(footprint_status(&absent, false, None), Status::Pass);

        // Create real contents after the missing-root scan, before revalidation.
        fs::create_dir(&root).unwrap();
        fs::write(root.join("unscanned"), b"123").unwrap();
        let location = inventory_location_verified(&root, &[], scan.root_identity.as_ref());
        assert_eq!(location.exists, Some(true));
        assert!(location.error.is_none());
        let mut present = empty_footprints();
        scanner.record(location, &mut present, scan.count, scan.bytes, completeness);
        assert_eq!(present.completeness, Completeness::Error);
        assert!(present.total_bytes.is_none());
        assert_eq!(present.entries[0].completeness, Completeness::Error);
        assert!(present.entries[0].total_bytes.is_none());
        assert_eq!(footprint_status(&present, false, None), Status::Warn);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_inventory_does_not_follow_symlinks() {
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let outside = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        fs::write(outside.path().join("large"), vec![0; 1024]).unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join("link")).unwrap();
        let mut f = empty_footprints();
        Scanner {
            remaining: 100,
            max_depth: MAX_DEPTH,
        }
        .add(&resolve(temp.path()), &[], &mut f);
        assert_eq!(f.total_bytes, Some(0));
        assert_eq!(f.count, 2);
        assert_eq!(f.completeness, Completeness::Complete);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_directory_substitution_never_follows_symlink() {
        // Deterministically substitute at the check/open boundary, for roots,
        // recursive children, matching() roots, and matched children.
        for case in 0..4 {
            let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
            let root = temp.path().join("scan");
            let outside = temp.path().join("outside");
            fs::create_dir(&root).unwrap();
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("large"), vec![0; 1024]).unwrap();
            let swapped = if case == 1 || case == 3 {
                let child = root.join("mars-child");
                fs::create_dir(&child).unwrap();
                child
            } else {
                root.clone()
            };
            let swapped_copy = swapped.clone();
            let moved = temp.path().join("moved");
            INVENTORY_OPEN_HOOK.with(|slot| {
                *slot.borrow_mut() = Some((
                    swapped,
                    Box::new(move || {
                        fs::rename(&swapped_copy, moved).unwrap();
                        std::os::unix::fs::symlink(outside, swapped_copy).unwrap();
                    }),
                ));
            });
            let mut scanner = Scanner {
                remaining: 100,
                max_depth: MAX_DEPTH,
            };
            let mut f = empty_footprints();
            if case >= 2 {
                scanner.matching(&root, &[], &mut f);
            } else {
                scanner.add(&root, &[], &mut f);
            }
            INVENTORY_OPEN_HOOK.with(|slot| assert!(slot.borrow().is_none()));
            assert_eq!(f.completeness, Completeness::Error, "case {case}");
            assert!(f.total_bytes.is_none());
            assert_eq!(f.observed_bytes_lower_bound, 0);
            assert_eq!(footprint_status(&f, false, None), Status::Warn);
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_matching_keeps_held_parent_after_path_substitution() {
        for symlink in [false, true] {
            let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
            let home = temp.path().join("home");
            let outside = temp.path().join("outside");
            fs::create_dir_all(home.join("mars-child")).unwrap();
            fs::create_dir_all(outside.join("mars-child")).unwrap();
            fs::write(home.join("mars-child/small"), b"123").unwrap();
            fs::write(outside.join("mars-child/large"), vec![0; 1024]).unwrap();
            let moved = temp.path().join("moved-home");
            let home_copy = home.clone();
            INVENTORY_OPEN_HOOK.with(|slot| {
                *slot.borrow_mut() = Some((
                    home.join("mars-child"),
                    Box::new(move || {
                        fs::rename(&home_copy, moved).unwrap();
                        if symlink {
                            std::os::unix::fs::symlink(outside, home_copy).unwrap();
                        } else {
                            fs::rename(outside, home_copy).unwrap();
                        }
                    }),
                ));
            });
            let mut f = empty_footprints();
            Scanner {
                remaining: 100,
                max_depth: MAX_DEPTH,
            }
            .matching(&home, &[], &mut f);
            INVENTORY_OPEN_HOOK.with(|slot| assert!(slot.borrow().is_none()));
            assert_eq!(f.observed_bytes_lower_bound, 3);
            assert_eq!(f.count, 2);
            assert_eq!(f.completeness, Completeness::Error);
            assert!(f.total_bytes.is_none());
            assert!(f.entries[0].total_bytes.is_none());
            assert!(f.entries[0].location.error.is_some());
            assert_eq!(footprint_status(&f, false, None), Status::Warn);
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_configured_target_preserves_symlinks_and_rejects_parent_steps() {
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = temp.path().join("repo");
        let outside = temp.path().join("outside");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(outside.join("child")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        fs::create_dir(root.join("runtime")).unwrap();
        fs::write(outside.join("child/large"), vec![0; 1024]).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("build-link")).unwrap();
        for suffix in ["build-link", "build-link/child", "build-link/../outside"] {
            let target = root.join(suffix);
            let report = inspect(
                &root,
                Ok(vec![mount("ext4", "rw")]),
                false,
                budget(1, 0, 0, 1),
                Some(root.join("home")),
                root.join("runtime"),
                Some(target.clone().into_os_string()),
            );
            let location = &report
                .observations
                .build_output_location
                .as_ref()
                .unwrap()
                .location;
            assert_eq!(location.path, target);
            assert!(location.error.is_some());
            assert_eq!(report.checks[9].status, Status::Warn);
            let f = report.observations.lingering_footprints.as_ref().unwrap();
            assert_eq!(f.observed_bytes_lower_bound, 0);
            if suffix == "build-link" {
                assert!(location.error.as_ref().unwrap().contains("symlink"));
                assert_eq!(f.entries[3].count, 1);
            } else {
                assert!(f.total_bytes.is_none());
                assert_eq!(report.checks[7].status, Status::Warn);
                assert!(report.checks[7].reason.contains("total_bytes=unknown"));
                let json = serde_json::to_value(&report).unwrap();
                assert!(json["observations"]["lingering_footprints"]["total_bytes"].is_null());
            }
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_large_root_residue_and_top_level_scan_limits_warn() {
        let root_mount = mount("ext4", "rw");
        let mut f = empty_footprints();
        f.observed_bytes_lower_bound = 1024 * 1024 * 1024;
        f.mark(Completeness::Complete);
        f.entries.push(FootprintEntry {
            location: Location {
                path: PathBuf::from("/residue"),
                exists: Some(true),
                mount: Some(root_mount.clone()),
                error: None,
            },
            count: 1,
            total_bytes: f.total_bytes,
            observed_bytes_lower_bound: f.observed_bytes_lower_bound,
            completeness: Completeness::Complete,
        });
        assert_eq!(footprint_status(&f, true, Some(&root_mount)), Status::Warn);
        assert_eq!(footprint_status(&f, false, Some(&root_mount)), Status::Pass);
        let temporary = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = resolve(temporary.path());
        for name in ["mars-a", "unrelated", "mars-b"] {
            fs::write(root.join(name), b"x").unwrap();
        }
        let mut limited = empty_footprints();
        Scanner {
            remaining: 1,
            max_depth: MAX_DEPTH,
        }
        .matching(&root, &[], &mut limited);
        assert_eq!(limited.completeness, Completeness::Truncated);
        assert!(limited.total_bytes.is_none());
        assert_eq!(footprint_status(&limited, false, None), Status::Warn);
        let mut complete = empty_footprints();
        Scanner {
            remaining: 100,
            max_depth: MAX_DEPTH,
        }
        .matching(&root, &[], &mut complete);
        assert_eq!(complete.total_bytes, Some(2));
        assert_eq!(complete.count, 2);
        assert_eq!(complete.completeness, Completeness::Complete);
    }

    #[test]
    fn host_storage_worktree_links_relative_absolute_and_foreign() {
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = temp.path().join("checkout");
        let common = temp.path().join("common");
        let gitdir = common.join("worktrees/linked");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::write(root.join(".git"), "gitdir: ../common/worktrees/linked\n").unwrap();
        fs::write(gitdir.join("commondir"), "../..\n").unwrap();
        fs::write(gitdir.join("gitdir"), "../../../checkout/.git\n").unwrap();
        let (i, c, _) = interop(&root);
        assert_eq!(interop_status(&i), Status::Pass);
        assert_eq!(c, resolve(&common));
        assert!(matches!(i.links[0].kind, LinkKind::Relative));
        #[cfg(unix)]
        {
            fs::write(root.join(".git"), format!("gitdir: {}\n", gitdir.display())).unwrap();
            fs::write(
                gitdir.join("gitdir"),
                format!("{}\n", root.join(".git").display()),
            )
            .unwrap();
            let (absolute, _, _) = interop(&root);
            assert_eq!(interop_status(&absolute), Status::Pass);
            assert!(matches!(absolute.links[0].kind, LinkKind::AbsoluteLinux));
            fs::write(gitdir.join("gitdir"), format!("{}\n", common.display())).unwrap();
            assert_eq!(interop_status(&interop(&root).0), Status::Warn);
        }
        let absolute = link(&root.join(".git"), "/absolute/linux/path");
        assert!(matches!(absolute.kind, LinkKind::AbsoluteLinux));
        for path in [
            "C:\\repo\\.git",
            "I:\\repo",
            "\\\\server\\share\\repo",
            "//server/share/repo",
        ] {
            fs::write(root.join(".git"), format!("gitdir: {path}\n")).unwrap();
            let (i, _, _) = interop(&root);
            assert!(matches!(i.links[0].kind, LinkKind::ForeignPlatform));
            assert_eq!(interop_status(&i), Status::Warn);
            assert!(i.links[0].resolved.is_none());
        }
        fs::write(root.join(".git"), "gitdir: ../missing\n").unwrap();
        assert_eq!(interop_status(&interop(&root).0), Status::Warn);
        fs::remove_file(root.join(".git")).unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        assert_eq!(interop_status(&interop(&root).0), Status::Pass);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_linked_gitdir_mode_and_its_own_mount_are_checked() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = temp.path().join("checkout");
        let common = temp.path().join("common");
        let gitdir = common.join("worktrees/linked");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        fs::create_dir(root.join("runtime")).unwrap();
        fs::write(root.join(".git"), "gitdir: ../common/worktrees/linked\n").unwrap();
        fs::write(gitdir.join("commondir"), "../..\n").unwrap();
        fs::write(gitdir.join("gitdir"), "../../../checkout/.git\n").unwrap();
        for path in [&root, &common] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for separate_mount in [false, true] {
            let mut drvfs = mount("drvfs", "metadata,umask=077");
            drvfs.mount_id = 2;
            drvfs.parent_id = 1;
            drvfs.mount_point = if separate_mount {
                gitdir.clone()
            } else {
                temp.path().to_owned()
            };
            for (mode, status) in [(0o700, Status::Pass), (0o777, Status::Fail)] {
                fs::set_permissions(&gitdir, fs::Permissions::from_mode(mode)).unwrap();
                let report = inspect(
                    &root,
                    Ok(vec![mount("ext4", "rw"), drvfs.clone()]),
                    false,
                    budget(1, 0, 0, 1),
                    Some(root.join("home")),
                    root.join("runtime"),
                    None,
                );
                assert_eq!(
                    report.checks[3].status, status,
                    "{}",
                    report.checks[3].reason
                );
                let p = report.observations.drvfs_permissions.unwrap();
                assert!(p.mounts.iter().any(|m| m.mount_id == 2));
                assert!(p
                    .modes
                    .iter()
                    .any(|m| m.path == gitdir && m.mode == Some(mode)));
            }
        }
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_full_report_native_drvfs_and_unknown_mounts() {
        // Use a relative configured target to exercise Linux path rules on every host.
        let temporary = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let root = resolve(temporary.path());
        git2::Repository::init(&root).unwrap();
        fs::create_dir_all(root.join(".git/maco/state")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        fs::create_dir(root.join("runtime")).unwrap();
        let native = |filesystem: &str, options: &str| {
            let mut m = mount(filesystem, options);
            m.mount_point = root.clone();
            m.mount_id = 2;
            m.parent_id = 1;
            m
        };
        let observe = |mounts: io::Result<Vec<Mount>>, wsl, target| {
            inspect(
                &root,
                mounts,
                wsl,
                budget(BUDGET_BYTES, 0, 0, 1),
                Some(root.join("home")),
                root.join("runtime"),
                target,
            )
        };
        let report = observe(
            Ok(vec![mount("ext4", "rw"), native("ext4", "rw")]),
            false,
            None,
        );
        assert_eq!(
            report
                .observations
                .repository_mount
                .as_ref()
                .unwrap()
                .repository
                .path
                .as_path(),
            root.as_path()
        );
        assert_eq!(
            report.checks.iter().map(|c| c.id).collect::<Vec<_>>(),
            STORAGE_IDS
        );
        assert!(!report.has_failures);
        for index in [0, 1, 2, 3, 4, 6, 7, 8, 9] {
            assert_eq!(
                report.checks[index].status,
                Status::Pass,
                "{}",
                report.checks[index].reason
            );
        }
        assert_eq!(report.checks[5].status, Status::Warn);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["observations"]["root_budget"]["budget_bytes"],
            BUDGET_BYTES
        );
        assert_eq!(
            json["observations"]["lingering_footprints"]["completeness"],
            "complete"
        );
        assert_eq!(
            json["observations"]["repo_state_location"]["selection"],
            "repository_local"
        );
        let drvfs = observe(
            Ok(vec![mount("ext4", "rw"), native("9p", "aname=drvfs")]),
            true,
            None,
        );
        assert!(drvfs.has_failures);
        assert_eq!(drvfs.checks[3].status, Status::Fail);
        assert_eq!(drvfs.checks[4].status, Status::Fail);
        assert_eq!(drvfs.checks[5].status, Status::Warn);
        let root_output = observe(
            Ok(vec![mount("ext4", "rw"), native("ext4", "rw")]),
            true,
            None,
        );
        assert_eq!(root_output.checks[6].status, Status::Warn);
        assert!(root_output.checks[6]
            .reason
            .contains("required used_bytes < 5368709120"));
        assert_eq!(
            root_output
                .observations
                .root_budget
                .as_ref()
                .unwrap()
                .exceeds_budget,
            Some(false)
        );
        assert_eq!(root_output.checks[9].status, Status::Warn);
        assert_eq!(
            root_output
                .observations
                .build_output_location
                .unwrap()
                .consumes_root_budget,
            Some(true)
        );
        let mut external = native("ext4", "rw");
        external.mount_point = root.join("external-target");
        external.device = "0:2".to_owned();
        external.mount_id = 3;
        external.parent_id = 2;
        let external_output = observe(
            Ok(vec![mount("ext4", "rw"), native("ext4", "rw"), external]),
            true,
            Some(
                Path::new(temporary.path().file_name().unwrap())
                    .join("external-target")
                    .into_os_string(),
            ),
        );
        assert_eq!(external_output.checks[9].status, Status::Pass);
        let unknown = observe(
            Err(io::Error::from(io::ErrorKind::PermissionDenied)),
            true,
            None,
        );
        for index in [1, 2, 3, 4, 7, 9] {
            assert_eq!(unknown.checks[index].status, Status::Warn);
        }
        let invalid_target = observe(
            Ok(vec![native("ext4", "rw")]),
            false,
            Some("C:\\foreign\\target".into()),
        );
        assert_eq!(invalid_target.checks[9].status, Status::Warn);
    }

    #[test]
    fn host_storage_bounded_file_reads_and_ancestor_resolution() {
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        fs::write(temp.path().join("bounded"), b"12345").unwrap();
        assert_eq!(
            bounded_read(&temp.path().join("bounded"), 5).unwrap(),
            b"12345"
        );
        assert!(bounded_read(&temp.path().join("bounded"), 4).is_err());
        assert!(bounded_read(temp.path(), 10).is_err());
        assert_eq!(
            resolve(&temp.path().join("missing/child")),
            resolve(temp.path()).join("missing/child")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_storage_permission_denied_inventory_warns() {
        use std::os::unix::fs::PermissionsExt;
        // Root can read mode-000 directories; exercise the same error reducer above there.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let denied = temp.path().join("denied");
        fs::create_dir(&denied).unwrap();
        fs::set_permissions(&denied, fs::Permissions::from_mode(0o0)).unwrap();
        let mut f = empty_footprints();
        Scanner {
            remaining: 100,
            max_depth: MAX_DEPTH,
        }
        .add(&denied, &[], &mut f);
        fs::set_permissions(&denied, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(f.completeness, Completeness::PermissionDenied);
        assert!(f.total_bytes.is_none());
        assert!(f.entries[0].total_bytes.is_none());
        assert_eq!(footprint_status(&f, false, None), Status::Warn);
    }

    #[test]
    fn host_storage_non_linux_schema_has_all_stable_rows() {
        let report = not_checked();
        assert!(!report.has_failures);
        assert_eq!(
            report.checks.iter().map(|c| c.id).collect::<Vec<_>>(),
            STORAGE_IDS
        );
        assert!(report.checks.iter().all(|c| c.status == Status::Warn
            && c.reason == "not checked on this platform"
            && c.remedy == "verify separately"));
    }
}
