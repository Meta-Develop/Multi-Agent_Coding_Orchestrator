use super::super::checksum::Sha256;
use super::*;
use crate::executor::{ExecutorLimits, SshConfig, SshConfigInput};
use std::{
    ffi::CString,
    fs::{self, File},
    io::{Seek, SeekFrom},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::fs::MetadataExt,
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::Instant,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    ssh_binary: PathBuf,
    targets: Vec<Target>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    target: SshTargetConfig,
    identity_file: PathBuf,
    known_hosts_file: PathBuf,
    limits: ExecutorLimits,
    #[serde(default)]
    peer_admission: Option<crate::peer_placement::OperatorPeerAdmission>,
    #[serde(default)]
    peer_capacity_probe: Option<crate::peer_capacity::LifecycleCapacityProbeConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    mode: u32,
    owner: u32,
    links: u64,
}

impl Stamp {
    fn from_metadata(m: &fs::Metadata) -> Self {
        Self {
            device: m.dev(),
            inode: m.ino(),
            length: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
            mode: m.mode(),
            owner: m.uid(),
            links: m.nlink(),
        }
    }
}

#[derive(Clone, Copy)]
enum Role {
    Private,
    KnownHosts,
    Executable,
}

fn open_checked(path: &Path, role: Role, deadline: Option<Instant>) -> Result<(File, Stamp)> {
    check_deadline(deadline)?;
    let text = path.to_str().context("trust path must be UTF-8")?;
    if !path.is_absolute()
        || text.len() > 4096
        || text.contains(['$', '%', '~'])
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        bail!("trust path must be absolute and normalized without OpenSSH expansion syntax");
    }
    // Resolve each component relative to a held directory, never through a link.
    let mut directory = File::open("/")?;
    check_deadline(deadline)?;
    let parts: Vec<_> = path.components().skip(1).collect();
    if parts.is_empty() {
        bail!("trust path must name a file");
    }
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    for (index, part) in parts.iter().enumerate() {
        check_deadline(deadline)?;
        let parent = directory.metadata()?;
        check_deadline(deadline)?;
        if !parent.is_dir()
            || ![0, uid].contains(&parent.uid())
            || (parent.mode() & 0o022 != 0 && parent.mode() & 0o1000 == 0)
        {
            bail!("trust path has an unowned or writable ancestor");
        }
        let Component::Normal(name) = part else {
            bail!("trust path is not normalized");
        };
        let name = CString::new(name.as_encoded_bytes())?;
        let last = index + 1 == parts.len();
        let flags = libc::O_NOFOLLOW
            | libc::O_CLOEXEC
            | if last {
                libc::O_RDONLY | libc::O_NONBLOCK
            } else {
                libc::O_PATH | libc::O_DIRECTORY
            };
        // SAFETY: directory is held open and name is a single NUL-terminated component.
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: successful openat returned a new descriptor owned here.
        let file = unsafe { File::from_raw_fd(fd) };
        check_deadline(deadline)?;
        if !last {
            directory = file;
            continue;
        }
        let metadata = file.metadata()?;
        check_deadline(deadline)?;
        let owner_ok =
            metadata.uid() == uid || (matches!(role, Role::Executable) && metadata.uid() == 0);
        let mask = if matches!(role, Role::Private) {
            0o077
        } else {
            0o022
        };
        if !metadata.is_file()
            || metadata.nlink() != 1
            || !owner_ok
            || metadata.mode() & mask != 0
            || (matches!(role, Role::Executable)
                && (metadata.mode() & 0o111 == 0 || metadata.mode() & 0o6000 != 0))
        {
            bail!("trust file must be owned, regular, single-link, and permission-restricted");
        }
        return Ok((file, Stamp::from_metadata(&metadata)));
    }
    unreachable!()
}

/// Read, hash, and validate the same opened source, checking the operation's
/// absolute deadline between bounded I/O and SHA-256 chunks. Validation retains
/// only hash state; trust loading optionally collects the bytes for its snapshot.
fn inspect_source(
    path: &Path,
    role: Role,
    max: u64,
    deadline: Option<Instant>,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<(Stamp, Digest)> {
    let (mut file, before) = open_checked(path, role, deadline)?;
    if before.length > max {
        bail!("trust file exceeds byte limit");
    }
    let mut total = 0;
    let mut hash = Sha256::new();
    let mut buffer = [0; WORK_CHUNK_BYTES];
    loop {
        check_deadline(deadline)?;
        let n = file.read(&mut buffer)?;
        check_deadline(deadline)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max {
            bail!("trust file grew beyond byte limit");
        }
        hash.update(&buffer[..n]);
        check_deadline(deadline)?;
        consume(&buffer[..n])?;
    }
    check_deadline(deadline)?;
    let digest = Digest::from_sha256(hash.finish());
    check_deadline(deadline)?;
    if Stamp::from_metadata(&file.metadata()?) != before
        || open_checked(path, role, deadline)?.1 != before
    {
        bail!("trust file changed during read");
    }
    check_deadline(deadline)?;
    Ok((before, digest))
}

// Snapshot loading happens before operation deadlines start. Operation and
// preflight revalidation use inspect_source without retaining the image bytes.
fn read_source(path: &Path, role: Role, max: u64) -> Result<(Stamp, Vec<u8>, Digest)> {
    let mut bytes = Vec::new();
    let (stamp, digest) = inspect_source(path, role, max, None, |chunk| {
        bytes.try_reserve_exact(chunk.len())?;
        bytes.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok((stamp, bytes, digest))
}

// Called only while loading trust, never by operation/preflight validation.
fn seal(bytes: &[u8], executable: bool) -> Result<File> {
    // SAFETY: fixed NUL-terminated name and documented memfd flags.
    let fd = unsafe {
        libc::memfd_create(
            c"maco-ssh-snapshot".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: memfd_create returned a newly owned descriptor.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(bytes)?;
    // SAFETY: only changes permissions on the anonymous file we own.
    if unsafe { libc::fchmod(fd, if executable { 0o500 } else { 0o400 }) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: seal the owned memfd, including against later permission changes.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

struct PinnedFile {
    path: PathBuf,
    role: Role,
    max: u64,
    stamp: Stamp,
    digest: Digest,
    snapshot: File,
}

impl PinnedFile {
    fn capture(path: PathBuf, role: Role, max: u64) -> Result<Self> {
        #[cfg(test)]
        tests::CAPTURE_ATTEMPTS.with(|count| count.set(count.get() + 1));
        let (stamp, bytes, digest) = read_source(&path, role, max)?;
        Ok(Self {
            path,
            role,
            max,
            stamp,
            digest,
            snapshot: seal(&bytes, matches!(role, Role::Executable))?,
        })
    }
    fn validate(&self, deadline: Option<Instant>) -> Result<()> {
        let (stamp, digest) =
            inspect_source(&self.path, self.role, self.max, deadline, |_| Ok(()))?;
        if stamp != self.stamp || digest != self.digest {
            bail!("SSH trust file identity or content changed; reload required");
        }
        check_deadline(deadline)
    }
    fn path_for_ssh(&self) -> PathBuf {
        // OpenSSH closes inherited extra FDs. Its parent retains this sealed
        // descriptor through reaping, so closefrom cannot sever the binding.
        format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.snapshot.as_raw_fd()
        )
        .into()
    }
}

/// Operator-owned file capabilities; snapshots contain exactly the validated
/// bytes. No credential bytes are logged, serialized into plans, or stored on disk.
pub struct OperatorTrust {
    source: TrustSource,
    pins: Vec<PinnedFile>,
    binary: PinnedFile,
    targets: Vec<(ExecutorSelection, SshConfig)>,
    peer_admissions:
        std::collections::BTreeMap<HostId, crate::peer_placement::OperatorPeerAdmission>,
    peer_capacity_probes:
        std::collections::BTreeMap<HostId, crate::peer_capacity::LifecycleCapacityProbeConfig>,
}

enum TrustSource {
    Document {
        path: PathBuf,
        stamp: Stamp,
        digest: Digest,
    },
    PeerRegistry,
}

impl OperatorTrust {
    pub fn load(path: &Path) -> Result<Arc<Self>> {
        let (document_stamp, bytes, digest) = read_source(path, Role::Private, 1024 * 1024)?;
        let document: Document = serde_json::from_slice(&bytes)?;
        if document.version != 1 || document.targets.is_empty() || document.targets.len() > 32 {
            bail!("unsupported or empty operator SSH trust document");
        }
        let mut pins = Vec::new();
        let mut targets = Vec::new();
        let mut peer_admissions = std::collections::BTreeMap::new();
        let mut peer_capacity_probes = std::collections::BTreeMap::new();
        let mut ids = std::collections::BTreeSet::new();
        for entry in document.targets {
            if let Some(probe) = entry.peer_capacity_probe {
                probe
                    .validate()
                    .map_err(|_| anyhow::anyhow!("invalid peer capacity probe configuration"))?;
                peer_capacity_probes.insert(entry.target.host_id.clone(), probe);
            }
            if !ids.insert(entry.target.host_id.clone()) {
                bail!("duplicate operator host ID");
            }
            let config = SshConfig::new(SshConfigInput {
                host_id: entry.target.host_id.as_str().into(),
                host: entry.target.endpoint.as_str().into(),
                user: entry.target.user.as_str().into(),
                port: entry.target.port.get(),
                remote_root: entry.target.root.as_str().into(),
                helper_path: entry.target.helper.as_str().into(),
                identity_file: entry.identity_file.clone(),
                known_hosts_file: entry.known_hosts_file.clone(),
                limits: entry.limits,
            })?;
            let known_pin = PinnedFile::capture(
                entry.known_hosts_file.clone(),
                Role::KnownHosts,
                1024 * 1024,
            )?;
            if let Some(admission) = entry.peer_admission {
                // Bind coordinator facts to the exact pinned SSH host key, not
                // an endpoint or a key merely claimed by the peer.
                let mut snapshot = known_pin.snapshot.try_clone()?;
                snapshot.seek(SeekFrom::Start(0))?;
                let mut known = Vec::new();
                snapshot.read_to_end(&mut known)?;
                let endpoint = format!(
                    "ssh://{}:{}",
                    entry.target.endpoint.as_str(),
                    entry.target.port
                );
                let pinned = crate::peer_registry::SshPublicKey::parse_known_hosts_line(
                    &endpoint,
                    std::str::from_utf8(&known)?,
                )?;
                let stated = crate::peer_registry::SshPublicKey::parse(&admission.host_key)?;
                if pinned.fingerprint() != stated.fingerprint()
                    || admission.key_generation == 0
                    || admission.runtimes.len() > 32
                    || admission.role_categories.len() > 32
                    || admission.qualifications.len() > 128
                {
                    bail!("peer placement admission does not match pinned SSH trust or bounds");
                }
                peer_admissions.insert(entry.target.host_id.clone(), admission);
            }
            pins.push(PinnedFile::capture(
                entry.identity_file,
                Role::Private,
                1024 * 1024,
            )?);
            pins.push(known_pin);
            targets.push((ExecutorSelection::ssh(entry.target), config));
        }
        let binary = PinnedFile::capture(document.ssh_binary, Role::Executable, 64 * 1024 * 1024)?;
        Ok(Arc::new(Self {
            source: TrustSource::Document {
                path: path.into(),
                stamp: document_stamp,
                digest,
            },
            pins,
            binary,
            targets,
            peer_admissions,
            peer_capacity_probes,
        }))
    }

    /// Pin explicit peer-registry capabilities without accepting document trust.
    /// Retained configurations recheck pairing and generation on every validation.
    pub fn from_peer_registry(
        ssh_binary: &Path,
        targets: Vec<(ExecutorSelection, SshConfig)>,
    ) -> Result<Arc<Self>> {
        if targets.is_empty() || targets.len() > 32 {
            bail!("peer-registry operator SSH trust requires 1 to 32 targets");
        }
        let mut ids = std::collections::BTreeSet::new();
        for (selection, config) in &targets {
            if !ids.insert(config.host_id()) {
                bail!("duplicate operator host ID");
            }
            if !config.has_registry_trust() {
                bail!("peer-registry operator SSH trust requires SshConfig::from_peer_registry");
            }
            let target = selection
                .ssh_target()
                .context("peer-registry operator SSH trust requires an explicit SSH selection")?;
            if target.host_id.as_str() != config.host_id()
                || target.endpoint.as_str() != config.host()
                || target.user.as_str() != config.user()
                || target.port.get() != config.port()
                || target.root.as_str() != config.remote_root()
                || target.helper.as_str() != config.helper_path()
            {
                bail!("SSH selection does not match its peer-registry configuration");
            }
            config.revalidate()?;
        }
        let mut pins = Vec::new();
        for (_, config) in &targets {
            pins.push(PinnedFile::capture(
                config.identity_file().to_path_buf(),
                Role::Private,
                1024 * 1024,
            )?);
            pins.push(PinnedFile::capture(
                config.known_hosts_file().to_path_buf(),
                Role::KnownHosts,
                1024 * 1024,
            )?);
        }
        let binary =
            PinnedFile::capture(ssh_binary.to_path_buf(), Role::Executable, 64 * 1024 * 1024)?;
        Ok(Arc::new(Self {
            source: TrustSource::PeerRegistry,
            pins,
            binary,
            targets,
            peer_admissions: Default::default(),
            peer_capacity_probes: Default::default(),
        }))
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_until(None)
    }
    pub(super) fn validate_until(&self, deadline: Option<Instant>) -> Result<()> {
        match &self.source {
            TrustSource::Document {
                path,
                stamp,
                digest,
            } => {
                let (current_stamp, current_digest) =
                    inspect_source(path, Role::Private, 1024 * 1024, deadline, |_| Ok(()))?;
                if current_stamp != *stamp || current_digest != *digest {
                    bail!("operator SSH trust changed; reload required");
                }
            }
            TrustSource::PeerRegistry => {
                check_deadline(deadline)?;
                for (_, config) in &self.targets {
                    check_deadline(deadline)?;
                    if let Err(err) = config.revalidate_until(deadline) {
                        check_deadline(deadline)?;
                        return Err(err);
                    }
                    check_deadline(deadline)?;
                }
            }
        }
        self.binary.validate(deadline)?;
        for pin in &self.pins {
            pin.validate(deadline)?;
        }
        Ok(())
    }
    pub fn peer_admission(
        &self,
        host: &HostId,
    ) -> Option<&crate::peer_placement::OperatorPeerAdmission> {
        self.peer_admissions.get(host)
    }

    pub fn targets(&self) -> &[(ExecutorSelection, SshConfig)] {
        &self.targets
    }
    pub fn peer_capacity_probe(
        &self,
        host: &HostId,
    ) -> Option<&crate::peer_capacity::LifecycleCapacityProbeConfig> {
        self.peer_capacity_probes.get(host)
    }
    pub(super) fn binary_fd(&self) -> RawFd {
        self.binary.snapshot.as_raw_fd()
    }
    pub(super) fn binary_path(&self) -> PathBuf {
        format!("/proc/self/fd/{}", self.binary_fd()).into()
    }
    pub(super) fn credential_paths(&self, config: &SshConfig) -> Result<(PathBuf, PathBuf)> {
        let find = |path: &Path| {
            self.pins
                .iter()
                .find(|pin| pin.path == path)
                .map(PinnedFile::path_for_ssh)
                .context("credential is not pinned")
        };
        Ok((
            find(config.identity_file())?,
            find(config.known_hosts_file())?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::{fs::PermissionsExt, process::CommandExt},
        process::{Command, Stdio},
        time::Duration,
    };

    std::thread_local! {
        pub(super) static CAPTURE_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn source(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn peer_registry_rejects_mixed_targets_before_any_capture() {
        use crate::peer_registry::{PeerRegistryStore, SshHostKeyMaterial};

        if crate::containment_probe::skip_if_host_ownership_unavailable(
            "external_agent::executor::lifecycle::trust::tests::peer_registry_rejects_mixed_targets_before_any_capture",
        )
        .unwrap()
        {
            return;
        }
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = temp.path().canonicalize().unwrap();
        let store = PeerRegistryStore::new(directory.join("private/peers.json"), "alice").unwrap();
        store
            .update(|registry| {
                registry.pair_with_public_key(
                    "workstation",
                    "Workstation",
                    "ssh://workstation.local:22",
                    KEY,
                    100,
                )
            })
            .unwrap();
        let identity_file = directory.join("identity");
        source(&identity_file, b"inert offline identity fixture", 0o600);
        let ssh_binary = directory.join("absent-ssh");
        assert!(!ssh_binary.exists());

        for reverse in [false, true] {
            let target: SshTargetConfig = serde_json::from_value(serde_json::json!({
                "host_id": "workstation", "endpoint": "workstation.local",
                "user": "runner", "port": 22,
                "root": "/srv/maco", "helper": "/usr/bin/maco-helper",
            }))
            .unwrap();
            let input = |host_id: &str, known_hosts_file: PathBuf| SshConfigInput {
                host_id: host_id.into(),
                host: target.endpoint.as_str().into(),
                user: target.user.as_str().into(),
                port: target.port.get(),
                identity_file: identity_file.clone(),
                known_hosts_file,
                remote_root: target.root.as_str().into(),
                helper_path: target.helper.as_str().into(),
                limits: ExecutorLimits {
                    max_workspace_entries: 10,
                    max_workspace_bytes: 4096,
                    max_file_bytes: 4096,
                    max_stdout_bytes: 4096,
                    max_stderr_bytes: 4096,
                    max_event_count: 32,
                    max_event_bytes: 4096,
                    max_request_bytes: 65536,
                    max_receipt_bytes: 65536,
                    connect_timeout_millis: 1000,
                    execution_timeout_millis: 5000,
                    cancellation_grace_millis: 100,
                    poll_interval_millis: 10,
                },
            };
            let valid = SshConfig::from_peer_registry(
                input("workstation", PathBuf::new()),
                &store,
                1,
                SshHostKeyMaterial::PublicKey(KEY),
            )
            .unwrap();
            valid.revalidate().unwrap();
            let invalid = SshConfig::new(input(
                "unregistered",
                valid.known_hosts_file().to_path_buf(),
            ))
            .unwrap();
            let invalid_target: SshTargetConfig = serde_json::from_value(serde_json::json!({
                "host_id": "unregistered", "endpoint": "workstation.local",
                "user": "runner", "port": 22,
                "root": "/srv/maco", "helper": "/usr/bin/maco-helper",
            }))
            .unwrap();
            let mut targets = vec![
                (ExecutorSelection::ssh(target), valid),
                (ExecutorSelection::ssh(invalid_target), invalid),
            ];
            if reverse {
                targets.reverse();
            }
            let captures_before = CAPTURE_ATTEMPTS.with(|count| count.get());
            let error = OperatorTrust::from_peer_registry(&ssh_binary, targets)
                .err()
                .expect("mixed targets must be rejected");
            assert_eq!(
                error.to_string(),
                "peer-registry operator SSH trust requires SshConfig::from_peer_registry"
            );
            assert_eq!(CAPTURE_ATTEMPTS.with(|count| count.get()), captures_before);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn peer_registry_revalidation_respects_deadline_while_lock_is_held() {
        use crate::peer_registry::{PeerRegistryStore, SshHostKeyMaterial};
        use crate::safe_state::{KernelStateLock, SafeRoot};

        if crate::containment_probe::skip_if_host_ownership_unavailable(
            "external_agent::executor::lifecycle::trust::tests::peer_registry_revalidation_respects_deadline_while_lock_is_held",
        )
        .unwrap()
        {
            return;
        }
        const KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = temp.path().canonicalize().unwrap();
        let private_dir = directory.join("private");
        let store = PeerRegistryStore::new(private_dir.join("peers.json"), "alice").unwrap();
        store
            .update(|registry| {
                registry.pair_with_public_key(
                    "workstation",
                    "Workstation",
                    "ssh://workstation.local:22",
                    KEY,
                    100,
                )
            })
            .unwrap();
        let identity_file = directory.join("identity");
        source(&identity_file, b"inert offline identity fixture", 0o600);
        let ssh_binary = directory.join("ssh");
        // Validation only: no executable or network connection is launched.
        source(&ssh_binary, b"#!/bin/sh\nexit 99\n", 0o700);
        let target: SshTargetConfig = serde_json::from_value(serde_json::json!({
            "host_id": "workstation", "endpoint": "workstation.local",
            "user": "runner", "port": 22,
            "root": "/srv/maco", "helper": "/usr/bin/maco-helper",
        }))
        .unwrap();
        let config = SshConfig::from_peer_registry(
            SshConfigInput {
                host_id: target.host_id.as_str().into(),
                host: target.endpoint.as_str().into(),
                user: target.user.as_str().into(),
                port: target.port.get(),
                identity_file,
                known_hosts_file: PathBuf::new(),
                remote_root: target.root.as_str().into(),
                helper_path: target.helper.as_str().into(),
                limits: ExecutorLimits {
                    max_workspace_entries: 10,
                    max_workspace_bytes: 4096,
                    max_file_bytes: 4096,
                    max_stdout_bytes: 4096,
                    max_stderr_bytes: 4096,
                    max_event_count: 32,
                    max_event_bytes: 4096,
                    max_request_bytes: 65536,
                    max_receipt_bytes: 65536,
                    connect_timeout_millis: 1000,
                    execution_timeout_millis: 5000,
                    cancellation_grace_millis: 100,
                    poll_interval_millis: 10,
                },
            },
            &store,
            1,
            SshHostKeyMaterial::PublicKey(KEY),
        )
        .unwrap();
        let trust = OperatorTrust::from_peer_registry(
            &ssh_binary,
            vec![(ExecutorSelection::ssh(target), config)],
        )
        .unwrap();
        trust.validate().unwrap();

        let root = SafeRoot::open_or_create(&private_dir).unwrap();
        let held_lock = KernelStateLock::acquire_direct(&root, ".peer-lock-peers.json").unwrap();
        let started = Instant::now();
        let err = trust
            .validate_until(Some(started + Duration::from_millis(150)))
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(err.to_string().contains("deadline expired"));

        drop(held_lock);
        assert!(trust.validate().is_ok());
    }

    #[test]
    fn credential_snapshot_survives_replacement_after_validation() {
        if crate::containment_probe::skip_if_host_ownership_unavailable(
            "external_agent::executor::lifecycle::trust::tests::credential_snapshot_survives_replacement_after_validation",
        )
        .unwrap()
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic-identity");
        source(&path, b"validated fixture bytes", 0o600);
        let pinned = PinnedFile::capture(path.clone(), Role::Private, 1024).unwrap();
        pinned.validate(None).unwrap();
        let replacement = dir.path().join("replacement");
        source(&replacement, b"different fixture bytes", 0o600);
        fs::rename(replacement, path).unwrap();
        assert_eq!(
            fs::read(pinned.path_for_ssh()).unwrap(),
            b"validated fixture bytes"
        );
        assert!(pinned.validate(None).is_err());
        assert!(pinned
            .snapshot
            .try_clone()
            .unwrap()
            .write_all(b"mutation")
            .is_err());
    }

    #[test]
    fn executes_sealed_image_after_source_path_replacement() {
        if crate::containment_probe::skip_if_host_ownership_unavailable(
            "external_agent::executor::lifecycle::trust::tests::executes_sealed_image_after_source_path_replacement",
        )
        .unwrap()
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic-ssh");
        let marker = dir.path().join("marker");
        source(
            &path,
            format!("#!/bin/sh\nprintf validated > '{}'\n", marker.display()).as_bytes(),
            0o700,
        );
        let pinned = PinnedFile::capture(path.clone(), Role::Executable, 4096).unwrap();
        pinned.validate(None).unwrap();
        let replacement = dir.path().join("replacement");
        source(
            &replacement,
            format!("#!/bin/sh\nprintf replaced > '{}'\n", marker.display()).as_bytes(),
            0o700,
        );
        fs::rename(replacement, path).unwrap();
        assert!(pinned.validate(None).is_err());
        let fd = pinned.snapshot.as_raw_fd();
        let mut command = Command::new(format!("/proc/self/fd/{fd}"));
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: preserve this immutable script descriptor for its interpreter.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                panic!("sealed fixture timed out");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(fs::read(marker).unwrap(), b"validated");
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[test]
    fn expired_deadline_precedes_ancestor_lookup() {
        let error = open_checked(
            Path::new("/absent/trust-source"),
            Role::Private,
            Some(Instant::now()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("deadline expired"));
    }
}
