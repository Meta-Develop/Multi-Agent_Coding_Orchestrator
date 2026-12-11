//! Explicit read-only invocation through the existing registry-pinned SSH config.
//! No shell/program/argument strings, ambient SSH config, TOFU, or fallback route.
use super::*;
use crate::{
    executor::{ExecutorLimits, OpenSshTransport, SshConfig, SshConfigInput},
    peer_registry::{PeerRegistryStore, SshHostKeyMaterial},
};
use std::path::{Path, PathBuf};

/// Private operator-selected read-only observations for the lifecycle helper.
/// This contains no executable, endpoint, credential, or plan-supplied authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleCapacityProbeConfig {
    pub expected_host_name: String,
    pub remote_disk_path: String,
    pub remote_evidence_file: Option<String>,
}

impl LifecycleCapacityProbeConfig {
    pub fn validate(&self) -> Result<(), CapacityProbeError> {
        if !local::valid_host_name(&self.expected_host_name)
            || !safe_remote_path(&self.remote_disk_path)
            || self
                .remote_evidence_file
                .as_deref()
                .is_some_and(|p| !safe_remote_path(p))
        {
            return Err(CapacityProbeError);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedSshCapacityTarget {
    pub peer_id: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub expected_generation: u64,
    pub host_key: String,
    pub ssh_binary: PathBuf,
    pub identity_file: PathBuf,
    /// Absolute, shell-safe path to the remote MARS binary, not a command line.
    pub remote_mars_path: String,
    pub expected_host_name: String,
    /// Optional explicit operator evidence; absent evidence produces zero capacity.
    pub remote_evidence_file: Option<String>,
    pub remote_disk_path: String,
}

impl PairedSshCapacityTarget {
    fn config(&self, store: &PeerRegistryStore) -> Result<SshConfig, CapacityProbeError> {
        if !local::valid_host_name(&self.expected_host_name)
            || !safe_remote_path(&self.remote_disk_path)
            || self
                .remote_evidence_file
                .as_deref()
                .is_some_and(|p| !safe_remote_path(p))
            || self.expected_generation == 0
        {
            return Err(CapacityProbeError);
        }
        SshConfig::from_peer_registry(
            SshConfigInput {
                host_id: self.peer_id.clone(),
                host: self.host.clone(),
                user: self.user.clone(),
                port: self.port,
                identity_file: self.identity_file.clone(),
                known_hosts_file: PathBuf::new(),
                // Capacity does not stage or create any remote workspace.
                remote_root: "/mars-capacity-read-only".into(),
                helper_path: self.remote_mars_path.clone(),
                limits: probe_limits(),
            },
            store,
            self.expected_generation,
            SshHostKeyMaterial::PublicKey(&self.host_key),
        )
        .map_err(|_| CapacityProbeError)
    }
}

fn safe_remote_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 4096
        && !path.contains("//")
        && !path.split('/').any(|p| matches!(p, "." | ".."))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b))
}

fn probe_limits() -> ExecutorLimits {
    ExecutorLimits {
        max_workspace_entries: 1,
        max_workspace_bytes: MAX_CAPACITY_BYTES,
        max_file_bytes: MAX_CAPACITY_BYTES,
        max_stdout_bytes: MAX_CAPACITY_BYTES,
        max_stderr_bytes: 4096,
        max_event_count: 64,
        max_event_bytes: MAX_CAPACITY_BYTES,
        max_request_bytes: MAX_CAPACITY_BYTES,
        max_receipt_bytes: MAX_CAPACITY_BYTES,
        connect_timeout_millis: 3000,
        execution_timeout_millis: 10000,
        cancellation_grace_millis: 100,
        poll_interval_millis: 10,
    }
}

/// Explicit opt-in only. Reuses SshConfig::from_peer_registry and
/// OpenSshTransport::command_arguments, including strict key checking, disabled
/// ambient config/agents/prompts/proxies/forwarding and an absolute SSH binary.
/// The sole remote operation is `<pinned mars> peer capacity --json ...`.
/// No workspace staging, runtime/provider calls, mutation or local fallback.
pub fn probe_paired_ssh_capacity(
    store: &PeerRegistryStore,
    target: &PairedSshCapacityTarget,
    input: PeerCapacityQueryInput,
) -> Result<CapacityReport, CapacityProbeError> {
    if input.ttl_secs == 0 || input.ttl_secs > MAX_CAPACITY_TTL_SECS {
        return Err(CapacityProbeError);
    }
    let config = target.config(store)?;
    let transport = OpenSshTransport::new(&target.ssh_binary).map_err(|_| CapacityProbeError)?;
    let mut args = transport.command_arguments(&config);
    for arg in [
        "peer",
        "capacity",
        "--json",
        "--disk-path",
        &target.remote_disk_path,
        "--ttl-secs",
        &input.ttl_secs.to_string(),
    ] {
        args.push(arg.into());
    }
    if let Some(path) = &target.remote_evidence_file {
        args.extend(["--evidence".into(), path.as_str().into()]);
    }
    let started = std::time::Instant::now();
    let bytes = bounded_probe(&target.ssh_binary, &args)?;
    // Revalidate live revocation/rotation after the handshake as well. A result
    // cannot survive a changed pairing generation while the probe was running.
    let _revalidated = target.config(store)?;
    let now = input
        .now_unix_secs
        .checked_add(started.elapsed().as_secs())
        .ok_or(CapacityProbeError)?;
    validate_reply(&bytes, target, now, input.ttl_secs)
}

fn validate_reply(
    bytes: &[u8],
    target: &PairedSshCapacityTarget,
    now: u64,
    max_age: u64,
) -> Result<CapacityReport, CapacityProbeError> {
    validate_authenticated_capacity_reply(bytes, &target.expected_host_name, now, max_age)
}

/// Caller must authenticate and bind the response to its pinned SSH target.
/// Recomputes dispatch and qualification freshness, ignoring claimed decisions.
pub(crate) fn validate_authenticated_capacity_reply(
    bytes: &[u8],
    expected_host_name: &str,
    now: u64,
    max_age: u64,
) -> Result<CapacityReport, CapacityProbeError> {
    if bytes.len() > MAX_CAPACITY_BYTES {
        return Err(CapacityProbeError);
    }
    let report: CapacityReport = serde_json::from_slice(bytes).map_err(|_| CapacityProbeError)?;
    if report.source != CapacitySource::Local
        || report.host_name.as_deref() != Some(expected_host_name)
        || report.mars_version != env!("CARGO_PKG_VERSION")
        || report.advertisement.ttl_secs() > max_age
    {
        return Err(CapacityProbeError);
    }
    let mut report = report.checked_at(now, max_age);
    report.source = CapacitySource::PairedSsh;
    Ok(report)
}

#[cfg(unix)]
fn bounded_probe(
    binary: &Path,
    args: &[std::ffi::OsString],
) -> Result<Vec<u8>, CapacityProbeError> {
    use std::{
        io::Read,
        os::{fd::AsRawFd, unix::process::CommandExt},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS")
        .env_remove("DISPLAY")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .process_group(0);
    let child = command.spawn().map_err(|_| CapacityProbeError)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    // RAII owns only this new process group, including failure and early returns.
    struct OwnedProbe(std::process::Child);
    impl Drop for OwnedProbe {
        fn drop(&mut self) {
            // SAFETY: process_group(0) created this child's own group. It has
            // not been reaped outside this guard, so the group cannot be reused.
            unsafe {
                libc::kill(-(self.0.id() as i32), libc::SIGKILL);
            }
            let _ = self.0.wait();
        }
    }
    let mut owned = OwnedProbe(child);
    let mut stdout = owned.0.stdout.take().ok_or(CapacityProbeError)?;
    let mut stderr = owned.0.stderr.take().ok_or(CapacityProbeError)?;
    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        // SAFETY: each descriptor is owned and valid for this scope.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(CapacityProbeError);
        }
    }
    fn drain(
        reader: &mut impl Read,
        bytes: &mut Vec<u8>,
        limit: usize,
    ) -> Result<bool, CapacityProbeError> {
        let mut buffer = [0; 4096];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => return Ok(true),
                Ok(n) => {
                    if bytes.len() + n > limit {
                        return Err(CapacityProbeError);
                    }
                    bytes.extend_from_slice(&buffer[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(CapacityProbeError),
            }
        }
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    loop {
        if Instant::now() >= deadline {
            return Err(CapacityProbeError);
        }
        let out_closed = drain(&mut stdout, &mut out, MAX_CAPACITY_BYTES)?;
        let err_closed = drain(&mut stderr, &mut err, 4096)?;
        // waitid(WNOWAIT) observes completion without reaping the PID; the guard
        // can then safely terminate descendants before reaping the group leader.
        let mut status = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: status is writable, PID identifies only the owned child.
        if unsafe {
            libc::waitid(
                libc::P_PID,
                owned.0.id() as libc::id_t,
                status.as_mut_ptr(),
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        } != 0
        {
            return Err(CapacityProbeError);
        }
        // SAFETY: successful waitid initialized the zeroed siginfo structure.
        let status = unsafe { status.assume_init() };
        // SAFETY: si_pid reads the child-status variant populated by waitid.
        if unsafe { status.si_pid() } != 0 {
            // SAFETY: si_status reads the same initialized child-status variant.
            if status.si_code != libc::CLD_EXITED || unsafe { status.si_status() } != 0 {
                return Err(CapacityProbeError);
            }
            if out_closed && err_closed {
                return Ok(out);
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(not(unix))]
fn bounded_probe(_: &Path, _: &[std::ffi::OsString]) -> Result<Vec<u8>, CapacityProbeError> {
    Err(CapacityProbeError)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> PairedSshCapacityTarget {
        PairedSshCapacityTarget {
            peer_id: "fixture".into(),
            host: "fixture.local".into(),
            user: "worker".into(),
            port: 22,
            expected_generation: 1,
            host_key:
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
                    .into(),
            ssh_binary: "/nonexistent/ssh".into(),
            identity_file: "/nonexistent/identity".into(),
            remote_mars_path: "/usr/bin/mars".into(),
            expected_host_name: "fixture".into(),
            remote_evidence_file: None,
            remote_disk_path: "/".into(),
        }
    }

    #[test]
    fn remote_response_rechecks_host_freshness_qualification_and_ignores_claimed_dispatch() {
        let input = PeerCapacityQueryInput {
            now_unix_secs: 1000,
            ttl_secs: 30,
        };
        let mut report = CapacityReport::from_snapshot(
            PeerCapacitySnapshot {
                free_cpu_cores: Some(2),
                free_memory_bytes: Some(10),
                free_disk_bytes: Some(10),
                qualified_runtimes: Some(vec![RuntimeId::Codex]),
                qualified_role_categories: Some(vec![RoleCategory::NonDelegatingTerminalWorker]),
                sampled_at_unix_secs: Some(1000),
                activity_state: HostActivityState::Idle,
                protected_activity: ActivityProbeStatus::Clear,
                other_work: ActivityProbeStatus::Clear,
            },
            input,
        );
        report.source = CapacitySource::Local;
        report.host_name = Some("fixture".into());
        report.qualifications.push(RuntimeRoleEvidence {
            runtime: RuntimeId::Codex,
            role_category: RoleCategory::NonDelegatingTerminalWorker,
            evidence_id: 1,
            proven: true,
            qualified_at_unix_secs: 999,
            expires_at_unix_secs: 1030,
        });
        let bytes = serde_json::to_vec(&report).unwrap();
        let accepted = validate_reply(&bytes, &target(), 1000, 30).unwrap();
        assert_eq!(accepted.source, CapacitySource::PairedSsh);
        assert_eq!(accepted.advertisement.effective_capacity(), 2);
        let stale = validate_reply(&bytes, &target(), 1031, 30).unwrap();
        assert_eq!(stale.advertisement.effective_capacity(), 0);
        assert!(!stale.dispatch.is_admissible());
        let mut mismatch = target();
        mismatch.expected_host_name = "another-host".into();
        assert!(validate_reply(&bytes, &mismatch, 1000, 30).is_err());
        report.qualifications[0].proven = false;
        // The forged remote dispatch still says admissible, but is recomputed.
        assert!(report.dispatch.is_admissible());
        let invalid =
            validate_reply(&serde_json::to_vec(&report).unwrap(), &target(), 1000, 30).unwrap();
        assert_eq!(invalid.advertisement.effective_capacity(), 0);
        assert!(!invalid.dispatch.is_admissible());
    }

    #[cfg(unix)]
    #[test]
    fn paired_config_refuses_unpaired_changed_endpoint_key_and_generation_before_execution() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let store = PeerRegistryStore::new(root.join("private/peers.json"), "local").unwrap();
        let mut target = target();
        target.identity_file = root.join("identity");
        fs::write(&target.identity_file, b"inert-offline-test-key").unwrap();
        fs::set_permissions(&target.identity_file, fs::Permissions::from_mode(0o600)).unwrap();
        let input = PeerCapacityQueryInput {
            now_unix_secs: 1000,
            ttl_secs: 30,
        };
        assert!(probe_paired_ssh_capacity(&store, &target, input).is_err());
        store
            .update(|r| {
                r.pair_with_public_key(
                    "fixture",
                    "Fixture",
                    "ssh://fixture.local:22",
                    &target.host_key,
                    100,
                )
            })
            .unwrap();
        let config = target.config(&store).unwrap();
        assert!(fs::read_to_string(config.known_hosts_file())
            .unwrap()
            .starts_with("fixture.local ssh-ed25519 "));
        for case in 0..3 {
            let mut bad = target.clone();
            match case {
                0 => bad.host = "changed.local".into(),
                1 => bad.expected_generation = 2,
                _ => bad.host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID1AF8PoQ4lakrcKp00bfrycmCzPLsSWjMDNVfEq9GYM".into(),
            }
            assert!(probe_paired_ssh_capacity(&store, &bad, input).is_err());
        }
        store.update(|r| r.unpair("fixture")).unwrap();
        assert!(probe_paired_ssh_capacity(&store, &target, input).is_err());
        // The SSH executable is deliberately absent; these tests never connect.
    }
    #[test]
    fn remote_paths_cannot_add_shell_commands_options_or_relative_traversal() {
        for path in [
            "mars",
            "-V",
            "/usr/bin/mars;id",
            "/a/../b",
            "/a//b",
            "/a\nb",
            "/a b",
            "/a/$(id)",
        ] {
            assert!(!safe_remote_path(path), "{path}");
        }
        assert!(safe_remote_path("/usr/local/bin/mars"));
        assert!(safe_remote_path("/"));
    }

    #[test]
    fn remote_wire_has_no_arbitrary_command_or_environment_channel() {
        let document = serde_json::json!({
            "peer_id":"host", "host":"host.local", "user":"worker", "port":22,
            "expected_generation":1, "host_key":"public material",
            "ssh_binary":"/usr/bin/ssh", "identity_file":"/private/id",
            "remote_mars_path":"/usr/bin/mars", "expected_host_name":"host",
            "remote_evidence_file":null, "remote_disk_path":"/"
        });
        assert!(serde_json::from_value::<PairedSshCapacityTarget>(document.clone()).is_ok());
        for key in [
            "command",
            "ssh_command",
            "environment",
            "known_hosts_file",
            "access_token",
        ] {
            let mut bad = document.clone();
            bad[key] = serde_json::json!("secret-sentinel");
            assert!(serde_json::from_value::<PairedSshCapacityTarget>(bad).is_err());
        }
    }
}
