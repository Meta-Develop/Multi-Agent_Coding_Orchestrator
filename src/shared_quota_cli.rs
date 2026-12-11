//! Explicit operator-only shared allowance routes for supervised CLI runs.
//! No plan input, entitlement provisioning, provider probing or settlement.

use crate::{
    account_admission::{CoordinatorAccountAdmission, WeeklyAllowanceExhausted},
    peer_quota::authority::{
        AuthorityIdentity, PeerQuotaClient, PeerQuotaStore, SshPeerQuotaClient,
    },
    supervise::account_quota::{
        bind_shared_account_routes, SharedAccountBindGuard, SharedAccountRoute,
    },
};
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_TRUST_BYTES: u64 = 64 * 1024;
const MAX_ROUTES: usize = 32;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorTrust {
    schema_version: u32,
    authority: AuthorityIdentity,
    /// Numeric requesting host reference allocated by this authority.
    host_id: u64,
    timeout_millis: u64,
    transport: OperatorTransport,
    routes: Vec<OperatorRoute>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum OperatorTransport {
    CoordinatorLocal { directory: PathBuf },
    Ssh(Box<OperatorSsh>),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorSsh {
    registry: PathBuf,
    owner_id: String,
    /// Registry identity of the authority server, not the requesting host.
    peer_id: String,
    expected_generation: u64,
    host_key: String,
    host: String,
    user: String,
    port: u16,
    remote_root: String,
    helper_path: String,
    identity_file: PathBuf,
    ssh_binary: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorRoute {
    runtime: String,
    account_id: u64,
    dispatch_units: u64,
    // A trusted provider report of zero weekly allowance for this canonical
    // account. Omit it when the provider supplied no weekly observation.
    #[serde(default)]
    weekly_exhaustion: Option<WeeklyAllowanceExhausted>,
}

impl OperatorTrust {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() as u64 > MAX_TRUST_BYTES {
            bail!("shared-account trust exceeds its byte limit");
        }
        // Struct deserialization rejects duplicate fields before any map/Value
        // conversion. Do not echo malformed input (which could contain secrets).
        let trust: Self = serde_json::from_slice(bytes).map_err(|_| {
            anyhow!("shared-account trust is invalid, duplicated or contains unknown fields")
        })?;
        if trust.schema_version != 1
            || trust.authority.authority_id == 0
            || trust.authority.generation == 0
            || trust.host_id == 0
            || !(1..=5000).contains(&trust.timeout_millis)
            || trust.routes.is_empty()
            || trust.routes.len() > MAX_ROUTES
        {
            bail!("shared-account trust requires version 1, nonzero identities, 1..5000 ms and 1..32 routes");
        }
        let mut runtimes = BTreeSet::new();
        for route in &trust.routes {
            if !matches!(
                route.runtime.as_str(),
                "codex"
                    | "claude-code"
                    | "cursor"
                    | "gemini-cli"
                    | "grok"
                    | "deepseek"
                    | "vibe"
                    | "fake"
            ) || !runtimes.insert(&route.runtime)
                || route.account_id == 0
                || route.dispatch_units == 0
                || route.weekly_exhaustion.is_some_and(|observation| {
                    observation.observed_at_secs == 0
                        || observation
                            .reset_at_secs
                            .is_some_and(|reset| reset <= observation.observed_at_secs)
                })
            {
                bail!("shared-account route has an invalid runtime, account, dispatch units, or weekly observation");
            }
        }
        match &trust.transport {
            OperatorTransport::CoordinatorLocal { directory } => require_absolute(directory)?,
            OperatorTransport::Ssh(ssh) => {
                for path in [&ssh.registry, &ssh.identity_file, &ssh.ssh_binary] {
                    require_absolute(path)?;
                }
                if ssh.expected_generation == 0 {
                    bail!("shared-account SSH requires a pinned peer generation");
                }
            }
        }
        Ok(trust)
    }

    fn routes(self) -> Result<Vec<SharedAccountRoute>> {
        let timeout = Duration::from_millis(self.timeout_millis);
        let client = match self.transport {
            OperatorTransport::CoordinatorLocal { directory } => {
                verify_existing_local_authority(&directory, self.authority)?;
                PeerQuotaClient::CoordinatorLocal(PeerQuotaStore::new(
                    directory,
                    self.authority,
                    timeout,
                )?)
            }
            OperatorTransport::Ssh(ssh) => {
                let OperatorSsh {
                    registry,
                    owner_id,
                    peer_id,
                    expected_generation,
                    host_key,
                    host,
                    user,
                    port,
                    remote_root,
                    helper_path,
                    identity_file,
                    ssh_binary,
                } = *ssh;
                // Refuse missing registry before its API can create a root or
                // initialize an empty store. All material remains operator-owned.
                let _ = read_private(&registry, 4 * 1024 * 1024).context(
                    "shared-account SSH requires an existing owner-private paired registry",
                )?;
                let store = crate::peer_registry::PeerRegistryStore::new(registry, &owner_id)
                    .map_err(|_| anyhow!("invalid shared-account peer registry owner binding"))?;
                let config = crate::executor::SshConfig::from_peer_registry(
                    crate::executor::SshConfigInput {
                        host_id: peer_id, host, user, port, remote_root, helper_path, identity_file,
                        known_hosts_file: PathBuf::new(),
                        limits: rpc_limits(self.timeout_millis),
                    },
                    &store, expected_generation,
                    crate::peer_registry::SshHostKeyMaterial::PublicKey(&host_key),
                ).map_err(|_| anyhow!("shared-account SSH pairing, pinned key/generation or explicit transport metadata refused"))?;
                PeerQuotaClient::Ssh(SshPeerQuotaClient::new(
                    config,
                    ssh_binary,
                    self.authority,
                    self.host_id,
                    timeout,
                )?)
            }
        };
        self.routes
            .into_iter()
            .map(|route| {
                Ok(SharedAccountRoute {
                    runtime: route.runtime,
                    admission: CoordinatorAccountAdmission::new(
                        client.clone(),
                        route.account_id,
                        self.host_id,
                        route.dispatch_units,
                    )?
                    .with_weekly_exhaustion(route.weekly_exhaustion),
                })
            })
            .collect()
    }
}

fn require_absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("shared-account transport paths must be absolute");
    }
    Ok(())
}

/// Load only from an explicit CLI argument and hold the returned guard until
/// execution finishes. No environment or plan fallback can install these routes.
pub(crate) fn bind_operator_shared_accounts(path: &Path) -> Result<SharedAccountBindGuard> {
    let bytes = read_private(path, MAX_TRUST_BYTES)?;
    let routes = OperatorTrust::parse(&bytes)?.routes()?;
    bind_shared_account_routes(routes).context("shared-account route binding refused")
}

#[cfg(unix)]
fn read_private(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    crate::safe_state::BoundedRegularReader::read_tree_no_follow_validated(
        path,
        max_bytes,
        |metadata| {
            if metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o7777 != 0o600
            {
                bail!("shared-account metadata must be current-owner mode 0600");
            }
            Ok(())
        },
    )
    .context("shared-account metadata must be a bounded owner-private no-follow regular file")
}

#[cfg(not(unix))]
fn read_private(_path: &Path, _max_bytes: u64) -> Result<Vec<u8>> {
    bail!(
        "shared-account trust requires Unix owner-private no-follow storage; unsupported platform"
    )
}

#[cfg(unix)]
fn verify_existing_local_authority(directory: &Path, expected: AuthorityIdentity) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = crate::safe_state::SafeRoot::open_existing(directory)
        .context("shared-account local authority must already be provisioned")?;
    let metadata = std::fs::symlink_metadata(root.path())?;
    if metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o7777 != 0o700
    {
        bail!("shared-account local authority directory must be current-owner mode 0700");
    }
    // This is an identity/existence check only. The authority validates its
    // complete ledger under its own lock on every dispatch. Never provision,
    // reconcile or reserve just to probe it from the trust loader.
    #[derive(Deserialize)]
    struct Header {
        authority: AuthorityIdentity,
    }
    let bytes = read_private(
        &directory.join("peer-quota-authority.json"),
        4 * 1024 * 1024,
    )?;
    let header: Header = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow!("shared-account local authority identity metadata is invalid"))?;
    root.verify()?;
    if header.authority != expected {
        bail!("shared-account local authority identity/generation mismatch");
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_existing_local_authority(_directory: &Path, _expected: AuthorityIdentity) -> Result<()> {
    bail!("shared-account local authority storage is unsupported on this platform")
}

// Only framed quota RPC is used; these are transport bounds, never allowance
// ceilings. No operator-controlled executor-limits object expands the schema.
fn rpc_limits(timeout_millis: u64) -> crate::executor::ExecutorLimits {
    crate::executor::ExecutorLimits {
        max_workspace_entries: 1,
        max_workspace_bytes: 8192,
        max_file_bytes: 8192,
        max_stdout_bytes: 8192,
        max_stderr_bytes: 8192,
        max_event_count: 32,
        max_event_bytes: 64 * 1024,
        max_request_bytes: 8192,
        max_receipt_bytes: 8192,
        connect_timeout_millis: timeout_millis,
        execution_timeout_millis: timeout_millis,
        cancellation_grace_millis: 100,
        poll_interval_millis: 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn metadata() -> Value {
        json!({"schema_version":1,"authority":{"authority_id":7,"generation":3},
            "host_id":11,"timeout_millis":1000,
            "transport":{"kind":"coordinator_local","directory":std::env::temp_dir()},
            "routes":[{"runtime":"codex","account_id":23,"dispatch_units":5}]})
    }

    fn parse(value: &Value) -> Result<OperatorTrust> {
        OperatorTrust::parse(&serde_json::to_vec(value)?)
    }

    #[test]
    fn shared_operator_schema_accepts_exact_aliases_for_one_account() {
        let mut value = metadata();
        value["routes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"runtime":"claude-code","account_id":23,"dispatch_units":6}));
        assert_eq!(parse(&value).unwrap().routes.len(), 2);
        assert!(rpc_limits(1).validate().is_ok());
    }

    #[test]
    fn shared_operator_schema_rejects_unknown_and_duplicate_fields_and_routes() {
        for field in [
            "quota_limit",
            "tokens",
            "credentials",
            "plan",
            "authority_id",
        ] {
            let mut value = metadata();
            value[field] = json!(100);
            assert!(parse(&value).is_err());
        }
        for extra in [
            json!({"runtime":"unknown","account_id":23,"dispatch_units":5}),
            json!({"runtime":"codex","account_id":24,"dispatch_units":5}),
            json!({"runtime":"grok","account_id":0,"dispatch_units":5}),
            json!({"runtime":"grok","account_id":23,"dispatch_units":0}),
        ] {
            let mut value = metadata();
            value["routes"].as_array_mut().unwrap().push(extra);
            assert!(parse(&value).is_err());
        }
        let raw = serde_json::to_string(&metadata()).unwrap();
        for (needle, replacement) in [
            (
                "\"schema_version\":1",
                "\"schema_version\":1,\"schema_version\":1",
            ),
            ("\"account_id\":23", "\"account_id\":23,\"account_id\":23"),
            (
                "\"authority_id\":7",
                "\"authority_id\":7,\"authority_id\":7",
            ),
            (
                "\"kind\":\"coordinator_local\"",
                "\"kind\":\"coordinator_local\",\"kind\":\"coordinator_local\"",
            ),
        ] {
            assert!(OperatorTrust::parse(raw.replace(needle, replacement).as_bytes()).is_err());
        }
        for object in ["authority", "transport"] {
            let mut value = metadata();
            value[object]["extra"] = json!(1);
            assert!(parse(&value).is_err());
        }
        let mut value = metadata();
        value["routes"][0]["token_units"] = json!(1);
        assert!(parse(&value).is_err());
    }

    #[test]
    fn shared_operator_schema_bounds_identity_timeout_version_and_size() {
        for (field, bad) in [
            ("schema_version", 2),
            ("host_id", 0),
            ("timeout_millis", 0),
            ("timeout_millis", 5001),
        ] {
            let mut value = metadata();
            value[field] = json!(bad);
            assert!(parse(&value).is_err());
        }
        for field in ["authority_id", "generation"] {
            let mut value = metadata();
            value["authority"][field] = json!(0);
            assert!(parse(&value).is_err());
        }
        for count in [0, MAX_ROUTES + 1] {
            let mut value = metadata();
            value["routes"] = json!(vec![value["routes"][0].clone(); count]);
            assert!(parse(&value).is_err());
        }
        let mut value = metadata();
        value["transport"]["directory"] = json!("relative");
        assert!(parse(&value).is_err());
        assert!(OperatorTrust::parse(&vec![b' '; MAX_TRUST_BYTES as usize + 1]).is_err());
        let error = OperatorTrust::parse(br#"{"password":"DO_NOT_ECHO"}"#)
            .unwrap_err()
            .to_string();
        assert!(!error.contains("DO_NOT_ECHO"));
    }

    #[test]
    fn shared_operator_ssh_schema_requires_explicit_pairing_metadata() {
        let mut value = metadata();
        value["transport"] = json!({"kind":"ssh", "registry":std::env::temp_dir().join("registry.json"),
            "owner_id":"test-owner", "peer_id":"authority-peer", "expected_generation":4,
            "host_key":"ssh-ed25519 FAKE_PUBLIC_KEY", "host":"example.invalid", "user":"quota", "port":22,
            "remote_root":"/srv/quota", "helper_path":"/usr/local/bin/quota-forced-command",
            "identity_file":std::env::temp_dir().join("fake-identity"), "ssh_binary":std::env::temp_dir().join("fake-ssh")});
        assert!(parse(&value).is_ok());
        for field in [
            "registry",
            "expected_generation",
            "host_key",
            "identity_file",
            "peer_id",
        ] {
            let mut missing = value.clone();
            missing["transport"].as_object_mut().unwrap().remove(field);
            assert!(parse(&missing).is_err());
        }
        value["transport"]["expected_generation"] = json!(0);
        assert!(parse(&value).is_err());
        value["transport"]["kind"] = json!("auto");
        assert!(parse(&value).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn shared_operator_loader_is_private_no_follow_bounded_and_never_provisions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = temp.path().join("trust.json");
        let mut value = metadata();
        value["transport"]["directory"] = json!(temp.path());
        let write = |path: &Path, bytes: &[u8]| {
            std::fs::write(path, bytes).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write(&path, &serde_json::to_vec(&value).unwrap());
        assert!(bind_operator_shared_accounts(&path).is_err());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 1);
        // Fake identity metadata only; no real quota, credential or connection.
        let snapshot = temp.path().join("peer-quota-authority.json");
        let bytes = br#"{"authority":{"authority_id":7,"generation":3}}"#;
        write(&snapshot, bytes);
        let guard = bind_operator_shared_accounts(&path).unwrap();
        assert!(crate::supervise::account_quota::capture()
            .unwrap()
            .is_some());
        {
            // The CLI installs this explicit empty binding on flag omission,
            // overriding the library's optional environment-based route source.
            let local_only = bind_shared_account_routes(Vec::new()).unwrap();
            assert!(crate::supervise::account_quota::capture()
                .unwrap()
                .is_none());
            drop(local_only);
        }
        assert!(crate::supervise::account_quota::capture()
            .unwrap()
            .is_some());
        drop(guard);
        assert_eq!(std::fs::read(&snapshot).unwrap(), bytes);
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 2);
        value["authority"]["generation"] = json!(4);
        write(&path, &serde_json::to_vec(&value).unwrap());
        assert!(bind_operator_shared_accounts(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(bind_operator_shared_accounts(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = temp.path().join("symlink.json");
        symlink(&path, &link).unwrap();
        assert!(read_private(&link, MAX_TRUST_BYTES).is_err());
        let ancestor = temp.path().join("alias");
        symlink(temp.path(), &ancestor).unwrap();
        assert!(read_private(&ancestor.join("trust.json"), MAX_TRUST_BYTES).is_err());
        let hard = temp.path().join("hard.json");
        std::fs::hard_link(&path, &hard).unwrap();
        assert!(read_private(&hard, MAX_TRUST_BYTES).is_err());
        let large = temp.path().join("large.json");
        write(&large, &vec![b' '; MAX_TRUST_BYTES as usize + 1]);
        assert!(read_private(&large, MAX_TRUST_BYTES).is_err());
        assert!(read_private(temp.path(), MAX_TRUST_BYTES).is_err());
    }

    #[cfg(not(unix))]
    #[test]
    fn shared_operator_loader_refuses_unsupported_platform_without_fallback() {
        let error = bind_operator_shared_accounts(Path::new("does-not-exist.json"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsupported platform"));
    }
}
