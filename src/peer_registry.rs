//! Explicit, owner-scoped trust metadata. No discovery, authentication, or network I/O.
//!
//! Fingerprints are OpenSSH SHA256 fingerprints (unpadded base64). Endpoints are
//! canonical `ssh://host:port` addresses without credentials or other URL fields.
//! Labels are public metadata: callers must never supply credentials as labels.
//! Unix persistence uses the existing no-follow, owner-private safe-state primitives.
//! Other platforms fail closed until those primitives can verify private ACLs;
//! a readonly flag is not a substitute for an owner-private Windows ACL.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf, str::FromStr};
use thiserror::Error;

mod ssh;
pub use ssh::{SshHostKeyMaterial, SshPublicKey};

#[cfg(unix)]
use crate::safe_state::{AtomicStateWriter, BoundedRegularReader, KernelStateLock, SafeRoot};

const SCHEMA_VERSION: u32 = 1;
const MAX_PEERS: usize = 1024;
const MAX_REGISTRY_BYTES: u64 = 1024 * 1024;

/// Deliberately contains no user-controlled text, paths, or parser error sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Error)]
#[serde(rename_all = "snake_case")]
pub enum PeerError {
    #[error("invalid peer or owner ID; use 1-64 lowercase ASCII letters, digits, '-' or '_', with alphanumeric ends")]
    InvalidId,
    #[error("invalid public display name; use 1-80 ASCII letters, digits, spaces, '.', '-' or '_', with alphanumeric ends")]
    InvalidDisplayName,
    #[error("invalid endpoint; use canonical ssh://host:port without credentials, path, query or fragment")]
    InvalidEndpoint,
    #[error("invalid fingerprint; supply an OpenSSH SHA256 fingerprint with 43 unpadded base64 characters")]
    InvalidFingerprint,
    #[error("unsupported key algorithm; use ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa, rsa-sha2-256 or rsa-sha2-512")]
    InvalidAlgorithm,
    #[error("invalid SSH public key; supply one supported OpenSSH public key with canonical base64 and complete wire fields")]
    InvalidPublicKey,
    #[error("invalid known_hosts entry; supply one literal host and one supported host key, without markers, hashes, patterns or host lists")]
    InvalidKnownHostsLine,
    #[error("owner mismatch; select the registry belonging to the requested owner")]
    OwnerMismatch,
    #[error("peer is already paired; explicitly rotate its key or unpair it before pairing again")]
    AlreadyPaired,
    #[error("peer is unpaired; verify its identity out of band and explicitly pair it first")]
    Unpaired,
    #[error("fingerprint mismatch; connection refused; verify the new key out of band, then explicitly rotate the paired key")]
    FingerprintMismatch,
    #[error("endpoint mismatch; connection refused; verify the endpoint out of band before explicitly unpairing and pairing again")]
    EndpointMismatch,
    #[error("key algorithm mismatch; connection refused; verify the key out of band before explicitly rotating it")]
    AlgorithmMismatch,
    #[error("stale key generation; list the paired peer and review its current generation before retrying rotation")]
    StaleGeneration,
    #[error("rotation requires a different fingerprint")]
    UnchangedKey,
    #[error("invalid timestamp; timestamps must be positive and rotation must not precede the last pairing or rotation")]
    InvalidTimestamp,
    #[error("key generation exhausted; explicitly unpair and pair the peer again")]
    GenerationExhausted,
    #[error("peer registry is invalid or exceeds its supported bounds; restore a trusted registry before retrying")]
    InvalidRegistry,
    #[error("peer registry capacity reached; unpair an unused peer first")]
    Capacity,
    #[error("registry storage is unavailable or unsafe; use an owner-owned 0700 directory and a single-link 0600 regular file without symlinks")]
    UnsafeStorage,
    #[error("owner-private registry persistence requires verified private ACL support, unavailable on this platform; no trust was read or written")]
    UnsupportedPlatform,
}

pub type PeerResult<T> = Result<T, PeerError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAlgorithm {
    #[serde(rename = "ssh-ed25519")]
    Ed25519,
    #[serde(rename = "ecdsa-sha2-nistp256")]
    EcdsaP256,
    /// RSA public-key wire format; this does not enable SHA-1 signatures.
    #[serde(rename = "ssh-rsa")]
    Rsa,
    #[serde(rename = "rsa-sha2-256")]
    RsaSha256,
    #[serde(rename = "rsa-sha2-512")]
    RsaSha512,
}

impl FromStr for KeyAlgorithm {
    type Err = PeerError;

    fn from_str(value: &str) -> PeerResult<Self> {
        match value {
            "ssh-ed25519" => Ok(Self::Ed25519),
            "ecdsa-sha2-nistp256" => Ok(Self::EcdsaP256),
            "ssh-rsa" => Ok(Self::Rsa),
            "rsa-sha2-256" => Ok(Self::RsaSha256),
            "rsa-sha2-512" => Ok(Self::RsaSha512),
            _ => Err(PeerError::InvalidAlgorithm),
        }
    }
}

/// The preceding public key binding, retained for the most recent transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyTransition {
    pub key_algorithm: KeyAlgorithm,
    pub key_fingerprint: String,
    pub key_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRecord {
    pub peer_id: String,
    pub display_name: String,
    pub endpoint: String,
    pub key_algorithm: KeyAlgorithm,
    pub key_fingerprint: String,
    /// Unix seconds supplied by the caller, allowing deterministic offline use.
    pub paired_at: u64,
    pub rotated_at: Option<u64>,
    pub key_generation: u64,
    pub previous_key: Option<KeyTransition>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerOperation {
    Pair,
    Unpair,
    Rotate,
    Verify,
}

/// A successful local metadata operation, never evidence of a live handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerReceipt {
    pub operation: PeerOperation,
    pub owner_id: String,
    pub peer: PeerRecord,
}

/// A checked local binding, not evidence of a completed SSH handshake. OpenSSH
/// must still authenticate possession of this pinned key during connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTrustMaterial {
    receipt: PeerReceipt,
    known_hosts_entry: String,
}

impl SshTrustMaterial {
    pub fn receipt(&self) -> &PeerReceipt {
        &self.receipt
    }

    /// Exactly one canonical entry, with no input comments or extra hosts.
    pub fn known_hosts_entry(&self) -> &str {
        &self.known_hosts_entry
    }
}

/// Private fields prevent bypassing validation through direct mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeerRegistry {
    schema_version: u32,
    owner_id: String,
    peers: BTreeMap<String, PeerRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistryDocument {
    schema_version: u32,
    owner_id: String,
    #[serde(deserialize_with = "deserialize_unique_peers")]
    peers: BTreeMap<String, PeerRecord>,
}

fn deserialize_unique_peers<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, PeerRecord>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct UniquePeers;

    impl<'de> serde::de::Visitor<'de> for UniquePeers {
        type Value = BTreeMap<String, PeerRecord>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a bounded map of unique paired peer IDs")
        }

        fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            let mut peers = BTreeMap::new();
            while let Some((id, peer)) = map.next_entry::<String, PeerRecord>()? {
                if peers.len() >= MAX_PEERS || peers.insert(id, peer).is_some() {
                    return Err(serde::de::Error::custom(
                        "duplicate or excessive peer entries",
                    ));
                }
            }
            Ok(peers)
        }
    }

    deserializer.deserialize_map(UniquePeers)
}

impl PeerRegistry {
    pub fn new(owner_id: &str) -> PeerResult<Self> {
        validate_id(owner_id)?;
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            owner_id: owner_id.to_owned(),
            peers: BTreeMap::new(),
        })
    }

    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    /// Returns only explicitly paired records, ordered by peer ID.
    pub fn list(&self) -> Vec<PeerRecord> {
        self.peers.values().cloned().collect()
    }

    /// Derive trust metadata from a public key approved out of band. Parsing a
    /// public key alone does not prove the remote party possesses its secret.
    pub fn pair_with_public_key(
        &mut self,
        peer_id: &str,
        display_name: &str,
        endpoint: &str,
        public_key: &str,
        paired_at: u64,
    ) -> PeerResult<PeerReceipt> {
        let key = SshPublicKey::parse(public_key)?;
        self.pair(
            peer_id,
            display_name,
            endpoint,
            key.algorithm(),
            key.fingerprint(),
            paired_at,
        )
    }

    pub fn rotate_with_public_key(
        &mut self,
        peer_id: &str,
        public_key: &str,
        expected_generation: u64,
        rotated_at: u64,
    ) -> PeerResult<PeerReceipt> {
        let key = SshPublicKey::parse(public_key)?;
        self.rotate_key(
            peer_id,
            key.algorithm(),
            key.fingerprint(),
            expected_generation,
            rotated_at,
        )
    }

    /// Resolve only a currently paired binding at the reviewed generation.
    /// Never discovers hosts, runs ssh-keygen, updates trust, or opens a socket.
    pub fn resolve_ssh_trust_material(
        &self,
        peer_id: &str,
        endpoint: &str,
        expected_generation: u64,
        material: SshHostKeyMaterial<'_>,
    ) -> PeerResult<SshTrustMaterial> {
        validate_id(peer_id)?;
        validate_endpoint(endpoint)?;
        let peer = self.peers.get(peer_id).ok_or(PeerError::Unpaired)?;
        if peer.endpoint != endpoint {
            return Err(PeerError::EndpointMismatch);
        }
        if peer.key_generation != expected_generation {
            return Err(PeerError::StaleGeneration);
        }
        let key = match material {
            SshHostKeyMaterial::PublicKey(line) => SshPublicKey::parse(line)?,
            SshHostKeyMaterial::KnownHostsLine(line) => {
                SshPublicKey::parse_known_hosts_line(endpoint, line)?
            }
        };
        // PR-1 recorded RSA signature algorithm names. All three RSA variants
        // describe the same ssh-rsa key blob; OpenSSH controls signature policy.
        let algorithm = match (peer.key_algorithm, key.algorithm()) {
            (KeyAlgorithm::RsaSha256 | KeyAlgorithm::RsaSha512, KeyAlgorithm::Rsa) => {
                peer.key_algorithm
            }
            (_, algorithm) => algorithm,
        };
        let receipt =
            self.verify_peer_connection(peer_id, endpoint, algorithm, key.fingerprint())?;
        Ok(SshTrustMaterial {
            receipt,
            known_hosts_entry: format!("{} {}\n", ssh::host_token(endpoint)?, key.as_openssh()),
        })
    }

    pub fn known_hosts_entry_for_peer(
        &self,
        peer_id: &str,
        endpoint: &str,
        expected_generation: u64,
        public_key: &str,
    ) -> PeerResult<String> {
        Ok(self
            .resolve_ssh_trust_material(
                peer_id,
                endpoint,
                expected_generation,
                SshHostKeyMaterial::PublicKey(public_key),
            )?
            .known_hosts_entry)
    }

    pub fn pair(
        &mut self,
        peer_id: &str,
        display_name: &str,
        endpoint: &str,
        key_algorithm: KeyAlgorithm,
        key_fingerprint: &str,
        paired_at: u64,
    ) -> PeerResult<PeerReceipt> {
        validate_connection(peer_id, endpoint, key_fingerprint)?;
        validate_display_name(display_name)?;
        if paired_at == 0 {
            return Err(PeerError::InvalidTimestamp);
        }
        if self.peers.contains_key(peer_id) {
            return Err(PeerError::AlreadyPaired);
        }
        if self.peers.len() >= MAX_PEERS {
            return Err(PeerError::Capacity);
        }
        let peer = PeerRecord {
            peer_id: peer_id.to_owned(),
            display_name: display_name.to_owned(),
            endpoint: endpoint.to_owned(),
            key_algorithm,
            key_fingerprint: key_fingerprint.to_owned(),
            paired_at,
            rotated_at: None,
            key_generation: 1,
            previous_key: None,
        };
        self.peers.insert(peer_id.to_owned(), peer.clone());
        Ok(self.receipt(PeerOperation::Pair, peer))
    }

    pub fn unpair(&mut self, peer_id: &str) -> PeerResult<PeerReceipt> {
        validate_id(peer_id)?;
        let peer = self.peers.remove(peer_id).ok_or(PeerError::Unpaired)?;
        Ok(self.receipt(PeerOperation::Unpair, peer))
    }

    /// Compare-and-swap generation prevents accidentally approving a stale rotation.
    pub fn rotate_key(
        &mut self,
        peer_id: &str,
        key_algorithm: KeyAlgorithm,
        key_fingerprint: &str,
        expected_generation: u64,
        rotated_at: u64,
    ) -> PeerResult<PeerReceipt> {
        validate_id(peer_id)?;
        validate_fingerprint(key_fingerprint)?;
        let peer = self.peers.get_mut(peer_id).ok_or(PeerError::Unpaired)?;
        if peer.key_generation != expected_generation {
            return Err(PeerError::StaleGeneration);
        }
        if peer.key_fingerprint == key_fingerprint {
            return Err(PeerError::UnchangedKey);
        }
        if rotated_at < peer.rotated_at.unwrap_or(peer.paired_at) {
            return Err(PeerError::InvalidTimestamp);
        }
        let generation = peer
            .key_generation
            .checked_add(1)
            .ok_or(PeerError::GenerationExhausted)?;
        peer.previous_key = Some(KeyTransition {
            key_algorithm: peer.key_algorithm,
            key_fingerprint: peer.key_fingerprint.clone(),
            key_generation: peer.key_generation,
        });
        peer.key_algorithm = key_algorithm;
        peer.key_fingerprint = key_fingerprint.to_owned();
        peer.key_generation = generation;
        peer.rotated_at = Some(rotated_at);
        let peer = peer.clone();
        Ok(self.receipt(PeerOperation::Rotate, peer))
    }

    /// Check a transport's observed public identity before authorizing any use.
    /// This never updates trust or opens a connection. A caller must obtain the
    /// observed values from its authenticated transport, not from this registry.
    pub fn verify_peer_connection(
        &self,
        peer_id: &str,
        endpoint: &str,
        key_algorithm: KeyAlgorithm,
        key_fingerprint: &str,
    ) -> PeerResult<PeerReceipt> {
        validate_connection(peer_id, endpoint, key_fingerprint)?;
        let peer = self.peers.get(peer_id).ok_or(PeerError::Unpaired)?;
        if peer.endpoint != endpoint {
            return Err(PeerError::EndpointMismatch);
        }
        if peer.key_fingerprint != key_fingerprint {
            return Err(PeerError::FingerprintMismatch);
        }
        if peer.key_algorithm != key_algorithm {
            return Err(PeerError::AlgorithmMismatch);
        }
        Ok(self.receipt(PeerOperation::Verify, peer.clone()))
    }

    fn receipt(&self, operation: PeerOperation, peer: PeerRecord) -> PeerReceipt {
        PeerReceipt {
            operation,
            owner_id: self.owner_id.clone(),
            peer,
        }
    }

    pub fn to_json(&self) -> PeerResult<Vec<u8>> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| PeerError::InvalidRegistry)?;
        if bytes.len() as u64 > MAX_REGISTRY_BYTES {
            return Err(PeerError::InvalidRegistry);
        }
        Ok(bytes)
    }

    /// Unknown fields and parser failures are sanitized so malicious JSON cannot
    /// echo private key material through serde diagnostics.
    pub fn from_json(bytes: &[u8], owner_id: &str) -> PeerResult<Self> {
        validate_id(owner_id)?;
        if bytes.len() as u64 > MAX_REGISTRY_BYTES {
            return Err(PeerError::InvalidRegistry);
        }
        let doc: RegistryDocument =
            serde_json::from_slice(bytes).map_err(|_| PeerError::InvalidRegistry)?;
        if doc.schema_version != SCHEMA_VERSION || doc.peers.len() > MAX_PEERS {
            return Err(PeerError::InvalidRegistry);
        }
        validate_id(&doc.owner_id)?;
        if doc.owner_id != owner_id {
            return Err(PeerError::OwnerMismatch);
        }
        for (id, peer) in &doc.peers {
            validate_connection(id, &peer.endpoint, &peer.key_fingerprint)?;
            validate_display_name(&peer.display_name)?;
            if id != &peer.peer_id || peer.paired_at == 0 {
                return Err(PeerError::InvalidRegistry);
            }
            match (&peer.previous_key, peer.rotated_at, peer.key_generation) {
                (None, None, 1) => {}
                (Some(previous), Some(at), generation)
                    if generation > 1
                        && previous.key_generation == generation - 1
                        && at >= peer.paired_at
                        && previous.key_fingerprint != peer.key_fingerprint =>
                {
                    validate_fingerprint(&previous.key_fingerprint)?;
                }
                _ => return Err(PeerError::InvalidRegistry),
            }
        }
        Ok(Self {
            schema_version: doc.schema_version,
            owner_id: doc.owner_id,
            peers: doc.peers,
        })
    }
}

fn validate_id(value: &str) -> PeerResult<()> {
    if !(1..=64).contains(&value.len())
        || !value.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        || !value.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
    {
        return Err(PeerError::InvalidId);
    }
    Ok(())
}

fn validate_display_name(value: &str) -> PeerResult<()> {
    if !(1..=80).contains(&value.len())
        || !value.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !value.ends_with(|c: char| c.is_ascii_alphanumeric())
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" .-_".contains(&b))
    {
        return Err(PeerError::InvalidDisplayName);
    }
    Ok(())
}

fn validate_fingerprint(value: &str) -> PeerResult<()> {
    const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digest = value
        .strip_prefix("SHA256:")
        .ok_or(PeerError::InvalidFingerprint)?;
    if digest.len() != 43 || !digest.bytes().all(|b| BASE64.contains(&b)) {
        return Err(PeerError::InvalidFingerprint);
    }
    // A 32-byte digest has two unused zero bits in the final base64 character.
    if !BASE64
        .iter()
        .step_by(4)
        .any(|b| Some(b) == digest.as_bytes().last())
    {
        return Err(PeerError::InvalidFingerprint);
    }
    Ok(())
}

fn validate_endpoint(value: &str) -> PeerResult<()> {
    if value.len() > 300 || !value.is_ascii() {
        return Err(PeerError::InvalidEndpoint);
    }
    let url = url::Url::parse(value).map_err(|_| PeerError::InvalidEndpoint)?;
    if url.scheme() != "ssh"
        || !url.username().is_empty()
        || url.password().is_some()
        || !url.path().is_empty()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(PeerError::InvalidEndpoint);
    }
    let host = url.host().ok_or(PeerError::InvalidEndpoint)?;
    let host_text = host.to_string();
    match host {
        url::Host::Domain(domain) => {
            if domain.len() > 253
                || !domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.starts_with(|c: char| c.is_ascii_alphanumeric())
                        && label.ends_with(|c: char| c.is_ascii_alphanumeric())
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
            {
                return Err(PeerError::InvalidEndpoint);
            }
            if domain.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                let ip = domain
                    .parse::<std::net::Ipv4Addr>()
                    .map_err(|_| PeerError::InvalidEndpoint)?;
                if ip.to_string() != domain
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                {
                    return Err(PeerError::InvalidEndpoint);
                }
            }
        }
        url::Host::Ipv4(ip) if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() => {
            return Err(PeerError::InvalidEndpoint);
        }
        url::Host::Ipv6(ip) if ip.is_unspecified() || ip.is_multicast() => {
            return Err(PeerError::InvalidEndpoint);
        }
        _ => {}
    }
    let port = url.port().ok_or(PeerError::InvalidEndpoint)?;
    if port == 0 || value != format!("ssh://{host_text}:{port}") {
        return Err(PeerError::InvalidEndpoint);
    }
    Ok(())
}

fn validate_connection(peer_id: &str, endpoint: &str, fingerprint: &str) -> PeerResult<()> {
    validate_id(peer_id)?;
    validate_endpoint(endpoint)?;
    validate_fingerprint(fingerprint)
}

/// Each operation reloads under a stable kernel lock, preventing lost updates
/// and stale snapshots from silently reintroducing an unpaired peer.
#[derive(Debug, Clone)]
pub struct PeerRegistryStore {
    path: PathBuf,
    owner_id: String,
}

impl PeerRegistryStore {
    pub fn new(path: impl Into<PathBuf>, owner_id: &str) -> PeerResult<Self> {
        validate_id(owner_id)?;
        let path = path.into();
        if path.file_name().is_none() {
            return Err(PeerError::UnsafeStorage);
        }
        Ok(Self {
            path,
            owner_id: owner_id.to_owned(),
        })
    }

    pub fn load(&self) -> PeerResult<PeerRegistry> {
        self.load_until(None)
    }

    pub(crate) fn load_until(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> PeerResult<PeerRegistry> {
        self.access_until(false, deadline, |registry| Ok(registry.clone()))
    }

    /// Check the current persisted binding while holding its registry lock.
    pub fn verify_peer_connection(
        &self,
        peer_id: &str,
        endpoint: &str,
        key_algorithm: KeyAlgorithm,
        key_fingerprint: &str,
    ) -> PeerResult<PeerReceipt> {
        self.access_until(false, None, |registry| {
            registry.verify_peer_connection(peer_id, endpoint, key_algorithm, key_fingerprint)
        })
    }

    /// Failed operations never replace the registry. Receipts must only be
    /// published after this method returns successfully (including persistence).
    pub fn update<T>(
        &self,
        operation: impl FnOnce(&mut PeerRegistry) -> PeerResult<T>,
    ) -> PeerResult<T> {
        self.access_until(true, None, operation)
    }

    #[cfg(unix)]
    fn access_until<T>(
        &self,
        write: bool,
        deadline: Option<std::time::Instant>,
        operation: impl FnOnce(&mut PeerRegistry) -> PeerResult<T>,
    ) -> PeerResult<T> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let name = self.path.file_name().ok_or(PeerError::UnsafeStorage)?;
        // Reserve a distinct lock namespace, including against a registry named
        // like another registry's lock. Never truncate or delete stable locks.
        if name.to_string_lossy().starts_with(".peer-lock-") {
            return Err(PeerError::UnsafeStorage);
        }
        let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty());
        let root = SafeRoot::open_or_create(parent.unwrap_or_else(|| std::path::Path::new(".")))
            .map_err(|_| PeerError::UnsafeStorage)?;
        let mut lock_name = std::ffi::OsString::from(".peer-lock-");
        lock_name.push(name);
        let lock = match deadline {
            Some(d) => {
                let Some(remaining) = d.checked_duration_since(std::time::Instant::now()) else {
                    return Err(PeerError::UnsafeStorage);
                };
                KernelStateLock::acquire_direct_with_timeout(
                    &root,
                    lock_name,
                    remaining.min(std::time::Duration::from_secs(5)),
                )
            }
            None => KernelStateLock::acquire_direct(&root, lock_name),
        }
        .map_err(|_| PeerError::UnsafeStorage)?;
        let mut registry = if root
            .direct_child_exists(name)
            .map_err(|_| PeerError::UnsafeStorage)?
        {
            // This read validates the opened descriptor, not just path metadata.
            let bytes = BoundedRegularReader::read_tree_no_follow_validated(
                root.path().join(name),
                MAX_REGISTRY_BYTES,
                |metadata| {
                    if metadata.permissions().mode() & 0o7777 != 0o600
                        // SAFETY: geteuid has no prerequisites or side effects.
                        || metadata.uid() != unsafe { libc::geteuid() }
                    {
                        anyhow::bail!("registry must be current-user-owned with mode 0600");
                    }
                    Ok(())
                },
            )
            .map_err(|_| PeerError::UnsafeStorage)?;
            PeerRegistry::from_json(&bytes, &self.owner_id)?
        } else {
            PeerRegistry::new(&self.owner_id)?
        };
        lock.verify_direct_binding(&root)
            .map_err(|_| PeerError::UnsafeStorage)?;
        let result = operation(&mut registry)?;
        // Reject callbacks replacing the registry with another owner's data.
        if registry.owner_id != self.owner_id {
            return Err(PeerError::OwnerMismatch);
        }
        if write {
            AtomicStateWriter::write_direct_fenced(&root, name, &registry.to_json()?, || {
                lock.verify_direct_binding(&root)
            })
            .map_err(|_| PeerError::UnsafeStorage)?;
        }
        lock.verify_direct_binding(&root)
            .map_err(|_| PeerError::UnsafeStorage)?;
        Ok(result)
    }

    #[cfg(not(unix))]
    fn access_until<T>(
        &self,
        _write: bool,
        deadline: Option<std::time::Instant>,
        _operation: impl FnOnce(&mut PeerRegistry) -> PeerResult<T>,
    ) -> PeerResult<T> {
        // Keep the full API portable without claiming that std's readonly flag
        // validates Windows ownership, ACLs, junctions or reparse points.
        let _ = (&self.path, &self.owner_id);
        let _ = deadline;
        Err(PeerError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENDPOINT: &str = "ssh://workstation.local:22";
    const ALGORITHM: KeyAlgorithm = KeyAlgorithm::Ed25519;
    const PUBLIC_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";
    const ROTATED_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID1AF8PoQ4lakrcKp00bfrycmCzPLsSWjMDNVfEq9GYM";

    #[test]
    fn public_key_pairing_resolution_and_rotation_bind_fingerprint_and_generation() {
        let mut registry = PeerRegistry::new("alice").unwrap();
        assert_eq!(
            registry.known_hosts_entry_for_peer("workstation", ENDPOINT, 1, PUBLIC_KEY),
            Err(PeerError::Unpaired)
        );
        let paired = registry
            .pair_with_public_key("workstation", "Workstation", ENDPOINT, PUBLIC_KEY, 100)
            .unwrap();
        assert_eq!(
            paired.peer.key_fingerprint,
            "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8"
        );
        assert_eq!(
            registry
                .known_hosts_entry_for_peer("workstation", ENDPOINT, 1, PUBLIC_KEY)
                .unwrap(),
            format!("workstation.local {PUBLIC_KEY}\n")
        );
        let before = registry.clone();
        assert_eq!(
            registry.known_hosts_entry_for_peer("workstation", ENDPOINT, 1, ROTATED_KEY),
            Err(PeerError::FingerprintMismatch)
        );
        assert_eq!(
            registry.known_hosts_entry_for_peer(
                "workstation",
                "ssh://workstation.local:2222",
                1,
                PUBLIC_KEY
            ),
            Err(PeerError::EndpointMismatch)
        );
        assert_eq!(
            registry.known_hosts_entry_for_peer("workstation", ENDPOINT, 2, PUBLIC_KEY),
            Err(PeerError::StaleGeneration)
        );
        assert_eq!(registry, before);
        let receipt = registry
            .rotate_with_public_key("workstation", ROTATED_KEY, 1, 200)
            .unwrap();
        assert_eq!(receipt.peer.key_generation, 2);
        assert_eq!(
            receipt.peer.key_fingerprint,
            "SHA256:F34nin7tcaYH6WR5LSWSfj6weFBPfBpuyUUoPFP9YjA"
        );
        assert_eq!(
            registry.known_hosts_entry_for_peer("workstation", ENDPOINT, 2, PUBLIC_KEY),
            Err(PeerError::FingerprintMismatch)
        );
        assert_eq!(
            registry.rotate_with_public_key("workstation", PUBLIC_KEY, 1, 300),
            Err(PeerError::StaleGeneration)
        );
        let material = registry
            .resolve_ssh_trust_material(
                "workstation",
                ENDPOINT,
                2,
                SshHostKeyMaterial::KnownHostsLine(&format!(
                    "workstation.local {ROTATED_KEY} comment"
                )),
            )
            .unwrap();
        assert_eq!(material.receipt().peer, receipt.peer);
        assert_eq!(
            material.known_hosts_entry(),
            format!("workstation.local {ROTATED_KEY}\n")
        );
        registry.unpair("workstation").unwrap();
        assert_eq!(
            registry.known_hosts_entry_for_peer("workstation", ENDPOINT, 2, ROTATED_KEY),
            Err(PeerError::Unpaired)
        );
    }

    #[test]
    fn public_key_comments_and_rejected_private_material_never_enter_registry_or_receipts() {
        let secret = "-----BEGIN OPENSSH PRIVATE KEY----- secret-token-value";
        let mut registry = PeerRegistry::new("alice").unwrap();
        let receipt = registry
            .pair_with_public_key(
                "workstation",
                "Workstation",
                ENDPOINT,
                &format!("{PUBLIC_KEY} {secret}"),
                100,
            )
            .unwrap();
        let before = registry.clone();
        let pair_error = registry
            .pair_with_public_key("other", "Other", ENDPOINT, secret, 100)
            .unwrap_err();
        let rotate_error = registry
            .rotate_with_public_key("workstation", secret, 1, 200)
            .unwrap_err();
        assert_eq!(registry, before);
        for output in [
            String::from_utf8(registry.to_json().unwrap()).unwrap(),
            serde_json::to_string(&receipt).unwrap(),
            format!("{registry:?} {receipt:?} {pair_error:?} {rotate_error:?}"),
            pair_error.to_string(),
            rotate_error.to_string(),
        ] {
            assert!(!output.contains("PRIVATE KEY"));
            assert!(!output.contains("secret-token-value"));
            assert!(!output.contains(PUBLIC_KEY));
        }
    }

    fn fingerprint(last: char) -> String {
        format!("SHA256:{}{last}", "A".repeat(42))
    }

    fn pair(registry: &mut PeerRegistry) -> PeerReceipt {
        registry
            .pair(
                "workstation",
                "Workstation",
                ENDPOINT,
                ALGORITHM,
                &fingerprint('A'),
                100,
            )
            .unwrap()
    }

    #[test]
    fn explicit_pair_list_and_unpair_are_deterministic_and_never_auto_trust() {
        let mut registry = PeerRegistry::new("alice").unwrap();
        assert!(registry.list().is_empty());
        let before = registry.clone();
        assert_eq!(
            registry.verify_peer_connection("workstation", ENDPOINT, ALGORITHM, &fingerprint('A')),
            Err(PeerError::Unpaired)
        );
        assert_eq!(registry, before);
        let receipt = pair(&mut registry);
        assert_eq!(receipt.operation, PeerOperation::Pair);
        assert_eq!(receipt.owner_id, "alice");
        assert_eq!(receipt.peer.key_generation, 1);
        assert_eq!(registry.list(), vec![receipt.peer.clone()]);
        assert_eq!(
            registry
                .verify_peer_connection("workstation", ENDPOINT, ALGORITHM, &fingerprint('A'))
                .unwrap()
                .operation,
            PeerOperation::Verify
        );
        assert_eq!(
            registry.pair(
                "workstation",
                "Replacement",
                ENDPOINT,
                ALGORITHM,
                &fingerprint('E'),
                101
            ),
            Err(PeerError::AlreadyPaired)
        );
        assert_eq!(registry.unpair("workstation").unwrap().peer, receipt.peer);
        assert!(registry.list().is_empty());
        assert_eq!(registry.unpair("workstation"), Err(PeerError::Unpaired));
        assert_eq!(
            registry.verify_peer_connection("workstation", ENDPOINT, ALGORITHM, &fingerprint('A')),
            Err(PeerError::Unpaired)
        );
    }

    #[test]
    fn mismatches_fail_closed_with_actionable_reasons_and_no_trust_changes() {
        let mut registry = PeerRegistry::new("alice").unwrap();
        pair(&mut registry);
        let before = registry.clone();
        let error = registry
            .verify_peer_connection("workstation", ENDPOINT, ALGORITHM, &fingerprint('E'))
            .unwrap_err();
        assert_eq!(error, PeerError::FingerprintMismatch);
        assert!(error.to_string().contains("out of band"));
        assert!(error.to_string().contains("rotate"));
        assert_eq!(
            registry.verify_peer_connection(
                "workstation",
                "ssh://other.local:22",
                ALGORITHM,
                &fingerprint('A'),
            ),
            Err(PeerError::EndpointMismatch)
        );
        assert_eq!(
            registry.verify_peer_connection(
                "workstation",
                ENDPOINT,
                KeyAlgorithm::RsaSha512,
                &fingerprint('A'),
            ),
            Err(PeerError::AlgorithmMismatch)
        );
        assert_eq!(registry, before);
    }

    #[test]
    fn rotation_bumps_generation_preserves_previous_binding_and_invalidates_old_key() {
        let mut registry = PeerRegistry::new("alice").unwrap();
        let original = pair(&mut registry).peer;
        let receipt = registry
            .rotate_key(
                "workstation",
                KeyAlgorithm::EcdsaP256,
                &fingerprint('E'),
                1,
                200,
            )
            .unwrap();
        assert_eq!(receipt.operation, PeerOperation::Rotate);
        assert_eq!(receipt.peer.paired_at, 100);
        assert_eq!(receipt.peer.rotated_at, Some(200));
        assert_eq!(receipt.peer.key_generation, 2);
        assert_eq!(
            receipt.peer.previous_key,
            Some(KeyTransition {
                key_algorithm: original.key_algorithm,
                key_fingerprint: original.key_fingerprint,
                key_generation: 1,
            })
        );
        assert_eq!(
            registry.verify_peer_connection("workstation", ENDPOINT, ALGORITHM, &fingerprint('A'),),
            Err(PeerError::FingerprintMismatch)
        );
        registry
            .verify_peer_connection(
                "workstation",
                ENDPOINT,
                KeyAlgorithm::EcdsaP256,
                &fingerprint('E'),
            )
            .unwrap();
        let before = registry.clone();
        assert_eq!(
            registry.rotate_key("workstation", ALGORITHM, &fingerprint('I'), 1, 300,),
            Err(PeerError::StaleGeneration)
        );
        assert_eq!(
            registry.rotate_key("workstation", ALGORITHM, &fingerprint('I'), 2, 199,),
            Err(PeerError::InvalidTimestamp)
        );
        assert_eq!(
            registry.rotate_key("workstation", ALGORITHM, &fingerprint('E'), 2, 300,),
            Err(PeerError::UnchangedKey)
        );
        assert_eq!(
            registry.rotate_key("unknown", ALGORITHM, &fingerprint('I'), 1, 300,),
            Err(PeerError::Unpaired)
        );
        assert_eq!(registry, before);
        let next = registry
            .rotate_key("workstation", ALGORITHM, &fingerprint('I'), 2, 300)
            .unwrap();
        assert_eq!(next.peer.key_generation, 3);
        assert_eq!(
            next.peer.previous_key.unwrap().key_fingerprint,
            fingerprint('E')
        );
        let bytes = registry.to_json().unwrap();
        assert_eq!(PeerRegistry::from_json(&bytes, "alice").unwrap(), registry);
    }

    #[test]
    fn rejects_noncanonical_or_unsafe_connection_metadata() {
        let mut registry = PeerRegistry::new("alice").unwrap();
        for id in [
            "",
            ".",
            "..",
            "../peer",
            "Peer",
            "peer/host",
            "-peer",
            "peer-",
            "peer\n",
        ] {
            assert_eq!(
                registry.pair(id, "Peer", ENDPOINT, ALGORITHM, &fingerprint('A'), 1),
                Err(PeerError::InvalidId)
            );
            assert_eq!(registry.unpair(id), Err(PeerError::InvalidId));
            assert_eq!(
                registry.verify_peer_connection(id, ENDPOINT, ALGORITHM, &fingerprint('A')),
                Err(PeerError::InvalidId)
            );
        }
        for endpoint in [
            "workstation.local:22",
            "http://workstation.local:22",
            "ssh://user@host:22",
            "ssh://user:password@host:22",
            "ssh://host:22/",
            "ssh://host:22/path",
            "ssh://host:22?token=value",
            "ssh://host:22#fragment",
            "ssh://HOST:22",
            "ssh://host:022",
            "ssh://host",
            "ssh://host:0",
            "ssh://../:22",
            "ssh://host.:22",
            "ssh://%68ost:22",
            "ssh://host:22\n",
            "ssh://0.0.0.0:22",
            "ssh://127.000.0.1:22",
            "ssh://[::]:22",
        ] {
            assert_eq!(
                validate_endpoint(endpoint),
                Err(PeerError::InvalidEndpoint),
                "{endpoint}"
            );
        }
        for endpoint in [ENDPOINT, "ssh://127.0.0.1:2222", "ssh://[::1]:22"] {
            validate_endpoint(endpoint).unwrap();
        }
        for value in [
            "",
            "SHA256:secret",
            "sha256:abc",
            "-----BEGIN PRIVATE KEY-----",
        ] {
            assert_eq!(
                validate_fingerprint(value),
                Err(PeerError::InvalidFingerprint)
            );
        }
        assert_eq!(
            validate_fingerprint(&fingerprint('B')),
            Err(PeerError::InvalidFingerprint)
        );
        assert_eq!(
            validate_fingerprint(&format!("{}=", fingerprint('A'))),
            Err(PeerError::InvalidFingerprint)
        );
        assert!(registry.list().is_empty());
    }

    #[test]
    fn bounded_strict_json_roundtrip_and_owner_scope() {
        let mut registry = PeerRegistry::new("alice").unwrap();
        pair(&mut registry);
        let bytes = registry.to_json().unwrap();
        assert_eq!(PeerRegistry::from_json(&bytes, "alice").unwrap(), registry);
        assert_eq!(
            PeerRegistry::from_json(&bytes, "bob"),
            Err(PeerError::OwnerMismatch)
        );
        let record = serde_json::to_string(&registry.list()[0]).unwrap();
        let duplicate = format!(
            "{{\"schema_version\":1,\"owner_id\":\"alice\",\"peers\":{{\"workstation\":{record},\"workstation\":{record}}}}}"
        );
        assert_eq!(
            PeerRegistry::from_json(duplicate.as_bytes(), "alice"),
            Err(PeerError::InvalidRegistry)
        );
        let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for field in ["schema_version", "owner_id", "peers"] {
            let mut invalid = document.clone();
            invalid.as_object_mut().unwrap().remove(field);
            assert!(
                PeerRegistry::from_json(&serde_json::to_vec(&invalid).unwrap(), "alice").is_err()
            );
        }
        for (field, value) in [
            ("peer_id", serde_json::json!("other")),
            ("key_generation", serde_json::json!(0)),
            ("rotated_at", serde_json::json!(100)),
            ("paired_at", serde_json::json!(0)),
            ("endpoint", serde_json::json!("ssh://host:22?token=secret")),
            ("key_algorithm", serde_json::json!("unknown")),
        ] {
            let mut invalid = document.clone();
            invalid["peers"]["workstation"][field] = value;
            assert!(
                PeerRegistry::from_json(&serde_json::to_vec(&invalid).unwrap(), "alice").is_err()
            );
        }
        assert_eq!(
            PeerRegistry::from_json(&vec![b' '; MAX_REGISTRY_BYTES as usize + 1], "alice"),
            Err(PeerError::InvalidRegistry)
        );
    }

    #[test]
    fn serialized_registries_receipts_and_refusals_never_include_raw_auth_material() {
        let secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-token-value\n-----END OPENSSH PRIVATE KEY-----";
        let mut registry = PeerRegistry::new("alice").unwrap();
        let receipt = pair(&mut registry);
        let mut outputs = vec![
            String::from_utf8(registry.to_json().unwrap()).unwrap(),
            serde_json::to_string(&receipt).unwrap(),
        ];
        let invalid_inputs = [
            registry
                .pair(secret, "Peer", ENDPOINT, ALGORITHM, &fingerprint('A'), 1)
                .unwrap_err(),
            registry
                .pair("peer", secret, ENDPOINT, ALGORITHM, &fingerprint('A'), 1)
                .unwrap_err(),
            registry
                .pair("peer", "Peer", secret, ALGORITHM, &fingerprint('A'), 1)
                .unwrap_err(),
            registry
                .pair("peer", "Peer", ENDPOINT, ALGORITHM, secret, 1)
                .unwrap_err(),
            KeyAlgorithm::from_str(secret).unwrap_err(),
        ];
        for error in invalid_inputs {
            outputs.push(error.to_string());
            outputs.push(format!("{error:?}"));
            outputs.push(serde_json::to_string(&error).unwrap());
        }
        outputs.push(
            serde_json::to_string(
                &registry
                    .verify_peer_connection("workstation", ENDPOINT, ALGORITHM, &fingerprint('A'))
                    .unwrap(),
            )
            .unwrap(),
        );
        outputs.push(
            serde_json::to_string(
                &registry
                    .rotate_key("workstation", ALGORITHM, &fingerprint('E'), 1, 200)
                    .unwrap(),
            )
            .unwrap(),
        );
        outputs.push(serde_json::to_string(&registry.unpair("workstation").unwrap()).unwrap());
        for field in ["private_key", "token", secret] {
            let mut document = serde_json::to_value(&registry).unwrap();
            document[field] = serde_json::json!(secret);
            let error = PeerRegistry::from_json(&serde_json::to_vec(&document).unwrap(), "alice")
                .unwrap_err();
            outputs.push(error.to_string());
        }
        for output in outputs {
            for forbidden in ["PRIVATE KEY", "secret-token-value", "private_key", "token"] {
                assert!(
                    !output.contains(forbidden),
                    "authentication material escaped validation"
                );
            }
        }
    }

    #[cfg(unix)]
    fn store_fixture() -> (tempfile::TempDir, PathBuf, PeerRegistryStore) {
        let temp = tempfile::tempdir().unwrap();
        // macOS's system temp location may itself be a symlink. Resolve the
        // trusted fixture root before exercising explicit no-follow paths.
        let path = temp
            .path()
            .canonicalize()
            .unwrap()
            .join("private")
            .join("peers.json");
        let store = PeerRegistryStore::new(&path, "alice").unwrap();
        (temp, path, store)
    }

    #[test]
    #[cfg(unix)]
    fn persistence_is_private_atomic_and_reloads_before_each_update() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let (_temp, path, store) = store_fixture();
        assert!(store.load().unwrap().list().is_empty());
        store.update(|registry| Ok(pair(registry))).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let stale_snapshot = store.load().unwrap();
        let other = PeerRegistryStore::new(&path, "alice").unwrap();
        other
            .update(|registry| {
                registry.rotate_key("workstation", ALGORITHM, &fingerprint('E'), 1, 200)
            })
            .unwrap();
        let committed = fs::read(&path).unwrap();
        assert_eq!(
            store.update(|registry| registry.rotate_key(
                "workstation",
                ALGORITHM,
                &fingerprint('I'),
                1,
                300,
            )),
            Err(PeerError::StaleGeneration)
        );
        assert_eq!(fs::read(&path).unwrap(), committed);
        assert_eq!(stale_snapshot.list()[0].key_generation, 1);
        assert_eq!(store.load().unwrap().list()[0].key_generation, 2);
        assert_eq!(
            store.verify_peer_connection("workstation", ENDPOINT, ALGORITHM, &fingerprint('A')),
            Err(PeerError::FingerprintMismatch)
        );
        assert_eq!(
            PeerRegistryStore::new(path, "bob").unwrap().load(),
            Err(PeerError::OwnerMismatch)
        );
        other
            .update(|registry| registry.unpair("workstation"))
            .unwrap();
        assert!(store.load().unwrap().list().is_empty());
        assert_eq!(
            store.verify_peer_connection("workstation", ENDPOINT, ALGORITHM, &fingerprint('E')),
            Err(PeerError::Unpaired)
        );
        assert_eq!(
            store.update(|registry| {
                *registry = PeerRegistry::new("bob")?;
                Ok(())
            }),
            Err(PeerError::OwnerMismatch)
        );
        assert!(store.load().unwrap().list().is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn rejects_unsafe_registry_permissions_without_repairing_or_overwriting() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let (_temp, path, store) = store_fixture();
        store.update(|registry| Ok(pair(registry))).unwrap();
        let original = fs::read(&path).unwrap();
        for mode in [0o640, 0o644, 0o660, 0o666, 0o4600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(store.load(), Err(PeerError::UnsafeStorage));
            assert_eq!(
                store.update(|registry| registry.unpair("workstation")),
                Err(PeerError::UnsafeStorage)
            );
            assert_eq!(fs::read(&path).unwrap(), original);
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
                mode
            );
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        for mode in [0o750, 0o755, 0o777] {
            fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(store.load(), Err(PeerError::UnsafeStorage));
        }
    }

    #[test]
    #[cfg(unix)]
    fn rejects_symlinked_registry_parent_lock_and_hardlinked_registry() {
        use std::{fs, os::unix::fs::symlink};

        let (_temp, path, store) = store_fixture();
        store.update(|registry| Ok(pair(registry))).unwrap();
        let original = fs::read(&path).unwrap();
        let target = path.with_file_name("original.json");
        fs::rename(&path, &target).unwrap();
        symlink(&target, &path).unwrap();
        assert_eq!(store.load(), Err(PeerError::UnsafeStorage));
        assert_eq!(
            store.update(|registry| registry.unpair("workstation")),
            Err(PeerError::UnsafeStorage)
        );
        assert_eq!(fs::read(&target).unwrap(), original);
        fs::remove_file(&path).unwrap();
        fs::hard_link(&target, &path).unwrap();
        assert_eq!(store.load(), Err(PeerError::UnsafeStorage));
        fs::remove_file(&path).unwrap();
        symlink(path.with_file_name("absent.json"), &path).unwrap();
        assert_eq!(store.load(), Err(PeerError::UnsafeStorage));
        let parent_link = path.parent().unwrap().with_file_name("linked");
        symlink(path.parent().unwrap(), &parent_link).unwrap();
        assert_eq!(
            PeerRegistryStore::new(parent_link.join("peers.json"), "alice")
                .unwrap()
                .load(),
            Err(PeerError::UnsafeStorage)
        );
        fs::remove_file(&path).unwrap();
        fs::rename(target, &path).unwrap();
        let lock_path = path.with_file_name(".peer-lock-peers.json");
        fs::remove_file(&lock_path).unwrap();
        symlink(&path, lock_path).unwrap();
        assert_eq!(store.load(), Err(PeerError::UnsafeStorage));
        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[test]
    #[cfg(not(unix))]
    fn persistence_fails_closed_without_claiming_unverified_private_acls() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("private").join("peers.json");
        let store = PeerRegistryStore::new(&path, "alice").unwrap();
        assert_eq!(store.load(), Err(PeerError::UnsupportedPlatform));
        assert_eq!(
            store.update(|registry| Ok(pair(registry))),
            Err(PeerError::UnsupportedPlatform)
        );
        assert!(!path.parent().unwrap().exists());
    }
}
