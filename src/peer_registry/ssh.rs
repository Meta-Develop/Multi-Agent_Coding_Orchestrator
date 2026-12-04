//! Bounded OpenSSH public-key wire parsing. No commands, sockets or secrets.

use super::{validate_endpoint, KeyAlgorithm, PeerError, PeerResult};

const MAX_KEY_LINE_BYTES: usize = 16 * 1024;
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Explicit formats avoid treating authorized_keys options or known_hosts
/// markers as public-key comments. Only a single literal host is supported.
#[derive(Clone, Copy)]
pub enum SshHostKeyMaterial<'a> {
    PublicKey(&'a str),
    KnownHostsLine(&'a str),
}

/// Validated public wire material. Input comments are discarded immediately.
/// Debug output contains only the derived algorithm and fingerprint.
#[derive(Clone, PartialEq, Eq)]
pub struct SshPublicKey {
    algorithm: KeyAlgorithm,
    fingerprint: String,
    openssh: String,
}

impl std::fmt::Debug for SshPublicKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SshPublicKey")
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl SshPublicKey {
    pub fn parse(line: &str) -> PeerResult<Self> {
        Self::parse_fields(&line_fields(line)?)
    }

    /// Reject hashed hosts, wildcards, comma lists, CA/revocation markers and
    /// additional lines rather than accidentally broadening their authority.
    pub fn parse_known_hosts_line(endpoint: &str, line: &str) -> PeerResult<Self> {
        let expected = host_token(endpoint)?;
        let fields = line_fields(line).map_err(|_| PeerError::InvalidKnownHostsLine)?;
        let host = fields.first().ok_or(PeerError::InvalidKnownHostsLine)?;
        if host.contains([',', '*', '?', '!', '|', '@']) {
            return Err(PeerError::InvalidKnownHostsLine);
        }
        if *host != expected {
            return Err(PeerError::EndpointMismatch);
        }
        Self::parse_fields(&fields[1..])
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn as_openssh(&self) -> &str {
        &self.openssh
    }

    fn parse_fields(fields: &[&str]) -> PeerResult<Self> {
        let [kind, encoded, comments @ ..] = fields else {
            return Err(PeerError::InvalidPublicKey);
        };
        let algorithm = match *kind {
            "ssh-ed25519" => KeyAlgorithm::Ed25519,
            "ecdsa-sha2-nistp256" => KeyAlgorithm::EcdsaP256,
            "ssh-rsa" => KeyAlgorithm::Rsa,
            _ => return Err(PeerError::InvalidAlgorithm),
        };
        // A second key must never be silently swallowed as a free-form comment,
        // including an unsupported/certificate/security-key algorithm.
        if comments.iter().any(|field| {
            field.starts_with("ssh-")
                || field.starts_with("ecdsa-")
                || field.starts_with("sk-")
                || field.starts_with("rsa-")
        }) {
            return Err(PeerError::InvalidPublicKey);
        }
        let wire = decode_base64(encoded)?;
        let mut remaining = wire.as_slice();
        if wire_string(&mut remaining)? != kind.as_bytes() {
            return Err(PeerError::InvalidPublicKey);
        }
        match algorithm {
            KeyAlgorithm::Ed25519 => {
                if wire_string(&mut remaining)?.len() != 32 {
                    return Err(PeerError::InvalidPublicKey);
                }
            }
            KeyAlgorithm::EcdsaP256 => {
                if wire_string(&mut remaining)? != b"nistp256" {
                    return Err(PeerError::InvalidPublicKey);
                }
                let point = wire_string(&mut remaining)?;
                if !valid_p256_point(point) {
                    return Err(PeerError::InvalidPublicKey);
                }
            }
            KeyAlgorithm::Rsa => {
                let exponent = positive_mpint(&mut remaining)?;
                let modulus = positive_mpint(&mut remaining)?;
                if (exponent.len() == 1 && exponent[0] < 3)
                    || exponent.last().is_none_or(|byte| byte & 1 == 0)
                    || modulus.last().is_none_or(|byte| byte & 1 == 0)
                {
                    return Err(PeerError::InvalidPublicKey);
                }
            }
            // Signature names are not OpenSSH public-key wire types.
            KeyAlgorithm::RsaSha256 | KeyAlgorithm::RsaSha512 => {
                return Err(PeerError::InvalidAlgorithm);
            }
        }
        if !remaining.is_empty() {
            return Err(PeerError::InvalidPublicKey);
        }
        let digest = crate::artifacts::state_auth::sha256_bytes(&wire);
        let fingerprint = format!("SHA256:{}", encode_base64(&digest));
        let mut canonical = encode_base64(&wire);
        while !canonical.len().is_multiple_of(4) {
            canonical.push('=');
        }
        Ok(Self {
            algorithm,
            fingerprint,
            openssh: format!("{kind} {canonical}"),
        })
    }
}

// Big-endian limbs, so array ordering agrees with unsigned integer ordering.
type P256Int = [u64; 4];
const P256_P: P256Int = [
    0xffffffff00000001,
    0x0000000000000000,
    0x00000000ffffffff,
    0xffffffffffffffff,
];
const P256_B: P256Int = [
    0x5ac635d8aa3a93e7,
    0xb3ebbd55769886bc,
    0x651d06b0cc53b0f6,
    0x3bce3c3e27d2604b,
];

fn valid_p256_point(point: &[u8]) -> bool {
    if point.len() != 65 || point[0] != 4 {
        return false;
    }
    let coordinate = |bytes: &[u8]| -> P256Int {
        std::array::from_fn(|index| {
            let mut limb = [0_u8; 8];
            limb.copy_from_slice(&bytes[index * 8..(index + 1) * 8]);
            u64::from_be_bytes(limb)
        })
    };
    let x = coordinate(&point[1..33]);
    let y = coordinate(&point[33..65]);
    if x >= P256_P || y >= P256_P {
        return false;
    }
    let x_cubed = p256_mul(p256_mul(x, x), x);
    let three_x = p256_add(p256_add(x, x), x);
    p256_mul(y, y) == p256_add(p256_sub(x_cubed, three_x), P256_B)
}

// All field operations take and return canonical residues less than p.
// The raw subtraction is used only when lhs >= rhs; each borrow is explicit.
fn p256_sub_integer(lhs: P256Int, rhs: P256Int) -> P256Int {
    let mut result = [0; 4];
    let mut borrow = false;
    for index in (0..4).rev() {
        let (word, first) = lhs[index].overflowing_sub(rhs[index]);
        let (word, second) = word.overflowing_sub(u64::from(borrow));
        result[index] = word;
        borrow = first || second;
    }
    debug_assert!(!borrow);
    result
}

fn p256_add(lhs: P256Int, rhs: P256Int) -> P256Int {
    // Compare before adding to avoid losing the 257th bit of lhs + rhs.
    let distance = p256_sub_integer(P256_P, rhs);
    if lhs >= distance {
        return p256_sub_integer(lhs, distance);
    }
    let mut result = [0; 4];
    let mut carry = 0_u128;
    for index in (0..4).rev() {
        let sum = u128::from(lhs[index]) + u128::from(rhs[index]) + carry;
        result[index] = sum as u64;
        carry = sum >> 64;
    }
    debug_assert_eq!(carry, 0);
    result
}

fn p256_sub(lhs: P256Int, rhs: P256Int) -> P256Int {
    if lhs >= rhs {
        p256_sub_integer(lhs, rhs)
    } else {
        p256_sub_integer(P256_P, p256_sub_integer(rhs, lhs))
    }
}

fn p256_mul(lhs: P256Int, rhs: P256Int) -> P256Int {
    // Bounded double-and-add avoids an overflowing 256-bit product entirely.
    // These are public coordinates; no private-key operation uses this code.
    let mut result = [0; 4];
    for limb in rhs {
        for bit in (0..64).rev() {
            result = p256_add(result, result);
            if (limb >> bit) & 1 != 0 {
                result = p256_add(result, lhs);
            }
        }
    }
    result
}

fn line_fields(line: &str) -> PeerResult<Vec<&str>> {
    if line.len() > MAX_KEY_LINE_BYTES {
        return Err(PeerError::InvalidPublicKey);
    }
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return Err(PeerError::InvalidPublicKey);
    }
    Ok(line.split_ascii_whitespace().collect())
}

pub(super) fn host_token(endpoint: &str) -> PeerResult<String> {
    validate_endpoint(endpoint)?;
    let url = url::Url::parse(endpoint).map_err(|_| PeerError::InvalidEndpoint)?;
    let host = match url.host().ok_or(PeerError::InvalidEndpoint)? {
        url::Host::Ipv6(ip) => ip.to_string(),
        host => host.to_string(),
    };
    let port = url.port().ok_or(PeerError::InvalidEndpoint)?;
    Ok(if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    })
}

fn wire_string<'a>(wire: &mut &'a [u8]) -> PeerResult<&'a [u8]> {
    let header = wire.get(..4).ok_or(PeerError::InvalidPublicKey)?;
    let length = u32::from_be_bytes(header.try_into().map_err(|_| PeerError::InvalidPublicKey)?);
    let length = usize::try_from(length).map_err(|_| PeerError::InvalidPublicKey)?;
    let body = &wire[4..];
    let value = body.get(..length).ok_or(PeerError::InvalidPublicKey)?;
    *wire = &body[length..];
    Ok(value)
}

fn positive_mpint<'a>(wire: &mut &'a [u8]) -> PeerResult<&'a [u8]> {
    let bytes = wire_string(wire)?;
    let Some(&first) = bytes.first() else {
        return Err(PeerError::InvalidPublicKey);
    };
    if first & 0x80 != 0 {
        return Err(PeerError::InvalidPublicKey);
    }
    if first == 0 {
        if bytes.get(1).is_none_or(|byte| byte & 0x80 == 0) {
            return Err(PeerError::InvalidPublicKey);
        }
        Ok(&bytes[1..])
    } else {
        Ok(bytes)
    }
}

fn decode_base64(encoded: &str) -> PeerResult<Vec<u8>> {
    let content = encoded.trim_end_matches('=');
    let padding = encoded.len() - content.len();
    if content.is_empty()
        || content.len() % 4 == 1
        || padding > 2
        || (padding > 0 && !encoded.len().is_multiple_of(4))
    {
        return Err(PeerError::InvalidPublicKey);
    }
    let mut decoded = Vec::with_capacity(content.len() * 3 / 4);
    let mut buffer = 0_u32;
    let mut bits = 0;
    for byte in content.bytes() {
        let value = BASE64
            .iter()
            .position(|&candidate| candidate == byte)
            .ok_or(PeerError::InvalidPublicKey)?;
        buffer = (buffer << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if buffer != 0 {
        return Err(PeerError::InvalidPublicKey);
    }
    Ok(decoded)
}

fn encode_base64(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let word = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            encoded.push(BASE64[((word >> shift) & 63) as usize] as char);
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8032 test-vector public key, encoded as an OpenSSH wire key. The
    // expected fingerprint is a fixed SHA-256 reference, not this parser's output.
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";
    const FINGERPRINT: &str = "SHA256:bbXpuKG6zhzdmnxq256TlqzFBzRl2f6OOg722cYNbU8";

    fn wire(fields: &[&[u8]]) -> Vec<u8> {
        let mut wire = Vec::new();
        for field in fields {
            wire.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
            wire.extend_from_slice(field);
        }
        wire
    }

    fn line(kind: &str, wire: &[u8]) -> String {
        format!("{kind} {}", encode_base64(wire))
    }

    fn p256_base_point() -> Vec<u8> {
        let point_hex = concat!(
            "04",
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        );
        (0..point_hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&point_hex[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn derives_openssh_sha256_from_wire_bytes_and_discards_comments() {
        let key = SshPublicKey::parse(&format!("  {KEY}\tprivate-comment-token\r\n")).unwrap();
        assert_eq!(key.fingerprint(), FINGERPRINT);
        assert_eq!(key.algorithm(), KeyAlgorithm::Ed25519);
        assert_eq!(key.as_openssh(), KEY);
        assert!(!format!("{key:?}").contains("private-comment-token"));
        let known = SshPublicKey::parse_known_hosts_line(
            "ssh://workstation.local:22",
            &format!("workstation.local {KEY} discarded"),
        )
        .unwrap();
        assert_eq!(known, key);
    }

    #[test]
    fn accepts_rsa_mpints_and_p256_wire_format_with_canonical_padding() {
        // Small public-only RSA wire fixture; signature/strength policy belongs
        // to OpenSSH and is not weakened by parsing the ssh-rsa key format.
        let rsa_wire = wire(&[b"ssh-rsa", &[17], &[0x0c, 0xa1]]);
        let unpadded = line("ssh-rsa", &rsa_wire);
        let rsa = SshPublicKey::parse(&unpadded).unwrap();
        assert_eq!(rsa.algorithm(), KeyAlgorithm::Rsa);
        assert_eq!(
            rsa.as_openssh().split_whitespace().nth(1).unwrap().len() % 4,
            0
        );
        assert_eq!(SshPublicKey::parse(rsa.as_openssh()).unwrap(), rsa);
        let point = p256_base_point();
        let ec = SshPublicKey::parse(&line(
            "ecdsa-sha2-nistp256",
            &wire(&[b"ecdsa-sha2-nistp256", b"nistp256", &point]),
        ))
        .unwrap();
        assert_eq!(ec.algorithm(), KeyAlgorithm::EcdsaP256);
        assert_eq!(SshPublicKey::parse(ec.as_openssh()).unwrap(), ec);
    }

    #[test]
    fn rejects_p256_zero_out_of_range_and_off_curve_points() {
        let mut zero = vec![0; 65];
        zero[0] = 4;
        let mut off_curve = p256_base_point();
        off_curve[64] += 1;
        let mut invalid = vec![zero, off_curve];
        let prime: Vec<u8> = P256_P.iter().flat_map(|limb| limb.to_be_bytes()).collect();
        for coordinate in [1..33, 33..65] {
            let mut at_prime = p256_base_point();
            at_prime[coordinate.clone()].copy_from_slice(&prime);
            invalid.push(at_prime);
            let mut maximum = p256_base_point();
            maximum[coordinate].fill(0xff);
            invalid.push(maximum);
        }
        for point in invalid {
            assert_eq!(
                SshPublicKey::parse(&line(
                    "ecdsa-sha2-nistp256",
                    &wire(&[b"ecdsa-sha2-nistp256", b"nistp256", &point]),
                )),
                Err(PeerError::InvalidPublicKey)
            );
        }
    }

    #[test]
    fn p256_field_arithmetic_reduces_carries_and_borrows_at_prime_boundary() {
        let zero = [0; 4];
        let one = [0, 0, 0, 1];
        let minus_one = [
            0xffffffff00000001,
            0,
            0x00000000ffffffff,
            0xfffffffffffffffe,
        ];
        let minus_two = [
            0xffffffff00000001,
            0,
            0x00000000ffffffff,
            0xfffffffffffffffd,
        ];
        assert_eq!(p256_add(minus_one, one), zero);
        assert_eq!(p256_add(minus_one, minus_one), minus_two);
        assert_eq!(p256_sub(zero, one), minus_one);
        assert_eq!(p256_mul(minus_one, minus_one), one);
        assert_eq!(p256_mul(minus_one, zero), zero);
    }

    #[test]
    fn resolves_legacy_rsa_signature_metadata_but_refuses_a_different_key_algorithm() {
        use crate::peer_registry::{PeerRegistry, SshHostKeyMaterial};

        let endpoint = "ssh://workstation.local:22";
        let rsa = SshPublicKey::parse(&line("ssh-rsa", &wire(&[b"ssh-rsa", &[17], &[0x0c, 0xa1]])))
            .unwrap();
        for algorithm in [
            KeyAlgorithm::Rsa,
            KeyAlgorithm::RsaSha256,
            KeyAlgorithm::RsaSha512,
        ] {
            let mut registry = PeerRegistry::new("alice").unwrap();
            registry
                .pair(
                    "workstation",
                    "Workstation",
                    endpoint,
                    algorithm,
                    rsa.fingerprint(),
                    100,
                )
                .unwrap();
            let material = registry
                .resolve_ssh_trust_material(
                    "workstation",
                    endpoint,
                    1,
                    SshHostKeyMaterial::PublicKey(rsa.as_openssh()),
                )
                .unwrap();
            assert_eq!(material.receipt().peer.key_algorithm, algorithm);
        }
        let mut registry = PeerRegistry::new("alice").unwrap();
        registry
            .pair(
                "workstation",
                "Workstation",
                endpoint,
                KeyAlgorithm::EcdsaP256,
                FINGERPRINT,
                100,
            )
            .unwrap();
        assert_eq!(
            registry.known_hosts_entry_for_peer("workstation", endpoint, 1, KEY),
            Err(PeerError::AlgorithmMismatch)
        );
    }

    #[test]
    fn rejects_unknown_truncated_mismatched_or_ambiguous_keys_without_echoing_input() {
        let valid_wire = decode_base64(KEY.split_whitespace().nth(1).unwrap()).unwrap();
        let mut trailing = valid_wire.clone();
        trailing.push(0);
        for input in [
            String::new(),
            "ssh-dss AAAA".to_string(),
            "rsa-sha2-512 AAAA".to_string(),
            "sk-ssh-ed25519@openssh.com AAAA".to_string(),
            "-----BEGIN OPENSSH PRIVATE KEY----- secret-token-value".to_string(),
            "ssh-ed25519 !!!".to_string(),
            format!("{KEY}\n{KEY}"),
            format!("{KEY} {KEY}"),
            format!("{KEY} ssh-unknown AAAA"),
            format!("{KEY}\n\n"),
            format!("{KEY}\0"),
            line("ssh-rsa", &valid_wire),
            line("ssh-ed25519", &valid_wire[..valid_wire.len() - 1]),
            line("ssh-ed25519", &trailing),
            line("ssh-ed25519", &wire(&[b"ssh-ed25519", &[1; 31]])),
            line("ssh-rsa", &wire(&[b"ssh-rsa", &[], &[3]])),
            line("ssh-rsa", &wire(&[b"ssh-rsa", &[0, 17], &[3]])),
            line("ssh-rsa", &wire(&[b"ssh-rsa", &[0x80], &[3]])),
            line("ssh-rsa", &wire(&[b"ssh-rsa", &[2], &[3]])),
            line(
                "ecdsa-sha2-nistp256",
                &wire(&[b"ecdsa-sha2-nistp256", b"nistp384", &[4; 65]]),
            ),
            line(
                "ecdsa-sha2-nistp256",
                &wire(&[b"ecdsa-sha2-nistp256", b"nistp256", &[2; 65]]),
            ),
            "x".repeat(MAX_KEY_LINE_BYTES + 1),
        ] {
            let error = SshPublicKey::parse(&input).unwrap_err();
            for diagnostic in [
                error.to_string(),
                format!("{error:?}"),
                serde_json::to_string(&error).unwrap(),
            ] {
                assert!(!diagnostic.contains("PRIVATE KEY"));
                assert!(!diagnostic.contains("secret-token-value"));
            }
        }
        for invalid in [
            "A", "AB", "AB==", "A===", "AA=", "AA===", "AAA==", "AAAA=", "AA-A", "AA_A", "AA A",
        ] {
            assert_eq!(decode_base64(invalid), Err(PeerError::InvalidPublicKey));
        }
    }

    #[test]
    fn known_hosts_requires_exact_single_host_and_port_including_ipv6() {
        for (endpoint, host) in [
            ("ssh://workstation.local:22", "workstation.local"),
            ("ssh://workstation.local:2222", "[workstation.local]:2222"),
            ("ssh://127.0.0.1:22", "127.0.0.1"),
            ("ssh://[::1]:22", "::1"),
            ("ssh://[::1]:2222", "[::1]:2222"),
        ] {
            let key =
                SshPublicKey::parse_known_hosts_line(endpoint, &format!("{host} {KEY}")).unwrap();
            assert_eq!(key.fingerprint(), FINGERPRINT);
        }
        for host in [
            "other.local",
            "[workstation.local]:2222",
            "*.local",
            "!workstation.local",
            "workstation.local,other.local",
            "|1|hash|hash",
            "@cert-authority",
            "@revoked",
        ] {
            assert!(SshPublicKey::parse_known_hosts_line(
                "ssh://workstation.local:22",
                &format!("{host} {KEY}")
            )
            .is_err());
        }
    }
}
