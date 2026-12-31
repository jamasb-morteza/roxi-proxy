//! Shared SSH host-key normalization, validation, and SHA-256 fingerprint helpers.
//! Accepts canonical `ssh-ed25519` and modern `ssh-rsa` (2048–4096 bits, used with
//! `rsa-sha2-512,rsa-sha2-256` only — never legacy SHA-1 `ssh-rsa` signatures).
use crate::providers::errors::ProviderError;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use ring::digest::{SHA256, digest};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshHostKeyAlgorithm {
    Ed25519,
    Rsa,
}

impl SshHostKeyAlgorithm {
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::Rsa => "ssh-rsa",
        }
    }

    /// Strict OpenSSH `HostKeyAlgorithms` option (no SHA-1).
    pub fn openssh_algorithms_option(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::Rsa => "rsa-sha2-512,rsa-sha2-256",
        }
    }
}

/// Normalize a pasted SSH host key or `ssh-keyscan`/`known_hosts` line to
/// `"<algorithm> <base64>"` (stripping optional leading host token and trailing comment).
pub fn normalize_ssh_host_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return String::new();
    }
    let parts: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    if parts.len() >= 2 && (parts[0] == "ssh-ed25519" || parts[0] == "ssh-rsa") {
        return format!("{} {}", parts[0], parts[1]);
    }
    if parts.len() >= 3 && (parts[1] == "ssh-ed25519" || parts[1] == "ssh-rsa") {
        return format!("{} {}", parts[1], parts[2]);
    }
    trimmed.to_owned()
}

fn read_ssh_string(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let rest = &input[4..];
    if rest.len() < len {
        return None;
    }
    Some((&rest[..len], &rest[len..]))
}

fn decode_ssh_public_key(
    key: &str,
    field: &'static str,
) -> Result<(SshHostKeyAlgorithm, Vec<u8>), ProviderError> {
    let (alg, encoded) = if let Some(rest) = key.strip_prefix("ssh-ed25519 ") {
        (SshHostKeyAlgorithm::Ed25519, rest)
    } else if let Some(rest) = key.strip_prefix("ssh-rsa ") {
        (SshHostKeyAlgorithm::Rsa, rest)
    } else {
        return Err(ProviderError::InvalidField(field));
    };
    if encoded.is_empty() || encoded.len() > 2048 {
        return Err(ProviderError::InvalidField(field));
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| ProviderError::InvalidField(field))?;
    if STANDARD.encode(&bytes) != encoded {
        return Err(ProviderError::InvalidField(field));
    }
    match alg {
        SshHostKeyAlgorithm::Ed25519 => {
            if bytes.len() != 51 || &bytes[..19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" {
                return Err(ProviderError::InvalidField(field));
            }
        }
        SshHostKeyAlgorithm::Rsa => {
            let (name, rest) = read_ssh_string(&bytes).ok_or(ProviderError::InvalidField(field))?;
            let (exp, rest) = read_ssh_string(rest).ok_or(ProviderError::InvalidField(field))?;
            let (modulus, tail) =
                read_ssh_string(rest).ok_or(ProviderError::InvalidField(field))?;
            if name != b"ssh-rsa" || !tail.is_empty() || exp.is_empty() || exp.len() > 8 {
                return Err(ProviderError::InvalidField(field));
            }
            // Reject even or trivial public exponent (< 3) and non-canonical leading zero.
            let last_exp = *exp.last().unwrap_or(&0);
            if last_exp & 1 == 0 || (exp.len() == 1 && last_exp < 3) {
                return Err(ProviderError::InvalidField(field));
            }
            if exp[0] == 0 && exp.len() > 1 && exp[1] & 0x80 == 0 {
                return Err(ProviderError::InvalidField(field));
            }
            // Enforce modern RSA modulus size: 2048..=4096 bits (stripping single sign byte).
            let mag = modulus.strip_prefix(&[0]).unwrap_or(modulus);
            if modulus.len() > 1 && modulus[0] == 0 && modulus[1] & 0x80 == 0 {
                return Err(ProviderError::InvalidField(field));
            }
            let bit_len = if let Some(&first) = mag.first() {
                mag.len() * 8 - first.leading_zeros() as usize
            } else {
                0
            };
            if !(2048..=4096).contains(&bit_len) {
                return Err(ProviderError::InvalidField(field));
            }
        }
    }
    Ok((alg, bytes))
}

pub fn validate_ssh_host_key(
    key: &str,
    field: &'static str,
) -> Result<SshHostKeyAlgorithm, ProviderError> {
    decode_ssh_public_key(key, field).map(|(alg, _)| alg)
}

/// Compute OpenSSH-compatible SHA-256 fingerprint (`SHA256:<unpadded-base64>`).
pub fn ssh_host_key_fingerprint_sha256(key: &str) -> Result<String, ProviderError> {
    let (_, bytes) = decode_ssh_public_key(key, "ssh_host_key")?;
    let hash = digest(&SHA256, &bytes);
    Ok(format!("SHA256:{}", STANDARD_NO_PAD.encode(hash.as_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsa_key(modulus_bytes: usize, exp: &[u8]) -> String {
        let mut raw = Vec::new();
        let name = b"ssh-rsa";
        raw.extend_from_slice(&(name.len() as u32).to_be_bytes());
        raw.extend_from_slice(name);
        raw.extend_from_slice(&(exp.len() as u32).to_be_bytes());
        raw.extend_from_slice(exp);
        let mut n = vec![0x80];
        n.resize(modulus_bytes, 0x01);
        let needs_sign = n[0] & 0x80 != 0;
        let mod_len = n.len() + usize::from(needs_sign);
        raw.extend_from_slice(&(mod_len as u32).to_be_bytes());
        if needs_sign {
            raw.push(0);
        }
        raw.extend_from_slice(&n);
        format!("ssh-rsa {}", STANDARD.encode(raw))
    }

    #[test]
    fn normalizes_and_validates_ed25519_and_modern_rsa() {
        let mut ed = Vec::with_capacity(51);
        ed.extend_from_slice(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20");
        ed.extend_from_slice(&[0x42; 32]);
        let ed_key = format!("ssh-ed25519 {}", STANDARD.encode(&ed));
        assert_eq!(
            validate_ssh_host_key(&ed_key, "ssh_host_key").unwrap(),
            SshHostKeyAlgorithm::Ed25519
        );
        assert_eq!(
            normalize_ssh_host_key(&format!("[1.2.3.4]:22 {ed_key} root@srv")),
            ed_key
        );
        assert!(
            ssh_host_key_fingerprint_sha256(&ed_key)
                .unwrap()
                .starts_with("SHA256:")
        );

        let rsa_3072 = rsa_key(384, &[0x01, 0x00, 0x01]);
        assert_eq!(
            validate_ssh_host_key(&rsa_3072, "ssh_host_key").unwrap(),
            SshHostKeyAlgorithm::Rsa
        );
        assert_eq!(
            normalize_ssh_host_key(&format!("[155.117.6.22]:9011 {rsa_3072}")),
            rsa_3072
        );
        assert_eq!(
            SshHostKeyAlgorithm::Rsa.openssh_algorithms_option(),
            "rsa-sha2-512,rsa-sha2-256"
        );

        // Weak 1024-bit RSA must be rejected.
        let rsa_1024 = rsa_key(128, &[0x01, 0x00, 0x01]);
        assert!(validate_ssh_host_key(&rsa_1024, "ssh_host_key").is_err());

        // Even exponent rejected.
        let rsa_even = rsa_key(256, &[0x02]);
        assert!(validate_ssh_host_key(&rsa_even, "ssh_host_key").is_err());
    }
}
