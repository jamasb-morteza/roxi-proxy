//! Read-only SSH host-key discovery via fixed root-owned `/usr/bin/ssh-keyscan`.
//! Prefers `ssh-ed25519` over modern `ssh-rsa` (2048–4096 bits), computes the
//! OpenSSH SHA-256 fingerprint, and checks `~/.ssh/known_hosts` read-only so
//! non-technical users can confirm a server's identity with one click.
use crate::providers::{
    dto::SshHostKeyDiscovery,
    errors::ProviderError,
    models::{
        Destination, SshHostKeyAlgorithm, normalize_ssh_host_key, ssh_host_key_fingerprint_sha256,
        validate_ssh_host_key,
    },
};
use std::{
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const MAX_KEYSCAN_BYTES: u64 = 64 * 1024;
const MAX_KNOWN_HOSTS_BYTES: u64 = 1024 * 1024;

fn trusted_system_tool(path: &Path) -> Result<(), ProviderError> {
    for ancestor in path.ancestors() {
        let meta =
            fs::symlink_metadata(ancestor).map_err(|_| ProviderError::UnsupportedProvider)?;
        if meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || if ancestor == path {
                !meta.is_file() || meta.mode() & 0o7111 != 0o111
            } else {
                !meta.is_dir()
            }
        {
            return Err(ProviderError::UnsupportedProvider);
        }
    }
    Ok(())
}

fn known_hosts_contains(home: Option<&Path>, host: &str, port: u16, key: &str) -> bool {
    let Some(home) = home else {
        return false;
    };
    let path = home.join(".ssh").join("known_hosts");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_KNOWN_HOSTS_BYTES {
        return false;
    }
    let Ok(mut file) = fs::File::open(&path) else {
        return false;
    };
    let mut text = String::new();
    if file
        .by_ref()
        .take(MAX_KNOWN_HOSTS_BYTES + 1)
        .read_to_string(&mut text)
        .is_err()
    {
        return false;
    }
    let target_host = if port == 22 {
        host.to_ascii_lowercase()
    } else {
        format!("[{}]:{}", host.to_ascii_lowercase(), port)
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('@') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let hosts_match = parts[0]
            .split(',')
            .any(|entry| entry.eq_ignore_ascii_case(&target_host));
        if hosts_match && format!("{} {}", parts[1], parts[2]) == key {
            return true;
        }
    }
    false
}

/// Discover and strictly validate the server's preferred SSH host key
/// (`ssh-ed25519` preferred, modern `ssh-rsa` 2048–4096 bits fallback).
/// Never writes to disk or mutates `~/.ssh/known_hosts`.
pub fn discover_ssh_host_key(
    home: Option<&Path>,
    host: &str,
    port: u16,
) -> Result<SshHostKeyDiscovery, ProviderError> {
    let destination = Destination::new(host, port)?;
    let tool = PathBuf::from("/usr/bin/ssh-keyscan");
    trusted_system_tool(&tool)?;

    let mut child = Command::new(&tool)
        .args([
            "-T",
            "5",
            "-p",
            &destination.port().to_string(),
            "-t",
            "ed25519,rsa",
            "--",
            destination.host(),
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ProviderError::ProxyConnect)?;

    let mut raw = Vec::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout
            .by_ref()
            .take(MAX_KEYSCAN_BYTES + 1)
            .read_to_end(&mut raw);
    }
    let _ = child.wait();
    if raw.len() as u64 > MAX_KEYSCAN_BYTES {
        return Err(ProviderError::InvalidField("ssh_host_key"));
    }
    let text =
        std::str::from_utf8(&raw).map_err(|_| ProviderError::InvalidField("ssh_host_key"))?;

    let mut ed25519_key: Option<String> = None;
    let mut rsa_key: Option<String> = None;
    for line in text.lines() {
        let normalized = normalize_ssh_host_key(line);
        if normalized.is_empty() {
            continue;
        }
        match validate_ssh_host_key(&normalized, "ssh_host_key") {
            Ok(SshHostKeyAlgorithm::Ed25519) => {
                ed25519_key = Some(normalized);
                break;
            }
            Ok(SshHostKeyAlgorithm::Rsa) => {
                if rsa_key.is_none() {
                    rsa_key = Some(normalized);
                }
            }
            Err(_) => continue,
        }
    }

    let host_key = ed25519_key.or(rsa_key).ok_or(ProviderError::ProxyConnect)?;
    let alg = validate_ssh_host_key(&host_key, "ssh_host_key")?;
    let fingerprint_sha256 = ssh_host_key_fingerprint_sha256(&host_key)?;
    let already_known =
        known_hosts_contains(home, destination.host(), destination.port(), &host_key);

    Ok(SshHostKeyDiscovery {
        schema_version: 1,
        host: destination.host().to_owned(),
        port: destination.port(),
        algorithm: alg.wire_name().to_owned(),
        host_key,
        fingerprint_sha256,
        already_known,
        read_only: true,
    })
}
