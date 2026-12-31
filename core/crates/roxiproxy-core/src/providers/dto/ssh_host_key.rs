use serde::Serialize;

/// Read-only SSH host-key discovery result for explicit user confirmation.
/// Never modifies `~/.ssh/known_hosts` or authorizes silent trust-on-first-use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshHostKeyDiscovery {
    pub schema_version: u8,
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    pub host_key: String,
    pub fingerprint_sha256: String,
    pub already_known: bool,
    pub read_only: bool,
}
