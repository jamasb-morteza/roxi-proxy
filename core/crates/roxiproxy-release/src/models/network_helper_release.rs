use serde::{Deserialize, Serialize};

/// Trust inputs for the separately signed root network helper binary.
/// Never accept signing keys or IPC expectations from an untrusted manifest.
#[derive(Debug, Clone)]
pub struct NetworkHelperTrustPolicy {
    pub public_key: [u8; 32],
    pub expected_version: semver::Version,
    pub expected_target: String,
    pub expected_helper_ipc_version: u16,
}

impl NetworkHelperTrustPolicy {
    pub fn key_id(&self) -> String {
        hex::encode(ring::digest::digest(
            &ring::digest::SHA256,
            &self.public_key,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedNetworkHelper {
    pub version: String,
    pub target: String,
    pub key_id: String,
    pub helper_ipc_version: u16,
    pub binary: Vec<u8>,
    pub sha256: String,
    pub manifest_bytes: Vec<u8>,
    pub signature_bytes: Vec<u8>,
}
