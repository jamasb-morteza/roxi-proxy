/// Trust inputs must originate outside the untrusted payload. Never accept a key from its manifest.
#[derive(Debug, Clone)]
pub struct TrustPolicy {
    pub public_key: [u8; 32],
    pub expected_version: semver::Version,
    pub expected_target: String,
    pub ipc_min: u16,
    pub ipc_max: u16,
}

impl TrustPolicy {
    pub fn key_id(&self) -> String {
        hex::encode(ring::digest::digest(
            &ring::digest::SHA256,
            &self.public_key,
        ))
    }
}
