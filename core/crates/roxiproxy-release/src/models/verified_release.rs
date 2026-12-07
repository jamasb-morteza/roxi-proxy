use crate::dto::{ArtifactReport, VerificationReport};

/// Only verification actions can construct these. Staging must consume these exact bytes,
/// never reopen the original untrusted paths.
pub struct VerifiedArtifact {
    pub(crate) name: String,
    pub(crate) sha256: String,
    pub(crate) bytes: Vec<u8>,
}
impl VerifiedArtifact {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub struct VerifiedRelease {
    pub(crate) version: String,
    pub(crate) target: String,
    pub(crate) key_id: String,
    pub(crate) artifacts: Vec<VerifiedArtifact>,
    pub(crate) manifest_bytes: Vec<u8>,
    pub(crate) signature_bytes: Vec<u8>,
}
impl VerifiedRelease {
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }
    pub fn signature_bytes(&self) -> &[u8] {
        &self.signature_bytes
    }
    pub fn artifacts(&self) -> &[VerifiedArtifact] {
        &self.artifacts
    }
    pub fn report(&self) -> VerificationReport {
        VerificationReport {
            version: self.version.clone(),
            target: self.target.clone(),
            key_id: self.key_id.clone(),
            artifacts: self
                .artifacts
                .iter()
                .map(|a| ArtifactReport {
                    name: a.name.clone(),
                    size: a.bytes.len() as u64,
                    sha256: a.sha256.clone(),
                })
                .collect(),
        }
    }
}
