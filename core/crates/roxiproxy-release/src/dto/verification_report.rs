use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ArtifactReport {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct VerificationReport {
    pub version: String,
    pub target: String,
    pub key_id: String,
    pub artifacts: Vec<ArtifactReport>,
}
