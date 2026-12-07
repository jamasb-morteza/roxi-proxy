use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct InstallationPlan {
    pub version: String,
    pub target: String,
    pub source: &'static str,
    pub payload_bytes: Option<u64>,
    pub detail: Option<&'static str>,
}
