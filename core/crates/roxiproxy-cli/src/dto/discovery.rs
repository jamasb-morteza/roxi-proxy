use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinarySource {
    UserInstall,
    SystemPath,
    SearchPath,
}

#[derive(Debug, Clone, Serialize)]
pub struct BinaryCandidate {
    pub path: PathBuf,
    pub resolved_path: PathBuf,
    pub source: BinarySource,
    pub package: Option<String>,
    pub package_version: Option<String>,
    /// Filesystem discovery alone does not establish product identity.
    pub identity_verified: bool,
}

#[derive(Debug, Serialize)]
pub struct DiscoveryResponse {
    pub client_version: &'static str,
    pub cli: Vec<BinaryCandidate>,
    pub daemon: Vec<BinaryCandidate>,
    pub installation: &'static str,
    pub warnings: Vec<&'static str>,
}
