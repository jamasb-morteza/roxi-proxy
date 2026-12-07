use roxiproxy_core::paths::dto::BinaryCandidate;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct DiscoveryResponse {
    pub client_version: &'static str,
    pub cli: Vec<BinaryCandidate>,
    pub daemon: Vec<BinaryCandidate>,
    pub installation: &'static str,
    pub warnings: Vec<&'static str>,
}
