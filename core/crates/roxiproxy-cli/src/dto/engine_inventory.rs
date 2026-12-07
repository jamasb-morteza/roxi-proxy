use crate::dto::BinaryCandidate;
use roxiproxy_core::providers::dto::Catalog;
use roxiproxy_core::providers::models::EngineId;
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryState {
    NativePlanned,
    NotDetected,
    CandidateDetected,
    OsToolDetected,
}

#[derive(Serialize)]
pub struct EngineObservation {
    pub engine: EngineId,
    pub state: DiscoveryState,
    pub candidates: Vec<BinaryCandidate>,
    pub managed_install_verified: bool,
    pub runnable: bool,
}

#[derive(Serialize)]
pub struct EngineInventory {
    pub catalog: Catalog,
    pub observations: Vec<EngineObservation>,
}
