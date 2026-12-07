use crate::{
    adapters::find_binaries,
    dto::{DiscoveryState, EngineInventory, EngineObservation},
};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{actions::engine_registry, dto::Catalog, models::Delivery},
};

/// No download, candidate execution, daemon startup or user-directory writes.
pub async fn inspect_engines(paths: &AppPaths) -> EngineInventory {
    let mut observations = Vec::new();
    for engine in engine_registry() {
        let mut candidates = match engine.executable {
            Some(name) => find_binaries(paths, name).await,
            None => vec![],
        };
        candidates.truncate(8);
        let state = if engine.delivery == Delivery::Native {
            DiscoveryState::NativePlanned
        } else if candidates.is_empty() {
            DiscoveryState::NotDetected
        } else if engine.delivery == Delivery::OsCapability {
            DiscoveryState::OsToolDetected
        } else {
            DiscoveryState::CandidateDetected
        };
        observations.push(EngineObservation {
            engine: engine.id,
            state,
            candidates,
            managed_install_verified: false,
            runnable: false,
        });
    }
    EngineInventory {
        catalog: Catalog::current(),
        observations,
    }
}
