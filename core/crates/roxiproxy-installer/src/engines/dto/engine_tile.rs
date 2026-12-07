use super::EngineReport;
use roxiproxy_core::providers::{
    dto::DiscoveryState,
    models::{Delivery, EngineId, Priority, Protocol},
};
use serde::Serialize;

#[derive(Serialize)]
pub struct EngineTile {
    pub id: EngineId,
    pub name: &'static str,
    pub delivery: Delivery,
    pub priority: Priority,
    pub protocols: Vec<Protocol>,
    pub discovery: DiscoveryState,
    pub package_version: Option<String>,
    pub package: Option<String>,
    pub candidate_count: usize,
    pub plan: Option<EngineReport>,
    pub detail: Option<&'static str>,
}

#[derive(Serialize)]
pub struct EngineCatalog {
    pub schema_version: u32,
    pub engines: Vec<EngineTile>,
}
