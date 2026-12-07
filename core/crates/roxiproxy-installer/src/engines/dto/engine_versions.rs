use roxiproxy_release::models::EngineKind;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct EngineVersionEntry {
    pub version: String,
    pub verified: bool,
    pub verified_size: Option<u64>,
    pub detail: Option<&'static str>,
}
#[derive(Debug, Serialize)]
pub struct EngineVersions {
    pub schema_version: u32,
    pub engine: EngineKind,
    pub selected: Option<String>,
    pub entries: Vec<EngineVersionEntry>,
    pub unknown_entries: usize,
}
#[derive(Debug, Serialize)]
pub struct EngineMaintenanceReport {
    pub engine: EngineKind,
    pub version: String,
    pub state: &'static str,
    pub process_started: bool,
    pub preserved_quarantine: bool,
}
