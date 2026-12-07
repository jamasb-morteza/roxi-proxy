use roxiproxy_release::models::EngineKind;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct EngineVersionProbe {
    pub engine: EngineKind,
    pub version: String,
    pub reported_version: String,
    pub matches_release: bool,
    pub runtime_ready: bool,
}
