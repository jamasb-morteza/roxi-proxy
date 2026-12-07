use roxiproxy_release::models::EngineKind;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct EngineReport {
    pub engine: EngineKind,
    pub version: String,
    pub state: &'static str,
    pub verified_size: Option<u64>,
    pub runnable: bool,
    pub process_started: bool,
}
