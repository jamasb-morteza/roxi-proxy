use roxiproxy_core::providers::models::{EngineId, Protocol};
use serde::Serialize;

/// Configuration-only observation. This is not a connection or health report.
#[derive(Debug, Serialize)]
pub struct ConfigValidation {
    pub profile_id: String,
    pub revision: u64,
    pub engine: EngineId,
    pub protocol: Protocol,
    pub version: String,
    pub config_valid: bool,
    pub runtime_ready: bool,
}
