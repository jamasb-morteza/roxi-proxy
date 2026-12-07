use serde::Serialize;
use std::path::PathBuf;

#[derive(Serialize)]
pub struct ConfigResponse {
    pub path: PathBuf,
    pub source: &'static str,
    pub schema_version: u32,
    pub log_level: &'static str,
    pub ipc_timeout_ms: u64,
}

#[derive(Serialize)]
pub struct ValidateResponse {
    pub valid: bool,
    pub source: &'static str,
    pub path: PathBuf,
}
