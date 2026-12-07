use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Serialize)]
pub struct ActivationReport {
    pub state: &'static str,
    pub previous_version: String,
    pub version: String,
    pub ready: bool,
    pub quarantine: Option<PathBuf>,
}
