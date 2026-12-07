use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Serialize)]
pub struct InstallReport {
    pub version: String,
    pub state: &'static str,
    pub current: PathBuf,
    pub version_dir: PathBuf,
    pub entrypoints: Vec<PathBuf>,
    pub service_started: bool,
}
