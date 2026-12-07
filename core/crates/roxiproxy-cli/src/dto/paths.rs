use serde::Serialize;
use std::path::PathBuf;

#[derive(Serialize)]
pub struct PathsResponse {
    pub config_file: PathBuf,
    pub data_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub versions_dir: PathBuf,
    pub providers_dir: PathBuf,
    pub executable: PathBuf,
    pub user_service_file: PathBuf,
    pub runtime_dir: Option<PathBuf>,
    pub socket_file: Option<PathBuf>,
}
