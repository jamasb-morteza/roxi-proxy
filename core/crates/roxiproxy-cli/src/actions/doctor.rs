use crate::dto::DoctorResponse;
use roxiproxy_core::{config::load_config_with_source, errors::CoreError, paths::AppPaths};

pub fn doctor(paths: &AppPaths) -> Result<DoctorResponse, CoreError> {
    let loaded = load_config_with_source(&paths.config_file())?;
    let configuration = match loaded.source {
        roxiproxy_core::config::dto::ConfigSource::Defaults => "defaults",
        roxiproxy_core::config::dto::ConfigSource::File => "valid",
    };
    Ok(DoctorResponse {
        configuration,
        runtime_path: if paths.runtime_dir().is_ok() {
            "resolved"
        } else {
            "missing"
        },
        daemon: "not_implemented",
        ready: false,
    })
}
