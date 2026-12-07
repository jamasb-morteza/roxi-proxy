use crate::dto::DoctorResponse;
use roxiproxy_core::{config::load_config_with_source, errors::CoreError, paths::AppPaths};

#[cfg(target_os = "linux")]
pub async fn doctor(paths: &AppPaths) -> Result<DoctorResponse, CoreError> {
    use crate::dto::DaemonStatus;
    let loaded = load_config_with_source(&paths.config_file())?;
    let configuration = match loaded.source {
        roxiproxy_core::config::dto::ConfigSource::Defaults => "defaults",
        roxiproxy_core::config::dto::ConfigSource::File => "valid",
    };
    let status = crate::actions::core_status(paths).await?;
    let daemon = match status.daemon {
        DaemonStatus::Missing => "missing",
        DaemonStatus::Stopped => "stopped",
        DaemonStatus::Healthy => "healthy",
        DaemonStatus::Unresponsive => "unresponsive",
        DaemonStatus::Incompatible => "incompatible",
        DaemonStatus::RuntimeUnavailable => "runtime_unavailable",
        DaemonStatus::UnsafeRuntime => "unsafe_runtime",
        DaemonStatus::ProtocolError => "protocol_error",
        DaemonStatus::IoError => "io_error",
    };
    Ok(DoctorResponse {
        configuration,
        runtime_path: if paths.runtime_dir().is_ok() {
            "resolved"
        } else {
            "missing"
        },
        daemon,
        ready: status.ready,
        status,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn doctor(paths: &AppPaths) -> Result<DoctorResponse, CoreError> {
    let loaded = load_config_with_source(&paths.config_file())?;
    Ok(DoctorResponse {
        configuration: match loaded.source {
            roxiproxy_core::config::dto::ConfigSource::Defaults => "defaults",
            roxiproxy_core::config::dto::ConfigSource::File => "valid",
        },
        runtime_path: "unsupported",
        daemon: "unsupported",
        ready: false,
    })
}
