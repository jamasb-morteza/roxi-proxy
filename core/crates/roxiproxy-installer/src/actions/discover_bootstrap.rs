use crate::{
    adapters::exists,
    dto::{BootstrapReport, BootstrapState},
    errors::InstallError,
    models::InstallPaths,
};
use roxiproxy_core::{config::load_config, paths::AppPaths};
use roxiproxy_ipc::{
    adapters::{RuntimeInspection, inspect_runtime, probe},
    dto::RemoteErrorCode,
    errors::IpcError,
};
use std::{io::ErrorKind, time::Duration};

/// Read-only, no execution of discovered binaries. Healthy IPC is sufficient to reuse a live Core.
pub async fn discover_bootstrap(
    paths: &AppPaths,
    install: &InstallPaths,
) -> Result<BootstrapReport, InstallError> {
    if crate::adapters::pending_activation(&install.data)? {
        return Ok(BootstrapReport::new(
            BootstrapState::RecoveryRequired,
            Some("RECOVERY_REQUIRED"),
        ));
    }
    let config = load_config(&paths.config_file())?;
    match inspect_runtime(paths) {
        RuntimeInspection::Socket(socket) => {
            match probe(&socket, Duration::from_millis(config.ipc_timeout_ms)).await {
                Ok(peer) => {
                    let mut report =
                        BootstrapReport::new(BootstrapState::Ready, Some("IPC_VERIFIED"));
                    report.ipc_protocol = Some(peer.version);
                    report.core_version = Some(peer.core_version);
                    return Ok(report);
                }
                Err(IpcError::Remote(RemoteErrorCode::IncompatibleVersion)) => {
                    return Ok(BootstrapReport::new(
                        BootstrapState::Incompatible,
                        Some("INCOMPATIBLE_VERSION"),
                    ));
                }
                Err(IpcError::Io(e))
                    if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {}
                Err(_) => {
                    return Ok(BootstrapReport::new(
                        BootstrapState::Unresponsive,
                        Some("IPC_NOT_VERIFIED"),
                    ));
                }
            }
        }
        RuntimeInspection::Unsafe | RuntimeInspection::IoError => {
            return Ok(BootstrapReport::new(
                BootstrapState::UnsafeRuntime,
                Some("UNSAFE_RUNTIME"),
            ));
        }
        RuntimeInspection::MissingRuntime => {
            return Ok(BootstrapReport::new(
                BootstrapState::RuntimeUnavailable,
                Some("RUNTIME_UNAVAILABLE"),
            ));
        }
        RuntimeInspection::NoSocket => (),
    }
    if exists(&install.data.join("current"))? {
        return Ok(BootstrapReport::new(
            BootstrapState::InstalledUnverified,
            Some("START_OR_REPAIR_REQUIRED"),
        ));
    }
    for dir in std::iter::once(&install.bin).chain(&install.external_bins) {
        if !dir.is_absolute() {
            continue;
        }
        for name in ["roxiproxy", "roxiproxy-daemon"] {
            if exists(&dir.join(name))? {
                return Ok(BootstrapReport::new(
                    BootstrapState::Conflict,
                    Some("EXISTING_BINARY_CANDIDATE"),
                ));
            }
        }
    }
    Ok(BootstrapReport::new(BootstrapState::Missing, None))
}
