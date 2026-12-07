use crate::{
    actions::discover_core,
    adapters::{RuntimeInspection, inspect_runtime},
    dto::{DaemonStatus, StatusResponse},
};
use roxiproxy_core::{config::load_config, errors::CoreError, paths::AppPaths};
use roxiproxy_ipc::{adapters::probe, dto::RemoteErrorCode, errors::IpcError};
use std::{io::ErrorKind, time::Duration};

pub async fn core_status(paths: &AppPaths) -> Result<StatusResponse, CoreError> {
    let config = load_config(&paths.config_file())?;
    let installation = discover_core(paths).await;
    let absent = if installation.daemon.is_empty() {
        DaemonStatus::Missing
    } else {
        DaemonStatus::Stopped
    };
    let mut response = StatusResponse {
        installation,
        daemon: absent,
        running: Some(false),
        ready: false,
        socket: paths.socket_file().ok(),
        peer: None,
        error_code: None,
    };
    match inspect_runtime(paths) {
        RuntimeInspection::NoSocket => (),
        RuntimeInspection::MissingRuntime => set(
            &mut response,
            DaemonStatus::RuntimeUnavailable,
            None,
            "RUNTIME_UNAVAILABLE",
        ),
        RuntimeInspection::Unsafe => set(
            &mut response,
            DaemonStatus::UnsafeRuntime,
            None,
            "UNSAFE_RUNTIME",
        ),
        RuntimeInspection::IoError => set(
            &mut response,
            DaemonStatus::IoError,
            None,
            "RUNTIME_IO_ERROR",
        ),
        RuntimeInspection::Socket(socket) => {
            match probe(&socket, Duration::from_millis(config.ipc_timeout_ms)).await {
                Ok(peer) => {
                    response.daemon = DaemonStatus::Healthy;
                    response.running = Some(true);
                    response.ready = true;
                    response.peer = Some(peer.into());
                }
                Err(IpcError::Remote(RemoteErrorCode::IncompatibleVersion)) => set(
                    &mut response,
                    DaemonStatus::Incompatible,
                    None,
                    "INCOMPATIBLE_VERSION",
                ),
                Err(IpcError::Timeout) => set(
                    &mut response,
                    DaemonStatus::Unresponsive,
                    None,
                    "IPC_TIMEOUT",
                ),
                Err(IpcError::Io(e))
                    if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) =>
                {
                    set(&mut response, absent, Some(false), "IPC_NOT_LISTENING");
                }
                Err(IpcError::UnauthorizedPeer) => set(
                    &mut response,
                    DaemonStatus::UnsafeRuntime,
                    None,
                    "UNAUTHORIZED_PEER",
                ),
                Err(IpcError::Io(_)) => {
                    set(&mut response, DaemonStatus::IoError, None, "IPC_IO_ERROR")
                }
                Err(_) => set(
                    &mut response,
                    DaemonStatus::ProtocolError,
                    None,
                    "IPC_PROTOCOL_ERROR",
                ),
            }
        }
    }
    Ok(response)
}

fn set(
    response: &mut StatusResponse,
    status: DaemonStatus,
    running: Option<bool>,
    code: &'static str,
) {
    response.daemon = status;
    response.running = running;
    response.error_code = Some(code);
}
