use crate::dto::ErrorResponse;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::{
    adapters::{list_connections, stop_connection},
    dto::{ConnectionIdentity, ConnectionInfo, RemoteErrorCode},
    errors::IpcError,
};
use serde::Serialize;

fn error(e: IpcError) -> ErrorResponse {
    ErrorResponse {
        code: match e {
            IpcError::Remote(RemoteErrorCode::InstanceNotFound) => "INSTANCE_NOT_FOUND",
            IpcError::Remote(RemoteErrorCode::ConnectionIdentityMismatch) => {
                "CONNECTION_IDENTITY_MISMATCH"
            }
            IpcError::Remote(RemoteErrorCode::InstanceStopFailed) => "INSTANCE_STOP_FAILED",
            IpcError::Remote(RemoteErrorCode::IncompatibleVersion) => {
                "CONNECTION_PROTOCOL_UNSUPPORTED"
            }
            _ => "CONNECTION_IPC_ERROR",
        },
        message: "Connection operation could not be confirmed".into(),
    }
}
pub async fn connections(paths: &AppPaths) -> Result<Vec<ConnectionInfo>, ErrorResponse> {
    let (path, deadline) = super::instances::endpoint(paths)?;
    list_connections(&path, deadline).await.map_err(error)
}
#[derive(Serialize)]
pub struct StopConnectionReport {
    pub identity: ConnectionIdentity,
    pub state: &'static str,
}
pub async fn stop(
    paths: &AppPaths,
    identity: ConnectionIdentity,
    consent: bool,
) -> Result<StopConnectionReport, ErrorResponse> {
    if !consent {
        return Err(ErrorResponse {
            code: "CONSENT_REQUIRED",
            message: "Stopping a connection requires explicit consent".into(),
        });
    }
    if !identity.valid() {
        return Err(ErrorResponse {
            code: "INVALID_CONNECTION_IDENTITY",
            message: "Invalid connection identity".into(),
        });
    }
    let (path, deadline) = super::instances::endpoint(paths)?;
    stop_connection(&path, deadline, &identity, consent)
        .await
        .map_err(error)?;
    Ok(StopConnectionReport {
        identity,
        state: "stop_accepted",
    })
}
