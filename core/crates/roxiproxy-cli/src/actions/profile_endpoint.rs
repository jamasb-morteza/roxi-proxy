use crate::dto::ErrorResponse;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::{
    dto::{ProfileEndpointInfo, RemoteErrorCode, valid_instance_id},
    errors::IpcError,
};
use std::time::Duration;

pub async fn start(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    consent: bool,
) -> Result<ProfileEndpointInfo, ErrorResponse> {
    if !consent {
        return Err(ErrorResponse {
            code: "CONSENT_REQUIRED",
            message: "Explicit consent is required to start a profile endpoint".into(),
        });
    }
    if !valid_instance_id(id) || revision == 0 {
        return Err(ErrorResponse {
            code: "INVALID_PROFILE",
            message: "Invalid profile id or revision".into(),
        });
    }
    let (path, _deadline) = super::instances::endpoint(paths)?;
    roxiproxy_ipc::adapters::start_profile_endpoint(
        &path,
        Duration::from_secs(22),
        id,
        revision,
        consent,
    )
    .await
    .map_err(|e| ErrorResponse {
        code: match e {
            IpcError::Remote(RemoteErrorCode::ConsentRequired) => "CONSENT_REQUIRED",
            IpcError::Remote(RemoteErrorCode::ConnectionIdentityMismatch) => "PROFILE_CONFLICT",
            IpcError::Remote(RemoteErrorCode::DiagnosticProfileUnavailable) => {
                "PROFILE_OR_ENGINE_UNAVAILABLE"
            }
            IpcError::Remote(RemoteErrorCode::DiagnosticCapacity) => "SUPERVISOR_CAPACITY",
            IpcError::Remote(RemoteErrorCode::DiagnosticNotReady) => "ENDPOINT_NOT_READY",
            IpcError::Remote(RemoteErrorCode::IncompatibleVersion) => "ENDPOINT_UNSUPPORTED",
            IpcError::Timeout => "ENDPOINT_TIMEOUT",
            _ => "ENDPOINT_IPC_ERROR",
        },
        message: "Could not start local profile endpoint".into(),
    })
}
