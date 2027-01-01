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
    .map_err(|e| {
        let (code, message) = match e {
            IpcError::Remote(RemoteErrorCode::ConsentRequired) => (
                "CONSENT_REQUIRED",
                "Explicit consent is required to start a profile endpoint.",
            ),
            IpcError::Remote(RemoteErrorCode::ConnectionIdentityMismatch) => (
                "PROFILE_CONFLICT",
                "Selected profile revision changed; refresh and try again.",
            ),
            IpcError::Remote(RemoteErrorCode::DiagnosticProfileUnavailable) => (
                "PROFILE_OR_ENGINE_UNAVAILABLE",
                "This profile or its engine (for example sing-box/xray) is not available or approved in Core. Choose an OpenSSH or Native profile.",
            ),
            IpcError::Remote(RemoteErrorCode::DiagnosticCapacity) => (
                "SUPERVISOR_CAPACITY",
                "Maximum number of active Core endpoints reached.",
            ),
            IpcError::Remote(RemoteErrorCode::DiagnosticNotReady) => (
                "ENDPOINT_NOT_READY",
                "Selected profile failed to connect or verify upstream. Run Test connection or choose another profile.",
            ),
            IpcError::Remote(RemoteErrorCode::IncompatibleVersion) => (
                "ENDPOINT_UNSUPPORTED",
                "Running Core daemon does not support local profile endpoints.",
            ),
            IpcError::Timeout => ("ENDPOINT_TIMEOUT", "Timed out starting local profile endpoint."),
            _ => ("ENDPOINT_IPC_ERROR", "Could not reach Core daemon to start profile endpoint."),
        };
        ErrorResponse {
            code,
            message: message.into(),
        }
    })
}
