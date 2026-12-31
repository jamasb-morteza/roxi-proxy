use crate::dto::ErrorResponse;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::{
    adapters::list_profiles,
    dto::{ProfilePage, RemoteErrorCode, valid_instance_id},
    errors::IpcError,
};

pub async fn profiles(
    paths: &AppPaths,
    limit: u16,
    after: Option<&str>,
) -> Result<ProfilePage, ErrorResponse> {
    if !after.is_none_or(valid_instance_id) {
        return Err(ErrorResponse {
            code: "INVALID_PROFILE_CURSOR",
            message: "Invalid profile cursor".into(),
        });
    }
    let (path, deadline) = super::instances::endpoint(paths)?;
    list_profiles(&path, deadline, limit, after)
        .await
        .map_err(|e| ErrorResponse {
            code: match e {
                IpcError::Remote(RemoteErrorCode::ProfileStoreUnavailable) => {
                    "PROFILE_STORE_UNAVAILABLE"
                }
                IpcError::Remote(RemoteErrorCode::IncompatibleVersion) => {
                    "PROFILE_PROTOCOL_UNSUPPORTED"
                }
                _ => "PROFILE_IPC_ERROR",
            },
            message: "Saved profile inventory could not be verified".into(),
        })
}

pub async fn probe_profile(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    consent: bool,
) -> Result<roxiproxy_ipc::dto::ProfileProbeReport, ErrorResponse> {
    if !consent {
        return Err(ErrorResponse {
            code: "CONSENT_REQUIRED",
            message: "Explicit consent is required to test a saved profile".into(),
        });
    }
    if !valid_instance_id(id) || revision == 0 {
        return Err(ErrorResponse {
            code: "INVALID_PROFILE",
            message: "Invalid profile id or revision".into(),
        });
    }
    let (path, _deadline) = super::instances::endpoint(paths)?;
    roxiproxy_ipc::adapters::probe_profile(
        &path,
        std::time::Duration::from_secs(22),
        id,
        revision,
        consent,
    )
    .await
    .map_err(|e| ErrorResponse {
        code: match e {
            IpcError::Remote(RemoteErrorCode::ConsentRequired) => "CONSENT_REQUIRED",
            IpcError::Remote(RemoteErrorCode::ConnectionIdentityMismatch) => "PROFILE_CONFLICT",
            IpcError::Remote(RemoteErrorCode::DiagnosticProfileUnavailable) => "PROFILE_NOT_FOUND",
            IpcError::Remote(RemoteErrorCode::ProfileStoreUnavailable) => {
                "PROFILE_STORE_UNAVAILABLE"
            }
            IpcError::Remote(RemoteErrorCode::IncompatibleVersion) => "PROFILE_PROBE_UNSUPPORTED",
            IpcError::Timeout => "PROBE_TIMEOUT",
            _ => "PROBE_IPC_ERROR",
        },
        message: "Saved profile test failed".into(),
    })
}
