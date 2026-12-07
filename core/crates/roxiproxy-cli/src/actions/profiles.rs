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
