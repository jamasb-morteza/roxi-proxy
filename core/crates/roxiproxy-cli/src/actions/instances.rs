use crate::dto::ErrorResponse;
use roxiproxy_core::{config::load_config, paths::AppPaths};
use roxiproxy_ipc::{
    adapters::{RuntimeInspection, inspect_runtime, list_instances, stop_instance},
    dto::{InstanceInfo, RemoteErrorCode, valid_instance_id},
    errors::IpcError,
};
use serde::Serialize;
use std::{path::PathBuf, time::Duration};

pub(super) fn endpoint(paths: &AppPaths) -> Result<(PathBuf, Duration), ErrorResponse> {
    let config = load_config(&paths.config_file()).map_err(ErrorResponse::from)?;
    match inspect_runtime(paths) {
        RuntimeInspection::Socket(path) => Ok((path, Duration::from_millis(config.ipc_timeout_ms))),
        _ => Err(ErrorResponse {
            code: "CORE_NOT_RUNNING",
            message: "A safe running Core endpoint is required".into(),
        }),
    }
}
fn error(e: IpcError) -> ErrorResponse {
    let code = match e {
        IpcError::Remote(RemoteErrorCode::InstanceNotFound) => "INSTANCE_NOT_FOUND",
        IpcError::Remote(RemoteErrorCode::InstanceStopFailed) => "INSTANCE_STOP_FAILED",
        IpcError::Remote(RemoteErrorCode::IncompatibleVersion) => "INSTANCE_PROTOCOL_UNSUPPORTED",
        _ => "INSTANCE_IPC_ERROR",
    };
    ErrorResponse {
        code,
        message: "Instance operation could not be confirmed".into(),
    }
}
pub async fn instances(paths: &AppPaths) -> Result<Vec<InstanceInfo>, ErrorResponse> {
    let (path, deadline) = endpoint(paths)?;
    list_instances(&path, deadline).await.map_err(error)
}
#[derive(Serialize)]
pub struct StopReport {
    pub instance_id: String,
    pub state: &'static str,
}
pub async fn stop(paths: &AppPaths, id: &str, consent: bool) -> Result<StopReport, ErrorResponse> {
    if !consent {
        return Err(ErrorResponse {
            code: "CONSENT_REQUIRED",
            message: "Stopping an instance requires explicit consent".into(),
        });
    }
    if !valid_instance_id(id) {
        return Err(ErrorResponse {
            code: "INVALID_INSTANCE_ID",
            message: "Invalid instance identity".into(),
        });
    }
    let (path, deadline) = endpoint(paths)?;
    stop_instance(&path, deadline, id).await.map_err(error)?;
    Ok(StopReport {
        instance_id: id.into(),
        state: "stop_accepted",
    })
}
