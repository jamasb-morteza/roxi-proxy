use crate::{
    actions::{dispatch, dispatch_v2},
    adapters::MutationDisabledV2Controller,
    contracts::NetworkHelperV2Controller,
    errors::HelperError,
    models::Owner,
};
use roxiproxy_ipc::{
    adapters::{read_frame, write_frame},
    dto::{NETWORK_HELPER_VERSION_V2, NetworkHelperRequest, NetworkHelperRequestV2},
    errors::IpcError,
};
use serde_json::Value;
use std::time::Duration;
use tokio::net::UnixStream;

pub async fn serve_connection(mut stream: UnixStream, allowed_uid: u32) -> Result<(), HelperError> {
    let controller = MutationDisabledV2Controller;
    serve_connection_with_v2_inner(&mut stream, allowed_uid, &controller).await
}

pub async fn serve_connection_with_v2(
    mut stream: UnixStream,
    allowed_uid: u32,
    controller: &dyn NetworkHelperV2Controller,
) -> Result<(), HelperError> {
    serve_connection_with_v2_inner(&mut stream, allowed_uid, controller).await
}

async fn serve_connection_with_v2_inner(
    stream: &mut UnixStream,
    allowed_uid: u32,
    controller: &dyn NetworkHelperV2Controller,
) -> Result<(), HelperError> {
    let credentials = stream.peer_cred()?;
    let owner = Owner::authenticate(
        credentials.uid(),
        credentials.pid().and_then(|pid| u32::try_from(pid).ok()),
        allowed_uid,
    )
    .ok_or(HelperError::Unauthorized)?;
    let limit = Duration::from_secs(2);
    let raw: Value = read_frame(stream, limit).await?;
    let version = raw
        .get("version")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok());
    if version == Some(NETWORK_HELPER_VERSION_V2) {
        let request: NetworkHelperRequestV2 =
            serde_json::from_value(raw).map_err(IpcError::InvalidJson)?;
        write_frame(stream, &dispatch_v2(owner, request, controller), limit).await?;
    } else {
        let request: NetworkHelperRequest =
            serde_json::from_value(raw).map_err(IpcError::InvalidJson)?;
        write_frame(stream, &dispatch(owner, request), limit).await?;
    }
    Ok(())
}
