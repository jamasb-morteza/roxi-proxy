use crate::{
    actions::core_status,
    dto::{ErrorResponse, PeerResponse},
};
use roxiproxy_core::paths::AppPaths;

pub async fn ping_core(paths: &AppPaths) -> Result<PeerResponse, ErrorResponse> {
    let status = core_status(paths).await.map_err(ErrorResponse::from)?;
    status.peer.ok_or_else(|| ErrorResponse {
        code: status.error_code.unwrap_or("CORE_NOT_RUNNING"),
        message: "Core did not complete a compatible IPC handshake and ping".into(),
    })
}
