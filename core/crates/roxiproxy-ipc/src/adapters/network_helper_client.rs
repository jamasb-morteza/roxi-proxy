use super::{read_frame, verify_peer, write_frame};
use crate::{
    dto::{
        NETWORK_HELPER_VERSION, NetworkHelperMethod, NetworkHelperReply, NetworkHelperRequest,
        NetworkHelperResponse,
    },
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::{net::UnixStream, time::timeout};

/// Read-only fixture client. Requires the expected helper PID as well as UID.
/// Same-UID authentication is not a production privilege boundary.
pub async fn network_helper_status(
    path: &Path,
    expected_pid: u32,
    deadline: Duration,
) -> Result<NetworkHelperReply, IpcError> {
    if expected_pid == 0 {
        return Err(IpcError::UnauthorizedPeer);
    }
    timeout(deadline, async {
        let mut stream = UnixStream::connect(path).await?;
        verify_peer(&stream)?;
        if stream
            .peer_cred()?
            .pid()
            .and_then(|pid| u32::try_from(pid).ok())
            != Some(expected_pid)
        {
            return Err(IpcError::UnauthorizedPeer);
        }
        let request = NetworkHelperRequest {
            version: NETWORK_HELPER_VERSION,
            id: 1,
            body: NetworkHelperMethod::Status {},
        };
        write_frame(&mut stream, &request, deadline).await?;
        let response: NetworkHelperResponse = read_frame(&mut stream, deadline).await?;
        if response.id != request.id || response.version != NETWORK_HELPER_VERSION {
            return Err(IpcError::UnexpectedResponse);
        }
        match response.reply {
            reply @ NetworkHelperReply::Status {
                routing_enabled: false,
                mutation_supported: false,
            } => Ok(reply),
            _ => Err(IpcError::UnexpectedResponse),
        }
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
