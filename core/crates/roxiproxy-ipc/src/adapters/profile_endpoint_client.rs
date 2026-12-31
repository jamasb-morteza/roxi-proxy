use super::unix_client::{connect, exchange};
use crate::{
    PROFILE_ENDPOINT_PROTOCOL_VERSION,
    dto::{
        Capability, Method, ProfileEndpointInfo, RemoteErrorCode, Reply, Request, valid_instance_id,
    },
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;

/// Start or reuse a persistent owner-only local loopback SOCKS5 endpoint for a saved Core profile.
pub async fn start_profile_endpoint(
    path: &Path,
    deadline: Duration,
    profile_id: &str,
    revision: u64,
    consent: bool,
) -> Result<ProfileEndpointInfo, IpcError> {
    if !consent {
        return Err(IpcError::Remote(RemoteErrorCode::ConsentRequired));
    }
    if !valid_instance_id(profile_id) || revision == 0 {
        return Err(IpcError::UnexpectedResponse);
    }
    let handshake = deadline.min(Duration::from_secs(5));
    timeout(deadline, async {
        let (mut stream, peer) = connect(
            path,
            PROFILE_ENDPOINT_PROTOCOL_VERSION,
            PROFILE_ENDPOINT_PROTOCOL_VERSION,
            handshake,
        )
        .await?;
        if !peer.capabilities.contains(&Capability::ProfileEndpoint) {
            return Err(IpcError::UnexpectedResponse);
        }
        match exchange(
            &mut stream,
            &Request {
                id: 2,
                version: peer.version,
                body: Method::StartProfileEndpoint {
                    profile_id: profile_id.to_owned(),
                    revision,
                    consent,
                },
            },
            deadline,
        )
        .await?
        {
            Reply::ProfileEndpoint { endpoint }
                if endpoint.valid()
                    && endpoint.profile_id == profile_id
                    && endpoint.revision == revision =>
            {
                Ok(endpoint)
            }
            Reply::Error { code } => Err(IpcError::Remote(code)),
            _ => Err(IpcError::UnexpectedResponse),
        }
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
