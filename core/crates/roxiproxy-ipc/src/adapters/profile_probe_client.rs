use super::unix_client::{connect, exchange};
use crate::{
    PROFILE_PROBE_PROTOCOL_VERSION,
    dto::{
        Capability, Method, ProfileProbeReport, RemoteErrorCode, Reply, Request, valid_instance_id,
    },
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;

/// Run a real bounded end-to-end probe for a saved Core profile via the daemon.
pub async fn probe_profile(
    path: &Path,
    deadline: Duration,
    profile_id: &str,
    revision: u64,
    consent: bool,
) -> Result<ProfileProbeReport, IpcError> {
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
            PROFILE_PROBE_PROTOCOL_VERSION,
            PROFILE_PROBE_PROTOCOL_VERSION,
            handshake,
        )
        .await?;
        if !peer.capabilities.contains(&Capability::ProfileProbe) {
            return Err(IpcError::UnexpectedResponse);
        }
        match exchange(
            &mut stream,
            &Request {
                id: 2,
                version: peer.version,
                body: Method::ProbeProfile {
                    profile_id: profile_id.to_owned(),
                    revision,
                    consent,
                },
            },
            deadline,
        )
        .await?
        {
            Reply::ProfileProbe { report }
                if report.valid()
                    && report.profile_id == profile_id
                    && report.revision == revision =>
            {
                Ok(report)
            }
            Reply::Error { code } => Err(IpcError::Remote(code)),
            _ => Err(IpcError::UnexpectedResponse),
        }
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
