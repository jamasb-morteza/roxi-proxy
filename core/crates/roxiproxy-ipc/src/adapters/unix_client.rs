use super::{read_frame, verify_peer, write_frame};
use crate::{
    EVENT_PROTOCOL_VERSION, PROTOCOL_VERSION,
    dto::{Capability, Method, NegotiatedPeer, Reply, Request, Response},
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::{net::UnixStream, time::timeout};

/// Connect, authenticate peer, negotiate and ping under one overall deadline.
/// Success proves this IPC exchange, not routing or internet health.
pub async fn probe(path: &Path, deadline: Duration) -> Result<NegotiatedPeer, IpcError> {
    probe_with_pid(path, deadline, None).await
}

/// Additionally bind the IPC peer to a known Linux service process.
#[cfg(target_os = "linux")]
pub async fn probe_service(
    path: &Path,
    deadline: Duration,
    pid: u32,
) -> Result<NegotiatedPeer, IpcError> {
    probe_with_pid(path, deadline, Some(pid)).await
}

async fn probe_with_pid(
    path: &Path,
    deadline: Duration,
    pid: Option<u32>,
) -> Result<NegotiatedPeer, IpcError> {
    timeout(deadline, async {
        let (mut stream, peer) =
            connect(path, PROTOCOL_VERSION, EVENT_PROTOCOL_VERSION, deadline).await?;
        if let Some(pid) = pid
            && stream
                .peer_cred()?
                .pid()
                .and_then(|p| u32::try_from(p).ok())
                != Some(pid)
        {
            return Err(IpcError::UnauthorizedPeer);
        }
        let request = Request {
            id: 2,
            version: peer.version,
            body: Method::Ping,
        };
        if exchange(&mut stream, &request, deadline).await? != Reply::Pong {
            return Err(IpcError::UnexpectedResponse);
        }
        Ok(peer)
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}

pub(super) async fn connect(
    path: &Path,
    min: u16,
    max: u16,
    deadline: Duration,
) -> Result<(UnixStream, NegotiatedPeer), IpcError> {
    let mut stream = UnixStream::connect(path).await?;
    verify_peer(&stream)?;
    let hello = Request {
        id: 1,
        version: 0,
        body: Method::Hello {
            min_version: min,
            max_version: max,
        },
    };
    let reply = exchange(&mut stream, &hello, deadline).await?;
    let peer = match reply {
        Reply::Hello {
            version,
            product,
            core_version,
            capabilities,
        } if (min..=max).contains(&version)
            && product == roxiproxy_core::PRODUCT_NAME
            && !core_version.is_empty()
            && capabilities.contains(&Capability::Ping) =>
        {
            NegotiatedPeer {
                version,
                product,
                core_version,
                capabilities,
            }
        }
        _ => return Err(IpcError::UnexpectedResponse),
    };
    Ok((stream, peer))
}

pub(super) async fn exchange(
    stream: &mut UnixStream,
    request: &Request,
    limit: Duration,
) -> Result<Reply, IpcError> {
    write_frame(stream, request, limit).await?;
    let response: Response = read_frame(stream, limit).await?;
    if response.id != request.id {
        return Err(IpcError::UnexpectedResponse);
    }
    match response.body {
        Reply::Error { code } => Err(IpcError::Remote(code)),
        reply => Ok(reply),
    }
}
