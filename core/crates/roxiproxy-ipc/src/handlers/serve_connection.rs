use crate::{
    actions::negotiate_version,
    adapters::{read_frame, verify_peer, write_frame},
    dto::{Capability, Method, RemoteErrorCode, Reply, Request, Response},
    errors::IpcError,
};
use std::time::Duration;
use tokio::{net::UnixStream, time::timeout};

/// Handle one authenticated handshake and one ping. Listener ownership,
/// concurrency limits, service shutdown and subscriptions belong to later tasks.
pub async fn serve_connection(mut stream: UnixStream, deadline: Duration) -> Result<(), IpcError> {
    timeout(deadline, async {
        verify_peer(&stream)?;
        let request: Request = read_frame(&mut stream, deadline).await?;
        let negotiated = match request.body {
            Method::Hello {
                min_version,
                max_version,
            } if request.id != 0 && request.version == 0 => {
                negotiate_version(min_version, max_version)
            }
            Method::Hello { .. } => Err(RemoteErrorCode::InvalidRequest),
            Method::Ping => Err(RemoteErrorCode::HandshakeRequired),
        };
        let version = match negotiated {
            Ok(version) => version,
            Err(code) => {
                return write_frame(
                    &mut stream,
                    &Response {
                        id: request.id,
                        body: Reply::Error { code },
                    },
                    deadline,
                )
                .await;
            }
        };
        write_frame(
            &mut stream,
            &Response {
                id: request.id,
                body: Reply::Hello {
                    version,
                    product: roxiproxy_core::PRODUCT_NAME.into(),
                    core_version: roxiproxy_core::CORE_VERSION.into(),
                    capabilities: vec![Capability::Ping],
                },
            },
            deadline,
        )
        .await?;
        let next: Request = read_frame(&mut stream, deadline).await?;
        let body = if next.version != version {
            Reply::Error {
                code: RemoteErrorCode::IncompatibleVersion,
            }
        } else if next.id == 0 || next.id == request.id || next.body != Method::Ping {
            Reply::Error {
                code: RemoteErrorCode::InvalidRequest,
            }
        } else {
            Reply::Pong
        };
        write_frame(&mut stream, &Response { id: next.id, body }, deadline).await
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
