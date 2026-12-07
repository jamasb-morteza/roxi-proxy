use crate::{
    EVENT_PROTOCOL_VERSION,
    actions::negotiate_version,
    adapters::{read_frame, verify_peer, write_frame},
    dto::{Capability, Method, RemoteErrorCode, Reply, Request, Response},
    errors::IpcError,
    services::EventBus,
};
use std::time::Duration;
use tokio::{net::UnixStream, time::timeout};

/// Legacy v1 handler; no event capabilities advertised.
pub async fn serve_connection(stream: UnixStream, deadline: Duration) -> Result<(), IpcError> {
    serve(stream, deadline, None).await
}

pub async fn serve_connection_with_events(
    stream: UnixStream,
    deadline: Duration,
    bus: EventBus,
) -> Result<(), IpcError> {
    serve(stream, deadline, Some(bus)).await
}

async fn serve(
    mut stream: UnixStream,
    deadline: Duration,
    bus: Option<EventBus>,
) -> Result<(), IpcError> {
    // Limit handshake and initial request together. Streaming uses a separate bounded lease.
    let initial = timeout(deadline, async {
        verify_peer(&stream)?;
        let request: Request = read_frame(&mut stream, deadline).await?;
        let negotiated = match request.body {
            Method::Hello {
                min_version,
                max_version,
            } if request.id != 0 && request.version == 0 => {
                if bus.is_some()
                    && min_version != 0
                    && min_version <= EVENT_PROTOCOL_VERSION
                    && max_version >= EVENT_PROTOCOL_VERSION
                {
                    Ok(EVENT_PROTOCOL_VERSION)
                } else {
                    negotiate_version(min_version, max_version)
                }
            }
            Method::Hello { .. } => Err(RemoteErrorCode::InvalidRequest),
            _ => Err(RemoteErrorCode::HandshakeRequired),
        };
        let version = match negotiated {
            Ok(version) => version,
            Err(code) => {
                write_frame(
                    &mut stream,
                    &Response {
                        id: request.id,
                        body: Reply::Error { code },
                    },
                    deadline,
                )
                .await?;
                return Ok(None);
            }
        };
        let capabilities = if version == EVENT_PROTOCOL_VERSION {
            vec![Capability::Ping, Capability::Events, Capability::Cancel]
        } else {
            vec![Capability::Ping]
        };
        write_frame(
            &mut stream,
            &Response {
                id: request.id,
                body: Reply::Hello {
                    version,
                    product: roxiproxy_core::PRODUCT_NAME.into(),
                    core_version: roxiproxy_core::CORE_VERSION.into(),
                    capabilities,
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
        } else if next.id == 0 || next.id == request.id {
            Reply::Error {
                code: RemoteErrorCode::InvalidRequest,
            }
        } else if next.body == Method::Ping {
            Reply::Pong
        } else if next.body == Method::Subscribe && version == EVENT_PROTOCOL_VERSION {
            return Ok(Some((next.id, request.id)));
        } else {
            Reply::Error {
                code: RemoteErrorCode::InvalidRequest,
            }
        };
        write_frame(&mut stream, &Response { id: next.id, body }, deadline).await?;
        Ok::<_, IpcError>(None)
    })
    .await
    .map_err(|_| IpcError::Timeout)??;
    if let Some((id, hello_id)) = initial {
        super::serve_subscription::serve_subscription(
            stream,
            deadline,
            id,
            hello_id,
            bus.expect("v2 requires event bus"),
        )
        .await?;
    }
    Ok(())
}
