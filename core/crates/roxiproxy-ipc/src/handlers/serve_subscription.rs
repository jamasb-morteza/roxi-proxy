use crate::{
    EVENT_PROTOCOL_VERSION,
    adapters::{read_frame, write_frame},
    dto::{DaemonPhase, Method, RemoteErrorCode, Reply, Request, Response},
    errors::IpcError,
    services::{EventBus, EventSubscription},
};
use std::time::Duration;
use tokio::{net::UnixStream, sync::broadcast, time::sleep};

const LEASE: Duration = Duration::from_secs(300);

pub(super) async fn serve_subscription(
    stream: UnixStream,
    deadline: Duration,
    id: u64,
    hello_id: u64,
    bus: EventBus,
) -> Result<(), IpcError> {
    let (mut reader, mut writer) = stream.into_split();
    let Some(EventSubscription {
        snapshot,
        mut receiver,
        _permit,
    }) = bus.subscribe()
    else {
        return write_frame(
            &mut writer,
            &Response {
                id,
                body: Reply::Error {
                    code: RemoteErrorCode::SubscriptionLimit,
                },
            },
            deadline,
        )
        .await;
    };
    let stopping = snapshot.phase == DaemonPhase::Stopping;
    write_frame(
        &mut writer,
        &Response {
            id,
            body: Reply::Subscribed { snapshot },
        },
        deadline,
    )
    .await?;
    if stopping {
        return Ok(());
    }
    // Preserve the same frame-read future across events: cancelling read_exact mid-frame
    // and recreating it would desynchronize the protocol.
    let incoming = read_frame::<Request, _>(&mut reader, LEASE + deadline);
    let lease = sleep(LEASE);
    tokio::pin!(incoming, lease);
    loop {
        tokio::select! {
            biased;
            request = &mut incoming => {
                let request = request?;
                let body = if request.version == EVENT_PROTOCOL_VERSION && request.id != 0
                    && request.id != id && request.id != hello_id && request.body == (Method::Cancel { target_id: id }) {
                    Reply::Cancelled { target_id: id }
                } else { Reply::Error { code: RemoteErrorCode::InvalidRequest } };
                return write_frame(&mut writer, &Response { id: request.id, body }, deadline).await;
            }
            () = &mut lease => {
                return write_frame(&mut writer, &Response { id, body: Reply::Error { code: RemoteErrorCode::LeaseExpired } }, deadline).await;
            }
            result = receiver.recv() => {
                let (body, terminal) = match result {
                    Ok(event) => { let terminal = event.phase == DaemonPhase::Stopping; (Reply::Event { event }, terminal) }
                    Err(broadcast::error::RecvError::Lagged(_)) => (Reply::Error { code: RemoteErrorCode::EventGap }, true),
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                };
                write_frame(&mut writer, &Response { id, body }, deadline).await?;
                if terminal { return Ok(()); }
            }
        }
    }
}
