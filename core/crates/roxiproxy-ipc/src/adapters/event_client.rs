use super::{
    read_frame,
    unix_client::{connect, exchange},
    write_frame,
};
use crate::{
    EVENT_PROTOCOL_VERSION,
    dto::{Capability, DaemonEvent, DaemonPhase, Method, Reply, Request, Response},
    errors::IpcError,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{net::UnixStream, time::timeout};

const SUBSCRIPTION_ID: u64 = 2;
const CANCEL_ID: u64 = 3;

/// One live subscription. Dropping it closes the connection and releases the server slot.
/// No replay: reconnect always returns a fresh snapshot, not an implied continuation.
pub struct EventClient {
    path: PathBuf,
    stream: Option<UnixStream>,
    latest: DaemonEvent,
    deadline: Duration,
}

impl EventClient {
    pub async fn subscribe(path: &Path, deadline: Duration) -> Result<Self, IpcError> {
        timeout(deadline, async {
            let (mut stream, peer) = connect(
                path,
                EVENT_PROTOCOL_VERSION,
                EVENT_PROTOCOL_VERSION,
                deadline,
            )
            .await?;
            if !peer.capabilities.contains(&Capability::Events)
                || !peer.capabilities.contains(&Capability::Cancel)
            {
                return Err(IpcError::UnexpectedResponse);
            }
            let request = Request {
                id: SUBSCRIPTION_ID,
                version: EVENT_PROTOCOL_VERSION,
                body: Method::Subscribe,
            };
            let Reply::Subscribed { snapshot } = exchange(&mut stream, &request, deadline).await?
            else {
                return Err(IpcError::UnexpectedResponse);
            };
            if snapshot.schema_version != 1 {
                return Err(IpcError::UnexpectedResponse);
            }
            let stream = (snapshot.phase != DaemonPhase::Stopping).then_some(stream);
            Ok(Self {
                path: path.into(),
                stream,
                latest: snapshot,
                deadline,
            })
        })
        .await
        .map_err(|_| IpcError::Timeout)?
    }

    pub fn snapshot(&self) -> &DaemonEvent {
        &self.latest
    }

    /// On any timeout, malformed frame, cancellation of the future, or event gap,
    /// the stream is dropped rather than resuming a potentially partial frame.
    pub async fn next_event(&mut self, wait: Duration) -> Result<DaemonEvent, IpcError> {
        let mut stream = self.stream.take().ok_or(IpcError::UnexpectedResponse)?;
        let response: Response = read_frame(&mut stream, wait).await?;
        if response.id != SUBSCRIPTION_ID {
            return Err(IpcError::UnexpectedResponse);
        }
        match response.body {
            Reply::Event { event }
                if event.schema_version == 1
                    && self.latest.sequence.checked_add(1) == Some(event.sequence) =>
            {
                self.latest = event.clone();
                if event.phase != DaemonPhase::Stopping {
                    self.stream = Some(stream);
                }
                Ok(event)
            }
            Reply::Error { code } => Err(IpcError::Remote(code)),
            _ => Err(IpcError::UnexpectedResponse),
        }
    }

    pub async fn reconnect(&mut self) -> Result<(), IpcError> {
        self.stream.take();
        *self = Self::subscribe(&self.path, self.deadline).await?;
        Ok(())
    }

    /// Explicit cancellation targets only this subscription on this session.
    pub async fn cancel(mut self) -> Result<(), IpcError> {
        let mut stream = self.stream.take().ok_or(IpcError::UnexpectedResponse)?;
        timeout(self.deadline, async {
            let request = Request {
                id: CANCEL_ID,
                version: EVENT_PROTOCOL_VERSION,
                body: Method::Cancel {
                    target_id: SUBSCRIPTION_ID,
                },
            };
            write_frame(&mut stream, &request, self.deadline).await?;
            loop {
                let response: Response = read_frame(&mut stream, self.deadline).await?;
                match (response.id, response.body) {
                    (
                        CANCEL_ID,
                        Reply::Cancelled {
                            target_id: SUBSCRIPTION_ID,
                        },
                    ) => return Ok(()),
                    (SUBSCRIPTION_ID, Reply::Event { event })
                        if event.schema_version == 1
                            && self.latest.sequence.checked_add(1) == Some(event.sequence) =>
                    {
                        self.latest = event;
                    }
                    (_, Reply::Error { code })
                        if response.id == SUBSCRIPTION_ID || response.id == CANCEL_ID =>
                    {
                        return Err(IpcError::Remote(code));
                    }
                    _ => return Err(IpcError::UnexpectedResponse),
                }
            }
        })
        .await
        .map_err(|_| IpcError::Timeout)?
    }
}
