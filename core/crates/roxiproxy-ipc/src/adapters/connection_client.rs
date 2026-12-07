use super::unix_client::{connect, exchange};
use crate::{
    CONNECTION_PROTOCOL_VERSION,
    dto::{Capability, ConnectionIdentity, ConnectionInfo, Method, Reply, Request},
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;
async fn command(path: &Path, deadline: Duration, body: Method) -> Result<Reply, IpcError> {
    timeout(deadline, async {
        let (mut stream, peer) = connect(
            path,
            CONNECTION_PROTOCOL_VERSION,
            CONNECTION_PROTOCOL_VERSION,
            deadline,
        )
        .await?;
        if !peer.capabilities.contains(&Capability::ConnectionLifecycle) {
            return Err(IpcError::UnexpectedResponse);
        }
        exchange(
            &mut stream,
            &Request {
                id: 2,
                version: peer.version,
                body,
            },
            deadline,
        )
        .await
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
pub async fn list_connections(
    path: &Path,
    deadline: Duration,
) -> Result<Vec<ConnectionInfo>, IpcError> {
    match command(path, deadline, Method::ListConnections).await? {
        Reply::Connections { connections }
            if connections.len() <= 16
                && connections.iter().all(ConnectionInfo::valid)
                && connections.iter().enumerate().all(|(i, a)| {
                    connections[..i].iter().all(|b| {
                        b.identity.instance_id != a.identity.instance_id
                            && b.identity.incarnation != a.identity.incarnation
                    })
                }) =>
        {
            Ok(connections)
        }
        _ => Err(IpcError::UnexpectedResponse),
    }
}
pub async fn stop_connection(
    path: &Path,
    deadline: Duration,
    identity: &ConnectionIdentity,
    consent: bool,
) -> Result<(), IpcError> {
    if !identity.valid() {
        return Err(IpcError::UnexpectedResponse);
    }
    if !consent {
        return Err(IpcError::Remote(
            crate::dto::RemoteErrorCode::ConsentRequired,
        ));
    }
    match command(
        path,
        deadline,
        Method::StopConnection {
            identity: identity.clone(),
            consent,
        },
    )
    .await?
    {
        Reply::ConnectionStopAccepted { identity: actual } if &actual == identity => Ok(()),
        _ => Err(IpcError::UnexpectedResponse),
    }
}
