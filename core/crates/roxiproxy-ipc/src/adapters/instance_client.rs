use super::unix_client::{connect, exchange};
use crate::{
    INSTANCE_PROTOCOL_VERSION,
    dto::{Capability, InstanceInfo, InstancePhase, Method, Reply, Request, valid_instance_id},
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;

async fn command(path: &Path, deadline: Duration, body: Method) -> Result<Reply, IpcError> {
    timeout(deadline, async {
        let (mut stream, peer) = connect(
            path,
            INSTANCE_PROTOCOL_VERSION,
            INSTANCE_PROTOCOL_VERSION,
            deadline,
        )
        .await?;
        if !peer.capabilities.contains(&Capability::Instances) {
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
pub async fn list_instances(
    path: &Path,
    deadline: Duration,
) -> Result<Vec<InstanceInfo>, IpcError> {
    match command(path, deadline, Method::ListInstances).await? {
        Reply::Instances { instances }
            if instances.len() <= 16
                && instances.iter().all(valid_info)
                && instances
                    .iter()
                    .enumerate()
                    .all(|(i, a)| instances[..i].iter().all(|b| a.id != b.id)) =>
        {
            Ok(instances)
        }
        _ => Err(IpcError::UnexpectedResponse),
    }
}
fn valid_info(i: &InstanceInfo) -> bool {
    valid_instance_id(&i.id)
        && ["native", "sing-box", "xray", "openssh"].contains(&i.engine.as_str())
        && !i.version.is_empty()
        && i.version.len() <= 80
        && i.version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
        && i.restarts <= 3
        && i.pid.is_none_or(|pid| pid > 1)
        && match i.phase {
            InstancePhase::EndpointVerified => {
                i.pid.is_some()
                    && i.endpoint.is_some_and(|a| {
                        a.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                            && a.port() != 0
                    })
            }
            InstancePhase::Starting => i.pid.is_some() && i.endpoint.is_none(),
            InstancePhase::RestartWaiting | InstancePhase::Failed => {
                i.pid.is_none() && i.endpoint.is_none()
            }
            InstancePhase::Stopping => i.endpoint.is_none(),
        }
}
pub async fn stop_instance(path: &Path, deadline: Duration, id: &str) -> Result<(), IpcError> {
    if !valid_instance_id(id) {
        return Err(IpcError::UnexpectedResponse);
    }
    match command(
        path,
        deadline,
        Method::StopInstance {
            instance_id: id.to_owned(),
        },
    )
    .await?
    {
        Reply::InstanceStopAccepted { instance_id } if instance_id == id => Ok(()),
        _ => Err(IpcError::UnexpectedResponse),
    }
}
