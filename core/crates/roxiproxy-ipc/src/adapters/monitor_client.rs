use super::unix_client::{connect, exchange};
use crate::{
    MONITOR_PROTOCOL_VERSION,
    dto::{
        Capability, ConnectionIdentity, GroupProbeReport, Method, MonitorStatus, RemoteErrorCode,
        Reply, Request, valid_instance_id, valid_monitor_interval,
    },
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;
async fn command(path: &Path, deadline: Duration, body: Method) -> Result<Reply, IpcError> {
    timeout(deadline, async {
        let (mut stream, peer) = connect(
            path,
            MONITOR_PROTOCOL_VERSION,
            MONITOR_PROTOCOL_VERSION,
            deadline,
        )
        .await?;
        if !peer.capabilities.contains(&Capability::NativeMonitoring) {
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
pub async fn monitor_status(path: &Path, deadline: Duration) -> Result<MonitorStatus, IpcError> {
    match command(path, deadline, Method::MonitorStatus).await? {
        Reply::MonitorStatus { status } if status.valid() => Ok(status),
        _ => Err(IpcError::UnexpectedResponse),
    }
}
pub async fn set_monitor(
    path: &Path,
    deadline: Duration,
    identity: &ConnectionIdentity,
    interval: Option<u32>,
    consent: bool,
) -> Result<(), IpcError> {
    if !consent {
        return Err(IpcError::Remote(RemoteErrorCode::ConsentRequired));
    }
    if !identity.valid() || !valid_monitor_interval(interval) {
        return Err(IpcError::UnexpectedResponse);
    }
    match command(
        path,
        deadline,
        Method::SetMonitor {
            identity: identity.clone(),
            interval_seconds: interval,
            consent,
        },
    )
    .await?
    {
        Reply::MonitorSet {
            identity: actual,
            interval_seconds,
        } if actual == *identity && interval_seconds == interval => Ok(()),
        _ => Err(IpcError::UnexpectedResponse),
    }
}
pub async fn probe_group(
    path: &Path,
    deadline: Duration,
    id: &str,
    revision: u64,
    consent: bool,
) -> Result<GroupProbeReport, IpcError> {
    if !consent {
        return Err(IpcError::Remote(RemoteErrorCode::ConsentRequired));
    }
    if !valid_instance_id(id) || revision == 0 {
        return Err(IpcError::UnexpectedResponse);
    }
    match command(
        path,
        deadline,
        Method::ProbeGroup {
            group_id: id.into(),
            revision,
            consent,
        },
    )
    .await?
    {
        Reply::GroupProbe { report }
            if report.valid() && report.group_id == id && report.revision == revision =>
        {
            Ok(report)
        }
        _ => Err(IpcError::UnexpectedResponse),
    }
}
