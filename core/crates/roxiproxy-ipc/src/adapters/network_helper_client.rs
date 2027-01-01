use super::{read_frame, write_frame};
use crate::{
    dto::{
        NETWORK_HELPER_VERSION, NetworkHelperMethod, NetworkHelperReply, NetworkHelperRequest,
        NetworkHelperResponse,
    },
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::{net::UnixStream, time::timeout};

/// Fixture client: binds the response to the current UID and expected helper PID.
pub async fn network_helper_status(
    path: &Path,
    expected_pid: u32,
    deadline: Duration,
) -> Result<NetworkHelperReply, IpcError> {
    if expected_pid == 0 {
        return Err(IpcError::UnauthorizedPeer);
    }
    network_helper_status_for_peer(
        path,
        rustix::process::geteuid().as_raw(),
        Some(expected_pid),
        deadline,
    )
    .await
}

async fn connect_verified_helper_peer(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
) -> Result<UnixStream, IpcError> {
    if expected_pid == Some(0) {
        return Err(IpcError::UnauthorizedPeer);
    }
    let stream = UnixStream::connect(path).await?;
    let credentials = stream.peer_cred()?;
    if credentials.uid() != expected_uid {
        return Err(IpcError::UnauthorizedPeer);
    }
    let peer_pid = credentials
        .pid()
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid > 0)
        .ok_or(IpcError::UnauthorizedPeer)?;
    if expected_pid.is_some_and(|expected| expected != peer_pid) {
        return Err(IpcError::UnauthorizedPeer);
    }
    Ok(stream)
}

/// Production daemon probe. The endpoint lives in a root-owned runtime
/// directory, so the kernel peer UID must be root; PID pinning is optional
/// because systemd may restart the helper independently of the user daemon.
pub async fn network_helper_status_for_peer(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    deadline: Duration,
) -> Result<NetworkHelperReply, IpcError> {
    timeout(deadline, async {
        let mut stream = connect_verified_helper_peer(path, expected_uid, expected_pid).await?;
        let request = NetworkHelperRequest {
            version: NETWORK_HELPER_VERSION,
            id: 1,
            body: NetworkHelperMethod::Status {},
        };
        write_frame(&mut stream, &request, deadline).await?;
        let response: NetworkHelperResponse = read_frame(&mut stream, deadline).await?;
        if response.id != request.id || response.version != NETWORK_HELPER_VERSION {
            return Err(IpcError::UnexpectedResponse);
        }
        match response.reply {
            reply @ NetworkHelperReply::Status {
                routing_enabled: false,
                mutation_supported: false,
            } => Ok(reply),
            _ => Err(IpcError::UnexpectedResponse),
        }
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}

/// Explicitly verify over live IPC that route mutation remains disabled even
/// for an authenticated caller passing `consent: true`.
pub async fn network_helper_confirm_mutation_disabled_for_peer(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    deadline: Duration,
) -> Result<(), IpcError> {
    timeout(deadline, async {
        let mut stream = connect_verified_helper_peer(path, expected_uid, expected_pid).await?;
        let request = NetworkHelperRequest {
            version: NETWORK_HELPER_VERSION,
            id: 1,
            body: NetworkHelperMethod::Apply {
                generation: 1,
                consent: true,
            },
        };
        write_frame(&mut stream, &request, deadline).await?;
        let response: NetworkHelperResponse = read_frame(&mut stream, deadline).await?;
        if response.id != request.id || response.version != NETWORK_HELPER_VERSION {
            return Err(IpcError::UnexpectedResponse);
        }
        match response.reply {
            NetworkHelperReply::MutationDisabled => Ok(()),
            _ => Err(IpcError::UnexpectedResponse),
        }
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}

/// Send an IPC v2 request after verifying the kernel peer UID and optional PID.
pub async fn network_helper_send_v2_for_peer(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    request: &crate::dto::NetworkHelperRequestV2,
    deadline: Duration,
) -> Result<crate::dto::NetworkHelperResponseV2, IpcError> {
    if request.version != crate::dto::NETWORK_HELPER_VERSION_V2 || request.id == 0 {
        return Err(IpcError::UnexpectedResponse);
    }
    timeout(deadline, async {
        let mut stream = connect_verified_helper_peer(path, expected_uid, expected_pid).await?;
        write_frame(&mut stream, request, deadline).await?;
        let response: crate::dto::NetworkHelperResponseV2 =
            read_frame(&mut stream, deadline).await?;
        if response.id != request.id || response.version != crate::dto::NETWORK_HELPER_VERSION_V2 {
            return Err(IpcError::UnexpectedResponse);
        }
        Ok(response)
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}

/// Read-only IPC v2 status query bound to expected peer UID and optional PID.
pub async fn network_helper_status_v2_for_peer(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    deadline: Duration,
) -> Result<crate::dto::NetworkHelperReplyV2, IpcError> {
    let request = crate::dto::NetworkHelperRequestV2 {
        version: crate::dto::NETWORK_HELPER_VERSION_V2,
        id: 1,
        body: crate::dto::NetworkHelperMethodV2::Status {},
    };
    let response =
        network_helper_send_v2_for_peer(path, expected_uid, expected_pid, &request, deadline)
            .await?;
    match response.reply {
        reply @ crate::dto::NetworkHelperReplyV2::Status { .. } => Ok(reply),
        _ => Err(IpcError::UnexpectedResponse),
    }
}

/// Read-only IPC v2 whole-device TUN status query bound to expected peer UID and optional PID.
pub async fn network_helper_tun_status_v2_for_peer(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    deadline: Duration,
) -> Result<crate::dto::NetworkHelperReplyV2, IpcError> {
    let request = crate::dto::NetworkHelperRequestV2 {
        version: crate::dto::NETWORK_HELPER_VERSION_V2,
        id: 1,
        body: crate::dto::NetworkHelperMethodV2::WholeDeviceTunStatus {},
    };
    let response =
        network_helper_send_v2_for_peer(path, expected_uid, expected_pid, &request, deadline)
            .await?;
    Ok(response.reply)
}

/// Explicit consent-gated IPC v2 start of whole-device TUN routing through a
/// daemon-owned loopback endpoint. No proxy credentials cross this boundary.
#[allow(clippy::too_many_arguments)]
pub async fn network_helper_start_tun_v2_for_peer(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    profile_id: String,
    profile_revision: u64,
    loopback_port: u16,
    bypass_ips: Vec<std::net::IpAddr>,
    route_mode: crate::dto::TunRouteModeV2,
    consent: bool,
    deadline: Duration,
) -> Result<crate::dto::NetworkHelperReplyV2, IpcError> {
    let request = crate::dto::NetworkHelperRequestV2 {
        version: crate::dto::NETWORK_HELPER_VERSION_V2,
        id: 1,
        body: crate::dto::NetworkHelperMethodV2::StartWholeDeviceTun {
            profile_id,
            profile_revision,
            loopback_port,
            bypass_ips,
            route_mode,
            consent,
        },
    };
    let response =
        network_helper_send_v2_for_peer(path, expected_uid, expected_pid, &request, deadline)
            .await?;
    Ok(response.reply)
}

/// Explicit consent-gated IPC v2 stop/cleanup of whole-device TUN routing.
pub async fn network_helper_stop_tun_v2_for_peer(
    path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    consent: bool,
    deadline: Duration,
) -> Result<crate::dto::NetworkHelperReplyV2, IpcError> {
    let request = crate::dto::NetworkHelperRequestV2 {
        version: crate::dto::NETWORK_HELPER_VERSION_V2,
        id: 1,
        body: crate::dto::NetworkHelperMethodV2::StopWholeDeviceTun { consent },
    };
    let response =
        network_helper_send_v2_for_peer(path, expected_uid, expected_pid, &request, deadline)
            .await?;
    Ok(response.reply)
}

/// Send the authenticated ephemeral daemon incarnation secret in-memory over the
/// dedicated `--service-v2` handoff socket after verifying kernel peer UID/PID.
pub async fn network_helper_register_incarnation_for_peer(
    handoff_socket_path: &Path,
    expected_uid: u32,
    expected_pid: Option<u32>,
    registration: &crate::dto::DaemonIncarnationRegistration,
    deadline: Duration,
) -> Result<crate::dto::DaemonIncarnationRegistrationReply, IpcError> {
    if registration.schema_version != crate::dto::DAEMON_HANDOFF_SCHEMA_VERSION {
        return Err(IpcError::UnexpectedResponse);
    }
    timeout(deadline, async {
        let mut stream =
            connect_verified_helper_peer(handoff_socket_path, expected_uid, expected_pid).await?;
        write_frame(&mut stream, registration, deadline).await?;
        let reply: crate::dto::DaemonIncarnationRegistrationReply =
            read_frame(&mut stream, deadline).await?;
        Ok(reply)
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
