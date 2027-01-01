//! Read-only probe of the root-owned `roxiproxy-network-helper` socket.
//! Never requests consent, sends secrets, or mutates host routing.
use crate::dto::{ErrorResponse, HelperStatusReport};
use roxiproxy_ipc::{
    adapters::{
        network_helper_status_for_peer, network_helper_status_v2_for_peer,
        network_helper_tun_status_v2_for_peer,
    },
    dto::{NetworkHelperReply, NetworkHelperReplyV2},
};
use std::{path::Path, time::Duration};

const HELPER_UID: u32 = 0;
const PROBE_DEADLINE: Duration = Duration::from_secs(1);
pub const HELPER_SOCKET: &str = "/run/roxiproxy/network-helper.sock";

pub async fn helper_status() -> Result<HelperStatusReport, ErrorResponse> {
    let socket = HELPER_SOCKET;
    let path = Path::new(socket);
    if let Ok(NetworkHelperReplyV2::Status {
        routing_enabled,
        mutation_supported,
        ipc_version,
        active_sessions,
    }) = network_helper_status_v2_for_peer(path, HELPER_UID, None, PROBE_DEADLINE).await
    {
        let tun_supported = if mutation_supported {
            matches!(
                network_helper_tun_status_v2_for_peer(path, HELPER_UID, None, PROBE_DEADLINE).await,
                Ok(NetworkHelperReplyV2::WholeDeviceTunStatus(_))
            )
        } else {
            false
        };
        let (state, message) = if mutation_supported && tun_supported {
            (
                "ready",
                "Network helper v2 and whole-device TUN are ready.".to_owned(),
            )
        } else if mutation_supported {
            (
                "ready_no_tun_cli",
                "Network helper v2 handoff is active, but whole-device TUN connect is not enabled in the running helper yet."
                    .to_owned(),
            )
        } else {
            (
                "awaiting_handoff",
                "Network helper v2 is running and waiting for authenticated daemon handoff."
                    .to_owned(),
            )
        };
        return Ok(HelperStatusReport {
            socket: socket.to_owned(),
            reachable: true,
            ipc_version: Some(ipc_version),
            routing_enabled,
            mutation_supported,
            active_sessions,
            tun_connect_supported: tun_supported,
            state,
            message,
        });
    }

    if let Ok(NetworkHelperReply::Status {
        routing_enabled,
        mutation_supported,
    }) = network_helper_status_for_peer(path, HELPER_UID, None, PROBE_DEADLINE).await
    {
        return Ok(HelperStatusReport {
            socket: socket.to_owned(),
            reachable: true,
            ipc_version: Some(1),
            routing_enabled,
            mutation_supported,
            active_sessions: 0,
            tun_connect_supported: false,
            state: "mutation_disabled",
            message: "Network helper v1 is running in capability-free status mode.".to_owned(),
        });
    }

    Ok(HelperStatusReport {
        socket: socket.to_owned(),
        reachable: false,
        ipc_version: None,
        routing_enabled: false,
        mutation_supported: false,
        active_sessions: 0,
        tun_connect_supported: false,
        state: "unavailable",
        message: "Privileged network helper socket is unavailable.".to_owned(),
    })
}
