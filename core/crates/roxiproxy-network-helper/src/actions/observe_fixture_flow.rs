//! Fixture-only per-flow evidence: bind a kernel socket to a packet observation
//! without admitting a production route or making a no-leak claim.
use crate::{
    adapters::{
        fixture_flow_capture::{self, FixtureBoundary},
        flow_packets::FlowTuple,
    },
    contracts::BackendError,
    dto::{FixtureFlowEvidence, FlowOutcome, FlowProtocol, InterfaceEvidence},
};
use roxiproxy_core::providers::{
    actions::observe_application_traffic,
    dto::{TrafficProcess, TrafficSocket},
};

async fn selected(
    pid: u32,
    start: u64,
    inode: u64,
    cookie: &str,
) -> Result<(TrafficSocket, Vec<TrafficProcess>), BackendError> {
    let r = observe_application_traffic(pid, start, None, 100)
        .await
        .map_err(|_| BackendError)?;
    let socket = r
        .sockets
        .into_iter()
        .find(|s| {
            s.inode == inode && s.cookie == cookie && s.state == "ESTAB" && s.owners.len() == 1
        })
        .ok_or(BackendError)?;
    let owners = r
        .processes
        .into_iter()
        .filter(|p| p.pid == pid || socket.owners.contains(&p.pid))
        .collect::<Vec<_>>();
    if !owners.iter().any(|p| p.pid == pid) || !owners.iter().any(|p| p.pid == socket.owners[0]) {
        return Err(BackendError);
    }
    Ok((socket, owners))
}

pub async fn observe_fixture_flow(
    pid: u32,
    start: u64,
    inode: u64,
    cookie: &str,
    expected: &str,
    window_ms: u64,
) -> Result<FixtureFlowEvidence, BackendError> {
    if pid == 0
        || start == 0
        || inode == 0
        || cookie.is_empty()
        || cookie.len() > 16
        || !cookie.bytes().all(|b| b.is_ascii_hexdigit())
        || !(100..=2000).contains(&window_ms)
    {
        return Err(BackendError);
    }
    let boundary = FixtureBoundary::capture().await?;
    let expected_index = boundary
        .interfaces
        .values()
        .find(|i| i.name == expected)
        .ok_or(BackendError)?
        .index;
    let (socket, owners) = selected(pid, start, inode, cookie).await?;
    let flow = FlowTuple {
        protocol: match socket.protocol.as_str() {
            "tcp" => FlowProtocol::Tcp,
            "udp" => FlowProtocol::Udp,
            _ => return Err(BackendError),
        },
        local: socket.local.parse().map_err(|_| BackendError)?,
        peer: socket.peer.parse().map_err(|_| BackendError)?,
    };
    flow.filter()?;
    fixture_flow_capture::unique_tuple(flow, inode, cookie).await?;
    let result = fixture_flow_capture::collect(&boundary, flow, window_ms).await?;
    let (after, after_owners) = selected(pid, start, inode, cookie).await?;
    if after_owners != owners
        || after.owners != socket.owners
        || after.local != socket.local
        || after.peer != socket.peer
        || after.protocol != socket.protocol
    {
        return Err(BackendError);
    }
    fixture_flow_capture::unique_tuple(flow, inode, cookie).await?;
    boundary.verify().await?;
    let interfaces = result
        .counters
        .into_iter()
        .map(|(index, (packets, observed_ip_bytes))| {
            let link = &boundary.interfaces[&index];
            InterfaceEvidence {
                index,
                name: link.name.clone(),
                kind: link.kind,
                packets,
                observed_ip_bytes,
            }
        })
        .collect::<Vec<_>>();
    let outcome = if interfaces.iter().any(|i| i.index != expected_index) {
        FlowOutcome::UnexpectedInterfaceObserved
    } else if result.complete && interfaces.iter().any(|i| i.index == expected_index) {
        FlowOutcome::ExpectedInterfaceObserved
    } else {
        FlowOutcome::Inconclusive
    };
    let owner = owners
        .iter()
        .find(|p| p.pid == socket.owners[0])
        .ok_or(BackendError)?;
    Ok(FixtureFlowEvidence {
        root_pid: pid,
        root_start_ticks: start,
        owner_pid: owner.pid,
        owner_start_ticks: owner.start_ticks,
        network_namespace_inode: owner.network_namespace_inode,
        local: socket.local,
        peer: socket.peer,
        requested_window_ms: window_ms,
        socket_inode: inode,
        socket_cookie: cookie.into(),
        protocol: flow.protocol,
        expected_interface: expected.into(),
        interfaces,
        outcome,
        kernel_drops: result.drops,
        capture_limit_reached: result.limit,
        complete_window: result.complete,
        provider_egress_verified: false,
        scope: "Private mapped-user network namespace only. Stable tuple/FD ownership and interface packet observations; no physical wire, remote provider, NAT, all-flow or leak-free assertion. IP bytes are observed packet lengths, not application payload or wire accounting.",
    })
}
