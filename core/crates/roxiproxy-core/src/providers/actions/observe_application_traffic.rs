use crate::providers::{
    adapters::applications::traffic,
    dto::{ApplicationTrafficReport, TrafficSocket},
    errors::ProviderError,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

fn key(s: &TrafficSocket) -> (String, u64, String, Vec<u32>, String, String) {
    (
        s.protocol.clone(),
        s.inode,
        s.cookie.clone(),
        s.owners.clone(),
        s.local.clone(),
        s.peer.clone(),
    )
}

pub async fn observe_application_traffic(
    pid: u32,
    start: u64,
    port: Option<u16>,
    interval_ms: u64,
) -> Result<ApplicationTrafficReport, ProviderError> {
    if pid == 0 || start == 0 || port == Some(0) || !(100..=5000).contains(&interval_ms) {
        return Err(ProviderError::InvalidField("traffic_observation"));
    }
    let (first_processes, first) = traffic::snapshot(pid, start, port).await?;
    let started = Instant::now();
    tokio::time::sleep(Duration::from_millis(interval_ms)).await;
    let (processes, mut sockets) = traffic::snapshot(pid, start, port).await?;
    if first_processes.iter().find(|p| p.pid == pid) != processes.iter().find(|p| p.pid == pid) {
        return Err(ProviderError::Conflict);
    }

    let previous: BTreeMap<_, _> = first.iter().map(|s| (key(s), s)).collect();
    let mut matched = 0;
    for socket in &mut sockets {
        if socket.protocol != "tcp"
            || !socket.owners.iter().all(|pid| {
                processes.iter().find(|p| p.pid == *pid)
                    == first_processes.iter().find(|p| p.pid == *pid)
            })
        {
            continue;
        }
        if let Some(old) = previous.get(&key(socket)) {
            socket.interval_tx_bytes = socket
                .tcp_bytes_sent
                .zip(old.tcp_bytes_sent)
                .and_then(|(new, old)| new.checked_sub(old));
            socket.interval_rx_bytes = socket
                .tcp_bytes_received
                .zip(old.tcp_bytes_received)
                .and_then(|(new, old)| new.checked_sub(old));
            if socket.interval_rx_bytes.is_some() && socket.interval_tx_bytes.is_some() {
                matched += 1;
            }
        }
    }
    Ok(ApplicationTrafficReport {
        root_pid: pid,
        root_start_ticks: start,
        processes,
        sockets,
        interval_ms: started.elapsed().as_millis() as u64,
        matched_tcp_sockets: matched,
        route_verified: false,
        scope: "Stable same-UID, same-netns descendant FD observations; TCP counters are socket-level, not interface bytes. Shared FDs counted once; short-lived, detached and UDP byte counters are incomplete. Selected local endpoint is not listener ownership, SOCKS/HTTP negotiation or egress proof.",
    })
}
