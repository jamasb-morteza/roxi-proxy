//! Read-only socket observations. Never infer physical routing from destination
//! addresses, interface-wide counters, or a saved launch policy.
use crate::providers::{
    dto::{SocketPath, TrafficProcess, TrafficSocket},
    errors::ProviderError,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

const MAX_PROCESSES: usize = 1024;
const MAX_FDS: usize = 32768;
const MAX_SS_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    process: TrafficProcess,
    net: (u64, u64),
    exe: (u64, u64),
}

fn identity(pid: u32) -> Option<Identity> {
    let dir = Path::new("/proc").join(pid.to_string());
    if fs::metadata(&dir).ok()?.uid() != rustix::process::geteuid().as_raw() {
        return None;
    }
    let raw = fs::read_to_string(dir.join("stat")).ok()?;
    let fields = raw
        .rsplit_once(')')?
        .1
        .split_whitespace()
        .collect::<Vec<_>>();
    let parent_pid = fields.get(1)?.parse().ok()?;
    let start_ticks = fields.get(19)?.parse().ok()?;
    let exe = fs::metadata(dir.join("exe")).ok()?;
    let executable = fs::read_link(dir.join("exe"))
        .ok()?
        .file_name()?
        .to_str()?
        .to_owned();
    let net = fs::metadata(dir.join("ns/net")).ok()?;
    if super::process_start_time(pid)? != start_ticks {
        return None;
    }
    Some(Identity {
        process: TrafficProcess {
            pid,
            parent_pid,
            start_ticks,
            executable,
            executable_device: exe.dev(),
            executable_inode: exe.ino(),
            network_namespace_inode: net.ino(),
        },
        net: (net.dev(), net.ino()),
        exe: (exe.dev(), exe.ino()),
    })
}

fn members(root: &Identity) -> Result<BTreeMap<u32, Identity>, ProviderError> {
    let current = identity(std::process::id()).ok_or(ProviderError::UnsupportedOperation)?;
    if root.net != current.net {
        return Err(ProviderError::UnsupportedOperation);
    }
    let mut candidates = BTreeMap::new();
    for entry in fs::read_dir("/proc")
        .map_err(|_| ProviderError::Storage)?
        .flatten()
    {
        if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>()
            && let Some(item) = identity(pid)
            && item.net == root.net
        {
            candidates.insert(pid, item);
        }
    }
    if candidates.get(&root.process.pid) != Some(root) {
        return Err(ProviderError::Conflict);
    }
    let mut selected = BTreeSet::from([root.process.pid]);
    loop {
        let added: Vec<_> = candidates
            .values()
            .filter(|item| {
                !selected.contains(&item.process.pid)
                    && selected.contains(&item.process.parent_pid)
                    && candidates
                        .get(&item.process.parent_pid)
                        .is_some_and(|parent| {
                            parent.process.start_ticks <= item.process.start_ticks
                        })
            })
            .map(|item| item.process.pid)
            .collect();
        if added.is_empty() {
            break;
        }
        selected.extend(added);
        if selected.len() > MAX_PROCESSES {
            return Err(ProviderError::Capacity);
        }
    }
    Ok(candidates
        .into_iter()
        .filter(|(pid, _)| selected.contains(pid))
        .collect())
}

fn fds(processes: &BTreeMap<u32, Identity>) -> Result<BTreeMap<u64, BTreeSet<u32>>, ProviderError> {
    let mut result = BTreeMap::<u64, BTreeSet<u32>>::new();
    let mut count = 0;
    for (pid, item) in processes {
        if identity(*pid).as_ref() != Some(item) {
            return Err(ProviderError::Conflict);
        }
        let dir = Path::new("/proc").join(pid.to_string()).join("fd");
        for entry in fs::read_dir(dir).map_err(|_| ProviderError::UnsupportedOperation)? {
            count += 1;
            if count > MAX_FDS {
                return Err(ProviderError::Capacity);
            }
            let Ok(path) = entry.and_then(|e| fs::read_link(e.path())) else {
                continue;
            };
            if let Some(inode) = path
                .to_str()
                .and_then(|v| v.strip_prefix("socket:["))
                .and_then(|v| v.strip_suffix(']'))
                .and_then(|v| v.parse::<u64>().ok())
            {
                result.entry(inode).or_default().insert(*pid);
            }
        }
        if identity(*pid).as_ref() != Some(item) {
            return Err(ProviderError::Conflict);
        }
    }
    Ok(result)
}

fn field<'a>(tokens: &[&'a str], prefix: &str) -> Option<&'a str> {
    tokens.iter().find_map(|s| s.strip_prefix(prefix))
}

fn path(peer: &str, port: Option<u16>) -> SocketPath {
    if peer.ends_with(":*") {
        return SocketPath::Unconnected;
    }
    // iproute2 prints bracketed IPv6 and ordinary IPv4.
    let Ok(addr) = peer.parse::<SocketAddr>() else {
        return SocketPath::RemoteDestinationUnverified;
    };
    if addr.ip() == IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && port == Some(addr.port()) {
        SocketPath::SelectedLocalEndpoint
    } else if addr.ip().is_loopback() {
        SocketPath::OtherLoopback
    } else if addr.ip().is_unspecified() {
        SocketPath::Unconnected
    } else {
        SocketPath::RemoteDestinationUnverified
    }
}

fn parse(
    line: &str,
    protocol: &str,
    port: Option<u16>,
    owned: &BTreeMap<u64, BTreeSet<u32>>,
) -> Option<TrafficSocket> {
    let tokens: Vec<_> = line.split_whitespace().collect();
    let inode = field(&tokens, "ino:")?.parse().ok()?;
    let owners = owned.get(&inode)?.iter().copied().collect();
    let cookie = field(&tokens, "sk:")?;
    if cookie.is_empty() || !cookie.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let state = *tokens.first()?;
    let local = *tokens.get(3)?;
    let peer = *tokens.get(4)?;
    // Listening sockets do not constitute an outbound connection.
    if state == "LISTEN" {
        return None;
    }
    Some(TrafficSocket {
        protocol: protocol.into(),
        inode,
        cookie: cookie.into(),
        owners,
        local: local.into(),
        peer: peer.into(),
        state: state.into(),
        path: if state == "ESTAB" {
            path(peer, port)
        } else {
            SocketPath::Unconnected
        },
        tcp_bytes_sent: field(&tokens, "bytes_sent:").and_then(|s| s.parse().ok()),
        tcp_bytes_received: field(&tokens, "bytes_received:").and_then(|s| s.parse().ok()),
        interval_tx_bytes: None,
        interval_rx_bytes: None,
    })
}

async fn socket_rows(flag: &str) -> Result<String, ProviderError> {
    timeout(Duration::from_secs(3), async {
        let mut child = Command::new("/usr/bin/ss")
            .args(["-H", "-n", "-a", "-e", "-i", "-O", flag])
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| ProviderError::UnsupportedOperation)?;
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .ok_or(ProviderError::Storage)?
            .take(MAX_SS_BYTES + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| ProviderError::Storage)?;
        if bytes.len() as u64 > MAX_SS_BYTES {
            return Err(ProviderError::Capacity);
        }
        if !child
            .wait()
            .await
            .map_err(|_| ProviderError::Storage)?
            .success()
        {
            return Err(ProviderError::UnsupportedOperation);
        }
        String::from_utf8(bytes).map_err(|_| ProviderError::Storage)
    })
    .await
    .map_err(|_| ProviderError::RouteTimeout)?
}

pub(crate) async fn snapshot(
    pid: u32,
    start: u64,
    port: Option<u16>,
) -> Result<(Vec<TrafficProcess>, Vec<TrafficSocket>), ProviderError> {
    let root = identity(pid)
        .filter(|p| p.process.start_ticks == start)
        .ok_or(ProviderError::Conflict)?;
    let processes = members(&root)?;
    let before = fds(&processes)?;
    let tcp = socket_rows("-t").await?;
    let udp = socket_rows("-u").await?;
    let after_processes = members(&root)?;
    // Retain only identical process generations and exact FD ownership at both
    // boundaries. A disappearing/appearing socket is not counted as stable.
    let after = fds(&after_processes)?;
    let stable = before
        .into_iter()
        .filter_map(|(inode, owners)| {
            let second = after.get(&inode)?;
            if &owners != second
                || !owners
                    .iter()
                    .all(|p| processes.get(p) == after_processes.get(p))
            {
                return None;
            }
            Some((inode, owners))
        })
        .collect();
    let sockets = tcp
        .lines()
        .filter_map(|l| parse(l, "tcp", port, &stable))
        .chain(udp.lines().filter_map(|l| parse(l, "udp", port, &stable)))
        .collect();
    let processes = processes
        .into_iter()
        .filter(|(pid, p)| after_processes.get(pid) == Some(p))
        .map(|(_, p)| p.process)
        .collect();
    Ok((processes, sockets))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_peer_not_local_port_or_other_destination() {
        let owned = BTreeMap::from([(123, BTreeSet::from([7, 8]))]);
        let s = parse("ESTAB 0 0 127.0.0.1:4567 127.0.0.1:50053 ino:123 sk:abc bytes_sent:44 bytes_received:33", "tcp", Some(50053), &owned).unwrap();
        assert_eq!(s.path, SocketPath::SelectedLocalEndpoint);
        assert_eq!(s.owners, vec![7, 8]);
        assert_eq!(s.tcp_bytes_received, Some(33));
        assert_eq!(
            path("127.0.0.1:4567", Some(50053)),
            SocketPath::OtherLoopback
        );
        assert_eq!(
            path("149.154.167.91:443", Some(50053)),
            SocketPath::RemoteDestinationUnverified
        );
        assert_eq!(path("[::1]:50053", Some(50053)), SocketPath::OtherLoopback);
        assert!(
            parse(
                "ESTAB 0 0 127.0.0.1:4567 127.0.0.1:50053 ino:321 sk:abc",
                "tcp",
                Some(50053),
                &owned
            )
            .is_none()
        );
    }
}
