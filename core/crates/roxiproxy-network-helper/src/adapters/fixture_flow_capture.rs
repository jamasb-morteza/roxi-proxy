//! Private mapped-user-namespace packet observer. Never exposed via root service IPC.
use super::flow_packets::{self, FlowTuple, MAX_CAPTURE, PACKET_LIMIT};
use crate::{
    actions::native_fixture_launcher::check_fixture_context, contracts::BackendError,
    dto::InterfaceKind,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap, fs::File, os::unix::fs::MetadataExt, process::Stdio, time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Command,
    time::timeout,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FixtureInterface {
    pub index: u32,
    pub name: String,
    pub kind: InterfaceKind,
    pub address: Option<String>,
    pub peer: Option<u32>,
}
#[derive(Deserialize)]
struct Link {
    ifindex: u32,
    ifname: String,
    link_type: String,
    address: Option<String>,
    link_index: Option<u32>,
    linkinfo: Option<LinkInfo>,
}
#[derive(Deserialize)]
struct LinkInfo {
    info_kind: String,
    info_data: Option<serde_json::Value>,
}

async fn bounded_output(program: &str, args: &[&str], limit: u64) -> Result<Vec<u8>, BackendError> {
    timeout(Duration::from_secs(2), async {
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| BackendError)?;
        let mut bytes = Vec::new();
        child
            .stdout
            .take()
            .ok_or(BackendError)?
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| BackendError)?;
        if bytes.len() as u64 > limit || !child.wait().await.map_err(|_| BackendError)?.success() {
            return Err(BackendError);
        }
        Ok(bytes)
    })
    .await
    .map_err(|_| BackendError)?
}

pub(crate) struct FixtureBoundary {
    namespace: File,
    pub interfaces: BTreeMap<u32, FixtureInterface>,
}
impl FixtureBoundary {
    pub async fn capture() -> Result<Self, BackendError> {
        check_fixture_context()?;
        let namespace = File::open("/proc/self/ns/net").map_err(|_| BackendError)?;
        let interfaces = Self::links().await?;
        Ok(Self {
            namespace,
            interfaces,
        })
    }
    async fn links() -> Result<BTreeMap<u32, FixtureInterface>, BackendError> {
        check_fixture_context()?;
        let rows: Vec<Link> = serde_json::from_slice(
            &bounded_output("/usr/bin/ip", &["-j", "-d", "link", "show"], 16384).await?,
        )
        .map_err(|_| BackendError)?;
        let mut result = BTreeMap::new();
        for row in rows {
            let kind = match (
                row.ifname.as_str(),
                row.link_type.as_str(),
                row.linkinfo.as_ref(),
            ) {
                ("lo", "loopback", None) => InterfaceKind::Loopback,
                ("qa_selected", "ether", Some(info)) if info.info_kind == "veth" => {
                    InterfaceKind::Veth
                }
                ("qa_tun", "none", Some(info))
                    if info.info_kind == "tun"
                        && info
                            .info_data
                            .as_ref()
                            .and_then(|d| d.get("type"))
                            .and_then(|d| d.as_str())
                            == Some("tun") =>
                {
                    InterfaceKind::Tun
                }
                _ => return Err(BackendError),
            };
            let index = row.ifindex;
            if index == 0
                || result
                    .insert(
                        index,
                        FixtureInterface {
                            index,
                            name: row.ifname,
                            kind,
                            address: row.address,
                            peer: row.link_index,
                        },
                    )
                    .is_some()
            {
                return Err(BackendError);
            }
        }
        if !result.values().any(|i| i.kind == InterfaceKind::Loopback) {
            return Err(BackendError);
        }
        for family in ["-4", "-6"] {
            let routes = bounded_output(
                "/usr/bin/ip",
                &[family, "route", "show", "table", "all"],
                16384,
            )
            .await?;
            if String::from_utf8(routes)
                .map_err(|_| BackendError)?
                .lines()
                .any(|l| l.split_whitespace().any(|v| v == "default"))
            {
                return Err(BackendError);
            }
        }
        Ok(result)
    }
    pub async fn verify(&self) -> Result<(), BackendError> {
        let before = self.namespace.metadata().map_err(|_| BackendError)?;
        let now = std::fs::metadata("/proc/self/ns/net").map_err(|_| BackendError)?;
        if (before.dev(), before.ino()) != (now.dev(), now.ino())
            || Self::links().await? != self.interfaces
        {
            return Err(BackendError);
        }
        Ok(())
    }
}

pub(crate) async fn unique_tuple(
    flow: FlowTuple,
    inode: u64,
    cookie: &str,
) -> Result<(), BackendError> {
    let flag = match flow.protocol {
        crate::dto::FlowProtocol::Tcp => "-t",
        crate::dto::FlowProtocol::Udp => "-u",
    };
    let rows = bounded_output(
        "/usr/bin/ss",
        &["-H", "-n", "-a", "-e", "-O", flag],
        4 * 1024 * 1024,
    )
    .await?;
    let text = String::from_utf8(rows).map_err(|_| BackendError)?;
    let mut matches = 0;
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.get(3).and_then(|s| s.parse().ok()) != Some(flow.local)
            || fields.get(4).and_then(|s| s.parse().ok()) != Some(flow.peer)
        {
            continue;
        }
        matches += 1;
        if fields.first() != Some(&"ESTAB")
            || !fields
                .iter()
                .any(|s| s.strip_prefix("ino:").and_then(|s| s.parse().ok()) == Some(inode))
            || !fields.iter().any(|s| s.strip_prefix("sk:") == Some(cookie))
        {
            return Err(BackendError);
        }
    }
    if matches != 1 {
        return Err(BackendError);
    }
    Ok(())
}

pub(crate) struct CaptureResult {
    pub counters: BTreeMap<u32, (u64, u64)>,
    pub drops: u64,
    pub limit: bool,
    pub complete: bool,
}

pub(crate) async fn collect(
    boundary: &FixtureBoundary,
    flow: FlowTuple,
    window_ms: u64,
) -> Result<CaptureResult, BackendError> {
    boundary.verify().await?;
    let filter = flow.filter()?;
    let count = PACKET_LIMIT.to_string();
    let mut child = Command::new("/usr/bin/tcpdump")
        .args([
            "-i",
            "any",
            "-p",
            "-y",
            "LINUX_SLL2",
            "-nn",
            "-s",
            flow.snaplen(),
            "--immediate-mode",
            "-U",
            "-c",
            &count,
            "-Z",
            "root",
            "-w",
            "-",
            &filter,
        ])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| BackendError)?;
    let pid = rustix::process::Pid::from_raw(child.id().ok_or(BackendError)? as i32)
        .ok_or(BackendError)?;
    let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
        .map_err(|_| BackendError)?;
    let mut stderr = BufReader::new(child.stderr.take().ok_or(BackendError)?);
    // Do not start the observation clock before libpcap has installed its filter.
    timeout(Duration::from_secs(2), async {
        for _ in 0..8 {
            let mut line = String::new();
            if stderr
                .read_line(&mut line)
                .await
                .map_err(|_| BackendError)?
                == 0
                || line.len() > 1024
            {
                return Err(BackendError);
            }
            if line.contains("listening on any, link-type LINUX_SLL2") {
                return Ok(());
            }
        }
        Err(BackendError)
    })
    .await
    .map_err(|_| BackendError)??;
    let mut bytes = Vec::new();
    let mut stats = String::new();
    let mut stdout = child
        .stdout
        .take()
        .ok_or(BackendError)?
        .take((MAX_CAPTURE + 1) as u64);
    let mut error = stderr.take(4097);
    let complete_time = timeout(Duration::from_millis(window_ms + 2000), async {
        let stop = async {
            tokio::time::sleep(Duration::from_millis(window_ms)).await;
            if child.try_wait().map_err(|_| BackendError)?.is_some() {
                return Ok(false);
            }
            // pidfd pins the capture process generation, not a recycled PID.
            Ok(rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::INT).is_ok())
        };
        let read_packets = async {
            stdout
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| BackendError)
        };
        let read_stats = async {
            error
                .read_to_string(&mut stats)
                .await
                .map_err(|_| BackendError)
        };
        let (stopped, _, _) = tokio::try_join!(stop, read_packets, read_stats)?;
        if bytes.len() > MAX_CAPTURE
            || stats.len() > 4096
            || !child.wait().await.map_err(|_| BackendError)?.success()
        {
            return Err(BackendError);
        }
        Ok(stopped)
    })
    .await
    .map_err(|_| BackendError)??;
    let kinds = boundary
        .interfaces
        .iter()
        .map(|(index, link)| (*index, link.kind))
        .collect();
    let flow_packets::ParsedCapture { records, counters } =
        flow_packets::parse(&bytes, flow, &kinds)?;
    fn stat(stats: &str, suffix: &str) -> Result<u64, BackendError> {
        stats
            .lines()
            .find_map(|line| {
                line.strip_suffix(suffix)
                    .and_then(|v| v.trim().parse().ok())
            })
            .ok_or(BackendError)
    }
    let drops = stat(&stats, " packets dropped by kernel")
        .or_else(|_| stat(&stats, " packet dropped by kernel"))?;
    let captured =
        stat(&stats, " packets captured").or_else(|_| stat(&stats, " packet captured"))?;
    if captured != records as u64 {
        return Err(BackendError);
    }
    let limit = records == PACKET_LIMIT;
    boundary.verify().await?;
    Ok(CaptureResult {
        counters,
        drops,
        limit,
        complete: complete_time && !limit && drops == 0,
    })
}
