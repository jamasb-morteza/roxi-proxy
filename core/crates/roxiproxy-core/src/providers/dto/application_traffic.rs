use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrafficProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub start_ticks: u64,
    pub executable: String,
    pub executable_device: u64,
    pub executable_inode: u64,
    pub network_namespace_inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketPath {
    SelectedLocalEndpoint,
    OtherLoopback,
    RemoteDestinationUnverified,
    Unconnected,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrafficSocket {
    pub protocol: String,
    pub inode: u64,
    pub cookie: String,
    pub owners: Vec<u32>,
    pub local: String,
    pub peer: String,
    pub state: String,
    pub path: SocketPath,
    pub tcp_bytes_sent: Option<u64>,
    pub tcp_bytes_received: Option<u64>,
    pub interval_tx_bytes: Option<u64>,
    pub interval_rx_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ApplicationTrafficReport {
    pub root_pid: u32,
    pub root_start_ticks: u64,
    pub processes: Vec<TrafficProcess>,
    pub sockets: Vec<TrafficSocket>,
    pub interval_ms: u64,
    pub matched_tcp_sockets: usize,
    pub route_verified: bool,
    pub scope: &'static str,
}

#[derive(Debug, Serialize)]
pub struct TelegramTransportReport {
    pub destination: String,
    pub local_proxy_port: u16,
    pub latency_ms: u64,
    pub nonce_matched: bool,
    pub authenticated: bool,
    pub scope: &'static str,
}
