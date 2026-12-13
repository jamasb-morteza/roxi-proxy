use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceKind {
    Loopback,
    Veth,
    Tun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterfaceEvidence {
    pub index: u32,
    pub name: String,
    pub kind: InterfaceKind,
    pub packets: u64,
    pub observed_ip_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowOutcome {
    ExpectedInterfaceObserved,
    UnexpectedInterfaceObserved,
    Inconclusive,
}

#[derive(Debug, Serialize)]
pub struct FixtureFlowEvidence {
    pub root_pid: u32,
    pub root_start_ticks: u64,
    pub owner_pid: u32,
    pub owner_start_ticks: u64,
    pub network_namespace_inode: u64,
    pub local: String,
    pub peer: String,
    pub requested_window_ms: u64,
    pub socket_inode: u64,
    pub socket_cookie: String,
    pub protocol: FlowProtocol,
    pub expected_interface: String,
    pub interfaces: Vec<InterfaceEvidence>,
    pub outcome: FlowOutcome,
    pub kernel_drops: u64,
    pub capture_limit_reached: bool,
    pub complete_window: bool,
    pub provider_egress_verified: bool,
    pub scope: &'static str,
}
