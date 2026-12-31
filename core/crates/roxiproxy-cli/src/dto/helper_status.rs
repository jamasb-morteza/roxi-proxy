use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HelperStatusReport {
    pub socket: String,
    pub reachable: bool,
    pub ipc_version: Option<u16>,
    pub routing_enabled: bool,
    pub mutation_supported: bool,
    pub active_sessions: u32,
    pub tun_connect_supported: bool,
    pub state: &'static str,
    pub message: String,
}
