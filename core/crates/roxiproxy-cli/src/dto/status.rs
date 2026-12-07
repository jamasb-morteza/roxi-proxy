use super::DiscoveryResponse;
use roxiproxy_ipc::dto::{Capability, NegotiatedPeer};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonStatus {
    Missing,
    Stopped,
    Healthy,
    Unresponsive,
    Incompatible,
    RuntimeUnavailable,
    UnsafeRuntime,
    ProtocolError,
    IoError,
}

#[derive(Debug, Serialize)]
pub struct PeerResponse {
    pub protocol_version: u16,
    pub core_version: String,
    pub product: String,
    pub capabilities: Vec<Capability>,
}

impl From<NegotiatedPeer> for PeerResponse {
    fn from(peer: NegotiatedPeer) -> Self {
        Self {
            protocol_version: peer.version,
            core_version: peer.core_version,
            product: peer.product,
            capabilities: peer.capabilities,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub installation: DiscoveryResponse,
    pub daemon: DaemonStatus,
    /// None means liveness cannot be inferred safely from this observation.
    pub running: Option<bool>,
    pub ready: bool,
    pub socket: Option<PathBuf>,
    pub peer: Option<PeerResponse>,
    pub error_code: Option<&'static str>,
}
