use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstancePhase {
    Starting,
    EndpointVerified,
    RestartWaiting,
    Failed,
    Stopping,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceInfo {
    pub id: String,
    pub engine: String,
    pub version: String,
    pub phase: InstancePhase,
    pub pid: Option<u32>,
    pub endpoint: Option<std::net::SocketAddr>,
    pub restarts: u8,
}
pub fn valid_instance_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
