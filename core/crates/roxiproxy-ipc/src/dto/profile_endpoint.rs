use serde::{Deserialize, Serialize};

/// Owner-only local loopback SOCKS5 endpoint started for a saved Core profile.
/// Never carries credentials, raw stderr, or unverified routing claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileEndpointInfo {
    pub instance_id: String,
    pub profile_id: String,
    pub revision: u64,
    pub engine: String,
    pub protocol: String,
    pub listen_addr: String,
    pub port: u16,
    pub reused: bool,
}

impl ProfileEndpointInfo {
    pub fn valid(&self) -> bool {
        super::valid_instance_id(&self.instance_id)
            && super::valid_instance_id(&self.profile_id)
            && self.revision > 0
            && ["native", "openssh", "sing-box", "xray"].contains(&self.engine.as_str())
            && !self.protocol.is_empty()
            && self.protocol.len() <= 32
            && self.port > 0
            && self.listen_addr == format!("127.0.0.1:{}", self.port)
    }
}
