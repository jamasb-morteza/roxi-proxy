use super::{InstancePhase, valid_instance_id};
use roxiproxy_core::providers::models::{EngineId, Protocol};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionIdentity {
    pub instance_id: String,
    pub incarnation: String,
    pub profile_id: String,
    pub revision: u64,
}
impl ConnectionIdentity {
    pub fn valid(&self) -> bool {
        valid_instance_id(&self.instance_id)
            && valid_instance_id(&self.incarnation)
            && valid_instance_id(&self.profile_id)
            && self.revision > 0
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionInfo {
    pub identity: ConnectionIdentity,
    pub engine: EngineId,
    pub protocol: Protocol,
    pub version: String,
    pub phase: InstancePhase,
    pub listener_observed: bool,
    pub route_verified: bool,
    pub restarts: u8,
}
impl ConnectionInfo {
    pub fn valid(&self) -> bool {
        self.identity.valid()
            && matches!(
                (self.engine, self.protocol),
                (
                    EngineId::Native,
                    Protocol::Socks5 | Protocol::Http | Protocol::Https
                ) | (EngineId::OpenSsh, Protocol::Ssh)
                    | (
                        EngineId::SingBox | EngineId::Xray,
                        Protocol::Vmess
                            | Protocol::Vless
                            | Protocol::Trojan
                            | Protocol::Shadowsocks
                    )
            )
            && !self.version.is_empty()
            && self.version.len() <= 80
            && self
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".+-".contains(&b))
            && self.restarts <= 3
            && self.listener_observed == (self.phase == InstancePhase::EndpointVerified)
            && !self.route_verified
    }
}
