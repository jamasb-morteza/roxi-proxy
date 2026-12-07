use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineId {
    Native,
    #[serde(rename = "openssh")]
    OpenSsh,
    SingBox,
    Xray,
    Mihomo,
    Hysteria2,
    Tuic,
    #[serde(rename = "wireguard")]
    WireGuard,
    #[serde(rename = "openvpn")]
    OpenVpn,
}
impl EngineId {
    pub const ALL: [Self; 9] = [
        Self::Native,
        Self::OpenSsh,
        Self::SingBox,
        Self::Xray,
        Self::Mihomo,
        Self::Hysteria2,
        Self::Tuic,
        Self::WireGuard,
        Self::OpenVpn,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::OpenSsh => "openssh",
            Self::SingBox => "sing-box",
            Self::Xray => "xray",
            Self::Mihomo => "mihomo",
            Self::Hysteria2 => "hysteria2",
            Self::Tuic => "tuic",
            Self::WireGuard => "wireguard",
            Self::OpenVpn => "openvpn",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Socks5,
    Http,
    Https,
    Ssh,
    Vmess,
    Vless,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    Wireguard,
    Openvpn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    Native,
    Executable,
    OsCapability,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Baseline,
    Deferred,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteOutput {
    Socks5,
    HttpConnect,
    HttpsConnect,
    Interface,
    NativeRouting,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Unknown,
    Unsupported,
    Verified,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteCapabilities {
    pub ipv4: Support,
    pub ipv6: Support,
    pub tcp: Support,
    pub udp: Support,
    pub remote_dns: Support,
}
impl RouteCapabilities {
    pub const UNKNOWN: Self = Self {
        ipv4: Support::Unknown,
        ipv6: Support::Unknown,
        tcp: Support::Unknown,
        udp: Support::Unknown,
        remote_dns: Support::Unknown,
    };
    pub fn satisfies(&self, requirement: RouteRequirement) -> bool {
        (!requirement.ipv4 || self.ipv4 == Support::Verified)
            && (!requirement.ipv6 || self.ipv6 == Support::Verified)
            && (!requirement.tcp || self.tcp == Support::Verified)
            && (!requirement.udp || self.udp == Support::Verified)
            && (!requirement.remote_dns || self.remote_dns == Support::Verified)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteRequirement {
    pub ipv4: bool,
    pub ipv6: bool,
    pub tcp: bool,
    pub udp: bool,
    pub remote_dns: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct EngineDefinition {
    pub id: EngineId,
    pub name: &'static str,
    pub executable: Option<&'static str>,
    pub delivery: Delivery,
    pub priority: Priority,
}
#[derive(Debug, Clone, Copy)]
pub struct ProviderDefinition {
    pub engine: EngineId,
    pub protocol: Protocol,
    pub intended_output: RouteOutput,
    pub priority: Priority,
    // These are runtime-tested capabilities, not marketing promises.
    pub verified_capabilities: RouteCapabilities,
    pub adapter_implemented: bool,
}

impl ProviderDefinition {
    /// Metadata is never enough to authorize routing; readiness is a separate
    /// runtime gate after an implemented adapter has verified the requested capabilities.
    pub fn eligible(&self, requirement: RouteRequirement) -> bool {
        self.adapter_implemented && self.verified_capabilities.satisfies(requirement)
    }
}
