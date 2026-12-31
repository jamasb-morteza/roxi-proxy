use serde::{Deserialize, Serialize};

/// Sanitized real end-to-end probe result for a saved Core profile.
/// Never carries credentials, raw stderr, or unverified routing claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileProbeReport {
    pub profile_id: String,
    pub revision: u64,
    pub engine: String,
    pub protocol: String,
    pub destination: String,
    pub success: bool,
    pub status: Option<u16>,
    pub latency_ms: u64,
    pub checked_at_ms: u64,
    pub route_verified: bool,
    pub error_code: Option<String>,
}

impl ProfileProbeReport {
    pub fn valid(&self) -> bool {
        super::valid_instance_id(&self.profile_id)
            && self.revision > 0
            && ["native", "openssh", "sing-box", "xray"].contains(&self.engine.as_str())
            && !self.protocol.is_empty()
            && self.protocol.len() <= 32
            && !self.destination.is_empty()
            && self.destination.len() <= 253
            && self.status.is_none_or(|s| (100..=599).contains(&s))
            && self.error_code.as_deref().is_none_or(|c| {
                !c.is_empty()
                    && c.len() <= 64
                    && c.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            })
            && (!self.success || (self.route_verified && self.error_code.is_none()))
    }
}
