use roxiproxy_core::providers::models::{EngineId, Protocol, Security, Transport};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedProfileInfo {
    pub id: String,
    pub revision: u64,
    pub label: String,
    pub engine: EngineId,
    pub protocol: Protocol,
    pub transport: Transport,
    pub security: Security,
    pub has_credential: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilePage {
    pub profiles: Vec<SavedProfileInfo>,
    pub next_after: Option<String>,
}
pub const PROFILE_PAGE_LIMIT: u16 = 50;
