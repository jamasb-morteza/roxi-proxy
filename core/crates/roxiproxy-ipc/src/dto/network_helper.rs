//! Separate protocol namespace; never accepted by ordinary daemon IPC.
use serde::{Deserialize, Serialize};
pub const NETWORK_HELPER_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHelperRequest {
    pub version: u16,
    pub id: u64,
    pub body: NetworkHelperMethod,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkHelperMethod {
    Status {},
    Apply { generation: u64, consent: bool },
    Revoke { generation: u64, consent: bool },
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkHelperResponse {
    pub version: u16,
    pub id: u64,
    pub reply: NetworkHelperReply,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkHelperReply {
    Status {
        routing_enabled: bool,
        mutation_supported: bool,
    },
    VersionMismatch,
    InvalidRequest,
    MutationDisabled,
}
