use super::RouteKey;
use serde::{Deserialize, Serialize};

/// Provisioning is distinct from route admission: a private empty kernel
/// boundary does not authorize an application or a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisionPhase {
    Preparing,
    ScopeCreated,
    NamespaceCreated,
    Quarantined,
    BridgeStarting,
    BridgeReady,
    BridgeRevoking,
    Releasing,
    Released,
    PriorBootRetired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionRecord {
    pub version: u16,
    pub key: RouteKey,
    pub boot_id: [u8; 16],
    pub phase: ProvisionPhase,
    pub scope: Option<(u64, u64)>,
    pub network: Option<(u64, u64)>,
}
