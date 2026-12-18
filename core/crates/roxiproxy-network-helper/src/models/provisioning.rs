use super::{RevisionFence, RouteKey, RouteOwner, RouteSpec};
use serde::{Deserialize, Serialize};

/// Provisioning is distinct from route admission: a private empty kernel
/// boundary does not authorize an application or a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisionPhase {
    Preparing,
    ScopeCreated,
    NamespaceCreated,
    AnchorPrepared,
    AnchorMounted,
    Quarantined,
    BridgeStarting,
    BridgeReady,
    BridgeRevoking,
    RouteAssociated,
    Releasing,
    Released,
    PriorBootRetired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorIdentity {
    pub directory: (u64, u64),
    pub placeholder: (u64, u64),
    pub mount_namespace: (u64, u64),
    pub parent_mount: u64,
    pub mount: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteAssociation {
    pub owner: RouteOwner,
    pub revisions: RevisionFence,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<AnchorIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_association: Option<RouteAssociation>,
}

impl ProvisionRecord {
    pub fn associated_route_spec(&self) -> Option<RouteSpec> {
        let association = self.route_association?;
        Some(RouteSpec {
            key: self.key,
            owner: association.owner,
            revisions: association.revisions,
        })
    }
}
