use super::Owner;
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// Captured by a trusted admission layer, never deserialized from client IPC.
/// The production layer must independently attest process and scope identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteOwner {
    pub peer: Owner,
    pub start_ticks: u64,
    pub scope_device: u64,
    pub scope_inode: u64,
    pub net_device: u64,
    pub net_inode: u64,
    pub user_device: u64,
    pub user_inode: u64,
    pub boot_id: [u8; 16],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteKey {
    pub slot: u64,
    pub generation: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionFence {
    pub application: u64,
    pub group: Option<u64>,
    pub profile: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSpec {
    pub key: RouteKey,
    pub owner: RouteOwner,
    pub revisions: RevisionFence,
}
impl RouteSpec {
    pub fn ownership_marker(&self) -> String {
        let raw = format!(
            "roxiproxy-route-v1:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
            self.owner.peer.uid,
            self.owner.peer.pid,
            self.owner.start_ticks,
            self.owner.scope_device,
            self.owner.scope_inode,
            self.owner.net_device,
            self.owner.net_inode,
            self.owner.user_device,
            self.owner.user_inode,
            self.key.slot,
            self.key.generation,
            self.revisions.application,
            self.revisions.group.unwrap_or(0),
            self.revisions.profile,
            hex::encode(self.owner.boot_id),
        );
        let digest = ring::digest::digest(&ring::digest::SHA256, raw.as_bytes());
        format!("rp1-{}", hex::encode(&digest.as_ref()[..16]))
    }
}

/// One-shot internal admission receipt, bound to an exact generation.
/// No serialization or privileged transport is provided yet.
#[derive(Debug)]
pub struct Admission {
    pub(crate) spec: RouteSpec,
    pub(crate) expires: Instant,
    pub(crate) incarnation: std::sync::Arc<()>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutePhase {
    Pending,
    Blocked,
    Active,
    RecoveryRequired,
}
