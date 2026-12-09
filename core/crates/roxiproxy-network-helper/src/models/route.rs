use super::Owner;
use std::time::Instant;

/// Captured by a trusted admission layer, never deserialized from client IPC.
/// The production layer must independently attest process and scope identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteOwner {
    pub peer: Owner,
    pub start_ticks: u64,
    pub scope_device: u64,
    pub scope_inode: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteKey {
    pub slot: u64,
    pub generation: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionFence {
    pub application: u64,
    pub group: Option<u64>,
    pub profile: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteSpec {
    pub key: RouteKey,
    pub owner: RouteOwner,
    pub revisions: RevisionFence,
}
/// One-shot internal admission receipt, bound to an exact generation.
/// No serialization or privileged transport is provided yet.
#[derive(Debug)]
pub struct Admission {
    pub(crate) spec: RouteSpec,
    pub(crate) expires: Instant,
    pub(crate) incarnation: std::sync::Arc<()>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePhase {
    Pending,
    Blocked,
    Active,
    RecoveryRequired,
}
