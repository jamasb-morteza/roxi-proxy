use serde::{Deserialize, Serialize};

/// Explicit consent request to install the root-owned network helper binary and systemd units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperInstallRequest {
    pub allowed_uid: u32,
    pub socket_gid: u32,
    pub consent_confirmed: bool,
}

/// Explicit consent request to upgrade the active network helper to a newer signed release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperUpgradeRequest {
    pub allowed_uid: u32,
    pub socket_gid: u32,
    pub consent_confirmed: bool,
}

/// Explicit consent request to roll back the network helper to a prior staged signed version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperRollbackRequest {
    pub target_version: String,
    pub allowed_uid: u32,
    pub socket_gid: u32,
    pub consent_confirmed: bool,
}

/// Explicit consent request to recover an interrupted helper packaging transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperRecoverRequest {
    pub consent_confirmed: bool,
}

/// Explicit consent request to cleanly stop, unmount, and remove the managed helper package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperUninstallRequest {
    pub consent_confirmed: bool,
    pub remove_empty_state_dir: bool,
}

/// Explicit consent request to install or remove the opt-in `RP-06B.07` mutation drop-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperMutationDropinRequest {
    pub allowed_uid: u32,
    pub socket_gid: u32,
    pub consent_confirmed: bool,
}
