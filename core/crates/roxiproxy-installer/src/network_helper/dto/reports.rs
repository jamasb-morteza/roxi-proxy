use crate::network_helper::models::HelperTransactionOp;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperInstallReport {
    pub version: String,
    pub sha256: String,
    pub main_pid: u32,
    pub service_unit: String,
    pub mount_unit: String,
    pub routing_enabled: bool,
    pub mutation_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperUpgradeReport {
    pub previous_version: String,
    pub active_version: String,
    pub sha256: String,
    pub main_pid: u32,
    pub routing_enabled: bool,
    pub mutation_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperRollbackReport {
    pub previous_version: String,
    pub active_version: String,
    pub sha256: String,
    pub main_pid: u32,
    pub routing_enabled: bool,
    pub mutation_supported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperRecoveryOutcome {
    NoRecoveryNeeded,
    RolledBackToClean,
    RestoredPreviousVersion,
    CompletedUninstall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperRecoveryReport {
    pub outcome: HelperRecoveryOutcome,
    pub recovered_operation: Option<HelperTransactionOp>,
    pub active_version: Option<String>,
    pub main_pid: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperUninstallReport {
    pub removed_version: String,
    pub unmounted_state_dir: bool,
    pub removed_state_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperPackagingStatusReport {
    pub installed: bool,
    pub active_version: Option<String>,
    pub active_sha256: Option<String>,
    pub live_binary_path: PathBuf,
    pub service_unit_name: String,
    pub mount_unit_name: String,
    pub pending_transaction: Option<HelperTransactionOp>,
    pub unit_load_state: String,
    pub unit_active_state: String,
    pub main_pid: u32,
    pub state_mount_valid: bool,
    pub mutation_dropin_installed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperMutationDropinReport {
    pub mutation_dropin_installed: bool,
    pub dropin_path: PathBuf,
    pub dropin_sha256: Option<String>,
    pub main_pid: u32,
    pub routing_enabled: bool,
    pub mutation_supported: bool,
    pub mutation_disabled_confirmed: bool,
}
