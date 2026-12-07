use crate::dto::TransferProgress;
use serde::{Deserialize, Serialize};

pub const HISTORY_LIMIT: usize = 8;
pub const HISTORY_BYTES: u64 = 65_536;
pub const PHASE_LIMIT: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    Install,
    Update,
    Repair,
    Rollback,
    Recover,
    Select,
    Unselect,
    Uninstall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationOutcome {
    Unfinished,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPhase {
    Discovering,
    BundledPayload,
    Downloading,
    Verifying,
    Installing,
    Installed,
    StartingService,
    EnablingService,
    ServiceReady,
    ApplyingMaintenance,
}
impl OperationPhase {
    pub fn from_stage(stage: &str) -> Option<Self> {
        Some(match stage {
            "discovering" => Self::Discovering,
            "bundled_payload" => Self::BundledPayload,
            "downloading" => Self::Downloading,
            "verifying" => Self::Verifying,
            "installing" => Self::Installing,
            "installed" => Self::Installed,
            "starting_service" => Self::StartingService,
            "enabling_service" => Self::EnablingService,
            "service_ready" => Self::ServiceReady,
            "applying_maintenance" => Self::ApplyingMaintenance,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhaseObservation {
    pub at_ms: u64,
    pub stage: OperationPhase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationRecord {
    pub id: u64,
    pub kind: OperationKind,
    pub version: Option<String>,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
    pub outcome: OperationOutcome,
    pub phases: Vec<PhaseObservation>,
    pub transfer: Option<TransferProgress>,
    pub error_code: Option<String>,
}

pub fn known_error(code: &str) -> bool {
    matches!(
        code,
        "RECOVERY_REQUIRED"
            | "INVALID_JOURNAL"
            | "SERVICE_CONFLICT"
            | "ACTIVATION_ROLLED_BACK"
            | "ROLLBACK_FAILED"
            | "DOWNGRADE_FORBIDDEN"
            | "SERVICE_COMMAND_FAILED"
            | "SERVICE_NOT_READY"
            | "MANAGED_RELEASE_INVALID"
            | "TRUST_NOT_CONFIGURED"
            | "INVALID_POLICY"
            | "CONSENT_REQUIRED"
            | "PAYLOAD_UNAVAILABLE"
            | "DOWNLOAD_FAILED"
            | "BOOTSTRAP_BLOCKED"
            | "INSTALL_IO_ERROR"
            | "UNSAFE_DIRECTORY"
            | "INSTALL_BUSY"
            | "INSTALL_CONFLICT"
            | "VERSION_CONFLICT"
            | "UPGRADE_REQUIRED"
            | "INVALID_PATHS"
            | "ROOT_FORBIDDEN"
            | "CORE_PATH_ERROR"
            | "INPUT_ERROR"
            | "SIZE_LIMIT"
            | "INVALID_ENCODING"
            | "BAD_SIGNATURE"
            | "INVALID_MANIFEST"
            | "UNSUPPORTED_MANIFEST"
            | "VERSION_MISMATCH"
            | "KEY_MISMATCH"
            | "TARGET_MISMATCH"
            | "INCOMPATIBLE_IPC"
            | "INVALID_ARTIFACT"
            | "ARTIFACT_SIZE"
            | "ARTIFACT_HASH"
            | "ARTIFACT_FORMAT"
            | "UNRECOGNIZED_ERROR"
    )
}

impl OperationRecord {
    pub fn valid(&self) -> bool {
        const MAX_JS_INTEGER: u64 = 9_007_199_254_740_991;
        self.id > 0
            && self.id <= MAX_JS_INTEGER
            && self.started_at_ms <= self.updated_at_ms
            && self.updated_at_ms <= 253_402_300_799_999
            && self.version.as_ref().is_none_or(|v| {
                v.len() <= 128
                    && semver::Version::parse(v).is_ok_and(|parsed| parsed.to_string() == *v)
            })
            && self.phases.len() <= PHASE_LIMIT
            && self
                .phases
                .iter()
                .all(|p| p.at_ms >= self.started_at_ms && p.at_ms <= self.updated_at_ms)
            && self.phases.windows(2).all(|p| p[0].at_ms <= p[1].at_ms)
            && self
                .transfer
                .as_ref()
                .is_none_or(|t| self.kind == OperationKind::Install && t.valid())
            && (self.outcome == OperationOutcome::Failed) == self.error_code.is_some()
            && self.error_code.as_ref().is_none_or(|e| known_error(e))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistorySnapshot {
    pub schema_version: u32,
    pub records: Vec<OperationRecord>,
}
impl Default for HistorySnapshot {
    fn default() -> Self {
        Self {
            schema_version: 1,
            records: vec![],
        }
    }
}
impl HistorySnapshot {
    pub fn valid(&self) -> bool {
        self.schema_version == 1
            && self.records.len() <= HISTORY_LIMIT
            && self.records.iter().all(OperationRecord::valid)
            && self.records.windows(2).all(|p| p[0].id < p[1].id)
    }
}
