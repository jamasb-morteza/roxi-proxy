use crate::providers::{
    dto::OwnedScopeAttributionReport,
    models::{
        ApplicationCompatibility, ApplicationMode, LauncherDriftState, ManagedLauncherPhase,
        SingleInstanceLaunchPolicy, SingleInstanceRisk, SingleInstanceStrategy,
    },
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedLauncherPolicyManifest {
    pub schema_version: u32,
    pub application_id: String,
    pub application_revision: u64,
    pub group_id: Option<String>,
    pub group_revision: Option<u64>,
    pub effective_source: String,
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub mode: ApplicationMode,
    pub compatibility: ApplicationCompatibility,
    pub identity_review_digest: String,
    pub instance_fingerprint: String,
    pub single_instance_risk: SingleInstanceRisk,
    pub single_instance_strategy: SingleInstanceStrategy,
    pub preserved_field_codes: Vec<String>,
    pub dbus_activation_disabled: bool,
    pub stripped_desktop_actions: usize,
    pub env_policy_initialized: bool,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedLauncherPreview {
    pub schema_version: u32,
    pub application_id: String,
    pub installable: bool,
    pub blocking_reasons: Vec<&'static str>,
    pub target_desktop_path: Option<String>,
    pub source_desktop_path: Option<String>,
    pub original_exists_at_target: bool,
    pub generated_desktop_sha256: Option<String>,
    pub generated_exec_preview: Option<String>,
    pub policy_manifest: Option<ManagedLauncherPolicyManifest>,
    pub execution_authorized: bool,
    pub managed_launcher: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedLauncherRecordDto {
    pub application_id: String,
    pub generation: u64,
    pub phase: ManagedLauncherPhase,
    pub drift: LauncherDriftState,
    pub target_desktop_path: String,
    pub source_desktop_path: String,
    pub original_existed_at_target: bool,
    pub original_sha256: Option<String>,
    pub installed_sha256: String,
    pub manifest: ManagedLauncherPolicyManifest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedLauncherStatusReport {
    pub schema_version: u32,
    pub ledger_initialized: bool,
    pub next_generation: u64,
    pub pending_recovery_count: usize,
    pub records: Vec<ManagedLauncherRecordDto>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallManagedLauncherInput {
    pub application_id: String,
    pub expected_application_revision: u64,
    pub expected_identity_digest: String,
    pub expected_manifest_sha256: String,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreManagedLauncherInput {
    pub application_id: String,
    pub expected_generation: u64,
    pub force_overwrite_modified: bool,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedLauncherReconcileReport {
    pub schema_version: u32,
    pub rolled_back_installs: Vec<String>,
    pub completed_restores: Vec<String>,
    pub unresolved_conflicts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedLaunchRequest {
    pub application_id: String,
    pub expected_application_revision: u64,
    pub expected_identity_digest: String,
    pub single_instance_policy: SingleInstanceLaunchPolicy,
    pub explicit_direct_confirmed: bool,
    pub launch_targets: Vec<String>,
    pub consent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuardedLaunchReceipt {
    pub schema_version: u32,
    pub application_id: String,
    pub application_revision: u64,
    pub effective_mode: ApplicationMode,
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub lease_id: String,
    pub generation: u64,
    pub pid: u32,
    pub start_ticks: u64,
    pub direct_fallback: bool,
    pub global_environment_mutated: bool,
    pub field_codes_preserved: Vec<String>,
    pub single_instance_strategy: SingleInstanceStrategy,
    pub scope_attribution: OwnedScopeAttributionReport,
}
