use crate::providers::{
    dto::RuntimeDetection,
    models::{
        ArgumentForwarding, FileIdentityStamp, InstanceDiscriminator, InvocationKind,
        LauncherHopKind, ResolutionStatus, ScopeAttributionStrength, SingleInstanceRisk,
        XdgSourceTier,
    },
};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XdgIdentityDto {
    pub application_id: String,
    pub canonical_desktop_id: Option<String>,
    pub source_tier: XdgSourceTier,
    pub desktop_file: Option<String>,
    pub desktop_stamp: Option<FileIdentityStamp>,
    pub shadowed_desktop_files: Vec<String>,
    pub try_exec: Option<String>,
    pub try_exec_exists: Option<bool>,
    pub working_directory: Option<String>,
    pub startup_wm_class: Option<String>,
    pub dbus_activatable: bool,
    pub terminal: bool,
    pub field_codes: Vec<String>,
    /// Variable names only; values are never exposed.
    pub desktop_env_var_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LauncherChainHopDto {
    pub index: usize,
    pub kind: LauncherHopKind,
    pub path: String,
    pub target_path: Option<String>,
    pub stamp: Option<FileIdentityStamp>,
    pub executable_safe: Option<bool>,
    pub shebang_interpreter: Option<String>,
    /// Variable names only; values are never exposed.
    pub wrapper_env_var_names: Vec<String>,
    pub argument_forwarding: ArgumentForwarding,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AsarEvidenceDto {
    pub path: String,
    pub source: &'static str,
    pub stamp: Option<FileIdentityStamp>,
    pub header_magic_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InterpreterContractDto {
    pub interpreter_path: String,
    pub interpreter_stamp: Option<FileIdentityStamp>,
    pub payload_kind: &'static str,
    pub payload_target: Option<String>,
    pub payload_stamp: Option<FileIdentityStamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstanceSeparationDto {
    pub shared_executable: bool,
    pub instance_fingerprint: String,
    pub discriminators: Vec<InstanceDiscriminator>,
    pub single_instance_risk: SingleInstanceRisk,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolutionWarningDto {
    pub code: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LauncherResolutionReport {
    pub schema_version: u32,
    pub application_id: String,
    pub status: ResolutionStatus,
    pub invocation_kind: InvocationKind,
    pub xdg_identity: XdgIdentityDto,
    pub chain: Vec<LauncherChainHopDto>,
    pub real_executable: Option<String>,
    pub real_executable_stamp: Option<FileIdentityStamp>,
    pub real_executable_safe: bool,
    pub asar_evidence: Vec<AsarEvidenceDto>,
    pub interpreter_contract: Option<InterpreterContractDto>,
    pub runtime: RuntimeDetection,
    pub instance_separation: InstanceSeparationDto,
    pub warnings: Vec<ResolutionWarningDto>,
    pub review_digest: String,
    pub execution_authorized: bool,
    pub managed_launcher: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedInstanceClassification {
    MatchedInstance,
    DistinctInstanceSameExecutable,
    AmbiguousSharedExecutable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedProcessInstanceDto {
    pub pid: u32,
    pub parent_pid: u32,
    pub start_ticks: u64,
    pub executable_path: String,
    pub executable_device: u64,
    pub executable_inode: u64,
    pub cgroup_path: Option<String>,
    pub classification: ObservedInstanceClassification,
    pub instance_fingerprint: String,
    pub discriminators: Vec<InstanceDiscriminator>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationInstanceObservationReport {
    pub schema_version: u32,
    pub application_id: String,
    pub target_executable: Option<String>,
    pub target_fingerprint: String,
    pub shared_executable: bool,
    pub matched_instances: Vec<ObservedProcessInstanceDto>,
    pub distinct_same_executable_instances: Vec<ObservedProcessInstanceDto>,
    pub ambiguous_same_executable_instances: Vec<ObservedProcessInstanceDto>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttributedProcessDto {
    pub pid: u32,
    pub parent_pid: u32,
    pub start_ticks: u64,
    pub executable_basename: String,
    pub executable_device: u64,
    pub executable_inode: u64,
    pub cgroup_path: Option<String>,
    pub cgroup_device: Option<u64>,
    pub cgroup_inode: Option<u64>,
    pub network_namespace_inode: u64,
    pub is_scope_root: bool,
    pub attributed_by: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnedScopeAttributionReport {
    pub schema_version: u32,
    pub attribution_strength: ScopeAttributionStrength,
    pub cgroup_path: Option<String>,
    pub cgroup_device: Option<u64>,
    pub cgroup_inode: Option<u64>,
    pub root_pid: Option<u32>,
    pub root_start_ticks: Option<u64>,
    pub processes: Vec<AttributedProcessDto>,
    pub excluded_same_executable_outside_scope: usize,
    pub warnings: Vec<String>,
}
