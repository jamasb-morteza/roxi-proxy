use crate::providers::models::{
    ApplicationRuntime, EnvOperationKind, ProxyOverlaySpec, RuntimeConfidence,
};
use serde::Serialize;
use std::fmt;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictCategory {
    RuntimeOverride,
    ProxyEnvironment,
    ChromiumProxyFlag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictSource {
    InheritedSession,
    DesktopEnvPrefix,
    DesktopArgv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictDisposition {
    InheritedUnchanged,
    OverriddenByAppPolicy,
    UnsetByAppPolicy,
    ManagedByProxyAdapter,
    StrippedForExplicitDirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LaunchEnvironmentConflict {
    pub name: String,
    pub category: ConflictCategory,
    pub source: ConflictSource,
    pub disposition: ConflictDisposition,
    pub reason_code: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationEnvOverrideEntry {
    pub variable: String,
    pub operation: EnvOperationKind,
    pub has_value: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationEnvPolicySummary {
    pub schema_version: u32,
    pub application_id: String,
    pub application_revision: u64,
    pub initialized: bool,
    pub overrides: Vec<ApplicationEnvOverrideEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LaunchEnvironmentReport {
    pub schema_version: u16,
    pub application_id: String,
    pub application_revision: Option<u64>,
    pub runtime: ApplicationRuntime,
    pub runtime_confidence: RuntimeConfidence,
    pub env_policy_initialized: bool,
    pub conflicts: Vec<LaunchEnvironmentConflict>,
    pub applied_overrides: Vec<ApplicationEnvOverrideEntry>,
    pub proxy_adapter_applied: bool,
    pub proxy_scheme: Option<&'static str>,
    pub chromium_flags_applied: bool,
    pub quic_disabled: bool,
    pub execution_authorized: bool,
    pub global_environment_mutated: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SetApplicationEnvOverrideInput {
    pub application_id: String,
    pub revision: u64,
    pub variable: String,
    pub operation: EnvOperationKind,
    pub value: Option<Zeroizing<String>>,
}

impl fmt::Debug for SetApplicationEnvOverrideInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetApplicationEnvOverrideInput")
            .field("application_id", &self.application_id)
            .field("revision", &self.revision)
            .field("variable", &self.variable)
            .field("operation", &self.operation)
            .field("has_value", &self.value.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembleLaunchEnvironmentInput {
    pub application_id: String,
    pub proxy_overlay: Option<ProxyOverlaySpec>,
}
