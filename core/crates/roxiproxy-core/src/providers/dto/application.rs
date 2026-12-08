use super::ApplicationRouteCapabilities;
use crate::providers::models::{
    ApplicationCompatibility, ApplicationMode, ApplicationRuntime, RuntimeConfidence,
};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeDetection {
    pub runtime: ApplicationRuntime,
    pub confidence: RuntimeConfidence,
    pub evidence: Vec<String>,
    pub warnings: Vec<String>,
    pub strategy: &'static str,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveredApplication {
    pub id: String,
    pub label: String,
    pub description: String,
    pub icon: String,
    pub source: String,
    pub desktop_file: Option<String>,
    pub executable: Option<String>,
    #[serde(skip_serializing)]
    pub argv: Vec<String>,
    pub runtime: RuntimeDetection,
    pub running_processes: Vec<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EffectiveApplicationPolicy {
    pub source: String,
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub mode: ApplicationMode,
    pub compatibility: ApplicationCompatibility,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationItem {
    pub route_capabilities: ApplicationRouteCapabilities,
    pub application: DiscoveredApplication,
    pub saved: bool,
    pub revision: Option<u64>,
    pub label_override: Option<String>,
    pub group_id: Option<String>,
    pub group_label: Option<String>,
    pub individual_policy: Option<ApplicationPolicyInfo>,
    pub effective_policy: Option<EffectiveApplicationPolicy>,
    pub managed_launcher: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationProfileInfo {
    pub id: String,
    pub revision: u64,
    pub label: String,
    pub engine: String,
    pub protocol: String,
    pub has_credential: bool,
    pub app_proxy_supported: bool,
    pub unsupported_reason: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct ApplicationInventory {
    pub schema_version: u32,
    pub initialized: bool,
    pub applications: Vec<ApplicationItem>,
    pub groups: Vec<ApplicationGroupInfo>,
    pub profiles: Vec<ApplicationProfileInfo>,
    pub truncated: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationGroupInfo {
    pub id: String,
    pub revision: u64,
    pub label: String,
    pub members: usize,
    pub policy: Option<ApplicationPolicyInfo>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationPolicyInfo {
    pub profile_id: Option<String>,
    pub profile_revision: Option<u64>,
    pub mode: ApplicationMode,
    pub compatibility: ApplicationCompatibility,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationGroupPage {
    pub groups: Vec<ApplicationGroupInfo>,
    pub next_after: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationMutation {
    pub id: String,
    pub revision: u64,
    pub state: &'static str,
    pub managed_launcher: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationLaunchPlan {
    pub route_capabilities: ApplicationRouteCapabilities,
    pub application_id: String,
    pub policy: Option<EffectiveApplicationPolicy>,
    pub state: &'static str,
    pub reason: &'static str,
    pub alternatives: Vec<ApplicationProfileInfo>,
    pub execution_authorized: bool,
    pub direct_fallback: bool,
}
