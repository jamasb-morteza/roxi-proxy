use roxiproxy_core::providers::dto::{
    ApplicationEnvPolicySummary, ApplicationGroupInfo, ApplicationInstanceObservationReport,
    ApplicationInventory, ApplicationLaunchPlan, ApplicationMutation, ApplicationPreflightReview,
    GuardedLaunchReceipt, LaunchEnvironmentReport, LauncherResolutionReport,
    ManagedLauncherPreview, ManagedLauncherStatusReport, NativeProbeReport,
};
use serde::Serialize;
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApplicationAdminResponse {
    Initialized { schema_version: u32 },
    Inventory(Box<ApplicationInventory>),
    Group(ApplicationGroupInfo),
    Mutation(ApplicationMutation),
    Plan(ApplicationLaunchPlan),
    PreflightReview(ApplicationPreflightReview),
    PreflightApps(roxiproxy_core::providers::dto::ApplicationPreflightApps),
    EnvPolicy(ApplicationEnvPolicySummary),
    EnvReport(LaunchEnvironmentReport),
    IdentityReport(Box<LauncherResolutionReport>),
    InstanceObservation(ApplicationInstanceObservationReport),
    ManagedLauncherPreview(Box<ManagedLauncherPreview>),
    ManagedLauncherStatus(ManagedLauncherStatusReport),
    GuardedLaunch(Box<GuardedLaunchReceipt>),
}

#[derive(Debug, Serialize)]
pub struct ApplicationPreflightResult {
    pub review: ApplicationPreflightReview,
    pub state: &'static str,
    pub error_code: Option<&'static str>,
    pub observation: Option<NativeProbeReport>,
    pub policy_current: bool,
    pub route_scope: &'static str,
    pub execution_authorized: bool,
    pub direct_fallback: bool,
}
