mod catalog;
pub use catalog::{Catalog, EngineEntry, ProviderEntry};
#[cfg(target_os = "linux")]
mod engine_inventory;
#[cfg(target_os = "linux")]
pub use engine_inventory::{DiscoveryState, EngineInventory, EngineObservation};
mod native_probe;
pub use native_probe::NativeProbeReport;
mod profile_metadata;
pub use profile_metadata::ProfileMetadata;
#[cfg(target_os = "linux")]
mod ssh_host_key;
#[cfg(target_os = "linux")]
pub use ssh_host_key::SshHostKeyDiscovery;
mod manual_connection;
pub use manual_connection::{
    MAX_MANUAL_CONNECTION_BYTES, ManualAuthInput, ManualConnectionInput, ManualConnectionPreview,
    ManualConnectionReceipt, ManualFingerprint, ManualSecurityInput, ManualShadowsocksMethod,
    ManualSshAuthInput, ManualTransportInput, ManualVlessFlow,
};
mod group_metadata;
pub use group_metadata::{GroupMetadata, GroupPage};
mod import_preview;
pub use import_preview::{
    ImportedMetadata, MAX_PREVIEW_BYTES, MAX_PREVIEW_ROWS, MetadataImportReceipt, MetadataPreview,
    MetadataPreviewInput, MetadataPreviewRow, MetadataPreviewState,
};
mod metadata_reimport;
pub use metadata_reimport::{
    MetadataReimportEntry, MetadataReimportInput, MetadataReimportPreview, MetadataReimportReceipt,
    MetadataReimportRow,
};
mod subscription_metadata;
pub use subscription_metadata::{
    SubscriptionMetadata, SubscriptionPage, SubscriptionReferenceMetadata,
};
mod subscription_refresh;
pub use subscription_refresh::{
    RefreshRow, RefreshState, SubscriptionRefreshEntry, SubscriptionRefreshInput,
    SubscriptionRefreshPreview, SubscriptionRefreshReceipt,
};
mod subscription_import;
pub use subscription_import::{
    ImportedSubscriptionProfile, MAX_SUBSCRIPTION_IMPORT_BYTES, SubscriptionImportPreview,
    SubscriptionImportReceipt, SubscriptionImportRow, SubscriptionImportState,
};
mod subscription_history;
pub use subscription_history::{RefreshAttempt, SubscriptionHistory};
mod refresh_schedule;
pub use refresh_schedule::{RefreshSchedule, RefreshScheduleState};
mod saved_refresh_policy;
pub use saved_refresh_policy::SavedRefreshPolicy;
mod detached_references;
pub use detached_references::{DetachedReference, DetachedReferences};
mod probe_history;
pub use probe_history::{ProbeAttempt, ProbeFreshness, ProbeHistory};
mod probe_metrics;
pub use probe_metrics::{LatencyMetrics, ProbeMetrics};
mod session_probe_history;
pub use session_probe_history::{SessionProbeAttempt, SessionProbeHistory};
mod application;
pub use application::{
    ApplicationGroupInfo, ApplicationGroupPage, ApplicationInventory, ApplicationItem,
    ApplicationLaunchPlan, ApplicationMutation, ApplicationPolicyInfo, ApplicationProfileInfo,
    DiscoveredApplication, EffectiveApplicationPolicy, RuntimeDetection,
};
mod application_entry_paths;
pub use application_entry_paths::ApplicationEntryPaths;
mod application_environment;
pub use application_environment::{
    ApplicationEnvOverrideEntry, ApplicationEnvPolicySummary, AssembleLaunchEnvironmentInput,
    ConflictCategory, ConflictDisposition, ConflictSource, LaunchEnvironmentConflict,
    LaunchEnvironmentReport, SetApplicationEnvOverrideInput,
};
mod application_preflight;
pub use application_preflight::{
    ApplicationPreflightApp, ApplicationPreflightApps, ApplicationPreflightInput,
    ApplicationPreflightReview,
};

mod application_route_capabilities;
pub use application_route_capabilities::{
    ApplicationRouteCapabilities, CompatibilityCandidate, RouteCoverage,
};

mod application_traffic;
pub use application_traffic::{
    ApplicationTrafficReport, SocketPath, TelegramTransportReport, TrafficProcess, TrafficSocket,
};
mod application_identity;
pub use application_identity::{
    ApplicationInstanceObservationReport, AsarEvidenceDto, AttributedProcessDto,
    InstanceSeparationDto, InterpreterContractDto, LauncherChainHopDto, LauncherResolutionReport,
    ObservedInstanceClassification, ObservedProcessInstanceDto, OwnedScopeAttributionReport,
    ResolutionWarningDto, XdgIdentityDto,
};
#[cfg(target_os = "linux")]
mod managed_launcher;
#[cfg(target_os = "linux")]
pub use managed_launcher::{
    GuardedLaunchReceipt, GuardedLaunchRequest, InstallManagedLauncherInput,
    ManagedLauncherPolicyManifest, ManagedLauncherPreview, ManagedLauncherReconcileReport,
    ManagedLauncherRecordDto, ManagedLauncherStatusReport, RestoreManagedLauncherInput,
};
mod routing_policy;
pub use routing_policy::{
    ClearWholeDevicePolicyInput, RoutingCoexistencePlanDto, ScopeRoutingPlanEntry,
    SetWholeDevicePolicyInput, WholeDevicePolicyDto,
};
mod route_observability;
pub use route_observability::{
    ExactProbeEvidenceDto, RoutingObservabilitySnapshotDto, SanitizedFailureDto, ScopeCountersDto,
    ScopeObservabilityReportDto,
};
mod route_rules;
pub use route_rules::{
    AddRouteRuleInput, EvaluateRouteQueryInput, RemoveRouteRuleInput, RouteDecisionDto,
    RouteRuleConflictDto, RouteRuleDto, RouteRuleSetSnapshotDto, RouteRuleSettingsDto,
    UpdateRouteRuleSettingsInput,
};
#[cfg(target_os = "linux")]
mod legacy_migration;
#[cfg(target_os = "linux")]
pub use legacy_migration::{
    LEGACY_MIGRATION_SCHEMA_VERSION, LegacyAppPreviewDto, LegacyGroupPreviewDto, LegacyItemStatus,
    LegacyMigrationCountsDto, LegacyMigrationPreviewDto, LegacyMigrationReceiptDto,
    LegacyProfilePreviewDto, LegacyRulePreviewDto, LegacyWarningDto, MAX_LEGACY_STATE_BYTES,
};
