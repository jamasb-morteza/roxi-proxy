mod profile;
mod registry;
mod secret;
pub use profile::*;
pub use registry::*;
pub use secret::Credential;
#[cfg(target_os = "linux")]
mod vless_encryption;
#[cfg(target_os = "linux")]
pub use vless_encryption::validate_vless_encryption;
#[cfg(target_os = "linux")]
mod manual_connection;
#[cfg(target_os = "linux")]
pub use manual_connection::ManualConnection;
#[cfg(target_os = "linux")]
mod ssh_host_key;
#[cfg(target_os = "linux")]
pub use ssh_host_key::{
    SshHostKeyAlgorithm, normalize_ssh_host_key, ssh_host_key_fingerprint_sha256,
    validate_ssh_host_key,
};
mod destination;
pub use destination::Destination;
mod profile_group;
pub use profile_group::{
    GroupId, MAX_GROUP_MEMBERS, MAX_GROUPS, ProfileGroup, validate_group_label,
};
#[cfg(target_os = "linux")]
mod metadata_change;
#[cfg(target_os = "linux")]
pub(crate) use metadata_change::MetadataChange;
mod subscription;
pub use subscription::{
    MAX_SUBSCRIPTION_REFERENCES, MAX_SUBSCRIPTIONS, Subscription, SubscriptionId,
    SubscriptionReference, validate_source_key, validate_subscription_label,
};
#[cfg(target_os = "linux")]
mod subscription_refresh;
#[cfg(target_os = "linux")]
pub(crate) use subscription_refresh::{RefreshItem, RefreshSnapshot};
mod refresh_policy;
pub use refresh_policy::RefreshPolicy;
mod session_probe_scope;
pub use session_probe_scope::SessionProbeScope;
mod application;
pub use application::{
    ApplicationCompatibility, ApplicationGroup, ApplicationGroupId, ApplicationId, ApplicationMode,
    ApplicationPolicy, ApplicationRuntime, MAX_APPLICATION_GROUP_LABEL, MAX_APPLICATION_GROUPS,
    MAX_APPLICATIONS, RuntimeConfidence, SavedApplication, SavedApplicationGroupPolicy,
};
mod application_environment;
#[cfg(target_os = "linux")]
pub(crate) use application_environment::ResolvedAppEnvOverride;
pub use application_environment::{
    AssembledLaunchEnvironment, EnvOperation, EnvOperationKind, EnvVarName, MAX_APP_ENV_OVERRIDES,
    MAX_ENV_VALUE_BYTES, MAX_ENV_VAR_NAME, MAX_NO_PROXY_BYTES, PROXY_ADAPTER_VARS,
    ProxyOverlayScheme, ProxyOverlaySpec, SavedAppEnvOverride, WATCHED_RUNTIME_VARS,
    validate_env_value,
};
#[cfg(target_os = "linux")]
mod application_preflight;
#[cfg(target_os = "linux")]
pub(crate) use application_preflight::ApplicationPreflightSnapshot;

#[cfg(target_os = "linux")]
mod daemon_incarnation;
#[cfg(target_os = "linux")]
pub use daemon_incarnation::{
    DAEMON_INCARNATION_SCHEMA_VERSION, DaemonAdmissionTranscript, DaemonIncarnationChallenge,
    DaemonIncarnationHandle, DaemonIncarnationMetadata, DaemonIncarnationProof,
    DaemonIncarnationSecret, INCARNATION_FILENAME, MAX_DAEMON_INCARNATION_BYTES,
    read_verified_incarnation_metadata, sign_daemon_admission, verify_daemon_admission,
};
#[cfg(target_os = "linux")]
mod reviewed_executable;
#[cfg(target_os = "linux")]
pub use reviewed_executable::{ReviewedExecutable, pin_regular_executable_file};
#[cfg(target_os = "linux")]
mod managed_launcher;
#[cfg(target_os = "linux")]
pub(crate) use managed_launcher::ApplicationEffectivePolicySnapshot;
#[cfg(target_os = "linux")]
pub use managed_launcher::{
    ConfinedLaunchSpec, GuardReleaseReason, LauncherDriftState, MANAGED_APP_ID_KEY,
    MANAGED_GENERATION_KEY, MANAGED_LAUNCHER_LEDGER_SCHEMA_VERSION, MANAGED_MANIFEST_HASH_KEY,
    MANAGED_MARKER_KEY, MAX_DESKTOP_FILE_BYTES, MAX_LAUNCH_TARGET_BYTES, MAX_LAUNCH_TARGETS,
    MAX_MANAGED_LAUNCHERS, ManagedLauncherPhase, ScopeGuardLease, ScopeGuardStartRequest,
    SingleInstanceLaunchPolicy, SingleInstanceStrategy, compute_argv_digest,
    escape_desktop_exec_arg, expand_desktop_field_codes, validate_launch_targets,
};
mod application_identity;
pub use application_identity::{
    ArgumentForwarding, FileIdentityStamp, InstanceDiscriminator, InstanceDiscriminatorKind,
    InvocationKind, LauncherHopKind, MAX_FIELD_CODES, MAX_LAUNCHER_CHAIN_HOPS,
    MAX_PROC_CMDLINE_BYTES, MAX_SCOPE_PROCESSES, MAX_SHADOWED_DESKTOP_PATHS,
    MAX_WRAPPER_EXEC_LINES, MAX_WRAPPER_SCRIPT_BYTES, OwnedScopeAnchor, ResolutionStatus,
    SHARED_HOST_EXECUTABLES, ScopeAttributionStrength, SingleInstanceRisk, XdgSourceTier,
    compute_instance_fingerprint, is_ambient_shared_cgroup, is_browser_host_executable,
    is_shared_host_executable, normalize_url_origin,
};
mod routing_policy;
pub use routing_policy::{
    CoexistenceConflictKind, DnsPolicyMode, RoutingPrecedenceSource, ScopeCoexistenceInput,
    TrafficCapabilities, TrafficCapabilityVerdict, TrafficDisposition, WholeDevicePolicy,
    WholeDevicePolicyTarget, evaluate_traffic_capabilities, validate_coexistence,
};
mod route_observability;
pub use route_observability::{
    ExactProbeEvidence, KillSwitchMode, KillSwitchScopeKind, RouteFailureCode, RouteFailureDomain,
    RouteObservabilityState, ScopeCounters, ScopeObservabilityInput, ScopeObservabilityVerdict,
    classify_provider_error, evaluate_scope_observability, sanitize_diagnostic_message,
};
mod route_rules;
pub use route_rules::{
    BUILTIN_IRAN_DOMAIN_SUFFIXES, BUILTIN_LOCAL_DOMAIN_SUFFIXES, BUILTIN_LOCAL_IPV4_CIDRS,
    BUILTIN_LOCAL_IPV6_CIDRS, CountryRuleBundle, DnsDecisionTarget, DnsRuleStrategy,
    MAX_ROUTE_RULES, MAX_RULE_NOTE_BYTES, MAX_RULE_PATTERN_BYTES, MAX_RULE_SET_CIDRS,
    MAX_RULE_SET_DOMAINS, RouteDecision, RouteDecisionTarget, RouteDecisionTier,
    RouteEvaluationContext, RouteMatcher, RouteQuery, RouteRule, RouteRuleAction,
    RouteRuleConflict, RouteRuleConflictKind, RouteRuleMode, RouteRuleScope, RouteRuleSettings,
    RuleConflictSeverity, ScopeDefaultDecision, detect_route_rule_conflicts, domain_matches_suffix,
    evaluate_route_decision, ip_in_cidr_v4, ip_in_cidr_v6, is_valid_rule_id, is_valid_sha256_hex,
    mask_ipv4, mask_ipv6, normalize_domain, parse_route_matcher,
};
#[cfg(target_os = "linux")]
mod legacy_migration;
#[cfg(target_os = "linux")]
pub(crate) use legacy_migration::build_singbox_input;
#[cfg(target_os = "linux")]
pub use legacy_migration::{
    CoreMigrationSnapshot, LegacyMigrationPlan, PlannedAppCreate, PlannedAppGroupCreate,
    PlannedProfileCreate, PlannedProfileGroupCreate, PlannedRouteRuleCreate,
    PlannedRouteRuleSettingsUpdate, PlannedWholeDeviceUpdate, resolve_app_id, resolve_hex32_id,
    sha256_hex,
};
