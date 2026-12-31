mod applications;
pub use applications::*;
#[cfg(target_os = "linux")]
mod application_environment;
#[cfg(target_os = "linux")]
pub use application_environment::{
    assemble_launch_environment, initialize_application_environment,
    inspect_application_environment, list_application_env_overrides,
    remove_application_env_override, set_application_env_override,
};
#[cfg(target_os = "linux")]
mod application_identity;
#[cfg(target_os = "linux")]
pub use application_identity::{
    attribute_owned_scope, inspect_application_identity, inspect_application_identity_from_roots,
    observe_application_instances, observe_application_instances_for_report,
};
#[cfg(target_os = "linux")]
mod managed_launcher;
#[cfg(target_os = "linux")]
pub use managed_launcher::{
    GuardedLaunchSession, execute_guarded_launch, execute_guarded_launch_with_guard,
    execute_guarded_launch_with_guard_and_roots, install_managed_launcher,
    install_managed_launcher_with_roots, list_managed_launchers, preview_managed_launcher,
    preview_managed_launcher_with_roots, reconcile_managed_launchers, restore_managed_launcher,
    verify_scope_guard_policy_snapshot,
};
#[cfg(target_os = "linux")]
mod routing_policy;
#[cfg(target_os = "linux")]
pub use routing_policy::{
    clear_whole_device_policy, initialize_routing_policy, plan_routing_policy,
    set_whole_device_policy, show_whole_device_policy,
};
mod route_observability;
#[cfg(target_os = "linux")]
pub use route_observability::inspect_routing_observability;
pub use route_observability::{classify_and_redact_route_failure, evaluate_observability_report};
#[cfg(target_os = "linux")]
mod route_rules;
#[cfg(target_os = "linux")]
pub use route_rules::{
    add_route_rule, add_route_rules_batch, evaluate_route_query, initialize_route_rules,
    inspect_route_rules, remove_route_rule, update_route_rule_settings,
};
mod provider_registry;
pub use provider_registry::{engine_registry, find_provider, provider_registry};
#[cfg(target_os = "linux")]
mod inspect_engines;
#[cfg(target_os = "linux")]
pub use inspect_engines::inspect_engines;
#[cfg(target_os = "linux")]
mod probe_native;
#[cfg(target_os = "linux")]
pub use probe_native::{probe_native, probe_native_with_connector};
#[cfg(target_os = "linux")]
mod manage_profile_metadata;
#[cfg(target_os = "linux")]
pub use manage_profile_metadata::{
    create_profile, delete_profile, rename_profile, show_profile, update_profile,
};
#[cfg(target_os = "linux")]
mod manual_connection;
#[cfg(target_os = "linux")]
pub use manual_connection::{create_manual_connection, preview_manual_connection};
#[cfg(target_os = "linux")]
mod discover_ssh_host_key;
#[cfg(target_os = "linux")]
pub use discover_ssh_host_key::discover_ssh_host_key;
#[cfg(target_os = "linux")]
mod legacy_migration;
#[cfg(target_os = "linux")]
pub use legacy_migration::{apply_legacy_migration, default_legacy_dir, preview_legacy_migration};
#[cfg(target_os = "linux")]
mod manage_profile_groups;
#[cfg(target_os = "linux")]
pub use manage_profile_groups::{
    create_group, delete_group, initialize_groups, list_groups, rename_group,
    replace_group_members, show_group,
};
#[cfg(target_os = "linux")]
mod preview_profile_metadata;
#[cfg(target_os = "linux")]
pub use preview_profile_metadata::preview_profile_metadata;
#[cfg(target_os = "linux")]
mod apply_profile_metadata;
#[cfg(target_os = "linux")]
pub use apply_profile_metadata::apply_profile_metadata;
#[cfg(target_os = "linux")]
mod reimport_profile_metadata;
#[cfg(target_os = "linux")]
pub use reimport_profile_metadata::{apply_metadata_reimport, preview_metadata_reimport};
#[cfg(target_os = "linux")]
mod manage_subscriptions;
#[cfg(target_os = "linux")]
pub use manage_subscriptions::{
    create_subscription, delete_subscription, initialize_subscriptions, list_subscriptions,
    rename_subscription, replace_subscription_references, show_subscription,
};
#[cfg(target_os = "linux")]
mod refresh_subscription;
#[cfg(target_os = "linux")]
pub use refresh_subscription::{apply_subscription_refresh, preview_subscription_refresh};
#[cfg(target_os = "linux")]
mod subscription_history;
#[cfg(target_os = "linux")]
pub use subscription_history::{initialize_subscription_history, subscription_history};
#[cfg(target_os = "linux")]
mod refresh_subscription_file;
#[cfg(target_os = "linux")]
pub use refresh_subscription_file::{apply_subscription_file, preview_subscription_file};
#[cfg(target_os = "linux")]
mod subscription_import;
#[cfg(target_os = "linux")]
pub use subscription_import::{apply_subscription_import, preview_subscription_import};
#[cfg(target_os = "linux")]
mod link_import;
#[cfg(target_os = "linux")]
pub use link_import::{apply_link_file, apply_link_import, preview_link_file, preview_link_import};
#[cfg(target_os = "linux")]
mod client_import;
#[cfg(target_os = "linux")]
pub use client_import::{DesktopClient, apply_client_import, preview_client_import};
#[cfg(target_os = "linux")]
mod assess_refresh_schedule;
#[cfg(target_os = "linux")]
pub use assess_refresh_schedule::{assess_refresh_history, assess_refresh_schedule};
#[cfg(target_os = "linux")]
mod manage_refresh_policy;
#[cfg(target_os = "linux")]
pub use manage_refresh_policy::{
    assess_saved_refresh_policy, initialize_refresh_policy, saved_refresh_policy,
    set_refresh_policy,
};
#[cfg(target_os = "linux")]
mod detached_references;
#[cfg(target_os = "linux")]
pub use detached_references::{detached_references, initialize_detached_references};
#[cfg(target_os = "linux")]
mod probe_history;
#[cfg(target_os = "linux")]
pub use probe_history::{initialize_probe_history, probe_history, record_native_probe_result};
#[cfg(target_os = "linux")]
mod summarize_probe_history;
#[cfg(target_os = "linux")]
pub(crate) use summarize_probe_history::summarize_probe_history;
#[cfg(target_os = "linux")]
mod session_probe_history;
#[cfg(target_os = "linux")]
pub use session_probe_history::{
    initialize_session_probe_history, record_session_probe_result, session_probe_history,
};
#[cfg(target_os = "linux")]
mod preview_application_preflight;
#[cfg(target_os = "linux")]
pub use preview_application_preflight::{
    application_preflight_apps, preview_application_preflight,
};

#[cfg(target_os = "linux")]
mod pin_reviewed_executable;
#[cfg(target_os = "linux")]
pub use pin_reviewed_executable::pin_reviewed_executable;

#[cfg(target_os = "linux")]
mod observe_application_traffic;
#[cfg(target_os = "linux")]
pub use observe_application_traffic::observe_application_traffic;

#[cfg(target_os = "linux")]
mod probe_telegram_transport;
#[cfg(target_os = "linux")]
pub use probe_telegram_transport::probe_telegram_transport;
