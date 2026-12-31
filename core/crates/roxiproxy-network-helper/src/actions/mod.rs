mod anchored_route;
pub use anchored_route::{
    open_anchored_route_lifecycle, open_anchored_route_lifecycle_fixture,
    reconcile_and_release_anchored_route, reconcile_and_release_anchored_route_fixture,
};
mod combined_recovery;
pub use combined_recovery::{recover_associated_scope, recover_associated_scope_fixture};
mod confined_launch;
pub use confined_launch::{
    open_anchored_launch_guard, open_anchored_launch_guard_fixture, run_confined_exec_gate,
};
mod dispatch;
pub use dispatch::dispatch;
mod dispatch_v2;
pub use dispatch_v2::dispatch_v2;
mod v2_handoff;
pub use v2_handoff::{
    RegisteredDaemonIncarnation, register_daemon_incarnation, register_daemon_incarnation_detailed,
};
mod ownership_journal;
pub use ownership_journal::{JournalError, OwnershipJournal};
mod route_lifecycle;
#[cfg(test)]
mod service_backend;
pub use route_lifecycle::{LifecycleError, RouteLifecycle};

mod supervise_fixture;
pub use supervise_fixture::FixtureSupervisor;

mod owned_namespace;
pub use owned_namespace::OwnedNamespace;

mod authenticated_relay;
pub use authenticated_relay::AuthenticatedRelay;

pub(crate) mod native_fixture_launcher;
pub use native_fixture_launcher::native_fixture_entry;

mod native_bridge_payload;
pub use native_bridge_payload::{native_bridge_descendant, native_bridge_payload};
mod native_confinement;
pub use native_confinement::{native_bridge_entry, provisioned_bridge_entry};

mod observe_fixture_flow;
pub use observe_fixture_flow::observe_fixture_flow;
mod multi_scope_routing;
pub use multi_scope_routing::{
    apply_multi_scope_fixture, revoke_multi_scope_fixture, teardown_multi_scope_fixture,
};
mod kill_switch_recovery;
pub use kill_switch_recovery::{
    apply_managed_multi_scope_fixture, engage_kill_switch_fixture,
    read_multi_scope_counters_fixture, reconcile_controller_crash_fixture,
    release_reconciled_fixture,
};
mod route_rules_enforcement;
pub use route_rules_enforcement::{
    apply_route_rules_fixture, replace_route_rules_fixture, teardown_route_rules_fixture,
};
