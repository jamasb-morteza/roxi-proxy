mod event_client;
mod framing;
#[cfg(target_os = "linux")]
mod runtime_inspection;
pub use event_client::EventClient;
#[cfg(target_os = "linux")]
pub use runtime_inspection::{RuntimeInspection, inspect_runtime};
mod peer;
mod unix_client;
pub use framing::{read_frame, write_frame};
pub(crate) use peer::verify_peer;
pub use unix_client::probe;

#[cfg(target_os = "linux")]
pub use unix_client::probe_service;
mod instance_client;
pub use instance_client::{list_instances, stop_instance};
mod profile_client;
pub use profile_client::list_profiles;
mod profile_probe_client;
pub use profile_probe_client::probe_profile;
mod profile_endpoint_client;
pub use profile_endpoint_client::start_profile_endpoint;
mod connection_client;
pub use connection_client::{list_connections, stop_connection};
mod native_diagnostic_client;
pub use native_diagnostic_client::{
    list_native_diagnostics, probe_native_diagnostic, start_native_diagnostic,
    stop_native_diagnostic,
};
mod monitor_client;
pub use monitor_client::{monitor_status, probe_group, set_monitor};

#[cfg(target_os = "linux")]
mod network_helper_client;
#[cfg(target_os = "linux")]
pub use network_helper_client::{
    network_helper_confirm_mutation_disabled_for_peer,
    network_helper_register_incarnation_for_peer, network_helper_send_v2_for_peer,
    network_helper_start_tun_v2_for_peer, network_helper_status, network_helper_status_for_peer,
    network_helper_status_v2_for_peer, network_helper_stop_tun_v2_for_peer,
    network_helper_tun_status_v2_for_peer,
};
