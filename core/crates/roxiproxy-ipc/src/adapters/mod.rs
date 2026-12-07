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
mod connection_client;
pub use connection_client::{list_connections, stop_connection};
