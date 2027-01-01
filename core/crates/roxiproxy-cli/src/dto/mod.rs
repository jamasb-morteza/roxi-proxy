mod config;
mod doctor;
mod paths;
mod response;
pub use config::{ConfigResponse, ValidateResponse};
pub use doctor::DoctorResponse;
pub use paths::PathsResponse;
pub use response::Response;

pub(crate) mod config_mapping;

mod error_response;
pub use error_response::ErrorResponse;

#[cfg(target_os = "linux")]
mod helper_status;
#[cfg(target_os = "linux")]
pub use helper_status::HelperStatusReport;
#[cfg(target_os = "linux")]
mod whole_device_tun;
#[cfg(target_os = "linux")]
pub use whole_device_tun::WholeDeviceTunStatusReport;
#[cfg(target_os = "linux")]
mod discovery;
#[cfg(target_os = "linux")]
mod status;
#[cfg(target_os = "linux")]
pub use discovery::DiscoveryResponse;
#[cfg(target_os = "linux")]
pub use status::{DaemonStatus, PeerResponse, StatusResponse};

#[cfg(target_os = "linux")]
mod events;
#[cfg(target_os = "linux")]
pub use events::EventsResponse;
#[cfg(target_os = "linux")]
mod profile_admin;
#[cfg(target_os = "linux")]
pub use profile_admin::ProfileAdminResponse;
#[cfg(target_os = "linux")]
mod group_admin;
#[cfg(target_os = "linux")]
pub use group_admin::GroupAdminResponse;
#[cfg(target_os = "linux")]
mod subscription_admin;
#[cfg(target_os = "linux")]
pub use subscription_admin::SubscriptionAdminResponse;

#[cfg(target_os = "linux")]
mod application_admin;
#[cfg(target_os = "linux")]
pub use application_admin::{ApplicationAdminResponse, ApplicationPreflightResult};
#[cfg(target_os = "linux")]
mod routing_admin;
#[cfg(target_os = "linux")]
pub use routing_admin::RoutingAdminResponse;
#[cfg(target_os = "linux")]
mod migrate;
#[cfg(target_os = "linux")]
pub use migrate::MigrateResponse;
