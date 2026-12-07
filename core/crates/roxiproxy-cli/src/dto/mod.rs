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
mod discovery;
#[cfg(target_os = "linux")]
mod status;
#[cfg(target_os = "linux")]
pub use discovery::{BinaryCandidate, BinarySource, DiscoveryResponse};
#[cfg(target_os = "linux")]
pub use status::{DaemonStatus, PeerResponse, StatusResponse};

#[cfg(target_os = "linux")]
mod events;
#[cfg(target_os = "linux")]
pub use events::EventsResponse;

#[cfg(target_os = "linux")]
mod engine_inventory;
#[cfg(target_os = "linux")]
pub use engine_inventory::{DiscoveryState, EngineInventory, EngineObservation};
