mod doctor;
mod initialize_config;
mod inspect_paths;
mod show_config;
mod validate_config;
pub use doctor::doctor;
pub use initialize_config::initialize_config;
pub use inspect_paths::inspect_paths;
pub use show_config::show_config;
pub use validate_config::validate_config;

#[cfg(target_os = "linux")]
mod core_status;
#[cfg(target_os = "linux")]
mod discover_core;
#[cfg(target_os = "linux")]
mod ping_core;
#[cfg(target_os = "linux")]
pub use core_status::core_status;
#[cfg(target_os = "linux")]
pub use discover_core::discover_core;
#[cfg(target_os = "linux")]
pub use ping_core::ping_core;

#[cfg(target_os = "linux")]
mod read_events;
#[cfg(target_os = "linux")]
pub use read_events::read_events;

#[cfg(target_os = "linux")]
mod inspect_engines;
#[cfg(target_os = "linux")]
pub use inspect_engines::inspect_engines;

#[cfg(target_os = "linux")]
pub mod instances;
#[cfg(target_os = "linux")]
mod probe_native;
#[cfg(target_os = "linux")]
pub use probe_native::probe_saved_native;
#[cfg(target_os = "linux")]
pub mod connections;
#[cfg(target_os = "linux")]
pub mod group_admin;
#[cfg(target_os = "linux")]
pub mod native_diagnostics;
#[cfg(target_os = "linux")]
pub mod profile_admin;
#[cfg(target_os = "linux")]
pub mod profiles;
#[cfg(target_os = "linux")]
pub mod subscription_admin;

#[cfg(target_os = "linux")]
pub mod app_launch;
#[cfg(target_os = "linux")]
pub mod app_launcher;
#[cfg(target_os = "linux")]
pub mod app_probe;
#[cfg(target_os = "linux")]
pub mod application_admin;
#[cfg(target_os = "linux")]
pub mod application_preflight;
#[cfg(target_os = "linux")]
pub mod helper_status;
#[cfg(target_os = "linux")]
pub use helper_status::helper_status;
#[cfg(target_os = "linux")]
pub mod desktop_proxy;
#[cfg(target_os = "linux")]
pub mod migrate;
#[cfg(target_os = "linux")]
pub mod profile_endpoint;
#[cfg(target_os = "linux")]
pub mod recovery;
#[cfg(target_os = "linux")]
pub mod routing_admin;
#[cfg(target_os = "linux")]
pub mod whole_device_tun;
