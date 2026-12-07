//! Linux user daemon lifecycle. No privileged operations or provider routing.
#[cfg(target_os = "linux")]
pub mod actions;
#[cfg(target_os = "linux")]
pub mod adapters;
#[cfg(target_os = "linux")]
pub mod dto;
#[cfg(target_os = "linux")]
pub mod errors;
#[cfg(target_os = "linux")]
pub mod handlers;

#[cfg(target_os = "linux")]
pub mod engines;
