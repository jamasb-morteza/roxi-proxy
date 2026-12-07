//! Provider metadata, typed connection profiles and repository contracts.
//! No adapter is runnable merely because its protocol or binary is registered.
pub mod actions;
#[cfg(target_os = "linux")]
pub mod adapters;
pub mod contracts;
pub mod dto;
pub mod errors;
pub mod models;
#[cfg(target_os = "linux")]
pub mod repositories;
