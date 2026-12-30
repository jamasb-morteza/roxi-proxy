//! Unprivileged, create-only Core installation. Service lifecycle and upgrades are separate.
#![cfg(target_os = "linux")]
pub mod actions;
pub mod adapters;
pub mod dto;
pub mod engines;
pub mod errors;
pub mod models;
pub mod network_helper;
pub mod terminal;
