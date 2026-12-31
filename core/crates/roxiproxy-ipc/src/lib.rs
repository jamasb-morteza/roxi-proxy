//! Versioned local IPC foundation. Transport is Unix-only in this milestone.
pub mod actions;
#[cfg(unix)]
pub mod adapters;
pub mod dto;
pub mod errors;
#[cfg(unix)]
pub mod handlers;
pub mod services;

pub const PROTOCOL_VERSION: u16 = 1;
pub const EVENT_PROTOCOL_VERSION: u16 = 2;
pub const MAX_FRAME_BYTES: usize = 65_536;
pub const INSTANCE_PROTOCOL_VERSION: u16 = 3;
pub const PROFILE_PROTOCOL_VERSION: u16 = 4;
pub const CONNECTION_PROTOCOL_VERSION: u16 = 5;
pub const NATIVE_DIAGNOSTIC_PROTOCOL_VERSION: u16 = 6;
pub const MONITOR_PROTOCOL_VERSION: u16 = 7;
pub const PROFILE_PROBE_PROTOCOL_VERSION: u16 = 8;
pub const PROFILE_ENDPOINT_PROTOCOL_VERSION: u16 = 9;
