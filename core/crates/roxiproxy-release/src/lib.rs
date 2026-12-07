//! Release verification only. No installation, execution, networking or signing secrets.
pub mod actions;
pub mod adapters;
pub mod dto;
pub mod errors;
pub mod models;

pub const MAX_MANIFEST_BYTES: u64 = 65_536;
pub const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
