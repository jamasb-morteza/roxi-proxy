pub mod models;

pub use models::{AppPaths, XdgEnvironment};

#[cfg(target_os = "linux")]
pub mod adapters;
#[cfg(target_os = "linux")]
pub mod dto;
