//! Shared product identity and domain models. No transport or platform dependencies.
pub mod config;
pub mod errors;
pub mod models;
pub mod paths;

pub const PRODUCT_NAME: &str = "RoxiProxy";
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod providers;
