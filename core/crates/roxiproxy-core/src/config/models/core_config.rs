use crate::errors::CoreError;
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

/// Shared settings only. Credentials and proxy profiles are separate future domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreConfig {
    pub schema_version: u32,
    pub log_level: LogLevel,
    pub ipc_timeout_ms: u64,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            log_level: LogLevel::Info,
            ipc_timeout_ms: 3000,
        }
    }
}

impl CoreConfig {
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(CoreError::UnsupportedSchema(self.schema_version));
        }
        if !(100..=30_000).contains(&self.ipc_timeout_ms) {
            return Err(CoreError::InvalidField("ipc_timeout_ms"));
        }
        Ok(())
    }
}
