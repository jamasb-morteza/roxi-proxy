use std::{io, path::PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("configuration already exists")]
    ConfigAlreadyExists,
    #[error("HOME is missing or not an absolute path")]
    InvalidHome,
    #[error("XDG_RUNTIME_DIR is missing or not an absolute path")]
    MissingRuntimeDirectory,
    #[error("unsupported configuration schema version: {0}")]
    UnsupportedSchema(u32),
    #[error("invalid configuration field: {0}")]
    InvalidField(&'static str),
    #[error("invalid TOML configuration")]
    InvalidToml(#[source] toml::de::Error),
    #[error("could not encode configuration")]
    EncodeConfig(#[source] toml::ser::Error),
    #[error("{operation} failed at {path}: {source}")]
    Io {
        operation: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl CoreError {
    pub(crate) fn io(operation: &'static str, path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            operation,
            path: path.into(),
            source,
        }
    }
}
