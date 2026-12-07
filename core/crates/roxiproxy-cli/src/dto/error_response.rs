use roxiproxy_core::errors::CoreError;
use serde::Serialize;

#[derive(Serialize)]
pub struct ErrorResponse {
    pub code: &'static str,
    pub message: String,
}

impl From<CoreError> for ErrorResponse {
    fn from(error: CoreError) -> Self {
        let code = match &error {
            CoreError::InvalidHome => "INVALID_HOME",
            CoreError::MissingRuntimeDirectory => "MISSING_RUNTIME_DIRECTORY",
            CoreError::UnsupportedSchema(_) => "UNSUPPORTED_SCHEMA",
            CoreError::InvalidField(_) => "INVALID_FIELD",
            CoreError::InvalidToml(_) => "INVALID_TOML",
            CoreError::EncodeConfig(_) => "ENCODE_CONFIG",
            CoreError::ConfigAlreadyExists => "CONFIG_ALREADY_EXISTS",
            CoreError::Io { .. } => "IO_ERROR",
        };
        Self {
            code,
            message: error.to_string(),
        }
    }
}
impl From<roxiproxy_core::providers::errors::ProviderError> for ErrorResponse {
    fn from(error: roxiproxy_core::providers::errors::ProviderError) -> Self {
        Self {
            code: error.code(),
            message: error.to_string(),
        }
    }
}
