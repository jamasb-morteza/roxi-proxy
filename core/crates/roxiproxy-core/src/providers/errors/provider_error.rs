use thiserror::Error;
#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("invalid provider profile field: {0}")]
    InvalidField(&'static str),
    #[error("engine and protocol combination is unsupported")]
    UnsupportedProvider,
    #[error("provider adapter or operation is not implemented")]
    UnsupportedOperation,
    #[error("profile revision conflict")]
    Conflict,
    #[error("profile not found")]
    NotFound,
    #[error("repository unavailable or unsafe")]
    Storage,
    #[error("unsupported repository schema")]
    Schema,
    #[error("credential unavailable or integrity verification failed")]
    Credential,
    #[error("repository is busy")]
    Busy,
    #[error("repository capacity reached")]
    Capacity,
}
impl ProviderError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidField(_) => "INVALID_PROFILE",
            Self::UnsupportedProvider => "UNSUPPORTED_PROVIDER",
            Self::UnsupportedOperation => "UNSUPPORTED_OPERATION",
            Self::Conflict => "PROFILE_CONFLICT",
            Self::NotFound => "PROFILE_NOT_FOUND",
            Self::Storage => "PROVIDER_STORAGE_ERROR",
            Self::Schema => "PROVIDER_SCHEMA_UNSUPPORTED",
            Self::Credential => "CREDENTIAL_UNAVAILABLE",
            Self::Busy => "PROVIDER_STORAGE_BUSY",
            Self::Capacity => "PROVIDER_STORAGE_CAPACITY",
        }
    }
}
