use thiserror::Error;
#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("proxy connection or negotiation failed")]
    ProxyConnect,
    #[error("proxy rejected authentication")]
    ProxyAuthentication,
    #[error("proxy refused the requested tunnel")]
    ProxyRejected,
    #[error("proxy returned an invalid response")]
    ProxyResponse,
    #[error("TLS identity verification or negotiation failed")]
    TlsVerification,
    #[error("route operation timed out")]
    RouteTimeout,
    #[error("route probe requires explicit consent")]
    ConsentRequired,
    #[error("destination returned an invalid probe response")]
    ProbeResponse,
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
            Self::ProxyConnect => "PROXY_CONNECT_FAILED",
            Self::ProxyAuthentication => "PROXY_AUTH_FAILED",
            Self::ProxyRejected => "PROXY_REJECTED",
            Self::ProxyResponse => "PROXY_INVALID_RESPONSE",
            Self::TlsVerification => "TLS_VERIFICATION_FAILED",
            Self::RouteTimeout => "ROUTE_TIMEOUT",
            Self::ConsentRequired => "CONSENT_REQUIRED",
            Self::ProbeResponse => "PROBE_INVALID_RESPONSE",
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
