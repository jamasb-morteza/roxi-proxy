#[derive(Debug, thiserror::Error)]
pub enum HelperError {
    #[error("unsafe socket directory or endpoint")]
    UnsafeEndpoint,
    #[error("unauthorized peer")]
    Unauthorized,
    #[error("transport failure")]
    Transport(#[from] std::io::Error),
    #[error("invalid helper frame")]
    Frame(#[from] roxiproxy_ipc::errors::IpcError),
}
