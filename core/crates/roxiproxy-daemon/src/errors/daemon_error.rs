use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("invalid core configuration or paths: {0}")]
    Core(#[from] roxiproxy_core::errors::CoreError),
    #[error("daemon I/O error")]
    Io(#[from] std::io::Error),
    #[error(
        "runtime directory must be a real directory owned by the effective user with mode 0700"
    )]
    UnsafeRuntime,
    #[error("unsafe daemon lock file")]
    UnsafeLock,
    #[error("another daemon holds the instance lock")]
    AlreadyRunning,
    #[error("unsafe or occupied Unix socket path")]
    UnsafeSocket,
    #[error("existing Unix socket is active or could not be verified stale")]
    SocketBusy,
}
