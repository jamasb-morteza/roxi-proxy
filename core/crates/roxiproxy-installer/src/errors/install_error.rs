use thiserror::Error;

#[derive(Debug, Error)]
pub enum InstallError {
    #[error("installation filesystem operation failed")]
    Io(#[from] std::io::Error),
    #[error("installation directory is unsafe or not owned by current user")]
    UnsafeDirectory,
    #[error("another installer holds the lock")]
    Busy,
    #[error("unmanaged or conflicting Core entrypoint: {0}")]
    Conflict(String),
    #[error("existing version differs from verified release; explicit repair required")]
    VersionConflict,
    #[error("another version is active; use the future upgrade operation")]
    UpgradeRequired,
    #[error("invalid installation paths")]
    InvalidPaths,
    #[error("root installation is not supported")]
    RootForbidden,
    #[error("release verification failed: {0}")]
    Release(#[from] roxiproxy_release::errors::ReleaseError),
    #[error("core paths could not be resolved")]
    Core(#[from] roxiproxy_core::errors::CoreError),
}
impl InstallError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "INSTALL_IO_ERROR",
            Self::UnsafeDirectory => "UNSAFE_DIRECTORY",
            Self::Busy => "INSTALL_BUSY",
            Self::Conflict(_) => "INSTALL_CONFLICT",
            Self::VersionConflict => "VERSION_CONFLICT",
            Self::UpgradeRequired => "UPGRADE_REQUIRED",
            Self::InvalidPaths => "INVALID_PATHS",
            Self::RootForbidden => "ROOT_FORBIDDEN",
            Self::Release(e) => e.code(),
            Self::Core(_) => "CORE_PATH_ERROR",
        }
    }
}
