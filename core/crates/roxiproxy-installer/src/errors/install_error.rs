use thiserror::Error;

#[derive(Debug, Error)]
pub enum InstallError {
    #[error("managed engine version probe failed")]
    EngineVersionProbe,
    #[error("an interrupted activation requires explicit recovery")]
    RecoveryRequired,
    #[error("activation journal is invalid or does not match the trusted installation")]
    InvalidJournal,
    #[error("systemd user manager is unavailable or command failed")]
    ServiceCommand,
    #[error("service unit is not owned by RoxiProxy or contains overrides")]
    ServiceConflict,
    #[error("managed daemon did not reach verified readiness")]
    ServiceNotReady,
    #[error("managed release is absent or invalid")]
    ManagedReleaseInvalid,
    #[error("version activation failed; previous version restored")]
    ActivationRolledBack,
    #[error("version activation failed and rollback could not be verified")]
    RollbackFailed,
    #[error("explicit update requires a newer release")]
    DowngradeForbidden,
    #[error("release trust pins have not been configured at build time")]
    TrustNotConfigured,
    #[error("invalid release trust policy")]
    InvalidPolicy,
    #[error("installation requires explicit user consent")]
    ConsentRequired,
    #[error("bundled payload is absent and online fallback is unavailable")]
    PayloadUnavailable,
    #[error("release download failed or exceeded its limits")]
    DownloadFailed,
    #[error("existing Core or unsafe runtime prevents bootstrap installation")]
    BootstrapBlocked,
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
    #[error("privileged operation requires host root controller")]
    RootRequired,
    #[error("network helper state mount is missing, shared or unsafe")]
    StateMountInvalid,
    #[error("release verification failed: {0}")]
    Release(#[from] roxiproxy_release::errors::ReleaseError),
    #[error("core paths could not be resolved")]
    Core(#[from] roxiproxy_core::errors::CoreError),
}
impl InstallError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::EngineVersionProbe => "ENGINE_VERSION_PROBE_FAILED",
            Self::RecoveryRequired => "RECOVERY_REQUIRED",
            Self::InvalidJournal => "INVALID_JOURNAL",
            Self::ServiceConflict => "SERVICE_CONFLICT",
            Self::ActivationRolledBack => "ACTIVATION_ROLLED_BACK",
            Self::RollbackFailed => "ROLLBACK_FAILED",
            Self::DowngradeForbidden => "DOWNGRADE_FORBIDDEN",
            Self::ServiceCommand => "SERVICE_COMMAND_FAILED",
            Self::ServiceNotReady => "SERVICE_NOT_READY",
            Self::ManagedReleaseInvalid => "MANAGED_RELEASE_INVALID",
            Self::TrustNotConfigured => "TRUST_NOT_CONFIGURED",
            Self::InvalidPolicy => "INVALID_POLICY",
            Self::ConsentRequired => "CONSENT_REQUIRED",
            Self::PayloadUnavailable => "PAYLOAD_UNAVAILABLE",
            Self::DownloadFailed => "DOWNLOAD_FAILED",
            Self::BootstrapBlocked => "BOOTSTRAP_BLOCKED",
            Self::Io(_) => "INSTALL_IO_ERROR",
            Self::UnsafeDirectory => "UNSAFE_DIRECTORY",
            Self::Busy => "INSTALL_BUSY",
            Self::Conflict(_) => "INSTALL_CONFLICT",
            Self::VersionConflict => "VERSION_CONFLICT",
            Self::UpgradeRequired => "UPGRADE_REQUIRED",
            Self::InvalidPaths => "INVALID_PATHS",
            Self::RootForbidden => "ROOT_FORBIDDEN",
            Self::RootRequired => "ROOT_REQUIRED",
            Self::StateMountInvalid => "STATE_MOUNT_INVALID",
            Self::Release(e) => e.code(),
            Self::Core(_) => "CORE_PATH_ERROR",
        }
    }
}
