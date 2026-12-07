use thiserror::Error;
#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("native diagnostic session is stopping or stopped")]
    NativeSessionStopped,
    #[error("native diagnostic concurrency limit reached")]
    NativeProbeBusy,
    #[error("native diagnostic failed: {0}")]
    NativeProbe(roxiproxy_core::providers::errors::ProviderError),
    #[error("connection identity no longer matches")]
    IdentityMismatch,
    #[error("managed engine rejected configuration or validation could not finish")]
    ConfigValidationFailed,
    #[error("reported engine version does not match signed release")]
    EngineVersionMismatch,
    #[error("profile operation requires explicit consent")]
    ConsentRequired,
    #[error("saved profile or matching credential unavailable")]
    ProfileUnavailable,
    #[error("invalid instance identity or launch policy")]
    Invalid,
    #[error("instance already exists")]
    Duplicate,
    #[error("instance capacity reached")]
    Capacity,
    #[error("instance not found")]
    NotFound,
    #[error("engine process could not be started")]
    Spawn,
    #[error("engine child exited before endpoint verification")]
    Exited,
    #[error("owned local listener did not reach readiness")]
    NotReady,
    #[error("child termination could not be confirmed")]
    Stop,
    #[error("engine version lease unavailable")]
    Lease,
    #[error("private runtime unavailable")]
    Runtime,
}
