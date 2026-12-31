use crate::dto::RemoteErrorCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC I/O failed")]
    Io(#[from] std::io::Error),
    #[error("IPC frame is empty or exceeds size limit")]
    InvalidFrameSize,
    #[error("invalid IPC JSON")]
    InvalidJson(#[source] serde_json::Error),
    #[error("IPC operation timed out")]
    Timeout,
    #[error("IPC peer is not the current effective user")]
    UnauthorizedPeer,
    #[error("daemon registration refused ({code}): {detail}")]
    RegistrationRefused { code: String, detail: String },
    #[error("invalid or unexpected IPC response")]
    UnexpectedResponse,
    #[error("remote IPC error: {0:?}")]
    Remote(RemoteErrorCode),
}
