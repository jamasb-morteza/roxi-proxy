use crate::errors::IpcError;
use tokio::net::UnixStream;

/// Kernel-provided peer credentials, checked on both client and server.
pub(crate) fn verify_peer(stream: &UnixStream) -> Result<(), IpcError> {
    if stream.peer_cred()?.uid() != rustix::process::geteuid().as_raw() {
        return Err(IpcError::UnauthorizedPeer);
    }
    Ok(())
}
