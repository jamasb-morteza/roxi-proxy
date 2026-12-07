use crate::errors::DaemonError;
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    time::timeout,
};

pub struct BoundSocket {
    pub listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}

fn identity(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn owned_socket(meta: &fs::Metadata) -> bool {
    meta.file_type().is_socket() && meta.uid() == rustix::process::geteuid().as_raw()
}

impl BoundSocket {
    /// Caller holds InstanceLock and has validated the private runtime directory.
    pub async fn bind(path: &Path) -> Result<Self, DaemonError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if !owned_socket(&meta) {
                    return Err(DaemonError::UnsafeSocket);
                }
                match timeout(Duration::from_millis(500), UnixStream::connect(path)).await {
                    Ok(Err(err)) if err.kind() == ErrorKind::ConnectionRefused => (),
                    _ => return Err(DaemonError::SocketBusy),
                }
                let current = fs::symlink_metadata(path)?;
                if !owned_socket(&current) || identity(&current) != identity(&meta) {
                    return Err(DaemonError::UnsafeSocket);
                }
                fs::remove_file(path)?;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
        let listener = UnixListener::bind(path)?;
        let meta = fs::symlink_metadata(path)?;
        if !owned_socket(&meta) {
            return Err(DaemonError::UnsafeSocket);
        }
        let bound = Self {
            listener,
            path: path.into(),
            identity: identity(&meta),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let verified = fs::symlink_metadata(path)?;
        if !owned_socket(&verified)
            || identity(&verified) != bound.identity
            || verified.mode() & 0o7777 != 0o600
        {
            return Err(DaemonError::UnsafeSocket);
        }
        Ok(bound)
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && owned_socket(&meta)
            && identity(&meta) == self.identity
            && fs::remove_file(&self.path).is_err()
        {
            tracing::warn!("socket cleanup failed");
        }
    }
}
