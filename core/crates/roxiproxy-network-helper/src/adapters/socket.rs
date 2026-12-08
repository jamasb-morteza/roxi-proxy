use crate::errors::HelperError;
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::net::UnixListener;

/// Foundation only: same-UID, private test directory. Never bind as root.
/// No stale socket unlinking or arbitrary chown.
pub struct PrivateSocket {
    pub listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}
impl PrivateSocket {
    pub fn bind(path: &Path) -> Result<Self, HelperError> {
        let uid = rustix::process::geteuid().as_raw();
        let parent = path.parent().ok_or(HelperError::UnsafeEndpoint)?;
        let meta = fs::symlink_metadata(parent)?;
        if uid == 0
            || !path.is_absolute()
            || !meta.is_dir()
            || meta.uid() != uid
            || meta.mode() & 0o7777 != 0o700
            || fs::canonicalize(parent)? != parent
        {
            return Err(HelperError::UnsafeEndpoint);
        }
        // bind refuses existing files/sockets; never replace them.
        let listener = UnixListener::bind(path)?;
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() || meta.uid() != uid {
            return Err(HelperError::UnsafeEndpoint);
        }
        let socket = Self {
            listener,
            path: path.into(),
            identity: (meta.dev(), meta.ino()),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(socket)
    }
}
impl Drop for PrivateSocket {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && (meta.dev(), meta.ino()) == self.identity
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
