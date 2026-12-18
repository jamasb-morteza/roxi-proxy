use crate::errors::HelperError;
use std::{
    fs,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream as StdUnixStream,
    },
    path::{Path, PathBuf},
};
use tokio::net::UnixListener;

const PARENT_MODE: u32 = 0o750;
const SOCKET_MODE: u32 = 0o660;

pub struct ServiceSocket {
    pub listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
    owner_uid: u32,
    group_gid: u32,
}

fn owned_socket(metadata: &fs::Metadata, uid: u32, gid: u32) -> bool {
    metadata.file_type().is_socket()
        && metadata.uid() == uid
        && metadata.gid() == gid
        && metadata.mode() & 0o7777 == SOCKET_MODE
}

impl ServiceSocket {
    /// Production endpoint: root-owned, group-readable socket in a
    /// root-owned 0750 runtime directory. The service's primary GID must
    /// already be the configured desktop user's group.
    pub fn bind(path: &Path, group_gid: u32) -> Result<Self, HelperError> {
        if rustix::process::geteuid().as_raw() != 0 || group_gid == 0 {
            return Err(HelperError::UnsafeEndpoint);
        }
        Self::bind_owned(path, 0, group_gid)
    }

    /// Unprivileged fixture helper endpoint for isolated `systemd --user`
    /// restart and SIGKILL recovery verification; refuses host root.
    pub fn bind_unprivileged_fixture(path: &Path) -> Result<Self, HelperError> {
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        if uid == 0 || gid == 0 {
            return Err(HelperError::UnsafeEndpoint);
        }
        Self::bind_owned(path, uid, gid)
    }

    fn bind_owned(path: &Path, owner_uid: u32, group_gid: u32) -> Result<Self, HelperError> {
        let parent = path.parent().ok_or(HelperError::UnsafeEndpoint)?;
        let parent_meta = fs::symlink_metadata(parent)?;
        if !path.is_absolute()
            || path.file_name().is_none()
            || !parent_meta.is_dir()
            || parent_meta.uid() != owner_uid
            || parent_meta.gid() != group_gid
            || parent_meta.mode() & 0o7777 != PARENT_MODE
            || fs::canonicalize(parent)? != parent
        {
            return Err(HelperError::UnsafeEndpoint);
        }

        match fs::symlink_metadata(path) {
            Ok(existing) => {
                if !owned_socket(&existing, owner_uid, group_gid) {
                    return Err(HelperError::UnsafeEndpoint);
                }
                match StdUnixStream::connect(path) {
                    Ok(_) => return Err(HelperError::UnsafeEndpoint),
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        if fs::symlink_metadata(path).is_ok() {
                            return Err(HelperError::UnsafeEndpoint);
                        }
                    }
                    Err(_) => return Err(HelperError::UnsafeEndpoint),
                }
                if let Ok(current) = fs::symlink_metadata(path) {
                    if !owned_socket(&current, owner_uid, group_gid)
                        || (current.dev(), current.ino()) != (existing.dev(), existing.ino())
                    {
                        return Err(HelperError::UnsafeEndpoint);
                    }
                    fs::remove_file(path)?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        let listener = UnixListener::bind(path)?;
        let created = fs::symlink_metadata(path)?;
        if !created.file_type().is_socket() || created.uid() != owner_uid {
            return Err(HelperError::UnsafeEndpoint);
        }
        let identity = (created.dev(), created.ino());
        let setup = (|| {
            if created.gid() != group_gid {
                return Err(HelperError::UnsafeEndpoint);
            }
            fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_MODE))?;
            let verified = fs::symlink_metadata(path)?;
            if !owned_socket(&verified, owner_uid, group_gid)
                || (verified.dev(), verified.ino()) != identity
            {
                return Err(HelperError::UnsafeEndpoint);
            }
            Ok::<(), HelperError>(())
        })();
        if let Err(error) = setup {
            if let Ok(current) = fs::symlink_metadata(path)
                && current.file_type().is_socket()
                && current.uid() == owner_uid
                && (current.dev(), current.ino()) == identity
            {
                let _ = fs::remove_file(path);
            }
            return Err(error);
        }
        Ok(Self {
            listener,
            path: path.to_owned(),
            identity,
            owner_uid,
            group_gid,
        })
    }
}

impl Drop for ServiceSocket {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && owned_socket(&metadata, self.owner_uid, self.group_gid)
            && (metadata.dev(), metadata.ino()) == self.identity
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{fs::symlink, net::UnixListener as StdUnixListener};

    fn fixture_dir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(PARENT_MODE)).unwrap();
        directory
    }

    fn bind(path: &Path) -> ServiceSocket {
        ServiceSocket::bind_owned(
            path,
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn creates_private_group_socket_and_refuses_a_second_listener() {
        let directory = fixture_dir();
        let path = directory.path().join("network-helper.sock");
        let socket = bind(&path);
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(owned_socket(
            &metadata,
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw()
        ));
        assert!(
            ServiceSocket::bind_owned(
                &path,
                rustix::process::geteuid().as_raw(),
                rustix::process::getegid().as_raw()
            )
            .is_err()
        );
        assert!(path.exists());
        drop(socket);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn removes_only_a_verified_stale_socket() {
        let directory = fixture_dir();
        let path = directory.path().join("network-helper.sock");
        drop(StdUnixListener::bind(&path).unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(SOCKET_MODE)).unwrap();

        let socket = bind(&path);
        assert!(owned_socket(
            &fs::symlink_metadata(&path).unwrap(),
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw()
        ));
        drop(socket);
        assert!(!path.exists());
    }

    #[test]
    fn preserves_symlinks_and_regular_files() {
        let directory = fixture_dir();
        let path = directory.path().join("network-helper.sock");
        let target = directory.path().join("target");
        fs::write(&target, b"preserve").unwrap();
        symlink(&target, &path).unwrap();
        assert!(bind_result(&path).is_err());
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"preserve").unwrap();
        assert!(bind_result(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"preserve");
    }

    #[test]
    fn refuses_an_untrusted_runtime_directory() {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(bind_result(&directory.path().join("helper.sock")).is_err());
    }

    fn bind_result(path: &Path) -> Result<ServiceSocket, HelperError> {
        ServiceSocket::bind_owned(
            path,
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        )
    }
}
