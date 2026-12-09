//! Independent kernel observations, not a production authorization grant.
use crate::{contracts::BackendError, models::RouteOwner};
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub struct ScopeAttestation {
    directory: File,
    path: PathBuf,
    owner: RouteOwner,
    controller_scope: String,
}
fn start_ticks(pid: u32) -> Result<u64, BackendError> {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|_| BackendError)?
        .rsplit_once(')')
        .ok_or(BackendError)?
        .1
        .split_whitespace()
        .nth(19)
        .ok_or(BackendError)?
        .parse()
        .map_err(|_| BackendError)
}
fn membership(pid: u32) -> Result<String, BackendError> {
    let raw = fs::read_to_string(format!("/proc/{pid}/cgroup")).map_err(|_| BackendError)?;
    Ok(raw
        .trim()
        .strip_prefix("0::")
        .ok_or(BackendError)?
        .to_owned())
}
impl ScopeAttestation {
    pub fn capture(path: &Path, owner: RouteOwner) -> Result<Self, BackendError> {
        let directory = File::open(path).map_err(|_| BackendError)?;
        let controller_scope = membership(owner.peer.pid)?;
        let expected = Path::new("/sys/fs/cgroup")
            .join(controller_scope.trim_start_matches('/'))
            .join("roxiproxy-policy-qa");
        if path != expected {
            return Err(BackendError);
        }
        let result = Self {
            directory,
            path: path.to_owned(),
            owner,
            controller_scope,
        };
        result.verify()?;
        Ok(result)
    }
    pub fn verify(&self) -> Result<(), BackendError> {
        let first = start_ticks(self.owner.peer.pid)?;
        let metadata = self.directory.metadata().map_err(|_| BackendError)?;
        let current = fs::symlink_metadata(&self.path).map_err(|_| BackendError)?;
        let expected = (self.owner.scope_device, self.owner.scope_inode);
        if first != self.owner.start_ticks
            || !metadata.is_dir()
            || !current.is_dir()
            || (metadata.dev(), metadata.ino()) != expected
            || (current.dev(), current.ino()) != expected
            || fs::canonicalize(&self.path).map_err(|_| BackendError)? != self.path
            || membership(self.owner.peer.pid)? != self.controller_scope
            || start_ticks(self.owner.peer.pid)? != first
        {
            return Err(BackendError);
        }
        Ok(())
    }
}
