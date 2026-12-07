use roxiproxy_release::models::EngineKind;
use std::{
    fs::File,
    path::{Path, PathBuf},
};

/// A verified installed executable and a shared engine lock. All managed
/// mutation actions must take the same exclusive install.lock.
pub struct EngineLease {
    pub(crate) _lock: File,
    pub(crate) binary: PathBuf,
    pub(crate) engine: EngineKind,
    pub(crate) version: String,
}
impl EngineLease {
    pub fn binary(&self) -> &Path {
        &self.binary
    }
    pub fn engine(&self) -> EngineKind {
        self.engine
    }
    pub fn version(&self) -> &str {
        &self.version
    }
}
impl EngineLease {
    pub fn runtime_fence(&self) -> Result<super::RuntimeFence, crate::errors::InstallError> {
        let engine = self
            .binary
            .ancestors()
            .nth(3)
            .ok_or(crate::errors::InstallError::InvalidPaths)?;
        super::RuntimeFence::create(engine)
    }
}

impl Drop for EngineLease {
    fn drop(&mut self) {
        // The durable runtime fence protects unconfirmed child exit. Release
        // the cooperative shared lock explicitly at the owner boundary.
        let _ = rustix::fs::flock(&self._lock, rustix::fs::FlockOperation::Unlock);
    }
}
