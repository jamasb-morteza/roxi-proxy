use crate::{adapters::sync_dir, errors::InstallError};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Deliberately not RAII deletion: an unconfirmed exit must retain the marker.
pub struct RuntimeFence(PathBuf);
impl RuntimeFence {
    pub(super) fn create(engine: &Path) -> Result<Self, InstallError> {
        let file = tempfile::Builder::new()
            .prefix(".runtime-fence-")
            .permissions(fs::Permissions::from_mode(0o600))
            .tempfile_in(engine)?;
        file.as_file().sync_all()?;
        let (_, path) = file.keep().map_err(|e| InstallError::Io(e.error))?;
        sync_dir(engine)?;
        Ok(Self(path))
    }
    /// Caller must have confirmed child exit, or that spawn never succeeded.
    pub fn confirm_exit(self) -> Result<(), InstallError> {
        fs::remove_file(&self.0)?;
        sync_dir(self.0.parent().ok_or(InstallError::InvalidPaths)?)
    }
}
pub fn require_no_runtime_fences(engine: &Path) -> Result<(), InstallError> {
    // Any marker, including malformed ones, blocks destructive operations.
    for entry in fs::read_dir(engine)? {
        if entry?
            .file_name()
            .as_encoded_bytes()
            .starts_with(b".runtime-fence-")
        {
            return Err(InstallError::RecoveryRequired);
        }
    }
    Ok(())
}
