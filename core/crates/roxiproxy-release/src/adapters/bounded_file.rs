use crate::errors::ReleaseError;
use std::{fs::OpenOptions, io::Read, path::Path};

/// Reject final-component symlinks, special files and oversized input. Never execute it.
pub fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, ReleaseError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ReleaseError::Input(std::io::Error::other(
            "not a regular file",
        )));
    }
    if meta.len() > max {
        return Err(ReleaseError::SizeLimit);
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(ReleaseError::SizeLimit);
    }
    Ok(bytes)
}
