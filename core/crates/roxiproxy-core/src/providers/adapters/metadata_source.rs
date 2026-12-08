use crate::providers::{dto::MAX_PREVIEW_BYTES, errors::ProviderError};
use rustix::fs::{Mode, OFlags, open};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt, path::Path};

/// An explicitly selected local metadata document. Never interprets a path
/// as a URL and never opens a FIFO, symlink, or device as an input stream.
pub(crate) fn read_metadata_source(path: &Path) -> Result<Vec<u8>, ProviderError> {
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| ProviderError::InvalidField("source_file"))?,
    );
    let meta = file
        .metadata()
        .map_err(|_| ProviderError::InvalidField("source_file"))?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o022 != 0
        || meta.len() > MAX_PREVIEW_BYTES as u64
    {
        return Err(ProviderError::InvalidField("source_file"));
    }
    let mut raw = Vec::new();
    file.take(MAX_PREVIEW_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ProviderError::InvalidField("source_file"))?;
    if raw.len() > MAX_PREVIEW_BYTES {
        return Err(ProviderError::InvalidField("refresh_size"));
    }
    Ok(raw)
}
