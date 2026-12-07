use crate::{config::CoreConfig, errors::CoreError};
use std::{fs, io::Write, path::Path};

/// Validate before touching disk. Write a private temporary file in the same directory,
/// fsync, then atomically replace the previous file. Callers must serialize read-modify-write.
pub fn save_config(path: &Path, config: &CoreConfig) -> Result<(), CoreError> {
    write_config(path, config, true)
}

pub(super) fn write_config(
    path: &Path,
    config: &CoreConfig,
    replace: bool,
) -> Result<(), CoreError> {
    config.validate()?;
    let encoded = toml::to_string_pretty(config).map_err(CoreError::EncodeConfig)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(CoreError::InvalidField("config_path"))?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(parent)
        .map_err(|e| CoreError::io("create config directory", parent, e))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| CoreError::io("stage config", parent, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| CoreError::io("set config permissions", path, e))?;
    }
    staged
        .write_all(encoded.as_bytes())
        .map_err(|e| CoreError::io("write config", path, e))?;
    staged
        .as_file()
        .sync_all()
        .map_err(|e| CoreError::io("sync config", path, e))?;
    if replace {
        staged
            .persist(path)
            .map_err(|e| CoreError::io("replace config", path, e.error))?;
    } else {
        staged.persist_noclobber(path).map_err(|e| {
            if e.error.kind() == std::io::ErrorKind::AlreadyExists {
                CoreError::ConfigAlreadyExists
            } else {
                CoreError::io("initialize config", path, e.error)
            }
        })?;
    }
    #[cfg(unix)]
    fs::File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| CoreError::io("sync config directory after replacement", parent, e))?;
    Ok(())
}
