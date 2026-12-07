use crate::{config::CoreConfig, errors::CoreError};
use std::{fs, io::ErrorKind, path::Path};

/// Missing config uses defaults without writing anything. Invalid config is never silently reset.
pub fn load_config(path: &Path) -> Result<CoreConfig, CoreError> {
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(CoreConfig::default()),
        Err(err) => return Err(CoreError::io("read config", path, err)),
    };
    let config: CoreConfig = toml::from_str(&source).map_err(CoreError::InvalidToml)?;
    config.validate()?;
    Ok(config)
}
