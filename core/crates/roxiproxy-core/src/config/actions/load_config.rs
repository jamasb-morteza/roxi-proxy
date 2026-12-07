use crate::{
    config::{
        CoreConfig,
        dto::{ConfigSource, LoadedConfig},
    },
    errors::CoreError,
};
use std::{fs, io::ErrorKind, path::Path};

/// Missing config uses defaults without writing anything. Invalid config is never silently reset.
pub fn load_config(path: &Path) -> Result<CoreConfig, CoreError> {
    Ok(load_config_with_source(path)?.config)
}

pub fn load_config_with_source(path: &Path) -> Result<LoadedConfig, CoreError> {
    let source = match fs::read_to_string(path) {
        Ok(source) => source,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // A dangling symlink is not a genuinely absent configuration.
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Ok(LoadedConfig {
                        config: CoreConfig::default(),
                        source: ConfigSource::Defaults,
                    });
                }
                _ => return Err(CoreError::io("read config", path, err)),
            }
        }
        Err(err) => return Err(CoreError::io("read config", path, err)),
    };
    let config: CoreConfig = toml::from_str(&source).map_err(CoreError::InvalidToml)?;
    config.validate()?;
    Ok(LoadedConfig {
        config,
        source: ConfigSource::File,
    })
}
