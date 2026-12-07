use super::save_config::write_config;
use crate::{config::CoreConfig, errors::CoreError};
use std::path::Path;

/// Atomic create-only operation; never overwrites an existing file or symlink.
pub fn init_config(path: &Path) -> Result<CoreConfig, CoreError> {
    let config = CoreConfig::default();
    write_config(path, &config, false)?;
    Ok(config)
}
