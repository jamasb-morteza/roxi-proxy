use crate::dto::{ConfigResponse, config_mapping::response};
use roxiproxy_core::{
    config::{dto::ConfigSource, init_config},
    errors::CoreError,
    paths::AppPaths,
};
pub fn initialize_config(paths: &AppPaths) -> Result<ConfigResponse, CoreError> {
    let config = init_config(&paths.config_file())?;
    Ok(response(paths, config, ConfigSource::File))
}
