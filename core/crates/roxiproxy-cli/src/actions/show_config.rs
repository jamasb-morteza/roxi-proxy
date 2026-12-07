use crate::dto::{ConfigResponse, config_mapping::response};
use roxiproxy_core::{config::load_config_with_source, errors::CoreError, paths::AppPaths};
pub fn show_config(paths: &AppPaths) -> Result<ConfigResponse, CoreError> {
    let loaded = load_config_with_source(&paths.config_file())?;
    Ok(response(paths, loaded.config, loaded.source))
}
