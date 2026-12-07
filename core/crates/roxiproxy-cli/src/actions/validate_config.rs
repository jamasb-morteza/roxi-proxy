use crate::dto::{ValidateResponse, config_mapping::source_name};
use roxiproxy_core::{config::load_config_with_source, errors::CoreError, paths::AppPaths};
pub fn validate_config(paths: &AppPaths) -> Result<ValidateResponse, CoreError> {
    let loaded = load_config_with_source(&paths.config_file())?;
    Ok(ValidateResponse {
        valid: true,
        source: source_name(loaded.source),
        path: paths.config_file(),
    })
}
