use super::ConfigResponse;
use roxiproxy_core::{
    config::{CoreConfig, LogLevel, dto::ConfigSource},
    paths::AppPaths,
};
pub(crate) fn source_name(source: ConfigSource) -> &'static str {
    match source {
        ConfigSource::Defaults => "defaults",
        ConfigSource::File => "file",
    }
}

pub(crate) fn response(
    paths: &AppPaths,
    config: CoreConfig,
    source: ConfigSource,
) -> ConfigResponse {
    let log_level = match config.log_level {
        LogLevel::Error => "error",
        LogLevel::Warn => "warn",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
        LogLevel::Trace => "trace",
    };
    ConfigResponse {
        path: paths.config_file(),
        source: source_name(source),
        schema_version: config.schema_version,
        log_level,
        ipc_timeout_ms: config.ipc_timeout_ms,
    }
}
