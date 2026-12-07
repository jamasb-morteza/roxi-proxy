use crate::dto::PathsResponse;
use roxiproxy_core::paths::AppPaths;

pub fn inspect_paths(paths: &AppPaths) -> PathsResponse {
    PathsResponse {
        config_file: paths.config_file(),
        data_dir: paths.data_dir().into(),
        state_dir: paths.state_dir().into(),
        cache_dir: paths.cache_dir().into(),
        versions_dir: paths.versions_dir(),
        providers_dir: paths.providers_dir(),
        executable: paths.executable(),
        user_service_file: paths.user_service_file(),
        runtime_dir: paths.runtime_dir().ok().map(Into::into),
        socket_file: paths.socket_file().ok(),
    }
}
