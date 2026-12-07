use std::{path::PathBuf, time::Duration};

#[derive(Debug, Clone)]
pub struct DaemonOptions {
    pub runtime_dir: PathBuf,
    pub session_timeout: Duration,
    pub max_connections: usize,
    pub shutdown_grace: Duration,
}

impl DaemonOptions {
    pub fn from_core(
        paths: &roxiproxy_core::paths::AppPaths,
        config: &roxiproxy_core::config::CoreConfig,
    ) -> Result<Self, roxiproxy_core::errors::CoreError> {
        Ok(Self {
            runtime_dir: paths.runtime_dir()?.to_owned(),
            session_timeout: Duration::from_millis(config.ipc_timeout_ms),
            max_connections: 32,
            shutdown_grace: Duration::from_secs(2),
        })
    }
}
