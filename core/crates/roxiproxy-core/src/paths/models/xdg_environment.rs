use std::{env, path::PathBuf};

/// Snapshot of relevant environment values. Injectable without modifying process globals.
#[derive(Debug, Clone, Default)]
pub struct XdgEnvironment {
    pub home: Option<PathBuf>,
    pub config_home: Option<PathBuf>,
    pub data_home: Option<PathBuf>,
    pub state_home: Option<PathBuf>,
    pub cache_home: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
}

impl XdgEnvironment {
    pub fn from_process() -> Self {
        Self {
            home: env::var_os("HOME").map(PathBuf::from),
            config_home: env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
            data_home: env::var_os("XDG_DATA_HOME").map(PathBuf::from),
            state_home: env::var_os("XDG_STATE_HOME").map(PathBuf::from),
            cache_home: env::var_os("XDG_CACHE_HOME").map(PathBuf::from),
            runtime_dir: env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        }
    }
}
