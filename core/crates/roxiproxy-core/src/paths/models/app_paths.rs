use super::XdgEnvironment;
use crate::errors::CoreError;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    config_dir: PathBuf,
    data_dir: PathBuf,
    state_dir: PathBuf,
    cache_dir: PathBuf,
    bin_dir: PathBuf,
    runtime_dir: Option<PathBuf>,
}

impl AppPaths {
    pub fn discover() -> Result<Self, CoreError> {
        Self::from_environment(XdgEnvironment::from_process())
    }

    pub fn from_environment(env: XdgEnvironment) -> Result<Self, CoreError> {
        let home = absolute(env.home).ok_or(CoreError::InvalidHome)?;
        Ok(Self {
            config_dir: absolute(env.config_home)
                .unwrap_or_else(|| home.join(".config"))
                .join("roxiproxy"),
            data_dir: absolute(env.data_home)
                .unwrap_or_else(|| home.join(".local/share"))
                .join("roxiproxy"),
            state_dir: absolute(env.state_home)
                .unwrap_or_else(|| home.join(".local/state"))
                .join("roxiproxy"),
            cache_dir: absolute(env.cache_home)
                .unwrap_or_else(|| home.join(".cache"))
                .join("roxiproxy"),
            bin_dir: home.join(".local/bin"),
            runtime_dir: absolute(env.runtime_dir).map(|p| p.join("roxiproxy")),
        })
    }

    pub fn config_dir(&self) -> &std::path::Path {
        &self.config_dir
    }
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }
    pub fn state_dir(&self) -> &std::path::Path {
        &self.state_dir
    }
    pub fn cache_dir(&self) -> &std::path::Path {
        &self.cache_dir
    }
    pub fn bin_dir(&self) -> &std::path::Path {
        &self.bin_dir
    }
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
    pub fn versions_dir(&self) -> PathBuf {
        self.data_dir.join("versions")
    }
    pub fn providers_dir(&self) -> PathBuf {
        self.data_dir.join("providers")
    }
    pub fn executable(&self) -> PathBuf {
        self.bin_dir.join("roxiproxy")
    }
    pub fn user_service_file(&self) -> PathBuf {
        self.config_dir
            .parent()
            .expect("config_dir always has a parent")
            .join("systemd/user/roxiproxy.service")
    }
    pub fn runtime_dir(&self) -> Result<&std::path::Path, CoreError> {
        self.runtime_dir
            .as_deref()
            .ok_or(CoreError::MissingRuntimeDirectory)
    }
    pub fn socket_file(&self) -> Result<PathBuf, CoreError> {
        Ok(self.runtime_dir()?.join("core.sock"))
    }
}

fn absolute(value: Option<PathBuf>) -> Option<PathBuf> {
    value.filter(|p| p.is_absolute())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn env() -> XdgEnvironment {
        XdgEnvironment {
            home: Some("/home/test".into()),
            ..Default::default()
        }
    }

    #[test]
    fn standard_defaults() {
        let paths = AppPaths::from_environment(env()).unwrap();
        assert_eq!(
            paths.config_file(),
            PathBuf::from("/home/test/.config/roxiproxy/config.toml")
        );
        assert_eq!(
            paths.versions_dir(),
            PathBuf::from("/home/test/.local/share/roxiproxy/versions")
        );
        assert_eq!(
            paths.providers_dir(),
            PathBuf::from("/home/test/.local/share/roxiproxy/providers")
        );
        assert_eq!(
            paths.state_dir,
            PathBuf::from("/home/test/.local/state/roxiproxy")
        );
        assert_eq!(
            paths.cache_dir,
            PathBuf::from("/home/test/.cache/roxiproxy")
        );
        assert_eq!(
            paths.executable(),
            PathBuf::from("/home/test/.local/bin/roxiproxy")
        );
    }
    #[test]
    fn honors_absolute_xdg_paths() {
        let paths = AppPaths::from_environment(XdgEnvironment {
            config_home: Some("/custom/config".into()),
            data_home: Some("/custom/data".into()),
            state_home: Some("/custom/state".into()),
            cache_home: Some("/custom/cache".into()),
            runtime_dir: Some("/run/user/123".into()),
            ..env()
        })
        .unwrap();
        assert_eq!(paths.config_dir, PathBuf::from("/custom/config/roxiproxy"));
        assert_eq!(paths.data_dir, PathBuf::from("/custom/data/roxiproxy"));
        assert_eq!(paths.state_dir, PathBuf::from("/custom/state/roxiproxy"));
        assert_eq!(paths.cache_dir, PathBuf::from("/custom/cache/roxiproxy"));
        assert_eq!(
            paths.socket_file().unwrap(),
            PathBuf::from("/run/user/123/roxiproxy/core.sock")
        );
        assert_eq!(
            paths.user_service_file(),
            PathBuf::from("/custom/config/systemd/user/roxiproxy.service")
        );
    }
    #[test]
    fn relative_and_empty_overrides_ignored() {
        let paths = AppPaths::from_environment(XdgEnvironment {
            config_home: Some("relative".into()),
            data_home: Some("".into()),
            runtime_dir: Some("relative".into()),
            ..env()
        })
        .unwrap();
        assert_eq!(
            paths.config_dir,
            PathBuf::from("/home/test/.config/roxiproxy")
        );
        assert_eq!(
            paths.data_dir,
            PathBuf::from("/home/test/.local/share/roxiproxy")
        );
        assert!(matches!(
            paths.socket_file(),
            Err(CoreError::MissingRuntimeDirectory)
        ));
    }
    #[test]
    fn missing_runtime_has_no_insecure_fallback() {
        assert!(matches!(
            AppPaths::from_environment(env()).unwrap().runtime_dir(),
            Err(CoreError::MissingRuntimeDirectory)
        ));
    }
    #[test]
    fn rejects_missing_or_relative_home() {
        for home in [None, Some("relative".into())] {
            assert!(matches!(
                AppPaths::from_environment(XdgEnvironment {
                    home,
                    ..Default::default()
                }),
                Err(CoreError::InvalidHome)
            ));
        }
    }
}
