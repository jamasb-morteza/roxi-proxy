use roxiproxy_core::paths::AppPaths;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct InstallPaths {
    pub data: PathBuf,
    pub bin: PathBuf,
    pub external_bins: Vec<PathBuf>,
}

impl InstallPaths {
    pub fn discover(paths: &AppPaths) -> Self {
        let mut external_bins: Vec<_> = ["/usr/local/bin", "/usr/bin", "/bin"]
            .into_iter()
            .map(PathBuf::from)
            .collect();
        if let Some(path) = std::env::var_os("PATH") {
            external_bins.extend(std::env::split_paths(&path).filter(|p| p.is_absolute()));
        }
        Self {
            data: paths.data_dir().into(),
            bin: paths.bin_dir().into(),
            external_bins,
        }
    }
}
