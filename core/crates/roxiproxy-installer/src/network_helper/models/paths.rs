use crate::{adapters::systemd, errors::InstallError};
use std::path::{Component, Path, PathBuf};

const HOST_INSTALL_ROOT: &str = "/usr/lib/roxiproxy";
const HOST_UNIT_DIR: &str = "/etc/systemd/system";
const HOST_STATE_DIR: &str = "/var/lib/roxiproxy/network-helper";
const HOST_PACKAGING_DIR: &str = "/var/lib/roxiproxy/network-helper-packaging";
const HOST_RUNTIME_DIR: &str = "/run/roxiproxy";
const HOST_BINARY_NAME: &str = "roxiproxy-network-helper";
const HOST_SERVICE_UNIT: &str = "roxiproxy-network-helper.service";
const HOST_SLICE_UNIT: &str = "roxiproxy.slice";
const HOST_SOCKET_NAME: &str = "network-helper.sock";

/// Rendered immutable unit contents for `install`, `upgrade`, `rollback`, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedHelperUnits {
    pub service_unit: String,
    pub mount_unit: String,
    pub slice_unit: String,
}

fn valid_unit_filename(name: &str, suffix: &str) -> bool {
    name.len() > suffix.len()
        && name.len() <= 200
        && name.ends_with(suffix)
        && !name.contains('/')
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'\\' | b'@'))
}

fn valid_abs_no_parent(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

/// Host filesystem and systemd destinations for privileged network-helper packaging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkHelperInstallPaths {
    pub install_root: PathBuf,
    pub versions_dir: PathBuf,
    pub live_binary: PathBuf,
    pub unit_dir: PathBuf,
    pub service_unit_name: String,
    pub mount_unit_name: String,
    pub slice_unit_name: String,
    pub state_dir: PathBuf,
    pub packaging_dir: PathBuf,
    pub socket_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub fixture: bool,
    #[cfg(test)]
    pub(crate) test_service_unit_override: Option<String>,
}

impl NetworkHelperInstallPaths {
    /// Canonical production host locations under `/usr/lib`, `/etc/systemd/system`,
    /// `/var/lib/roxiproxy`, and `/run/roxiproxy`.
    pub fn production_host() -> Self {
        Self {
            install_root: PathBuf::from(HOST_INSTALL_ROOT),
            versions_dir: PathBuf::from(HOST_INSTALL_ROOT).join("versions"),
            live_binary: PathBuf::from(HOST_INSTALL_ROOT).join(HOST_BINARY_NAME),
            unit_dir: PathBuf::from(HOST_UNIT_DIR),
            service_unit_name: HOST_SERVICE_UNIT.to_owned(),
            mount_unit_name: "var-lib-roxiproxy-network\\x2dhelper.mount".to_owned(),
            slice_unit_name: HOST_SLICE_UNIT.to_owned(),
            state_dir: PathBuf::from(HOST_STATE_DIR),
            packaging_dir: PathBuf::from(HOST_PACKAGING_DIR),
            socket_path: PathBuf::from(HOST_RUNTIME_DIR).join(HOST_SOCKET_NAME),
            runtime_dir: PathBuf::from(HOST_RUNTIME_DIR),
            fixture: false,
            #[cfg(test)]
            test_service_unit_override: None,
        }
    }

    pub fn validate(&self) -> Result<(), InstallError> {
        let all_paths = [
            &self.install_root,
            &self.versions_dir,
            &self.live_binary,
            &self.unit_dir,
            &self.state_dir,
            &self.packaging_dir,
            &self.socket_path,
            &self.runtime_dir,
        ];
        if all_paths.iter().any(|p| !valid_abs_no_parent(p))
            || !valid_unit_filename(&self.service_unit_name, ".service")
            || !valid_unit_filename(&self.mount_unit_name, ".mount")
            || !valid_unit_filename(&self.slice_unit_name, ".slice")
            || self.service_unit_name == self.mount_unit_name
            || self.service_unit_name == self.slice_unit_name
            || self.versions_dir == self.install_root
            || self.live_binary.parent() != Some(self.install_root.as_path())
            || self.live_binary == self.versions_dir
            || self.socket_path.parent() != Some(self.runtime_dir.as_path())
            || self.packaging_dir == self.state_dir
            || self.state_dir.starts_with(&self.packaging_dir)
            || self.packaging_dir.starts_with(&self.state_dir)
        {
            return Err(InstallError::InvalidPaths);
        }
        systemd::safe_unit_path_str(&self.install_root)?;
        systemd::safe_unit_path_str(&self.live_binary)?;
        systemd::safe_unit_path_str(&self.state_dir)?;
        systemd::safe_unit_path_str(&self.socket_path)?;
        if self.mount_unit_name != systemd::systemd_mount_unit_name(&self.state_dir)? {
            return Err(InstallError::InvalidPaths);
        }
        if !self.fixture && self != &Self::production_host() {
            return Err(InstallError::InvalidPaths);
        }
        Ok(())
    }

    pub fn service_unit_path(&self) -> PathBuf {
        self.unit_dir.join(&self.service_unit_name)
    }

    pub fn mount_unit_path(&self) -> PathBuf {
        self.unit_dir.join(&self.mount_unit_name)
    }

    pub fn slice_unit_path(&self) -> PathBuf {
        self.unit_dir.join(&self.slice_unit_name)
    }

    pub fn render_units(
        &self,
        allowed_uid: u32,
        socket_gid: u32,
    ) -> Result<RenderedHelperUnits, InstallError> {
        self.validate()?;
        if allowed_uid == 0 || socket_gid == 0 {
            return Err(InstallError::InvalidPaths);
        }
        #[cfg(test)]
        let service_unit = if let Some(ref override_unit) = self.test_service_unit_override {
            override_unit.clone()
        } else {
            systemd::render_network_helper_unit(allowed_uid, socket_gid)?
        };
        #[cfg(not(test))]
        let service_unit = systemd::render_network_helper_unit(allowed_uid, socket_gid)?;

        let mount_unit = systemd::render_network_helper_state_mount_unit(&self.state_dir)?;
        let slice_unit = systemd::render_network_helper_slice_unit().to_owned();
        Ok(RenderedHelperUnits {
            service_unit,
            mount_unit,
            slice_unit,
        })
    }
}
