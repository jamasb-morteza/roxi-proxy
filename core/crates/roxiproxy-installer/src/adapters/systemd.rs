use crate::{
    adapters::{ensure_directory, sync_dir},
    errors::InstallError,
};
use roxiproxy_core::paths::AppPaths;
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    time::Duration,
};
use tokio::{process::Command, time::timeout};

const UNIT: &str = "roxiproxy.service";

#[derive(Debug)]
pub struct ServiceState {
    pub load: String,
    pub active: String,
    pub fragment: String,
    pub dropins: String,
    pub reload: String,
    pub pid: u32,
}

pub fn render_unit(paths: &AppPaths) -> Result<String, InstallError> {
    fn safe(path: &Path) -> Result<&str, InstallError> {
        path.to_str()
            .filter(|s| {
                path.is_absolute()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
                    && !path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
            })
            .ok_or(InstallError::InvalidPaths)
    }
    let bin = paths.bin_dir().join("roxiproxy-daemon");
    let home = paths
        .bin_dir()
        .parent()
        .and_then(Path::parent)
        .ok_or(InstallError::InvalidPaths)?;
    let config = paths
        .config_dir()
        .parent()
        .ok_or(InstallError::InvalidPaths)?;
    let data = paths
        .data_dir()
        .parent()
        .ok_or(InstallError::InvalidPaths)?;
    let runtime = paths
        .runtime_dir()?
        .parent()
        .ok_or(InstallError::InvalidPaths)?;
    let state = paths
        .state_dir()
        .parent()
        .ok_or(InstallError::InvalidPaths)?;
    let cache = paths
        .cache_dir()
        .parent()
        .ok_or(InstallError::InvalidPaths)?;
    Ok(format!(
        "# RoxiProxy managed user unit v1\n[Unit]\nDescription=RoxiProxy Core daemon\nStartLimitIntervalSec=60\nStartLimitBurst=3\n\n[Service]\nType=simple\nExecCondition=/usr/bin/sh -c 'if [ ! -e {} ] && [ ! -L {} ]; then exit 0; fi; /usr/bin/flock -n -E 42 {} /usr/bin/true; [ \"$$?\" -eq 42 ]'\nExecStart={}\nEnvironment=HOME={}\nEnvironment=XDG_CONFIG_HOME={}\nEnvironment=XDG_DATA_HOME={}\nEnvironment=XDG_RUNTIME_DIR={}\nEnvironment=XDG_STATE_HOME={}\nEnvironment=XDG_CACHE_HOME={}\nRestart=on-failure\nRestartSec=2s\nTimeoutStopSec=5s\nNoNewPrivileges=yes\nUMask=0077\n\n[Install]\nWantedBy=default.target\n",
        safe(&paths.data_dir().join("activation.json"))?,
        safe(&paths.data_dir().join("activation.json"))?,
        safe(&paths.data_dir().join("start-permit.lock"))?,
        safe(&bin)?,
        safe(home)?,
        safe(config)?,
        safe(data)?,
        safe(runtime)?,
        safe(state)?,
        safe(cache)?
    ))
}

pub fn safe_unit_path_str(path: &Path) -> Result<&str, InstallError> {
    let raw = path.to_str().ok_or(InstallError::InvalidPaths)?;
    if !path.is_absolute()
        || raw.len() <= 1
        || raw.ends_with('/')
        || raw.contains("//")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        || path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(InstallError::InvalidPaths);
    }
    Ok(raw)
}

/// Derive systemd's escaped `.mount` unit filename for an absolute state path
/// (matching `systemd-escape --path --suffix=mount`).
pub fn systemd_mount_unit_name(state_dir: &Path) -> Result<String, InstallError> {
    let raw = safe_unit_path_str(state_dir)?;
    let trimmed = raw.strip_prefix('/').ok_or(InstallError::InvalidPaths)?;
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return Err(InstallError::InvalidPaths);
    }
    let mut escaped = String::with_capacity(trimmed.len() + 16);
    for ch in trimmed.chars() {
        match ch {
            '-' => escaped.push_str("\\x2d"),
            '/' => escaped.push('-'),
            other => escaped.push(other),
        }
    }
    escaped.push_str(".mount");
    Ok(escaped)
}

/// Render the root-owned helper unit for one desktop UID and its primary
/// group. The installer only renders this unit; installing it requires a
/// separate, explicit privileged packaging step.
pub fn render_network_helper_unit(
    allowed_uid: u32,
    socket_gid: u32,
) -> Result<String, InstallError> {
    if allowed_uid == 0 || socket_gid == 0 {
        return Err(InstallError::InvalidPaths);
    }
    let template = include_str!("../../../../systemd/roxiproxy-network-helper.service.in");
    Ok(template
        .replace("@ROXIPROXY_ALLOWED_UID@", &allowed_uid.to_string())
        .replace("@ROXIPROXY_SOCKET_GID@", &socket_gid.to_string()))
}

pub fn render_network_helper_state_mount_unit(state_dir: &Path) -> Result<String, InstallError> {
    let raw = safe_unit_path_str(state_dir)?;
    let template = include_str!("../../../../systemd/roxiproxy-network-helper-state.mount.in");
    Ok(template.replace("@ROXIPROXY_STATE_DIR@", raw))
}

pub fn render_network_helper_slice_unit() -> &'static str {
    include_str!("../../../../systemd/roxiproxy.slice")
}

/// Render the opt-in drop-in template for future `RP-06B.07` route-mutation
/// enablement. Never written or enabled automatically by the installer.
pub fn render_network_helper_mutation_dropin(
    state_dir: &Path,
    runtime_dir: &Path,
) -> Result<String, InstallError> {
    let state = safe_unit_path_str(state_dir)?;
    let runtime = safe_unit_path_str(runtime_dir)?;
    let template = include_str!("../../../../systemd/roxiproxy-network-helper-mutation.conf.in");
    Ok(template
        .replace("@ROXIPROXY_STATE_DIR@", state)
        .replace("@ROXIPROXY_RUNTIME_DIR@", runtime))
}

pub fn unit_matches(path: &Path, expected: &str) -> Result<bool, InstallError> {
    match fs::symlink_metadata(path) {
        Ok(meta)
            if meta.is_file()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.nlink() == 1
                && meta.mode() & 0o022 == 0 =>
        {
            if roxiproxy_release::adapters::read_bounded(path, 16_384)? != expected.as_bytes() {
                return Err(InstallError::ServiceConflict);
            }
            Ok(true)
        }
        Ok(_) => Err(InstallError::ServiceConflict),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub fn create_unit(path: &Path, content: &str) -> Result<bool, InstallError> {
    let dir = path.parent().ok_or(InstallError::InvalidPaths)?;
    ensure_directory(dir)?;
    if unit_matches(path, content)? {
        return Ok(false);
    }
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(content.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist_noclobber(path)
        .map_err(|e| InstallError::Io(e.error))?;
    sync_dir(dir)?;
    Ok(true)
}

async fn systemctl(args: &[&str]) -> Result<String, InstallError> {
    let out = timeout(
        Duration::from_secs(15),
        Command::new("/usr/bin/systemctl")
            .arg("--user")
            .arg("--no-pager")
            .args(args)
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| InstallError::ServiceCommand)?
    .map_err(|_| InstallError::ServiceCommand)?;
    if !out.status.success() || out.stdout.len() > 32768 {
        #[cfg(test)]
        eprintln!(
            "systemctl {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        return Err(InstallError::ServiceCommand);
    }
    String::from_utf8(out.stdout).map_err(|_| InstallError::ServiceCommand)
}

pub async fn inspect_service() -> Result<ServiceState, InstallError> {
    ServiceTarget::production().inspect().await
}

pub(crate) struct ServiceTarget {
    name: String,
    file: Option<std::path::PathBuf>,
    #[cfg(test)]
    pause_after_switch: Option<std::path::PathBuf>,
}

impl ServiceTarget {
    pub(crate) fn production() -> Self {
        Self {
            name: UNIT.into(),
            file: None,
            #[cfg(test)]
            pause_after_switch: None,
        }
    }
    #[cfg(test)]
    pub(crate) fn test(name: String, file: std::path::PathBuf) -> Self {
        assert!(name.starts_with("roxiproxy-rp0204-") && name.ends_with(".service"));
        Self {
            name,
            file: Some(file),
            pause_after_switch: None,
        }
    }
    #[cfg(test)]
    pub(crate) fn with_crash_boundary(mut self, marker: std::path::PathBuf) -> Self {
        self.pause_after_switch = Some(marker);
        self
    }
    #[cfg(test)]
    pub(crate) async fn after_switch(&self) -> Result<(), InstallError> {
        if let Some(marker) = &self.pause_after_switch {
            fs::write(marker, b"pointer_switched")?;
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    pub(crate) fn file(&self, paths: &AppPaths) -> std::path::PathBuf {
        self.file
            .clone()
            .unwrap_or_else(|| paths.user_service_file())
    }
    pub(crate) async fn inspect(&self) -> Result<ServiceState, InstallError> {
        let text = systemctl(&[
            "show",
            &self.name,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "FragmentPath",
            "-p",
            "DropInPaths",
            "-p",
            "MainPID",
            "-p",
            "NeedDaemonReload",
        ])
        .await?;
        parse_state(&text)
    }
    pub(crate) async fn start(&self) -> Result<(), InstallError> {
        // Inactive units can be garbage-collected by the manager; reset-failed may
        // report "not loaded". The subsequent start and IPC readiness are authoritative.
        let _ = systemctl(&["reset-failed", &self.name]).await;
        systemctl(&["start", &self.name]).await.map(|_| ())
    }
    pub(crate) async fn reset_failed(&self) -> Result<(), InstallError> {
        systemctl(&["reset-failed", &self.name]).await.map(|_| ())
    }
    pub(crate) async fn stop(&self) -> Result<(), InstallError> {
        systemctl(&["stop", &self.name]).await.map(|_| ())
    }
    #[cfg(test)]
    fn is_runtime_test(&self) -> bool {
        self.file.as_ref().is_some_and(|file| {
            std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|dir| {
                file.starts_with(std::path::PathBuf::from(dir).join("systemd/user"))
            })
        })
    }
    pub(crate) async fn enable(&self) -> Result<(), InstallError> {
        let mut args = vec!["enable"];
        #[cfg(test)]
        if self.is_runtime_test() {
            args.push("--runtime");
        }
        args.push(&self.name);
        systemctl(&args).await?;
        if !self.enabled().await? {
            return Err(InstallError::ServiceCommand);
        }
        Ok(())
    }
    pub(crate) async fn disable(&self) -> Result<(), InstallError> {
        let mut args = vec!["disable"];
        #[cfg(test)]
        if self.is_runtime_test() {
            args.push("--runtime");
        }
        args.push(&self.name);
        systemctl(&args).await?;
        if self.enabled().await? {
            return Err(InstallError::ServiceCommand);
        }
        Ok(())
    }
    pub(crate) async fn enabled(&self) -> Result<bool, InstallError> {
        let result = systemctl(&["show", &self.name, "-p", "UnitFileState", "--value"]).await?;
        match result.trim() {
            "enabled" | "enabled-runtime" => Ok(true),
            "disabled" => Ok(false),
            _ => Err(InstallError::ServiceConflict),
        }
    }
}
fn parse_state(text: &str) -> Result<ServiceState, InstallError> {
    let map: std::collections::HashMap<_, _> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    let get = |key| map.get(key).copied().ok_or(InstallError::ServiceCommand);
    Ok(ServiceState {
        load: get("LoadState")?.into(),
        active: get("ActiveState")?.into(),
        fragment: get("FragmentPath")?.into(),
        dropins: get("DropInPaths")?.into(),
        reload: get("NeedDaemonReload")?.into(),
        pid: get("MainPID")?
            .parse()
            .map_err(|_| InstallError::ServiceCommand)?,
    })
}

impl ServiceState {
    pub fn require_owned(&self, path: &Path) -> Result<(), InstallError> {
        if self.load != "loaded"
            || Path::new(&self.fragment) != path
            || !self.dropins.is_empty()
            || self.reload != "no"
        {
            return Err(InstallError::ServiceConflict);
        }
        Ok(())
    }
    pub fn absent(&self) -> bool {
        self.load == "not-found"
            && self.active == "inactive"
            && self.fragment.is_empty()
            && self.dropins.is_empty()
            && self.pid == 0
    }
}

pub async fn reload_manager() -> Result<(), InstallError> {
    systemctl(&["daemon-reload"]).await.map(|_| ())
}
pub async fn start_service() -> Result<(), InstallError> {
    systemctl(&["start", UNIT]).await.map(|_| ())
}
pub async fn stop_service() -> Result<(), InstallError> {
    systemctl(&["stop", UNIT]).await.map(|_| ())
}

pub async fn enable_service() -> Result<(), InstallError> {
    systemctl(&["enable", UNIT]).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privileged_helper_unit_is_narrow_and_uid_bound() {
        let unit = render_network_helper_unit(1001, 1002).unwrap();
        assert!(unit.contains("User=root\nGroup=1002"));
        assert!(unit.contains("--allowed-uid 1001 --socket-gid 1002"));
        assert!(
            unit.contains("ConditionFileIsExecutable=/usr/lib/roxiproxy/roxiproxy-network-helper")
        );
        assert!(unit.contains("Requires=var-lib-roxiproxy-network\\x2dhelper.mount"));
        assert!(unit.contains("StateDirectoryMode=0700"));
        assert!(unit.contains("RuntimeDirectoryMode=0750"));
        assert!(unit.contains("CapabilityBoundingSet=\n"));
        assert!(unit.contains("RestrictAddressFamilies=AF_UNIX"));
        assert!(!unit.contains("CAP_NET_ADMIN"));
        assert!(render_network_helper_unit(0, 1002).is_err());
        assert!(render_network_helper_unit(1001, 0).is_err());

        let mount_name =
            systemd_mount_unit_name(Path::new("/var/lib/roxiproxy/network-helper")).unwrap();
        assert_eq!(mount_name, "var-lib-roxiproxy-network\\x2dhelper.mount");
        let mount_unit =
            render_network_helper_state_mount_unit(Path::new("/var/lib/roxiproxy/network-helper"))
                .unwrap();
        assert!(mount_unit.contains("What=/var/lib/roxiproxy/network-helper"));
        assert!(mount_unit.contains("Where=/var/lib/roxiproxy/network-helper"));
        assert!(mount_unit.contains("Options=bind,private,nosuid,nodev,noexec"));
        assert!(mount_unit.contains("DefaultDependencies=no"));
        assert!(mount_unit.contains("RequiredBy=roxiproxy-network-helper.service"));
        assert!(systemd_mount_unit_name(Path::new("relative/path")).is_err());
        assert!(systemd_mount_unit_name(Path::new("/")).is_err());
        assert!(systemd_mount_unit_name(Path::new("/tmp/a b")).is_err());
        assert!(render_network_helper_state_mount_unit(Path::new("/tmp/../var")).is_err());

        let slice = render_network_helper_slice_unit();
        assert!(slice.contains("[Slice]"));
        assert!(slice.contains("Before=slices.target"));

        let dropin = render_network_helper_mutation_dropin(
            Path::new("/var/lib/roxiproxy/network-helper"),
            Path::new("/run/roxiproxy"),
        )
        .unwrap();
        assert!(dropin.contains("CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN\n"));
        assert!(dropin.contains("AmbientCapabilities=\n"));
        assert!(dropin.contains("RestrictNamespaces=no\n"));
        assert!(dropin.contains("RestrictAddressFamilies=AF_UNIX AF_NETLINK\n"));
        assert!(dropin.contains("NoNewPrivileges=yes\n"));
        assert!(dropin.contains("ProtectSystem=strict\n"));
        assert!(dropin.contains("ProtectHome=yes\n"));
        assert!(dropin.contains("ProtectControlGroups=no\n"));
        assert!(dropin.contains(
            "ReadWritePaths=/var/lib/roxiproxy/network-helper /run/roxiproxy /sys/fs/cgroup/roxiproxy.slice\n"
        ));
        assert!(
            render_network_helper_mutation_dropin(
                Path::new("relative/state"),
                Path::new("/run/roxiproxy")
            )
            .is_err()
        );
        assert!(
            render_network_helper_mutation_dropin(
                Path::new("/var/lib/roxiproxy/network-helper"),
                Path::new("/run/../etc")
            )
            .is_err()
        );
    }

    #[test]
    fn foreign_and_overridden_units_rejected() {
        let state = parse_state("LoadState=loaded\nActiveState=active\nFragmentPath=/etc/systemd/user/roxiproxy.service\nDropInPaths=\nMainPID=5\nNeedDaemonReload=no\n").unwrap();
        assert!(
            state
                .require_owned(Path::new("/home/u/.config/systemd/user/roxiproxy.service"))
                .is_err()
        );
        let state = parse_state("LoadState=loaded\nActiveState=active\nFragmentPath=/home/u/unit\nDropInPaths=/home/u/override.conf\nMainPID=5\nNeedDaemonReload=no\n").unwrap();
        assert!(state.require_owned(Path::new("/home/u/unit")).is_err());
    }
}
