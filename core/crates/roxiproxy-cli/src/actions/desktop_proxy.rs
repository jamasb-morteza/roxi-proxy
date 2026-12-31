//! Pure-Rust user GSettings SOCKS5 desktop proxy backed by Rust Core IPC v9.
//! Keeps a private `0600` recovery record under `$XDG_STATE_HOME/roxiproxy/`
//! and never touches legacy `~/.config/omarchy-app-proxy/`.
use crate::dto::ErrorResponse;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::{
    adapters::{list_instances, stop_instance},
    dto::{InstancePhase, valid_instance_id},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const SCHEMA: &str = "org.gnome.system.proxy";
const RECORD_FILE: &str = "desktop-proxy.json";
const KEYS: [(&str, &str, &str); 6] = [
    ("mode", SCHEMA, "mode"),
    ("socks_host", "org.gnome.system.proxy.socks", "host"),
    ("socks_port", "org.gnome.system.proxy.socks", "port"),
    ("http_host", "org.gnome.system.proxy.http", "host"),
    ("https_host", "org.gnome.system.proxy.https", "host"),
    ("ftp_host", "org.gnome.system.proxy.ftp", "host"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRecord {
    profile_id: String,
    revision: u64,
    instance_id: String,
    port: u16,
    before: BTreeMap<String, String>,
    applied: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DesktopProxyStatusReport {
    pub known: bool,
    pub available: bool,
    pub managed: bool,
    pub active: bool,
    pub conflict: bool,
    pub profile_id: String,
    pub instance_id: String,
    pub port: Option<u16>,
    pub backend: &'static str,
    pub error: String,
}

fn err(code: &'static str, message: impl Into<String>) -> ErrorResponse {
    ErrorResponse {
        code,
        message: message.into(),
    }
}

fn record_path(paths: &AppPaths) -> PathBuf {
    paths.state_dir().join(RECORD_FILE)
}

fn gsettings(args: &[&str]) -> Result<String, ErrorResponse> {
    let out = Command::new("/usr/bin/gsettings")
        .args(args)
        .output()
        .map_err(|_| err("GSETTINGS_UNAVAILABLE", "gsettings is unavailable"))?;
    if !out.status.success() {
        return Err(err(
            "GSETTINGS_FAILED",
            "Desktop proxy settings command failed",
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn read_settings() -> Result<BTreeMap<String, String>, ErrorResponse> {
    let mut map = BTreeMap::new();
    for (name, schema, key) in KEYS {
        map.insert(name.to_owned(), gsettings(&["get", schema, key])?);
    }
    Ok(map)
}

fn apply_settings(values: &BTreeMap<String, String>) -> Result<(), ErrorResponse> {
    for (name, schema, key) in KEYS {
        let value = values
            .get(name)
            .ok_or_else(|| err("RECOVERY_INVALID", "Missing desktop proxy setting key"))?;
        gsettings(&["set", schema, key, value])?;
    }
    Ok(())
}

fn desired_settings(port: u16) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert("mode".into(), "'manual'".into());
    map.insert("socks_host".into(), "'127.0.0.1'".into());
    map.insert("socks_port".into(), port.to_string());
    map.insert("http_host".into(), "''".into());
    map.insert("https_host".into(), "''".into());
    map.insert("ftp_host".into(), "''".into());
    map
}

fn read_record(path: &Path) -> Result<Option<RecoveryRecord>, ErrorResponse> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(err("RECOVERY_INVALID", "Cannot inspect recovery record")),
    };
    let uid = rustix::process::geteuid().as_raw();
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 || meta.len() > 32_768 {
        return Err(err(
            "RECOVERY_UNSAFE",
            "Desktop proxy recovery record is not private",
        ));
    }
    let raw = fs::read(path).map_err(|_| err("RECOVERY_INVALID", "Cannot read recovery record"))?;
    let rec: RecoveryRecord = serde_json::from_slice(&raw)
        .map_err(|_| err("RECOVERY_INVALID", "Invalid desktop proxy recovery record"))?;
    if !valid_instance_id(&rec.profile_id)
        || !valid_instance_id(&rec.instance_id)
        || rec.revision == 0
        || rec.port == 0
        || rec.applied != desired_settings(rec.port)
        || rec.before.len() != KEYS.len()
    {
        return Err(err(
            "RECOVERY_INVALID",
            "Invalid desktop proxy recovery record",
        ));
    }
    Ok(Some(rec))
}

fn write_record(path: &Path, rec: &RecoveryRecord) -> Result<(), ErrorResponse> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| err("RECOVERY_IO", "Cannot create state directory"))?;
    }
    let encoded = serde_json::to_vec_pretty(rec)
        .map_err(|_| err("RECOVERY_IO", "Cannot serialize recovery record"))?;
    let tmp = path.with_extension("json.tmp");
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|_| err("RECOVERY_IO", "Cannot write recovery record"))?;
    f.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| err("RECOVERY_IO", "Cannot set recovery record permissions"))?;
    f.write_all(&encoded)
        .and_then(|_| f.sync_all())
        .map_err(|_| err("RECOVERY_IO", "Cannot flush recovery record"))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|_| err("RECOVERY_IO", "Cannot commit recovery record"))
}

async fn instance_ready(paths: &AppPaths, instance_id: &str, port: u16) -> bool {
    let Ok((sock, deadline)) = super::instances::endpoint(paths) else {
        return false;
    };
    let Ok(instances) = list_instances(&sock, deadline).await else {
        return false;
    };
    instances.into_iter().any(|i| {
        i.id == instance_id
            && i.phase == InstancePhase::EndpointVerified
            && i.endpoint.is_some_and(|addr| addr.port() == port)
    })
}

pub async fn status(paths: &AppPaths) -> DesktopProxyStatusReport {
    let mut report = DesktopProxyStatusReport {
        known: false,
        available: false,
        managed: false,
        active: false,
        conflict: false,
        profile_id: String::new(),
        instance_id: String::new(),
        port: None,
        backend: "rust_core",
        error: String::new(),
    };
    let saved = match read_record(&record_path(paths)) {
        Ok(s) => s,
        Err(e) => {
            report.error = e.message;
            return report;
        }
    };
    report.managed = saved.is_some();
    let current = match read_settings() {
        Ok(c) => c,
        Err(e) => {
            report.error = e.message;
            return report;
        }
    };
    report.known = true;
    report.available = true;
    if let Some(rec) = saved {
        report.profile_id = rec.profile_id;
        report.instance_id = rec.instance_id.clone();
        report.port = Some(rec.port);
        report.conflict = KEYS.iter().any(|(name, _, _)| {
            let cur = current.get(*name);
            cur != rec.before.get(*name) && cur != rec.applied.get(*name)
        });
        let ready = instance_ready(paths, &rec.instance_id, rec.port).await;
        report.active = current == rec.applied && ready;
        if !report.active {
            report.error =
                "Desktop proxy changed or Core endpoint is unavailable. Turn off to restore."
                    .into();
        }
    } else if current.get("mode").map(String::as_str) != Some("'none'") {
        report.conflict = true;
        report.error = "Another desktop proxy is enabled. Turn it off before connecting.".into();
    }
    report
}

pub async fn enable(
    paths: &AppPaths,
    profile_id: &str,
    revision: u64,
    consent: bool,
) -> Result<DesktopProxyStatusReport, ErrorResponse> {
    if !consent {
        return Err(err(
            "CONSENT_REQUIRED",
            "Explicit consent is required to enable desktop proxy",
        ));
    }
    let current_status = status(paths).await;
    if !current_status.known || !current_status.available {
        return Err(err(
            "GSETTINGS_UNAVAILABLE",
            "Desktop proxy settings are unavailable",
        ));
    }
    if current_status.managed || current_status.conflict {
        return Err(err(
            "DESKTOP_PROXY_CONFLICT",
            "Disconnect the existing desktop proxy first",
        ));
    }
    for (_, schema, key) in KEYS {
        if gsettings(&["writable", schema, key])? != "true" {
            return Err(err(
                "DESKTOP_PROXY_LOCKED",
                "Desktop proxy settings are locked",
            ));
        }
    }
    let before = read_settings()?;
    if before.get("mode").map(String::as_str) != Some("'none'") {
        return Err(err(
            "DESKTOP_PROXY_CONFLICT",
            "Another desktop proxy is enabled",
        ));
    }

    let endpoint = super::profile_endpoint::start(paths, profile_id, revision, true).await?;
    let applied = desired_settings(endpoint.port);
    let rec = RecoveryRecord {
        profile_id: endpoint.profile_id.clone(),
        revision: endpoint.revision,
        instance_id: endpoint.instance_id.clone(),
        port: endpoint.port,
        before: before.clone(),
        applied: applied.clone(),
    };
    let path = record_path(paths);
    if let Err(e) = write_record(&path, &rec) {
        if !endpoint.reused
            && let Ok((sock, deadline)) = super::instances::endpoint(paths)
        {
            let _ = stop_instance(&sock, deadline, &endpoint.instance_id).await;
        }
        return Err(e);
    }
    if let Err(e) = apply_settings(&applied) {
        let _ = apply_settings(&before);
        let _ = fs::remove_file(&path);
        if !endpoint.reused
            && let Ok((sock, deadline)) = super::instances::endpoint(paths)
        {
            let _ = stop_instance(&sock, deadline, &endpoint.instance_id).await;
        }
        return Err(e);
    }
    Ok(status(paths).await)
}

pub async fn disable(
    paths: &AppPaths,
    consent: bool,
) -> Result<DesktopProxyStatusReport, ErrorResponse> {
    if !consent {
        return Err(err(
            "CONSENT_REQUIRED",
            "Explicit consent is required to disable desktop proxy",
        ));
    }
    let path = record_path(paths);
    let Some(rec) = read_record(&path)? else {
        return Ok(status(paths).await);
    };
    let current = read_settings()?;
    let externally_changed = KEYS.iter().any(|(name, _, _)| {
        let cur = current.get(*name);
        cur != rec.before.get(*name) && cur != rec.applied.get(*name)
    });
    if externally_changed {
        return Err(err(
            "DESKTOP_PROXY_CONFLICT",
            "Desktop proxy settings changed externally. Recovery record kept.",
        ));
    }
    apply_settings(&rec.before)?;
    if read_settings()? != rec.before {
        return Err(err(
            "RECOVERY_VERIFY_FAILED",
            "Desktop proxy restoration could not be verified. Recovery record kept.",
        ));
    }
    if let Ok((sock, deadline)) = super::instances::endpoint(paths) {
        let _ = stop_instance(
            &sock,
            deadline.max(Duration::from_secs(2)),
            &rec.instance_id,
        )
        .await;
    }
    fs::remove_file(&path).map_err(|_| err("RECOVERY_IO", "Cannot remove recovery record"))?;
    Ok(status(paths).await)
}
