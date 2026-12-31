//! Pure-Rust persistent `Always use` `.desktop` launcher manager backed by Rust Core.
//! Writes `# Managed by RoxiProxy Core` user `.desktop` entries invoking
//! `roxiproxy app-launch ... --consent`, with private `0600` backup and restore
//! under `$XDG_STATE_HOME/roxiproxy/launchers/`. Never touches legacy `state.json`.
use crate::dto::ErrorResponse;
use roxiproxy_core::{paths::AppPaths, providers::models::sha256_hex};
use roxiproxy_ipc::dto::valid_instance_id;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const LAUNCHERS_DIR: &str = "launchers";
const MANAGED_HEADER: &str = "# Managed by RoxiProxy Core";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LauncherRecord {
    application_id: String,
    filename: String,
    profile_id: String,
    revision: u64,
    #[serde(default)]
    follow_policy: bool,
    electron_mode: String,
    managed_sha256: String,
    has_previous: bool,
    previous_content: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LauncherStatusEntry {
    pub application_id: String,
    pub filename: String,
    pub profile_id: String,
    pub revision: u64,
    pub follow_policy: bool,
    pub electron_mode: String,
    pub desktop_path: PathBuf,
    pub on_disk_matches: bool,
}

fn err(code: &'static str, message: impl Into<String>) -> ErrorResponse {
    ErrorResponse {
        code,
        message: message.into(),
    }
}

fn normalize_desktop_filename(app_id: &str) -> Result<String, ErrorResponse> {
    let raw = app_id.strip_prefix("desktop:").unwrap_or(app_id);
    if raw.is_empty()
        || raw.len() > 200
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains("..")
        || !raw.ends_with(".desktop")
    {
        return Err(err("INVALID_APPLICATION", "Invalid desktop application ID"));
    }
    Ok(raw.to_owned())
}

fn user_apps_dir(paths: &AppPaths) -> Result<PathBuf, ErrorResponse> {
    paths
        .data_dir()
        .parent()
        .map(|d| d.join("applications"))
        .ok_or_else(|| {
            err(
                "INVALID_PATHS",
                "Cannot resolve user applications directory",
            )
        })
}

fn launchers_state_dir(paths: &AppPaths) -> PathBuf {
    paths.state_dir().join(LAUNCHERS_DIR)
}

fn record_path(paths: &AppPaths, filename: &str) -> PathBuf {
    launchers_state_dir(paths).join(format!("{filename}.json"))
}

fn read_record(path: &Path) -> Result<Option<LauncherRecord>, ErrorResponse> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(err("LAUNCHER_IO", "Cannot inspect launcher record")),
    };
    let uid = rustix::process::geteuid().as_raw();
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 || meta.len() > 131_072 {
        return Err(err("LAUNCHER_UNSAFE", "Launcher record is not private"));
    }
    let raw = fs::read(path).map_err(|_| err("LAUNCHER_IO", "Cannot read launcher record"))?;
    let rec: LauncherRecord = serde_json::from_slice(&raw)
        .map_err(|_| err("LAUNCHER_INVALID", "Invalid launcher record"))?;
    if !rec.follow_policy && (!valid_instance_id(&rec.profile_id) || rec.revision == 0) {
        return Err(err("LAUNCHER_INVALID", "Invalid launcher record"));
    }
    Ok(Some(rec))
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ErrorResponse> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| err("LAUNCHER_IO", "Cannot create parent directory"))?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)
        .map_err(|_| err("LAUNCHER_IO", "Cannot write temporary file"))?;
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|_| err("LAUNCHER_IO", "Cannot set file permissions"))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| err("LAUNCHER_IO", "Cannot flush file"))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|_| err("LAUNCHER_IO", "Cannot commit file"))
}

fn render_managed_desktop(
    source_content: &str,
    roxiproxy_bin: &Path,
    filename: &str,
    profile_id: &str,
    revision: u64,
    follow_policy: bool,
    electron_mode: &str,
) -> Result<String, ErrorResponse> {
    let bin = roxiproxy_bin
        .to_str()
        .filter(|s| s.starts_with('/') && !s.contains('"') && !s.contains('\n'))
        .ok_or_else(|| err("INVALID_PATHS", "Invalid roxiproxy binary path"))?;
    let mut out = String::new();
    out.push_str(MANAGED_HEADER);
    out.push('\n');
    let mut in_entry = false;
    let mut wrote_exec = false;
    let exec_line = if follow_policy {
        format!(
            "Exec=\"{bin}\" app-launch desktop:{filename} --follow-policy --electron {electron_mode} --consent -- %U"
        )
    } else {
        format!(
            "Exec=\"{bin}\" app-launch desktop:{filename} --profile {profile_id} --revision {revision} --electron {electron_mode} --consent -- %U"
        )
    };
    for line in source_content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_entry {
                break;
            }
            if trimmed == "[Desktop Entry]" {
                in_entry = true;
                out.push_str("[Desktop Entry]\n");
            }
            continue;
        }
        if !in_entry {
            continue;
        }
        if trimmed.starts_with("Exec=") {
            out.push_str(&exec_line);
            out.push('\n');
            wrote_exec = true;
        } else if trimmed.starts_with("DBusActivatable=") || trimmed.starts_with("Actions=") {
            continue;
        } else if !trimmed.starts_with('#') {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !wrote_exec {
        return Err(err(
            "INVALID_DESKTOP_EXEC",
            "Source desktop entry has no Exec= line",
        ));
    }
    Ok(out)
}

pub fn list_status(paths: &AppPaths) -> Result<Vec<LauncherStatusEntry>, ErrorResponse> {
    let dir = launchers_state_dir(paths);
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(err("LAUNCHER_IO", "Cannot read launchers directory")),
    };
    let apps_dir = user_apps_dir(paths)?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(Some(rec)) = read_record(&path) {
            let desktop_path = apps_dir.join(&rec.filename);
            let on_disk_matches = fs::read(&desktop_path)
                .ok()
                .is_some_and(|b| sha256_hex(&b) == rec.managed_sha256);
            out.push(LauncherStatusEntry {
                application_id: rec.application_id,
                filename: rec.filename,
                profile_id: rec.profile_id,
                revision: rec.revision,
                follow_policy: rec.follow_policy,
                electron_mode: rec.electron_mode,
                desktop_path,
                on_disk_matches,
            });
        }
    }
    out.sort_by(|a, b| a.application_id.cmp(&b.application_id));
    Ok(out)
}

pub fn install(
    paths: &AppPaths,
    app_id: &str,
    profile_id: Option<&str>,
    revision: Option<u64>,
    follow_policy: bool,
    electron_mode: &str,
    consent: bool,
) -> Result<LauncherStatusEntry, ErrorResponse> {
    if !consent {
        return Err(err(
            "CONSENT_REQUIRED",
            "Explicit consent is required to install a managed launcher",
        ));
    }
    let (stored_profile_id, stored_revision) = if follow_policy {
        (String::new(), 0)
    } else {
        match (profile_id, revision) {
            (Some(pid), Some(rev)) if valid_instance_id(pid) && rev > 0 => (pid.to_owned(), rev),
            _ => return Err(err("INVALID_PROFILE", "Invalid profile id or revision")),
        }
    };
    if !matches!(electron_mode, "auto" | "true" | "false") {
        return Err(err(
            "INVALID_MODE",
            "electron mode must be auto, true, or false",
        ));
    }
    let filename = normalize_desktop_filename(app_id)?;
    let apps_dir = user_apps_dir(paths)?;
    let target_path = apps_dir.join(&filename);
    let rec_path = record_path(paths, &filename);
    let existing_rec = read_record(&rec_path)?;

    // Preserve the true original user .desktop content across updates.
    let (has_previous, previous_content) = if let Some(ref rec) = existing_rec {
        (rec.has_previous, rec.previous_content.clone())
    } else if target_path.exists() {
        let content = fs::read_to_string(&target_path)
            .map_err(|_| err("LAUNCHER_IO", "Cannot read existing desktop entry"))?;
        (true, Some(content))
    } else {
        (false, None)
    };

    // Pick clean source metadata (skipping or unwrapping legacy proxyctl wrappers).
    let sys_path = Path::new("/usr/share/applications").join(&filename);
    let source_content = if let Some(ref prev) = previous_content
        && !prev.contains("# Managed by jamasb.app-proxy")
        && !prev.contains("proxyctl")
        && !prev.starts_with(MANAGED_HEADER)
    {
        prev.clone()
    } else if let Some(ref prev) = previous_content
        && let Some(unwrapped) = unwrap_legacy_desktop(prev)
        && !unwrapped.contains("antigravity-smart-launcher.sh")
    {
        unwrapped
    } else if let Ok(sys) = fs::read_to_string(&sys_path) {
        sys
    } else {
        return Err(err(
            "APPLICATION_NOT_FOUND",
            "Could not find a clean source .desktop file for this application",
        ));
    };

    let roxiproxy_bin = paths.bin_dir().join("roxiproxy");
    let rendered = render_managed_desktop(
        &source_content,
        &roxiproxy_bin,
        &filename,
        &stored_profile_id,
        stored_revision,
        follow_policy,
        electron_mode,
    )?;
    let managed_sha256 = sha256_hex(rendered.as_bytes());
    let rec = LauncherRecord {
        application_id: format!("desktop:{filename}"),
        filename: filename.clone(),
        profile_id: stored_profile_id,
        revision: stored_revision,
        follow_policy,
        electron_mode: electron_mode.to_owned(),
        managed_sha256,
        has_previous,
        previous_content,
    };
    let rec_bytes = serde_json::to_vec_pretty(&rec)
        .map_err(|_| err("LAUNCHER_IO", "Cannot serialize launcher record"))?;
    write_atomic(&rec_path, &rec_bytes, 0o600)?;
    if let Err(e) = write_atomic(&target_path, rendered.as_bytes(), 0o600) {
        if existing_rec.is_none() {
            let _ = fs::remove_file(&rec_path);
        }
        return Err(e);
    }

    Ok(LauncherStatusEntry {
        application_id: rec.application_id,
        filename,
        profile_id: rec.profile_id,
        revision: rec.revision,
        follow_policy: rec.follow_policy,
        electron_mode: rec.electron_mode,
        desktop_path: target_path,
        on_disk_matches: true,
    })
}

pub fn sync_group(
    paths: &AppPaths,
    group_id: &str,
    electron_mode: &str,
    consent: bool,
) -> Result<Vec<LauncherStatusEntry>, ErrorResponse> {
    if !consent {
        return Err(err(
            "CONSENT_REQUIRED",
            "Explicit consent is required to sync managed group launchers",
        ));
    }
    if !matches!(electron_mode, "auto" | "true" | "false") {
        return Err(err(
            "INVALID_MODE",
            "electron mode must be auto, true, or false",
        ));
    }
    let gid = roxiproxy_core::providers::models::ApplicationGroupId::parse(group_id)
        .map_err(|_| err("INVALID_GROUP", "Invalid application group ID"))?;
    let store =
        roxiproxy_core::providers::repositories::SqliteProfiles::open_existing(paths.data_dir())
            .map_err(|_| {
                err(
                    "PROFILE_STORE_UNAVAILABLE",
                    "Cannot open Core profile store",
                )
            })?;
    let apps = store
        .list_saved_applications()
        .map_err(|_| err("POLICY_READ_FAILED", "Cannot read saved applications"))?;
    let mut updated = Vec::new();
    for app in apps {
        if app.group_id.as_ref() != Some(&gid) || app.policy.is_some() {
            continue;
        }
        if let Ok(entry) = install(
            paths,
            app.id.as_str(),
            None,
            None,
            true,
            electron_mode,
            true,
        ) {
            updated.push(entry);
        }
    }
    Ok(updated)
}

pub(crate) fn stored_unwrapped_desktop(paths: &AppPaths, filename: &str) -> Option<String> {
    let rec = read_record(&record_path(paths, filename)).ok()??;
    let prev = rec.previous_content?;
    if !prev.contains("proxyctl") && !prev.starts_with(MANAGED_HEADER) {
        return Some(prev);
    }
    let unwrapped = unwrap_legacy_desktop(&prev)?;
    (!unwrapped.contains("antigravity-smart-launcher.sh")).then_some(unwrapped)
}

pub(crate) fn unwrap_legacy_desktop(content: &str) -> Option<String> {
    let mut out = String::new();
    let mut in_entry = false;
    let mut found_exec = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_entry {
                break;
            }
            if trimmed == "[Desktop Entry]" {
                in_entry = true;
                out.push_str("[Desktop Entry]\n");
            }
            continue;
        }
        if !in_entry {
            continue;
        }
        if trimmed.starts_with("Exec=") {
            if trimmed.contains("proxyctl") {
                let val = trimmed.strip_prefix("Exec=")?.trim();
                let idx = val.find("proxyctl")?;
                let after = val[idx + "proxyctl".len()..].trim_start();
                let after = after
                    .strip_prefix('"')
                    .or_else(|| after.strip_prefix('\''))
                    .unwrap_or(after)
                    .trim_start();
                let after = after.strip_prefix("default-run")?.trim_start();
                let mut quote: Option<char> = None;
                let mut split_at = after.len();
                for (i, ch) in after.char_indices() {
                    match quote {
                        Some(q) if ch == q => quote = None,
                        Some(_) => {}
                        None if ch == '"' || ch == '\'' => quote = Some(ch),
                        None if ch.is_whitespace() => {
                            split_at = i;
                            break;
                        }
                        None => {}
                    }
                }
                let rest = after[split_at..].trim();
                if rest.is_empty() || rest.contains("proxyctl") {
                    return None;
                }
                out.push_str(&format!("Exec={rest}\n"));
            } else {
                out.push_str(line);
                out.push('\n');
            }
            found_exec = true;
        } else if trimmed.starts_with("DBusActivatable=") || trimmed.starts_with("Actions=") {
            continue;
        } else if !trimmed.starts_with('#') {
            out.push_str(line);
            out.push('\n');
        }
    }
    found_exec.then_some(out)
}

pub fn remove(
    paths: &AppPaths,
    app_id: &str,
    consent: bool,
) -> Result<serde_json::Value, ErrorResponse> {
    if !consent {
        return Err(err(
            "CONSENT_REQUIRED",
            "Explicit consent is required to remove a managed launcher",
        ));
    }
    let filename = normalize_desktop_filename(app_id)?;
    let apps_dir = user_apps_dir(paths)?;
    let target_path = apps_dir.join(&filename);
    let rec_path = record_path(paths, &filename);
    let Some(rec) = read_record(&rec_path)? else {
        return Ok(serde_json::json!({
            "application_id": format!("desktop:{filename}"),
            "removed": false,
            "restored_previous": false,
        }));
    };
    if rec.has_previous
        && let Some(prev) = rec.previous_content
    {
        write_atomic(&target_path, prev.as_bytes(), 0o600)?;
    } else if target_path.exists() {
        let _ = fs::remove_file(&target_path);
    }
    fs::remove_file(&rec_path).map_err(|_| err("LAUNCHER_IO", "Cannot remove launcher record"))?;
    Ok(serde_json::json!({
        "application_id": format!("desktop:{filename}"),
        "removed": true,
        "restored_previous": rec.has_previous,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_managed_desktop_replaces_exec_and_strips_dbus_activatable() {
        let src = "[Desktop Entry]\nName=ChatGPT\nDBusActivatable=true\nActions=New;\nExec=env FOO=1 /usr/bin/chatgpt %U\nIcon=chatgpt\n\n[Desktop Action New]\nExec=/usr/bin/chatgpt --new\n";
        let rendered = render_managed_desktop(
            src,
            Path::new("/home/u/.local/bin/roxiproxy"),
            "chatgpt.desktop",
            "8bc95e99b61e8e29e4d5e5ed8fd9abf0",
            1,
            false,
            "auto",
        )
        .ok()
        .unwrap();
        assert!(rendered.starts_with(MANAGED_HEADER));
        assert!(rendered.contains("app-launch desktop:chatgpt.desktop --profile 8bc95e99b61e8e29e4d5e5ed8fd9abf0 --revision 1 --electron auto --consent -- %U"));
        let follow = render_managed_desktop(
            src,
            Path::new("/home/u/.local/bin/roxiproxy"),
            "chatgpt.desktop",
            "",
            0,
            true,
            "auto",
        )
        .ok()
        .unwrap();
        assert!(follow.contains(
            "app-launch desktop:chatgpt.desktop --follow-policy --electron auto --consent -- %U"
        ));
        assert!(!rendered.contains("DBusActivatable="));
        assert!(!rendered.contains("Actions="));
        assert!(!rendered.contains("Desktop Action New"));
        assert!(rendered.contains("Icon=chatgpt"));
    }
}
