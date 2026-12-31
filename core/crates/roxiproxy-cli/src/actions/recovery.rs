//! Pure-Rust handler for the native Omarchy launch recovery overlay.
//! Matches `recovery_dialog.py`'s private `$XDG_RUNTIME_DIR/omarchy-app-proxy/recovery/`
//! contract with strict UID/mode/symlink fencing and atomic create-only response writes.
use crate::dto::ErrorResponse;
use roxiproxy_ipc::dto::valid_instance_id;
use rustix::fs::{Mode, OFlags};
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_REQUEST_BYTES: u64 = 112 * 1024;
const MAX_RESPONSE_BYTES: usize = 4096;

#[derive(Deserialize)]
struct RecoveryProfileRef {
    id: String,
}

#[derive(Deserialize)]
struct RecoveryRequest {
    request_id: String,
    expires_at: i64,
    #[serde(default)]
    profiles: Vec<RecoveryProfileRef>,
}

#[derive(Serialize)]
struct RecoveryResponse {
    request_id: String,
    selection: String,
    resolved_at: i64,
}

#[derive(Serialize)]
pub struct RecoveryAck {
    pub message: &'static str,
}

fn err(code: &'static str, message: impl Into<String>) -> ErrorResponse {
    ErrorResponse {
        code,
        message: message.into(),
    }
}

fn check_private_dir(path: &Path) -> Result<(), ErrorResponse> {
    let meta = fs::symlink_metadata(path).map_err(|_| {
        err(
            "RECOVERY_UNAVAILABLE",
            "Recovery runtime directory unavailable",
        )
    })?;
    let uid = rustix::process::geteuid().as_raw();
    let mode = meta.mode();
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != uid
        || (mode & 0o700) != 0o700
        || (mode & 0o077) != 0
    {
        return Err(err(
            "RECOVERY_UNSAFE",
            "Recovery runtime directory is not private to this user",
        ));
    }
    Ok(())
}

fn recovery_dir() -> Result<PathBuf, ErrorResponse> {
    if let Some(raw) = env::var_os("ROXI_RECOVERY_RUNTIME_DIR")
        && !raw.is_empty()
    {
        let dir = PathBuf::from(raw);
        if !dir.is_absolute() {
            return Err(err(
                "RECOVERY_UNSAFE",
                "Recovery runtime directory must be absolute",
            ));
        }
        fs::create_dir_all(&dir)
            .map_err(|_| err("RECOVERY_UNAVAILABLE", "Cannot prepare recovery directory"))?;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        check_private_dir(&dir)?;
        return Ok(dir);
    }
    let runtime = env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| err("RECOVERY_UNAVAILABLE", "XDG_RUNTIME_DIR is unavailable"))?;
    check_private_dir(&runtime)?;
    let parent = runtime.join("omarchy-app-proxy");
    if !parent.exists() {
        fs::create_dir(&parent).map_err(|_| {
            err(
                "RECOVERY_UNAVAILABLE",
                "Cannot create recovery parent directory",
            )
        })?;
        let _ = fs::set_permissions(&parent, fs::Permissions::from_mode(0o700));
    }
    check_private_dir(&parent)?;
    let dir = parent.join("recovery");
    if !dir.exists() {
        fs::create_dir(&dir)
            .map_err(|_| err("RECOVERY_UNAVAILABLE", "Cannot create recovery directory"))?;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    check_private_dir(&dir)?;
    Ok(dir)
}

fn read_private_request(path: &Path) -> Result<RecoveryRequest, ErrorResponse> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| err("RECOVERY_NOT_FOUND", "Recovery request not found"))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|_| err("RECOVERY_IO", "Cannot inspect recovery request"))?;
    let uid = rustix::process::geteuid().as_raw();
    if !meta.is_file()
        || meta.uid() != uid
        || (meta.mode() & 0o077) != 0
        || meta.len() > MAX_REQUEST_BYTES
    {
        return Err(err(
            "RECOVERY_UNSAFE",
            "Recovery request is not a private regular file",
        ));
    }
    let mut raw = Vec::new();
    file.take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|_| err("RECOVERY_IO", "Cannot read recovery request"))?;
    if raw.len() as u64 > MAX_REQUEST_BYTES {
        return Err(err("RECOVERY_INVALID", "Recovery request exceeds limit"));
    }
    serde_json::from_slice(&raw).map_err(|_| err("RECOVERY_INVALID", "Invalid recovery request"))
}

fn write_private_response(path: &Path, response: &RecoveryResponse) -> Result<(), ErrorResponse> {
    let bytes = serde_json::to_vec(response)
        .map_err(|_| err("RECOVERY_IO", "Cannot encode recovery response"))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(err("RECOVERY_INVALID", "Recovery response exceeds limit"));
    }
    let fd = rustix::fs::open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|_| err("RECOVERY_CONFLICT", "Recovery choice was already submitted"))?;
    let mut file = File::from(fd);
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| err("RECOVERY_IO", "Cannot write recovery response"))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn resolve_recovery(request_id: &str, selection: &str) -> Result<RecoveryAck, ErrorResponse> {
    let dir = recovery_dir()?;
    resolve_recovery_in_dir(&dir, request_id, selection)
}

fn resolve_recovery_in_dir(
    dir: &Path,
    request_id: &str,
    selection: &str,
) -> Result<RecoveryAck, ErrorResponse> {
    if !valid_instance_id(request_id) {
        return Err(err("INVALID_REQUEST_ID", "Invalid recovery request id"));
    }
    check_private_dir(dir)?;
    let request_path = dir.join(format!("{request_id}.request.json"));
    let response_path = dir.join(format!("{request_id}.response.json"));
    let request = read_private_request(&request_path)?;
    let now = unix_now();
    if request.request_id != request_id || request.expires_at < now {
        return Err(err("RECOVERY_EXPIRED", "This recovery request has expired"));
    }
    let allowed = selection == "direct"
        || selection == "cancel"
        || request.profiles.iter().any(|p| p.id == selection);
    if !allowed {
        return Err(err(
            "INVALID_SELECTION",
            "Choose a connection shown in the recovery window",
        ));
    }
    write_private_response(
        &response_path,
        &RecoveryResponse {
            request_id: request_id.to_owned(),
            selection: selection.to_owned(),
            resolved_at: now,
        },
    )?;
    Ok(RecoveryAck {
        message: "Recovery choice submitted.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_recovery_enforces_expiry_selection_and_single_write() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("recovery");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let id = "a".repeat(32);
        let req_path = dir.join(format!("{id}.request.json"));
        let req = serde_json::json!({
            "request_id": id,
            "expires_at": unix_now() + 120,
            "profiles": [{"id": "b".repeat(32)}]
        });
        fs::write(&req_path, serde_json::to_vec(&req).unwrap()).unwrap();
        fs::set_permissions(&req_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(resolve_recovery_in_dir(&dir, &id, "unknown").is_err());
        assert!(resolve_recovery_in_dir(&dir, &id, &"b".repeat(32)).is_ok());
        assert!(resolve_recovery_in_dir(&dir, &id, "cancel").is_err());
    }
}
