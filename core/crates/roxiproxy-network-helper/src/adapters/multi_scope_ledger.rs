use super::provision_ledger::private_directory;
use crate::models::{MULTI_SCOPE_LEDGER_VERSION, MultiScopeLedgerRecord};
use ring::digest::{SHA256, digest};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

const LEDGER_FILENAME: &str = "multi-scope-ledger.json";
const MAX_LEDGER_BYTES: u64 = 65_536;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MultiScopeLedgerEnvelope {
    version: u32,
    sha256_hex: String,
    record: MultiScopeLedgerRecord,
}

fn ledger_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LEDGER_FILENAME)
}

fn compute_sha256(record: &MultiScopeLedgerRecord) -> Result<String, String> {
    let payload = serde_json::to_vec(record)
        .map_err(|e| format!("failed to serialize multi-scope ledger record: {e}"))?;
    Ok(hex::encode(digest(&SHA256, &payload).as_ref()))
}

fn check_private_dir(state_dir: &Path) -> Result<(), String> {
    private_directory(state_dir)
        .map_err(|_| format!("unsafe state directory {}", state_dir.display()))
}

fn check_existing_regular_file(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("stat ledger {} failed: {e}", path.display()))?;
    if !meta.file_type().is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || (meta.mode() & 0o7777) != 0o600
        || meta.len() > MAX_LEDGER_BYTES
    {
        return Err(format!(
            "unsafe ledger file metadata/mode/links on {}",
            path.display()
        ));
    }
    Ok(())
}

pub fn save(state_dir: &Path, record: &MultiScopeLedgerRecord) -> Result<(), String> {
    if record.version != MULTI_SCOPE_LEDGER_VERSION || record.boot_id == [0; 16] {
        return Err("invalid multi-scope ledger record header".to_owned());
    }
    record.plan.validate().map_err(str::to_owned)?;
    check_private_dir(state_dir)?;

    let path = ledger_path(state_dir);
    if fs::symlink_metadata(&path).is_ok() {
        check_existing_regular_file(&path)?;
    }

    let envelope = MultiScopeLedgerEnvelope {
        version: MULTI_SCOPE_LEDGER_VERSION,
        sha256_hex: compute_sha256(record)?,
        record: record.clone(),
    };
    let encoded = serde_json::to_vec(&envelope)
        .map_err(|e| format!("failed to serialize ledger envelope: {e}"))?;
    if encoded.len() as u64 > MAX_LEDGER_BYTES {
        return Err("multi-scope ledger payload exceeds maximum size".to_owned());
    }

    let tmp_name = format!(".{LEDGER_FILENAME}.tmp.{}", std::process::id());
    let tmp_path = state_dir.join(tmp_name);
    let _ = fs::remove_file(&tmp_path);

    let fd = open(
        &tmp_path,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| format!("create temp ledger failed: {e}"))?;
    let mut file = File::from(fd);
    if let Err(err) = file
        .write_all(&encoded)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write/sync temp ledger failed: {e}"))
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod temp ledger failed: {e}"))?;
    fs::rename(&tmp_path, &path).map_err(|e| format!("atomic rename ledger failed: {e}"))?;
    File::open(state_dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("sync state dir failed: {e}"))?;
    Ok(())
}

pub fn load(state_dir: &Path) -> Result<MultiScopeLedgerRecord, String> {
    check_private_dir(state_dir)?;
    let path = ledger_path(state_dir);
    check_existing_regular_file(&path)?;

    let fd = open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open ledger {} failed: {e}", path.display()))?;
    let file = File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat ledger failed: {e}"))?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > MAX_LEDGER_BYTES {
        return Err("opened ledger descriptor failed regular/link validation".to_owned());
    }

    let mut raw = Vec::new();
    file.take(MAX_LEDGER_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read ledger failed: {e}"))?;
    if raw.len() as u64 > MAX_LEDGER_BYTES {
        return Err("ledger exceeded size bound".to_owned());
    }

    let envelope: MultiScopeLedgerEnvelope =
        serde_json::from_slice(&raw).map_err(|e| format!("corrupt ledger json: {e}"))?;
    if envelope.version != MULTI_SCOPE_LEDGER_VERSION
        || envelope.record.version != MULTI_SCOPE_LEDGER_VERSION
        || envelope.record.boot_id == [0; 16]
    {
        return Err("unsupported ledger version or zero boot_id".to_owned());
    }
    let expected = compute_sha256(&envelope.record)?;
    if envelope.sha256_hex != expected {
        return Err("ledger checksum mismatch".to_owned());
    }
    envelope.record.plan.validate().map_err(str::to_owned)?;
    Ok(envelope.record)
}

pub fn remove(state_dir: &Path) -> Result<(), String> {
    check_private_dir(state_dir)?;
    let path = ledger_path(state_dir);
    if fs::symlink_metadata(&path).is_err() {
        return Err("ledger file missing".to_owned());
    }
    check_existing_regular_file(&path)?;
    fs::remove_file(&path).map_err(|e| format!("remove ledger failed: {e}"))?;
    File::open(state_dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("sync state dir after remove failed: {e}"))?;
    Ok(())
}
