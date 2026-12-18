use super::filesystem::{read_verified_file_bytes, sha256_hex};
use crate::{
    adapters::{exists, sync_dir},
    errors::InstallError,
};
use rustix::fs::{FlockOperation, Mode, OFlags, flock, fstatfs, open};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::Path,
};

const NSFS_MAGIC: u64 = 0x6e736673;
const MAX_OWNERSHIP_BYTES: u64 = 256 * 1024;
const MAX_PROVISION_BYTES: u64 = 4096;
const MAX_PROVISION_FILES: usize = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnershipPayloadInspect {
    sequence: u64,
    generations: BTreeMap<u64, u64>,
    entries: BTreeMap<u64, serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnershipEnvelopeInspect {
    schema_version: u16,
    payload: OwnershipPayloadInspect,
    checksum: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProvisionPhaseInspect {
    Preparing,
    ScopeCreated,
    NamespaceCreated,
    AnchorPrepared,
    AnchorMounted,
    Quarantined,
    BridgeStarting,
    BridgeReady,
    BridgeRevoking,
    RouteAssociated,
    Releasing,
    Released,
    PriorBootRetired,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteKeyInspect {
    slot: u64,
    generation: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchorIdentityInspect {
    directory: (u64, u64),
    placeholder: (u64, u64),
    mount_namespace: (u64, u64),
    parent_mount: u64,
    mount: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerInspect {
    uid: u32,
    pid: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteOwnerInspect {
    peer: OwnerInspect,
    start_ticks: u64,
    scope_device: u64,
    scope_inode: u64,
    net_device: u64,
    net_inode: u64,
    user_device: u64,
    user_inode: u64,
    boot_id: [u8; 16],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevisionFenceInspect {
    application: u64,
    group: Option<u64>,
    profile: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteAssociationInspect {
    owner: RouteOwnerInspect,
    revisions: RevisionFenceInspect,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionRecordInspect {
    version: u16,
    key: RouteKeyInspect,
    boot_id: [u8; 16],
    phase: ProvisionPhaseInspect,
    scope: Option<(u64, u64)>,
    network: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchor: Option<AnchorIdentityInspect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    route_association: Option<RouteAssociationInspect>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisionEnvelopeInspect {
    record: ProvisionRecordInspect,
    checksum: String,
}

fn current_boot_id_hex() -> Result<String, InstallError> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let compact = raw.trim().replace('-', "");
    if compact.len() != 32 || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InstallError::StateMountInvalid);
    }
    Ok(compact.to_ascii_lowercase())
}

fn mountinfo_has_prefix(target_prefix: &Path) -> Result<bool, InstallError> {
    let raw = fs::read_to_string("/proc/self/mountinfo")?;
    let prefix_str = target_prefix.to_str().ok_or(InstallError::InvalidPaths)?;
    let prefix_slash = format!("{prefix_str}/");
    for line in raw.lines() {
        let Some((pre, _)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<_> = pre.split_whitespace().collect();
        if let Some(mp) = fields.get(4)
            && (*mp == prefix_str || mp.starts_with(&prefix_slash))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Fail-closed check before unmounting or removing `state_dir`.
/// Refuses if any active or unresolved ownership, provisioning, anchor,
/// anchored-route, or launch-admission state remains.
pub fn require_clean_helper_state_dir(
    state_dir: &Path,
    expected_uid: u32,
) -> Result<(), InstallError> {
    if !exists(state_dir)? {
        return Ok(());
    }
    let dir_meta = fs::symlink_metadata(state_dir)?;
    if !dir_meta.is_dir() || dir_meta.uid() != expected_uid || (dir_meta.mode() & 0o7777) != 0o700 {
        return Err(InstallError::UnsafeDirectory);
    }

    // 1. Check `ownership.json` if present: valid SHA-256 envelope and empty entries map.
    let ownership_path = state_dir.join("ownership.json");
    if exists(&ownership_path)? {
        let bytes =
            read_verified_file_bytes(&ownership_path, MAX_OWNERSHIP_BYTES, expected_uid, 0o600)
                .map_err(|_| InstallError::RecoveryRequired)?;
        let env: OwnershipEnvelopeInspect =
            serde_json::from_slice(&bytes).map_err(|_| InstallError::RecoveryRequired)?;
        if env.schema_version != 1 {
            return Err(InstallError::RecoveryRequired);
        }
        if !env.payload.entries.is_empty() {
            return Err(InstallError::RecoveryRequired);
        }
        let payload_bytes =
            serde_json::to_vec(&env.payload).map_err(|_| InstallError::RecoveryRequired)?;
        if sha256_hex(&payload_bytes) != env.checksum {
            return Err(InstallError::RecoveryRequired);
        }
    }

    // 2. Check `provisioning/`: every file must verify and be in terminal phase.
    let provisioning_dir = state_dir.join("provisioning");
    if exists(&provisioning_dir)? {
        let meta = fs::symlink_metadata(&provisioning_dir)?;
        if !meta.is_dir() || meta.uid() != expected_uid || (meta.mode() & 0o7777) != 0o700 {
            return Err(InstallError::RecoveryRequired);
        }
        for (count, entry) in fs::read_dir(&provisioning_dir)?.enumerate() {
            if count >= MAX_PROVISION_FILES {
                return Err(InstallError::RecoveryRequired);
            }
            let path = entry?.path();
            let bytes = read_verified_file_bytes(&path, MAX_PROVISION_BYTES, expected_uid, 0o600)
                .map_err(|_| InstallError::RecoveryRequired)?;
            let env: ProvisionEnvelopeInspect =
                serde_json::from_slice(&bytes).map_err(|_| InstallError::RecoveryRequired)?;
            let record_bytes =
                serde_json::to_vec(&env.record).map_err(|_| InstallError::RecoveryRequired)?;
            if sha256_hex(&record_bytes) != env.checksum {
                return Err(InstallError::RecoveryRequired);
            }
            if !matches!(
                env.record.phase,
                ProvisionPhaseInspect::Released | ProvisionPhaseInspect::PriorBootRetired
            ) {
                return Err(InstallError::RecoveryRequired);
            }
        }
    }

    // 3. Check `provisioned-netns/`: no nsfs mounts and no current-boot placeholders.
    let netns_dir = state_dir.join("provisioned-netns");
    if exists(&netns_dir)? {
        let meta = fs::symlink_metadata(&netns_dir)?;
        if !meta.is_dir() || meta.uid() != expected_uid || (meta.mode() & 0o7777) != 0o700 {
            return Err(InstallError::RecoveryRequired);
        }
        if mountinfo_has_prefix(&netns_dir)? {
            return Err(InstallError::RecoveryRequired);
        }
        let boot_prefix = format!("{}-", current_boot_id_hex()?);
        for entry in fs::read_dir(&netns_dir)? {
            let path = entry?.path();
            let entry_meta = fs::symlink_metadata(&path)?;
            if !entry_meta.is_file() || entry_meta.uid() != expected_uid {
                return Err(InstallError::RecoveryRequired);
            }
            let fd = open(
                &path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| InstallError::RecoveryRequired)?;
            let file = File::from(fd);
            if fstatfs(&file)
                .map_err(|_| InstallError::RecoveryRequired)?
                .f_type as u64
                == NSFS_MAGIC
            {
                return Err(InstallError::RecoveryRequired);
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return Err(InstallError::RecoveryRequired);
            };
            if !name.ends_with(".net") || name.starts_with(&boot_prefix) {
                return Err(InstallError::RecoveryRequired);
            }
        }
    }

    // 4. Check `anchored-routes/` and `launch-admissions/`: no active records may remain.
    for sub in ["anchored-routes", "launch-admissions"] {
        let dir = state_dir.join(sub);
        if exists(&dir)? {
            let meta = fs::symlink_metadata(&dir)?;
            if !meta.is_dir() || meta.uid() != expected_uid || (meta.mode() & 0o7777) != 0o700 {
                return Err(InstallError::RecoveryRequired);
            }
            if fs::read_dir(&dir)?.next().is_some() {
                return Err(InstallError::RecoveryRequired);
            }
        }
    }

    Ok(())
}

/// Remove `state_dir` after verifying it contains no unresolved state and at
/// most an unlocked zero-byte `journal.lock` left by `OwnershipJournal::open`.
pub fn remove_empty_clean_state_dir(
    state_dir: &Path,
    expected_uid: u32,
) -> Result<bool, InstallError> {
    if !exists(state_dir)? {
        return Ok(false);
    }
    require_clean_helper_state_dir(state_dir, expected_uid)?;

    let mut names = Vec::new();
    for entry in fs::read_dir(state_dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
            return Ok(false);
        };
        names.push(name);
        if names.len() > 2 {
            return Ok(false);
        }
    }

    if names.len() == 1 && names[0] == "journal.lock" {
        let lock_path = state_dir.join("journal.lock");
        let meta = fs::symlink_metadata(&lock_path)?;
        if !meta.is_file()
            || meta.uid() != expected_uid
            || meta.nlink() != 1
            || (meta.mode() & 0o7777) != 0o600
            || meta.len() != 0
        {
            return Ok(false);
        }
        let fd = open(
            &lock_path,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| InstallError::Busy)?;
        let file = File::from(fd);
        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|_| InstallError::Busy)?;
        let _ = flock(&file, FlockOperation::Unlock);
        drop(file);
        fs::remove_file(&lock_path)?;
        names.clear();
    }

    if !names.is_empty() {
        return Ok(false);
    }

    if fs::remove_dir(state_dir).is_ok() {
        if let Some(parent) = state_dir.parent() {
            let _ = sync_dir(parent);
        }
        return Ok(true);
    }
    Ok(false)
}
