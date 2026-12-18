use crate::{
    adapters::{exists, sync_dir},
    errors::InstallError,
};
use ring::digest::{SHA256, digest};
use roxiproxy_release::{
    MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES,
    actions::{NETWORK_HELPER_BINARY_NAME, verify_network_helper},
    adapters::read_bounded,
    models::{NetworkHelperTrustPolicy, VerifiedNetworkHelper},
};
use rustix::fs::{Mode, OFlags, open};
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn single_uid_mapped_non_root() -> bool {
    let Ok(map) = fs::read_to_string("/proc/self/uid_map") else {
        return false;
    };
    let fields: Vec<_> = map.split_whitespace().collect();
    if fields.len() != 3 || fields[0] != "0" || fields[2] != "1" {
        return false;
    }
    matches!(fields[1].parse::<u32>(), Ok(uid) if uid != 0 && uid != u32::MAX)
}

fn overflow_uid() -> Option<u32> {
    fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

pub fn is_real_host_root_uid_map() -> bool {
    fs::read_to_string("/proc/self/uid_map")
        .ok()
        .is_some_and(|raw| raw.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"])
}

/// Enforce real host root (`euid == 0` and full `0 0 4294967295` UID map)
/// for production host packaging; fixture mode returns current effective UID.
pub fn require_privileged_controller(fixture: bool) -> Result<u32, InstallError> {
    let euid = rustix::process::geteuid().as_raw();
    if fixture {
        return Ok(euid);
    }
    if euid != 0 || !is_real_host_root_uid_map() {
        return Err(InstallError::RootRequired);
    }
    Ok(0)
}

/// Create or verify a directory tree for privileged helper packaging without
/// following symlinks or accepting group/other writable directories.
pub fn ensure_trusted_helper_directory(
    path: &Path,
    expected_uid: u32,
    final_mode: u32,
    fixture: bool,
) -> Result<(), InstallError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(InstallError::InvalidPaths);
    }
    let mapped_userns = fixture && single_uid_mapped_non_root();
    let overflow = if mapped_userns { overflow_uid() } else { None };

    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component);
        let is_final = prefix == path;
        match fs::symlink_metadata(&prefix) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let create_mode = if is_final { final_mode } else { 0o755 };
                match fs::DirBuilder::new().mode(create_mode).create(&prefix) {
                    Ok(()) => {
                        if let Some(parent) = prefix.parent() {
                            sync_dir(parent)?;
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(err.into()),
                }
            }
            Err(err) => return Err(err.into()),
        }
        let meta = fs::symlink_metadata(&prefix)?;
        let owner = meta.uid();
        let mode = meta.mode() & 0o7777;
        let sticky_root = !is_final
            && fixture
            && meta.mode() & 0o1000 != 0
            && (owner == 0 || overflow.is_some_and(|ov| owner == ov));
        let owner_ok = if is_final {
            owner == expected_uid
        } else if fixture {
            owner == expected_uid
                || owner == 0
                || overflow.is_some_and(|ov| owner == ov && mapped_userns)
        } else {
            owner == 0
        };
        if !meta.is_dir() || !owner_ok || (mode & 0o022 != 0 && !sticky_root) {
            return Err(InstallError::UnsafeDirectory);
        }
        if is_final && (meta.mode() & 0o7777) != final_mode {
            return Err(InstallError::UnsafeDirectory);
        }
    }
    if fs::canonicalize(path)? != path {
        return Err(InstallError::UnsafeDirectory);
    }
    Ok(())
}

/// Verify an existing directory strictly without creating it.
pub fn verify_existing_helper_directory(
    path: &Path,
    expected_uid: u32,
    expected_mode: Option<u32>,
    fixture: bool,
) -> Result<bool, InstallError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(InstallError::InvalidPaths);
    }
    if !exists(path)? {
        return Ok(false);
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != expected_uid || meta.mode() & 0o022 != 0 {
        return Err(InstallError::UnsafeDirectory);
    }
    if let Some(mode) = expected_mode
        && (meta.mode() & 0o7777) != mode
    {
        return Err(InstallError::UnsafeDirectory);
    }
    if !fixture && !is_real_host_root_uid_map() {
        return Err(InstallError::RootRequired);
    }
    let mapped_userns = fixture && single_uid_mapped_non_root();
    let overflow = if mapped_userns { overflow_uid() } else { None };
    for ancestor in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(ancestor)?;
        let owner = m.uid();
        let sticky_root = fixture
            && m.mode() & 0o1000 != 0
            && (owner == 0 || overflow.is_some_and(|ov| owner == ov));
        let owner_ok = if fixture {
            owner == expected_uid
                || owner == 0
                || overflow.is_some_and(|ov| owner == ov && mapped_userns)
        } else {
            owner == 0
        };
        if !m.is_dir() || !owner_ok || (m.mode() & 0o022 != 0 && !sticky_root) {
            return Err(InstallError::UnsafeDirectory);
        }
    }
    if fs::canonicalize(path)? != path {
        return Err(InstallError::UnsafeDirectory);
    }
    Ok(true)
}

/// Atomically write a regular single-link file with exact mode (`O_NOFOLLOW` check).
/// Never follows symlinks or preserves hardlinks.
pub fn write_atomic_regular_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    expected_uid: u32,
    replace: bool,
) -> Result<(), InstallError> {
    let parent = path.parent().ok_or(InstallError::InvalidPaths)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if !parent_meta.is_dir()
        || parent_meta.uid() != expected_uid
        || parent_meta.mode() & 0o022 != 0
        || fs::canonicalize(parent)? != parent
    {
        return Err(InstallError::UnsafeDirectory);
    }

    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
        Ok(existing) => {
            if !replace {
                return Err(InstallError::Conflict(path.display().to_string()));
            }
            if !existing.is_file() || existing.uid() != expected_uid || existing.nlink() != 1 {
                return Err(InstallError::Conflict(path.display().to_string()));
            }
        }
    }

    let mut tmp = tempfile::Builder::new()
        .prefix(".roxiproxy-tmp-")
        .tempfile_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    if replace {
        tmp.persist(path).map_err(|e| InstallError::Io(e.error))?;
    } else {
        tmp.persist_noclobber(path)
            .map_err(|e| InstallError::Io(e.error))?;
    }

    let verified = fs::symlink_metadata(path)?;
    if !verified.is_file()
        || verified.uid() != expected_uid
        || verified.nlink() != 1
        || (verified.mode() & 0o7777) != mode
    {
        return Err(InstallError::Conflict(path.display().to_string()));
    }
    sync_dir(parent)
}

/// Remove an existing regular single-link managed file after verifying owner/mode/hash.
pub fn remove_managed_regular_file(
    path: &Path,
    expected_uid: u32,
    expected_mode: u32,
    expected_sha256: Option<&str>,
) -> Result<bool, InstallError> {
    if !exists(path)? {
        return Ok(false);
    }
    let observed = read_verified_file_bytes(path, MAX_ARTIFACT_BYTES, expected_uid, expected_mode)?;
    if let Some(expected) = expected_sha256
        && sha256_hex(&observed) != expected
    {
        return Err(InstallError::VersionConflict);
    }
    fs::remove_file(path)?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(true)
}

pub fn read_verified_file_bytes(
    path: &Path,
    max_bytes: u64,
    expected_uid: u32,
    expected_mode: u32,
) -> Result<Vec<u8>, InstallError> {
    let meta_sym = fs::symlink_metadata(path)?;
    if !meta_sym.is_file()
        || meta_sym.uid() != expected_uid
        || meta_sym.nlink() != 1
        || (meta_sym.mode() & 0o7777) != expected_mode
        || meta_sym.len() > max_bytes
    {
        return Err(InstallError::Conflict(path.display().to_string()));
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| InstallError::Io(err.into()))?;
    let file = File::from(fd);
    let opened = file.metadata()?;
    if !opened.is_file()
        || opened.dev() != meta_sym.dev()
        || opened.ino() != meta_sym.ino()
        || opened.nlink() != 1
        || opened.uid() != expected_uid
        || (opened.mode() & 0o7777) != expected_mode
        || opened.len() > max_bytes
    {
        return Err(InstallError::Conflict(path.display().to_string()));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(InstallError::VersionConflict);
    }
    Ok(bytes)
}

pub fn inspect_live_binary_sha256(
    live_binary: &Path,
    expected_uid: u32,
) -> Result<Option<String>, InstallError> {
    if !exists(live_binary)? {
        return Ok(None);
    }
    let bytes = read_verified_file_bytes(live_binary, MAX_ARTIFACT_BYTES, expected_uid, 0o755)?;
    Ok(Some(sha256_hex(&bytes)))
}

pub fn stage_helper_version(
    versions_dir: &Path,
    verified: &VerifiedNetworkHelper,
    expected_uid: u32,
    fixture: bool,
) -> Result<PathBuf, InstallError> {
    ensure_trusted_helper_directory(versions_dir, expected_uid, 0o755, fixture)?;
    let target = versions_dir.join(&verified.version);
    if exists(&target)? {
        let meta = fs::symlink_metadata(&target)?;
        if !meta.is_dir() || meta.uid() != expected_uid || (meta.mode() & 0o7777) != 0o755 {
            return Err(InstallError::VersionConflict);
        }
        let bin = read_verified_file_bytes(
            &target.join(NETWORK_HELPER_BINARY_NAME),
            MAX_ARTIFACT_BYTES,
            expected_uid,
            0o755,
        )?;
        let manifest = read_verified_file_bytes(
            &target.join("network-helper.json"),
            MAX_MANIFEST_BYTES,
            expected_uid,
            0o644,
        )?;
        let sig =
            read_verified_file_bytes(&target.join("network-helper.sig"), 128, expected_uid, 0o644)?;
        if bin != verified.binary
            || manifest != verified.manifest_bytes
            || sig != verified.signature_bytes
        {
            return Err(InstallError::VersionConflict);
        }
        return Ok(target);
    }

    let tmp = tempfile::Builder::new()
        .prefix(".stage-helper-")
        .tempdir_in(versions_dir)?;
    write_atomic_regular_file(
        &tmp.path().join(NETWORK_HELPER_BINARY_NAME),
        &verified.binary,
        0o755,
        expected_uid,
        false,
    )?;
    write_atomic_regular_file(
        &tmp.path().join("network-helper.json"),
        &verified.manifest_bytes,
        0o644,
        expected_uid,
        false,
    )?;
    write_atomic_regular_file(
        &tmp.path().join("network-helper.sig"),
        &verified.signature_bytes,
        0o644,
        expected_uid,
        false,
    )?;
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
    sync_dir(tmp.path())?;
    let staged = tmp.keep();
    if let Err(err) = fs::rename(&staged, &target) {
        let _ = fs::remove_dir_all(&staged);
        return Err(err.into());
    }
    sync_dir(versions_dir)?;
    Ok(target)
}

pub fn load_verified_staged_version(
    versions_dir: &Path,
    version: &semver::Version,
    policy: &NetworkHelperTrustPolicy,
    expected_uid: u32,
) -> Result<VerifiedNetworkHelper, InstallError> {
    if policy.expected_version != *version {
        return Err(InstallError::VersionConflict);
    }
    let dir = versions_dir.join(version.to_string());
    let meta = fs::symlink_metadata(&dir).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            InstallError::ManagedReleaseInvalid
        } else {
            err.into()
        }
    })?;
    if !meta.is_dir()
        || meta.uid() != expected_uid
        || (meta.mode() & 0o7777) != 0o755
        || fs::canonicalize(&dir)? != dir
    {
        return Err(InstallError::VersionConflict);
    }
    let _ = read_verified_file_bytes(
        &dir.join(NETWORK_HELPER_BINARY_NAME),
        MAX_ARTIFACT_BYTES,
        expected_uid,
        0o755,
    )?;
    let _ = read_bounded(&dir.join("network-helper.json"), MAX_MANIFEST_BYTES)?;
    Ok(verify_network_helper(&dir, policy)?)
}

pub fn load_staged_version_binary(
    versions_dir: &Path,
    version: &str,
    expected_sha256: &str,
    expected_uid: u32,
) -> Result<Vec<u8>, InstallError> {
    let ver = semver::Version::parse(version).map_err(|_| InstallError::InvalidJournal)?;
    let dir = versions_dir.join(ver.to_string());
    let meta = fs::symlink_metadata(&dir)?;
    if !meta.is_dir()
        || meta.uid() != expected_uid
        || (meta.mode() & 0o7777) != 0o755
        || fs::canonicalize(&dir)? != dir
    {
        return Err(InstallError::VersionConflict);
    }
    let bytes = read_verified_file_bytes(
        &dir.join(NETWORK_HELPER_BINARY_NAME),
        MAX_ARTIFACT_BYTES,
        expected_uid,
        0o755,
    )?;
    if sha256_hex(&bytes) != expected_sha256 {
        return Err(InstallError::VersionConflict);
    }
    Ok(bytes)
}

/// Remove only known staged helper version directories and remove `versions_dir`
/// once empty. Never blindly recurses over foreign files or symlinks.
pub fn cleanup_managed_versions_dir(
    versions_dir: &Path,
    expected_uid: u32,
) -> Result<(), InstallError> {
    if !exists(versions_dir)? {
        return Ok(());
    }
    let meta = fs::symlink_metadata(versions_dir)?;
    if !meta.is_dir() || meta.uid() != expected_uid || meta.mode() & 0o022 != 0 {
        return Err(InstallError::UnsafeDirectory);
    }
    for entry in fs::read_dir(versions_dir)? {
        let entry = entry?;
        let path = entry.path();
        let entry_meta = fs::symlink_metadata(&path)?;
        if !entry_meta.is_dir()
            || entry_meta.uid() != expected_uid
            || entry_meta.mode() & 0o022 != 0
        {
            return Err(InstallError::Conflict(path.display().to_string()));
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Err(InstallError::Conflict(path.display().to_string()));
        };
        if semver::Version::parse(name).is_err() {
            return Err(InstallError::Conflict(path.display().to_string()));
        }
        for sub in fs::read_dir(&path)? {
            let sub = sub?;
            let sub_path = sub.path();
            let Some(sub_name) = sub_path.file_name().and_then(|n| n.to_str()) else {
                return Err(InstallError::Conflict(sub_path.display().to_string()));
            };
            let mode = match sub_name {
                NETWORK_HELPER_BINARY_NAME => 0o755,
                "network-helper.json" | "network-helper.sig" => 0o644,
                _ => return Err(InstallError::Conflict(sub_path.display().to_string())),
            };
            let _ = remove_managed_regular_file(&sub_path, expected_uid, mode, None)?;
        }
        fs::remove_dir(&path)?;
    }
    fs::remove_dir(versions_dir)?;
    if let Some(parent) = versions_dir.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}
