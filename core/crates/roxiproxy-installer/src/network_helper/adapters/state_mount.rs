use super::{
    filesystem::ensure_trusted_helper_directory, state_inspection::require_clean_helper_state_dir,
};
use crate::{errors::InstallError, network_helper::models::StateMountInspection};
use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags, open, statx};
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{process::Command, time::timeout};

const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
const MOUNT_TIMEOUT: Duration = Duration::from_secs(10);

fn unescape_mountinfo(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            match &bytes[i + 1..i + 4] {
                b"040" => {
                    out.push(' ');
                    i += 4;
                    continue;
                }
                b"011" => {
                    out.push('\t');
                    i += 4;
                    continue;
                }
                b"012" => {
                    out.push('\n');
                    i += 4;
                    continue;
                }
                b"134" => {
                    out.push('\\');
                    i += 4;
                    continue;
                }
                _ => {}
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

pub(crate) struct ParsedMountInfoLine {
    pub mount_id: u64,
    pub mount_point: String,
    pub mount_options: Vec<String>,
    pub propagation_tags: Vec<String>,
    pub fs_type: String,
}

pub(crate) fn parse_mountinfo_line(line: &str) -> Result<ParsedMountInfoLine, InstallError> {
    let (pre, post) = line
        .split_once(" - ")
        .ok_or(InstallError::StateMountInvalid)?;
    let pre_fields: Vec<_> = pre.split_whitespace().collect();
    let post_fields: Vec<_> = post.split_whitespace().collect();
    if pre_fields.len() < 6 || post_fields.is_empty() {
        return Err(InstallError::StateMountInvalid);
    }
    let mount_id = pre_fields[0]
        .parse::<u64>()
        .map_err(|_| InstallError::StateMountInvalid)?;
    let mount_point = unescape_mountinfo(pre_fields[4]);
    let mount_options = pre_fields[5]
        .split(',')
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let propagation_tags = pre_fields[6..].iter().map(|s| (*s).to_owned()).collect();
    let fs_type = post_fields[0].to_owned();
    Ok(ParsedMountInfoLine {
        mount_id,
        mount_point,
        mount_options,
        propagation_tags,
        fs_type,
    })
}

pub(crate) fn inspect_state_mount_at(
    path: &Path,
    mountinfo: &str,
    mount_id: u64,
    unique_mount_id: Option<u64>,
) -> Result<StateMountInspection, InstallError> {
    let canonical = path.to_str().ok_or(InstallError::InvalidPaths)?;
    let mut matched: Option<ParsedMountInfoLine> = None;
    for line in mountinfo.lines() {
        let parsed = parse_mountinfo_line(line)?;
        if parsed.mount_id == mount_id {
            if matched.is_some() {
                return Err(InstallError::StateMountInvalid);
            }
            matched = Some(parsed);
        }
    }
    let entry = matched.ok_or(InstallError::StateMountInvalid)?;
    let is_dedicated_mount = entry.mount_point == canonical;
    let is_non_propagating = !entry.propagation_tags.iter().any(|tag| {
        tag.starts_with("shared:")
            || tag.starts_with("master:")
            || tag.starts_with("propagate_from:")
            || tag == "unbindable"
    });
    let is_hardened = entry.mount_options.iter().any(|o| o == "nosuid")
        && entry.mount_options.iter().any(|o| o == "nodev")
        && entry.mount_options.iter().any(|o| o == "noexec");
    Ok(StateMountInspection {
        mount_id,
        unique_mount_id,
        mount_point: entry.mount_point.into(),
        fs_type: entry.fs_type,
        is_dedicated_mount,
        is_non_propagating,
        is_hardened,
        has_unique_mount_id: unique_mount_id.is_some_and(|id| id != 0),
        propagation_tags: entry.propagation_tags,
        mount_options: entry.mount_options,
    })
}

pub fn inspect_state_mount(
    path: &Path,
    expected_uid: u32,
) -> Result<StateMountInspection, InstallError> {
    if !path.is_absolute() || fs::canonicalize(path)? != path {
        return Err(InstallError::UnsafeDirectory);
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| InstallError::Io(err.into()))?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_dir() || meta.uid() != expected_uid || (meta.mode() & 0o7777) != 0o700 {
        return Err(InstallError::UnsafeDirectory);
    }
    let s_id = statx(&file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .map_err(|_| InstallError::StateMountInvalid)?;
    if s_id.stx_mask & StatxFlags::MNT_ID.bits() == 0 {
        return Err(InstallError::StateMountInvalid);
    }
    let unique = statx(
        &file,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::from_bits_retain(STATX_MNT_ID_UNIQUE),
    )
    .ok()
    .and_then(|s| {
        (s.stx_mask & STATX_MNT_ID_UNIQUE != 0 && s.stx_mnt_id != 0).then_some(s.stx_mnt_id)
    });
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    inspect_state_mount_at(path, &mountinfo, s_id.stx_mnt_id, unique)
}

async fn run_mount_tool(program: &str, args: &[&std::ffi::OsStr]) -> Result<(), InstallError> {
    let out = timeout(
        MOUNT_TIMEOUT,
        Command::new(program)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| InstallError::StateMountInvalid)?
    .map_err(|_| InstallError::StateMountInvalid)?;
    if !out.status.success() {
        return Err(InstallError::StateMountInvalid);
    }
    Ok(())
}

/// Ensure `path` is a dedicated, non-propagating (`private`), hardened (`nosuid,nodev,noexec`)
/// mountpoint with kernel `STATX_MNT_ID_UNIQUE`. Refuses to mutate foreign mounts with wrong options.
pub async fn ensure_private_state_mount(
    path: &Path,
    expected_uid: u32,
    fixture: bool,
) -> Result<StateMountInspection, InstallError> {
    if !rustix::process::geteuid().is_root() {
        return Err(InstallError::RootRequired);
    }
    ensure_trusted_helper_directory(path, expected_uid, 0o700, fixture)?;
    let before = inspect_state_mount(path, expected_uid)?;
    if !before.has_unique_mount_id {
        return Err(InstallError::StateMountInvalid);
    }
    if before.is_dedicated_mount {
        if before.is_valid_private_state_mount() {
            return Ok(before);
        }
        return Err(InstallError::StateMountInvalid);
    }

    let path_os = path.as_os_str();
    let args: [&std::ffi::OsStr; 7] = [
        "-t".as_ref(),
        "none".as_ref(),
        "-o".as_ref(),
        "bind,private,nosuid,nodev,noexec".as_ref(),
        "--".as_ref(),
        path_os,
        path_os,
    ];
    run_mount_tool("/usr/bin/mount", &args).await?;

    let after = inspect_state_mount(path, expected_uid)?;
    if !after.is_valid_private_state_mount() {
        return Err(InstallError::StateMountInvalid);
    }
    Ok(after)
}

/// Cleanly unmount `path` without lazy unmount (`-l`), only after proving `state_dir`
/// has no unresolved journal/provisioning/nsfs entries and `path` is an owned private mount.
pub async fn unmount_private_state_mount(
    path: &Path,
    expected_uid: u32,
) -> Result<bool, InstallError> {
    if !rustix::process::geteuid().is_root() {
        return Err(InstallError::RootRequired);
    }
    require_clean_helper_state_dir(path, expected_uid)?;
    let before = inspect_state_mount(path, expected_uid)?;
    if !before.is_dedicated_mount {
        return Ok(false);
    }
    if !before.is_non_propagating || !before.is_hardened {
        return Err(InstallError::StateMountInvalid);
    }
    let path_os = path.as_os_str();
    let args: [&std::ffi::OsStr; 2] = ["--".as_ref(), path_os];
    run_mount_tool("/usr/bin/umount", &args).await?;

    let after = inspect_state_mount(path, expected_uid)?;
    if after.is_dedicated_mount {
        return Err(InstallError::StateMountInvalid);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_private_hardened_and_shared_mountinfo_lines() {
        let target = Path::new("/var/lib/roxiproxy/network-helper");
        let private_line = "964 611 0:56 /var/lib/roxiproxy/network-helper /var/lib/roxiproxy/network-helper rw,nosuid,nodev,noexec - ext4 /dev/sda1 rw\n";
        let ok = inspect_state_mount_at(target, private_line, 964, Some(4096)).unwrap();
        assert!(ok.is_valid_private_state_mount());

        let shared_line = "964 611 0:56 /var/lib/roxiproxy/network-helper /var/lib/roxiproxy/network-helper rw,nosuid,nodev,noexec shared:800 - ext4 /dev/sda1 rw\n";
        let shared = inspect_state_mount_at(target, shared_line, 964, Some(4096)).unwrap();
        assert!(shared.is_dedicated_mount);
        assert!(!shared.is_non_propagating);
        assert!(!shared.is_valid_private_state_mount());

        let soft_line = "964 611 0:56 /var/lib/roxiproxy/network-helper /var/lib/roxiproxy/network-helper rw - ext4 /dev/sda1 rw\n";
        let soft = inspect_state_mount_at(target, soft_line, 964, Some(4096)).unwrap();
        assert!(!soft.is_hardened);
        assert!(!soft.is_valid_private_state_mount());

        let ancestor_line = "27 1 0:24 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw\n";
        let ancestor = inspect_state_mount_at(target, ancestor_line, 27, Some(1)).unwrap();
        assert!(!ancestor.is_dedicated_mount);
        assert!(!ancestor.is_valid_private_state_mount());

        let no_unique = inspect_state_mount_at(target, private_line, 964, None).unwrap();
        assert!(!no_unique.has_unique_mount_id);
        assert!(!no_unique.is_valid_private_state_mount());
    }
}
