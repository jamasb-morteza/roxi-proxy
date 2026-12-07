use crate::{adapters::sync_dir, errors::InstallError};
use std::{fs, os::unix::fs::MetadataExt, path::Path};

/// Only remove recognized scratch objects with strict owner/type/mode checks.
/// Preserve unknown entries, releases, quarantines and arbitrary symlinks.
pub fn clean_orphans(data: &Path) -> Result<(usize, usize), InstallError> {
    crate::adapters::require_no_activation(data)?;
    let mut cleaned = 0;
    let mut retained = 0;
    let uid = rustix::process::geteuid().as_raw();
    for (root, prefix) in [
        (data.to_owned(), ".activate-"),
        (data.to_owned(), ".journal-"),
        (data.join("versions"), ".stage-"),
    ] {
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(suffix) = name.strip_prefix(prefix) else {
                continue;
            };
            if suffix.len() != 6 || !suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
                retained += 1;
                continue;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.uid() != uid {
                retained += 1;
                continue;
            }
            if prefix == ".journal-" {
                if meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o7777 == 0o600 {
                    fs::remove_file(&path)?;
                    cleaned += 1;
                } else {
                    retained += 1;
                }
                continue;
            }
            if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 {
                retained += 1;
                continue;
            }
            let children = fs::read_dir(&path)?.collect::<Result<Vec<_>, _>>()?;
            let mut safe = true;
            for child in &children {
                let m = fs::symlink_metadata(child.path())?;
                let child_name = child.file_name();
                let child_name = child_name.to_str().unwrap_or("");
                if m.uid() != uid {
                    safe = false;
                    break;
                }
                if prefix == ".activate-" {
                    if child_name != "current" || !m.file_type().is_symlink() {
                        safe = false;
                        break;
                    }
                    let target = fs::read_link(child.path())?;
                    if !target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| semver::Version::parse(n).is_ok())
                        || target.parent() != Some(Path::new("versions"))
                    {
                        safe = false;
                        break;
                    }
                } else if !matches!(
                    child_name,
                    "roxiproxy" | "roxiproxy-daemon" | "release.json" | "release.sig"
                ) || !m.is_file()
                    || m.nlink() != 1
                    || !matches!(m.mode() & 0o7777, 0o600 | 0o700)
                {
                    safe = false;
                    break;
                }
            }
            if !safe {
                retained += 1;
                continue;
            }
            for child in children {
                fs::remove_file(child.path())?;
            }
            fs::remove_dir(&path)?;
            cleaned += 1;
        }
        sync_dir(&root)?;
    }
    Ok((cleaned, retained))
}
