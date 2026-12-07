use crate::paths::AppPaths;
use crate::paths::dto::{BinaryCandidate, BinarySource};
use std::{
    collections::HashSet,
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{process::Command, time::timeout};

/// Inspect paths without executing candidate binaries or following PATH to invoke a package manager.
pub async fn find_binaries(paths: &AppPaths, name: &str) -> Vec<BinaryCandidate> {
    let mut locations = vec![(paths.bin_dir().to_owned(), BinarySource::UserInstall)];
    locations.extend(
        ["/usr/local/bin", "/usr/bin", "/bin"]
            .into_iter()
            .map(|p| (PathBuf::from(p), BinarySource::SystemPath)),
    );
    if let Some(path) = env::var_os("PATH") {
        locations.extend(
            env::split_paths(&path)
                .filter(|p| p.is_absolute())
                .take(128)
                .map(|p| (p, BinarySource::SearchPath)),
        );
    }
    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let current = env::current_exe().ok().and_then(|p| p.canonicalize().ok());
    for (dir, source) in locations {
        let path = dir.join(name);
        let Ok(resolved_path) = path.canonicalize() else {
            continue;
        };
        let Ok(meta) = fs::metadata(&resolved_path) else {
            continue;
        };
        if !meta.is_file()
            || meta.permissions().mode() & 0o111 == 0
            || !seen.insert(resolved_path.clone())
        {
            continue;
        }
        let identity_verified = name == "roxiproxy" && current.as_ref() == Some(&resolved_path);
        results.push(BinaryCandidate {
            path,
            resolved_path,
            source,
            package: None,
            package_version: None,
            identity_verified,
        });
    }
    // Query only system candidates, and bound total package lookups. A user symlink to a
    // package-owned binary also qualifies through its resolved path.
    for candidate in results
        .iter_mut()
        .filter(|c| c.resolved_path.starts_with("/usr/bin"))
        .take(4)
    {
        if let Some((package, version)) = package_owner(&candidate.resolved_path).await {
            candidate.package = Some(package);
            candidate.package_version = Some(version);
        }
    }
    results
}

async fn package_owner(path: &Path) -> Option<(String, String)> {
    // Arch/Omarchy package database query, not installation. No shell, no candidate execution.
    let package = pacman(&["-Qoq", "--"], path.as_os_str()).await?;
    if package.is_empty()
        || package.len() > 200
        || !package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
    {
        return None;
    }
    let result = pacman(&["-Q", "--"], package.as_ref()).await?;
    let (name, version) = result.split_once(' ')?;
    if name != package
        || version.is_empty()
        || version.len() > 128
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+:-~".contains(&b))
    {
        return None;
    }
    Some((package, version.to_owned()))
}

async fn pacman(args: &[&str], value: &std::ffi::OsStr) -> Option<String> {
    if !Path::new("/usr/bin/pacman").is_file() {
        return None;
    }
    let output = timeout(
        Duration::from_millis(500),
        Command::new("/usr/bin/pacman")
            .args(args)
            .arg(value)
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() || output.stdout.len() > 4096 {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}
