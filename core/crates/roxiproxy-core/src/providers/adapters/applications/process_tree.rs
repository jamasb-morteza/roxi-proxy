use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProcessKey {
    pid: u32,
    start: u64,
}
#[derive(Debug, Clone)]
struct ProcessInfo {
    key: ProcessKey,
    executable: Option<PathBuf>,
}
fn stat(path: &Path) -> Option<(u32, u64)> {
    let raw = fs::read_to_string(path.join("stat")).ok()?;
    let close = raw.rfind(')')?;
    let fields = raw.get(close + 1..)?.split_whitespace().collect::<Vec<_>>();
    if fields.len() < 20 {
        return None;
    }
    Some((fields[1].parse().ok()?, fields[19].parse().ok()?))
}
fn snapshot() -> Vec<ProcessInfo> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            if entry.metadata().ok()?.uid() != rustix::process::geteuid().as_raw() {
                return None;
            }
            let pid = entry.file_name().to_string_lossy().parse::<u32>().ok()?;
            let (_, start) = stat(&entry.path())?;
            let executable = fs::read_link(entry.path().join("exe"))
                .ok()
                .map(|p| PathBuf::from(p.to_string_lossy().trim_end_matches(" (deleted)")));
            Some(ProcessInfo {
                key: ProcessKey { pid, start },
                executable,
            })
        })
        .collect()
}
fn canonical(path: &Path) -> Option<PathBuf> {
    fs::canonicalize(path).ok()
}
pub fn application_processes(executable: &str) -> Vec<u32> {
    let Some(target) = canonical(Path::new(executable)) else {
        return Vec::new();
    };
    let mut ids = snapshot()
        .into_iter()
        .filter(|p| p.executable.as_ref().is_some_and(|e| e == &target))
        .map(|p| p.key.pid)
        .collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    ids
}
pub fn process_start_time(pid: u32) -> Option<u64> {
    stat(&Path::new("/proc").join(pid.to_string())).map(|(_, start)| start)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_start_time_is_pid_reuse_fence() {
        let pid = std::process::id();
        assert!(process_start_time(pid).is_some());
        assert!(application_processes("/definitely/not/an/executable").is_empty());
    }
}
