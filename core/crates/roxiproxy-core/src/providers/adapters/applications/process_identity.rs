//! Observational process fence; not an authorization or containment primitive.
use std::{fs, os::unix::fs::MetadataExt, path::Path};

use super::process_start_time;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pid: u32,
    start_ticks: u64,
    uid: u32,
    cgroup: String,
    cgroup_device: u64,
    cgroup_inode: u64,
}

impl ProcessIdentity {
    pub fn observe(pid: u32) -> Option<Self> {
        let first = Self::read(pid)?;
        (Self::read(pid)? == first).then_some(first)
    }

    fn read(pid: u32) -> Option<Self> {
        if pid == 0 {
            return None;
        }
        let base = Path::new("/proc").join(pid.to_string());
        let start_ticks = process_start_time(pid)?;
        let uid = fs::metadata(&base).ok()?.uid();
        if uid != rustix::process::geteuid().as_raw() {
            return None;
        }
        let raw = fs::read_to_string(base.join("cgroup")).ok()?;
        let mut paths = raw.lines().filter_map(|line| line.strip_prefix("0::"));
        let cgroup = paths.next()?;
        if paths.next().is_some()
            || !cgroup.starts_with('/')
            || cgroup == "/"
            || cgroup
                .split('/')
                .skip(1)
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return None;
        }
        let root = Path::new("/sys/fs/cgroup");
        let directory = root.join(cgroup.strip_prefix('/')?);
        let metadata = fs::symlink_metadata(directory).ok()?;
        if !metadata.is_dir() || process_start_time(pid)? != start_ticks {
            return None;
        }
        Some(Self {
            pid,
            start_ticks,
            uid,
            cgroup: cgroup.into(),
            cgroup_device: metadata.dev(),
            cgroup_inode: metadata.ino(),
        })
    }

    pub fn still_matches(&self) -> bool {
        Self::observe(self.pid).as_ref() == Some(self)
    }

    /// Exact scope only. This does not establish ownership of that scope.
    pub fn same_scope(&self, other: &Self) -> bool {
        self.uid == other.uid
            && self.cgroup == other.cgroup
            && self.cgroup_device == other.cgroup_device
            && self.cgroup_inode == other.cgroup_inode
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn start_ticks(&self) -> u64 {
        self.start_ticks
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    pub fn cgroup(&self) -> &str {
        &self.cgroup
    }

    pub fn cgroup_device(&self) -> u64 {
        self.cgroup_device
    }

    pub fn cgroup_inode(&self) -> u64 {
        self.cgroup_inode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_pid() {
        assert!(ProcessIdentity::observe(0).is_none());
    }

    #[test]
    fn fences_changed_generation_and_scope() {
        let mut original = ProcessIdentity {
            pid: 123,
            start_ticks: 100,
            uid: 1000,
            cgroup: "/fixture/app".into(),
            cgroup_device: 1,
            cgroup_inode: 2,
        };
        let saved = original.clone();
        original.start_ticks += 1;
        assert_ne!(saved, original);
        assert!(saved.same_scope(&original));
        original.cgroup_inode += 1;
        assert!(!saved.same_scope(&original));
    }
}
