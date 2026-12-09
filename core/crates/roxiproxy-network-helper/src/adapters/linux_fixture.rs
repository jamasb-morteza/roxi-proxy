//! Disposable namespace-only kernel adapter. No production entrypoint.
use crate::{
    contracts::{BackendError, RouteBackend},
    models::{RouteOwner, RouteSpec},
};
use std::{
    fs,
    io::Write,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::{Command, Stdio},
};

pub struct LinuxFixtureBackend {
    scope: PathBuf,
    owner: RouteOwner,
    namespace: (u64, u64),
    user_namespace: (u64, u64),
    owned: Option<RouteSpec>,
    installed: Vec<Vec<String>>,
    guard: bool,
    classifiers: bool,
}
fn identity(path: &str) -> Result<(u64, u64), BackendError> {
    let m = fs::metadata(path).map_err(|_| BackendError)?;
    Ok((m.dev(), m.ino()))
}
fn command(program: &str, args: &[&str]) -> Result<String, BackendError> {
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin")
        .output()
        .map_err(|_| BackendError)?;
    if !out.status.success() {
        return Err(BackendError);
    }
    String::from_utf8(out.stdout).map_err(|_| BackendError)
}
fn ip(args: &[&str]) -> Result<String, BackendError> {
    command("/usr/bin/ip", args)
}
fn nft(args: &[&str]) -> Result<String, BackendError> {
    command("/usr/bin/nft", args)
}
fn batch(script: &str) -> Result<(), BackendError> {
    let mut child = Command::new("/usr/bin/nft")
        .args(["-f", "-"])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|_| BackendError)?;
    child
        .stdin
        .take()
        .ok_or(BackendError)?
        .write_all(script.as_bytes())
        .map_err(|_| BackendError)?;
    if child.wait().map_err(|_| BackendError)?.success() {
        Ok(())
    } else {
        Err(BackendError)
    }
}
impl LinuxFixtureBackend {
    /// Require a mapped non-root user namespace and explicit parent namespace
    /// evidence. Only fixed synthetic interfaces, destinations and resource IDs.
    pub fn new() -> Result<Self, BackendError> {
        let map = fs::read_to_string("/proc/self/uid_map").map_err(|_| BackendError)?;
        let fields: Vec<_> = map.split_whitespace().collect();
        if fields.len() != 3
            || fields[0] != "0"
            || fields[1] == "0"
            || fields[2] != "1"
            || rustix::process::geteuid().as_raw() != 0
        {
            return Err(BackendError);
        }
        for kind in ["net", "user"] {
            let current =
                fs::read_link(format!("/proc/self/ns/{kind}")).map_err(|_| BackendError)?;
            let parent = std::env::var(format!("ROXI_QA_PARENT_{}", kind.to_uppercase()))
                .map_err(|_| BackendError)?;
            if current.to_string_lossy() == parent {
                return Err(BackendError);
            }
        }
        let links = ip(&["-o", "link", "show"])?;
        let names: Vec<_> = links
            .lines()
            .filter_map(|line| line.split(": ").nth(1))
            .map(|s| s.split('@').next().unwrap_or(s))
            .collect();
        if names.len() != 3
            || !["lo", "qa_selected", "qa_direct"]
                .iter()
                .all(|n| names.contains(n))
        {
            return Err(BackendError);
        }
        let raw = fs::read_to_string("/proc/self/cgroup").map_err(|_| BackendError)?;
        let path = raw.trim().strip_prefix("0::").ok_or(BackendError)?;
        if !path.starts_with('/')
            || !path
                .split('/')
                .next_back()
                .is_some_and(|s| s.starts_with("run-") && s.ends_with(".scope"))
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-@.".contains(&b))
            || path.split('/').any(|s| s == ".." || s == ".")
        {
            return Err(BackendError);
        }
        let scope = PathBuf::from("/sys/fs/cgroup")
            .join(path.trim_start_matches('/'))
            .join("roxiproxy-policy-qa");
        let m = fs::symlink_metadata(&scope).map_err(|_| BackendError)?;
        if !m.is_dir() || fs::canonicalize(&scope).map_err(|_| BackendError)? != scope {
            return Err(BackendError);
        }
        let parent_uid = fields[1].parse().map_err(|_| BackendError)?;
        let pid = std::process::id();
        let stat = fs::read_to_string("/proc/self/stat").map_err(|_| BackendError)?;
        let start_ticks = stat
            .rsplit_once(')')
            .ok_or(BackendError)?
            .1
            .split_whitespace()
            .nth(19)
            .ok_or(BackendError)?
            .parse()
            .map_err(|_| BackendError)?;
        let owner = RouteOwner {
            peer: crate::models::Owner {
                uid: parent_uid,
                pid,
            },
            start_ticks,
            scope_device: m.dev(),
            scope_inode: m.ino(),
        };
        Ok(Self {
            scope,
            owner,
            namespace: identity("/proc/self/ns/net")?,
            user_namespace: identity("/proc/self/ns/user")?,
            owned: None,
            installed: Vec::new(),
            guard: false,
            classifiers: false,
        })
    }
    pub fn owner(&self) -> RouteOwner {
        self.owner
    }
    fn check(&self, s: &RouteSpec) -> Result<(), BackendError> {
        let m = fs::symlink_metadata(&self.scope).map_err(|_| BackendError)?;
        if s.owner != self.owner
            || !m.is_dir()
            || (m.dev(), m.ino()) != (self.owner.scope_device, self.owner.scope_inode)
            || identity("/proc/self/ns/net")? != self.namespace
            || identity("/proc/self/ns/user")? != self.user_namespace
            || self.owned.is_some_and(|x| x != *s)
        {
            return Err(BackendError);
        }
        Ok(())
    }
    fn matcher(&self) -> Result<String, BackendError> {
        let path = self
            .scope
            .strip_prefix("/sys/fs/cgroup")
            .map_err(|_| BackendError)?
            .to_str()
            .ok_or(BackendError)?;
        Ok(format!(
            "socket cgroupv2 level {} \"{}\"",
            path.split('/').count(),
            path
        ))
    }
    fn no_collisions(&self) -> Result<(), BackendError> {
        if nft(&["list", "tables"])?.lines().any(|l| {
            l.split_whitespace()
                .last()
                .is_some_and(|s| s.starts_with("roxiqa_kernel"))
        }) {
            return Err(BackendError);
        }
        for f in ["-4", "-6"] {
            if !ip(&[f, "route", "show", "table", "all"])?.lines().all(|l| {
                !l.split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|w| w == ["table", "142"])
            }) {
                return Err(BackendError);
            }
            if ip(&[f, "rule", "show"])?.lines().any(|l| {
                l.starts_with("1042:") || l.contains("lookup 142") || l.contains("fwmark 0x2a")
            }) {
                return Err(BackendError);
            }
        }
        Ok(())
    }
    fn add_ip(&mut self, args: &[&str]) -> Result<(), BackendError> {
        ip(args)?;
        let mut undo: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        undo[2] = "del".into();
        self.installed.push(undo);
        Ok(())
    }
}
impl RouteBackend for LinuxFixtureBackend {
    fn block(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        let m = self.matcher()?;
        if self.owned.is_none() {
            self.no_collisions()?;
            batch(&format!("create table inet roxiqa_kernel
add chain inet roxiqa_kernel guard {{ type filter hook output priority filter; policy accept; }}
add chain inet roxiqa_kernel egress {{ type filter hook postrouting priority filter; policy accept; }}
add rule inet roxiqa_kernel guard {m} counter drop
add rule inet roxiqa_kernel egress meta mark 42 oifname != \"qa_selected\" counter drop
"))?;
            self.owned = Some(*s);
        } else {
            batch(&format!(
                "flush chain inet roxiqa_kernel guard
add rule inet roxiqa_kernel guard {m} counter drop
"
            ))?;
        }
        self.guard = true;
        Ok(())
    }
    fn install(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        if self.owned != Some(*s) || !self.guard || !self.installed.is_empty() {
            return Err(BackendError);
        }
        for (f, target, source, gateway) in [
            ("-4", "198.18.100.2/32", "198.18.100.1", "198.18.11.2"),
            ("-6", "fd00:100::2/128", "fd00:100::1", "fd00:11::2"),
        ] {
            self.add_ip(&[
                f,
                "route",
                "add",
                "unreachable",
                "default",
                "table",
                "142",
                "metric",
                "32767",
            ])?;
            self.add_ip(&[
                f,
                "route",
                "add",
                target,
                "via",
                gateway,
                "dev",
                "qa_selected",
                "src",
                source,
                "table",
                "142",
            ])?;
            self.add_ip(&[
                f, "rule", "add", "priority", "1042", "fwmark", "42", "lookup", "142",
            ])?;
        }
        Ok(())
    }
    fn activate(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        if self.owned != Some(*s) || !self.guard || self.installed.len() != 6 {
            return Err(BackendError);
        }
        let m = self.matcher()?;
        batch(&format!(
            "create table ip roxiqa_kernel
add chain ip roxiqa_kernel output {{ type route hook output priority mangle; policy accept; }}
add rule ip roxiqa_kernel output {m} counter meta mark set 42
create table ip6 roxiqa_kernel
add chain ip6 roxiqa_kernel output {{ type route hook output priority mangle; policy accept; }}
add rule ip6 roxiqa_kernel output {m} counter meta mark set 42
flush chain inet roxiqa_kernel guard
add rule inet roxiqa_kernel guard {m} meta mark != 42 counter drop
"
        ))?;
        self.classifiers = true;
        self.guard = false;
        Ok(())
    }
    fn remove_route(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        if self.owned != Some(*s) || !self.guard {
            return Err(BackendError);
        }
        if self.classifiers {
            batch("delete table ip roxiqa_kernel\ndelete table ip6 roxiqa_kernel\n")?;
            self.classifiers = false;
        }
        while let Some(args) = self.installed.last() {
            ip(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
            self.installed.pop();
        }
        Ok(())
    }
    fn release_block_if_empty(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        if self.owned != Some(*s)
            || !self.guard
            || !self.installed.is_empty()
            || self.classifiers
            || !fs::read_to_string(self.scope.join("cgroup.events"))
                .map_err(|_| BackendError)?
                .lines()
                .any(|l| l == "populated 0")
        {
            return Err(BackendError);
        }
        nft(&["delete", "table", "inet", "roxiqa_kernel"])?;
        self.owned = None;
        self.guard = false;
        Ok(())
    }
}
