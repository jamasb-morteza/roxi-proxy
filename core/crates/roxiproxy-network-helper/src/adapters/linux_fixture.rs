//! Disposable namespace-only kernel adapter. No production entrypoint.
use crate::{
    contracts::{BackendError, RecoveryOutcome, RouteBackend},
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
    attestation: super::scope_attestation::ScopeAttestation,
    _lease: fs::File,
    owner: RouteOwner,
    namespace: (u64, u64),
    user_namespace: (u64, u64),
    owned: Option<RouteSpec>,
    recovery_owner: Option<RouteOwner>,
    installed: Vec<(Vec<String>, String)>,
    guard: bool,
    classifiers: bool,
    snapshots: std::collections::BTreeMap<String, String>,
    uncertain: bool,
}
fn current_boot_id() -> Result<[u8; 16], BackendError> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| BackendError)?;
    let compact = raw.trim().replace('-', "");
    if compact.len() != 32 {
        return Err(BackendError);
    }
    let mut value = [0u8; 16];
    hex::decode_to_slice(compact, &mut value).map_err(|_| BackendError)?;
    Ok(value)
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
            net_device: identity("/proc/self/ns/net")?.0,
            net_inode: identity("/proc/self/ns/net")?.1,
            user_device: identity("/proc/self/ns/user")?.0,
            user_inode: identity("/proc/self/ns/user")?.1,
            boot_id: current_boot_id()?,
        };
        let attestation = super::scope_attestation::ScopeAttestation::capture(&scope, owner)?;
        // Kernel flock on the pinned scope directory serializes cooperating
        // controllers. No lock file is created in cgroupfs.
        let lease = fs::File::open(&scope).map_err(|_| BackendError)?;
        rustix::fs::flock(&lease, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| BackendError)?;
        attestation.verify()?;
        Ok(Self {
            scope,
            attestation,
            _lease: lease,
            owner,
            namespace: identity("/proc/self/ns/net")?,
            user_namespace: identity("/proc/self/ns/user")?,
            owned: None,
            recovery_owner: None,
            installed: Vec::new(),
            guard: false,
            classifiers: false,
            snapshots: Default::default(),
            uncertain: false,
        })
    }
    pub fn owner(&self) -> RouteOwner {
        self.owner
    }
    fn check(&self, s: &RouteSpec) -> Result<(), BackendError> {
        self.attestation.verify()?;
        let lease = self._lease.metadata().map_err(|_| BackendError)?;
        if (lease.dev(), lease.ino()) != (self.owner.scope_device, self.owner.scope_inode) {
            return Err(BackendError);
        }
        let m = fs::symlink_metadata(&self.scope).map_err(|_| BackendError)?;
        if (s.owner != self.owner && self.recovery_owner != Some(s.owner))
            || s.owner.net_device != self.namespace.0
            || s.owner.net_inode != self.namespace.1
            || s.owner.user_device != self.user_namespace.0
            || s.owner.user_inode != self.user_namespace.1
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
    fn table_snapshot(family: &str) -> Result<Option<String>, BackendError> {
        let tables = nft(&["list", "tables"])?;
        if !tables
            .lines()
            .any(|l| l == format!("table {family} roxiqa_kernel"))
        {
            return Ok(None);
        }
        let output = nft(&["-a", "-s", "list", "table", family, "roxiqa_kernel"])?;
        Ok(Some(output))
    }
    fn verify_table(&self, family: &str) -> Result<bool, BackendError> {
        match (self.snapshots.get(family), Self::table_snapshot(family)?) {
            (_, None) => Ok(false),
            (Some(expected), Some(actual)) if *expected == actual => Ok(true),
            _ => Err(BackendError),
        }
    }
    fn delete_table_command(&self, family: &str) -> Result<String, BackendError> {
        let snapshot = self.snapshots.get(family).ok_or(BackendError)?;
        let handle = snapshot
            .lines()
            .next()
            .and_then(|line| line.rsplit_once("# handle "))
            .and_then(|(_, value)| value.trim().parse::<u64>().ok())
            .ok_or(BackendError)?;
        Ok(format!("delete table {family} handle {handle}"))
    }
    fn remember_table(&mut self, family: &str) -> Result<(), BackendError> {
        let snapshot = Self::table_snapshot(family)?.ok_or(BackendError)?;
        self.snapshots.insert(family.to_string(), snapshot);
        Ok(())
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
    fn validate_owned_table(
        family: &str,
        raw: &str,
        marker: &str,
        matcher: &str,
    ) -> Result<(), BackendError> {
        if !raw.contains(&format!("comment \"{marker}\"")) || raw.matches("comment ").count() != 1 {
            return Err(BackendError);
        }
        let counters = raw.matches("counter").count();
        let chains = raw.matches("chain ").count();
        let types = raw.matches("type ").count();
        let valid = match family {
            "inet" => {
                let blocked = raw.contains(matcher) && !raw.contains("meta mark !=");
                let active = raw.contains(matcher) && raw.contains("meta mark !=");
                counters == 2
                    && chains == 2
                    && types == 2
                    && (blocked || active)
                    && raw.contains("chain guard")
                    && raw.contains("chain egress")
                    && raw.contains("type filter hook output priority filter; policy accept;")
                    && raw.contains("type filter hook postrouting priority filter; policy accept;")
                    && raw.contains("meta mark 0x0000002a oifname != \"qa_selected\"")
                    && raw.contains("drop")
            }
            "ip" | "ip6" => {
                counters == 1
                    && chains == 1
                    && types == 1
                    && raw.contains("chain output")
                    && raw.contains("type route hook output priority mangle; policy accept;")
                    && raw.contains(matcher)
                    && (raw.contains("meta mark set 42")
                        || raw.contains("meta mark set 0x0000002a"))
            }
            _ => false,
        };
        if !valid {
            return Err(BackendError);
        }
        for line in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
            if !(line.starts_with("table ")
                || line.starts_with("comment ")
                || line.starts_with("chain ")
                || line.starts_with("type ")
                || line.starts_with("socket cgroupv2 ")
                || line.starts_with("meta mark ")
                || line == "}"
                || line.starts_with("counter "))
            {
                return Err(BackendError);
            }
        }
        Ok(())
    }

    fn ip_records(args: &[String]) -> Result<Vec<String>, BackendError> {
        let family = args[0].as_str();
        let result = if args[1] == "rule" {
            ip(&[family, "rule", "show"])?
        } else {
            ip(&[family, "route", "show", "table", "all"])?
        };
        Ok(result.lines().map(str::to_owned).collect())
    }
    fn add_ip(&mut self, args: &[&str]) -> Result<(), BackendError> {
        let mut undo: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        undo[2] = "del".into();
        let before = Self::ip_records(&undo)?;
        if args[1] == "rule" && before.iter().any(|line| line.starts_with("1042:")) {
            return Err(BackendError);
        }
        ip(args)?;
        let after = match Self::ip_records(&undo) {
            Ok(records) => records,
            Err(error) => {
                self.uncertain = true;
                return Err(error);
            }
        };
        let added: Vec<_> = after.iter().filter(|line| !before.contains(line)).collect();
        if added.len() != 1 {
            self.uncertain = true;
            return Err(BackendError);
        }
        self.installed.push((undo, added[0].clone()));
        Ok(())
    }
}
impl RouteBackend for LinuxFixtureBackend {
    fn block(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        let m = self.matcher()?;
        if self.owned.is_none() {
            self.no_collisions()?;
        }
        if self.owned.is_none() || !self.verify_table("inet")? {
            let marker = s.ownership_marker();
            batch(&format!("create table inet roxiqa_kernel {{ comment \"{marker}\"; }}
add chain inet roxiqa_kernel guard {{ type filter hook output priority filter; policy accept; }}
add chain inet roxiqa_kernel egress {{ type filter hook postrouting priority filter; policy accept; }}
add rule inet roxiqa_kernel guard {m} counter drop
add rule inet roxiqa_kernel egress meta mark 42 oifname != \"qa_selected\" counter drop
"))?;
            self.owned = Some(*s);
            self.remember_table("inet")?;
        } else {
            batch(&format!(
                "flush chain inet roxiqa_kernel guard
add rule inet roxiqa_kernel guard {m} counter drop
"
            ))?;
        }
        self.remember_table("inet")?;
        self.guard = true;
        Ok(())
    }
    fn install(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        if self.owned != Some(*s) || !self.guard || !self.installed.is_empty() {
            return Err(BackendError);
        }
        if !self.verify_table("inet")? {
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
                "proto",
                "99",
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
                "proto",
                "99",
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
        if !self.verify_table("inet")? {
            return Err(BackendError);
        }
        for (args, expected) in &self.installed {
            let records = Self::ip_records(args)?;
            if records.iter().filter(|line| *line == expected).count() != 1
                || (args[1] == "rule"
                    && records
                        .iter()
                        .any(|line| line.starts_with("1042:") && line != expected))
            {
                return Err(BackendError);
            }
        }
        let m = self.matcher()?;
        let marker = s.ownership_marker();
        batch(&format!(
            "create table ip roxiqa_kernel {{ comment \"{marker}\"; }}
add chain ip roxiqa_kernel output {{ type route hook output priority mangle; policy accept; }}
add rule ip roxiqa_kernel output {m} counter meta mark set 42
create table ip6 roxiqa_kernel {{ comment \"{marker}\"; }}
add chain ip6 roxiqa_kernel output {{ type route hook output priority mangle; policy accept; }}
add rule ip6 roxiqa_kernel output {m} counter meta mark set 42
flush chain inet roxiqa_kernel guard
add rule inet roxiqa_kernel guard {m} meta mark != 42 counter drop
"
        ))?;
        self.classifiers = true;
        for family in ["inet", "ip", "ip6"] {
            self.remember_table(family)?;
        }
        self.guard = false;
        Ok(())
    }
    fn remove_route(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        if self.owned != Some(*s) || !self.guard {
            return Err(BackendError);
        }
        if !self.verify_table("inet")? || self.uncertain {
            return Err(BackendError);
        }
        if self.classifiers {
            // Preflight every classifier before deleting either one.
            let mut script = String::new();
            for family in ["ip", "ip6"] {
                if self.verify_table(family)? {
                    script.push_str(&self.delete_table_command(family)?);
                    script.push('\n');
                }
            }
            if !script.is_empty() {
                batch(&script)?;
            }
            self.classifiers = false;
            self.snapshots.remove("ip");
            self.snapshots.remove("ip6");
        }
        while let Some((args, expected)) = self.installed.last() {
            let records = Self::ip_records(args)?;
            // A missing exact record is not permission to delete another.
            // If it exists multiple times, ownership is ambiguous.
            let count = records.iter().filter(|line| *line == expected).count();
            if args[1] == "rule"
                && records
                    .iter()
                    .any(|line| line.starts_with("1042:") && line != expected)
            {
                return Err(BackendError);
            }
            if count > 1 {
                return Err(BackendError);
            }
            if count == 1 {
                ip(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
            }
            self.installed.pop();
        }
        Ok(())
    }
    fn release_block_if_empty(&mut self, s: &RouteSpec) -> Result<(), BackendError> {
        self.check(s)?;
        let events =
            fs::read_to_string(self.scope.join("cgroup.events")).map_err(|_| BackendError)?;
        let empty = events.lines().any(|line| line == "populated 0");
        if self.owned != Some(*s)
            || !self.guard
            || !self.installed.is_empty()
            || self.classifiers
            || !empty
        {
            return Err(BackendError);
        }
        if !self.verify_table("inet")? {
            return Err(BackendError);
        }
        batch(&self.delete_table_command("inet")?)?;
        self.snapshots.clear();
        self.owned = None;
        self.recovery_owner = None;
        self.guard = false;
        Ok(())
    }

    fn reconcile_after_restart(&mut self, s: &RouteSpec) -> Result<RecoveryOutcome, BackendError> {
        if s.owner.boot_id != current_boot_id()? {
            return Ok(RecoveryOutcome::Released);
        }
        // The old controller must have exited. The new controller owns the
        // exclusive cgroup lease and independently attests the same scope and
        // namespace inodes; PID reuse is rejected by start-time comparison.
        let old_start = fs::read_to_string(format!("/proc/{}/stat", s.owner.peer.pid))
            .ok()
            .and_then(|raw| raw.rsplit_once(')').map(|(_, tail)| tail.to_owned()))
            .and_then(|tail| {
                tail.split_whitespace()
                    .nth(19)
                    .and_then(|v| v.parse::<u64>().ok())
            });
        if old_start == Some(s.owner.start_ticks)
            || s.owner.peer.uid != self.owner.peer.uid
            || (s.owner.scope_device, s.owner.scope_inode)
                != (self.owner.scope_device, self.owner.scope_inode)
            || (s.owner.net_device, s.owner.net_inode) != self.namespace
            || (s.owner.user_device, s.owner.user_inode) != self.user_namespace
            || s.key.slot == 0
            || s.key.generation == 0
        {
            return Err(BackendError);
        }
        self.attestation.verify()?;
        let matcher = self.matcher()?;
        let marker = s.ownership_marker();
        for line in nft(&["list", "tables"])?.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() == 3
                && fields[2].starts_with("roxiqa_kernel")
                && (fields[2] != "roxiqa_kernel" || !["inet", "ip", "ip6"].contains(&fields[1]))
            {
                return Err(BackendError);
            }
        }
        let mut snapshots = std::collections::BTreeMap::new();
        for family in ["inet", "ip", "ip6"] {
            if let Some(snapshot) = Self::table_snapshot(family)? {
                Self::validate_owned_table(family, &snapshot, &marker, &matcher)?;
                snapshots.insert(family.to_owned(), snapshot);
            }
        }

        let mut installed = Vec::new();
        for (family, target, source, gateway) in [
            ("-4", "198.18.100.2/32", "198.18.100.1", "198.18.11.2"),
            ("-6", "fd00:100::2/128", "fd00:100::1", "fd00:11::2"),
        ] {
            let routes = ip(&[family, "route", "show", "table", "142"])?;
            let mut default_tokens = vec![
                "unreachable",
                "default",
                "proto",
                "openr",
                "metric",
                "32767",
            ];
            let selected_target = target.trim_end_matches("/32").trim_end_matches("/128");
            let mut selected_tokens = vec![
                selected_target,
                "via",
                gateway,
                "dev",
                "qa_selected",
                "proto",
                "openr",
                "src",
                source,
            ];
            if family == "-6" {
                default_tokens.extend(["dev", "lo", "pref", "medium"]);
                selected_tokens.extend(["metric", "1024", "pref", "medium"]);
            }
            default_tokens.sort_unstable();
            selected_tokens.sort_unstable();
            let mut seen_default = false;
            let mut seen_selected = false;
            for raw_line in routes.lines().filter(|line| !line.trim().is_empty()) {
                let mut tokens: Vec<_> = raw_line.split_whitespace().collect();
                tokens.sort_unstable();
                if tokens == default_tokens && !seen_default {
                    seen_default = true;
                    let args = vec![
                        family.to_owned(),
                        "route".into(),
                        "del".into(),
                        "unreachable".into(),
                        "default".into(),
                        "table".into(),
                        "142".into(),
                        "metric".into(),
                        "32767".into(),
                        "proto".into(),
                        "99".into(),
                    ];
                    let mut all_tokens = default_tokens.clone();
                    all_tokens.extend(["table", "142"]);
                    all_tokens.sort_unstable();
                    let expected = Self::ip_records(&args)?
                        .into_iter()
                        .find(|record| {
                            let mut observed: Vec<_> = record.split_whitespace().collect();
                            observed.sort_unstable();
                            observed == all_tokens
                        })
                        .ok_or(BackendError)?;
                    installed.push((args, expected));
                } else if tokens == selected_tokens && !seen_selected {
                    seen_selected = true;
                    let args = vec![
                        family.to_owned(),
                        "route".into(),
                        "del".into(),
                        target.to_owned(),
                        "via".into(),
                        gateway.into(),
                        "dev".into(),
                        "qa_selected".into(),
                        "src".into(),
                        source.into(),
                        "table".into(),
                        "142".into(),
                        "proto".into(),
                        "99".into(),
                    ];
                    let mut all_tokens = selected_tokens.clone();
                    all_tokens.extend(["table", "142"]);
                    all_tokens.sort_unstable();
                    let expected = Self::ip_records(&args)?
                        .into_iter()
                        .find(|record| {
                            let mut observed: Vec<_> = record.split_whitespace().collect();
                            observed.sort_unstable();
                            observed == all_tokens
                        })
                        .ok_or(BackendError)?;
                    installed.push((args, expected));
                } else {
                    return Err(BackendError);
                }
            }
            let rules = ip(&[family, "rule", "show"])?;
            let expected_rule = "1042: from all fwmark 0x2a lookup 142";
            let matching: Vec<_> = rules
                .lines()
                .filter(|line| {
                    line.starts_with("1042:")
                        || line.contains("lookup 142")
                        || line.contains("fwmark 0x2a")
                })
                .collect();
            if matching.len() > 1
                || matching.iter().any(|line| {
                    line.split_whitespace().collect::<Vec<_>>().join(" ") != expected_rule
                })
            {
                return Err(BackendError);
            }
            if let Some(line) = matching.first() {
                installed.push((
                    vec![
                        family.to_owned(),
                        "rule".into(),
                        "del".into(),
                        "priority".into(),
                        "1042".into(),
                        "fwmark".into(),
                        "42".into(),
                        "lookup".into(),
                        "142".into(),
                    ],
                    (*line).to_owned(),
                ));
            }
        }

        let populated = fs::read_to_string(self.scope.join("cgroup.events"))
            .map_err(|_| BackendError)?
            .lines()
            .any(|line| line == "populated 1");
        let has_resources = !snapshots.is_empty() || !installed.is_empty();
        // Never infer ownership of routes/rules from numeric IDs alone. At
        // least one nft object must still carry this generation's marker.
        if snapshots.is_empty() && !installed.is_empty() {
            return Err(BackendError);
        }
        if !has_resources && !populated {
            return Ok(RecoveryOutcome::Released);
        }
        if !has_resources {
            // Empty resource tables with a live cgroup are not a reason to
            // trust old routing state; reserve the namespace and install a
            // fresh deny guard before allowing the controller to continue.
            self.no_collisions()?;
        }

        self.recovery_owner = Some(s.owner);
        self.owned = Some(*s);
        self.snapshots = snapshots;
        self.installed = installed;
        self.guard = false;
        self.classifiers = self.snapshots.contains_key("ip") || self.snapshots.contains_key("ip6");
        self.uncertain = false;

        // Re-establish containment first, then remove only the exact resources
        // carrying this generation's nft marker / dedicated route protocol.
        self.block(s)?;
        self.remove_route(s)?;
        Ok(RecoveryOutcome::Blocked)
    }
}
