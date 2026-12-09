//! Fixed disposable topology: a private app namespace and a private relay
//! namespace joined only by a veth. Never admitted through production IPC.
use crate::contracts::BackendError;
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
    process::Command,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Link {
    index: u32,
    peer_index: u32,
    up: bool,
}

fn output(program: &str, args: &[&str]) -> Result<String, BackendError> {
    let out = Command::new(program)
        .args(args)
        .env_clear()
        .output()
        .map_err(|_| BackendError)?;
    if !out.status.success() {
        return Err(BackendError);
    }
    String::from_utf8(out.stdout).map_err(|_| BackendError)
}
fn ip(args: &[&str]) -> Result<String, BackendError> {
    output("/usr/bin/ip", args)
}
fn peer_ip(pid: u32, args: &[&str]) -> Result<String, BackendError> {
    let pid = pid.to_string();
    let mut full = vec!["-t", &pid, "-n", "/usr/bin/ip"];
    full.extend_from_slice(args);
    output("/usr/bin/nsenter", &full)
}
fn link_snapshot(raw: &str, expected: &str) -> Result<Link, BackendError> {
    let mut result = None;
    let mut loopback = false;
    for line in raw.lines() {
        let (index, rest) = line.split_once(": ").ok_or(BackendError)?;
        let (name, flags) = rest.split_once(": ").ok_or(BackendError)?;
        if name == "lo" && !loopback {
            loopback = true;
            continue;
        }
        let (name, peer) = name.split_once("@if").ok_or(BackendError)?;
        if name != expected || result.is_some() {
            return Err(BackendError);
        }
        let flags = flags
            .split_once('<')
            .and_then(|(_, s)| s.split_once('>'))
            .ok_or(BackendError)?
            .0;
        result = Some(Link {
            index: index.parse().map_err(|_| BackendError)?,
            peer_index: peer.parse().map_err(|_| BackendError)?,
            up: flags.split(',').any(|flag| flag == "UP"),
        });
    }
    if !loopback {
        return Err(BackendError);
    }
    result.ok_or(BackendError)
}
fn identity(file: &File) -> Result<(u64, u64), BackendError> {
    let m = file.metadata().map_err(|_| BackendError)?;
    Ok((m.dev(), m.ino()))
}
fn open_ns(pid: u32, name: &str) -> Result<File, BackendError> {
    File::open(format!("/proc/{pid}/ns/{name}")).map_err(|_| BackendError)
}
fn start_ticks(pid: u32) -> Result<u64, BackendError> {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|_| BackendError)?
        .rsplit_once(')')
        .ok_or(BackendError)?
        .1
        .split_whitespace()
        .nth(19)
        .ok_or(BackendError)?
        .parse()
        .map_err(|_| BackendError)
}

/// Ownership evidence is local and non-serializable. This is a fixture
/// boundary, not a claim that an arbitrary host root cannot mutate a netns.
pub struct IsolatedBoundary {
    app: File,
    relay: File,
    user: File,
    relay_pid: u32,
    relay_start: u64,
    app_link: Link,
    relay_link: Link,
    revoked: bool,
}
impl IsolatedBoundary {
    pub fn capture(relay_pid: u32) -> Result<Self, BackendError> {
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
        let pid = std::process::id();
        let app = open_ns(pid, "net")?;
        let relay = open_ns(relay_pid, "net")?;
        let user = open_ns(pid, "user")?;
        let parent = std::env::var("ROXI_QA_PARENT_NET").map_err(|_| BackendError)?;
        let parent_user = std::env::var("ROXI_QA_PARENT_USER").map_err(|_| BackendError)?;
        if fs::read_link("/proc/self/ns/net")
            .map_err(|_| BackendError)?
            .to_string_lossy()
            == parent
            || fs::read_link("/proc/self/ns/user")
                .map_err(|_| BackendError)?
                .to_string_lossy()
                == parent_user
            || identity(&app)? == identity(&relay)?
            || identity(&user)? != identity(&open_ns(relay_pid, "user")?)?
        {
            return Err(BackendError);
        }
        let relay_start = start_ticks(relay_pid)?;
        let app_link = link_snapshot(&ip(&["-o", "link", "show"])?, "qa_selected")?;
        let relay_link = link_snapshot(&peer_ip(relay_pid, &["-o", "link", "show"])?, "qa_relay")?;
        if app_link.index != relay_link.peer_index
            || app_link.peer_index != relay_link.index
            || !app_link.up
            || !relay_link.up
        {
            return Err(BackendError);
        }
        let boundary = Self {
            app,
            relay,
            user,
            relay_pid,
            relay_start,
            app_link,
            relay_link,
            revoked: false,
        };
        boundary.verify()?;
        Ok(boundary)
    }
    pub fn verify(&self) -> Result<(), BackendError> {
        let pid = std::process::id();
        if identity(&self.app)? != identity(&open_ns(pid, "net")?)?
            || identity(&self.relay)? != identity(&open_ns(self.relay_pid, "net")?)?
            || identity(&self.user)? != identity(&open_ns(pid, "user")?)?
            || identity(&self.user)? != identity(&open_ns(self.relay_pid, "user")?)?
            || start_ticks(self.relay_pid)? != self.relay_start
        {
            return Err(BackendError);
        }
        let app = link_snapshot(&ip(&["-o", "link", "show"])?, "qa_selected")?;
        let relay = link_snapshot(
            &peer_ip(self.relay_pid, &["-o", "link", "show"])?,
            "qa_relay",
        )?;
        if (app.index, app.peer_index) != (self.app_link.index, self.app_link.peer_index)
            || (relay.index, relay.peer_index)
                != (self.relay_link.index, self.relay_link.peer_index)
            || app.up == self.revoked
        {
            return Err(BackendError);
        }
        for details in [
            ip(&["-d", "-o", "link", "show", "dev", "qa_selected"])?,
            peer_ip(
                self.relay_pid,
                &["-d", "-o", "link", "show", "dev", "qa_relay"],
            )?,
        ] {
            if !details.split_whitespace().any(|token| token == "veth") {
                return Err(BackendError);
            }
        }
        for family in ["-4", "-6"] {
            // Reject a default or alternate interface in either namespace.
            for routes in [
                ip(&[family, "route", "show", "table", "all"])?,
                peer_ip(self.relay_pid, &[family, "route", "show", "table", "all"])?,
            ] {
                if routes
                    .lines()
                    .any(|line| line.split_whitespace().any(|token| token == "default"))
                {
                    return Err(BackendError);
                }
            }
        }
        if start_ticks(self.relay_pid)? != self.relay_start {
            return Err(BackendError);
        }
        Ok(())
    }
    /// Emergency local disconnect does not rely on a responsive relay.
    /// Refuse to touch a replacement link or namespace.
    pub(crate) fn disconnect_local(&mut self) -> Result<(), BackendError> {
        if identity(&self.app)? != identity(&open_ns(std::process::id(), "net")?)?
            || identity(&self.user)? != identity(&open_ns(std::process::id(), "user")?)?
        {
            return Err(BackendError);
        }
        let raw = ip(&["-o", "link", "show"])?;
        // A destroyed veth with only loopback left is already disconnected.
        if raw.lines().count() == 1 && raw.lines().next().is_some_and(|l| l.contains(": lo:")) {
            self.revoked = true;
            return Ok(());
        }
        let link = link_snapshot(&raw, "qa_selected")?;
        if (link.index, link.peer_index) != (self.app_link.index, self.app_link.peer_index) {
            return Err(BackendError);
        }
        if link.up {
            ip(&["link", "set", "dev", "qa_selected", "down"])?;
        }
        let observed = link_snapshot(&ip(&["-o", "link", "show"])?, "qa_selected")?;
        if observed.up || (observed.index, observed.peer_index) != (link.index, link.peer_index) {
            return Err(BackendError);
        }
        self.revoked = true;
        Ok(())
    }
    /// Physical disconnection is independent of nftables guard state.
    /// On failure never advertise a successful revoke.
    pub fn revoke(&mut self) -> Result<(), BackendError> {
        self.verify()?;
        if !self.revoked {
            ip(&["link", "set", "dev", "qa_selected", "down"])?;
            self.revoked = true;
        }
        self.verify()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_shared_host_and_extra_links() {
        assert!(
            link_snapshot(
                "1: lo: <UP>
2: qa_selected@if3: <UP>
4: eth0: <UP>",
                "qa_selected"
            )
            .is_err()
        );
        assert!(
            link_snapshot(
                "1: lo: <UP>
2: qa_selected@if3: <UP>",
                "qa_selected"
            )
            .unwrap()
            .up
        );
        assert!(
            !link_snapshot(
                "1: lo: <UP>
2: qa_selected@if3: <LOWER_UP>",
                "qa_selected"
            )
            .unwrap()
            .up
        );
        assert!(link_snapshot("1: lo: <UP>", "qa_selected").is_err());
    }
}
