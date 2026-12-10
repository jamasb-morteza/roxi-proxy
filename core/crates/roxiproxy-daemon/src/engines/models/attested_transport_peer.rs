//! Independent process observation for a fixed, isolated transport peer.
//! Not a general application authorization or a proof against host root.
use crate::engines::errors::SupervisorError;
use std::{
    fs::{self, File},
    os::unix::fs::MetadataExt,
};

pub struct AttestedTransportPeer {
    pid: u32,
    uid: u32,
    start: u64,
    supervisor: u32,
    supervisor_start: u64,
    wrapper: u32,
    wrapper_start: u64,
    net: File,
    pid_namespace: File,
    user: File,
    executable: File,
    provisioned_scope: Option<(std::path::PathBuf, File)>,
}
fn invalid() -> SupervisorError {
    SupervisorError::IdentityMismatch
}
fn identity(file: &File) -> Result<(u64, u64), SupervisorError> {
    let m = file.metadata().map_err(|_| invalid())?;
    Ok((m.dev(), m.ino()))
}
fn ns(pid: u32, kind: &str) -> Result<File, SupervisorError> {
    File::open(format!("/proc/{pid}/ns/{kind}")).map_err(|_| invalid())
}
fn start(pid: u32) -> Result<u64, SupervisorError> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| invalid())?;
    let mut fields = raw
        .rsplit_once(')')
        .ok_or_else(invalid)?
        .1
        .split_whitespace();
    if matches!(fields.next(), None | Some("Z" | "X")) {
        return Err(invalid());
    }
    fields
        .nth(18)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())
}
fn parent(pid: u32) -> Result<u32, SupervisorError> {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|_| invalid())?
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))
        .ok_or_else(invalid)?
        .trim()
        .parse()
        .map_err(|_| invalid())
}
impl AttestedTransportPeer {
    /// The expected PID must come from a trusted launch owner, never from IPC.
    pub fn capture(pid: u32, uid: u32, supervisor: u32) -> Result<Self, SupervisorError> {
        let this = std::process::id();
        let first = start(pid)?;
        let net = ns(pid, "net")?;
        let pid_namespace = ns(pid, "pid")?;
        let user = ns(pid, "user")?;
        if identity(&net)? == identity(&ns(this, "net")?)?
            || identity(&pid_namespace)? == identity(&ns(this, "pid")?)?
            || uid != rustix::process::geteuid().as_raw()
        {
            return Err(invalid());
        }
        // A distinct user namespace is accepted only for the exact
        // single-ID mapping of the trusted unprivileged launch owner.
        if identity(&user)? != identity(&ns(this, "user")?)? {
            let map = fs::read_to_string(format!("/proc/{pid}/uid_map")).map_err(|_| invalid())?;
            let expected = uid.to_string();
            if map.split_whitespace().collect::<Vec<_>>() != ["0", expected.as_str(), "1"] {
                return Err(invalid());
            }
        }
        let wrapper = parent(pid)?;
        let supervisor_start = start(supervisor)?;
        let wrapper_start = start(wrapper)?;
        if parent(wrapper)? != supervisor
            || parent(supervisor)? != this
            || identity(&ns(wrapper, "net")?)? != identity(&net)?
            || identity(&ns(supervisor, "user")?)? != identity(&user)?
        {
            return Err(invalid());
        }
        let executable = File::open(format!("/proc/{pid}/exe")).map_err(|_| invalid())?;
        let supervisor_exe =
            File::open(format!("/proc/{supervisor}/exe")).map_err(|_| invalid())?;
        if identity(&executable)? != identity(&supervisor_exe)? {
            return Err(invalid());
        }
        let peer = Self {
            pid,
            uid,
            start: first,
            supervisor,
            supervisor_start,
            wrapper,
            wrapper_start,
            net,
            pid_namespace,
            user,
            executable,
            provisioned_scope: None,
        };
        peer.verify()?;
        Ok(peer)
    }
    /// QA-only independent cgroup attestation for the provisioned bridge.
    /// The scope is derived from the observed supervisor, not IPC input.
    pub(crate) fn capture_provisioned(
        pid: u32,
        uid: u32,
        supervisor: u32,
    ) -> Result<Self, SupervisorError> {
        let mut peer = Self::capture(pid, uid, supervisor)?;
        let membership =
            fs::read_to_string(format!("/proc/{supervisor}/cgroup")).map_err(|_| invalid())?;
        let relative = membership.trim().strip_prefix("0::/").ok_or_else(invalid)?;
        let parent = std::path::Path::new("/sys/fs/cgroup").join(relative);
        let name = parent
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(invalid)?;
        if !name.starts_with("run-") || !name.ends_with(".scope") {
            return Err(invalid());
        }
        let path = parent.join(format!("roxiproxy-{supervisor}-1.scope"));
        let file = File::open(&path).map_err(|_| invalid())?;
        let meta = file.metadata().map_err(|_| invalid())?;
        if !meta.is_dir()
            || meta.uid() != uid
            || meta.mode() & 0o022 != 0
            || rustix::fs::fstatfs(&file).map_err(|_| invalid())?.f_type as u64 != 0x63677270
            || fs::canonicalize(&path).map_err(|_| invalid())? != path
        {
            return Err(invalid());
        }
        peer.provisioned_scope = Some((path, file));
        peer.verify()?;
        Ok(peer)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn uid(&self) -> u32 {
        self.uid
    }
    pub(crate) fn verify(&self) -> Result<(), SupervisorError> {
        if start(self.pid)? != self.start
            || start(self.supervisor)? != self.supervisor_start
            || start(self.wrapper)? != self.wrapper_start
            || parent(self.pid)? != self.wrapper
            || parent(self.wrapper)? != self.supervisor
            || parent(self.supervisor)? != std::process::id()
        {
            return Err(invalid());
        }
        for (kind, pinned) in [
            ("net", &self.net),
            ("pid", &self.pid_namespace),
            ("user", &self.user),
        ] {
            if identity(pinned)? != identity(&ns(self.pid, kind)?)? {
                return Err(invalid());
            }
        }
        for pid in [self.pid, self.supervisor] {
            if identity(&self.executable)?
                != identity(&File::open(format!("/proc/{pid}/exe")).map_err(|_| invalid())?)?
            {
                return Err(invalid());
            }
        }
        if identity(&ns(self.wrapper, "net")?)? != identity(&self.net)?
            || identity(&ns(self.supervisor, "user")?)? != identity(&self.user)?
        {
            return Err(invalid());
        }
        if let Some((path, file)) = &self.provisioned_scope {
            let expected = path.strip_prefix("/sys/fs/cgroup").map_err(|_| invalid())?;
            if fs::canonicalize(path).map_err(|_| invalid())? != *path
                || identity(file)? != identity(&File::open(path).map_err(|_| invalid())?)?
            {
                return Err(invalid());
            }
            for pid in [self.pid, self.wrapper] {
                if fs::read_to_string(format!("/proc/{pid}/cgroup"))
                    .map_err(|_| invalid())?
                    .trim()
                    != format!("0::/{}", expected.display())
                {
                    return Err(invalid());
                }
            }
        }
        let status =
            fs::read_to_string(format!("/proc/{}/status", self.pid)).map_err(|_| invalid())?;
        let field = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
                .ok_or_else(invalid)
        };
        let uid = self.uid.to_string();
        let observed = field("Uid:")?.split_whitespace().collect::<Vec<_>>();
        if observed.len() != 4
            || observed.iter().any(|v| *v != uid)
            || field("NoNewPrivs:")? != "1"
            || field("Seccomp:")? != "2"
            || field("NSpid:")?.split_whitespace().last() != Some("1")
        {
            return Err(invalid());
        }
        for key in ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:", "CapAmb:"] {
            if u64::from_str_radix(field(key)?, 16).map_err(|_| invalid())? != 0 {
                return Err(invalid());
            }
        }
        let devices =
            fs::read_to_string(format!("/proc/{}/net/dev", self.pid)).map_err(|_| invalid())?;
        let names = devices
            .lines()
            .skip(2)
            .map(|line| line.split_once(':').map(|(n, _)| n.trim()))
            .collect::<Vec<_>>();
        if names != [Some("lo")] || start(self.pid)? != self.start {
            return Err(invalid());
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_namespace_and_missing_process_are_refused() {
        assert!(
            AttestedTransportPeer::capture(
                std::process::id(),
                rustix::process::geteuid().as_raw(),
                std::process::id()
            )
            .is_err()
        );
        assert!(AttestedTransportPeer::capture(u32::MAX, 0, std::process::id()).is_err());
    }
}
