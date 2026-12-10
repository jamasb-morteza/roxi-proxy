//! Disposable supervisor-owned PID/network namespace. No arbitrary launch API.
use crate::contracts::BackendError;
use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    os::unix::fs::MetadataExt,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// The unshare wrapper owns a PID-namespace init. Linux kills every process
/// in that PID namespace when its init dies (including setsid descendants).
pub struct OwnedNamespace {
    wrapper: Child,
    init_pid: u32,
    init_start: u64,
    _net: File,
    _pid: File,
    _lease: File,
    control: Option<std::process::ChildStdin>,
}

fn identity(path: &str) -> Result<(u64, u64), BackendError> {
    let m = fs::metadata(path).map_err(|_| BackendError)?;
    Ok((m.dev(), m.ino()))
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
fn terminated(pid: u32, expected: u64) -> Result<bool, BackendError> {
    let raw = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(_) => return Err(BackendError),
    };
    let mut fields = raw
        .rsplit_once(')')
        .ok_or(BackendError)?
        .1
        .split_whitespace();
    let state = fields.next().ok_or(BackendError)?;
    let start: u64 = fields
        .nth(18)
        .ok_or(BackendError)?
        .parse()
        .map_err(|_| BackendError)?;
    Ok(start != expected || state == "Z" || state == "X")
}

impl OwnedNamespace {
    pub fn launch() -> Result<Self, BackendError> {
        Self::launch_inner("idle", false, None)
    }
    pub(crate) fn launch_relay() -> Result<Self, BackendError> {
        Self::launch_inner("relay", false, None)
    }
    /// Fixed example-only native trampoline. No arbitrary app or argv grant.
    pub fn launch_native_fixture() -> Result<Self, BackendError> {
        Self::launch_inner("idle", true, None)
    }
    /// Fixed fixture which connects from inside the owned namespace over
    /// one filesystem Unix socket. No general application launch.
    pub fn launch_bridge_fixture() -> Result<Self, BackendError> {
        Self::launch_inner("bridge", true, None)
    }
    /// Fixed QA payload only; uses the already quarantined provisioned netns
    /// and places the wrapper in its cgroup before allowing it to fork.
    pub fn launch_provisioned_bridge_fixture(
        provision: &mut crate::adapters::ProvisionedNamespace,
    ) -> Result<Self, BackendError> {
        provision.begin_fixture_bridge()?;
        let owned = Self::launch_inner("bridge", true, Some(provision))?;
        provision.mark_fixture_bridge_ready()?;
        Ok(owned)
    }

    fn launch_inner(
        mode: &'static str,
        native: bool,
        provision: Option<&crate::adapters::ProvisionedNamespace>,
    ) -> Result<Self, BackendError> {
        super::native_fixture_launcher::check_fixture_context()?;
        // Exclusive cooperative launch lease on the outer network namespace
        // descriptor. No filesystem lock path or client-provided identifiers.
        let lease = File::open("/proc/self/ns/net").map_err(|_| BackendError)?;
        rustix::fs::flock(&lease, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| BackendError)?;
        // util-linux sets a parent-death signal on namespace init. If the
        // wrapper dies, init dies; PID namespace teardown kills descendants.
        let mut command = if native {
            let exe = std::env::current_exe().map_err(|_| BackendError)?;
            let mut command = if let Some(provision) = provision {
                let mut cmd = Command::new("/usr/bin/nsenter");
                cmd.arg(provision.fixture_namespace_target()?)
                    .arg("--")
                    .arg(&exe);
                cmd
            } else {
                Command::new(&exe)
            };
            command
                .arg(if provision.is_some() {
                    "--provisioned-bridge-launch"
                } else if mode == "bridge" {
                    "--native-bridge-launch"
                } else {
                    "--native-fixture-launch"
                })
                .arg(std::process::id().to_string());
            command.env_clear();
            for kind in ["ROXI_QA_PARENT_NET", "ROXI_QA_PARENT_USER"] {
                command.env(kind, std::env::var(kind).map_err(|_| BackendError)?);
            }
            command
        } else {
            let mut command = Command::new("/usr/bin/python3");
            command
                .args(["-I", "-c", include_str!("owned_namespace_launcher.py")])
                .arg(std::process::id().to_string())
                .arg("/usr/bin/unshare")
                .args(super::native_fixture_launcher::fixture_args(mode))
                .env_clear();
            command
        };
        // The filter is written by the supervisor into its own private directory,
        // held until the child reports confined readiness. No caller filter path.
        let filter = if mode == "bridge" {
            let filter = super::native_confinement::create_filter()?;
            command.arg(filter.path());
            Some(filter)
        } else {
            None
        };
        let mut wrapper = command
            .stdin(if mode != "idle" {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|_| BackendError)?;
        let mut control = wrapper.stdin.take();
        let result = (|| {
            if let Some(provision) = provision {
                provision.attach_fixture_wrapper(&wrapper)?;
                control
                    .as_mut()
                    .ok_or(BackendError)?
                    .write_all(b"G")
                    .map_err(|_| BackendError)?;
            }
            let stdout = wrapper.stdout.take().ok_or(BackendError)?;
            let (tx, rx) = mpsc::sync_channel(1);
            thread::spawn(move || {
                let mut line = String::new();
                let ok = BufReader::new(stdout).read_line(&mut line).is_ok()
                    && line.trim() == "CONFINED";
                let _ = tx.send(ok);
            });
            if rx.recv_timeout(Duration::from_secs(5)) != Ok(true) {
                return Err(BackendError);
            }
            let children = fs::read_to_string(format!(
                "/proc/{}/task/{}/children",
                wrapper.id(),
                wrapper.id()
            ))
            .map_err(|_| BackendError)?;
            let pids: Vec<_> = children.split_whitespace().collect();
            if pids.len() != 1 {
                return Err(BackendError);
            }
            let init_pid: u32 = pids[0].parse().map_err(|_| BackendError)?;
            if identity(&format!("/proc/{init_pid}/ns/net"))? == identity("/proc/self/ns/net")?
                || identity(&format!("/proc/{init_pid}/ns/pid"))? == identity("/proc/self/ns/pid")?
            {
                return Err(BackendError);
            }
            let status =
                fs::read_to_string(format!("/proc/{init_pid}/status")).map_err(|_| BackendError)?;
            if !status
                .lines()
                .any(|l| l.starts_with("NSpid:") && l.split_whitespace().last() == Some("1"))
            {
                return Err(BackendError);
            }
            let init_start = start_ticks(init_pid)?;
            let net = File::open(format!("/proc/{init_pid}/ns/net")).map_err(|_| BackendError)?;
            let pid = File::open(format!("/proc/{init_pid}/ns/pid")).map_err(|_| BackendError)?;
            if start_ticks(init_pid)? != init_start {
                return Err(BackendError);
            }
            if let Some(provision) = provision {
                provision.verify_fixture_peer(init_pid)?;
                provision.verify_fixture_peer(wrapper.id())?;
            }
            Ok((init_pid, init_start, net, pid))
        })();
        drop(filter);
        match result {
            Ok((init_pid, init_start, net, pid)) => Ok(Self {
                wrapper,
                init_pid,
                init_start,
                _net: net,
                _pid: pid,
                _lease: lease,
                control,
            }),
            Err(error) => {
                let _ = wrapper.kill();
                let _ = wrapper.wait();
                Err(error)
            }
        }
    }
    pub(crate) fn send_relay_credentials(&mut self, line: &str) -> Result<(), BackendError> {
        if line.len() != 65
            || !line.ends_with('\n')
            || !line[..64].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(BackendError);
        }
        let mut control = self.control.take().ok_or(BackendError)?;
        control
            .write_all(line.as_bytes())
            .map_err(|_| BackendError)?;
        Ok(())
    }
    /// One-shot control pipe; socket path is never accepted from external IPC.
    pub fn connect_bridge_fixture(
        &mut self,
        path: &std::path::Path,
        secret: &str,
    ) -> Result<(), BackendError> {
        self.verify_live()?;
        let path = path.to_str().ok_or(BackendError)?;
        if !path.starts_with('/') || path.len() > 100 || path.contains(['\n', '\r', '\0']) {
            return Err(BackendError);
        }
        let mut control = self.control.take().ok_or(BackendError)?;
        if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BackendError);
        }
        writeln!(control, "{path}\n{secret}").map_err(|_| BackendError)
    }
    pub(crate) fn verify_live(&mut self) -> Result<(), BackendError> {
        if self.wrapper.try_wait().map_err(|_| BackendError)?.is_some()
            || terminated(self.init_pid, self.init_start)?
        {
            return Err(BackendError);
        }
        let net = self._net.metadata().map_err(|_| BackendError)?;
        let pid = self._pid.metadata().map_err(|_| BackendError)?;
        if identity(&format!("/proc/{}/ns/net", self.init_pid))? != (net.dev(), net.ino())
            || identity(&format!("/proc/{}/ns/pid", self.init_pid))? != (pid.dev(), pid.ino())
        {
            return Err(BackendError);
        }
        Ok(())
    }
    pub fn init_pid(&self) -> u32 {
        self.init_pid
    }
    pub fn wrapper_pid(&self) -> u32 {
        self.wrapper.id()
    }
    pub fn stop(&mut self) -> Result<(), BackendError> {
        if self.wrapper.try_wait().map_err(|_| BackendError)?.is_none() {
            self.wrapper.kill().map_err(|_| BackendError)?;
            self.wrapper.wait().map_err(|_| BackendError)?;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while !terminated(self.init_pid, self.init_start)? {
            if Instant::now() >= deadline {
                return Err(BackendError);
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}
impl Drop for OwnedNamespace {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
