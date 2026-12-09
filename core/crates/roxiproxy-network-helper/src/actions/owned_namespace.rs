//! Disposable supervisor-owned PID/network namespace. No arbitrary launch API.
use crate::contracts::BackendError;
use std::{
    fs::{self, File},
    io::{BufRead, BufReader},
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
            let parent = std::env::var(format!("ROXI_QA_PARENT_{}", kind.to_uppercase()))
                .map_err(|_| BackendError)?;
            if fs::read_link(format!("/proc/self/ns/{kind}"))
                .map_err(|_| BackendError)?
                .to_string_lossy()
                == parent
            {
                return Err(BackendError);
            }
        }
        // Exclusive cooperative launch lease on the outer network namespace
        // descriptor. No filesystem lock path or client-provided identifiers.
        let lease = File::open("/proc/self/ns/net").map_err(|_| BackendError)?;
        rustix::fs::flock(&lease, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| BackendError)?;
        // util-linux sets a parent-death signal on namespace init. If the
        // wrapper dies, init dies; PID namespace teardown kills descendants.
        let mut wrapper = Command::new("/usr/bin/python3")
            .args(["-I", "-c", include_str!("owned_namespace_launcher.py")])
            .arg(std::process::id().to_string())
            .args([
                "/usr/bin/unshare",
                "--net",
                "--pid",
                "--fork",
                "--kill-child=SIGKILL",
                "/usr/bin/setpriv",
                "--bounding-set=-all",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--no-new-privs",
                "--pdeathsig",
                "keep",
                "/usr/bin/python3",
                "-I",
                "-c",
                include_str!("owned_namespace_payload.py"),
            ])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|_| BackendError)?;
        let result = (|| {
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
            Ok((init_pid, init_start, net, pid))
        })();
        match result {
            Ok((init_pid, init_start, net, pid)) => Ok(Self {
                wrapper,
                init_pid,
                init_start,
                _net: net,
                _pid: pid,
                _lease: lease,
            }),
            Err(error) => {
                let _ = wrapper.kill();
                let _ = wrapper.wait();
                Err(error)
            }
        }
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
