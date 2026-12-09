//! Fixed authenticated relay integration in a disposable namespace.
use super::OwnedNamespace;
use crate::contracts::BackendError;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::Duration,
};

struct Peer {
    child: Child,
    lines: Receiver<String>,
}
impl Peer {
    fn start(script: &str) -> Result<Self, BackendError> {
        let mut child = Command::new("/usr/bin/python3")
            .args(["-I", "-c", include_str!("owned_namespace_launcher.py")])
            .arg(std::process::id().to_string())
            .args([
                "/usr/bin/unshare",
                "--net",
                "/usr/bin/python3",
                "-I",
                "-c",
                script,
            ])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| BackendError)?;
        let (tx, lines) = mpsc::channel();
        let stdout = child.stdout.take().ok_or(BackendError)?;
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let peer = Self { child, lines };
        peer.expect("WAITING")?;
        Ok(peer)
    }
    fn expect(&self, expected: &str) -> Result<(), BackendError> {
        match self.lines.recv_timeout(Duration::from_secs(5)) {
            Ok(line) if line == expected => Ok(()),
            _ => Err(BackendError),
        }
    }
    fn send(&mut self, value: &str) -> Result<(), BackendError> {
        self.child
            .stdin
            .take()
            .ok_or(BackendError)?
            .write_all(value.as_bytes())
            .map_err(|_| BackendError)
    }
    fn live(&mut self) -> Result<(), BackendError> {
        if self.child.try_wait().map_err(|_| BackendError)?.is_some() {
            Err(BackendError)
        } else {
            Ok(())
        }
    }
    fn stop(&mut self) -> Result<(), BackendError> {
        if self.child.try_wait().map_err(|_| BackendError)?.is_none() {
            self.child.kill().map_err(|_| BackendError)?;
            self.child.wait().map_err(|_| BackendError)?;
        }
        Ok(())
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
fn ip(pid: Option<u32>, args: &[&str]) -> Result<(), BackendError> {
    let mut command = if let Some(pid) = pid {
        let mut cmd = Command::new("/usr/bin/nsenter");
        cmd.args(["-t", &pid.to_string(), "-n", "/usr/bin/ip"]);
        cmd
    } else {
        Command::new("/usr/bin/ip")
    };
    if command
        .args(args)
        .env_clear()
        .status()
        .map_err(|_| BackendError)?
        .success()
    {
        Ok(())
    } else {
        Err(BackendError)
    }
}
fn pair(left: u32, left_name: &str, right: u32, right_name: &str) -> Result<(), BackendError> {
    ip(
        None,
        &[
            "link", "add", left_name, "type", "veth", "peer", "name", right_name,
        ],
    )?;
    // If a move fails, no app has received credentials yet. Only clean up
    // our freshly created pair, never a pre-existing named link.
    if ip(
        None,
        &["link", "set", left_name, "netns", &left.to_string()],
    )
    .is_err()
    {
        let _ = ip(None, &["link", "del", left_name]);
        return Err(BackendError);
    }
    ip(
        None,
        &["link", "set", right_name, "netns", &right.to_string()],
    )
}
fn address(pid: u32, dev: &str, addr: &str) -> Result<(), BackendError> {
    ip(Some(pid), &["addr", "add", addr, "dev", dev])?;
    ip(Some(pid), &["link", "set", dev, "up"])
}
fn secret() -> Result<String, BackendError> {
    let mut bytes = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| BackendError)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>() + "\n")
}
pub struct AuthenticatedRelay {
    app: OwnedNamespace,
    relay: Peer,
    egress: Peer,
}
impl AuthenticatedRelay {
    pub fn launch(reject_auth: bool) -> Result<Self, BackendError> {
        // OwnedNamespace checks the fixture-only parent/user namespace boundary.
        let mut app = OwnedNamespace::launch_relay()?;
        let mut relay = Peer::start(include_str!("relay_fixture.py"))?;
        let mut egress = Peer::start(include_str!("relay_egress_fixture.py"))?;
        let a = app.init_pid();
        let r = relay.child.id();
        let e = egress.child.id();
        pair(a, "qa_selected", r, "qa_relay")?;
        pair(r, "qa_upstream", e, "qa_egress")?;
        address(a, "qa_selected", "198.18.11.1/24")?;
        address(r, "qa_relay", "198.18.11.2/24")?;
        address(r, "qa_upstream", "198.18.21.1/24")?;
        address(e, "qa_egress", "198.18.21.2/24")?;
        ip(Some(e), &["link", "set", "lo", "up"])?;
        ip(Some(e), &["addr", "add", "198.18.100.2/32", "dev", "lo"])?;
        ip(
            Some(r),
            &[
                "route",
                "add",
                "198.18.100.2/32",
                "via",
                "198.18.21.2",
                "dev",
                "qa_upstream",
            ],
        )?;
        egress.send("start\n")?;
        egress.expect("LISTENING")?;
        let key = secret()?;
        relay.send(&key)?;
        relay.expect("LISTENING")?;
        let client_key = if reject_auth { secret()? } else { key };
        app.send_relay_credentials(&client_key)?;
        relay.expect("TUNNEL")?;
        app.verify_live()?;
        Ok(Self { app, relay, egress })
    }
    pub fn pids(&self) -> (u32, u32, u32) {
        (
            self.app.init_pid(),
            self.relay.child.id(),
            self.egress.child.id(),
        )
    }
    pub fn tick(&mut self) -> Result<bool, BackendError> {
        if self.app.verify_live().is_err()
            || self.relay.live().is_err()
            || self.egress.live().is_err()
        {
            self.stop()?;
            return Ok(false);
        }
        Ok(true)
    }
    pub fn stop(&mut self) -> Result<(), BackendError> {
        // Attempt all three stops even if one fails.
        let a = self.app.stop();
        let r = self.relay.stop();
        let e = self.egress.stop();
        a.and(r).and(e)
    }
}
impl Drop for AuthenticatedRelay {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
