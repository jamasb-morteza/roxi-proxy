//! Bounded supervisor for the private topology; no production admission.
use crate::{adapters::IsolatedBoundary, contracts::BackendError};
use std::{
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

/// Owns a fixed capability-dropping launch, with no inherited stdio sockets.
/// External file descriptors are closed by the launcher before the payload.
pub struct FixtureSupervisor {
    boundary: IsolatedBoundary,
    child: Child,
}
impl FixtureSupervisor {
    pub fn launch(relay_pid: u32) -> Result<Self, BackendError> {
        let boundary = IsolatedBoundary::capture(relay_pid)?;
        // setpriv strips capabilities and forbids gaining privilege on exec.
        // The fixed Python fixture closes all nonstandard descriptors before
        // any payload operation. Arbitrary user commands are not accepted.
        let mut child = Command::new("/usr/bin/setpriv")
            .args(["--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs",
                "/usr/bin/python3", "-I", "-c", concat!(
                    "import os,sys,time,ctypes,socket;",
                    "libc=ctypes.CDLL(None,use_errno=True);",
                    "assert libc.close_range(3,4294967295,0)==0;",
                    "s=open('/proc/self/status').read();",
                    "assert all(int(next(l.split()[1] for l in s.splitlines() if l.startswith(k+':')),16)==0 for k in ('CapEff','CapPrm','CapBnd','CapInh','CapAmb'));",
                    "assert 'NoNewPrivs:\t1' in s;",
                    "assert libc.prctl(1,9,0,0,0)==0;",
                    "assert os.getppid()==int(sys.argv[1]);",
                    "print('CONFINED',flush=True);",
                    "time.sleep(120)"
                )])
            .arg(std::process::id().to_string())
            .env_clear()
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null())
            .spawn().map_err(|_| BackendError)?;
        let (send, receive) = mpsc::sync_channel(1);
        let stdout = child.stdout.take().ok_or(BackendError)?;
        thread::spawn(move || {
            let mut line = String::new();
            let ok =
                BufReader::new(stdout).read_line(&mut line).is_ok() && line.trim() == "CONFINED";
            let _ = send.send(ok);
        });
        if receive.recv_timeout(Duration::from_secs(3)) != Ok(true) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(BackendError);
        }
        Ok(Self { boundary, child })
    }
    pub fn child_pid(&self) -> u32 {
        self.child.id()
    }
    pub fn tick(&mut self) -> Result<bool, BackendError> {
        if self.child.try_wait().map_err(|_| BackendError)?.is_some()
            || self.boundary.verify().is_err()
        {
            self.stop()?;
            return Ok(false);
        }
        Ok(true)
    }
    pub fn stop(&mut self) -> Result<(), BackendError> {
        // Kill the managed child first, even if the relay has disappeared.
        // The independent app-side identity check does not require a live peer.
        if self.child.try_wait().map_err(|_| BackendError)?.is_none() {
            self.child.kill().map_err(|_| BackendError)?;
            self.child.wait().map_err(|_| BackendError)?;
        }
        self.boundary.disconnect_local()
    }
}
impl Drop for FixtureSupervisor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
