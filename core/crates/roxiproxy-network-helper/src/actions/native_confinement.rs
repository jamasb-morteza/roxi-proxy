//! Fixed x86_64 fixture filter. No unsafe FFI and no Python bootstrap.
//! setpriv loads classic BPF after dropping capabilities. This is not a
//! general filesystem or desktop sandbox; local Unix socket paths are not
//! restricted by this filter.
use crate::contracts::BackendError;
use std::{io::Write, os::unix::process::CommandExt, path::Path, process::Command};

#[cfg(target_arch = "x86_64")]
fn filter() -> Vec<u8> {
    // Linux seccomp_data: nr at 0, arch at 4, args[0] low word at 16.
    const LD: u16 = 0x20;
    const JEQ: u16 = 0x15;
    const AND: u16 = 0x54;
    const JSET: u16 = 0x45;
    const RET: u16 = 0x06;
    const KILL: u32 = 0x80000000;
    const DENY: u32 = 0x00050001;
    const ALLOW: u32 = 0x7fff0000;
    let mut bytes = Vec::new();
    let mut emit = |code: u16, jt: u8, jf: u8, k: u32| {
        bytes.extend(code.to_ne_bytes());
        bytes.extend([jt, jf]);
        bytes.extend(k.to_ne_bytes());
    };
    emit(LD, 0, 0, 4);
    emit(JEQ, 1, 0, 0xc000003e);
    emit(RET, 0, 0, KILL);
    emit(LD, 0, 0, 0);
    emit(JSET, 0, 1, 0x40000000);
    emit(RET, 0, 0, KILL);
    // Namespace joins/creation; descriptor transfer and cross-process FD
    // duplication; alternate async syscall submission and tracing.
    for nr in [
        272, 308, 46, 47, 299, 307, 438, 101, 310, 311, 425, 426, 427, 321, 304, 298, 53, 43, 49,
        50, 288,
    ] {
        emit(JEQ, 0, 1, nr);
        emit(RET, 0, 0, DENY);
    }
    // clone3's pointer argument cannot be safely inspected. Return ENOSYS
    // for ordinary libc clone fallback. Deny all namespace flags on clone.
    emit(JEQ, 0, 1, 435);
    emit(RET, 0, 0, 0x00050026);
    emit(JEQ, 0, 4, 56);
    emit(LD, 0, 0, 16);
    emit(JSET, 0, 1, 0x7e020080);
    emit(RET, 0, 0, DENY);
    emit(RET, 0, 0, ALLOW);
    // AF_UNIX SOCK_STREAM only, allowing CLOEXEC/NONBLOCK flags.
    // No socketpair, listening socket or ancillary-data transfer.
    // Actual Unix path authority remains external.
    emit(JEQ, 0, 8, 41);
    emit(LD, 0, 0, 16);
    emit(JEQ, 1, 0, 1);
    emit(RET, 0, 0, DENY);
    emit(LD, 0, 0, 24);
    emit(AND, 0, 0, !(0x80000 | 0x800));
    emit(JEQ, 1, 0, 1);
    emit(RET, 0, 0, DENY);
    emit(RET, 0, 0, ALLOW);
    emit(RET, 0, 0, ALLOW);
    bytes
}
#[cfg(not(target_arch = "x86_64"))]
fn filter() -> Vec<u8> {
    Vec::new()
}

pub(super) struct FilterFile {
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
}
impl FilterFile {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}
pub(super) fn create_filter() -> Result<FilterFile, BackendError> {
    let bytes = filter();
    if bytes.is_empty() {
        return Err(BackendError);
    }
    use std::os::unix::fs::OpenOptionsExt;
    let directory = tempfile::tempdir().map_err(|_| BackendError)?;
    let path = directory.path().join("filter.bpf");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| BackendError)?;
    file.write_all(&bytes).map_err(|_| BackendError)?;
    file.sync_all().map_err(|_| BackendError)?;
    Ok(FilterFile {
        _directory: directory,
        path,
    })
}

pub fn native_bridge_entry(parent: u32, filter_path: &Path) -> Result<(), BackendError> {
    bridge_entry(parent, filter_path, false)
}
pub fn provisioned_bridge_entry(parent: u32, filter_path: &Path) -> Result<(), BackendError> {
    bridge_entry(parent, filter_path, true)
}
fn bridge_entry(parent: u32, filter_path: &Path, provisioned: bool) -> Result<(), BackendError> {
    super::native_fixture_launcher::prepare_native_entry(parent)?;
    if provisioned {
        use std::io::Read;
        let mut gate = [0u8; 1];
        std::io::stdin()
            .read_exact(&mut gate)
            .map_err(|_| BackendError)?;
        if gate != *b"G" {
            return Err(BackendError);
        }
        // Parent joins us to the reserved cgroup before this gate. No new
        // network namespace may replace the provisioned one.
    }
    // Reject a changed filter rather than silently using a weaker policy.
    // Path-based setpriv still requires a trusted same-UID launch owner.
    if std::fs::read(filter_path).map_err(|_| BackendError)? != filter() || filter().is_empty() {
        return Err(BackendError);
    }
    let exe = std::env::current_exe().map_err(|_| BackendError)?;
    let mut command = Command::new("/usr/bin/unshare");
    if !provisioned {
        command.arg("--net");
    }
    let _error = command
        .args([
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
            "--seccomp-filter",
        ])
        .arg(filter_path)
        .arg(exe)
        .arg("--native-bridge-payload")
        .env_clear()
        .exec();
    Err(BackendError)
}
