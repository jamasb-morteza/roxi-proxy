use crate::engines::errors::SupervisorError;
use roxiproxy_installer::engines::models::EngineLease;
use std::{
    ffi::OsString,
    path::Path,
    process::{ExitCode, Stdio},
};
use tokio::process::{Child, Command};

pub fn spawn_child(
    wrapper: &Path,
    lease: &EngineLease,
    args: Vec<OsString>,
    dir: &Path,
) -> Result<Child, SupervisorError> {
    if !wrapper.is_absolute() || args.len() > 64 || args.iter().any(|a| a.len() > 4096) {
        return Err(SupervisorError::Invalid);
    }
    // No shell, inherited secrets, or unbounded output. Adapter diagnostics will
    // use a separate typed/sanitized channel in RP-04C.
    Command::new(wrapper)
        .arg("--engine-child")
        .arg(std::process::id().to_string())
        .arg(lease.binary())
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| SupervisorError::Spawn)
}

pub fn stop_child(child: &mut Child) -> Result<(), SupervisorError> {
    if child
        .try_wait()
        .map_err(|_| SupervisorError::Stop)?
        .is_none()
    {
        child.start_kill().map_err(|_| SupervisorError::Stop)?;
    }
    Ok(())
}

/// Internal wrapper invoked by the owning daemon, not a public IPC operation.
/// PR_SET_PDEATHSIG before exec, then parent identity recheck closes the
/// parent-exited-before-prctl race. Foreground, non-forking children only.
pub fn engine_child_entry(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    use rustix::process::{Signal, getppid, set_parent_process_death_signal};
    use std::os::unix::process::CommandExt;
    let Some(parent) = args.next().and_then(|s| s.to_str()?.parse::<u32>().ok()) else {
        return ExitCode::from(2);
    };
    let Some(binary) = args.next() else {
        return ExitCode::from(2);
    };
    if parent <= 1 || !Path::new(&binary).is_absolute() || rustix::process::geteuid().is_root() {
        return ExitCode::from(2);
    }
    if set_parent_process_death_signal(Some(Signal::KILL)).is_err()
        || getppid().map(|p| p.as_raw_nonzero().get() as u32) != Some(parent)
    {
        return ExitCode::FAILURE;
    }
    let _ = std::process::Command::new(binary).args(args).exec();
    ExitCode::FAILURE
}
