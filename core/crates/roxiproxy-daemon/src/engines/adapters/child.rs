use crate::engines::errors::SupervisorError;
use std::{
    ffi::OsString,
    path::Path,
    process::{ExitCode, Stdio},
};
use tokio::process::{Child, Command};

pub fn spawn_child(
    wrapper: &Path,
    binary: &Path,
    args: Vec<OsString>,
    extra_env: Vec<(OsString, OsString)>,
    dir: &Path,
) -> Result<Child, SupervisorError> {
    if !wrapper.is_absolute()
        || args.len() > 64
        || args.iter().any(|a| a.len() > 4096)
        || extra_env.len() > 8
    {
        return Err(SupervisorError::Invalid);
    }
    // No shell, inherited secrets, or unbounded output. Adapter diagnostics will
    // use a separate typed/sanitized channel in RP-04C.
    let mut command = Command::new(wrapper);
    command
        .arg("--engine-child")
        .arg(std::process::id().to_string())
        .arg(binary)
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("LANG", "C");
    for (key, value) in extra_env {
        command.env(key, value);
    }
    command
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

/// Internal `SSH_ASKPASS` helper invoked by supervised `/usr/bin/ssh` for password auth.
/// Reads a strict owner-only `0600` regular single-link secret file (never argv/env),
/// validates bounded UTF-8 without control characters, writes it to stdout, and zeroizes.
pub fn ssh_askpass_entry(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    use rustix::fs::{Mode, OFlags, open};
    use std::{
        fs::File,
        io::{Read, Write},
        os::unix::fs::MetadataExt,
    };
    use zeroize::Zeroizing;

    let Some(secret_arg) = args.next() else {
        return ExitCode::from(2);
    };
    if args.next().is_some() || rustix::process::geteuid().is_root() {
        return ExitCode::from(2);
    }
    let secret_path = Path::new(&secret_arg);
    if !secret_path.is_absolute() {
        return ExitCode::from(2);
    }
    let Ok(fd) = open(
        secret_path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return ExitCode::FAILURE;
    };
    let file = File::from(fd);
    let Ok(meta) = file.metadata() else {
        return ExitCode::FAILURE;
    };
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.len() == 0
        || meta.len() > 255
    {
        return ExitCode::FAILURE;
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    if file.take(256).read_to_end(&mut raw).is_err() || raw.is_empty() || raw.len() > 255 {
        return ExitCode::FAILURE;
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return ExitCode::FAILURE;
    };
    if text.chars().any(char::is_control) {
        return ExitCode::FAILURE;
    }
    let mut stdout = std::io::stdout().lock();
    if stdout.write_all(text.as_bytes()).is_err()
        || stdout.write_all(b"\n").is_err()
        || stdout.flush().is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
