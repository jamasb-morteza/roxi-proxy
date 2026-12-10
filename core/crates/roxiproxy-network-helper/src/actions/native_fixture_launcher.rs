//! Native, single-threaded fixture trampoline. Refuses inherited descriptors
//! instead of using unsafe raw-FD operations. The payload remains a fixture.
use crate::contracts::BackendError;
use std::{
    fs,
    os::unix::{fs::FileTypeExt, process::CommandExt},
    process::Command,
};

pub(crate) fn check_fixture_context() -> Result<(), BackendError> {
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
    Ok(())
}

pub(super) fn fixture_args(mode: &'static str) -> [&'static str; 16] {
    [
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
        mode,
    ]
}

/// Only call at process entry, before starting any threads. The directory
/// iterator's descriptor is closed before checking whether any FD remains.
pub(super) fn refuse_inherited_descriptors() -> Result<(), BackendError> {
    let paths = fs::read_dir("/proc/self/fd")
        .map_err(|_| BackendError)?
        .map(|entry| entry.map(|e| e.path()).map_err(|_| BackendError))
        .collect::<Result<Vec<_>, _>>()?;
    for path in paths {
        let fd: u32 = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(BackendError)?
            .parse()
            .map_err(|_| BackendError)?;
        if fd <= 2 {
            continue;
        }
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                eprintln!("native trampoline refused inherited fd {fd}");
                return Err(BackendError);
            }
        }
    }
    for fd in 0..=2 {
        if fs::metadata(format!("/proc/self/fd/{fd}"))
            .map_err(|_| BackendError)?
            .file_type()
            .is_socket()
        {
            return Err(BackendError);
        }
    }
    Ok(())
}

pub fn native_fixture_entry(expected_parent: u32) -> Result<(), BackendError> {
    prepare_native_entry(expected_parent)?;
    let _error = Command::new("/usr/bin/unshare")
        .args(fixture_args("idle"))
        .env_clear()
        .exec();
    Err(BackendError)
}

pub(super) fn prepare_native_entry(expected_parent: u32) -> Result<(), BackendError> {
    check_fixture_context().inspect_err(|_| {
        eprintln!("native fixture context refused");
    })?;
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL)).map_err(
        |_| {
            eprintln!("parent death signal refused");
            BackendError
        },
    )?;
    if rustix::process::getppid().map(|p| p.as_raw_nonzero().get() as u32) != Some(expected_parent)
    {
        return Err(BackendError);
    }
    refuse_inherited_descriptors()?;
    Ok(())
}
