use roxiproxy_core::paths::AppPaths;
use std::{
    fs,
    io::ErrorKind,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
};

pub enum RuntimeInspection {
    MissingRuntime,
    NoSocket,
    Unsafe,
    IoError,
    Socket(PathBuf),
}

pub fn inspect_runtime(paths: &AppPaths) -> RuntimeInspection {
    let Ok(runtime) = paths.runtime_dir() else {
        return RuntimeInspection::MissingRuntime;
    };
    let Some(base) = runtime.parent() else {
        return RuntimeInspection::Unsafe;
    };
    let uid = rustix::process::geteuid().as_raw();
    for (dir, is_base) in [(base, true), (runtime, false)] {
        match fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o7777 == 0o700 => (),
            Ok(_) => return RuntimeInspection::Unsafe,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return if is_base {
                    RuntimeInspection::MissingRuntime
                } else {
                    RuntimeInspection::NoSocket
                };
            }
            Err(_) => return RuntimeInspection::IoError,
        }
    }
    let socket = runtime.join("core.sock");
    match fs::symlink_metadata(&socket) {
        Ok(meta)
            if meta.file_type().is_socket()
                && meta.uid() == uid
                && meta.mode() & 0o7777 == 0o600 =>
        {
            RuntimeInspection::Socket(socket)
        }
        Ok(_) => RuntimeInspection::Unsafe,
        Err(e) if e.kind() == ErrorKind::NotFound => RuntimeInspection::NoSocket,
        Err(_) => RuntimeInspection::IoError,
    }
}
