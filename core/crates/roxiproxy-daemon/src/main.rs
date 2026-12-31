#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next() {
        Some(arg) if arg == "--engine-child" => {
            return roxiproxy_daemon::engines::actions::engine_child_entry(args);
        }
        Some(arg) if arg == "--ssh-askpass" => {
            return roxiproxy_daemon::engines::actions::ssh_askpass_entry(args);
        }
        _ => {}
    }
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime.block_on(roxiproxy_daemon::handlers::entrypoint()),
        Err(_) => std::process::ExitCode::FAILURE,
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("RoxiProxy daemon is not supported on this platform");
    std::process::ExitCode::FAILURE
}
