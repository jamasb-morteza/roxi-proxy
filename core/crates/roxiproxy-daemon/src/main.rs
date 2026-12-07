#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    roxiproxy_daemon::handlers::entrypoint().await
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("RoxiProxy daemon is not supported on this platform");
    std::process::ExitCode::FAILURE
}
