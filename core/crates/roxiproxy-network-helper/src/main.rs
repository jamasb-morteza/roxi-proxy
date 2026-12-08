#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    roxiproxy_network_helper::handlers::entrypoint()
}
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
