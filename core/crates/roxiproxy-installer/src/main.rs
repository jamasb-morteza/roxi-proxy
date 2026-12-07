#[cfg(target_os = "linux")]
mod commands;
#[cfg(target_os = "linux")]
mod handlers;
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    handlers::run()
}
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("Unsupported installer platform");
    std::process::ExitCode::FAILURE
}
