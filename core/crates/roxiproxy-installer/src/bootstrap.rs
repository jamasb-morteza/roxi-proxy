#[cfg(target_os = "linux")]
mod commands {
    pub mod bootstrap;
}
#[cfg(target_os = "linux")]
mod handlers {
    pub mod bootstrap;
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    handlers::bootstrap::run().await
}
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
