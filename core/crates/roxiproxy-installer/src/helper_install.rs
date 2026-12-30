#[cfg(target_os = "linux")]
mod commands {
    pub mod helper_install;
}
#[cfg(target_os = "linux")]
mod handlers {
    pub mod helper_install;
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    handlers::helper_install::run().await
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("Unsupported installer platform");
    std::process::ExitCode::FAILURE
}
