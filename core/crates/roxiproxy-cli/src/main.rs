mod actions;
#[cfg(target_os = "linux")]
mod adapters;
mod commands;
mod dto;
mod handlers;

fn main() -> std::process::ExitCode {
    handlers::run()
}
