mod actions;
mod commands;
mod dto;
mod handlers;

fn main() -> std::process::ExitCode {
    handlers::run()
}
