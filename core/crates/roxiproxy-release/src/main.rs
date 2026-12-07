mod commands;
mod handlers;
fn main() -> std::process::ExitCode {
    handlers::run()
}
