mod commands {
    pub mod sign;
}
mod handlers {
    pub mod sign;
}

fn main() -> std::process::ExitCode {
    handlers::sign::run()
}
