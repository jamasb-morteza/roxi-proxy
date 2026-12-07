use crate::{actions::serve_daemon, dto::DaemonOptions, errors::DaemonError};
use roxiproxy_core::{
    config::{LogLevel, load_config},
    paths::AppPaths,
};
use std::process::ExitCode;
use tokio::signal::unix::{SignalKind, signal};

pub async fn run() -> ExitCode {
    match start().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("roxiproxy-daemon: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn start() -> Result<(), DaemonError> {
    let paths = AppPaths::discover()?;
    let config = load_config(&paths.config_file())?;
    let level = match config.log_level {
        LogLevel::Error => tracing::Level::ERROR,
        LogLevel::Warn => tracing::Level::WARN,
        LogLevel::Info => tracing::Level::INFO,
        LogLevel::Debug => tracing::Level::DEBUG,
        LogLevel::Trace => tracing::Level::TRACE,
    };
    let _ = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .try_init();
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let options = DaemonOptions::from_core(&paths, &config)?;
    serve_daemon(options, async {
        tokio::select! {
            _ = term.recv() => (),
            _ = interrupt.recv() => (),
        }
    })
    .await
}

pub async fn entrypoint() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => run().await,
        (Some(arg), None) if arg == "--version" || arg == "-V" => {
            println!("roxiproxy-daemon {}", roxiproxy_core::CORE_VERSION);
            std::process::ExitCode::SUCCESS
        }
        _ => {
            eprintln!("Usage: roxiproxy-daemon [--version]");
            std::process::ExitCode::from(2)
        }
    }
}
