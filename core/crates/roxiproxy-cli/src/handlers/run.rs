use crate::{
    actions,
    commands::{Cli, Command, ConfigCommand},
    dto::ErrorResponse,
    dto::Response,
};
use clap::{Parser, error::ErrorKind};
use roxiproxy_core::paths::AppPaths;
use serde::Serialize;
use std::{
    io::{self, Write},
    process::ExitCode,
};

pub fn run() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    let wants_json = args
        .iter()
        .skip(1)
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error)
            if wants_json
                && !matches!(
                    error.kind(),
                    ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
                ) =>
        {
            return emit_error(
                ErrorResponse {
                    code: "INVALID_ARGUMENTS",
                    message: "Invalid command or arguments".into(),
                },
                true,
                2,
            );
        }
        Err(error) => {
            let code = error.exit_code();
            let _ = error.print();
            return ExitCode::from(code as u8);
        }
    };
    let paths = match AppPaths::discover() {
        Ok(paths) => paths,
        Err(error) => return emit_error(error.into(), cli.json, 1),
    };
    match cli.command {
        Command::Paths => emit(Ok(actions::inspect_paths(&paths)), cli.json),
        Command::Config {
            command: ConfigCommand::Show,
        } => emit(actions::show_config(&paths), cli.json),
        Command::Config {
            command: ConfigCommand::Validate,
        } => emit(actions::validate_config(&paths), cli.json),
        Command::Config {
            command: ConfigCommand::Init,
        } => emit(actions::initialize_config(&paths), cli.json),
        Command::Doctor => emit(actions::doctor(&paths), cli.json),
    }
}

fn emit<T: Serialize>(
    result: Result<T, roxiproxy_core::errors::CoreError>,
    json: bool,
) -> ExitCode {
    match result {
        Ok(data) => match write_response(&Response::success(data), json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => emit_error(
                ErrorResponse {
                    code: "OUTPUT_ERROR",
                    message: "Could not write response".into(),
                },
                json,
                1,
            ),
        },
        Err(error) => emit_error(error.into(), json, 1),
    }
}

fn emit_error(error: ErrorResponse, json: bool, code: u8) -> ExitCode {
    if json {
        let _ = write_response(&Response::failure(error), true);
    } else {
        let _ = writeln!(io::stderr().lock(), "{}: {}", error.code, error.message);
    }
    ExitCode::from(code)
}

fn write_response<T: Serialize>(
    response: &Response<T>,
    compact: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Encode before writing: an invalid path encoding cannot leave a partial JSON document.
    let bytes = if compact {
        serde_json::to_vec(response)?
    } else {
        serde_json::to_vec_pretty(response)?
    };
    let mut stdout = io::stdout().lock();
    stdout.write_all(&bytes)?;
    stdout.write_all(b"\n")?;
    Ok(())
}
