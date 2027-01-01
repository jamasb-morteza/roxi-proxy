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
        Command::Paths => emit(
            Ok::<_, roxiproxy_core::errors::CoreError>(actions::inspect_paths(&paths)),
            cli.json,
        ),
        Command::Config {
            command: ConfigCommand::Show,
        } => emit(actions::show_config(&paths), cli.json),
        Command::Config {
            command: ConfigCommand::Validate,
        } => emit(actions::validate_config(&paths), cli.json),
        Command::Config {
            command: ConfigCommand::Init,
        } => emit(actions::initialize_config(&paths), cli.json),
        #[cfg(target_os = "linux")]
        Command::Doctor => run_async(actions::doctor(&paths), cli.json),
        #[cfg(not(target_os = "linux"))]
        Command::Doctor => emit(actions::doctor(&paths), cli.json),
        #[cfg(target_os = "linux")]
        Command::Discover => run_async(
            async {
                Ok::<_, roxiproxy_core::errors::CoreError>(actions::discover_core(&paths).await)
            },
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::Status => run_async(actions::core_status(&paths), cli.json),
        #[cfg(target_os = "linux")]
        Command::HelperStatus => run_async(actions::helper_status(), cli.json),
        #[cfg(target_os = "linux")]
        Command::Ping => run_async(actions::ping_core(&paths), cli.json),
        Command::Providers => emit(
            Ok::<_, roxiproxy_core::errors::CoreError>(
                roxiproxy_core::providers::dto::Catalog::current(),
            ),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::Engines => run_async(
            async {
                Ok::<_, roxiproxy_core::errors::CoreError>(actions::inspect_engines(&paths).await)
            },
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::ProbeNative {
            id,
            revision,
            host,
            port,
            timeout_ms,
            consent,
        } => run_async(
            actions::probe_saved_native(&paths, &id, revision, &host, port, timeout_ms, consent),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::Profiles { limit, after } => run_async(
            actions::profiles::profiles(&paths, limit, after.as_deref()),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::ProbeProfile {
            id,
            revision,
            consent,
        } => run_async(
            actions::profiles::probe_profile(&paths, &id, revision, consent),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::Endpoint { command } => match command {
            crate::commands::EndpointCommand::Start {
                id,
                revision,
                consent,
            } => run_async(
                actions::profile_endpoint::start(&paths, &id, revision, consent),
                cli.json,
            ),
        },
        #[cfg(target_os = "linux")]
        Command::DesktopProxy { command } => match command {
            crate::commands::DesktopProxyCommand::Status => run_async(
                async {
                    Ok::<_, crate::dto::ErrorResponse>(actions::desktop_proxy::status(&paths).await)
                },
                cli.json,
            ),
            crate::commands::DesktopProxyCommand::On {
                id,
                revision,
                consent,
            } => run_async(
                actions::desktop_proxy::enable(&paths, &id, revision, consent),
                cli.json,
            ),
            crate::commands::DesktopProxyCommand::Off { consent } => {
                run_async(actions::desktop_proxy::disable(&paths, consent), cli.json)
            }
        },
        #[cfg(target_os = "linux")]
        Command::Tun { command } => match command {
            crate::commands::TunCommand::Status => run_async(
                async {
                    Ok::<_, crate::dto::ErrorResponse>(actions::whole_device_tun::status().await)
                },
                cli.json,
            ),
            crate::commands::TunCommand::On {
                id,
                revision,
                route_mode,
                consent,
            } => run_async(
                actions::whole_device_tun::enable(&paths, &id, revision, &route_mode, consent),
                cli.json,
            ),
            crate::commands::TunCommand::Off { consent } => {
                run_async(actions::whole_device_tun::disable(consent), cli.json)
            }
        },
        #[cfg(target_os = "linux")]
        Command::AppLauncher { command } => match command {
            crate::commands::AppLauncherCommand::Status => {
                emit(actions::app_launcher::list_status(&paths), cli.json)
            }
            crate::commands::AppLauncherCommand::Install {
                app_id,
                profile,
                revision,
                follow_policy,
                electron,
                consent,
            } => emit(
                actions::app_launcher::install(
                    &paths,
                    &app_id,
                    profile.as_deref(),
                    revision,
                    follow_policy,
                    &electron,
                    consent,
                ),
                cli.json,
            ),
            crate::commands::AppLauncherCommand::SyncGroup {
                group_id,
                electron,
                consent,
            } => emit(
                actions::app_launcher::sync_group(&paths, &group_id, &electron, consent),
                cli.json,
            ),
            crate::commands::AppLauncherCommand::Remove { app_id, consent } => emit(
                actions::app_launcher::remove(&paths, &app_id, consent),
                cli.json,
            ),
        },
        #[cfg(target_os = "linux")]
        Command::AppLaunch {
            app_id,
            profile,
            revision,
            follow_policy,
            electron,
            consent,
            args,
        } => run_async(
            actions::app_launch::launch(
                &paths,
                &app_id,
                profile.as_deref(),
                revision,
                follow_policy,
                &electron,
                consent,
                &args,
            ),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::ProbeApp { app_id } => run_async(
            actions::app_probe::probe_application(&paths, &app_id),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::ResolveRecovery {
            request_id,
            selection,
        } => emit(
            actions::recovery::resolve_recovery(&request_id, &selection),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::Profile { command } => {
            emit(actions::profile_admin::run(&paths, command), cli.json)
        }
        #[cfg(target_os = "linux")]
        Command::ApplicationTraffic {
            pid,
            start_ticks,
            local_proxy_port,
            interval_ms,
        } => run_async(
            roxiproxy_core::providers::actions::observe_application_traffic(
                pid,
                start_ticks,
                local_proxy_port,
                interval_ms,
            ),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::TelegramTransport {
            local_proxy_port,
            dc,
            timeout_ms,
            consent,
        } => run_async(
            roxiproxy_core::providers::actions::probe_telegram_transport(
                local_proxy_port,
                dc,
                timeout_ms,
                consent,
            ),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::Application {
            command:
                crate::commands::ApplicationAdminCommand::Preflight {
                    input,
                    review_token,
                    consent,
                },
        } => run_async(
            actions::application_preflight::run(&paths, input.into(), &review_token, consent),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::Application { command } => {
            emit(actions::application_admin::run(&paths, command), cli.json)
        }
        #[cfg(target_os = "linux")]
        Command::Group { command } => emit(actions::group_admin::run(&paths, command), cli.json),
        #[cfg(target_os = "linux")]
        Command::Subscription { command } => {
            emit(actions::subscription_admin::run(&paths, command), cli.json)
        }
        #[cfg(target_os = "linux")]
        Command::Connections => run_async(actions::connections::connections(&paths), cli.json),
        #[cfg(target_os = "linux")]
        Command::StopConnection {
            instance_id,
            incarnation,
            profile_id,
            revision,
            consent,
        } => run_async(
            actions::connections::stop(
                &paths,
                roxiproxy_ipc::dto::ConnectionIdentity {
                    instance_id,
                    incarnation,
                    profile_id,
                    revision,
                },
                consent,
            ),
            cli.json,
        ),
        #[cfg(target_os = "linux")]
        Command::NativeDiagnostic { command } => {
            run_async(actions::native_diagnostics::run(&paths, command), cli.json)
        }
        #[cfg(target_os = "linux")]
        Command::Instances => run_async(actions::instances::instances(&paths), cli.json),
        #[cfg(target_os = "linux")]
        Command::StopInstance { id, consent } => {
            run_async(actions::instances::stop(&paths, &id, consent), cli.json)
        }
        #[cfg(target_os = "linux")]
        Command::Events { count, wait_ms } => {
            run_async(actions::read_events(&paths, count, wait_ms), cli.json)
        }
        #[cfg(target_os = "linux")]
        Command::Routing { command } => {
            emit(actions::routing_admin::run(&paths, command), cli.json)
        }
        #[cfg(target_os = "linux")]
        Command::Migrate { command } => emit(actions::migrate::run(&paths, command), cli.json),
    }
}

fn emit<T: Serialize, E: Into<ErrorResponse>>(result: Result<T, E>, json: bool) -> ExitCode {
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

#[cfg(target_os = "linux")]
fn run_async<T: Serialize, E: Into<ErrorResponse>>(
    future: impl std::future::Future<Output = Result<T, E>>,
    json: bool,
) -> ExitCode {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => emit(runtime.block_on(future), json),
        Err(_) => emit_error(
            ErrorResponse {
                code: "RUNTIME_INIT_FAILED",
                message: "Could not initialize async runtime".into(),
            },
            json,
            1,
        ),
    }
}
