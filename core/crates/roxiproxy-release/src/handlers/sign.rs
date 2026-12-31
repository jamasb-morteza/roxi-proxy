use crate::commands::sign::{SignArgs, SignCommand};
use clap::Parser;
use roxiproxy_release::{
    actions::{
        generate_signing_keypair, sign_core_release, sign_engine_release,
        sign_network_helper_release,
    },
    errors::ReleaseError,
    models::EngineKind,
};
use std::process::ExitCode;

pub fn run() -> ExitCode {
    let args = SignArgs::parse();
    let result = match args.command {
        SignCommand::Keygen {
            private_key_out,
            public_key_out,
        } => generate_signing_keypair(&private_key_out, &public_key_out)
            .map(|report| serde_json::json!(report)),
        SignCommand::Core {
            cli_bin,
            daemon_bin,
            output_dir,
            private_key,
            version,
        } => semver::Version::parse(&version)
            .map_err(|_| ReleaseError::VersionMismatch)
            .and_then(|v| sign_core_release(&cli_bin, &daemon_bin, &output_dir, &private_key, &v))
            .map(|report| serde_json::json!(report)),
        SignCommand::NetworkHelper {
            helper_bin,
            output_dir,
            private_key,
            version,
            helper_ipc_version,
        } => semver::Version::parse(&version)
            .map_err(|_| ReleaseError::VersionMismatch)
            .and_then(|v| {
                sign_network_helper_release(
                    &helper_bin,
                    &output_dir,
                    &private_key,
                    &v,
                    helper_ipc_version,
                )
            })
            .map(|report| serde_json::json!(report)),
        SignCommand::Engine {
            engine,
            engine_bin,
            output_dir,
            private_key,
            version,
        } => {
            let kind = match engine.as_str() {
                "sing-box" => EngineKind::SingBox,
                "xray" => EngineKind::Xray,
                _ => {
                    return {
                        println!(
                            "{}",
                            serde_json::json!({
                                "ok": false,
                                "error": {
                                    "code": "INVALID_ARTIFACT",
                                    "message": "engine must be sing-box or xray",
                                }
                            })
                        );
                        ExitCode::FAILURE
                    };
                }
            };
            semver::Version::parse(&version)
                .map_err(|_| ReleaseError::VersionMismatch)
                .and_then(|v| sign_engine_release(kind, &engine_bin, &output_dir, &private_key, &v))
                .map(|report| serde_json::json!(report))
        }
    };

    match result {
        Ok(data) => {
            println!("{}", serde_json::json!({ "ok": true, "data": data }));
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "error": {
                        "code": error.code(),
                        "message": error.to_string(),
                    }
                })
            );
            ExitCode::FAILURE
        }
    }
}
