use crate::commands::InstallArgs;
use clap::Parser;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_installer::{
    actions::install_core,
    dto::InstallReport,
    errors::InstallError,
    models::InstallPaths,
    terminal::{
        actions::recovery_hint_for_code,
        adapters::TerminalRenderer,
        dto::{TerminalLogSeverity, TerminalOperationHeader, TerminalOutcomeSummary},
        models::{TerminalCapabilities, TerminalRenderOptions},
    },
};
use roxiproxy_release::{
    actions::verify_release, adapters::read_bounded, errors::ReleaseError, models::TrustPolicy,
};
use std::{io::IsTerminal, process::ExitCode};

pub fn run() -> ExitCode {
    let args = InstallArgs::parse();
    if !args.human {
        return match install(&args) {
            Ok(report) => {
                println!("{}", serde_json::json!({"ok":true,"data":report}));
                ExitCode::SUCCESS
            }
            Err(error) => {
                println!(
                    "{}",
                    serde_json::json!({"ok":false,"error":{"code":error.code(),"message":error.to_string()}})
                );
                ExitCode::FAILURE
            }
        };
    }

    let opts = TerminalRenderOptions {
        human: true,
        show_logs: args.logs,
        no_color: args.no_color,
        ascii_only: args.ascii,
        width_override: args.width,
    };
    let caps = TerminalCapabilities::detect_from_env(std::io::stdout().is_terminal(), &opts);
    let mut renderer = TerminalRenderer::new(std::io::stdout(), caps, opts.show_logs);
    renderer.render_header(&TerminalOperationHeader {
        component: "Core".to_string(),
        operation: "Install signed offline release".to_string(),
        version: Some(args.version.clone()),
        target: "linux-x86_64".to_string(),
        source: Some(args.directory.display().to_string()),
        trust_badge: "Explicit Ed25519 key".to_string(),
    });
    renderer.init_stages(&[
        ("verifying", "Verifying signature and checksums"),
        ("installing", "Publishing verified files"),
        ("installed", "Verified files installed"),
    ]);

    match install_with_renderer(&args, &mut renderer) {
        Ok(report) => {
            renderer.render_summary(&TerminalOutcomeSummary {
                succeeded: true,
                reused: false,
                headline: "Signed Core files installed".to_string(),
                version: Some(report.version),
                detail: Some("FILES_INSTALLED_ONLY".to_string()),
                error_code: None,
                recovery_hint: None,
                next_step: Some(
                    "Service startup is separate; check `roxiproxy-bootstrap --human status`."
                        .to_string(),
                ),
            });
            ExitCode::SUCCESS
        }
        Err(error) => {
            let code = error.code();
            renderer.record_log(TerminalLogSeverity::Error, code, &error.to_string());
            renderer.render_summary(&TerminalOutcomeSummary {
                succeeded: false,
                reused: false,
                headline: error.to_string(),
                version: Some(args.version.clone()),
                detail: None,
                error_code: Some(code.to_string()),
                recovery_hint: Some(recovery_hint_for_code(code).to_string()),
                next_step: None,
            });
            ExitCode::FAILURE
        }
    }
}

fn install(args: &InstallArgs) -> Result<InstallReport, InstallError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(ReleaseError::TargetMismatch.into());
    }
    let key = read_bounded(&args.trusted_public_key, 64)?;
    let public_key = hex::decode(key)
        .map_err(|_| ReleaseError::InvalidEncoding)?
        .try_into()
        .map_err(|_| ReleaseError::InvalidEncoding)?;
    let expected_version =
        semver::Version::parse(&args.version).map_err(|_| ReleaseError::VersionMismatch)?;
    let policy = TrustPolicy {
        public_key,
        expected_version,
        expected_target: "linux-x86_64".into(),
        ipc_min: 1,
        ipc_max: 2,
    };
    let release = verify_release(&args.directory, &policy)?;
    install_core(&InstallPaths::discover(&AppPaths::discover()?), &release)
}

fn install_with_renderer(
    args: &InstallArgs,
    renderer: &mut TerminalRenderer<std::io::Stdout>,
) -> Result<InstallReport, InstallError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(ReleaseError::TargetMismatch.into());
    }
    renderer.on_stage("verifying");
    let key = read_bounded(&args.trusted_public_key, 64)?;
    let public_key = hex::decode(key)
        .map_err(|_| ReleaseError::InvalidEncoding)?
        .try_into()
        .map_err(|_| ReleaseError::InvalidEncoding)?;
    let expected_version =
        semver::Version::parse(&args.version).map_err(|_| ReleaseError::VersionMismatch)?;
    let policy = TrustPolicy {
        public_key,
        expected_version,
        expected_target: "linux-x86_64".into(),
        ipc_min: 1,
        ipc_max: 2,
    };
    let release = verify_release(&args.directory, &policy)?;
    renderer.on_stage("installing");
    let report = install_core(&InstallPaths::discover(&AppPaths::discover()?), &release)?;
    renderer.on_stage("installed");
    Ok(report)
}
