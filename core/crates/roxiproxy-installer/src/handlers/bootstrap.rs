use crate::commands::bootstrap::{BootstrapArgs, BootstrapCommand};
use clap::Parser;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_installer::{
    actions::{bootstrap_install_with_progress, discover_bootstrap},
    dto::BootstrapReport,
    errors::InstallError,
    models::{BootstrapPolicy, InstallPaths},
};
use std::process::ExitCode;

pub async fn run() -> ExitCode {
    let args = BootstrapArgs::parse();
    match execute(args).await {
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
    }
}
async fn execute(args: BootstrapArgs) -> Result<BootstrapReport, InstallError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(InstallError::InvalidPolicy);
    }
    let paths = AppPaths::discover()?;
    let install = InstallPaths::discover(&paths);
    match args.command {
        BootstrapCommand::Status => {
            let mut report = discover_bootstrap(&paths, &install).await?;
            if report.can_install && BootstrapPolicy::compiled().is_err() {
                report.can_install = false;
                report.detail = Some("TRUST_NOT_CONFIGURED");
            }
            Ok(report)
        }
        BootstrapCommand::Install {
            bundle,
            consent,
            offline,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let report = discover_bootstrap(&paths, &install).await?;
            if report.state == roxiproxy_installer::dto::BootstrapState::Ready {
                return Ok(report);
            }
            if !report.can_install {
                return Err(InstallError::BootstrapBlocked);
            }
            let policy = BootstrapPolicy::compiled()?;
            bootstrap_install_with_progress(
                &paths,
                &install,
                &bundle,
                &policy,
                consent,
                offline,
                |stage| eprintln!("{}", serde_json::json!({"stage":stage})),
            )
            .await
        }
    }
}
