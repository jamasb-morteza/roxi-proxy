use crate::commands::bootstrap::{BootstrapArgs, BootstrapCommand, ServiceAction};
use clap::Parser;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_installer::{
    actions::{
        ActivationOperation, activate_version, bootstrap_install_with_progress, discover_bootstrap,
        inspect_managed_service, manage_service, plan_installation, plan_maintenance,
        recover_activation, uninstall_core,
    },
    dto::ServiceOperation,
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
async fn execute(args: BootstrapArgs) -> Result<serde_json::Value, InstallError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(InstallError::InvalidPolicy);
    }
    let paths = AppPaths::discover()?;
    let install = InstallPaths::discover(&paths);
    match args.command {
        BootstrapCommand::Service { operation, consent } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = BootstrapPolicy::compiled()?;
            let operation = match operation {
                ServiceAction::Start => ServiceOperation::Start,
                ServiceAction::Stop => ServiceOperation::Stop,
                ServiceAction::Restart => ServiceOperation::Restart,
                ServiceAction::Enable => ServiceOperation::Enable,
                ServiceAction::Disable => ServiceOperation::Disable,
            };
            if matches!(
                operation,
                ServiceOperation::Start | ServiceOperation::Restart
            ) && roxiproxy_installer::adapters::pending_activation(&install.data)?
            {
                recover_activation(&paths, &install, &policy.trust).await?;
            }
            manage_service(&paths, &install, &policy, operation, consent)
                .await
                .map(|report| serde_json::json!(report))
        }
        BootstrapCommand::Uninstall { consent } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = BootstrapPolicy::compiled()?;
            Ok(serde_json::json!(
                uninstall_core(&paths, &install, &policy.trust, consent).await?
            ))
        }
        BootstrapCommand::Recover { consent } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = BootstrapPolicy::compiled()?;
            Ok(serde_json::json!(
                recover_activation(&paths, &install, &policy.trust).await?
            ))
        }
        BootstrapCommand::Status { bundle } => {
            let mut report = discover_bootstrap(&paths, &install).await?;
            let mut plan = None;
            let include_service = bundle.is_some();
            if report.can_install {
                match BootstrapPolicy::compiled() {
                    Ok(policy) => {
                        if let Some(bundle) = &bundle {
                            let candidate = plan_installation(bundle, &policy)?;
                            if candidate.source == "unavailable" {
                                report.can_install = false;
                                report.detail = candidate.detail;
                            }
                            plan = Some(candidate);
                        }
                    }
                    Err(error) => {
                        report.can_install = false;
                        report.detail = Some(error.code());
                    }
                }
            }
            let service = if include_service
                && matches!(
                    report.state,
                    roxiproxy_installer::dto::BootstrapState::Ready
                        | roxiproxy_installer::dto::BootstrapState::InstalledUnverified
                        | roxiproxy_installer::dto::BootstrapState::Unresponsive
                ) {
                let policy = BootstrapPolicy::compiled().ok();
                Some(inspect_managed_service(&paths, &install, report.state, policy.as_ref()).await)
            } else {
                None
            };
            let maintenance =
                if let (Some(bundle), Ok(policy)) = (&bundle, BootstrapPolicy::compiled()) {
                    Some(plan_maintenance(&paths, &install, report.state, &policy, bundle).await)
                } else {
                    None
                };
            let mut result = serde_json::json!(report);
            result["maintenance"] = serde_json::json!(maintenance);
            result["service"] = serde_json::json!(service);
            result["installation"] = serde_json::json!(plan);
            Ok(result)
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
                return Ok(serde_json::json!(report));
            }
            if !report.can_install {
                return Err(InstallError::BootstrapBlocked);
            }
            let policy = BootstrapPolicy::compiled()?;
            let mut report = bootstrap_install_with_progress(
                &paths,
                &install,
                &bundle,
                &policy,
                consent,
                offline,
                |stage| eprintln!("{}", serde_json::json!({"stage":stage})),
            )
            .await?;
            if report.state == roxiproxy_installer::dto::BootstrapState::Installed {
                eprintln!("{}", serde_json::json!({"stage":"starting_service"}));
                let service =
                    manage_service(&paths, &install, &policy, ServiceOperation::Start, consent)
                        .await?;
                eprintln!("{}", serde_json::json!({"stage":"enabling_service"}));
                manage_service(&paths, &install, &policy, ServiceOperation::Enable, consent)
                    .await?;
                eprintln!("{}", serde_json::json!({"stage":"service_ready"}));
                report.state = roxiproxy_installer::dto::BootstrapState::Ready;
                report.detail = Some("IPC_VERIFIED");
                report.core_version = service.version;
            }
            Ok(serde_json::json!(report))
        }
        BootstrapCommand::Update { bundle, consent } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = BootstrapPolicy::compiled()?;
            Ok(serde_json::json!(
                activate_version(
                    &paths,
                    &install,
                    &policy.trust,
                    ActivationOperation::Update(&bundle)
                )
                .await?
            ))
        }
        BootstrapCommand::Repair { bundle, consent } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = BootstrapPolicy::compiled()?;
            Ok(serde_json::json!(
                activate_version(
                    &paths,
                    &install,
                    &policy.trust,
                    ActivationOperation::Repair(&bundle)
                )
                .await?
            ))
        }
        BootstrapCommand::Rollback { version, consent } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let policy = BootstrapPolicy::compiled()?;
            let version = version.parse().map_err(|_| InstallError::InvalidPolicy)?;
            Ok(serde_json::json!(
                activate_version(
                    &paths,
                    &install,
                    &policy.trust,
                    ActivationOperation::Rollback(version)
                )
                .await?
            ))
        }
    }
}
