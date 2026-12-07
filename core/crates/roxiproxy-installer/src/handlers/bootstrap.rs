use crate::commands::bootstrap::{BootstrapArgs, BootstrapCommand, ServiceAction};
use clap::Parser;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_installer::{
    actions::{
        ActivationOperation, InstallEvent, activate_version, bootstrap_install_with_events,
        discover_bootstrap, inspect_managed_service, manage_service, plan_installation,
        plan_maintenance, recover_activation, uninstall_core,
    },
    adapters::{OperationHistory, read_operation_history},
    dto::{OperationKind, OperationPhase, ServiceOperation},
    errors::InstallError,
    models::{BootstrapPolicy, InstallPaths},
};
use std::{io::Write, process::ExitCode};

pub async fn run() -> ExitCode {
    let args = BootstrapArgs::parse();
    let mut history = None;
    let result = execute(args, &mut history).await;
    if let Some(history) = history {
        history.finish(result.as_ref().err().map(InstallError::code));
    }
    match result {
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
// A closed diagnostic consumer must not panic the installer. The activation
// transaction and durable history, not stderr delivery, govern mutation safety.
fn emit_diagnostic(value: serde_json::Value) {
    let _ = writeln!(std::io::stderr().lock(), "{}", value);
}
fn begin_history(
    paths: &AppPaths,
    history: &mut Option<OperationHistory>,
    kind: OperationKind,
    version: Option<String>,
) -> Result<(), InstallError> {
    match OperationHistory::begin(paths.state_dir(), kind, version) {
        Ok(writer) => *history = Some(writer),
        Err(InstallError::Busy) => return Err(InstallError::Busy),
        Err(_) => emit_diagnostic(serde_json::json!({"history_warning":"HISTORY_UNAVAILABLE"})),
    }
    Ok(())
}
fn emit_stage(history: &mut Option<OperationHistory>, stage: &'static str) {
    if let Some(writer) = history
        && let Some(phase) = OperationPhase::from_stage(stage)
    {
        writer.stage(phase);
    }
    emit_diagnostic(serde_json::json!({"stage":stage}));
}
fn begin_maintenance(
    paths: &AppPaths,
    history: &mut Option<OperationHistory>,
    kind: OperationKind,
    version: Option<String>,
) -> Result<(), InstallError> {
    begin_history(paths, history, kind, version)?;
    if let Some(writer) = history {
        writer.stage(OperationPhase::ApplyingMaintenance);
    }
    Ok(())
}
fn begin_engine_history(
    paths: &AppPaths,
    history: &mut Option<OperationHistory>,
    trust: &roxiproxy_release::models::EngineTrust,
    kind: OperationKind,
) -> Result<(), InstallError> {
    let state = paths
        .state_dir()
        .join("engine-history")
        .join(trust.engine.name());
    match OperationHistory::begin(&state, kind, Some(trust.version.to_string())) {
        Ok(writer) => *history = Some(writer),
        Err(InstallError::Busy) => return Err(InstallError::Busy),
        Err(_) => emit_diagnostic(serde_json::json!({"history_warning":"HISTORY_UNAVAILABLE"})),
    }
    Ok(())
}
fn engine_stage(history: &mut Option<OperationHistory>, stage: &'static str) {
    if let Some(writer) = history
        && let Some(phase) = OperationPhase::from_stage(stage)
    {
        writer.stage(phase);
    }
    emit_diagnostic(serde_json::json!({"engine_stage":stage}));
}
async fn execute(
    args: BootstrapArgs,
    history: &mut Option<OperationHistory>,
) -> Result<serde_json::Value, InstallError> {
    if !cfg!(target_arch = "x86_64") {
        return Err(InstallError::InvalidPolicy);
    }
    let paths = AppPaths::discover()?;
    let install = InstallPaths::discover(&paths);
    use roxiproxy_installer::engines::{
        actions::{
            EngineInstallEvent, VersionOperation, install_engine_online, list_versions,
            manage_version, repair_engine,
        },
        models::{compiled_engine_url, engine_policy},
    };
    match args.command {
        BootstrapCommand::EngineProbeVersion {
            engine,
            version,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let trust = engine_policy(engine.into(), &version)?;
            Ok(serde_json::json!(
                roxiproxy_installer::engines::actions::probe_engine_version(
                    &paths.providers_dir(),
                    &trust,
                    consent
                )
                .await?
            ))
        }
        BootstrapCommand::EngineVersions { engine } => {
            let trust = engine_policy(engine.into(), "0.0.0")?;
            let mut result = serde_json::json!(list_versions(
                &paths.providers_dir(),
                trust.engine,
                trust.public_key
            )?);
            result["operation_history"] = serde_json::json!(
                read_operation_history(
                    &paths
                        .state_dir()
                        .join("engine-history")
                        .join(trust.engine.name())
                )
                .ok()
            );
            Ok(result)
        }
        BootstrapCommand::EngineSelect {
            engine,
            version,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let trust = engine_policy(engine.into(), &version)?;
            begin_engine_history(&paths, history, &trust, OperationKind::Select)?;
            engine_stage(history, "applying_maintenance");
            Ok(serde_json::json!(manage_version(
                &paths.providers_dir(),
                &trust,
                VersionOperation::Select,
                consent
            )?))
        }
        BootstrapCommand::EngineUnselect {
            engine,
            version,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let trust = engine_policy(engine.into(), &version)?;
            begin_engine_history(&paths, history, &trust, OperationKind::Unselect)?;
            engine_stage(history, "applying_maintenance");
            Ok(serde_json::json!(manage_version(
                &paths.providers_dir(),
                &trust,
                VersionOperation::Unselect,
                consent
            )?))
        }
        BootstrapCommand::EngineUninstall {
            engine,
            version,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let trust = engine_policy(engine.into(), &version)?;
            begin_engine_history(&paths, history, &trust, OperationKind::Uninstall)?;
            engine_stage(history, "applying_maintenance");
            Ok(serde_json::json!(manage_version(
                &paths.providers_dir(),
                &trust,
                VersionOperation::Uninstall,
                consent
            )?))
        }
        BootstrapCommand::EngineRepair {
            engine,
            version,
            bundle,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let trust = engine_policy(engine.into(), &version)?;
            begin_engine_history(&paths, history, &trust, OperationKind::Repair)?;
            engine_stage(history, "applying_maintenance");
            Ok(serde_json::json!(repair_engine(
                &paths.providers_dir(),
                &bundle,
                &trust,
                consent
            )?))
        }
        BootstrapCommand::EngineDownload {
            engine,
            version,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let trust = engine_policy(engine.into(), &version)?;
            let base = compiled_engine_url(&trust)?;
            begin_engine_history(&paths, history, &trust, OperationKind::Install)?;
            Ok(serde_json::json!(install_engine_online(
                &paths.providers_dir(),
                &base,
                &trust,
                consent,
                |event| match event {
                    EngineInstallEvent::Stage(stage) => engine_stage(history, stage),
                    EngineInstallEvent::Transfer(event) => {
                        emit_diagnostic(serde_json::json!({"engine_transfer":&event}));
                        if let Some(writer) = history {
                            writer.transfer(event);
                        }
                    }
                }
            )?))
        }
        BootstrapCommand::EngineCatalog { bundle } => Ok(serde_json::json!(
            roxiproxy_installer::engines::actions::engine_catalog(&paths, &bundle).await
        )),
        BootstrapCommand::EnginePlan {
            engine,
            version,
            bundle,
        } => {
            use roxiproxy_installer::engines::{actions::plan_engine, models::engine_policy};
            Ok(serde_json::json!(plan_engine(
                &paths.providers_dir(),
                &bundle,
                &engine_policy(engine.into(), &version)?
            )?))
        }
        BootstrapCommand::EngineStatus { engine, version } => {
            use roxiproxy_installer::engines::{actions::inspect_engine, models::engine_policy};
            Ok(serde_json::json!(inspect_engine(
                &paths.providers_dir(),
                &engine_policy(engine.into(), &version)?
            )?))
        }
        BootstrapCommand::EngineInstall {
            engine,
            version,
            bundle,
            consent,
        } => {
            if !consent {
                return Err(InstallError::ConsentRequired);
            }
            let trust = engine_policy(engine.into(), &version)?;
            begin_engine_history(&paths, history, &trust, OperationKind::Install)?;
            Ok(serde_json::json!(
                roxiproxy_installer::engines::actions::install_engine(
                    &paths.providers_dir(),
                    &bundle,
                    &trust,
                    consent,
                    |stage| engine_stage(history, stage)
                )?
            ))
        }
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
            begin_maintenance(&paths, history, OperationKind::Recover, None)?;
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
            if include_service {
                result["operation_history"] =
                    serde_json::json!(read_operation_history(paths.state_dir()).ok());
            }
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
            begin_history(
                &paths,
                history,
                OperationKind::Install,
                Some(policy.trust.expected_version.to_string()),
            )?;
            let mut report = bootstrap_install_with_events(
                &paths,
                &install,
                &bundle,
                &policy,
                consent,
                offline,
                |event| match event {
                    InstallEvent::Stage(stage) => emit_stage(history, stage),
                    InstallEvent::Transfer(event) => {
                        emit_diagnostic(serde_json::json!({"transfer":&event}));
                        if let Some(writer) = history {
                            writer.transfer(event);
                        }
                    }
                },
            )
            .await?;
            if report.state == roxiproxy_installer::dto::BootstrapState::Installed {
                emit_stage(history, "starting_service");
                let service =
                    manage_service(&paths, &install, &policy, ServiceOperation::Start, consent)
                        .await?;
                emit_stage(history, "enabling_service");
                manage_service(&paths, &install, &policy, ServiceOperation::Enable, consent)
                    .await?;
                emit_stage(history, "service_ready");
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
            begin_maintenance(
                &paths,
                history,
                OperationKind::Update,
                Some(policy.trust.expected_version.to_string()),
            )?;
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
            begin_maintenance(
                &paths,
                history,
                OperationKind::Repair,
                Some(policy.trust.expected_version.to_string()),
            )?;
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
            let version: semver::Version =
                version.parse().map_err(|_| InstallError::InvalidPolicy)?;
            begin_maintenance(
                &paths,
                history,
                OperationKind::Rollback,
                Some(version.to_string()),
            )?;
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
