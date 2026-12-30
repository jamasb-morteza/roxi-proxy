use crate::commands::bootstrap::{BootstrapArgs, BootstrapCommand, EngineChoice, ServiceAction};
use clap::Parser;
use roxiproxy_core::paths::AppPaths;
use roxiproxy_installer::{
    actions::{
        ActivationOperation, InstallEvent, activate_version, bootstrap_install_with_events,
        discover_bootstrap, inspect_managed_service, manage_service, plan_installation,
        plan_maintenance, recover_activation, uninstall_core,
    },
    adapters::{OperationHistory, read_operation_history},
    dto::{BootstrapState, OperationKind, OperationPhase, ServiceOperation, TransferProgress},
    errors::InstallError,
    models::{BootstrapPolicy, InstallPaths},
    terminal::{
        actions::recovery_hint_for_code,
        adapters::TerminalRenderer,
        dto::{TerminalLogSeverity, TerminalOperationHeader, TerminalOutcomeSummary},
        models::{TerminalCapabilities, TerminalRenderOptions},
    },
};
use std::{
    io::{IsTerminal, Write},
    process::ExitCode,
};

enum OutputSink {
    Json,
    Human {
        renderer: Box<TerminalRenderer<std::io::Stdout>>,
        reused: bool,
    },
}

impl OutputSink {
    fn emit_diagnostic(&mut self, value: serde_json::Value) {
        if matches!(self, Self::Json) {
            let _ = writeln!(std::io::stderr().lock(), "{value}");
        }
    }

    fn emit_history_warning(&mut self) {
        match self {
            Self::Json => {
                self.emit_diagnostic(serde_json::json!({"history_warning":"HISTORY_UNAVAILABLE"}))
            }
            Self::Human { renderer, .. } => {
                renderer.record_log(
                    TerminalLogSeverity::Warning,
                    "HISTORY_UNAVAILABLE",
                    "Durable operation history is unavailable; continuing with verified state.",
                );
            }
        }
    }

    fn emit_stage(&mut self, history: &mut Option<OperationHistory>, stage: &'static str) {
        if let Some(writer) = history
            && let Some(phase) = OperationPhase::from_stage(stage)
        {
            writer.stage(phase);
        }
        match self {
            Self::Json => self.emit_diagnostic(serde_json::json!({"stage":stage})),
            Self::Human { renderer, .. } => renderer.on_stage(stage),
        }
    }

    fn emit_engine_stage(&mut self, history: &mut Option<OperationHistory>, stage: &'static str) {
        if let Some(writer) = history
            && let Some(phase) = OperationPhase::from_stage(stage)
        {
            writer.stage(phase);
        }
        match self {
            Self::Json => self.emit_diagnostic(serde_json::json!({"engine_stage":stage})),
            Self::Human { renderer, .. } => renderer.on_stage(stage),
        }
    }

    fn emit_transfer(&mut self, event: TransferProgress, json_key: &'static str) {
        match self {
            Self::Json => self.emit_diagnostic(serde_json::json!({ json_key: &event })),
            Self::Human { renderer, .. } => renderer.on_transfer(&event),
        }
    }

    fn mark_reused(&mut self, stage: &str, reason: &str) {
        if let Self::Human { renderer, reused } = self {
            *reused = true;
            renderer.on_stage_skipped(stage, reason);
        }
    }
}

fn engine_name(choice: EngineChoice) -> &'static str {
    match choice {
        EngineChoice::SingBox => "sing-box",
        EngineChoice::Xray => "xray",
    }
}

fn command_header(
    command: &BootstrapCommand,
) -> (TerminalOperationHeader, Vec<(&'static str, &'static str)>) {
    let policy_badge = if BootstrapPolicy::compiled().is_ok() {
        "Pinned build policy"
    } else {
        "Trust unconfigured"
    };
    let make = |component: String,
                operation: &str,
                version: Option<String>,
                source: Option<String>,
                trust_badge: &str| TerminalOperationHeader {
        component,
        operation: operation.to_string(),
        version,
        target: "linux-x86_64".to_string(),
        source,
        trust_badge: trust_badge.to_string(),
    };
    match command {
        BootstrapCommand::Install {
            bundle, offline, ..
        } => (
            make(
                "Core".to_string(),
                if *offline {
                    "Install signed offline Core"
                } else {
                    "Install signed Core"
                },
                BootstrapPolicy::compiled()
                    .ok()
                    .map(|p| p.trust.expected_version.to_string()),
                Some(bundle.display().to_string()),
                policy_badge,
            ),
            vec![
                ("discovering", "Checking existing Core"),
                ("verifying", "Verifying signature and checksums"),
                ("installing", "Publishing verified files"),
                ("starting_service", "Starting service and checking IPC"),
                ("enabling_service", "Enabling startup at login"),
                ("service_ready", "Service readiness confirmed"),
            ],
        ),
        BootstrapCommand::Status { bundle } => (
            make(
                "Core".to_string(),
                "Inspect Core status",
                None,
                bundle.as_ref().map(|p| p.display().to_string()),
                "Read-only inspection",
            ),
            vec![("status", "Checking Core status")],
        ),
        BootstrapCommand::Update { bundle, .. } => (
            make(
                "Core".to_string(),
                "Update Core",
                BootstrapPolicy::compiled()
                    .ok()
                    .map(|p| p.trust.expected_version.to_string()),
                Some(bundle.display().to_string()),
                policy_badge,
            ),
            vec![("applying_maintenance", "Applying verified maintenance")],
        ),
        BootstrapCommand::Repair { bundle, .. } => (
            make(
                "Core".to_string(),
                "Repair Core",
                BootstrapPolicy::compiled()
                    .ok()
                    .map(|p| p.trust.expected_version.to_string()),
                Some(bundle.display().to_string()),
                policy_badge,
            ),
            vec![("applying_maintenance", "Applying verified maintenance")],
        ),
        BootstrapCommand::Rollback { version, .. } => (
            make(
                "Core".to_string(),
                "Rollback Core",
                Some(version.clone()),
                Some("local-version-store".to_string()),
                policy_badge,
            ),
            vec![("applying_maintenance", "Applying verified maintenance")],
        ),
        BootstrapCommand::Recover { .. } => (
            make(
                "Core".to_string(),
                "Recover activation",
                None,
                Some("activation-journal".to_string()),
                policy_badge,
            ),
            vec![("recover", "Recovering interrupted activation")],
        ),
        BootstrapCommand::Uninstall { .. } => (
            make(
                "Core".to_string(),
                "Uninstall managed Core",
                None,
                None,
                policy_badge,
            ),
            vec![("uninstall", "Removing managed Core files")],
        ),
        BootstrapCommand::Service { .. } => (
            make(
                "Core".to_string(),
                "Manage Core service",
                None,
                Some("systemd --user".to_string()),
                policy_badge,
            ),
            vec![("starting_service", "Updating service state")],
        ),
        BootstrapCommand::EngineCatalog { bundle } => (
            make(
                "Engines".to_string(),
                "Inspect engine catalog",
                None,
                Some(bundle.display().to_string()),
                "Read-only inspection",
            ),
            vec![("engine_catalog", "Inspecting engine catalog")],
        ),
        BootstrapCommand::EnginePlan {
            engine,
            version,
            bundle,
        } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Plan engine install",
                Some(version.clone()),
                Some(bundle.display().to_string()),
                "Signed engine policy",
            ),
            vec![("engine_plan", "Checking engine release plan")],
        ),
        BootstrapCommand::EngineStatus { engine, version } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Inspect engine status",
                Some(version.clone()),
                None,
                "Read-only inspection",
            ),
            vec![("engine_status", "Checking engine status")],
        ),
        BootstrapCommand::EngineVersions { engine } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "List engine versions",
                None,
                None,
                "Read-only inspection",
            ),
            vec![("engine_versions", "Listing managed engine versions")],
        ),
        BootstrapCommand::EngineProbeVersion {
            engine, version, ..
        } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Probe engine version",
                Some(version.clone()),
                None,
                "Signed engine policy",
            ),
            vec![("engine_probe", "Probing engine version")],
        ),
        BootstrapCommand::EngineDownload {
            engine, version, ..
        } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Download and install engine",
                Some(version.clone()),
                Some("pinned-https".to_string()),
                "Signed engine policy",
            ),
            vec![
                ("downloading", "Downloading signed release"),
                ("verifying", "Verifying signature and checksums"),
                ("installing", "Publishing verified files"),
                ("installed", "Verified files installed"),
            ],
        ),
        BootstrapCommand::EngineInstall {
            engine,
            version,
            bundle,
            ..
        } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Install signed local engine",
                Some(version.clone()),
                Some(bundle.display().to_string()),
                "Signed engine policy",
            ),
            vec![
                ("verifying", "Verifying signature and checksums"),
                ("installing", "Publishing verified files"),
                ("installed", "Verified files installed"),
            ],
        ),
        BootstrapCommand::EngineRepair {
            engine,
            version,
            bundle,
            ..
        } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Repair engine version",
                Some(version.clone()),
                Some(bundle.display().to_string()),
                "Signed engine policy",
            ),
            vec![("applying_maintenance", "Applying verified maintenance")],
        ),
        BootstrapCommand::EngineSelect {
            engine, version, ..
        } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Select engine version",
                Some(version.clone()),
                None,
                "Signed engine policy",
            ),
            vec![("applying_maintenance", "Applying verified maintenance")],
        ),
        BootstrapCommand::EngineUnselect {
            engine, version, ..
        } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Unselect engine version",
                Some(version.clone()),
                None,
                "Signed engine policy",
            ),
            vec![("applying_maintenance", "Applying verified maintenance")],
        ),
        BootstrapCommand::EngineUninstall {
            engine, version, ..
        } => (
            make(
                format!("Engine ({})", engine_name(*engine)),
                "Remove engine version",
                Some(version.clone()),
                None,
                "Signed engine policy",
            ),
            vec![("applying_maintenance", "Applying verified maintenance")],
        ),
    }
}

pub async fn run() -> ExitCode {
    let args = BootstrapArgs::parse();
    let mut sink = if args.human {
        let opts = TerminalRenderOptions {
            human: true,
            show_logs: args.logs,
            no_color: args.no_color,
            ascii_only: args.ascii,
            width_override: args.width,
        };
        let caps = TerminalCapabilities::detect_from_env(std::io::stdout().is_terminal(), &opts);
        let mut renderer = Box::new(TerminalRenderer::new(
            std::io::stdout(),
            caps,
            opts.show_logs,
        ));
        let (header, stages) = command_header(&args.command);
        renderer.render_header(&header);
        renderer.init_stages(&stages);
        OutputSink::Human {
            renderer,
            reused: false,
        }
    } else {
        OutputSink::Json
    };

    let mut history = None;
    let result = execute(args.command, &mut history, &mut sink).await;
    if let Some(history) = history {
        history.finish(result.as_ref().err().map(InstallError::code));
    }

    match (result, sink) {
        (Ok(report), OutputSink::Json) => {
            println!("{}", serde_json::json!({"ok":true,"data":report}));
            ExitCode::SUCCESS
        }
        (Err(error), OutputSink::Json) => {
            println!(
                "{}",
                serde_json::json!({"ok":false,"error":{"code":error.code(),"message":error.to_string()}})
            );
            ExitCode::FAILURE
        }
        (
            Ok(report),
            OutputSink::Human {
                mut renderer,
                reused,
            },
        ) => {
            let version = report
                .get("core_version")
                .or_else(|| report.get("version"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let detail = report
                .get("detail")
                .or_else(|| report.get("state"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let headline = if reused {
                "Compatible Core already installed and ready".to_string()
            } else if let Some(state) = report.get("state").and_then(|v| v.as_str()) {
                format!("Operation completed ({state})")
            } else {
                "Operation completed".to_string()
            };
            renderer.render_summary(&TerminalOutcomeSummary {
                succeeded: true,
                reused,
                headline,
                version,
                detail,
                error_code: None,
                recovery_hint: None,
                next_step: Some(
                    "Run `roxiproxy-bootstrap --human status` to inspect current Core state."
                        .to_string(),
                ),
            });
            ExitCode::SUCCESS
        }
        (Err(error), OutputSink::Human { mut renderer, .. }) => {
            let code = error.code();
            renderer.record_log(TerminalLogSeverity::Error, code, &error.to_string());
            renderer.render_summary(&TerminalOutcomeSummary {
                succeeded: false,
                reused: false,
                headline: error.to_string(),
                version: None,
                detail: None,
                error_code: Some(code.to_string()),
                recovery_hint: Some(recovery_hint_for_code(code).to_string()),
                next_step: None,
            });
            ExitCode::FAILURE
        }
    }
}

fn begin_history(
    paths: &AppPaths,
    history: &mut Option<OperationHistory>,
    sink: &mut OutputSink,
    kind: OperationKind,
    version: Option<String>,
) -> Result<(), InstallError> {
    match OperationHistory::begin(paths.state_dir(), kind, version) {
        Ok(writer) => *history = Some(writer),
        Err(InstallError::Busy) => return Err(InstallError::Busy),
        Err(_) => sink.emit_history_warning(),
    }
    Ok(())
}

fn begin_maintenance(
    paths: &AppPaths,
    history: &mut Option<OperationHistory>,
    sink: &mut OutputSink,
    kind: OperationKind,
    version: Option<String>,
) -> Result<(), InstallError> {
    begin_history(paths, history, sink, kind, version)?;
    if let Some(writer) = history {
        writer.stage(OperationPhase::ApplyingMaintenance);
    }
    Ok(())
}

fn begin_engine_history(
    paths: &AppPaths,
    history: &mut Option<OperationHistory>,
    sink: &mut OutputSink,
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
        Err(_) => sink.emit_history_warning(),
    }
    Ok(())
}

async fn execute(
    command: BootstrapCommand,
    history: &mut Option<OperationHistory>,
    sink: &mut OutputSink,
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
    match command {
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
            begin_engine_history(&paths, history, sink, &trust, OperationKind::Select)?;
            sink.emit_engine_stage(history, "applying_maintenance");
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
            begin_engine_history(&paths, history, sink, &trust, OperationKind::Unselect)?;
            sink.emit_engine_stage(history, "applying_maintenance");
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
            begin_engine_history(&paths, history, sink, &trust, OperationKind::Uninstall)?;
            sink.emit_engine_stage(history, "applying_maintenance");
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
            begin_engine_history(&paths, history, sink, &trust, OperationKind::Repair)?;
            sink.emit_engine_stage(history, "applying_maintenance");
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
            begin_engine_history(&paths, history, sink, &trust, OperationKind::Install)?;
            Ok(serde_json::json!(install_engine_online(
                &paths.providers_dir(),
                &base,
                &trust,
                consent,
                |event| match event {
                    EngineInstallEvent::Stage(stage) => sink.emit_engine_stage(history, stage),
                    EngineInstallEvent::Transfer(event) => {
                        sink.emit_transfer(event.clone(), "engine_transfer");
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
            begin_engine_history(&paths, history, sink, &trust, OperationKind::Install)?;
            Ok(serde_json::json!(
                roxiproxy_installer::engines::actions::install_engine(
                    &paths.providers_dir(),
                    &bundle,
                    &trust,
                    consent,
                    |stage| sink.emit_engine_stage(history, stage)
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
            begin_maintenance(&paths, history, sink, OperationKind::Recover, None)?;
            Ok(serde_json::json!(
                recover_activation(&paths, &install, &policy.trust).await?
            ))
        }
        BootstrapCommand::Status { bundle } => {
            sink.emit_stage(history, "status");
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
                    BootstrapState::Ready
                        | BootstrapState::InstalledUnverified
                        | BootstrapState::Unresponsive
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
            sink.emit_stage(history, "discovering");
            let report = discover_bootstrap(&paths, &install).await?;
            if report.state == BootstrapState::Ready {
                sink.mark_reused("installing", "Compatible Core already installed");
                sink.mark_reused("starting_service", "Service already running and verified");
                return Ok(serde_json::json!(report));
            }
            if !report.can_install {
                return Err(InstallError::BootstrapBlocked);
            }
            let policy = BootstrapPolicy::compiled()?;
            begin_history(
                &paths,
                history,
                sink,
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
                    InstallEvent::Stage(stage) => sink.emit_stage(history, stage),
                    InstallEvent::Transfer(event) => {
                        sink.emit_transfer(event.clone(), "transfer");
                        if let Some(writer) = history {
                            writer.transfer(event);
                        }
                    }
                },
            )
            .await?;
            if report.state == BootstrapState::Installed {
                sink.emit_stage(history, "starting_service");
                let service =
                    manage_service(&paths, &install, &policy, ServiceOperation::Start, consent)
                        .await?;
                sink.emit_stage(history, "enabling_service");
                manage_service(&paths, &install, &policy, ServiceOperation::Enable, consent)
                    .await?;
                sink.emit_stage(history, "service_ready");
                report.state = BootstrapState::Ready;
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
                sink,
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
                sink,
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
                sink,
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
