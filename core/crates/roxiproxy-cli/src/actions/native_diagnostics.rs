use crate::{commands::NativeDiagnosticCommand, dto::ErrorResponse};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_ipc::{
    adapters,
    dto::{ConnectionIdentity, DiagnosticTarget, RemoteErrorCode, StartNativeDiagnostic},
    errors::IpcError,
};
use serde::Serialize;

fn error(e: IpcError) -> ErrorResponse {
    ErrorResponse {
        code: match e {
            IpcError::Remote(RemoteErrorCode::ConsentRequired) => "CONSENT_REQUIRED",
            IpcError::Remote(RemoteErrorCode::InstanceNotFound) => "INSTANCE_NOT_FOUND",
            IpcError::Remote(RemoteErrorCode::ConnectionIdentityMismatch) => {
                "CONNECTION_IDENTITY_MISMATCH"
            }
            IpcError::Remote(RemoteErrorCode::IncompatibleVersion) => {
                "DIAGNOSTIC_PROTOCOL_UNSUPPORTED"
            }
            IpcError::Remote(RemoteErrorCode::DiagnosticProfileUnavailable) => {
                "DIAGNOSTIC_PROFILE_UNAVAILABLE"
            }
            IpcError::Remote(RemoteErrorCode::DiagnosticDuplicate) => "DIAGNOSTIC_DUPLICATE",
            IpcError::Remote(RemoteErrorCode::DiagnosticCapacity) => "DIAGNOSTIC_CAPACITY",
            IpcError::Remote(RemoteErrorCode::DiagnosticBusy) => "DIAGNOSTIC_BUSY",
            IpcError::Remote(RemoteErrorCode::DiagnosticNotReady) => "DIAGNOSTIC_NOT_READY",
            IpcError::Remote(RemoteErrorCode::DiagnosticStartFailed) => "DIAGNOSTIC_START_FAILED",
            _ => "DIAGNOSTIC_IPC_ERROR",
        },
        message: "Native diagnostic operation could not be confirmed".into(),
    }
}
fn consent_check(consent: bool) -> Result<(), ErrorResponse> {
    if !consent {
        return Err(error(IpcError::Remote(RemoteErrorCode::ConsentRequired)));
    }
    Ok(())
}
fn invalid() -> ErrorResponse {
    ErrorResponse {
        code: "INVALID_DIAGNOSTIC_ARGUMENTS",
        message: "Invalid diagnostic identity or target".into(),
    }
}
#[derive(Serialize)]
#[serde(untagged)]
pub enum DiagnosticResponse {
    List(Vec<roxiproxy_ipc::dto::NativeDiagnosticInfo>),
    Monitor(Box<roxiproxy_ipc::dto::MonitorStatus>),
    Group(Box<roxiproxy_ipc::dto::GroupProbeReport>),
    MonitorSet {
        identity: ConnectionIdentity,
        interval_seconds: Option<u32>,
    },
    Started(roxiproxy_ipc::dto::NativeDiagnosticInfo),
    Accepted {
        identity: ConnectionIdentity,
        state: &'static str,
    },
}
pub async fn run(
    paths: &AppPaths,
    command: NativeDiagnosticCommand,
) -> Result<DiagnosticResponse, ErrorResponse> {
    use NativeDiagnosticCommand::*;
    let stop = matches!(&command, Stop { .. });
    match command {
        MonitorStatus => {
            let (path, deadline) = super::instances::endpoint(paths)?;
            Ok(DiagnosticResponse::Monitor(Box::new(
                adapters::monitor_status(&path, deadline)
                    .await
                    .map_err(error)?,
            )))
        }
        MonitorEnable {
            identity,
            interval_seconds,
            consent,
        } => set_monitor(paths, identity, Some(interval_seconds), consent).await,
        MonitorDisable { identity, consent } => set_monitor(paths, identity, None, consent).await,
        ProbeGroup {
            group_id,
            revision,
            consent,
        } => {
            consent_check(consent)?;
            let (path, deadline) = super::instances::endpoint(paths)?;
            Ok(DiagnosticResponse::Group(Box::new(
                adapters::probe_group(&path, deadline, &group_id, revision, consent)
                    .await
                    .map_err(error)?,
            )))
        }
        List => {
            let (path, deadline) = super::instances::endpoint(paths)?;
            Ok(DiagnosticResponse::List(
                adapters::list_native_diagnostics(&path, deadline)
                    .await
                    .map_err(error)?,
            ))
        }
        Start {
            instance_id,
            profile_id,
            revision,
            host,
            port,
            consent,
        } => {
            consent_check(consent)?;
            let request = StartNativeDiagnostic {
                instance_id,
                profile_id,
                revision,
                target: DiagnosticTarget { host, port },
            };
            if !request.valid() {
                return Err(invalid());
            }
            let (path, deadline) = super::instances::endpoint(paths)?;
            Ok(DiagnosticResponse::Started(
                adapters::start_native_diagnostic(&path, deadline, &request, consent)
                    .await
                    .map_err(error)?,
            ))
        }
        Probe { identity, consent } | Stop { identity, consent } => {
            consent_check(consent)?;
            let identity = ConnectionIdentity {
                instance_id: identity.instance_id,
                incarnation: identity.incarnation,
                profile_id: identity.profile_id,
                revision: identity.revision,
            };
            if !identity.valid() {
                return Err(invalid());
            }
            let (path, deadline) = super::instances::endpoint(paths)?;
            if stop {
                adapters::stop_native_diagnostic(&path, deadline, &identity, consent)
                    .await
                    .map_err(error)?;
            } else {
                adapters::probe_native_diagnostic(&path, deadline, &identity, consent)
                    .await
                    .map_err(error)?;
            }
            Ok(DiagnosticResponse::Accepted {
                identity,
                state: if stop {
                    "stop_accepted"
                } else {
                    "probe_accepted"
                },
            })
        }
    }
}

async fn set_monitor(
    paths: &AppPaths,
    args: crate::commands::DiagnosticIdentityArgs,
    interval: Option<u32>,
    consent: bool,
) -> Result<DiagnosticResponse, ErrorResponse> {
    consent_check(consent)?;
    let identity = ConnectionIdentity {
        instance_id: args.instance_id,
        incarnation: args.incarnation,
        profile_id: args.profile_id,
        revision: args.revision,
    };
    if !identity.valid() {
        return Err(invalid());
    }
    let (path, deadline) = super::instances::endpoint(paths)?;
    adapters::set_monitor(&path, deadline, &identity, interval, consent)
        .await
        .map_err(error)?;
    Ok(DiagnosticResponse::MonitorSet {
        identity,
        interval_seconds: interval,
    })
}
