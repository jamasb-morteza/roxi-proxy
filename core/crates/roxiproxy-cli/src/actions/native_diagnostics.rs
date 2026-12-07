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
