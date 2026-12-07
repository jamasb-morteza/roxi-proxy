use super::unix_client::{connect, exchange};
use crate::{
    NATIVE_DIAGNOSTIC_PROTOCOL_VERSION,
    dto::{
        Capability, ConnectionIdentity, DiagnosticHealth, DiagnosticTarget, Method,
        NativeDiagnosticInfo, RemoteErrorCode, Reply, Request, StartNativeDiagnostic,
    },
    errors::IpcError,
};
use std::{path::Path, time::Duration};
use tokio::time::timeout;

async fn command(path: &Path, deadline: Duration, body: Method) -> Result<Reply, IpcError> {
    timeout(deadline, async {
        let (mut stream, peer) = connect(
            path,
            NATIVE_DIAGNOSTIC_PROTOCOL_VERSION,
            NATIVE_DIAGNOSTIC_PROTOCOL_VERSION,
            deadline,
        )
        .await?;
        if !peer.capabilities.contains(&Capability::NativeDiagnostics) {
            return Err(IpcError::UnexpectedResponse);
        }
        exchange(
            &mut stream,
            &Request {
                id: 2,
                version: peer.version,
                body,
            },
            deadline,
        )
        .await
    })
    .await
    .map_err(|_| IpcError::Timeout)?
}
pub async fn list_native_diagnostics(
    path: &Path,
    deadline: Duration,
) -> Result<Vec<NativeDiagnosticInfo>, IpcError> {
    match command(path, deadline, Method::ListNativeDiagnostics).await? {
        Reply::NativeDiagnostics { sessions }
            if sessions.len() <= 16
                && sessions.iter().all(NativeDiagnosticInfo::valid)
                && sessions.iter().enumerate().all(|(i, a)| {
                    sessions[..i].iter().all(|b| {
                        b.identity.instance_id != a.identity.instance_id
                            && b.identity.incarnation != a.identity.incarnation
                    })
                }) =>
        {
            Ok(sessions)
        }
        _ => Err(IpcError::UnexpectedResponse),
    }
}
fn canonical_target(t: &DiagnosticTarget) -> DiagnosticTarget {
    DiagnosticTarget {
        host: t
            .host
            .parse::<std::net::IpAddr>()
            .map_or_else(|_| t.host.clone(), |ip| ip.to_string()),
        port: t.port,
    }
}
fn require_consent(consent: bool) -> Result<(), IpcError> {
    if consent {
        Ok(())
    } else {
        Err(IpcError::Remote(RemoteErrorCode::ConsentRequired))
    }
}
pub async fn start_native_diagnostic(
    path: &Path,
    deadline: Duration,
    request: &StartNativeDiagnostic,
    consent: bool,
) -> Result<NativeDiagnosticInfo, IpcError> {
    require_consent(consent)?;
    if !request.valid() {
        return Err(IpcError::UnexpectedResponse);
    }
    match command(
        path,
        deadline,
        Method::StartNativeDiagnostic {
            request: request.clone(),
            consent,
        },
    )
    .await?
    {
        Reply::NativeDiagnosticStarted { session }
            if session.valid()
                && session.identity.instance_id == request.instance_id
                && session.identity.profile_id == request.profile_id
                && session.identity.revision == request.revision
                && session.target.as_ref() == Some(&canonical_target(&request.target))
                && session.listener_observed
                && !session.draining
                && session.health == DiagnosticHealth::Unchecked
                && session.active_probes == 0
                && session.active_relays == 0 =>
        {
            Ok(session)
        }
        _ => Err(IpcError::UnexpectedResponse),
    }
}
pub async fn probe_native_diagnostic(
    path: &Path,
    deadline: Duration,
    identity: &ConnectionIdentity,
    consent: bool,
) -> Result<(), IpcError> {
    require_consent(consent)?;
    if !identity.valid() {
        return Err(IpcError::UnexpectedResponse);
    }
    match command(
        path,
        deadline,
        Method::ProbeNativeDiagnostic {
            identity: identity.clone(),
            consent,
        },
    )
    .await?
    {
        Reply::NativeDiagnosticProbeAccepted { identity: actual } if &actual == identity => Ok(()),
        _ => Err(IpcError::UnexpectedResponse),
    }
}
pub async fn stop_native_diagnostic(
    path: &Path,
    deadline: Duration,
    identity: &ConnectionIdentity,
    consent: bool,
) -> Result<(), IpcError> {
    require_consent(consent)?;
    if !identity.valid() {
        return Err(IpcError::UnexpectedResponse);
    }
    match command(
        path,
        deadline,
        Method::StopNativeDiagnostic {
            identity: identity.clone(),
            consent,
        },
    )
    .await?
    {
        Reply::NativeDiagnosticStopAccepted { identity: actual } if &actual == identity => Ok(()),
        _ => Err(IpcError::UnexpectedResponse),
    }
}
