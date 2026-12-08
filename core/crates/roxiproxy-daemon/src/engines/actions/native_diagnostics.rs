use crate::engines::{
    actions::Supervisor,
    errors::SupervisorError,
    models::{
        InstanceId, ListenerHealthPhase, NativeSession, NativeSessionSnapshot, NativeSessionState,
    },
};
use roxiproxy_core::providers::{
    contracts::ProfileRepository,
    models::{Credential, Destination, Profile, ProfileId},
    repositories::SqliteProfiles,
};
use roxiproxy_ipc::dto::{
    ConnectionIdentity, DiagnosticHealth, DiagnosticTarget, NativeDiagnosticInfo, RemoteErrorCode,
    StartNativeDiagnostic,
};
use std::path::Path;

pub fn load_diagnostic_profile(
    data: &Path,
    request: &StartNativeDiagnostic,
) -> Result<(Profile, Option<Credential>), RemoteErrorCode> {
    if !request.valid() {
        return Err(RemoteErrorCode::InvalidRequest);
    }
    let id = ProfileId::parse(&request.profile_id).map_err(|_| RemoteErrorCode::InvalidRequest)?;
    let repo = SqliteProfiles::open_existing(data)
        .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
    let profile = repo
        .get(&id)
        .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
    if profile.revision != request.revision {
        return Err(RemoteErrorCode::DiagnosticProfileUnavailable);
    }
    let credential = repo
        .credential(&id, request.revision)
        .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
    Ok((profile, credential))
}
pub fn project_native(s: NativeSessionSnapshot) -> NativeDiagnosticInfo {
    NativeDiagnosticInfo {
        identity: ConnectionIdentity {
            instance_id: s.identity.id.as_str().into(),
            incarnation: s.identity.incarnation.as_str().into(),
            profile_id: s.identity.profile.profile_id.as_str().into(),
            revision: s.identity.profile.revision,
        },
        protocol: s.identity.profile.protocol,
        target: s.destination.map(|d| DiagnosticTarget {
            host: d.host().into(),
            port: d.port(),
        }),
        draining: s.state == NativeSessionState::Draining,
        listener_observed: s.listener_observed,
        active_probes: s.active_probes as u8,
        active_relays: s.active_relays as u8,
        health: match s.health.phase {
            ListenerHealthPhase::Unchecked => DiagnosticHealth::Unchecked,
            ListenerHealthPhase::Checking => DiagnosticHealth::Checking,
            ListenerHealthPhase::Passed => DiagnosticHealth::Passed,
            ListenerHealthPhase::Failed => DiagnosticHealth::Failed,
            ListenerHealthPhase::Expired => DiagnosticHealth::Expired,
        },
        status: s.health.status,
        latency_ms: s.health.latency_ms,
        age_ms: s.health.age_ms,
        error_code: s.health.error_code.map(str::to_owned),
        route_authorized: false,
    }
}
fn map_error(e: SupervisorError) -> RemoteErrorCode {
    match e {
        SupervisorError::ConsentRequired => RemoteErrorCode::ConsentRequired,
        SupervisorError::NotFound => RemoteErrorCode::InstanceNotFound,
        SupervisorError::IdentityMismatch => RemoteErrorCode::ConnectionIdentityMismatch,
        SupervisorError::Duplicate => RemoteErrorCode::DiagnosticDuplicate,
        SupervisorError::Capacity => RemoteErrorCode::DiagnosticCapacity,
        SupervisorError::NativeProbeBusy => RemoteErrorCode::DiagnosticBusy,
        SupervisorError::NotReady | SupervisorError::NativeSessionStopped => {
            RemoteErrorCode::DiagnosticNotReady
        }
        _ => RemoteErrorCode::DiagnosticStartFailed,
    }
}
/// An admitted session is retained only after the actual local bind succeeds.
struct PendingStart(NativeSession, bool);
impl Drop for PendingStart {
    fn drop(&mut self) {
        if !self.1 {
            self.0.stop();
        }
    }
}
pub async fn start_native_diagnostic(
    supervisor: &mut Supervisor,
    request: &StartNativeDiagnostic,
    profile: Profile,
    credential: Option<Credential>,
) -> Result<NativeDiagnosticInfo, RemoteErrorCode> {
    if !request.valid()
        || profile.id.as_str() != request.profile_id
        || profile.revision != request.revision
    {
        return Err(RemoteErrorCode::InvalidRequest);
    }
    let id = InstanceId::parse(&request.instance_id).map_err(map_error)?;
    let destination = Destination::new(&request.target.host, request.target.port)
        .map_err(|_| RemoteErrorCode::InvalidRequest)?;
    let session = supervisor
        .prepare_native(id, profile, credential, true)
        .map_err(map_error)?;
    // Cancellation during bind revokes the prepared session. Tick removes it
    // when drained; never leave an unacknowledged half-prepared slot alive.
    let mut pending = PendingStart(session, false);
    pending
        .0
        .start_listener(destination, true)
        .await
        .map_err(map_error)?;
    let report = project_native(pending.0.snapshot());
    pending.1 = true;
    Ok(report)
}
pub(crate) fn exact_session(
    supervisor: &Supervisor,
    identity: &ConnectionIdentity,
) -> Result<NativeSession, RemoteErrorCode> {
    if !identity.valid() {
        return Err(RemoteErrorCode::InvalidRequest);
    }
    let id = InstanceId::parse(&identity.instance_id).map_err(map_error)?;
    let session = supervisor
        .native_session(&id)
        .ok_or(RemoteErrorCode::InstanceNotFound)?;
    if session.application_owned() {
        return Err(RemoteErrorCode::InstanceNotFound);
    }
    let actual = session.identity();
    if actual.incarnation.as_str() != identity.incarnation
        || actual.profile.profile_id.as_str() != identity.profile_id
        || actual.profile.revision != identity.revision
    {
        return Err(RemoteErrorCode::ConnectionIdentityMismatch);
    }
    Ok(session)
}
pub fn probe_native_diagnostic(
    supervisor: &Supervisor,
    identity: &ConnectionIdentity,
    data: std::path::PathBuf,
    admission: tokio::sync::OwnedSemaphorePermit,
) -> Result<(), RemoteErrorCode> {
    exact_session(supervisor, identity)?
        .schedule_listener_probe(true, data, admission)
        .map_err(map_error)
}
pub fn stop_native_diagnostic(
    supervisor: &mut Supervisor,
    identity: &ConnectionIdentity,
) -> Result<(), RemoteErrorCode> {
    let session = exact_session(supervisor, identity)?;
    supervisor
        .stop_native(session.identity())
        .map_err(map_error)
}
