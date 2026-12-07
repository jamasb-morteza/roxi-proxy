use crate::engines::{
    actions::Supervisor,
    errors::SupervisorError,
    models::{InstanceId, InstanceSnapshot, InstanceState},
};
use roxiproxy_ipc::dto::{ConnectionIdentity, ConnectionInfo, InstancePhase, RemoteErrorCode};

pub fn phase(state: InstanceState) -> InstancePhase {
    match state {
        InstanceState::Starting => InstancePhase::Starting,
        InstanceState::EndpointVerified => InstancePhase::EndpointVerified,
        InstanceState::RestartWaiting => InstancePhase::RestartWaiting,
        InstanceState::Failed => InstancePhase::Failed,
        InstanceState::Stopping => InstancePhase::Stopping,
    }
}
fn project(s: InstanceSnapshot) -> Option<ConnectionInfo> {
    let p = s.profile?;
    Some(ConnectionInfo {
        identity: ConnectionIdentity {
            instance_id: s.id.as_str().into(),
            incarnation: s.incarnation.as_str().into(),
            profile_id: p.profile_id.as_str().into(),
            revision: p.revision,
        },
        engine: s.engine,
        protocol: p.protocol,
        version: s.version,
        phase: phase(s.state),
        listener_observed: s.state == InstanceState::EndpointVerified && s.endpoint.is_some(),
        route_verified: false,
        restarts: s.restarts,
    })
}
pub fn list_connections(supervisor: &Supervisor) -> Vec<ConnectionInfo> {
    supervisor
        .snapshots()
        .into_iter()
        .filter_map(project)
        .collect()
}
pub fn stop_connection(
    supervisor: &mut Supervisor,
    identity: &ConnectionIdentity,
) -> Result<(), RemoteErrorCode> {
    if !identity.valid() {
        return Err(RemoteErrorCode::InvalidRequest);
    }
    let id =
        InstanceId::parse(&identity.instance_id).map_err(|_| RemoteErrorCode::InvalidRequest)?;
    let incarnation =
        InstanceId::parse(&identity.incarnation).map_err(|_| RemoteErrorCode::InvalidRequest)?;
    supervisor
        .stop_bound(&id, &incarnation, &identity.profile_id, identity.revision)
        .map_err(|e| match e {
            SupervisorError::NotFound => RemoteErrorCode::InstanceNotFound,
            SupervisorError::IdentityMismatch => RemoteErrorCode::ConnectionIdentityMismatch,
            _ => RemoteErrorCode::InstanceStopFailed,
        })
}
