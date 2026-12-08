use crate::engines::{actions::exact_session, handlers::DaemonInstanceControl};
use roxiproxy_core::providers::{actions::show_group, models::GroupId};
use roxiproxy_ipc::{
    dto::{
        ConnectionIdentity, GroupProbeReport, GroupProbeRow, MonitorStatus, RemoteErrorCode,
        valid_monitor_interval,
    },
    services::InstanceControl,
};
use std::time::Instant;

pub(crate) async fn monitor_status(
    control: &DaemonInstanceControl,
) -> Result<MonitorStatus, RemoteErrorCode> {
    let mut state = control.monitoring.lock().await;
    let sessions = control.native_diagnostics().await;
    state.observe(&sessions);
    state.status(sessions, Instant::now())
}
pub(crate) async fn set_monitor(
    control: &DaemonInstanceControl,
    identity: &ConnectionIdentity,
    interval: Option<u32>,
) -> Result<(), RemoteErrorCode> {
    if !valid_monitor_interval(interval) || !identity.valid() {
        return Err(RemoteErrorCode::InvalidRequest);
    }
    let mut state = control.monitoring.lock().await;
    let supervisor = control.supervisor.lock().await;
    let session = exact_session(&supervisor, identity)?;
    if interval.is_some() && !session.snapshot().listener_observed {
        return Err(RemoteErrorCode::DiagnosticNotReady);
    }
    state.set(identity, interval, Instant::now());
    Ok(())
}
pub(crate) async fn monitor_tick(control: &DaemonInstanceControl) {
    // Serialize policy edits and admissions. This worker is separate from
    // the socket/supervisor loop; disable acknowledges after any admission
    // already underway, never starts another one afterward.
    let mut state = control.monitoring.lock().await;
    let sessions = control.native_diagnostics().await;
    state.observe(&sessions);
    if let Some(id) = state.take_due(Instant::now()) {
        let result = control.probe_native_diagnostic(&id).await;
        state.admission(&id, result);
    }
}
pub(crate) async fn probe_group(
    control: &DaemonInstanceControl,
    id: &str,
    revision: u64,
) -> Result<GroupProbeReport, RemoteErrorCode> {
    let id = GroupId::parse(id).map_err(|_| RemoteErrorCode::InvalidRequest)?;
    let data = control
        .profile_data
        .clone()
        .ok_or(RemoteErrorCode::DiagnosticProfileUnavailable)?;
    let permit = control
        .inventory_limit
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
    let group = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        show_group(&data, &id)
    })
    .await
    .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?
    .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
    if group.revision != revision {
        return Err(RemoteErrorCode::DiagnosticProfileUnavailable);
    }
    let sessions = control.native_diagnostics().await;
    let mut rows = Vec::with_capacity(group.members.len());
    for profile_id in group.members {
        let candidates: Vec<_> = sessions
            .iter()
            .filter(|s| s.identity.profile_id == profile_id && s.listener_observed && !s.draining)
            .collect();
        let (identity, error) = match candidates.as_slice() {
            [s] => {
                let identity = s.identity.clone();
                let result = control.probe_native_diagnostic(&identity).await;
                (Some(identity), result.err())
            }
            [] => (None, Some(RemoteErrorCode::DiagnosticNotReady)),
            _ => (None, Some(RemoteErrorCode::DiagnosticDuplicate)),
        };
        rows.push(GroupProbeRow {
            profile_id,
            identity,
            error,
        });
    }
    Ok(GroupProbeReport {
        group_id: group.id,
        revision,
        rows,
    })
}
