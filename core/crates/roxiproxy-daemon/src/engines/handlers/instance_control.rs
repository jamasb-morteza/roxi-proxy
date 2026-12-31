use crate::engines::{
    actions::Supervisor, adapters::local_mixed_proxy::MixedEndpointEntry, errors::SupervisorError,
    models::InstanceId,
};
use roxiproxy_ipc::{
    dto::{InstanceInfo, InstancePhase, RemoteErrorCode},
    services::InstanceControl,
};
use std::{collections::BTreeMap, future::Future, pin::Pin};
use tokio::sync::Mutex;
const MANUAL_DIAGNOSTIC_LIMIT: usize = 4;

pub struct DaemonInstanceControl {
    pub supervisor: Mutex<Supervisor>,
    pub(crate) mixed_endpoints: Mutex<BTreeMap<InstanceId, MixedEndpointEntry>>,
    pub(crate) profile_data: Option<std::path::PathBuf>,
    pub(crate) inventory_limit: std::sync::Arc<tokio::sync::Semaphore>,
    diagnostic_limit: std::sync::Arc<tokio::sync::Semaphore>,
    pub(crate) monitoring: Mutex<crate::engines::models::MonitoringState>,
}
impl DaemonInstanceControl {
    pub fn new(supervisor: Supervisor) -> Self {
        Self {
            supervisor: Mutex::new(supervisor),
            mixed_endpoints: Mutex::new(BTreeMap::new()),
            monitoring: Mutex::new(crate::engines::models::MonitoringState::new()),
            profile_data: None,
            inventory_limit: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            diagnostic_limit: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MANUAL_DIAGNOSTIC_LIMIT,
            )),
        }
    }
}
impl DaemonInstanceControl {
    pub fn with_profiles(supervisor: Supervisor, data: std::path::PathBuf) -> Self {
        Self {
            supervisor: Mutex::new(supervisor),
            mixed_endpoints: Mutex::new(BTreeMap::new()),
            monitoring: Mutex::new(crate::engines::models::MonitoringState::new()),
            profile_data: Some(data),
            inventory_limit: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            diagnostic_limit: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MANUAL_DIAGNOSTIC_LIMIT,
            )),
        }
    }
}
impl InstanceControl for DaemonInstanceControl {
    fn monitoring_supported(&self) -> bool {
        self.profile_data.is_some()
    }
    fn monitor_status(
        &self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<roxiproxy_ipc::dto::MonitorStatus, RemoteErrorCode>>
                + Send
                + '_,
        >,
    > {
        Box::pin(crate::engines::actions::monitor_status(self))
    }
    fn set_monitor<'a>(
        &'a self,
        identity: &'a roxiproxy_ipc::dto::ConnectionIdentity,
        interval: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(crate::engines::actions::set_monitor(
            self, identity, interval,
        ))
    }
    fn probe_group<'a>(
        &'a self,
        id: &'a str,
        revision: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<roxiproxy_ipc::dto::GroupProbeReport, RemoteErrorCode>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(crate::engines::actions::probe_group(self, id, revision))
    }
    fn native_diagnostics_supported(&self) -> bool {
        self.profile_data.is_some()
    }
    fn native_diagnostics(
        &self,
    ) -> Pin<Box<dyn Future<Output = Vec<roxiproxy_ipc::dto::NativeDiagnosticInfo>> + Send + '_>>
    {
        Box::pin(async {
            self.supervisor
                .lock()
                .await
                .native_sessions()
                .into_iter()
                .filter(|s| !s.application_owned)
                .map(crate::engines::actions::project_native)
                .collect()
        })
    }
    fn start_native_diagnostic<'a>(
        &'a self,
        request: &'a roxiproxy_ipc::dto::StartNativeDiagnostic,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<roxiproxy_ipc::dto::NativeDiagnosticInfo, RemoteErrorCode>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let data = self
                .profile_data
                .clone()
                .ok_or(RemoteErrorCode::DiagnosticProfileUnavailable)?;
            let owned = request.clone();
            let permit = self
                .inventory_limit
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
            let (profile, credential) = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                crate::engines::actions::load_diagnostic_profile(&data, &owned)
            })
            .await
            .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)??;
            let mut supervisor = self.supervisor.lock().await;
            crate::engines::actions::start_native_diagnostic(
                &mut supervisor,
                request,
                profile,
                credential,
            )
            .await
        })
    }
    fn probe_native_diagnostic<'a>(
        &'a self,
        identity: &'a roxiproxy_ipc::dto::ConnectionIdentity,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async move {
            use crate::engines::actions::{check_profile_revision, exact_session};
            // Verify exact incarnation first. An outdated stop/probe request
            // cannot revoke a replacement sharing the instance ID.
            let binding = {
                let supervisor = self.supervisor.lock().await;
                exact_session(&supervisor, identity)?
                    .identity()
                    .profile
                    .clone()
            };
            let data = self
                .profile_data
                .clone()
                .ok_or(RemoteErrorCode::DiagnosticProfileUnavailable)?;
            let permit = self
                .inventory_limit
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
            let history_data = data.clone();
            let current = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                check_profile_revision(&data, &binding)
            })
            .await
            .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?
            .map_err(|_| RemoteErrorCode::DiagnosticProfileUnavailable)?;
            let mut supervisor = self.supervisor.lock().await;
            let session = exact_session(&supervisor, identity)?;
            if !current {
                // Confirmed edit/deletion revokes the exact captured session
                // and withdraws its historical observation. Storage errors
                // above refuse admission but do not assert a confirmed edit.
                supervisor
                    .stop_native(session.identity())
                    .map_err(|_| RemoteErrorCode::DiagnosticNotReady)?;
                return Err(RemoteErrorCode::DiagnosticProfileUnavailable);
            }
            let admission = self
                .diagnostic_limit
                .clone()
                .try_acquire_owned()
                .map_err(|_| RemoteErrorCode::DiagnosticBusy)?;
            crate::engines::actions::probe_native_diagnostic(
                &supervisor,
                identity,
                history_data,
                admission,
            )
        })
    }
    fn stop_native_diagnostic<'a>(
        &'a self,
        identity: &'a roxiproxy_ipc::dto::ConnectionIdentity,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async move {
            let mut supervisor = self.supervisor.lock().await;
            crate::engines::actions::stop_native_diagnostic(&mut supervisor, identity)
        })
    }
    fn connection_lifecycle_supported(&self) -> bool {
        true
    }
    fn connections(
        &self,
    ) -> Pin<Box<dyn Future<Output = Vec<roxiproxy_ipc::dto::ConnectionInfo>> + Send + '_>> {
        Box::pin(async {
            let supervisor = self.supervisor.lock().await;
            let mut list = crate::engines::actions::list_connections(&supervisor);
            let mixed = self.mixed_endpoints.lock().await;
            for (id, entry) in mixed.iter() {
                if entry.upstream_instance.is_none() {
                    list.push(roxiproxy_ipc::dto::ConnectionInfo {
                        identity: roxiproxy_ipc::dto::ConnectionIdentity {
                            instance_id: id.as_str().to_owned(),
                            incarnation: entry.incarnation.as_str().to_owned(),
                            profile_id: entry.profile_id.as_str().to_owned(),
                            revision: entry.revision,
                        },
                        engine: entry.engine,
                        protocol: entry.protocol,
                        version: "builtin".to_owned(),
                        phase: InstancePhase::EndpointVerified,
                        listener_observed: true,
                        route_verified: false,
                        restarts: 0,
                    });
                }
            }
            list
        })
    }
    fn stop_connection<'a>(
        &'a self,
        identity: &'a roxiproxy_ipc::dto::ConnectionIdentity,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async move {
            if !identity.valid() {
                return Err(RemoteErrorCode::InvalidRequest);
            }
            let id = InstanceId::parse(&identity.instance_id)
                .map_err(|_| RemoteErrorCode::InvalidRequest)?;
            {
                let mut mixed = self.mixed_endpoints.lock().await;
                if let Some(entry) = mixed.get(&id)
                    && entry.upstream_instance.is_none()
                {
                    if entry.incarnation.as_str() == identity.incarnation
                        && entry.profile_id.as_str() == identity.profile_id
                        && entry.revision == identity.revision
                    {
                        mixed.remove(&id);
                        return Ok(());
                    }
                    return Err(RemoteErrorCode::ConnectionIdentityMismatch);
                }
            }
            let mut supervisor = self.supervisor.lock().await;
            crate::engines::actions::stop_connection(&mut supervisor, identity)?;
            self.mixed_endpoints.lock().await.remove(&id);
            Ok(())
        })
    }
    fn profile_probe_supported(&self) -> bool {
        self.profile_data.is_some()
    }
    fn probe_profile<'a>(
        &'a self,
        profile_id: &'a str,
        revision: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<roxiproxy_ipc::dto::ProfileProbeReport, RemoteErrorCode>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(crate::engines::actions::probe_saved_profile(
            self, profile_id, revision,
        ))
    }
    fn profile_endpoint_supported(&self) -> bool {
        self.profile_data.is_some()
    }
    fn start_profile_endpoint<'a>(
        &'a self,
        profile_id: &'a str,
        revision: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<roxiproxy_ipc::dto::ProfileEndpointInfo, RemoteErrorCode>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(crate::engines::actions::start_profile_endpoint(
            self, profile_id, revision,
        ))
    }
    fn profile_inventory_supported(&self) -> bool {
        self.profile_data.is_some()
    }
    fn profiles<'a>(
        &'a self,
        limit: u16,
        after: Option<&'a str>,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<roxiproxy_ipc::dto::ProfilePage, RemoteErrorCode>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let data = self
                .profile_data
                .clone()
                .ok_or(RemoteErrorCode::ProfileStoreUnavailable)?;
            let after = after.map(str::to_owned);
            let permit = self
                .inventory_limit
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                crate::engines::actions::list_saved_profiles(&data, limit, after.as_deref())
            })
            .await
            .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)?
        })
    }
    fn list(&self) -> Pin<Box<dyn Future<Output = Vec<InstanceInfo>> + Send + '_>> {
        Box::pin(async {
            let supervisor = self.supervisor.lock().await;
            let mixed = self.mixed_endpoints.lock().await;
            let mut out: Vec<InstanceInfo> = supervisor
                .snapshots()
                .into_iter()
                .map(|s| {
                    let endpoint = mixed
                        .get(&s.id)
                        .filter(|m| m.upstream_port == s.endpoint.map(|a| a.port()))
                        .map(|m| m.proxy.addr())
                        .or(s.endpoint);
                    InstanceInfo {
                        id: s.id.as_str().to_owned(),
                        engine: s.engine.as_str().into(),
                        version: s.version,
                        phase: crate::engines::actions::phase(s.state),
                        pid: s.pid,
                        endpoint,
                        restarts: s.restarts,
                    }
                })
                .collect();
            for (id, entry) in mixed.iter() {
                if entry.upstream_instance.is_none() {
                    out.push(InstanceInfo {
                        id: id.as_str().to_owned(),
                        engine: entry.engine.as_str().into(),
                        version: "builtin".to_owned(),
                        phase: InstancePhase::EndpointVerified,
                        pid: Some(std::process::id()),
                        endpoint: Some(entry.proxy.addr()),
                        restarts: 0,
                    });
                }
            }
            out
        })
    }
    fn stop<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async move {
            let id = InstanceId::parse(id).map_err(|_| RemoteErrorCode::InvalidRequest)?;
            {
                let mut mixed = self.mixed_endpoints.lock().await;
                if let Some(entry) = mixed.get(&id)
                    && entry.upstream_instance.is_none()
                {
                    mixed.remove(&id);
                    return Ok(());
                }
            }
            let mut supervisor = self.supervisor.lock().await;
            supervisor.stop(&id).map_err(|e| match e {
                SupervisorError::NotFound => RemoteErrorCode::InstanceNotFound,
                _ => RemoteErrorCode::InstanceStopFailed,
            })?;
            self.mixed_endpoints.lock().await.remove(&id);
            Ok(())
        })
    }
}
