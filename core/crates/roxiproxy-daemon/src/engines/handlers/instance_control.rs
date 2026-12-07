use crate::engines::{
    actions::Supervisor,
    errors::SupervisorError,
    models::{InstanceId, InstanceState},
};
use roxiproxy_ipc::{
    dto::{InstanceInfo, InstancePhase, RemoteErrorCode},
    services::InstanceControl,
};
use std::{future::Future, pin::Pin};
use tokio::sync::Mutex;

pub struct DaemonInstanceControl {
    pub supervisor: Mutex<Supervisor>,
    profile_data: Option<std::path::PathBuf>,
    inventory_limit: std::sync::Arc<tokio::sync::Semaphore>,
}
impl DaemonInstanceControl {
    pub fn new(supervisor: Supervisor) -> Self {
        Self {
            supervisor: Mutex::new(supervisor),
            profile_data: None,
            inventory_limit: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}
impl DaemonInstanceControl {
    pub fn with_profiles(supervisor: Supervisor, data: std::path::PathBuf) -> Self {
        Self {
            supervisor: Mutex::new(supervisor),
            profile_data: Some(data),
            inventory_limit: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}
impl InstanceControl for DaemonInstanceControl {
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
            self.supervisor
                .lock()
                .await
                .snapshots()
                .into_iter()
                .map(|s| InstanceInfo {
                    id: s.id.as_str().to_owned(),
                    engine: s.engine.as_str().into(),
                    version: s.version,
                    phase: match s.state {
                        InstanceState::Starting => InstancePhase::Starting,
                        InstanceState::EndpointVerified => InstancePhase::EndpointVerified,
                        InstanceState::RestartWaiting => InstancePhase::RestartWaiting,
                        InstanceState::Failed => InstancePhase::Failed,
                        InstanceState::Stopping => InstancePhase::Stopping,
                    },
                    pid: s.pid,
                    endpoint: s.endpoint,
                    restarts: s.restarts,
                })
                .collect()
        })
    }
    fn stop<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RemoteErrorCode>> + Send + 'a>> {
        Box::pin(async move {
            let id = InstanceId::parse(id).map_err(|_| RemoteErrorCode::InvalidRequest)?;
            self.supervisor.lock().await.stop(&id).map_err(|e| match e {
                SupervisorError::NotFound => RemoteErrorCode::InstanceNotFound,
                _ => RemoteErrorCode::InstanceStopFailed,
            })
        })
    }
}
