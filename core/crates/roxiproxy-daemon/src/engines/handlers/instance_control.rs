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
}
impl DaemonInstanceControl {
    pub fn new(supervisor: Supervisor) -> Self {
        Self {
            supervisor: Mutex::new(supervisor),
        }
    }
}
impl InstanceControl for DaemonInstanceControl {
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
