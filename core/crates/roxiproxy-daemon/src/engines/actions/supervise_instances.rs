use crate::engines::{
    adapters::{owns_listener, reserve_endpoint, spawn_child, stop_child},
    errors::SupervisorError,
    models::{InstanceId, InstanceSnapshot, InstanceState, LaunchSpec},
};
use roxiproxy_installer::engines::{
    actions::lease_engine,
    models::{EngineLease, RuntimeFence},
};
use roxiproxy_release::models::EngineTrust;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    process::Child,
    time::{Instant, timeout},
};
const MAX_INSTANCES: usize = 16;
const MAX_RESTARTS: u8 = 3;

struct Attempt {
    child: Child,
    fence: RuntimeFence,
    _directory: tempfile::TempDir,
    endpoint: SocketAddr,
    deadline: Instant,
}
struct Instance {
    snapshot: InstanceSnapshot,
    trust: EngineTrust,
    // Drop the child handle before the version lease on abnormal owner drop.
    attempt: Option<Attempt>,
    lease: Option<EngineLease>,
    spec: Box<dyn LaunchSpec>,
    startup_timeout: Duration,
    retry_at: Option<Instant>,
    restart_limit: u8,
    explicit_stop: bool,
    failed_attempt: bool,
}
impl Instance {
    fn exited(&mut self) {
        if let Some(attempt) = self.attempt.take()
            && attempt.fence.confirm_exit().is_err()
        {
            tracing::warn!("Engine exit confirmed; runtime fence cleanup requires review");
        }
        self.snapshot.endpoint = None;
        self.snapshot.pid = None;
        if self.explicit_stop {
            self.lease = None;
        } else if self.snapshot.restarts < self.restart_limit {
            self.snapshot.state = InstanceState::RestartWaiting;
            self.retry_at = Some(
                Instant::now()
                    + Duration::from_millis(250 * 2u64.pow(u32::from(self.snapshot.restarts))),
            );
        } else {
            self.snapshot.state = InstanceState::Failed;
            self.lease = None;
            self.retry_at = None;
        }
    }
    fn terminate(&mut self, explicit: bool) -> Result<(), SupervisorError> {
        self.explicit_stop |= explicit;
        self.failed_attempt = true;
        self.snapshot.state = InstanceState::Stopping;
        self.snapshot.endpoint = None;
        self.retry_at = None;
        if let Some(attempt) = self.attempt.as_mut() {
            stop_child(&mut attempt.child)?;
        }
        Ok(())
    }
}

/// Single owner, bounded instance table. LaunchSpec is supplied only by trusted
/// in-process adapters, never by deserializing a command/argv from IPC.
pub struct Supervisor {
    wrapper: PathBuf,
    runtime: PathBuf,
    providers: PathBuf,
    instances: BTreeMap<InstanceId, Instance>,
    shutting_down: bool,
}
impl Supervisor {
    pub fn new(
        wrapper: PathBuf,
        runtime: PathBuf,
        providers: PathBuf,
    ) -> Result<Self, SupervisorError> {
        if !wrapper.is_absolute() || !providers.is_absolute() {
            return Err(SupervisorError::Invalid);
        }
        crate::adapters::prepare_runtime(&runtime).map_err(|_| SupervisorError::Runtime)?;
        Ok(Self {
            wrapper,
            runtime,
            providers,
            instances: BTreeMap::new(),
            shutting_down: false,
        })
    }
    pub fn snapshots(&self) -> Vec<InstanceSnapshot> {
        self.instances
            .values()
            .map(|instance| instance.snapshot.clone())
            .collect()
    }
    pub fn start(
        &mut self,
        id: InstanceId,
        trust: EngineTrust,
        spec: Box<dyn LaunchSpec>,
    ) -> Result<InstanceSnapshot, SupervisorError> {
        if self.shutting_down {
            return Err(SupervisorError::Invalid);
        }
        if self.instances.contains_key(&id) {
            return Err(SupervisorError::Duplicate);
        }
        if self.instances.len() >= MAX_INSTANCES {
            return Err(SupervisorError::Capacity);
        }
        let startup = spec.startup_timeout();
        let restart_limit = spec.restart_limit();
        if startup < Duration::from_millis(100)
            || startup > Duration::from_secs(10)
            || restart_limit > MAX_RESTARTS
        {
            return Err(SupervisorError::Invalid);
        }
        let lease = lease_engine(&self.providers, &trust).map_err(|_| SupervisorError::Lease)?;
        let attempt = spawn_attempt(&self.wrapper, &self.runtime, &lease, &*spec, startup)?;
        let snapshot = InstanceSnapshot {
            id: id.clone(),
            engine: trust.engine,
            version: trust.version.to_string(),
            state: InstanceState::Starting,
            pid: attempt.child.id(),
            endpoint: None,
            restarts: 0,
        };
        self.instances.insert(
            id,
            Instance {
                snapshot: snapshot.clone(),
                trust,
                lease: Some(lease),
                spec,
                startup_timeout: startup,
                attempt: Some(attempt),
                retry_at: None,
                restart_limit,
                explicit_stop: false,
                failed_attempt: false,
            },
        );
        Ok(snapshot)
    }
    /// Acknowledges a stop request, not completion. Subsequent polling observes
    /// removal only after the actual owned process has exited.
    pub fn stop(&mut self, id: &InstanceId) -> Result<(), SupervisorError> {
        let instance = self
            .instances
            .get_mut(id)
            .ok_or(SupervisorError::NotFound)?;
        instance.terminate(true)?;
        if instance.attempt.is_none() {
            self.instances.remove(id);
        }
        Ok(())
    }
    pub fn begin_shutdown(&mut self) {
        self.shutting_down = true;
        let ids = self.instances.keys().cloned().collect::<Vec<_>>();
        for id in ids {
            let _ = self.stop(&id);
        }
    }
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }
    pub async fn tick(&mut self) {
        for instance in self.instances.values_mut() {
            if let Some(attempt) = instance.attempt.as_mut() {
                match attempt.child.try_wait() {
                    Ok(Some(_)) => {
                        instance.exited();
                        continue;
                    }
                    Err(_) => {
                        let _ = instance.terminate(false);
                        continue;
                    }
                    Ok(None) => (),
                }
                if instance.explicit_stop || instance.failed_attempt {
                    let _ = stop_child(&mut attempt.child);
                    continue;
                }
                let pid = attempt.child.id();
                let address = attempt.endpoint;
                let owned = pid.is_some_and(|p| owns_listener(p, address));
                if instance.snapshot.state == InstanceState::Starting {
                    if owned
                        && timeout(
                            Duration::from_millis(50),
                            tokio::net::TcpStream::connect(address),
                        )
                        .await
                        .is_ok_and(|r| r.is_ok())
                        && pid.is_some_and(|p| owns_listener(p, address))
                        && matches!(attempt.child.try_wait(), Ok(None))
                    {
                        instance.snapshot.state = InstanceState::EndpointVerified;
                        instance.snapshot.endpoint = Some(address);
                    } else if Instant::now() >= attempt.deadline {
                        let _ = instance.terminate(false);
                    }
                } else if instance.snapshot.state == InstanceState::EndpointVerified && !owned {
                    // Withdraw the endpoint immediately; never leave a stale route.
                    let _ = instance.terminate(false);
                }
            } else if instance.snapshot.state == InstanceState::RestartWaiting
                && !self.shutting_down
                && instance.retry_at.is_some_and(|at| Instant::now() >= at)
            {
                instance.retry_at = None;
                instance.snapshot.restarts += 1;
                // Reverify signed bytes on restart, while the old shared lease fences mutations.
                let next = lease_engine(&self.providers, &instance.trust)
                    .map_err(|_| SupervisorError::Lease)
                    .and_then(|lease| {
                        spawn_attempt(
                            &self.wrapper,
                            &self.runtime,
                            &lease,
                            &*instance.spec,
                            instance.startup_timeout,
                        )
                        .map(|a| (lease, a))
                    });
                match next {
                    Ok((lease, attempt)) => {
                        instance.snapshot.state = InstanceState::Starting;
                        instance.snapshot.pid = attempt.child.id();
                        instance.lease = Some(lease);
                        instance.attempt = Some(attempt);
                        instance.failed_attempt = false;
                    }
                    Err(_) => instance.exited(),
                }
            }
        }
        self.instances
            .retain(|_, instance| !(instance.explicit_stop && instance.attempt.is_none()));
    }
}
fn spawn_attempt(
    wrapper: &Path,
    runtime: &Path,
    lease: &EngineLease,
    spec: &dyn LaunchSpec,
    startup_timeout: Duration,
) -> Result<Attempt, SupervisorError> {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .prefix("engine-instance-")
        .tempdir_in(runtime)
        .map_err(|_| SupervisorError::Runtime)?;
    if std::fs::metadata(directory.path())
        .map_err(|_| SupervisorError::Runtime)?
        .permissions()
        .mode()
        & 0o7777
        != 0o700
    {
        return Err(SupervisorError::Runtime);
    }
    let (reservation, endpoint) = reserve_endpoint()?;
    let args = spec.args(endpoint, directory.path())?;
    // The engine cannot inherit this listener. Release only immediately before
    // spawning; the ownership gate rejects a port stolen during this window.
    drop(reservation);
    let fence = lease.runtime_fence().map_err(|_| SupervisorError::Lease)?;
    let child = match spawn_child(wrapper, lease, args, directory.path()) {
        Ok(child) => child,
        Err(error) => {
            let _ = fence.confirm_exit();
            return Err(error);
        }
    };
    Ok(Attempt {
        child,
        fence,
        _directory: directory,
        endpoint,
        deadline: Instant::now() + startup_timeout,
    })
}
