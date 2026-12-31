use crate::engines::{adapters::ssh::system_ssh, models::SshLaunch};
use crate::engines::{
    adapters::{owns_listener, reserve_endpoint, spawn_child, stop_child},
    errors::SupervisorError,
    models::{
        InstanceId, InstanceSnapshot, InstanceState, LaunchSpec, NATIVE_GLOBAL_PROBE_LIMIT,
        NativeSession, NativeSessionIdentity, NativeSessionSnapshot, ProfileBinding,
    },
};
use roxiproxy_core::providers::models::{Credential, EngineId, Profile};
use roxiproxy_installer::engines::{
    actions::lease_engine,
    models::{EngineLease, RuntimeFence},
};
use roxiproxy_release::models::{EngineKind, EngineTrust};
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
    fence: Option<RuntimeFence>,
    _directory: tempfile::TempDir,
    endpoint: SocketAddr,
    deadline: Instant,
}
struct Instance {
    snapshot: InstanceSnapshot,
    trust: Option<EngineTrust>,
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
            && let Some(fence) = attempt.fence
            && fence.confirm_exit().is_err()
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
    native_sessions: BTreeMap<InstanceId, NativeSession>,
    native_probe_budget: std::sync::Arc<tokio::sync::Semaphore>,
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
            native_sessions: BTreeMap::new(),
            native_probe_budget: std::sync::Arc::new(tokio::sync::Semaphore::new(
                NATIVE_GLOBAL_PROBE_LIMIT,
            )),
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
        self.check_start(&id, &*spec)?;
        let lease = lease_engine(&self.providers, &trust).map_err(lease_error)?;
        self.start_leased(id, trust, spec, lease)
    }
    pub async fn start_external(
        &mut self,
        id: InstanceId,
        spec: crate::engines::models::ExternalLaunch,
    ) -> Result<InstanceSnapshot, SupervisorError> {
        self.check_start(&id, &spec)?;
        let trust =
            roxiproxy_installer::engines::actions::selected_engine(&self.providers, spec.kind())
                .map_err(|_| SupervisorError::Lease)?;
        self.start_selected_external(id, spec, trust).await
    }
    /// Trusted in-process policy injection, never exposed as an IPC input.
    pub async fn start_selected_external(
        &mut self,
        id: InstanceId,
        spec: crate::engines::models::ExternalLaunch,
        trust: EngineTrust,
    ) -> Result<InstanceSnapshot, SupervisorError> {
        self.check_start(&id, &spec)?;
        if trust.engine != spec.kind() {
            return Err(SupervisorError::Invalid);
        }
        let lease = lease_engine(&self.providers, &trust).map_err(lease_error)?;
        roxiproxy_installer::engines::actions::require_selected(&self.providers, &trust)
            .map_err(|_| SupervisorError::Lease)?;
        let observed = roxiproxy_installer::engines::actions::probe_engine_version(
            &self.providers,
            &trust,
            true,
        )
        .await
        .map_err(|_| SupervisorError::Lease)?;
        if !observed.matches_release {
            return Err(SupervisorError::EngineVersionMismatch);
        }
        self.start_leased(id, trust, Box::new(spec), lease)
    }
    fn start_leased(
        &mut self,
        id: InstanceId,
        trust: EngineTrust,
        spec: Box<dyn LaunchSpec>,
        lease: EngineLease,
    ) -> Result<InstanceSnapshot, SupervisorError> {
        self.check_start(&id, &*spec)?;
        let startup = spec.startup_timeout();
        let restart_limit = spec.restart_limit();
        let incarnation = new_incarnation()?;
        let attempt = spawn_attempt(
            &self.wrapper,
            &self.runtime,
            lease.binary(),
            Some(&lease),
            &*spec,
            startup,
        )?;
        let snapshot = InstanceSnapshot {
            id: id.clone(),
            incarnation,
            profile: spec.profile_binding(),
            engine: match trust.engine {
                EngineKind::SingBox => EngineId::SingBox,
                EngineKind::Xray => EngineId::Xray,
            },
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
                trust: Some(trust),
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
    fn check_start(&self, id: &InstanceId, spec: &dyn LaunchSpec) -> Result<(), SupervisorError> {
        if spec.profile_binding().is_some_and(|p| p.revision == 0) {
            return Err(SupervisorError::Invalid);
        }
        self.check_admission(id)?;
        let startup = spec.startup_timeout();
        let restart_limit = spec.restart_limit();
        if startup < Duration::from_millis(100)
            || startup > Duration::from_secs(10)
            || restart_limit > MAX_RESTARTS
        {
            return Err(SupervisorError::Invalid);
        }
        Ok(())
    }
    pub(crate) fn check_admission(&self, id: &InstanceId) -> Result<(), SupervisorError> {
        if self.shutting_down {
            return Err(SupervisorError::Invalid);
        }
        if self.instances.contains_key(id) || self.native_sessions.contains_key(id) {
            return Err(SupervisorError::Duplicate);
        }
        if self.instances.len() + self.native_sessions.len() >= MAX_INSTANCES {
            return Err(SupervisorError::Capacity);
        }
        Ok(())
    }
    /// Prepare an internal native diagnostic session without starting a listener.
    pub fn prepare_native(
        &mut self,
        id: InstanceId,
        profile: Profile,
        credential: Option<Credential>,
        consent: bool,
    ) -> Result<NativeSession, SupervisorError> {
        if !consent {
            return Err(SupervisorError::ConsentRequired);
        }
        self.check_admission(&id)?;
        let identity = NativeSessionIdentity {
            id: id.clone(),
            incarnation: new_incarnation()?,
            profile: ProfileBinding::from_profile(&profile),
        };
        let session = NativeSession::new(
            identity,
            profile,
            credential,
            self.native_probe_budget.clone(),
        )?;
        self.native_sessions.insert(id, session.clone());
        Ok(session)
    }
    pub(crate) fn native_session(&self, id: &InstanceId) -> Option<NativeSession> {
        self.native_sessions.get(id).cloned()
    }
    pub fn native_sessions(&self) -> Vec<NativeSessionSnapshot> {
        self.native_sessions
            .values()
            .map(NativeSession::snapshot)
            .collect()
    }
    pub fn stop_native(&mut self, identity: &NativeSessionIdentity) -> Result<(), SupervisorError> {
        let session = self
            .native_sessions
            .get(&identity.id)
            .ok_or(SupervisorError::NotFound)?;
        if session.identity() != identity {
            return Err(SupervisorError::IdentityMismatch);
        }
        session.stop();
        if session.drained() {
            self.native_sessions.remove(&identity.id);
        }
        Ok(())
    }
    /// Only typed OpenSSH launch, using the fixed trusted system executable.
    pub fn start_ssh(
        &mut self,
        id: InstanceId,
        spec: SshLaunch,
    ) -> Result<InstanceSnapshot, SupervisorError> {
        self.check_start(&id, &spec)?;
        let startup = spec.startup_timeout();
        let restart_limit = spec.restart_limit();
        let binary = system_ssh()?;
        let incarnation = new_incarnation()?;
        let attempt = spawn_attempt(&self.wrapper, &self.runtime, &binary, None, &spec, startup)?;
        let snapshot = InstanceSnapshot {
            id: id.clone(),
            incarnation,
            profile: spec.profile_binding(),
            engine: EngineId::OpenSsh,
            version: "system".into(),
            state: InstanceState::Starting,
            pid: attempt.child.id(),
            endpoint: None,
            restarts: 0,
        };
        self.instances.insert(
            id,
            Instance {
                snapshot: snapshot.clone(),
                trust: None,
                lease: None,
                spec: Box::new(spec),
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
    /// Stop only the exact captured launch identity, not a newer reuse of its id.
    pub fn stop_bound(
        &mut self,
        id: &InstanceId,
        incarnation: &InstanceId,
        profile_id: &str,
        revision: u64,
    ) -> Result<(), SupervisorError> {
        let snapshot = &self
            .instances
            .get(id)
            .ok_or(SupervisorError::NotFound)?
            .snapshot;
        if &snapshot.incarnation != incarnation
            || !snapshot
                .profile
                .as_ref()
                .is_some_and(|p| p.profile_id.as_str() == profile_id && p.revision == revision)
        {
            return Err(SupervisorError::IdentityMismatch);
        }
        self.stop(id)
    }
    pub fn begin_shutdown(&mut self) {
        self.shutting_down = true;
        for session in self.native_sessions.values() {
            session.stop();
        }
        self.native_sessions.retain(|_, s| !s.drained());
        let ids = self.instances.keys().cloned().collect::<Vec<_>>();
        for id in ids {
            let _ = self.stop(&id);
        }
    }
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty() && self.native_sessions.is_empty()
    }
    pub async fn tick(&mut self) {
        self.native_sessions.retain(|_, s| !s.drained());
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
                        if instance
                            .spec
                            .endpoint_verified(attempt._directory.path())
                            .is_err()
                        {
                            let _ = instance.terminate(false);
                            continue;
                        }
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
                let next = if let Some(trust) = &instance.trust {
                    lease_engine(&self.providers, trust)
                        .map_err(lease_error)
                        .and_then(|lease| {
                            spawn_attempt(
                                &self.wrapper,
                                &self.runtime,
                                lease.binary(),
                                Some(&lease),
                                &*instance.spec,
                                instance.startup_timeout,
                            )
                            .map(|a| (Some(lease), a))
                        })
                } else {
                    system_ssh()
                        .and_then(|binary| {
                            spawn_attempt(
                                &self.wrapper,
                                &self.runtime,
                                &binary,
                                None,
                                &*instance.spec,
                                instance.startup_timeout,
                            )
                        })
                        .map(|a| (None, a))
                };
                match next {
                    Ok((lease, attempt)) => {
                        instance.snapshot.state = InstanceState::Starting;
                        instance.snapshot.pid = attempt.child.id();
                        instance.lease = lease;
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
impl Drop for Supervisor {
    fn drop(&mut self) {
        // Handles may outlive their owner, but cannot admit new operations.
        for session in self.native_sessions.values() {
            session.stop();
        }
    }
}

fn spawn_attempt(
    wrapper: &Path,
    runtime: &Path,
    binary: &Path,
    lease: Option<&EngineLease>,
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
    let extra_env = spec.child_env(wrapper, directory.path())?;
    // The engine cannot inherit this listener. Release only immediately before
    // spawning; the ownership gate rejects a port stolen during this window.
    drop(reservation);
    let fence = lease
        .map(EngineLease::runtime_fence)
        .transpose()
        .map_err(|_| SupervisorError::Lease)?;
    let child = match spawn_child(wrapper, binary, args, extra_env, directory.path()) {
        Ok(child) => child,
        Err(error) => {
            if let Some(fence) = fence {
                let _ = fence.confirm_exit();
            }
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

fn new_incarnation() -> Result<InstanceId, SupervisorError> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| SupervisorError::Runtime)?;
    InstanceId::parse(&hex::encode(bytes))
}

fn lease_error(error: roxiproxy_installer::errors::InstallError) -> SupervisorError {
    tracing::warn!(code = error.code(), "Engine lease acquisition refused");
    SupervisorError::Lease
}
