use super::{InstanceId, ListenerHealthSnapshot, ProfileBinding, listener_health::ListenerHealth};
use crate::engines::{
    adapters::native_listener::{self, LOCAL_USERNAME, LocalAuthentication},
    dto::{NativeListenerAccess, NativeListenerProbe, NativeSessionProbe},
    errors::SupervisorError,
};
use roxiproxy_core::providers::contracts::TunnelConnector;
use roxiproxy_core::providers::{
    actions::probe_native_with_connector,
    adapters::native::NativeConnector,
    models::{Credential, Destination, Profile},
};
use std::net::SocketAddr;
use std::{
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

pub const NATIVE_SESSION_PROBE_LIMIT: usize = 4;
pub const NATIVE_GLOBAL_PROBE_LIMIT: usize = 32;

/// Captured identity, independent of any reusable instance ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSessionIdentity {
    pub id: InstanceId,
    pub incarnation: InstanceId,
    pub profile: ProfileBinding,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeSessionState {
    Prepared,
    Draining,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSessionSnapshot {
    pub identity: NativeSessionIdentity,
    pub state: NativeSessionState,
    pub active_probes: usize,
    pub active_relays: usize,
    pub listener: Option<SocketAddr>,
    pub health: ListenerHealthSnapshot,
    pub destination: Option<Destination>,
    // Listener is diagnostic only; not a generally authorized route.
    pub listener_observed: bool,
    pub route_authorized: bool,
    pub application_owned: bool,
}

struct CapturedProfile {
    profile: Profile,
    credential: Option<Credential>,
}
struct State {
    application_owned: bool,
    captured: Option<Arc<CapturedProfile>>,
    active: usize,
    relays: usize,
    listener: Option<SocketAddr>,
    listener_running: bool,
    listener_generation: Option<InstanceId>,
    health: ListenerHealth,
    access: Option<Arc<NativeListenerAccess>>,
}
struct Inner {
    identity: NativeSessionIdentity,
    state: Mutex<State>,
    cancel: watch::Sender<bool>,
    global: Arc<Semaphore>,
    connector: NativeConnector,
}
/// Internal diagnostic handle; a listener is optional, authenticated and destination-scoped.
#[derive(Clone)]
pub struct NativeSession(Arc<Inner>);
impl NativeSession {
    pub(crate) fn new(
        identity: NativeSessionIdentity,
        profile: Profile,
        credential: Option<Credential>,
        global: Arc<Semaphore>,
    ) -> Result<Self, SupervisorError> {
        Self::new_with_connector(
            identity,
            profile,
            credential,
            global,
            NativeConnector::new(),
        )
    }
    fn new_with_connector(
        identity: NativeSessionIdentity,
        profile: Profile,
        credential: Option<Credential>,
        global: Arc<Semaphore>,
        connector: NativeConnector,
    ) -> Result<Self, SupervisorError> {
        if profile.revision == 0 || identity.profile != ProfileBinding::from_profile(&profile) {
            return Err(SupervisorError::IdentityMismatch);
        }
        NativeConnector::validate(&profile, credential.as_ref())
            .map_err(SupervisorError::NativeProbe)?;
        let (cancel, _) = watch::channel(false);
        Ok(Self(Arc::new(Inner {
            identity,
            state: Mutex::new(State {
                application_owned: false,
                captured: Some(Arc::new(CapturedProfile {
                    profile,
                    credential,
                })),
                active: 0,
                relays: 0,
                listener: None,
                listener_running: false,
                listener_generation: None,
                health: ListenerHealth::Unchecked,
                access: None,
            }),
            cancel,
            global,
            connector,
        })))
    }
    fn state(&self) -> MutexGuard<'_, State> {
        // State mutations contain no callbacks or await points.
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub fn identity(&self) -> &NativeSessionIdentity {
        &self.0.identity
    }
    pub fn snapshot(&self) -> NativeSessionSnapshot {
        let state = self.state();
        NativeSessionSnapshot {
            identity: self.0.identity.clone(),
            state: if state.captured.is_some() {
                NativeSessionState::Prepared
            } else {
                NativeSessionState::Draining
            },
            active_probes: state.active,
            active_relays: state.relays,
            listener: state.listener,
            health: state.health.snapshot(Instant::now()),
            destination: state.access.as_ref().map(|a| a.destination.clone()),
            listener_observed: state.listener.is_some(),
            route_authorized: false,
            application_owned: state.application_owned,
        }
    }
    pub(super) fn claim_application_owner(&self) -> Result<(), SupervisorError> {
        let mut state = self.state();
        if state.captured.is_none() {
            return Err(SupervisorError::NativeSessionStopped);
        }
        if state.application_owned
            || state.listener_running
            || state.active != 0
            || state.relays != 0
        {
            return Err(SupervisorError::Duplicate);
        }
        state.application_owned = true;
        Ok(())
    }
    pub(crate) fn application_owned(&self) -> bool {
        self.state().application_owned
    }
    pub(crate) fn stop(&self) {
        let mut state = self.state();
        // Remove the stored secret immediately. In-flight probes own their
        // bounded lease until cancellation completes; no new admission.
        state.captured.take();
        state.listener = None;
        state.listener_generation = None;
        state.health = ListenerHealth::Unchecked;
        state.access = None;
        self.0.cancel.send_replace(true);
    }
    pub(crate) fn drained(&self) -> bool {
        let state = self.state();
        state.captured.is_none()
            && state.active == 0
            && state.relays == 0
            && !state.listener_running
    }
    fn acquire(&self) -> Result<ProbeLease, SupervisorError> {
        self.acquire_kind(false)
    }
    fn acquire_kind(&self, relay: bool) -> Result<ProbeLease, SupervisorError> {
        let mut state = self.state();
        let captured = state
            .captured
            .as_ref()
            .ok_or(SupervisorError::NativeSessionStopped)?
            .clone();
        if state.active + state.relays >= NATIVE_SESSION_PROBE_LIMIT {
            return Err(SupervisorError::NativeProbeBusy);
        }
        let global = self
            .0
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| SupervisorError::NativeProbeBusy)?;
        let cancelled = self.0.cancel.subscribe();
        if relay {
            state.relays += 1;
        } else {
            state.active += 1;
        }
        Ok(ProbeLease {
            session: self.clone(),
            captured: Some(captured),
            global: Some(global),
            cancelled,
            relay,
        })
    }
    /// One loopback listener per session, available only to a trusted caller
    /// with explicit consent and a scoped destination. Never published by IPC.
    pub async fn start_listener(
        &self,
        destination: Destination,
        consent: bool,
    ) -> Result<Arc<NativeListenerAccess>, SupervisorError> {
        if !consent {
            return Err(SupervisorError::ConsentRequired);
        }
        let destination = if let Ok(ip) = destination.host().parse::<std::net::IpAddr>() {
            Destination::new(&ip.to_string(), destination.port())
                .map_err(SupervisorError::NativeProbe)?
        } else {
            destination
        };
        if self.state().captured.is_none() {
            return Err(SupervisorError::NativeSessionStopped);
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| SupervisorError::Runtime)?;
        let endpoint = listener
            .local_addr()
            .map_err(|_| SupervisorError::Runtime)?;
        use ring::rand::{SecureRandom, SystemRandom};
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *bytes)
            .map_err(|_| SupervisorError::Runtime)?;
        let password = zeroize::Zeroizing::new(hex::encode(*bytes));
        let mut generation_bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut generation_bytes)
            .map_err(|_| SupervisorError::Runtime)?;
        let generation = InstanceId::parse(&hex::encode(generation_bytes))?;
        let auth = LocalAuthentication::new(password.as_bytes());
        // Construct the bounded local credential without a JSON Value retaining
        // another plaintext copy. Username and hex password have no escapes.
        let credential = Credential::new(
            format!(
                r#"{{"username":"{LOCAL_USERNAME}","password":"{}"}}"#,
                password.as_str()
            )
            .into_bytes(),
        )
        .map_err(SupervisorError::NativeProbe)?;
        let access = Arc::new(NativeListenerAccess {
            identity: self.identity().clone(),
            endpoint,
            generation: generation.clone(),
            destination: destination.clone(),
            credential,
        });
        let cancel = {
            let mut state = self.state();
            if state.captured.is_none() {
                return Err(SupervisorError::NativeSessionStopped);
            }
            if state.listener_running {
                return Err(SupervisorError::Duplicate);
            }
            state.listener_running = true;
            state.listener = Some(endpoint);
            state.listener_generation = Some(generation);
            state.health = ListenerHealth::Unchecked;
            state.access = Some(access.clone());
            self.0.cancel.subscribe()
        };
        let guard = ListenerGuard(self.clone());
        tokio::spawn(serve_listener(guard, listener, auth, destination, cancel));
        Ok(access)
    }

    pub(super) fn check_listener(
        &self,
        access: &NativeListenerAccess,
    ) -> Result<(), SupervisorError> {
        if self.identity() != &access.identity {
            return Err(SupervisorError::IdentityMismatch);
        }
        let state = self.state();
        if state.captured.is_none() {
            return Err(SupervisorError::NativeSessionStopped);
        }
        if state.listener != Some(access.endpoint)
            || state.listener_generation.as_ref() != Some(&access.generation)
        {
            return Err(SupervisorError::NotReady);
        }
        Ok(())
    }
    fn begin_listener_probe(
        &self,
        access: &NativeListenerAccess,
    ) -> Result<ListenerProbeGuard, SupervisorError> {
        self.check_listener(access)?;
        let mut state = self.state();
        if state.captured.is_none() {
            return Err(SupervisorError::NativeSessionStopped);
        }
        if state.listener != Some(access.endpoint)
            || state.listener_generation.as_ref() != Some(&access.generation)
        {
            return Err(SupervisorError::NotReady);
        }
        if matches!(state.health, ListenerHealth::Checking) {
            return Err(SupervisorError::NativeProbeBusy);
        }
        state.health = ListenerHealth::Checking;
        Ok(ListenerProbeGuard {
            session: self.clone(),
            generation: access.generation.clone(),
            armed: true,
        })
    }
    /// HTTPS observation through the actual listener rather than directly
    /// through the upstream. Public WebPKI validation remains mandatory.
    pub async fn probe_listener(
        &self,
        access: &NativeListenerAccess,
        deadline: Duration,
        consent: bool,
    ) -> Result<NativeListenerProbe, SupervisorError> {
        if !consent {
            return Err(SupervisorError::ConsentRequired);
        }
        if !(Duration::from_millis(100)..=Duration::from_secs(30)).contains(&deadline) {
            return Err(SupervisorError::Invalid);
        }
        self.check_listener(access)?;
        let lease = self.acquire()?;
        let guard = self.begin_listener_probe(access)?;
        self.perform_listener_probe(access, deadline, lease, guard, None)
            .await
    }
    /// Admit before returning an acknowledgment. The bounded task is owned by
    /// the session's cancellation token and leases, not by the IPC client.
    pub(crate) fn schedule_listener_probe(
        &self,
        consent: bool,
        data: std::path::PathBuf,
        admission: OwnedSemaphorePermit,
    ) -> Result<(), SupervisorError> {
        if !consent {
            return Err(SupervisorError::ConsentRequired);
        }
        let access = self
            .state()
            .access
            .clone()
            .ok_or(SupervisorError::NotReady)?;
        let lease = self.acquire()?;
        let guard = self.begin_listener_probe(&access)?;
        let session = self.clone();
        tokio::spawn(async move {
            let _admission = admission;
            let _ = session
                .perform_listener_probe(&access, Duration::from_secs(5), lease, guard, Some(data))
                .await;
        });
        Ok(())
    }
    async fn perform_listener_probe(
        &self,
        access: &NativeListenerAccess,
        deadline: Duration,
        mut lease: ProbeLease,
        guard: ListenerProbeGuard,
        history_data: Option<std::path::PathBuf>,
    ) -> Result<NativeListenerProbe, SupervisorError> {
        let profile = local_listener_profile(access);
        let started = Instant::now();
        let observation = run_cancelled(
            &mut lease.cancelled,
            probe_native_with_connector(
                &self.0.connector,
                &profile,
                Some(&access.credential),
                &access.destination,
                deadline,
                true,
            ),
        )
        .await?;
        self.check_listener(access)?;
        let elapsed = started.elapsed();
        let observation = if let Some(data) = history_data {
            let captured = lease
                .captured
                .as_ref()
                .ok_or(SupervisorError::NativeSessionStopped)?
                .profile
                .clone();
            let scope = roxiproxy_core::providers::models::SessionProbeScope::new(
                captured.id.clone(),
                captured.revision,
                self.identity().id.as_str(),
                self.identity().incarnation.as_str(),
                access.destination.clone(),
            )
            .map_err(SupervisorError::NativeProbe)?;
            crate::engines::actions::persist_listener_observation(
                data,
                captured,
                scope,
                access.generation.as_str().into(),
                elapsed,
                observation,
            )
            .await
        } else {
            observation
        };
        self.check_listener(access)?;
        guard.finish(&observation)?;
        let observation = observation.map_err(SupervisorError::NativeProbe)?;
        Ok(NativeListenerProbe {
            identity: self.identity().clone(),
            listener_generation: access.generation.clone(),
            endpoint: access.endpoint,
            observation,
            route_authorized: false,
        })
    }
    /// Internal transport only, through the exact previously checked local
    /// listener. The destination comes from the opaque scoped access, not
    /// from a new caller-supplied target.
    pub(crate) async fn open_scoped_tunnel(
        &self,
        access: &NativeListenerAccess,
        deadline: Duration,
    ) -> Result<roxiproxy_core::providers::contracts::Tunnel, SupervisorError> {
        self.check_listener(access)?;
        let mut lease = self.acquire()?;
        let profile = local_listener_profile(access);
        let tunnel = run_cancelled(
            &mut lease.cancelled,
            self.0.connector.open_tunnel(
                &profile,
                Some(&access.credential),
                &access.destination,
                deadline,
            ),
        )
        .await?
        .map_err(SupervisorError::NativeProbe)?;
        self.check_listener(access)?;
        Ok(tunnel)
    }
    pub async fn probe(
        &self,
        destination: &Destination,
        deadline: Duration,
        consent: bool,
    ) -> Result<NativeSessionProbe, SupervisorError> {
        if !consent {
            return Err(SupervisorError::ConsentRequired);
        }
        if !(Duration::from_millis(100)..=Duration::from_secs(30)).contains(&deadline) {
            return Err(SupervisorError::Invalid);
        }
        let mut lease = self.acquire()?;
        let captured = lease
            .captured
            .as_ref()
            .expect("active lease has captured profile");
        let observation = run_cancelled(
            &mut lease.cancelled,
            probe_native_with_connector(
                &self.0.connector,
                &captured.profile,
                captured.credential.as_ref(),
                destination,
                deadline,
                true,
            ),
        )
        .await?
        .map_err(SupervisorError::NativeProbe)?;
        // A successful HTTP observation is scoped to this diagnostic. It
        // cannot be promoted to a durable or general route authorization.
        Ok(NativeSessionProbe {
            identity: self.identity().clone(),
            observation,
            route_authorized: false,
        })
    }
}
fn local_listener_profile(access: &NativeListenerAccess) -> Profile {
    use roxiproxy_core::providers::models::{EngineId, ProfileSpec, Protocol, Security, Transport};
    Profile {
        id: access.identity.profile.profile_id.clone(),
        revision: access.identity.profile.revision,
        has_credential: true,
        spec: ProfileSpec {
            label: "Native listener diagnostic".into(),
            engine: EngineId::Native,
            protocol: Protocol::Socks5,
            host: access.endpoint.ip().to_string(),
            port: access.endpoint.port(),
            transport: Transport::Tcp,
            security: Security::None,
        },
    }
}
struct ListenerProbeGuard {
    session: NativeSession,
    generation: InstanceId,
    armed: bool,
}
impl ListenerProbeGuard {
    fn finish(
        mut self,
        result: &Result<
            roxiproxy_core::providers::dto::NativeProbeReport,
            roxiproxy_core::providers::errors::ProviderError,
        >,
    ) -> Result<(), SupervisorError> {
        let mut state = self.session.state();
        if state.captured.is_none() {
            return Err(SupervisorError::NativeSessionStopped);
        }
        if state.listener_generation.as_ref() != Some(&self.generation)
            || !matches!(state.health, ListenerHealth::Checking)
        {
            return Err(SupervisorError::NotReady);
        }
        state.health = ListenerHealth::finish(result, Instant::now());
        self.armed = false;
        Ok(())
    }
}
impl Drop for ListenerProbeGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = self.session.state();
        if state.listener_generation.as_ref() == Some(&self.generation)
            && matches!(state.health, ListenerHealth::Checking)
        {
            state.health = ListenerHealth::Unchecked;
        }
    }
}

struct ProbeLease {
    session: NativeSession,
    captured: Option<Arc<CapturedProfile>>,
    global: Option<OwnedSemaphorePermit>,
    cancelled: watch::Receiver<bool>,
    relay: bool,
}
impl Drop for ProbeLease {
    fn drop(&mut self) {
        // Release retained credential and global permit before publishing drain.
        self.captured.take();
        self.global.take();
        let mut state = self.session.state();
        if self.relay {
            state.relays -= 1;
        } else {
            state.active -= 1;
        }
    }
}
struct ListenerGuard(NativeSession);
impl Drop for ListenerGuard {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.listener = None;
        state.listener_running = false;
        state.listener_generation = None;
        state.health = ListenerHealth::Unchecked;
        state.access = None;
    }
}

async fn serve_listener(
    guard: ListenerGuard,
    listener: TcpListener,
    auth: LocalAuthentication,
    destination: Destination,
    mut cancel: watch::Receiver<bool>,
) {
    let auth = Arc::new(auth);
    let mut clients = JoinSet::new();
    if !*cancel.borrow() {
        loop {
            tokio::select! {
                biased;
                _=cancel.changed()=>break,
                _=clients.join_next(),if !clients.is_empty()=>{},
                result=listener.accept()=>{
                    let Ok((stream,peer))=result else{break};
                    if !peer.ip().is_loopback(){continue}
                    let Ok(lease)=guard.0.acquire_kind(true) else{continue};
                    clients.spawn(serve_client(stream,lease,auth.clone(),destination.clone()));
                }
            }
        }
    }
    // Close the socket before waiting for actual client cleanup.
    drop(listener);
    {
        let mut state = guard.0.state();
        state.listener = None;
        state.listener_generation = None;
        state.health = ListenerHealth::Unchecked;
        state.access = None;
    }
    clients.abort_all();
    while clients.join_next().await.is_some() {}
    drop(guard);
}

async fn serve_client(
    mut stream: TcpStream,
    mut lease: ProbeLease,
    auth: Arc<LocalAuthentication>,
    destination: Destination,
) {
    let captured = lease
        .captured
        .as_ref()
        .expect("active relay has captured profile");
    let operation = async {
        let result = timeout(Duration::from_secs(5), async {
            native_listener::authenticate_and_check(&mut stream, &auth, &destination).await?;
            match lease
                .session
                .0
                .connector
                .open_tunnel(
                    &captured.profile,
                    captured.credential.as_ref(),
                    &destination,
                    Duration::from_secs(5),
                )
                .await
            {
                Ok(tunnel) => {
                    native_listener::reply(&mut stream, 0).await?;
                    Ok(tunnel)
                }
                Err(_) => {
                    let _ = native_listener::reply(&mut stream, 1).await;
                    Err(std::io::Error::other("diagnostic upstream unavailable"))
                }
            }
        })
        .await;
        if let Ok(Ok(mut tunnel)) = result {
            // Bounded diagnostic lifetime, not a long-lived application tunnel.
            let _ = timeout(
                Duration::from_secs(60),
                tokio::io::copy_bidirectional(&mut stream, &mut tunnel),
            )
            .await;
        }
    };
    let _ = run_cancelled(&mut lease.cancelled, operation).await;
    // Explicitly drop socket before the accounting lease publishes drain.
    drop(stream);
}

async fn run_cancelled<T>(
    cancel: &mut watch::Receiver<bool>,
    future: impl Future<Output = T>,
) -> Result<T, SupervisorError> {
    if *cancel.borrow() {
        return Err(SupervisorError::NativeSessionStopped);
    }
    let result = tokio::select! {
        biased;
        _=cancel.changed()=>return Err(SupervisorError::NativeSessionStopped),
        value=future=>value,
    };
    if *cancel.borrow() {
        return Err(SupervisorError::NativeSessionStopped);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use roxiproxy_core::providers::models::{
        EngineId, ProfileId, ProfileSpec, Protocol, Security, Transport,
    };

    fn session(n: u8, global: Arc<Semaphore>) -> NativeSession {
        let p = Profile {
            id: ProfileId::parse(&format!("{n:032x}")).unwrap(),
            revision: 1,
            has_credential: false,
            spec: ProfileSpec {
                label: "inert fixture".into(),
                engine: EngineId::Native,
                protocol: Protocol::Socks5,
                host: "127.0.0.1".into(),
                port: 1234,
                transport: Transport::Tcp,
                security: Security::None,
            },
        };
        let identity = NativeSessionIdentity {
            id: InstanceId::parse(&format!("{n:032x}")).unwrap(),
            incarnation: InstanceId::parse(&format!("{:032x}", n + 1)).unwrap(),
            profile: ProfileBinding::from_profile(&p),
        };
        NativeSession::new(identity, p, None, global).unwrap()
    }
    #[test]
    fn bounded_admission_is_shared_and_releases_without_queue() {
        let global = Arc::new(Semaphore::new(NATIVE_GLOBAL_PROBE_LIMIT));
        let sessions = (0..9)
            .map(|n| session(n, global.clone()))
            .collect::<Vec<_>>();
        let mut leases = vec![];
        for s in &sessions[..8] {
            for _ in 0..NATIVE_SESSION_PROBE_LIMIT {
                leases.push(s.acquire().unwrap());
            }
            assert!(matches!(s.acquire(), Err(SupervisorError::NativeProbeBusy)));
        }
        assert_eq!(global.available_permits(), 0);
        assert!(matches!(
            sessions[8].acquire(),
            Err(SupervisorError::NativeProbeBusy)
        ));
        leases.pop();
        let last = sessions[8].acquire().unwrap();
        drop(last);
        drop(leases);
        assert_eq!(global.available_permits(), NATIVE_GLOBAL_PROBE_LIMIT);
        assert!(sessions.iter().all(|s| s.snapshot().active_probes == 0));
    }
    #[tokio::test]
    async fn cancellation_is_biased_and_drain_tracks_actual_lease() {
        let global = Arc::new(Semaphore::new(1));
        let s = session(1, global.clone());
        let mut lease = s.acquire().unwrap();
        let other = s.clone();
        let task = tokio::spawn(async move {
            let result = run_cancelled(&mut lease.cancelled, std::future::pending::<()>()).await;
            assert!(matches!(result, Err(SupervisorError::NativeSessionStopped)));
            // A cancelled future still owns its lease until its scope ends.
            assert_eq!(lease.session.snapshot().active_probes, 1);
        });
        tokio::task::yield_now().await;
        other.stop();
        assert_eq!(s.snapshot().state, NativeSessionState::Draining);
        assert!(!s.drained());
        assert!(matches!(
            s.acquire(),
            Err(SupervisorError::NativeSessionStopped)
        ));
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(s.drained());
        assert_eq!(global.available_permits(), 1);
        let mut receiver = s.0.cancel.subscribe();
        assert!(matches!(
            run_cancelled(&mut receiver, std::future::ready(1)).await,
            Err(SupervisorError::NativeSessionStopped)
        ));
    }
    #[tokio::test]
    async fn abandoned_probe_releases_budget_and_credential_lease() {
        let global = Arc::new(Semaphore::new(1));
        let s = session(1, global.clone());
        let mut lease = s.acquire().unwrap();
        let task = tokio::spawn(async move {
            let _ = run_cancelled(&mut lease.cancelled, std::future::pending::<()>()).await;
            drop(lease);
        });
        tokio::task::yield_now().await;
        assert_eq!(s.snapshot().active_probes, 1);
        assert_eq!(global.available_permits(), 0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(s.snapshot().active_probes, 0);
        assert_eq!(global.available_permits(), 1);
        s.stop();
        assert!(s.drained());
    }

    #[tokio::test]
    async fn explicit_probe_consent_and_stopped_session_are_pre_network_gates() {
        let s = session(1, Arc::new(Semaphore::new(1)));
        let dest = Destination::new("fixture.test", 443).unwrap();
        assert!(matches!(
            s.probe(&dest, Duration::from_secs(1), false).await,
            Err(SupervisorError::ConsentRequired)
        ));
        assert!(matches!(
            s.probe(&dest, Duration::ZERO, true).await,
            Err(SupervisorError::Invalid)
        ));
        s.stop();
        assert!(matches!(
            s.probe(&dest, Duration::from_secs(1), true).await,
            Err(SupervisorError::NativeSessionStopped)
        ));
        assert!(s.drained());
    }
}

#[cfg(test)]
#[path = "native_listener_tls_tests.rs"]
mod tls_acceptance;
