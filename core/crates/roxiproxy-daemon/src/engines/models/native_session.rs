use super::{InstanceId, ProfileBinding};
use crate::engines::{dto::NativeSessionProbe, errors::SupervisorError};
use roxiproxy_core::providers::{
    actions::probe_native,
    adapters::native::NativeConnector,
    models::{Credential, Destination, Profile},
};
use std::{
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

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
    // These are diagnostic sessions, never routing endpoints.
    pub listener_observed: bool,
    pub route_authorized: bool,
}

struct CapturedProfile {
    profile: Profile,
    credential: Option<Credential>,
}
struct State {
    captured: Option<Arc<CapturedProfile>>,
    active: usize,
}
struct Inner {
    identity: NativeSessionIdentity,
    state: Mutex<State>,
    cancel: watch::Sender<bool>,
    global: Arc<Semaphore>,
}
/// Internal diagnostic handle. No persistent listener and no raw stream escapes.
#[derive(Clone)]
pub struct NativeSession(Arc<Inner>);
impl NativeSession {
    pub(crate) fn new(
        identity: NativeSessionIdentity,
        profile: Profile,
        credential: Option<Credential>,
        global: Arc<Semaphore>,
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
                captured: Some(Arc::new(CapturedProfile {
                    profile,
                    credential,
                })),
                active: 0,
            }),
            cancel,
            global,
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
            listener_observed: false,
            route_authorized: false,
        }
    }
    pub(crate) fn stop(&self) {
        let mut state = self.state();
        // Remove the stored secret immediately. In-flight probes own their
        // bounded lease until cancellation completes; no new admission.
        state.captured.take();
        self.0.cancel.send_replace(true);
    }
    pub(crate) fn drained(&self) -> bool {
        let state = self.state();
        state.captured.is_none() && state.active == 0
    }
    fn acquire(&self) -> Result<ProbeLease, SupervisorError> {
        let mut state = self.state();
        let captured = state
            .captured
            .as_ref()
            .ok_or(SupervisorError::NativeSessionStopped)?
            .clone();
        if state.active >= NATIVE_SESSION_PROBE_LIMIT {
            return Err(SupervisorError::NativeProbeBusy);
        }
        let global = self
            .0
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| SupervisorError::NativeProbeBusy)?;
        let cancelled = self.0.cancel.subscribe();
        state.active += 1;
        Ok(ProbeLease {
            session: self.clone(),
            captured: Some(captured),
            global: Some(global),
            cancelled,
        })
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
            probe_native(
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
struct ProbeLease {
    session: NativeSession,
    captured: Option<Arc<CapturedProfile>>,
    global: Option<OwnedSemaphorePermit>,
    cancelled: watch::Receiver<bool>,
}
impl Drop for ProbeLease {
    fn drop(&mut self) {
        // Release retained credential and global permit before publishing drain.
        self.captured.take();
        self.global.take();
        let mut state = self.session.state();
        state.active -= 1;
    }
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
