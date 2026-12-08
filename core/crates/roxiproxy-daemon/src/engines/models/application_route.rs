use super::{NativeSession, NativeSessionIdentity};
use crate::engines::{dto::NativeListenerAccess, errors::SupervisorError};
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        dto::{ApplicationPreflightInput, ApplicationPreflightReview},
        models::Destination,
    },
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::task::JoinHandle;

/// A non-cloneable in-process owner of one reviewed, destination-scoped
/// listener. It never exports endpoint access, process argv or credentials.
pub struct ApplicationRoute {
    pub(crate) paths: AppPaths,
    pub(crate) input: ApplicationPreflightInput,
    pub(crate) review: ApplicationPreflightReview,
    pub(crate) session: NativeSession,
    pub(crate) access: Option<Arc<NativeListenerAccess>>,
    pub(crate) expires: Instant,
    expiry_task: Option<JoinHandle<()>>,
    pub(crate) checked: bool,
}
impl ApplicationRoute {
    pub(crate) fn new(
        paths: AppPaths,
        input: ApplicationPreflightInput,
        review: ApplicationPreflightReview,
        session: NativeSession,
        ttl: Duration,
    ) -> Result<Self, SupervisorError> {
        if review.application_id != input.application_id
            || review.profile_id != input.profile_id
            || review.profile_revision != input.profile_revision
            || session.identity().profile.profile_id.as_str() != input.profile_id
            || session.identity().profile.revision != input.profile_revision
            || review.timeout_ms != input.timeout_ms
            || review.execution_authorized
            || review.direct_fallback
            || review.destination
                != Destination::new(&input.host, input.port)
                    .map_err(SupervisorError::NativeProbe)?
                    .authority()
        {
            return Err(SupervisorError::IdentityMismatch);
        }
        session.claim_application_owner()?;
        let expires = Instant::now() + ttl;
        let owned = session.clone();
        let expiry_task = tokio::spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(expires)).await;
            owned.stop();
        });
        Ok(Self {
            paths,
            input,
            review,
            session,
            access: None,
            expires,
            expiry_task: Some(expiry_task),
            checked: false,
        })
    }
    pub fn identity(&self) -> &NativeSessionIdentity {
        self.session.identity()
    }
    pub fn close(&mut self) {
        self.checked = false;
        self.session.stop();
        self.access.take();
        if let Some(task) = self.expiry_task.take() {
            task.abort();
        }
    }
    pub(crate) fn current_access(&self) -> Result<&NativeListenerAccess, SupervisorError> {
        if Instant::now() >= self.expires {
            return Err(SupervisorError::NotReady);
        }
        let access = self.access.as_deref().ok_or(SupervisorError::NotReady)?;
        let host = self
            .input
            .host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|_| self.input.host.clone());
        let target =
            Destination::new(&host, self.input.port).map_err(SupervisorError::NativeProbe)?;
        if access.destination != target || !self.session.application_owned() {
            return Err(SupervisorError::IdentityMismatch);
        }
        self.session.check_listener(access)?;
        Ok(access)
    }
}
impl Drop for ApplicationRoute {
    fn drop(&mut self) {
        self.close()
    }
}
