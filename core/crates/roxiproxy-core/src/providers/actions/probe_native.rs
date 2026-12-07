use crate::providers::{
    adapters::native::NativeConnector,
    dto::NativeProbeReport,
    errors::ProviderError,
    models::{Credential, Destination, Profile},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Only an explicitly requested authenticated HTTPS destination, no redirect
/// or fallback; status is an observation, not general route readiness.
pub async fn probe_native(
    profile: &Profile,
    credential: Option<&Credential>,
    destination: &Destination,
    deadline: Duration,
    consent: bool,
) -> Result<NativeProbeReport, ProviderError> {
    probe_native_with_connector(
        &NativeConnector::new(),
        profile,
        credential,
        destination,
        deadline,
        consent,
    )
    .await
}

/// Shared trusted in-process implementation; ordinary callers use public
/// WebPKI roots via probe_native. No trust parameters are accepted on IPC.
pub async fn probe_native_with_connector(
    connector: &NativeConnector,
    profile: &Profile,
    credential: Option<&Credential>,
    destination: &Destination,
    deadline: Duration,
    consent: bool,
) -> Result<NativeProbeReport, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    let start = Instant::now();
    let status = connector
        .https_status(profile, credential, destination, deadline)
        .await?;
    Ok(NativeProbeReport {
        profile_id: profile.id.as_str().into(),
        revision: profile.revision,
        protocol: profile.spec.protocol,
        destination: destination.authority(),
        status,
        latency_ms: start.elapsed().as_millis() as u64,
        checked_at_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        route_verified: true,
        response_success: (200..300).contains(&status),
    })
}
