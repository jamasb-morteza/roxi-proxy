use roxiproxy_core::providers::{
    actions::record_session_probe_result,
    dto::NativeProbeReport,
    errors::ProviderError,
    models::{Profile, SessionProbeScope},
};
use std::{path::PathBuf, time::Duration};

/// Preserve the actual outcome even if optional history storage fails.
pub(crate) async fn persist_listener_observation(
    data: PathBuf,
    profile: Profile,
    scope: SessionProbeScope,
    generation: String,
    elapsed: Duration,
    result: Result<NativeProbeReport, ProviderError>,
) -> Result<NativeProbeReport, ProviderError> {
    tokio::task::spawn_blocking(move || {
        if let Err(error) =
            record_session_probe_result(&data, &profile, &scope, &generation, elapsed, &result)
        {
            tracing::warn!(code = error.code(), "Diagnostic history unavailable");
        }
        result
    })
    .await
    .map_err(|_| ProviderError::Storage)?
}
