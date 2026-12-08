use crate::providers::{
    dto::{NativeProbeReport, SessionProbeHistory},
    errors::ProviderError,
    models::{Profile, ProfileId, SessionProbeScope},
    repositories::SqliteProfiles,
};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub fn initialize_session_probe_history(data: &Path, consent: bool) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(data)?.initialize_session_probe_history()
}
pub fn session_probe_history(
    data: &Path,
    scope: &SessionProbeScope,
    limit: u16,
    before: Option<i64>,
) -> Result<SessionProbeHistory, ProviderError> {
    SqliteProfiles::open_existing(data)?.session_probe_history(scope, limit, before)
}
/// Trusted daemon caller only. Old stores remain read-only during diagnostics.
pub fn record_session_probe_result(
    data: &Path,
    profile: &Profile,
    scope: &SessionProbeScope,
    generation: &str,
    elapsed: Duration,
    result: &Result<NativeProbeReport, ProviderError>,
) -> Result<(), ProviderError> {
    let completed = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ProviderError::Storage)?
            .as_millis(),
    )
    .map_err(|_| ProviderError::Storage)?;
    if !SqliteProfiles::open_existing(data)?.session_probe_history_enabled()? {
        return Ok(());
    }
    SqliteProfiles::open_existing_writable(data)?.record_session_probe(
        profile,
        scope,
        &ProfileId::parse(generation)?,
        elapsed,
        completed,
        result,
    )
}
