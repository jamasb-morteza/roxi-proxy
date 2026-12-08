use crate::providers::{
    dto::{NativeProbeReport, ProbeHistory},
    errors::ProviderError,
    models::{Destination, Profile, ProfileId},
    repositories::SqliteProfiles,
};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub fn initialize_probe_history(data: &Path, consent: bool) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(data)?.initialize_probe_history()
}
pub fn probe_history(
    data: &Path,
    id: &ProfileId,
    revision: u64,
    target: &Destination,
    limit: u16,
    before: Option<i64>,
) -> Result<ProbeHistory, ProviderError> {
    SqliteProfiles::open_existing(data)?.probe_history(id, revision, target, limit, before)
}
/// Called by trusted application code after an already consented probe.
pub fn record_native_probe_result(
    data: &Path,
    profile: &Profile,
    target: &Destination,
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
    SqliteProfiles::open_existing_writable(data)?
        .record_probe(profile, target, elapsed, completed, result)
}
