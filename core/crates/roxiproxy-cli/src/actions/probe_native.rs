use crate::dto::ErrorResponse;
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::probe_native,
        contracts::ProfileRepository,
        dto::NativeProbeReport,
        errors::ProviderError,
        models::{Destination, ProfileId},
        repositories::SqliteProfiles,
    },
};
use std::time::Duration;

pub async fn probe_saved_native(
    paths: &AppPaths,
    id: &str,
    revision: u64,
    host: &str,
    port: u16,
    timeout_ms: u64,
    consent: bool,
) -> Result<NativeProbeReport, ErrorResponse> {
    if !consent {
        return Err(ProviderError::ConsentRequired.into());
    }
    let id = ProfileId::parse(id)?;
    let dest = Destination::new(host, port)?;
    let (profile, credential) = {
        let repository = SqliteProfiles::open_existing(paths.data_dir())?;
        let profile = repository.get(&id)?;
        if profile.revision != revision {
            return Err(ProviderError::Conflict.into());
        }
        let credential = repository.credential(&id, revision)?;
        (profile, credential)
    };
    probe_native(
        &profile,
        credential.as_ref(),
        &dest,
        Duration::from_millis(timeout_ms),
        consent,
    )
    .await
    .map_err(Into::into)
}
