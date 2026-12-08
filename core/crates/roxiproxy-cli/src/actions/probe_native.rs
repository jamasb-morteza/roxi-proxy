use crate::dto::ErrorResponse;
use roxiproxy_core::{
    paths::AppPaths,
    providers::{
        actions::{probe_native, record_native_probe_result},
        contracts::ProfileRepository,
        dto::NativeProbeReport,
        errors::ProviderError,
        models::{Destination, ProfileId},
        repositories::SqliteProfiles,
    },
};
use std::time::{Duration, Instant};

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
    let (profile, credential, history_enabled) = {
        let repository = SqliteProfiles::open_existing(paths.data_dir())?;
        let profile = repository.get(&id)?;
        if profile.revision != revision {
            return Err(ProviderError::Conflict.into());
        }
        let credential = repository.credential(&id, revision)?;
        let history_enabled = repository.probe_history_enabled()?;
        (profile, credential, history_enabled)
    };
    let started = Instant::now();
    let result = probe_native(
        &profile,
        credential.as_ref(),
        &dest,
        Duration::from_millis(timeout_ms),
        consent,
    )
    .await;
    if history_enabled {
        let history = record_native_probe_result(
            paths.data_dir(),
            &profile,
            &dest,
            started.elapsed(),
            &result,
        );
        if history.is_err() {
            return match result{
                Ok(_)=>Err(ErrorResponse{code:"PROBE_HISTORY_UNCONFIRMED",message:"Probe completed, but its history could not be committed. No current result is asserted.".into()}),
                Err(error)=>Err(ErrorResponse{code:error.code(),message:format!("{}; probe history could not be committed",error)})
            };
        }
    }
    result.map_err(Into::into)
}
