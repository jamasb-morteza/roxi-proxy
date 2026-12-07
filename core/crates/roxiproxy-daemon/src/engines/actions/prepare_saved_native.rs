use super::Supervisor;
use crate::engines::{
    errors::SupervisorError,
    models::{InstanceId, NativeSession},
};
use roxiproxy_core::providers::{
    contracts::ProfileRepository, models::ProfileId, repositories::SqliteProfiles,
};
use std::path::Path;

/// Internal preparation only. Explicit consent and exact revision precede
/// credential capture. The existing database is never initialized or mutated.
pub fn prepare_saved_native(
    supervisor: &mut Supervisor,
    data: &Path,
    id: InstanceId,
    profile_id: &ProfileId,
    revision: u64,
    consent: bool,
) -> Result<NativeSession, SupervisorError> {
    if !consent {
        return Err(SupervisorError::ConsentRequired);
    }
    supervisor.check_admission(&id)?;
    let repo =
        SqliteProfiles::open_existing(data).map_err(|_| SupervisorError::ProfileUnavailable)?;
    let profile = repo
        .get(profile_id)
        .map_err(|_| SupervisorError::ProfileUnavailable)?;
    if profile.revision != revision {
        return Err(SupervisorError::ProfileUnavailable);
    }
    let credential = repo
        .credential(profile_id, revision)
        .map_err(|_| SupervisorError::ProfileUnavailable)?;
    supervisor.prepare_native(id, profile, credential, consent)
}
