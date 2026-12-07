use crate::engines::{
    actions::Supervisor,
    errors::SupervisorError,
    models::{ExternalLaunch, InstanceId, InstanceSnapshot},
};
use roxiproxy_core::providers::{
    contracts::ProfileRepository, models::ProfileId, repositories::SqliteProfiles,
};
use std::path::Path;
pub async fn start_saved_external(
    supervisor: &mut Supervisor,
    data: &Path,
    instance: InstanceId,
    profile_id: &ProfileId,
    revision: u64,
    retries: u8,
    consent: bool,
) -> Result<InstanceSnapshot, SupervisorError> {
    if !consent {
        return Err(SupervisorError::ConsentRequired);
    }
    let (profile, credential) = {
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
            .map_err(|_| SupervisorError::ProfileUnavailable)?
            .ok_or(SupervisorError::ProfileUnavailable)?;
        (profile, credential)
    };
    supervisor
        .start_external(instance, ExternalLaunch::new(profile, credential, retries)?)
        .await
}
