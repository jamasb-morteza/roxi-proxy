use crate::engines::{
    actions::Supervisor,
    errors::SupervisorError,
    models::{InstanceId, InstanceSnapshot, SshLaunch},
};
use roxiproxy_core::providers::{
    contracts::ProfileRepository, models::ProfileId, repositories::SqliteProfiles,
};
use std::path::Path;

/// Internal use case, ready for the profile-start IPC contract in RP-04C.04.
/// Read the existing repository only, resolving the credential for the exact
/// requested revision before any child or network operation.
pub fn start_saved_ssh(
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
    let launch = SshLaunch::new(&profile, &credential, retries)?;
    supervisor.start_ssh(instance, launch)
}
