use crate::providers::{
    actions::assess_refresh_schedule,
    dto::{RefreshSchedule, SavedRefreshPolicy},
    errors::ProviderError,
    models::{RefreshPolicy, SubscriptionId},
    repositories::SqliteProfiles,
};
use std::path::Path;

pub fn initialize_refresh_policy(data: &Path, consent: bool) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(data)?.initialize_refresh_policy()
}
pub fn saved_refresh_policy(
    data: &Path,
    id: &SubscriptionId,
) -> Result<SavedRefreshPolicy, ProviderError> {
    SqliteProfiles::open_existing(data)?.saved_refresh_policy(id)
}
pub fn set_refresh_policy(
    data: &Path,
    id: &SubscriptionId,
    revision: i64,
    enabled: bool,
    policy: RefreshPolicy,
    consent: bool,
) -> Result<SavedRefreshPolicy, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(data)?.set_refresh_policy(id, revision, enabled, policy)
}
pub fn assess_saved_refresh_policy(
    data: &Path,
    id: &SubscriptionId,
) -> Result<RefreshSchedule, ProviderError> {
    let saved = saved_refresh_policy(data, id)?;
    if !saved.enabled {
        return Err(ProviderError::InvalidField("refresh_policy_disabled"));
    }
    assess_refresh_schedule(
        data,
        id,
        RefreshPolicy::new(
            saved.interval_seconds.into(),
            saved.retry_base_seconds.into(),
            saved.retry_limit,
        )?,
    )
}
