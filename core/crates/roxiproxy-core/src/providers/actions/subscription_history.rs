use crate::providers::{
    dto::SubscriptionHistory, errors::ProviderError, models::SubscriptionId,
    repositories::SqliteProfiles,
};
use std::path::Path;

pub fn initialize_subscription_history(data: &Path, consent: bool) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(data)?.initialize_subscription_history()
}
pub fn subscription_history(
    data: &Path,
    id: &SubscriptionId,
    limit: u16,
    before: Option<u64>,
) -> Result<SubscriptionHistory, ProviderError> {
    SqliteProfiles::open_existing(data)?.subscription_history(id, limit, before)
}
