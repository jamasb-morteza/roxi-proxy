use crate::providers::{
    dto::DetachedReferences, errors::ProviderError, models::SubscriptionId,
    repositories::SqliteProfiles,
};
use std::path::Path;
pub fn initialize_detached_references(data: &Path, consent: bool) -> Result<u32, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    SqliteProfiles::open_existing_writable(data)?.initialize_detached_references()
}
pub fn detached_references(
    data: &Path,
    id: &SubscriptionId,
    limit: u16,
    after: Option<&str>,
) -> Result<DetachedReferences, ProviderError> {
    SqliteProfiles::open_existing(data)?.detached_references(id, limit, after)
}
