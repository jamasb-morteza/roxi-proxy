use crate::providers::{
    contracts::SubscriptionRepository,
    dto::{SubscriptionMetadata, SubscriptionPage},
    errors::ProviderError,
    models::{SubscriptionId, SubscriptionReference, validate_subscription_label},
    repositories::SqliteProfiles,
};
use std::path::Path;

fn require_consent(consent: bool) -> Result<(), ProviderError> {
    if consent {
        Ok(())
    } else {
        Err(ProviderError::ConsentRequired)
    }
}
pub fn initialize_subscriptions(data: &Path, consent: bool) -> Result<u32, ProviderError> {
    require_consent(consent)?;
    SqliteProfiles::open_existing_writable(data)?.initialize_subscriptions()
}
pub fn create_subscription(
    data: &Path,
    label: &str,
    consent: bool,
) -> Result<SubscriptionMetadata, ProviderError> {
    require_consent(consent)?;
    validate_subscription_label(label)?;
    Ok(SqliteProfiles::open_existing_writable(data)?
        .create_subscription(label)?
        .into())
}
pub fn show_subscription(
    data: &Path,
    id: &SubscriptionId,
) -> Result<SubscriptionMetadata, ProviderError> {
    Ok(SqliteProfiles::open_existing(data)?
        .get_subscription(id)?
        .into())
}
pub fn list_subscriptions(
    data: &Path,
    limit: u16,
    after: Option<&SubscriptionId>,
) -> Result<SubscriptionPage, ProviderError> {
    if !(1..=50).contains(&limit) {
        return Err(ProviderError::InvalidField("limit"));
    }
    let mut items = SqliteProfiles::open_existing(data)?.list_subscriptions(limit + 1, after)?;
    let more = items.len() > usize::from(limit);
    items.truncate(usize::from(limit));
    let next_after = if more {
        items.last().map(|x| x.id.as_str().into())
    } else {
        None
    };
    Ok(SubscriptionPage {
        subscriptions: items.into_iter().map(Into::into).collect(),
        next_after,
    })
}
pub fn rename_subscription(
    data: &Path,
    id: &SubscriptionId,
    revision: u64,
    label: &str,
    consent: bool,
) -> Result<SubscriptionMetadata, ProviderError> {
    require_consent(consent)?;
    Ok(SqliteProfiles::open_existing_writable(data)?
        .rename_subscription(id, revision, label)?
        .into())
}
pub fn replace_subscription_references(
    data: &Path,
    id: &SubscriptionId,
    revision: u64,
    references: &[SubscriptionReference],
    consent: bool,
) -> Result<SubscriptionMetadata, ProviderError> {
    require_consent(consent)?;
    Ok(SqliteProfiles::open_existing_writable(data)?
        .replace_subscription_references(id, revision, references)?
        .into())
}
pub fn delete_subscription(
    data: &Path,
    id: &SubscriptionId,
    revision: u64,
    consent: bool,
) -> Result<(), ProviderError> {
    require_consent(consent)?;
    SqliteProfiles::open_existing_writable(data)?.delete_subscription(id, revision)
}
