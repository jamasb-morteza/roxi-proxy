use crate::providers::{
    contracts::GroupRepository,
    dto::{GroupMetadata, GroupPage},
    errors::ProviderError,
    models::{GroupId, MAX_GROUP_MEMBERS, ProfileId, validate_group_label},
    repositories::SqliteProfiles,
};
use std::path::Path;

fn consent_required(consent: bool) -> Result<(), ProviderError> {
    if consent {
        Ok(())
    } else {
        Err(ProviderError::ConsentRequired)
    }
}
pub fn initialize_groups(data: &Path, consent: bool) -> Result<u32, ProviderError> {
    consent_required(consent)?;
    SqliteProfiles::open(data)?.initialize_groups()
}
pub fn create_group(
    data: &Path,
    label: &str,
    consent: bool,
) -> Result<GroupMetadata, ProviderError> {
    consent_required(consent)?;
    validate_group_label(label)?;
    SqliteProfiles::open_existing(data)?;
    Ok(SqliteProfiles::open(data)?.create_group(label)?.into())
}
pub fn show_group(data: &Path, id: &GroupId) -> Result<GroupMetadata, ProviderError> {
    Ok(SqliteProfiles::open_existing(data)?.get_group(id)?.into())
}
pub fn list_groups(
    data: &Path,
    limit: u16,
    after: Option<&GroupId>,
) -> Result<GroupPage, ProviderError> {
    if !(1..=50).contains(&limit) {
        return Err(ProviderError::InvalidField("limit"));
    }
    let mut groups = SqliteProfiles::open_existing(data)?.list_groups(limit + 1, after)?;
    let more = groups.len() > usize::from(limit);
    groups.truncate(usize::from(limit));
    let next_after = if more {
        groups.last().map(|g| g.id.as_str().into())
    } else {
        None
    };
    Ok(GroupPage {
        groups: groups.into_iter().map(Into::into).collect(),
        next_after,
    })
}
fn check_revision(data: &Path, id: &GroupId, revision: u64) -> Result<(), ProviderError> {
    if revision == 0 {
        return Err(ProviderError::InvalidField("revision"));
    }
    if SqliteProfiles::open_existing(data)?.get_group(id)?.revision != revision {
        return Err(ProviderError::Conflict);
    }
    Ok(())
}
pub fn rename_group(
    data: &Path,
    id: &GroupId,
    revision: u64,
    label: &str,
    consent: bool,
) -> Result<GroupMetadata, ProviderError> {
    consent_required(consent)?;
    validate_group_label(label)?;
    check_revision(data, id, revision)?;
    Ok(SqliteProfiles::open(data)?
        .rename_group(id, revision, label)?
        .into())
}
pub fn replace_group_members(
    data: &Path,
    id: &GroupId,
    revision: u64,
    members: &[ProfileId],
    consent: bool,
) -> Result<GroupMetadata, ProviderError> {
    consent_required(consent)?;
    if members.len() > MAX_GROUP_MEMBERS {
        return Err(ProviderError::InvalidField("group_members"));
    }
    check_revision(data, id, revision)?;
    Ok(SqliteProfiles::open(data)?
        .replace_members(id, revision, members)?
        .into())
}
pub fn delete_group(
    data: &Path,
    id: &GroupId,
    revision: u64,
    consent: bool,
) -> Result<(), ProviderError> {
    consent_required(consent)?;
    check_revision(data, id, revision)?;
    SqliteProfiles::open(data)?.delete_group(id, revision)
}
