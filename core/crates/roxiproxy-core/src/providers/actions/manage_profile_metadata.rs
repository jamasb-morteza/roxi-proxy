use crate::providers::{
    contracts::{CredentialChange, ProfileRepository},
    dto::ProfileMetadata,
    errors::ProviderError,
    models::{ProfileId, ProfileSpec},
    repositories::SqliteProfiles,
};
use std::path::Path;

pub fn show_profile(data: &Path, id: &ProfileId) -> Result<ProfileMetadata, ProviderError> {
    Ok(SqliteProfiles::open_existing(data)?.get(id)?.into())
}
pub fn create_profile(
    data: &Path,
    spec: &ProfileSpec,
    consent: bool,
) -> Result<ProfileMetadata, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    spec.validate()?;
    Ok(SqliteProfiles::open(data)?.create(spec, None)?.into())
}
pub fn update_profile(
    data: &Path,
    id: &ProfileId,
    revision: u64,
    spec: &ProfileSpec,
    consent: bool,
) -> Result<ProfileMetadata, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    if revision == 0 {
        return Err(ProviderError::InvalidField("revision"));
    }
    spec.validate()?;
    // Check an existing row before obtaining a writable handle. Keep never
    // permits credential reassociation to a changed endpoint.
    let old = SqliteProfiles::open_existing(data)?.get(id)?;
    if old.revision != revision {
        return Err(ProviderError::Conflict);
    }
    Ok(SqliteProfiles::open(data)?
        .update(id, revision, spec, CredentialChange::Keep)?
        .into())
}
pub fn rename_profile(
    data: &Path,
    id: &ProfileId,
    revision: u64,
    label: &str,
    consent: bool,
) -> Result<ProfileMetadata, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    if revision == 0 {
        return Err(ProviderError::InvalidField("revision"));
    }
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 160 || trimmed.chars().any(char::is_control) {
        return Err(ProviderError::InvalidField("label"));
    }
    let old = SqliteProfiles::open_existing(data)?.get(id)?;
    if old.revision != revision {
        return Err(ProviderError::Conflict);
    }
    let mut spec = old.spec;
    spec.label = trimmed.to_owned();
    spec.validate()?;
    Ok(SqliteProfiles::open(data)?
        .update(id, revision, &spec, CredentialChange::Keep)?
        .into())
}
pub fn delete_profile(
    data: &Path,
    id: &ProfileId,
    revision: u64,
    consent: bool,
) -> Result<(), ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    if revision == 0 {
        return Err(ProviderError::InvalidField("revision"));
    }
    let old = SqliteProfiles::open_existing(data)?.get(id)?;
    if old.revision != revision {
        return Err(ProviderError::Conflict);
    }
    SqliteProfiles::open(data)?.delete(id, revision)
}
