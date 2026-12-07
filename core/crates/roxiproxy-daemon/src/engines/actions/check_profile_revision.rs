use crate::engines::models::ProfileBinding;
use roxiproxy_core::providers::{
    contracts::ProfileRepository, errors::ProviderError, repositories::SqliteProfiles,
};
use std::path::Path;

/// Metadata-only point-in-time comparison. Do not initialize a missing
/// store, decrypt secrets or confuse storage errors with a confirmed edit.
pub fn check_profile_revision(
    data: &Path,
    binding: &ProfileBinding,
) -> Result<bool, ProviderError> {
    match SqliteProfiles::open_existing(data)?.get(&binding.profile_id) {
        Ok(profile) => {
            Ok(profile.revision == binding.revision && profile.spec.protocol == binding.protocol)
        }
        Err(ProviderError::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}
