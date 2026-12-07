use roxiproxy_core::providers::{
    contracts::ProfileRepository, models::ProfileId, repositories::SqliteProfiles,
};
use roxiproxy_ipc::dto::{PROFILE_PAGE_LIMIT, ProfilePage, RemoteErrorCode, SavedProfileInfo};
use std::path::Path;

/// Metadata only: do not decrypt credentials or create a missing repository.
pub fn list_saved_profiles(
    data: &Path,
    limit: u16,
    after: Option<&str>,
) -> Result<ProfilePage, RemoteErrorCode> {
    if !(1..=PROFILE_PAGE_LIMIT).contains(&limit) {
        return Err(RemoteErrorCode::InvalidRequest);
    }
    let after = after
        .map(ProfileId::parse)
        .transpose()
        .map_err(|_| RemoteErrorCode::InvalidRequest)?;
    let repo = SqliteProfiles::open_existing(data)
        .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)?;
    let mut rows = repo
        .list(limit + 1, after.as_ref())
        .map_err(|_| RemoteErrorCode::ProfileStoreUnavailable)?;
    let more = rows.len() > usize::from(limit);
    rows.truncate(usize::from(limit));
    let next_after = if more {
        rows.last().map(|p| p.id.as_str().into())
    } else {
        None
    };
    Ok(ProfilePage {
        next_after,
        profiles: rows
            .into_iter()
            .map(|p| SavedProfileInfo {
                id: p.id.as_str().into(),
                revision: p.revision,
                label: p.spec.label,
                engine: p.spec.engine,
                protocol: p.spec.protocol,
                transport: p.spec.transport,
                security: p.spec.security,
                has_credential: p.has_credential,
            })
            .collect(),
    })
}
