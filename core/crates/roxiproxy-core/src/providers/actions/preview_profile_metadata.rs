use crate::providers::{
    dto::{
        MAX_PREVIEW_BYTES, MAX_PREVIEW_ROWS, MetadataPreview, MetadataPreviewInput,
        MetadataPreviewRow, MetadataPreviewState,
    },
    errors::ProviderError,
    models::ProfileSpec,
    repositories::SqliteProfiles,
};
use std::{collections::HashMap, net::IpAddr, path::Path};

fn similarity_key(spec: &ProfileSpec) -> Result<String, ProviderError> {
    let host = spec
        .host
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| spec.host.trim_end_matches('.').to_ascii_lowercase());
    // Not a full connection identity: metadata lacks authentication and
    // provider-specific transport options. Never use this for auto-merge.
    serde_json::to_string(&(
        spec.engine,
        spec.protocol,
        host,
        spec.port,
        spec.transport,
        spec.security,
    ))
    .map_err(|_| ProviderError::InvalidField("spec"))
}
pub fn preview_profile_metadata(data: &Path, raw: &[u8]) -> Result<MetadataPreview, ProviderError> {
    if raw.len() > MAX_PREVIEW_BYTES {
        return Err(ProviderError::InvalidField("preview_size"));
    }
    let input: MetadataPreviewInput =
        serde_json::from_slice(raw).map_err(|_| ProviderError::InvalidField("preview"))?;
    if input.schema_version != 1
        || input.profiles.is_empty()
        || input.profiles.len() > MAX_PREVIEW_ROWS
    {
        return Err(ProviderError::InvalidField("preview"));
    }
    // A genuinely absent directory can be previewed without initialization.
    // Existing, inaccessible or inconsistent storage is not treated as empty.
    let directory = data.join("profiles");
    let existing = match std::fs::symlink_metadata(&directory) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(ProviderError::Storage),
        Ok(_) => Some(SqliteProfiles::open_existing(data)?.metadata_snapshot()?),
    };
    let mut keys = HashMap::<String, usize>::new();
    if let Some(profiles) = &existing {
        for profile in profiles {
            *keys.entry(similarity_key(&profile.spec)?).or_default() += 1;
        }
    }
    let mut first = HashMap::<String, usize>::new();
    let mut rows = Vec::with_capacity(input.profiles.len());
    for (index, spec) in input.profiles.iter().enumerate() {
        if let Err(error) = spec.validate() {
            rows.push(MetadataPreviewRow {
                index,
                state: MetadataPreviewState::Invalid,
                existing_matches: 0,
                repeated_from: None,
                error_code: Some(error.code()),
            });
            continue;
        }
        let key = similarity_key(spec)?;
        let existing_matches = keys.get(&key).copied().unwrap_or(0);
        let repeated_from = first.get(&key).copied();
        first.entry(key).or_insert(index);
        let state = if repeated_from.is_some() {
            MetadataPreviewState::RepeatedMetadata
        } else if existing_matches > 0 {
            MetadataPreviewState::SimilarMetadata
        } else {
            MetadataPreviewState::NewMetadata
        };
        rows.push(MetadataPreviewRow {
            index,
            state,
            existing_matches,
            repeated_from,
            error_code: None,
        });
    }
    Ok(MetadataPreview {
        schema_version: 1,
        rows,
        existing_profiles: existing.as_ref().map_or(0, Vec::len),
        storage_initialized: existing.is_some(),
        writes_performed: false,
        runtime_ready: false,
    })
}
