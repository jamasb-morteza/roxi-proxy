use crate::providers::{
    dto::{
        MAX_PREVIEW_BYTES, MAX_PREVIEW_ROWS, MetadataPreview, MetadataPreviewInput,
        MetadataPreviewRow, MetadataPreviewState,
    },
    errors::ProviderError,
    models::{Profile, ProfileSpec},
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
pub(super) fn parse_batch(raw: &[u8]) -> Result<MetadataPreviewInput, ProviderError> {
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
    Ok(input)
}

pub(super) fn review_token(raw: &[u8], profiles: &[Profile]) -> Result<String, ProviderError> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"roxiproxy-metadata-import-v1");
    digest.update(&(raw.len() as u64).to_be_bytes());
    digest.update(raw);
    for p in profiles {
        let bytes = serde_json::to_vec(&(p.id.as_str(), p.revision, &p.spec, p.has_credential))
            .map_err(|_| ProviderError::Storage)?;
        digest.update(&(bytes.len() as u64).to_be_bytes());
        digest.update(&bytes);
    }
    Ok(hex::encode(digest.finish().as_ref()))
}

pub fn preview_profile_metadata(data: &Path, raw: &[u8]) -> Result<MetadataPreview, ProviderError> {
    let input = parse_batch(raw)?;
    // A genuinely absent directory can be previewed without initialization.
    // Existing, inaccessible or inconsistent storage is not treated as empty.
    let directory = data.join("profiles");
    let existing = match std::fs::symlink_metadata(&directory) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(ProviderError::Storage),
        Ok(_) => Some(SqliteProfiles::open_existing(data)?.metadata_snapshot()?),
    };
    let mut preview = build_preview(&input, existing.as_deref().unwrap_or(&[]))?;
    preview.storage_initialized = existing.is_some();
    preview.review_token = existing
        .as_ref()
        .map(|rows| review_token(raw, rows))
        .transpose()?;
    Ok(preview)
}

pub(super) fn build_preview(
    input: &MetadataPreviewInput,
    existing: &[Profile],
) -> Result<MetadataPreview, ProviderError> {
    let mut keys = HashMap::<String, usize>::new();
    for profile in existing {
        *keys.entry(similarity_key(&profile.spec)?).or_default() += 1;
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
        review_token: None,
        existing_profiles: existing.len(),
        storage_initialized: true,
        writes_performed: false,
        runtime_ready: false,
    })
}
