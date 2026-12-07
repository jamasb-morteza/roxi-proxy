use super::preview_profile_metadata::{build_preview, parse_batch, review_token};
use crate::providers::{
    dto::{ImportedMetadata, MetadataImportReceipt, MetadataPreviewState},
    errors::ProviderError,
    repositories::SqliteProfiles,
};
use std::path::Path;

/// Append only reviewed, structurally new metadata. Similar entries are
/// skipped, never merged. Invalid entries reject the whole operation.
pub fn apply_profile_metadata(
    data: &Path,
    raw: &[u8],
    expected: &str,
    consent: bool,
) -> Result<MetadataImportReceipt, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    if expected.len() != 64
        || !expected
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProviderError::InvalidField("review_token"));
    }
    let input = parse_batch(raw)?;
    for spec in &input.profiles {
        spec.validate()?;
    }
    let mut skipped_similar = 0;
    let mut skipped_repeated = 0;
    let mut repo = SqliteProfiles::open_existing_writable(data)?;
    let inserted = repo.append_metadata_batch(|existing| {
        if review_token(raw, existing)? != expected {
            return Err(ProviderError::Conflict);
        }
        let preview = build_preview(&input, existing)?;
        let mut selected = Vec::new();
        for row in preview.rows {
            match row.state {
                MetadataPreviewState::NewMetadata => {
                    selected.push((row.index, input.profiles[row.index].clone()))
                }
                MetadataPreviewState::SimilarMetadata => skipped_similar += 1,
                MetadataPreviewState::RepeatedMetadata => skipped_repeated += 1,
                MetadataPreviewState::Invalid => {
                    return Err(ProviderError::InvalidField("preview_row"));
                }
            }
        }
        Ok(selected)
    })?;
    Ok(MetadataImportReceipt {
        schema_version: 1,
        inserted: inserted
            .into_iter()
            .map(|(index, id)| ImportedMetadata {
                index,
                id: id.as_str().into(),
                revision: 1,
            })
            .collect(),
        skipped_similar,
        skipped_repeated,
        runtime_ready: false,
    })
}
