use super::preview_profile_metadata::review_token;
use crate::providers::{
    dto::{
        ImportedMetadata, MAX_PREVIEW_BYTES, MAX_PREVIEW_ROWS, MetadataReimportInput,
        MetadataReimportPreview, MetadataReimportReceipt, MetadataReimportRow,
    },
    errors::ProviderError,
    models::{MetadataChange, Profile, ProfileId},
    repositories::SqliteProfiles,
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

fn parse(raw: &[u8]) -> Result<MetadataReimportInput, ProviderError> {
    if raw.len() > MAX_PREVIEW_BYTES {
        return Err(ProviderError::InvalidField("reimport_size"));
    }
    let input: MetadataReimportInput =
        serde_json::from_slice(raw).map_err(|_| ProviderError::InvalidField("reimport"))?;
    if input.schema_version != 1
        || input.updates.is_empty()
        || input.updates.len() > MAX_PREVIEW_ROWS
    {
        return Err(ProviderError::InvalidField("reimport"));
    }
    let mut ids = HashSet::new();
    for row in &input.updates {
        if !ids.insert(ProfileId::parse(&row.id)?) || row.expected_revision == 0 {
            return Err(ProviderError::InvalidField("reimport_identity"));
        }
        row.spec.validate()?;
    }
    Ok(input)
}

fn plan(
    input: &MetadataReimportInput,
    existing: &[Profile],
) -> Result<(Vec<MetadataReimportRow>, Vec<MetadataChange>), ProviderError> {
    let by_id: HashMap<_, _> = existing.iter().map(|p| (p.id.as_str(), p)).collect();
    let mut rows = Vec::new();
    let mut changes = Vec::new();
    for (index, entry) in input.updates.iter().enumerate() {
        let old = by_id
            .get(entry.id.as_str())
            .ok_or(ProviderError::NotFound)?;
        if old.revision != entry.expected_revision {
            return Err(ProviderError::Conflict);
        }
        let changed = old.spec != entry.spec;
        let endpoint_changed = !old.spec.same_endpoint(&entry.spec);
        if endpoint_changed && old.has_credential {
            return Err(ProviderError::InvalidField("credential_change_required"));
        }
        if changed {
            if old.revision >= i64::MAX as u64 {
                return Err(ProviderError::Conflict);
            }
            changes.push(MetadataChange {
                index,
                id: old.id.clone(),
                expected_revision: old.revision,
                spec: entry.spec.clone(),
            });
        }
        rows.push(MetadataReimportRow {
            index,
            id: entry.id.clone(),
            revision: old.revision,
            changed,
            endpoint_changed,
            has_credential: old.has_credential,
        });
    }
    Ok((rows, changes))
}

pub fn preview_metadata_reimport(
    data: &Path,
    raw: &[u8],
) -> Result<MetadataReimportPreview, ProviderError> {
    let input = parse(raw)?;
    let existing = SqliteProfiles::open_existing(data)?.metadata_snapshot()?;
    let (rows, _) = plan(&input, &existing)?;
    Ok(MetadataReimportPreview {
        schema_version: 1,
        rows,
        review_token: review_token(raw, &existing)?,
        writes_performed: false,
        runtime_ready: false,
    })
}

pub fn apply_metadata_reimport(
    data: &Path,
    raw: &[u8],
    expected: &str,
    consent: bool,
) -> Result<MetadataReimportReceipt, ProviderError> {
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
    let input = parse(raw)?;
    let updated =
        SqliteProfiles::open_existing_writable(data)?.replace_metadata_batch(|existing| {
            if review_token(raw, existing)? != expected {
                return Err(ProviderError::Conflict);
            }
            Ok(plan(&input, existing)?.1)
        })?;
    let unchanged = input.updates.len() - updated.len();
    Ok(MetadataReimportReceipt {
        schema_version: 1,
        updated: updated
            .into_iter()
            .map(|(index, p)| ImportedMetadata {
                index,
                id: p.id.as_str().into(),
                revision: p.revision,
            })
            .collect(),
        unchanged,
        runtime_ready: false,
    })
}
