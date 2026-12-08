use super::preview_profile_metadata::review_token;
use crate::providers::{
    dto::{
        MAX_PREVIEW_BYTES, RefreshRow, RefreshState, SubscriptionRefreshInput,
        SubscriptionRefreshPreview, SubscriptionRefreshReceipt,
    },
    errors::ProviderError,
    models::{
        MAX_SUBSCRIPTION_REFERENCES, RefreshItem, RefreshSnapshot, SubscriptionId,
        validate_source_key,
    },
    repositories::SqliteProfiles,
};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

fn parse(raw: &[u8]) -> Result<(SubscriptionId, SubscriptionRefreshInput), ProviderError> {
    if raw.len() > MAX_PREVIEW_BYTES {
        return Err(ProviderError::InvalidField("refresh_size"));
    }
    let input: SubscriptionRefreshInput =
        serde_json::from_slice(raw).map_err(|_| ProviderError::InvalidField("refresh_snapshot"))?;
    if input.schema_version != 1
        || input.expected_revision == 0
        || input.items.len() > MAX_SUBSCRIPTION_REFERENCES
    {
        return Err(ProviderError::InvalidField("refresh_snapshot"));
    }
    let id = SubscriptionId::parse(&input.subscription_id)?;
    let mut keys = HashSet::new();
    for item in &input.items {
        validate_source_key(&item.source_key)?;
        item.spec.validate()?;
        if !keys.insert(&item.source_key) || item.expected_profile_revision == Some(0) {
            return Err(ProviderError::InvalidField("refresh_item"));
        }
    }
    Ok((id, input))
}
fn token(raw: &[u8], snapshot: &RefreshSnapshot) -> Result<String, ProviderError> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"roxiproxy-subscription-snapshot-v1");
    digest.update(review_token(raw, &snapshot.profiles)?.as_bytes());
    let refs: Vec<_> = snapshot
        .source
        .references
        .iter()
        .map(|r| {
            (
                &r.source_key,
                r.profile_id.as_str(),
                snapshot.shared.contains(&r.profile_id),
            )
        })
        .collect();
    let source = serde_json::to_vec(&(
        snapshot.source.id.as_str(),
        snapshot.source.revision,
        &snapshot.source.label,
        refs,
    ))
    .map_err(|_| ProviderError::Storage)?;
    digest.update(&source);
    let detached: Vec<_> = snapshot
        .detached
        .iter()
        .map(|r| (&r.source_key, r.profile_id.as_str()))
        .collect();
    digest.update(&serde_json::to_vec(&detached).map_err(|_| ProviderError::Storage)?);
    Ok(hex::encode(digest.finish().as_ref()))
}
fn plan(
    input: &SubscriptionRefreshInput,
    snapshot: &RefreshSnapshot,
) -> Result<(Vec<RefreshItem>, Vec<RefreshRow>), ProviderError> {
    if input.expected_revision != snapshot.source.revision {
        return Err(ProviderError::Conflict);
    }
    let existing: HashMap<_, _> = snapshot.profiles.iter().map(|p| (&p.id, p)).collect();
    let refs: HashMap<_, _> = snapshot
        .source
        .references
        .iter()
        .map(|r| (&r.source_key, &r.profile_id))
        .collect();
    let mut items = Vec::new();
    let mut rows = Vec::new();
    let mut seen = HashSet::new();
    for item in &input.items {
        seen.insert(&item.source_key);
        let archived = snapshot
            .detached
            .iter()
            .find(|r| r.source_key == item.source_key);
        let reattached = !refs.contains_key(&item.source_key) && archived.is_some();
        let old = refs
            .get(&item.source_key)
            .copied()
            .or_else(|| archived.map(|r| &r.profile_id))
            .map(|id| existing.get(id).copied().ok_or(ProviderError::Storage))
            .transpose()?;
        if reattached {
            let p = old.ok_or(ProviderError::Storage)?;
            if p.spec != item.spec
                || snapshot
                    .source
                    .references
                    .iter()
                    .any(|r| r.profile_id == p.id)
            {
                return Err(ProviderError::InvalidField(
                    "reattach_requires_exact_metadata",
                ));
            }
        }
        if old.map(|p| p.revision) != item.expected_profile_revision {
            return Err(ProviderError::Conflict);
        }
        let state = if let Some(p) = old {
            if p.spec == item.spec {
                if reattached {
                    RefreshState::Reattached
                } else {
                    RefreshState::Unchanged
                }
            } else {
                if snapshot.shared.contains(&p.id)
                    || p.has_credential && !p.spec.same_endpoint(&item.spec)
                {
                    return Err(ProviderError::InvalidField("refresh_profile_dependency"));
                }
                if p.revision >= i64::MAX as u64 {
                    return Err(ProviderError::Conflict);
                }
                RefreshState::Updated
            }
        } else {
            RefreshState::Added
        };
        rows.push(RefreshRow {
            source_key: item.source_key.clone(),
            profile_id: old.map(|p| p.id.as_str().into()),
            profile_revision: old.map(|p| p.revision),
            state,
        });
        items.push(RefreshItem {
            source_key: item.source_key.clone(),
            existing: old.cloned(),
            reattached,
            spec: item.spec.clone(),
        });
    }
    for r in &snapshot.source.references {
        if !seen.contains(&r.source_key) {
            let p = existing.get(&r.profile_id).ok_or(ProviderError::Storage)?;
            rows.push(RefreshRow {
                source_key: r.source_key.clone(),
                profile_id: Some(p.id.as_str().into()),
                profile_revision: Some(p.revision),
                state: RefreshState::Detached,
            });
        }
    }
    if rows.iter().any(|r| r.state != RefreshState::Unchanged)
        && snapshot.source.revision >= i64::MAX as u64
    {
        return Err(ProviderError::Conflict);
    }
    Ok((items, rows))
}
pub fn preview_subscription_refresh(
    data: &Path,
    raw: &[u8],
) -> Result<SubscriptionRefreshPreview, ProviderError> {
    let (id, input) = parse(raw)?;
    let snapshot = SqliteProfiles::open_existing(data)?.subscription_snapshot(&id)?;
    let (_, rows) = plan(&input, &snapshot)?;
    Ok(SubscriptionRefreshPreview {
        subscription_id: id.as_str().into(),
        revision: snapshot.source.revision,
        rows,
        review_token: token(raw, &snapshot)?,
        writes_performed: false,
        runtime_ready: false,
    })
}
pub fn apply_subscription_refresh(
    data: &Path,
    raw: &[u8],
    expected: &str,
    consent: bool,
) -> Result<SubscriptionRefreshReceipt, ProviderError> {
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
    let (id, input) = parse(raw)?;
    let started = std::time::Instant::now();
    let mut repo = SqliteProfiles::open_existing_writable(data)?;
    let result = repo.apply_subscription_snapshot(&id, started, |snapshot| {
        if token(raw, snapshot)? != expected {
            return Err(ProviderError::Conflict);
        }
        Ok(plan(&input, snapshot)?.0)
    });
    let (revision, rows) = match result {
        Ok(receipt) => receipt,
        Err(error) => {
            // The refresh transaction has already rolled back. History is
            // best-effort on failure: an unavailable DB cannot log itself.
            let _ = repo.record_subscription_failure(&id, input.expected_revision, started, &error);
            return Err(error);
        }
    };
    Ok(SubscriptionRefreshReceipt {
        subscription_id: id.as_str().into(),
        revision,
        rows,
        runtime_ready: false,
    })
}
