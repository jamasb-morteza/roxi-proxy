use crate::providers::{
    dto::{
        MAX_MANUAL_CONNECTION_BYTES, ManualConnectionInput, ManualConnectionPreview,
        ManualConnectionReceipt,
    },
    errors::ProviderError,
    models::{ManualConnection, Profile, ProfileSpec},
    repositories::SqliteProfiles,
};
use std::path::Path;

fn parse_manual_connection(raw: &[u8]) -> Result<ManualConnection, ProviderError> {
    if raw.is_empty() || raw.len() > MAX_MANUAL_CONNECTION_BYTES {
        return Err(ProviderError::InvalidField("manual_connection"));
    }
    let input: ManualConnectionInput = serde_json::from_slice(raw)
        .map_err(|_| ProviderError::InvalidField("manual_connection"))?;
    ManualConnection::from_input(input)
}

fn current_profiles(data: &Path) -> Result<Vec<Profile>, ProviderError> {
    let directory = data.join("profiles");
    match std::fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(ProviderError::Storage),
        Ok(_) => SqliteProfiles::open_existing(data)?.metadata_snapshot(),
    }
}

fn normalized_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn structurally_similar(left: &ProfileSpec, right: &ProfileSpec) -> bool {
    left.engine == right.engine
        && left.protocol == right.protocol
        && left.port == right.port
        && left.transport == right.transport
        && left.security == right.security
        && normalized_host(&left.host) == normalized_host(&right.host)
}

fn review_token(raw: &[u8], profiles: &[Profile]) -> Result<String, ProviderError> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"roxiproxy-manual-connection-v1");
    digest.update(&(raw.len() as u64).to_be_bytes());
    digest.update(raw);
    for profile in profiles {
        let bytes = serde_json::to_vec(&(
            profile.id.as_str(),
            profile.revision,
            &profile.spec,
            profile.has_credential,
        ))
        .map_err(|_| ProviderError::Storage)?;
        digest.update(&(bytes.len() as u64).to_be_bytes());
        digest.update(&bytes);
    }
    Ok(hex::encode(digest.finish().as_ref()))
}

fn valid_review_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Validate a manual connection payload and return a sanitized preview without
/// mutating or initializing profile storage.
pub fn preview_manual_connection(
    data: &Path,
    raw: &[u8],
) -> Result<ManualConnectionPreview, ProviderError> {
    let connection = parse_manual_connection(raw)?;
    let existing = current_profiles(data)?;
    let similar_existing = existing
        .iter()
        .filter(|profile| structurally_similar(&profile.spec, &connection.spec))
        .count();
    let token = review_token(raw, &existing)?;
    Ok(ManualConnectionPreview {
        schema_version: 1,
        spec: connection.spec,
        has_credential: connection.credential.is_some(),
        vless_encryption: connection.vless_encryption,
        existing_profiles: existing.len(),
        similar_existing,
        review_token: token,
        writes_performed: false,
        runtime_ready: false,
    })
}

/// Persist a reviewed manual connection into the encrypted SQLite profile store.
/// Requires explicit consent and an exact review token bound to the payload and
/// current profile snapshot.
pub fn create_manual_connection(
    data: &Path,
    raw: &[u8],
    expected_review_token: &str,
    consent: bool,
) -> Result<ManualConnectionReceipt, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    if !valid_review_token(expected_review_token) {
        return Err(ProviderError::InvalidField("review_token"));
    }
    let connection = parse_manual_connection(raw)?;
    let existing = current_profiles(data)?;
    if review_token(raw, &existing)? != expected_review_token {
        return Err(ProviderError::Conflict);
    }
    let mut repo = if data.join("profiles").exists() {
        SqliteProfiles::open_existing_writable(data)?
    } else {
        SqliteProfiles::open(data)?
    };
    let expected = expected_review_token.to_owned();
    let profile =
        repo.create_reviewed_manual(&connection.spec, connection.credential.as_ref(), |rows| {
            if review_token(raw, rows)? != expected {
                return Err(ProviderError::Conflict);
            }
            Ok(())
        })?;
    Ok(ManualConnectionReceipt {
        schema_version: 1,
        profile: profile.into(),
        runtime_ready: false,
    })
}
