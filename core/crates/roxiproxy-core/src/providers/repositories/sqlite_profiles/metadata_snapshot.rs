use super::{MAX_PROFILES, SqliteProfiles, decode, storage};
use crate::providers::{errors::ProviderError, models::Profile};

impl SqliteProfiles {
    /// One SQLite statement provides a bounded, consistent metadata
    /// snapshot. No ciphertext, key access or database writes.
    pub(crate) fn metadata_snapshot(&self) -> Result<Vec<Profile>, ProviderError> {
        snapshot(&self.conn)
    }
}

pub(super) fn snapshot(conn: &rusqlite::Connection) -> Result<Vec<Profile>, ProviderError> {
    let mut statement = conn
        .prepare(
            "SELECT id,revision,spec,credential IS NOT NULL FROM profiles ORDER BY id LIMIT ?1",
        )
        .map_err(storage)?;
    let rows = statement
        .query_map([MAX_PROFILES + 1], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(storage)?;
    let mut output = Vec::new();
    for row in rows {
        if output.len() >= MAX_PROFILES as usize {
            return Err(ProviderError::Capacity);
        }
        output.push(decode(row.map_err(storage)?)?);
    }
    Ok(output)
}
