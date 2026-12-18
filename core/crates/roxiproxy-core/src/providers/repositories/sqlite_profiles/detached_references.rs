use super::{SqliteProfiles, groups::schema_version, storage, subscriptions::load};
use crate::providers::{
    dto::{DetachedReference, DetachedReferences},
    errors::ProviderError,
    models::{ProfileId, SubscriptionId, SubscriptionReference, validate_source_key},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const MAX_DETACHED: i64 = 1024;
const SCHEMA: &str = "
CREATE TABLE subscription_detached_references(
 subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
 source_key TEXT NOT NULL CHECK(length(source_key) BETWEEN 1 AND 128),
 profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
 PRIMARY KEY(subscription_id,source_key),
 UNIQUE(subscription_id,profile_id)
) STRICT;
CREATE INDEX subscription_detached_by_profile ON subscription_detached_references(profile_id);
PRAGMA user_version=6;
";
pub(super) fn verify_detached_schema(conn: &Connection) -> Result<(), ProviderError> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name='subscription_detached_references'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if kind.as_deref() != Some("table") {
        return Err(ProviderError::Schema);
    }
    conn.prepare("SELECT subscription_id,source_key,profile_id FROM subscription_detached_references LIMIT 0").map_err(storage)?;
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_list(subscription_detached_references)")
        .map_err(storage)?;
    let mut rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(6)?,
            ))
        })
        .map_err(storage)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage)?;
    rows.sort();
    if rows
        != vec![
            (
                "profiles".into(),
                "profile_id".into(),
                "id".into(),
                "CASCADE".into(),
            ),
            (
                "subscriptions".into(),
                "subscription_id".into(),
                "id".into(),
                "CASCADE".into(),
            ),
        ]
    {
        return Err(ProviderError::Schema);
    }
    Ok(())
}
pub(super) fn read(
    conn: &Connection,
    id: &SubscriptionId,
) -> Result<Vec<SubscriptionReference>, ProviderError> {
    if schema_version(conn)? < 6 {
        return Ok(Vec::new());
    }
    verify_detached_schema(conn)?;
    let mut stmt=conn.prepare("SELECT source_key,profile_id FROM subscription_detached_references WHERE subscription_id=?1 ORDER BY source_key LIMIT ?2").map_err(storage)?;
    let rows = stmt
        .query_map(params![id.as_str(), MAX_DETACHED + 1], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(storage)?;
    let mut result = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for row in rows {
        if result.len() >= MAX_DETACHED as usize {
            return Err(ProviderError::Capacity);
        }
        let (key, pid) = row.map_err(storage)?;
        validate_source_key(&key).map_err(|_| ProviderError::Storage)?;
        let pid = ProfileId::parse(&pid).map_err(|_| ProviderError::Storage)?;
        if !ids.insert(pid.clone()) {
            return Err(ProviderError::Storage);
        }
        result.push(SubscriptionReference {
            source_key: key,
            profile_id: pid,
        });
    }
    Ok(result)
}
pub(super) fn reconcile(
    conn: &Connection,
    id: &SubscriptionId,
    old: &[SubscriptionReference],
    new: &[SubscriptionReference],
) -> Result<(), ProviderError> {
    if schema_version(conn)? < 6 {
        return Ok(());
    }
    // Retire historical identities restored or explicitly reused by this snapshot.
    for r in new {
        conn.execute("DELETE FROM subscription_detached_references WHERE subscription_id=?1 AND (source_key=?2 OR profile_id=?3)",params![id.as_str(),r.source_key,r.profile_id.as_str()]).map_err(storage)?;
    }
    for r in old {
        if new.iter().any(|n| n.source_key == r.source_key) {
            continue;
        }
        conn.execute("INSERT INTO subscription_detached_references(subscription_id,source_key,profile_id) VALUES(?1,?2,?3)",params![id.as_str(),r.source_key,r.profile_id.as_str()]).map_err(storage)?;
    }
    let count: i64 = conn
        .query_row(
            "SELECT count(*) FROM subscription_detached_references WHERE subscription_id=?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if count > MAX_DETACHED {
        return Err(ProviderError::Capacity);
    }
    Ok(())
}
pub(super) fn clear(conn: &Connection, id: &SubscriptionId) -> Result<(), ProviderError> {
    if schema_version(conn)? >= 6 {
        conn.execute(
            "DELETE FROM subscription_detached_references WHERE subscription_id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
    }
    Ok(())
}
impl SqliteProfiles {
    pub fn initialize_detached_references(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        super::refresh_policy::verify_policy_schema(&tx)?;
        match schema_version(&tx)? {
            5 => tx.execute_batch(SCHEMA).map_err(storage)?,
            6..=10 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify_detached_schema(&tx)?;
        let version = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(version)
    }
    pub fn detached_references(
        &self,
        id: &SubscriptionId,
        limit: u16,
        after: Option<&str>,
    ) -> Result<DetachedReferences, ProviderError> {
        if !(1..=50).contains(&limit) {
            return Err(ProviderError::InvalidField("limit"));
        }
        if let Some(key) = after {
            validate_source_key(key)?;
        }
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        if !matches!(schema_version(&tx)?, 6..=10) {
            return Err(ProviderError::Schema);
        }
        load(&tx, id)?;
        let all = read(&tx, id)?;
        let mut refs = Vec::new();
        for r in all
            .iter()
            .filter(|r| r.source_key.as_str() > after.unwrap_or(""))
            .take(usize::from(limit) + 1)
        {
            let p = super::get(&tx, &r.profile_id)?;
            refs.push(DetachedReference {
                source_key: r.source_key.clone(),
                profile_id: p.id.as_str().into(),
                profile_revision: p.revision,
            });
        }
        let more = refs.len() > usize::from(limit);
        refs.truncate(usize::from(limit));
        let next_after = if more {
            refs.last().map(|r| r.source_key.clone())
        } else {
            None
        };
        tx.commit().map_err(storage)?;
        Ok(DetachedReferences {
            subscription_id: id.as_str().into(),
            references: refs,
            next_after,
        })
    }
}
