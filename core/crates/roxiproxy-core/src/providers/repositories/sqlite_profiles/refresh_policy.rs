use super::{SqliteProfiles, groups::schema_version, storage, subscriptions::load};
use crate::providers::{
    dto::SavedRefreshPolicy,
    errors::ProviderError,
    models::{RefreshPolicy, SubscriptionId},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const SCHEMA:&str="
CREATE TABLE subscription_refresh_policies(
 subscription_id TEXT PRIMARY KEY NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL CHECK(revision>0),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 interval_seconds INTEGER NOT NULL CHECK(interval_seconds BETWEEN 60 AND 604800),
 retry_base_seconds INTEGER NOT NULL CHECK(retry_base_seconds BETWEEN 5 AND 3600 AND retry_base_seconds<=interval_seconds),
 retry_limit INTEGER NOT NULL CHECK(retry_limit BETWEEN 0 AND 5)
) STRICT;
PRAGMA user_version=5;
";
pub(super) fn verify_policy_schema(conn: &Connection) -> Result<(), ProviderError> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name='subscription_refresh_policies'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if kind.as_deref() != Some("table") {
        return Err(ProviderError::Schema);
    }
    conn.prepare("SELECT subscription_id,revision,enabled,interval_seconds,retry_base_seconds,retry_limit FROM subscription_refresh_policies LIMIT 0").map_err(storage)?;
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_list(subscription_refresh_policies)")
        .map_err(storage)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(6)?,
            ))
        })
        .map_err(storage)?;
    if rows.collect::<Result<Vec<_>, _>>().map_err(storage)?
        != vec![(
            "subscriptions".into(),
            "subscription_id".into(),
            "id".into(),
            "CASCADE".into(),
        )]
    {
        return Err(ProviderError::Schema);
    }
    Ok(())
}
fn require(conn: &Connection) -> Result<(), ProviderError> {
    if !matches!(schema_version(conn)?, 5..=10) {
        return Err(ProviderError::Schema);
    }
    verify_policy_schema(conn)
}
fn read(conn: &Connection, id: &SubscriptionId) -> Result<SavedRefreshPolicy, ProviderError> {
    require(conn)?;
    load(conn, id)?;
    let row=conn.query_row("SELECT revision,enabled,interval_seconds,retry_base_seconds,retry_limit FROM subscription_refresh_policies WHERE subscription_id=?1",[id.as_str()],|r|Ok(SavedRefreshPolicy{subscription_id:id.as_str().into(),revision:r.get(0)?,enabled:r.get(1)?,interval_seconds:r.get(2)?,retry_base_seconds:r.get(3)?,retry_limit:r.get(4)?})).optional().map_err(storage)?;
    let p = row.unwrap_or(SavedRefreshPolicy {
        subscription_id: id.as_str().into(),
        revision: 0,
        enabled: false,
        interval_seconds: 3600,
        retry_base_seconds: 30,
        retry_limit: 3,
    });
    if p.revision < 0 {
        return Err(ProviderError::Storage);
    }
    RefreshPolicy::new(
        p.interval_seconds.into(),
        p.retry_base_seconds.into(),
        p.retry_limit,
    )
    .map_err(|_| ProviderError::Storage)?;
    Ok(p)
}
impl SqliteProfiles {
    pub fn initialize_refresh_policy(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        super::subscription_history::verify_history_schema(&tx)?;
        match schema_version(&tx)? {
            4 => tx.execute_batch(SCHEMA).map_err(storage)?,
            5..=10 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify_policy_schema(&tx)?;
        let version = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(version)
    }
    pub fn saved_refresh_policy(
        &self,
        id: &SubscriptionId,
    ) -> Result<SavedRefreshPolicy, ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        let p = read(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(p)
    }
    pub fn set_refresh_policy(
        &mut self,
        id: &SubscriptionId,
        expected: i64,
        enabled: bool,
        policy: RefreshPolicy,
    ) -> Result<SavedRefreshPolicy, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let old = read(&tx, id)?;
        if expected != old.revision || expected == i64::MAX {
            return Err(ProviderError::Conflict);
        }
        let interval = policy.interval_ms() / 1000;
        let base = policy.retry_delay_ms(1) / 1000;
        let limit = policy.retry_limit();
        if old.enabled == enabled
            && u64::from(old.interval_seconds) == interval
            && u64::from(old.retry_base_seconds) == base
            && old.retry_limit == limit
        {
            return Ok(old);
        }
        tx.execute("INSERT INTO subscription_refresh_policies(subscription_id,revision,enabled,interval_seconds,retry_base_seconds,retry_limit) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(subscription_id) DO UPDATE SET revision=excluded.revision,enabled=excluded.enabled,interval_seconds=excluded.interval_seconds,retry_base_seconds=excluded.retry_base_seconds,retry_limit=excluded.retry_limit",params![id.as_str(),expected+1,enabled,interval as i64,base as i64,limit]).map_err(storage)?;
        let result = read(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
}
