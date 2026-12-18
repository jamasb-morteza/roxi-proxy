use super::{
    SqliteProfiles,
    groups::schema_version,
    storage,
    subscriptions::{load, require_subscriptions},
};
use crate::providers::{
    dto::{RefreshAttempt, RefreshRow, RefreshState, SubscriptionHistory},
    errors::ProviderError,
    models::SubscriptionId,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const HISTORY_SCHEMA:&str="
CREATE TABLE subscription_refresh_history(
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    requested_revision INTEGER NOT NULL CHECK(requested_revision>0),
    committed_revision INTEGER CHECK(committed_revision>=requested_revision),
    completed_at_ms INTEGER NOT NULL CHECK(completed_at_ms>=0),
    duration_ms INTEGER NOT NULL CHECK(duration_ms>=0),
    added INTEGER NOT NULL CHECK(added BETWEEN 0 AND 256),
    updated INTEGER NOT NULL CHECK(updated BETWEEN 0 AND 256),
    unchanged INTEGER NOT NULL CHECK(unchanged BETWEEN 0 AND 256),
    detached INTEGER NOT NULL CHECK(detached BETWEEN 0 AND 256),
    error_code TEXT CHECK(length(error_code) BETWEEN 1 AND 64),
    CHECK((committed_revision IS NOT NULL AND error_code IS NULL) OR
          (committed_revision IS NULL AND error_code IS NOT NULL AND added=0 AND updated=0 AND unchanged=0 AND detached=0))
) STRICT;
CREATE INDEX subscription_refresh_history_by_source ON subscription_refresh_history(subscription_id,sequence DESC);
PRAGMA user_version=4;
";
pub(super) fn verify_history_schema(conn: &Connection) -> Result<(), ProviderError> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name='subscription_refresh_history'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if kind.as_deref() != Some("table") {
        return Err(ProviderError::Schema);
    }
    conn.prepare("SELECT sequence,subscription_id,requested_revision,committed_revision,completed_at_ms,duration_ms,added,updated,unchanged,detached,error_code FROM subscription_refresh_history LIMIT 0").map_err(storage)?;
    let mut statement = conn
        .prepare("PRAGMA foreign_key_list(subscription_refresh_history)")
        .map_err(storage)?;
    let rows = statement
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(6)?,
            ))
        })
        .map_err(storage)?;
    let actual = rows.collect::<Result<Vec<_>, _>>().map_err(storage)?;
    if actual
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
fn require_history(conn: &Connection) -> Result<(), ProviderError> {
    if !matches!(schema_version(conn)?, 4..=10) {
        return Err(ProviderError::Schema);
    }
    verify_history_schema(conn)
}
pub(super) fn record(
    conn: &Connection,
    id: &SubscriptionId,
    requested: u64,
    started: Instant,
    result: Result<(u64, &[RefreshRow]), &ProviderError>,
) -> Result<(), ProviderError> {
    // Old stores remain usable until the user explicitly enables history.
    if !matches!(schema_version(conn)?, 4..=10) {
        return Ok(());
    }
    require_history(conn)?;
    let completed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ProviderError::Storage)?
        .as_millis();
    let completed = i64::try_from(completed).map_err(|_| ProviderError::Storage)?;
    let elapsed =
        i64::try_from(started.elapsed().as_millis()).map_err(|_| ProviderError::Storage)?;
    let requested =
        i64::try_from(requested).map_err(|_| ProviderError::InvalidField("revision"))?;
    let (revision, counts, error) = match result {
        Ok((revision, rows)) => {
            let mut counts = [0u32; 4];
            for row in rows {
                counts[match row.state {
                    RefreshState::Added | RefreshState::Reattached => 0,
                    RefreshState::Updated => 1,
                    RefreshState::Unchanged => 2,
                    RefreshState::Detached => 3,
                }] += 1;
            }
            (
                Some(i64::try_from(revision).map_err(|_| ProviderError::Storage)?),
                counts,
                None,
            )
        }
        Err(error) => (None, [0; 4], Some(error.code())),
    };
    conn.execute("INSERT INTO subscription_refresh_history(subscription_id,requested_revision,committed_revision,completed_at_ms,duration_ms,added,updated,unchanged,detached,error_code) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",params![id.as_str(),requested,revision,completed,elapsed,counts[0],counts[1],counts[2],counts[3],error]).map_err(storage)?;
    // Keep newest 64 attempts plus the last success and failure if older.
    conn.execute("DELETE FROM subscription_refresh_history WHERE subscription_id=?1 AND sequence NOT IN (SELECT sequence FROM subscription_refresh_history WHERE subscription_id=?1 ORDER BY sequence DESC LIMIT 64) AND sequence NOT IN (SELECT max(sequence) FROM subscription_refresh_history WHERE subscription_id=?1 GROUP BY error_code IS NULL)",[id.as_str()]).map_err(storage)?;
    Ok(())
}
impl SqliteProfiles {
    pub fn initialize_subscription_history(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require_subscriptions(&tx)?;
        match schema_version(&tx)? {
            3 => tx.execute_batch(HISTORY_SCHEMA).map_err(storage)?,
            4..=10 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify_history_schema(&tx)?;
        let version = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(version)
    }
    pub(crate) fn record_subscription_failure(
        &mut self,
        id: &SubscriptionId,
        requested: u64,
        started: Instant,
        error: &ProviderError,
    ) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        if !matches!(schema_version(&tx)?, 4..=10) {
            return Ok(());
        }
        // Never create history for an absent or deleted source.
        load(&tx, id)?;
        record(&tx, id, requested, started, Err(error))?;
        tx.commit().map_err(storage)
    }
    pub fn subscription_history(
        &self,
        id: &SubscriptionId,
        limit: u16,
        before: Option<u64>,
    ) -> Result<SubscriptionHistory, ProviderError> {
        if !(1..=50).contains(&limit)
            || before == Some(0)
            || before.is_some_and(|x| x > i64::MAX as u64)
        {
            return Err(ProviderError::InvalidField("history_page"));
        }
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require_history(&tx)?;
        load(&tx, id)?;
        let mut attempts = {
            let mut stmt=tx.prepare("SELECT sequence,requested_revision,committed_revision,completed_at_ms,duration_ms,added,updated,unchanged,detached,error_code FROM subscription_refresh_history WHERE subscription_id=?1 AND (?2 IS NULL OR sequence<?2) ORDER BY sequence DESC LIMIT ?3").map_err(storage)?;
            let rows = stmt
                .query_map(
                    params![id.as_str(), before.map(|x| x as i64), limit + 1],
                    |r| {
                        Ok(RefreshAttempt {
                            sequence: r.get(0)?,
                            requested_revision: r.get(1)?,
                            committed_revision: r.get(2)?,
                            completed_at_ms: r.get(3)?,
                            duration_ms: r.get(4)?,
                            added: r.get(5)?,
                            updated: r.get(6)?,
                            unchanged: r.get(7)?,
                            detached: r.get(8)?,
                            error_code: r.get(9)?,
                        })
                    },
                )
                .map_err(storage)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(storage)?
        };
        let more = attempts.len() > usize::from(limit);
        attempts.truncate(usize::from(limit));
        let next_before = if more {
            attempts.last().map(|r| r.sequence)
        } else {
            None
        };
        let latest = |success: bool| -> Result<Option<i64>, ProviderError> {
            tx.query_row("SELECT completed_at_ms FROM subscription_refresh_history WHERE subscription_id=?1 AND (error_code IS NULL)=?2 ORDER BY sequence DESC LIMIT 1",params![id.as_str(),success],|r|r.get(0)).optional().map_err(storage)
        };
        let last_success_at_ms = latest(true)?;
        let last_failure_at_ms = latest(false)?;
        tx.commit().map_err(storage)?;
        Ok(SubscriptionHistory {
            subscription_id: id.as_str().into(),
            attempts,
            next_before,
            last_success_at_ms,
            last_failure_at_ms,
        })
    }
}
