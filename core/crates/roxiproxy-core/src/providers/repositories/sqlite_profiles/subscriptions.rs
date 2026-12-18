use super::{SqliteProfiles, groups::schema_version, storage};
use crate::providers::{
    contracts::SubscriptionRepository,
    errors::ProviderError,
    models::{
        MAX_SUBSCRIPTION_REFERENCES, MAX_SUBSCRIPTIONS, ProfileId, Subscription, SubscriptionId,
        SubscriptionReference, validate_source_key, validate_subscription_label,
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::HashSet;

const SUBSCRIPTION_SCHEMA: &str = "
CREATE TABLE subscriptions(
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),
    revision INTEGER NOT NULL CHECK(revision>0),
    label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 160)
) STRICT;
CREATE TABLE subscription_references(
    subscription_id TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    source_key TEXT NOT NULL CHECK(length(source_key) BETWEEN 1 AND 128),
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE RESTRICT,
    PRIMARY KEY(subscription_id,source_key),
    UNIQUE(subscription_id,profile_id)
) STRICT;
CREATE INDEX subscription_references_by_profile ON subscription_references(profile_id);
PRAGMA user_version=3;
";

pub(super) fn verify_subscription_schema(conn: &Connection) -> Result<(), ProviderError> {
    for table in ["subscriptions", "subscription_references"] {
        let kind: Option<String> = conn
            .query_row(
                "SELECT type FROM sqlite_schema WHERE name=?1",
                [table],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        if kind.as_deref() != Some("table") {
            return Err(ProviderError::Schema);
        }
    }
    conn.prepare("SELECT id,revision,label FROM subscriptions LIMIT 0")
        .map_err(storage)?;
    conn.prepare(
        "SELECT subscription_id,source_key,profile_id FROM subscription_references LIMIT 0",
    )
    .map_err(storage)?;
    let mut statement = conn
        .prepare("PRAGMA foreign_key_list(subscription_references)")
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
    let mut actual = rows.collect::<Result<Vec<_>, _>>().map_err(storage)?;
    actual.sort();
    let expected = vec![
        (
            "profiles".to_owned(),
            "profile_id".to_owned(),
            "id".to_owned(),
            "RESTRICT".to_owned(),
        ),
        (
            "subscriptions".to_owned(),
            "subscription_id".to_owned(),
            "id".to_owned(),
            "CASCADE".to_owned(),
        ),
    ];
    if actual != expected {
        return Err(ProviderError::Schema);
    }
    Ok(())
}
pub(super) fn require_subscriptions(conn: &Connection) -> Result<(), ProviderError> {
    if !matches!(schema_version(conn)?, 3..=10) {
        return Err(ProviderError::Schema);
    }
    verify_subscription_schema(conn)
}
impl SqliteProfiles {
    /// Explicit upgrade from an existing v2 store only.
    pub fn initialize_subscriptions(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        super::groups::verify_group_schema(&tx)?;
        match schema_version(&tx)? {
            2 => tx.execute_batch(SUBSCRIPTION_SCHEMA).map_err(storage)?,
            3..=10 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify_subscription_schema(&tx)?;
        let version = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(version)
    }
}
pub(super) fn load(conn: &Connection, id: &SubscriptionId) -> Result<Subscription, ProviderError> {
    let (revision, label): (i64, String) = conn
        .query_row(
            "SELECT revision,label FROM subscriptions WHERE id=?1",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(ProviderError::NotFound)?;
    if revision <= 0 {
        return Err(ProviderError::Storage);
    }
    validate_subscription_label(&label).map_err(|_| ProviderError::Storage)?;
    let mut statement=conn.prepare("SELECT source_key,profile_id FROM subscription_references WHERE subscription_id=?1 ORDER BY source_key LIMIT 257").map_err(storage)?;
    let rows = statement
        .query_map([id.as_str()], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(storage)?;
    let mut references = Vec::new();
    let mut keys = HashSet::new();
    let mut ids = HashSet::new();
    for row in rows {
        let (key, pid) = row.map_err(storage)?;
        validate_source_key(&key).map_err(|_| ProviderError::Storage)?;
        let profile_id = ProfileId::parse(&pid).map_err(|_| ProviderError::Storage)?;
        if !keys.insert(key.clone()) || !ids.insert(profile_id.clone()) {
            return Err(ProviderError::Storage);
        }
        references.push(SubscriptionReference {
            source_key: key,
            profile_id,
        });
    }
    if references.len() > MAX_SUBSCRIPTION_REFERENCES {
        return Err(ProviderError::Storage);
    }
    Ok(Subscription {
        id: id.clone(),
        revision: revision as u64,
        label,
        references,
    })
}
fn checked(
    conn: &Connection,
    id: &SubscriptionId,
    revision: u64,
) -> Result<Subscription, ProviderError> {
    require_subscriptions(conn)?;
    let source = load(conn, id)?;
    if revision != source.revision || revision >= i64::MAX as u64 {
        return Err(ProviderError::Conflict);
    }
    Ok(source)
}
impl SubscriptionRepository for SqliteProfiles {
    fn create_subscription(&mut self, label: &str) -> Result<Subscription, ProviderError> {
        validate_subscription_label(label)?;
        let mut bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| ProviderError::Storage)?;
        let id = SubscriptionId::parse(&hex::encode(bytes))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require_subscriptions(&tx)?;
        let count: u32 = tx
            .query_row("SELECT count(*) FROM subscriptions", [], |r| r.get(0))
            .map_err(storage)?;
        if count >= MAX_SUBSCRIPTIONS {
            return Err(ProviderError::Capacity);
        }
        tx.execute(
            "INSERT INTO subscriptions(id,revision,label) VALUES(?1,1,?2)",
            params![id.as_str(), label],
        )
        .map_err(storage)?;
        let result = load(&tx, &id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn get_subscription(&self, id: &SubscriptionId) -> Result<Subscription, ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require_subscriptions(&tx)?;
        let result = load(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn list_subscriptions(
        &self,
        limit: u16,
        after: Option<&SubscriptionId>,
    ) -> Result<Vec<Subscription>, ProviderError> {
        if !(1..=51).contains(&limit) {
            return Err(ProviderError::InvalidField("limit"));
        }
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require_subscriptions(&tx)?;
        let ids = {
            let mut statement = tx
                .prepare("SELECT id FROM subscriptions WHERE id>?1 ORDER BY id LIMIT ?2")
                .map_err(storage)?;
            let rows = statement
                .query_map(
                    params![after.map_or("", SubscriptionId::as_str), limit],
                    |r| r.get::<_, String>(0),
                )
                .map_err(storage)?;
            rows.map(|r| {
                SubscriptionId::parse(&r.map_err(storage)?).map_err(|_| ProviderError::Storage)
            })
            .collect::<Result<Vec<_>, _>>()?
        };
        let result = ids
            .iter()
            .map(|id| load(&tx, id))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn rename_subscription(
        &mut self,
        id: &SubscriptionId,
        revision: u64,
        label: &str,
    ) -> Result<Subscription, ProviderError> {
        validate_subscription_label(label)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let old = checked(&tx, id, revision)?;
        if old.label == label {
            return Ok(old);
        }
        tx.execute(
            "UPDATE subscriptions SET label=?2,revision=revision+1 WHERE id=?1",
            params![id.as_str(), label],
        )
        .map_err(storage)?;
        let result = load(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn replace_subscription_references(
        &mut self,
        id: &SubscriptionId,
        revision: u64,
        references: &[SubscriptionReference],
    ) -> Result<Subscription, ProviderError> {
        if references.len() > MAX_SUBSCRIPTION_REFERENCES {
            return Err(ProviderError::InvalidField("subscription_references"));
        }
        let mut keys = HashSet::new();
        let mut ids = HashSet::new();
        for entry in references {
            validate_source_key(&entry.source_key)?;
            if !keys.insert(&entry.source_key) || !ids.insert(&entry.profile_id) {
                return Err(ProviderError::InvalidField("subscription_references"));
            }
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let old = checked(&tx, id, revision)?;
        for entry in references {
            super::get(&tx, &entry.profile_id)?;
        }
        let mut ordered = references.to_vec();
        ordered.sort_by(|a, b| a.source_key.cmp(&b.source_key));
        if ordered == old.references {
            return Ok(old);
        }
        super::detached_references::clear(&tx, id)?;
        tx.execute(
            "DELETE FROM subscription_references WHERE subscription_id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
        for entry in ordered {
            tx.execute("INSERT INTO subscription_references(subscription_id,source_key,profile_id) VALUES(?1,?2,?3)",params![id.as_str(),entry.source_key,entry.profile_id.as_str()]).map_err(storage)?;
        }
        tx.execute(
            "UPDATE subscriptions SET revision=revision+1 WHERE id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
        let result = load(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn delete_subscription(
        &mut self,
        id: &SubscriptionId,
        revision: u64,
    ) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        checked(&tx, id, revision)?;
        tx.execute("DELETE FROM subscriptions WHERE id=?1", [id.as_str()])
            .map_err(storage)?;
        tx.commit().map_err(storage)
    }
}
