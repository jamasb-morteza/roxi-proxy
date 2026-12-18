use super::{SqliteProfiles, storage};
use crate::providers::{
    contracts::GroupRepository,
    errors::ProviderError,
    models::{
        GroupId, MAX_GROUP_MEMBERS, MAX_GROUPS, ProfileGroup, ProfileId, validate_group_label,
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::HashSet;

const GROUP_SCHEMA: &str = "
CREATE TABLE profile_groups(
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),
    revision INTEGER NOT NULL CHECK(revision>0),
    label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 160)
) STRICT;
CREATE TABLE profile_group_members(
    group_id TEXT NOT NULL REFERENCES profile_groups(id) ON DELETE CASCADE,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE RESTRICT,
    PRIMARY KEY(group_id,profile_id)
) STRICT;
CREATE INDEX profile_group_members_by_profile ON profile_group_members(profile_id);
PRAGMA user_version=2;
";

pub(super) fn schema_version(conn: &Connection) -> Result<i64, ProviderError> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(storage)
}
pub(super) fn verify_group_schema(conn: &Connection) -> Result<(), ProviderError> {
    for table in ["profile_groups", "profile_group_members"] {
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
    conn.prepare("SELECT id,revision,label FROM profile_groups LIMIT 0")
        .map_err(storage)?;
    conn.prepare("SELECT group_id,profile_id FROM profile_group_members LIMIT 0")
        .map_err(storage)?;
    let mut statement = conn
        .prepare("PRAGMA foreign_key_list(profile_group_members)")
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
            "profile_groups".to_owned(),
            "group_id".to_owned(),
            "id".to_owned(),
            "CASCADE".to_owned(),
        ),
        (
            "profiles".to_owned(),
            "profile_id".to_owned(),
            "id".to_owned(),
            "RESTRICT".to_owned(),
        ),
    ];
    if actual != expected {
        return Err(ProviderError::Schema);
    }
    Ok(())
}
fn require_groups(conn: &Connection) -> Result<(), ProviderError> {
    if !matches!(schema_version(conn)?, 2..=10) {
        return Err(ProviderError::Schema);
    }
    verify_group_schema(conn)
}
impl SqliteProfiles {
    /// Explicit schema migration. No migration occurs on ordinary profile
    /// opens or inventory reads. The existing profile rows stay untouched.
    pub fn initialize_groups(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        match schema_version(&tx)? {
            1 => tx.execute_batch(GROUP_SCHEMA).map_err(storage)?,
            2..=10 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify_group_schema(&tx)?;
        let version = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(version)
    }
}
fn load(conn: &Connection, id: &GroupId) -> Result<ProfileGroup, ProviderError> {
    let (revision, label): (i64, String) = conn
        .query_row(
            "SELECT revision,label FROM profile_groups WHERE id=?1",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(ProviderError::NotFound)?;
    if revision <= 0 {
        return Err(ProviderError::Storage);
    }
    validate_group_label(&label).map_err(|_| ProviderError::Storage)?;
    let mut statement=conn.prepare("SELECT profile_id FROM profile_group_members WHERE group_id=?1 ORDER BY profile_id LIMIT 129").map_err(storage)?;
    let rows = statement
        .query_map([id.as_str()], |r| r.get::<_, String>(0))
        .map_err(storage)?;
    let members = rows
        .map(|r| ProfileId::parse(&r.map_err(storage)?).map_err(|_| ProviderError::Storage))
        .collect::<Result<Vec<_>, _>>()?;
    if members.len() > MAX_GROUP_MEMBERS {
        return Err(ProviderError::Storage);
    }
    Ok(ProfileGroup {
        id: id.clone(),
        revision: revision as u64,
        label,
        members,
    })
}
fn checked(conn: &Connection, id: &GroupId, revision: u64) -> Result<ProfileGroup, ProviderError> {
    require_groups(conn)?;
    let group = load(conn, id)?;
    if revision != group.revision || revision >= i64::MAX as u64 {
        return Err(ProviderError::Conflict);
    }
    Ok(group)
}
impl GroupRepository for SqliteProfiles {
    fn create_group(&mut self, label: &str) -> Result<ProfileGroup, ProviderError> {
        validate_group_label(label)?;
        let mut bytes = [0u8; 16];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| ProviderError::Storage)?;
        let id = GroupId::parse(&hex::encode(bytes))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require_groups(&tx)?;
        let count: u32 = tx
            .query_row("SELECT count(*) FROM profile_groups", [], |r| r.get(0))
            .map_err(storage)?;
        if count >= MAX_GROUPS {
            return Err(ProviderError::Capacity);
        }
        tx.execute(
            "INSERT INTO profile_groups(id,revision,label) VALUES(?1,1,?2)",
            params![id.as_str(), label],
        )
        .map_err(storage)?;
        let result = load(&tx, &id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn get_group(&self, id: &GroupId) -> Result<ProfileGroup, ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require_groups(&tx)?;
        let result = load(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn list_groups(
        &self,
        limit: u16,
        after: Option<&GroupId>,
    ) -> Result<Vec<ProfileGroup>, ProviderError> {
        if !(1..=51).contains(&limit) {
            return Err(ProviderError::InvalidField("limit"));
        }
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require_groups(&tx)?;
        let ids = {
            let mut statement = tx
                .prepare("SELECT id FROM profile_groups WHERE id>?1 ORDER BY id LIMIT ?2")
                .map_err(storage)?;
            let rows = statement
                .query_map(params![after.map_or("", GroupId::as_str), limit], |r| {
                    r.get::<_, String>(0)
                })
                .map_err(storage)?;
            rows.map(|r| GroupId::parse(&r.map_err(storage)?).map_err(|_| ProviderError::Storage))
                .collect::<Result<Vec<_>, _>>()?
        };
        let result = ids
            .iter()
            .map(|id| load(&tx, id))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn rename_group(
        &mut self,
        id: &GroupId,
        revision: u64,
        label: &str,
    ) -> Result<ProfileGroup, ProviderError> {
        validate_group_label(label)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        checked(&tx, id, revision)?;
        tx.execute(
            "UPDATE profile_groups SET label=?2,revision=revision+1 WHERE id=?1",
            params![id.as_str(), label],
        )
        .map_err(storage)?;
        let result = load(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn replace_members(
        &mut self,
        id: &GroupId,
        revision: u64,
        members: &[ProfileId],
    ) -> Result<ProfileGroup, ProviderError> {
        if members.len() > MAX_GROUP_MEMBERS
            || members.iter().collect::<HashSet<_>>().len() != members.len()
        {
            return Err(ProviderError::InvalidField("group_members"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        checked(&tx, id, revision)?;
        for member in members {
            super::get(&tx, member)?;
        }
        tx.execute(
            "DELETE FROM profile_group_members WHERE group_id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
        for member in members {
            tx.execute(
                "INSERT INTO profile_group_members(group_id,profile_id) VALUES(?1,?2)",
                params![id.as_str(), member.as_str()],
            )
            .map_err(storage)?;
        }
        tx.execute(
            "UPDATE profile_groups SET revision=revision+1 WHERE id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
        let result = load(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    fn delete_group(&mut self, id: &GroupId, revision: u64) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        checked(&tx, id, revision)?;
        tx.execute("DELETE FROM profile_groups WHERE id=?1", [id.as_str()])
            .map_err(storage)?;
        tx.commit().map_err(storage)
    }
}
