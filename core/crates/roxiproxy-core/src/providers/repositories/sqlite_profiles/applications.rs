use super::{SqliteProfiles, storage};
use crate::providers::{
    errors::ProviderError,
    models::{
        ApplicationCompatibility, ApplicationGroup, ApplicationGroupId, ApplicationId,
        ApplicationMode, ApplicationPolicy, MAX_APPLICATION_GROUP_LABEL, MAX_APPLICATION_GROUPS,
        MAX_APPLICATIONS, ProfileId, SavedApplication, SavedApplicationGroupPolicy,
        validate_group_label,
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const SCHEMA:&str="
CREATE TABLE application_groups(
 id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),
 revision INTEGER NOT NULL CHECK(revision>0),
 label TEXT NOT NULL CHECK(length(label) BETWEEN 1 AND 160)
) STRICT;
CREATE TABLE applications(
 id TEXT PRIMARY KEY NOT NULL CHECK(length(id) BETWEEN 1 AND 512),
 revision INTEGER NOT NULL CHECK(revision>0),
 label_override TEXT CHECK(label_override IS NULL OR length(label_override) BETWEEN 1 AND 160),
 group_id TEXT REFERENCES application_groups(id) ON DELETE SET NULL,
 profile_id TEXT REFERENCES profiles(id) ON DELETE RESTRICT,
 profile_revision INTEGER CHECK(profile_revision IS NULL OR profile_revision>0),
 mode TEXT CHECK(mode IN ('direct','automatic','application_proxy','network_proxy','whole_device')),
 compatibility TEXT CHECK(compatibility IN ('auto','standard','electron')),
 source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 32),
 desktop_file TEXT CHECK(desktop_file IS NULL OR length(desktop_file)<=4096),
 executable TEXT CHECK(executable IS NULL OR length(executable)<=4096),
 CHECK((mode IS NULL AND profile_id IS NULL AND profile_revision IS NULL AND compatibility IS NULL) OR
       (mode='direct' AND profile_id IS NULL AND profile_revision IS NULL AND compatibility IS NOT NULL) OR
       (mode<>'direct' AND profile_id IS NOT NULL AND profile_revision>0 AND compatibility IS NOT NULL))
) STRICT;
CREATE INDEX applications_by_group ON applications(group_id,id);
CREATE INDEX applications_by_profile ON applications(profile_id);
CREATE TABLE application_group_policies(
 group_id TEXT PRIMARY KEY NOT NULL REFERENCES application_groups(id) ON DELETE CASCADE,
 profile_id TEXT REFERENCES profiles(id) ON DELETE RESTRICT,
 profile_revision INTEGER CHECK(profile_revision IS NULL OR profile_revision>0),
 mode TEXT NOT NULL CHECK(mode IN ('direct','automatic','application_proxy','network_proxy','whole_device')),
 compatibility TEXT NOT NULL CHECK(compatibility IN ('auto','standard','electron')),
 CHECK((mode='direct' AND profile_id IS NULL AND profile_revision IS NULL) OR
       (mode<>'direct' AND profile_id IS NOT NULL AND profile_revision>0))
) STRICT;
PRAGMA user_version=9;
";
fn version(conn: &Connection) -> Result<i64, ProviderError> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(storage)
}
fn require(conn: &Connection) -> Result<(), ProviderError> {
    if !matches!(version(conn)?, 9..=10) {
        return Err(ProviderError::Schema);
    }
    verify(conn)
}
pub(super) fn verify(conn: &Connection) -> Result<(), ProviderError> {
    for (table, sql) in [
        (
            "application_groups",
            "SELECT id,revision,label FROM application_groups LIMIT 0",
        ),
        (
            "applications",
            "SELECT id,revision,label_override,group_id,profile_id,profile_revision,mode,compatibility,source,desktop_file,executable FROM applications LIMIT 0",
        ),
        (
            "application_group_policies",
            "SELECT group_id,profile_id,profile_revision,mode,compatibility FROM application_group_policies LIMIT 0",
        ),
    ] {
        let kind: Option<String> = conn
            .query_row(
                "SELECT type FROM sqlite_schema WHERE name=?1",
                [table],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        if kind.as_deref() != Some("table") {
            return Err(ProviderError::Schema);
        }
        conn.prepare(sql).map_err(storage)?;
    }
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_list(applications)")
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
        .map_err(storage)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage)?;
    if rows.len() != 2
        || !rows.contains(&(
            "application_groups".into(),
            "group_id".into(),
            "id".into(),
            "SET NULL".into(),
        ))
        || !rows.contains(&(
            "profiles".into(),
            "profile_id".into(),
            "id".into(),
            "RESTRICT".into(),
        ))
    {
        return Err(ProviderError::Schema);
    }
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_list(application_group_policies)")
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
        .map_err(storage)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(storage)?;
    if rows.len() != 2
        || !rows.contains(&(
            "application_groups".into(),
            "group_id".into(),
            "id".into(),
            "CASCADE".into(),
        ))
        || !rows.contains(&(
            "profiles".into(),
            "profile_id".into(),
            "id".into(),
            "RESTRICT".into(),
        ))
    {
        return Err(ProviderError::Schema);
    }
    Ok(())
}
fn random_id() -> Result<ApplicationGroupId, ProviderError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ProviderError::Storage)?;
    ApplicationGroupId::parse(&hex::encode(bytes))
}
fn decode_group(
    conn: &Connection,
    id: &ApplicationGroupId,
) -> Result<ApplicationGroup, ProviderError> {
    let (revision, label): (i64, String) = conn
        .query_row(
            "SELECT revision,label FROM application_groups WHERE id=?1",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(ProviderError::NotFound)?;
    if revision <= 0 || label.trim().is_empty() || label.len() > MAX_APPLICATION_GROUP_LABEL {
        return Err(ProviderError::Storage);
    }
    Ok(ApplicationGroup {
        id: id.clone(),
        revision: revision as u64,
        label,
    })
}
fn decode_policy(
    profile: Option<String>,
    revision: Option<i64>,
    mode: String,
    compatibility: String,
) -> Result<ApplicationPolicy, ProviderError> {
    let mode = ApplicationMode::parse(&mode).map_err(|_| ProviderError::Storage)?;
    let compatibility =
        ApplicationCompatibility::parse(&compatibility).map_err(|_| ProviderError::Storage)?;
    let profile_id = profile
        .map(|id| ProfileId::parse(&id).map_err(|_| ProviderError::Storage))
        .transpose()?;
    let profile_revision = revision
        .map(|v| {
            if v > 0 {
                Ok(v as u64)
            } else {
                Err(ProviderError::Storage)
            }
        })
        .transpose()?;
    if (mode == ApplicationMode::Direct) != (profile_id.is_none() && profile_revision.is_none())
        || profile_id.is_some() != profile_revision.is_some()
    {
        return Err(ProviderError::Storage);
    }
    Ok(ApplicationPolicy {
        profile_id,
        profile_revision,
        mode,
        compatibility,
    })
}
fn saved_application(
    conn: &Connection,
    id: &ApplicationId,
) -> Result<SavedApplication, ProviderError> {
    let row=conn.query_row("SELECT revision,label_override,group_id,profile_id,profile_revision,mode,compatibility FROM applications WHERE id=?1",[id.as_str()],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<i64>>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Option<String>>(6)?))).optional().map_err(storage)?.ok_or(ProviderError::NotFound)?;
    let (revision, label, group, profile, profile_revision, mode, compatibility) = row;
    if revision <= 0 {
        return Err(ProviderError::Storage);
    }
    let group_id = group
        .map(|v| ApplicationGroupId::parse(&v).map_err(|_| ProviderError::Storage))
        .transpose()?;
    let policy = match (mode, compatibility) {
        (Some(m), Some(c)) => Some(decode_policy(profile, profile_revision, m, c)?),
        (None, None) if profile.is_none() && profile_revision.is_none() => None,
        _ => return Err(ProviderError::Storage),
    };
    Ok(SavedApplication {
        id: id.clone(),
        revision: revision as u64,
        label_override: label,
        group_id,
        policy,
    })
}

impl SqliteProfiles {
    pub fn initialize_applications(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        match version(&tx)? {
            8 => tx.execute_batch(SCHEMA).map_err(storage)?,
            9 | 10 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify(&tx)?;
        let current = version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(current)
    }
    pub fn applications_enabled(&self) -> Result<bool, ProviderError> {
        if matches!(version(&self.conn)?, 9..=10) {
            verify(&self.conn)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub fn create_application_group(
        &mut self,
        label: &str,
    ) -> Result<ApplicationGroup, ProviderError> {
        validate_group_label(label)?;
        let id = random_id()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let count: u32 = tx
            .query_row("SELECT count(*) FROM application_groups", [], |r| r.get(0))
            .map_err(storage)?;
        if count >= MAX_APPLICATION_GROUPS {
            return Err(ProviderError::Capacity);
        }
        let duplicate: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM application_groups WHERE lower(label)=lower(?1))",
                [label],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if duplicate {
            return Err(ProviderError::InvalidField(
                "duplicate_application_group_label",
            ));
        }
        tx.execute(
            "INSERT INTO application_groups(id,revision,label) VALUES(?1,1,?2)",
            params![id.as_str(), label],
        )
        .map_err(storage)?;
        let result = decode_group(&tx, &id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn list_application_groups(
        &self,
        limit: u16,
        after: Option<&ApplicationGroupId>,
    ) -> Result<Vec<ApplicationGroup>, ProviderError> {
        if !(1..=51).contains(&limit) {
            return Err(ProviderError::InvalidField("application_group_limit"));
        }
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require(&tx)?;
        let ids = {
            let mut stmt = tx
                .prepare("SELECT id FROM application_groups WHERE id>?1 ORDER BY id LIMIT ?2")
                .map_err(storage)?;
            stmt.query_map(
                params![after.map_or("", ApplicationGroupId::as_str), limit],
                |r| r.get::<_, String>(0),
            )
            .map_err(storage)?
            .map(|r| {
                ApplicationGroupId::parse(&r.map_err(storage)?).map_err(|_| ProviderError::Storage)
            })
            .collect::<Result<Vec<_>, _>>()?
        };
        let result = ids
            .iter()
            .map(|id| decode_group(&tx, id))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn rename_application_group(
        &mut self,
        id: &ApplicationGroupId,
        revision: u64,
        label: &str,
    ) -> Result<ApplicationGroup, ProviderError> {
        validate_group_label(label)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let old = decode_group(&tx, id)?;
        if old.revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        let duplicate:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM application_groups WHERE id<>?1 AND lower(label)=lower(?2))",params![id.as_str(),label],|r|r.get(0)).map_err(storage)?;
        if duplicate {
            return Err(ProviderError::InvalidField(
                "duplicate_application_group_label",
            ));
        }
        tx.execute(
            "UPDATE application_groups SET label=?2,revision=revision+1 WHERE id=?1",
            params![id.as_str(), label],
        )
        .map_err(storage)?;
        let result = decode_group(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn delete_application_group(
        &mut self,
        id: &ApplicationGroupId,
        revision: u64,
    ) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        if decode_group(&tx, id)?.revision != revision {
            return Err(ProviderError::Conflict);
        }
        tx.execute(
            "UPDATE applications SET group_id=NULL,revision=revision+1 WHERE group_id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
        tx.execute("DELETE FROM application_groups WHERE id=?1", [id.as_str()])
            .map_err(storage)?;
        tx.commit().map_err(storage)
    }
    pub fn assign_application_group(
        &mut self,
        id: &ApplicationId,
        revision: u64,
        group: Option<&ApplicationGroupId>,
    ) -> Result<SavedApplication, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let current = saved_application(&tx, id)?;
        if current.revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        if let Some(group) = group {
            decode_group(&tx, group)?;
        }
        if current.group_id.as_ref() != group {
            if let Some(old) = current.group_id.as_ref() {
                tx.execute(
                    "UPDATE application_groups SET revision=revision+1 WHERE id=?1",
                    [old.as_str()],
                )
                .map_err(storage)?;
            }
            if let Some(new) = group {
                tx.execute(
                    "UPDATE application_groups SET revision=revision+1 WHERE id=?1",
                    [new.as_str()],
                )
                .map_err(storage)?;
            }
        }
        tx.execute(
            "UPDATE applications SET group_id=?2,revision=revision+1 WHERE id=?1",
            params![id.as_str(), group.map(ApplicationGroupId::as_str)],
        )
        .map_err(storage)?;
        let result = saved_application(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn add_application(
        &mut self,
        id: &ApplicationId,
        source: &str,
        desktop_file: Option<&str>,
        executable: Option<&str>,
    ) -> Result<SavedApplication, ProviderError> {
        if source.is_empty()
            || source.len() > 32
            || desktop_file.is_some_and(|v| v.len() > 4096)
            || executable.is_some_and(|v| v.len() > 4096)
        {
            return Err(ProviderError::InvalidField("application_metadata"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let count: i64 = tx
            .query_row("SELECT count(*) FROM applications", [], |r| r.get(0))
            .map_err(storage)?;
        if count >= MAX_APPLICATIONS as i64 {
            return Err(ProviderError::Capacity);
        }
        tx.execute("INSERT INTO applications(id,revision,source,desktop_file,executable) VALUES(?1,1,?2,?3,?4) ON CONFLICT(id) DO NOTHING",params![id.as_str(),source,desktop_file,executable]).map_err(storage)?;
        let result = saved_application(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }

    pub fn list_saved_applications(&self) -> Result<Vec<SavedApplication>, ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require(&tx)?;
        let ids = {
            let mut stmt = tx
                .prepare("SELECT id FROM applications ORDER BY id LIMIT ?1")
                .map_err(storage)?;
            stmt.query_map([MAX_APPLICATIONS as i64 + 1], |r| r.get::<_, String>(0))
                .map_err(storage)?
                .map(|r| {
                    ApplicationId::parse(&r.map_err(storage)?).map_err(|_| ProviderError::Storage)
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        if ids.len() > MAX_APPLICATIONS {
            return Err(ProviderError::Storage);
        }
        let result = ids
            .iter()
            .map(|id| saved_application(&tx, id))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn set_application_policy(
        &mut self,
        id: &ApplicationId,
        revision: u64,
        policy: &ApplicationPolicy,
    ) -> Result<SavedApplication, ProviderError> {
        validate_policy(policy)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let old = saved_application(&tx, id)?;
        if old.revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        verify_profile(&tx, policy)?;
        tx.execute("UPDATE applications SET profile_id=?2,profile_revision=?3,mode=?4,compatibility=?5,revision=revision+1 WHERE id=?1",
            params![id.as_str(),policy.profile_id.as_ref().map(ProfileId::as_str),policy.profile_revision.map(|v|v as i64),policy.mode.as_str(),policy.compatibility.as_str()]).map_err(storage)?;
        let result = saved_application(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn clear_application_policy(
        &mut self,
        id: &ApplicationId,
        revision: u64,
    ) -> Result<SavedApplication, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let old = saved_application(&tx, id)?;
        if old.revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        tx.execute("UPDATE applications SET profile_id=NULL,profile_revision=NULL,mode=NULL,compatibility=NULL,revision=revision+1 WHERE id=?1",[id.as_str()]).map_err(storage)?;
        let result = saved_application(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn set_application_group_policy(
        &mut self,
        id: &ApplicationGroupId,
        revision: u64,
        policy: &ApplicationPolicy,
    ) -> Result<SavedApplicationGroupPolicy, ProviderError> {
        validate_policy(policy)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let group = decode_group(&tx, id)?;
        if group.revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        verify_profile(&tx, policy)?;
        tx.execute("INSERT INTO application_group_policies(group_id,profile_id,profile_revision,mode,compatibility) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(group_id) DO UPDATE SET profile_id=excluded.profile_id,profile_revision=excluded.profile_revision,mode=excluded.mode,compatibility=excluded.compatibility",
            params![id.as_str(),policy.profile_id.as_ref().map(ProfileId::as_str),policy.profile_revision.map(|v|v as i64),policy.mode.as_str(),policy.compatibility.as_str()]).map_err(storage)?;
        tx.execute(
            "UPDATE application_groups SET revision=revision+1 WHERE id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
        let result = load_group_policy(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn clear_application_group_policy(
        &mut self,
        id: &ApplicationGroupId,
        revision: u64,
    ) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let group = decode_group(&tx, id)?;
        if group.revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        tx.execute(
            "DELETE FROM application_group_policies WHERE group_id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
        tx.execute(
            "UPDATE application_groups SET revision=revision+1 WHERE id=?1",
            [id.as_str()],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)
    }
    pub fn list_application_group_policies(
        &self,
    ) -> Result<Vec<SavedApplicationGroupPolicy>, ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require(&tx)?;
        let ids = {
            let mut stmt = tx
                .prepare("SELECT group_id FROM application_group_policies ORDER BY group_id")
                .map_err(storage)?;
            stmt.query_map([], |r| r.get::<_, String>(0))
                .map_err(storage)?
                .map(|r| {
                    ApplicationGroupId::parse(&r.map_err(storage)?)
                        .map_err(|_| ProviderError::Storage)
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        let result = ids
            .iter()
            .map(|id| load_group_policy(&tx, id))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn rename_application(
        &mut self,
        id: &ApplicationId,
        revision: u64,
        label: &str,
    ) -> Result<SavedApplication, ProviderError> {
        if label.trim().is_empty()
            || label.len() > MAX_APPLICATION_GROUP_LABEL
            || label.chars().any(char::is_control)
        {
            return Err(ProviderError::InvalidField("application_label"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        if saved_application(&tx, id)?.revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        tx.execute(
            "UPDATE applications SET label_override=?2,revision=revision+1 WHERE id=?1",
            params![id.as_str(), label],
        )
        .map_err(storage)?;
        let result = saved_application(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn remove_application(
        &mut self,
        id: &ApplicationId,
        revision: u64,
    ) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let old = saved_application(&tx, id)?;
        if old.revision != revision {
            return Err(ProviderError::Conflict);
        }
        if let Some(group) = old.group_id {
            tx.execute(
                "UPDATE application_groups SET revision=revision+1 WHERE id=?1",
                [group.as_str()],
            )
            .map_err(storage)?;
        }
        tx.execute("DELETE FROM applications WHERE id=?1", [id.as_str()])
            .map_err(storage)?;
        tx.commit().map_err(storage)
    }
}

fn validate_policy(policy: &ApplicationPolicy) -> Result<(), ProviderError> {
    if (policy.mode == ApplicationMode::Direct)
        != (policy.profile_id.is_none() && policy.profile_revision.is_none())
        || policy.profile_id.is_some() != policy.profile_revision.is_some()
        || policy
            .profile_revision
            .is_some_and(|v| v == 0 || v > i64::MAX as u64)
    {
        return Err(ProviderError::InvalidField("application_policy"));
    }
    Ok(())
}
fn verify_profile(conn: &Connection, policy: &ApplicationPolicy) -> Result<(), ProviderError> {
    if let Some(id) = &policy.profile_id {
        let revision: Option<i64> = conn
            .query_row(
                "SELECT revision FROM profiles WHERE id=?1",
                [id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        if revision.is_none() {
            return Err(ProviderError::NotFound);
        }
        if revision != policy.profile_revision.map(|v| v as i64) {
            return Err(ProviderError::Conflict);
        }
    }
    Ok(())
}
fn load_group_policy(
    conn: &Connection,
    id: &ApplicationGroupId,
) -> Result<SavedApplicationGroupPolicy, ProviderError> {
    let group = decode_group(conn, id)?;
    let row=conn.query_row("SELECT profile_id,profile_revision,mode,compatibility FROM application_group_policies WHERE group_id=?1",[id.as_str()],|r|Ok((r.get::<_,Option<String>>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))).optional().map_err(storage)?.ok_or(ProviderError::NotFound)?;
    let policy = decode_policy(row.0, row.1, row.2, row.3)?;
    Ok(SavedApplicationGroupPolicy {
        group_id: id.clone(),
        revision: group.revision,
        policy,
    })
}

impl SqliteProfiles {
    pub(crate) fn application_effective_policy_snapshot(
        &self,
        id: &ApplicationId,
    ) -> Result<crate::providers::models::ApplicationEffectivePolicySnapshot, ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require(&tx)?;
        let application = saved_application(&tx, id)?;
        let (group, group_policy) = if let Some(group_id) = application.group_id.as_ref() {
            let group = decode_group(&tx, group_id)?;
            let policy = match load_group_policy(&tx, group_id) {
                Ok(saved) => Some(saved.policy),
                Err(ProviderError::NotFound) => None,
                Err(error) => return Err(error),
            };
            (Some(group), policy)
        } else {
            (None, None)
        };
        let effective_profile_id = group_policy
            .as_ref()
            .or(application.policy.as_ref())
            .and_then(|p| p.profile_id.as_ref());
        let profile = if let Some(pid) = effective_profile_id {
            Some(super::get(&tx, pid)?)
        } else {
            None
        };
        tx.commit().map_err(storage)?;
        Ok(
            crate::providers::models::ApplicationEffectivePolicySnapshot {
                application,
                group,
                group_policy,
                profile,
            },
        )
    }

    pub(crate) fn application_preflight_snapshot(
        &self,
        id: &ApplicationId,
        profile_id: &ProfileId,
    ) -> Result<crate::providers::models::ApplicationPreflightSnapshot, ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require(&tx)?;
        let application = saved_application(&tx, id)?;
        let (group, group_policy) = if let Some(id) = application.group_id.as_ref() {
            let group = decode_group(&tx, id)?;
            let policy = match load_group_policy(&tx, id) {
                Ok(saved) => Some(saved.policy),
                Err(ProviderError::NotFound) => None,
                Err(error) => return Err(error),
            };
            (Some(group), policy)
        } else {
            (None, None)
        };
        let selected = super::get(&tx, profile_id)?;
        tx.commit().map_err(storage)?;
        Ok(crate::providers::models::ApplicationPreflightSnapshot {
            application,
            group,
            group_policy,
            selected,
        })
    }
}

impl SqliteProfiles {
    pub(crate) fn application_preflight_apps(
        &self,
        after: Option<&ApplicationId>,
    ) -> Result<crate::providers::dto::ApplicationPreflightApps, ProviderError> {
        use crate::providers::dto::{ApplicationPreflightApp, ApplicationPreflightApps};
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require(&tx)?;
        let ids = {
            let mut stmt = tx
                .prepare("SELECT id FROM applications WHERE id>?1 ORDER BY id LIMIT 26")
                .map_err(storage)?;
            stmt.query_map([after.map_or("", ApplicationId::as_str)], |r| {
                r.get::<_, String>(0)
            })
            .map_err(storage)?
            .map(|r| ApplicationId::parse(&r.map_err(storage)?).map_err(|_| ProviderError::Storage))
            .collect::<Result<Vec<_>, _>>()?
        };
        let mut apps = Vec::new();
        for id in ids.iter().take(25) {
            let saved = saved_application(&tx, id)?;
            apps.push(ApplicationPreflightApp {
                id: id.as_str().into(),
                revision: saved.revision,
                label: saved.label_override.unwrap_or_else(|| id.as_str().into()),
            });
        }
        let next_after = if ids.len() > 25 {
            apps.last().map(|a| a.id.clone())
        } else {
            None
        };
        tx.commit().map_err(storage)?;
        Ok(ApplicationPreflightApps { apps, next_after })
    }
}
