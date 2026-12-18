use super::{SqliteProfiles, groups::schema_version, key_for_write, storage, verify_key};
use crate::providers::{
    adapters::{decrypt_env_value, encrypt_env_value, load_key},
    errors::ProviderError,
    models::{
        ApplicationId, EnvOperation, EnvOperationKind, EnvVarName, MAX_APP_ENV_OVERRIDES,
        ResolvedAppEnvOverride, SavedAppEnvOverride,
    },
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use zeroize::Zeroizing;

const SCHEMA: &str = "
CREATE TABLE application_env_overrides(
 application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
 variable_name TEXT NOT NULL CHECK(length(variable_name) BETWEEN 1 AND 128),
 operation TEXT NOT NULL CHECK(operation IN ('inherit','set','unset')),
 value_ciphertext BLOB CHECK(
  (operation='set' AND value_ciphertext IS NOT NULL AND length(value_ciphertext) BETWEEN 29 AND 16413)
  OR (operation<>'set' AND value_ciphertext IS NULL)
 ),
 PRIMARY KEY(application_id, variable_name)
) STRICT;
PRAGMA user_version=10;
";

pub(super) fn verify(conn: &Connection) -> Result<(), ProviderError> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name='application_env_overrides'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if kind.as_deref() != Some("table") {
        return Err(ProviderError::Schema);
    }
    conn.prepare(
        "SELECT application_id,variable_name,operation,value_ciphertext FROM application_env_overrides LIMIT 0",
    )
    .map_err(storage)?;
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_list(application_env_overrides)")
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
    if rows
        != vec![(
            "applications".into(),
            "application_id".into(),
            "id".into(),
            "CASCADE".into(),
        )]
    {
        return Err(ProviderError::Schema);
    }
    Ok(())
}

fn require(conn: &Connection) -> Result<(), ProviderError> {
    if !matches!(schema_version(conn)?, 10..=11) {
        return Err(ProviderError::Schema);
    }
    super::applications::verify(conn)?;
    verify(conn)
}

fn application_revision(conn: &Connection, id: &ApplicationId) -> Result<u64, ProviderError> {
    let revision: i64 = conn
        .query_row(
            "SELECT revision FROM applications WHERE id=?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?
        .ok_or(ProviderError::NotFound)?;
    if revision <= 0 {
        return Err(ProviderError::Storage);
    }
    Ok(revision as u64)
}

impl SqliteProfiles {
    pub fn initialize_application_environment(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        super::applications::verify(&tx)?;
        match schema_version(&tx)? {
            9 => tx.execute_batch(SCHEMA).map_err(storage)?,
            10 | 11 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify(&tx)?;
        let current = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(current)
    }

    pub fn application_environment_enabled(&self) -> Result<bool, ProviderError> {
        if matches!(schema_version(&self.conn)?, 10..=11) {
            super::applications::verify(&self.conn)?;
            verify(&self.conn)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn list_application_env_overrides(
        &self,
        app_id: &ApplicationId,
    ) -> Result<(u64, bool, Vec<SavedAppEnvOverride>), ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        let version = schema_version(&tx)?;
        if !(9..=11).contains(&version) {
            return Err(ProviderError::Schema);
        }
        super::applications::verify(&tx)?;
        let revision = application_revision(&tx, app_id)?;
        if version < 10 {
            tx.commit().map_err(storage)?;
            return Ok((revision, false, Vec::new()));
        }
        verify(&tx)?;
        let rows = {
            let mut stmt = tx
                .prepare(
                    "SELECT variable_name,operation,value_ciphertext IS NOT NULL \
                     FROM application_env_overrides WHERE application_id=?1 \
                     ORDER BY variable_name LIMIT ?2",
                )
                .map_err(storage)?;
            stmt.query_map(
                params![app_id.as_str(), MAX_APP_ENV_OVERRIDES as i64 + 1],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, bool>(2)?,
                    ))
                },
            )
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?
        };
        if rows.len() > MAX_APP_ENV_OVERRIDES {
            return Err(ProviderError::Storage);
        }
        let mut overrides = Vec::with_capacity(rows.len());
        for (name, op, has_value) in rows {
            let variable = EnvVarName::parse(&name).map_err(|_| ProviderError::Storage)?;
            let operation = EnvOperationKind::parse(&op).map_err(|_| ProviderError::Storage)?;
            if (operation == EnvOperationKind::Set) != has_value {
                return Err(ProviderError::Storage);
            }
            overrides.push(SavedAppEnvOverride {
                variable,
                operation,
                has_value,
            });
        }
        tx.commit().map_err(storage)?;
        Ok((revision, true, overrides))
    }

    pub(crate) fn resolve_application_env_overrides(
        &self,
        app_id: &ApplicationId,
    ) -> Result<(u64, bool, Vec<ResolvedAppEnvOverride>), ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        let version = schema_version(&tx)?;
        if !(9..=11).contains(&version) {
            return Err(ProviderError::Schema);
        }
        super::applications::verify(&tx)?;
        let revision = application_revision(&tx, app_id)?;
        if version < 10 {
            tx.commit().map_err(storage)?;
            return Ok((revision, false, Vec::new()));
        }
        verify(&tx)?;
        let rows = {
            let mut stmt = tx
                .prepare(
                    "SELECT variable_name,operation,value_ciphertext \
                     FROM application_env_overrides WHERE application_id=?1 \
                     ORDER BY variable_name LIMIT ?2",
                )
                .map_err(storage)?;
            stmt.query_map(
                params![app_id.as_str(), MAX_APP_ENV_OVERRIDES as i64 + 1],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?
        };
        if rows.len() > MAX_APP_ENV_OVERRIDES {
            return Err(ProviderError::Storage);
        }
        let needs_key = rows
            .iter()
            .any(|(_, op, _)| op == EnvOperationKind::Set.as_str());
        let key: Option<Zeroizing<[u8; 32]>> = if needs_key {
            let k = load_key(&self.dir, false)?;
            verify_key(&tx, &k)?;
            Some(k)
        } else {
            None
        };
        let mut overrides = Vec::with_capacity(rows.len());
        for (name, op, cipher) in rows {
            let variable = EnvVarName::parse(&name).map_err(|_| ProviderError::Storage)?;
            let kind = EnvOperationKind::parse(&op).map_err(|_| ProviderError::Storage)?;
            let operation = match (kind, cipher) {
                (EnvOperationKind::Inherit, None) => EnvOperation::Inherit,
                (EnvOperationKind::Unset, None) => EnvOperation::Unset,
                (EnvOperationKind::Set, Some(blob)) => {
                    let k = key.as_deref().ok_or(ProviderError::Credential)?;
                    EnvOperation::Set(decrypt_env_value(k, app_id, &variable, &blob)?)
                }
                _ => return Err(ProviderError::Storage),
            };
            overrides.push(ResolvedAppEnvOverride {
                variable,
                operation,
            });
        }
        tx.commit().map_err(storage)?;
        Ok((revision, true, overrides))
    }

    pub fn set_application_env_override(
        &mut self,
        app_id: &ApplicationId,
        revision: u64,
        variable: &EnvVarName,
        operation: &EnvOperation,
    ) -> Result<u64, ProviderError> {
        if variable.is_proxy_adapter_var() {
            return Err(ProviderError::InvalidField("proxy_managed_variable"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let current_revision = application_revision(&tx, app_id)?;
        if current_revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        let existing: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM application_env_overrides WHERE application_id=?1 AND variable_name=?2)",
                params![app_id.as_str(), variable.as_str()],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if !existing {
            let count: i64 = tx
                .query_row(
                    "SELECT count(*) FROM application_env_overrides WHERE application_id=?1",
                    [app_id.as_str()],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if count >= MAX_APP_ENV_OVERRIDES as i64 {
                return Err(ProviderError::Capacity);
            }
        }
        let (op_kind, cipher) = match operation {
            EnvOperation::Inherit => (EnvOperationKind::Inherit, None),
            EnvOperation::Unset => (EnvOperationKind::Unset, None),
            EnvOperation::Set(value) => {
                let key = key_for_write(&tx, &self.dir)?;
                let blob = encrypt_env_value(&key, app_id, variable, value)?;
                (EnvOperationKind::Set, Some(blob))
            }
        };
        tx.execute(
            "INSERT INTO application_env_overrides(application_id,variable_name,operation,value_ciphertext) \
             VALUES(?1,?2,?3,?4) \
             ON CONFLICT(application_id,variable_name) DO UPDATE SET \
             operation=excluded.operation,value_ciphertext=excluded.value_ciphertext",
            params![app_id.as_str(), variable.as_str(), op_kind.as_str(), cipher],
        )
        .map_err(storage)?;
        tx.execute(
            "UPDATE applications SET revision=revision+1 WHERE id=?1",
            [app_id.as_str()],
        )
        .map_err(storage)?;
        let updated = application_revision(&tx, app_id)?;
        tx.commit().map_err(storage)?;
        Ok(updated)
    }

    pub fn remove_application_env_override(
        &mut self,
        app_id: &ApplicationId,
        revision: u64,
        variable: &EnvVarName,
    ) -> Result<u64, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let current_revision = application_revision(&tx, app_id)?;
        if current_revision != revision || revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        let affected = tx
            .execute(
                "DELETE FROM application_env_overrides WHERE application_id=?1 AND variable_name=?2",
                params![app_id.as_str(), variable.as_str()],
            )
            .map_err(storage)?;
        if affected == 0 {
            return Err(ProviderError::NotFound);
        }
        tx.execute(
            "UPDATE applications SET revision=revision+1 WHERE id=?1",
            [app_id.as_str()],
        )
        .map_err(storage)?;
        let updated = application_revision(&tx, app_id)?;
        tx.commit().map_err(storage)?;
        Ok(updated)
    }
}
