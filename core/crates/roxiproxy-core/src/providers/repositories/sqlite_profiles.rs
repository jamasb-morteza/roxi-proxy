mod application_environment;
mod applications;
mod detached_references;
mod groups;
mod legacy_migration;
mod manual_connection;
mod metadata_import;
mod metadata_snapshot;
mod probe_history;
mod refresh_policy;
mod route_rules;
mod routing_policy;
mod session_probe_history;
mod subscription_history;
mod subscription_import;
mod subscription_refresh;
mod subscriptions;
use crate::providers::{
    adapters::{
        check_file, create_private, decrypt, encrypt, load_key, secure_directory, sync_dir,
    },
    contracts::{CredentialChange, ProfileRepository},
    errors::ProviderError,
    models::{Credential, Profile, ProfileId, ProfileSpec},
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const APP_ID: i64 = 0x524f5849;
const MAX_PROFILES: i64 = 10_000;
const DB_NAME: &str = "profiles.sqlite3";
const SCHEMA: &str = "
CREATE TABLE profiles(
    id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),
    revision INTEGER NOT NULL CHECK(revision>0),
    spec TEXT NOT NULL CHECK(length(spec)<=4096),
    credential BLOB CHECK(credential IS NULL OR length(credential) BETWEEN 30 AND 16413)
) STRICT;
CREATE TABLE vault_meta (
    id INTEGER PRIMARY KEY CHECK(id=1),
    key_fingerprint BLOB NOT NULL CHECK(length(key_fingerprint)=32)
) STRICT;
PRAGMA application_id=1380931657;
PRAGMA user_version=1;
";

fn storage(error: rusqlite::Error) -> ProviderError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            ProviderError::Busy
        }
        _ => ProviderError::Storage,
    }
}

pub struct SqliteProfiles {
    conn: Connection,
    dir: PathBuf,
}
impl SqliteProfiles {
    /// Open an existing private database without initializing a missing store.
    pub fn open_existing(data_dir: &Path) -> Result<Self, ProviderError> {
        Self::open_existing_inner(data_dir, None)
    }

    /// Open an existing private database read-only on behalf of an explicit expected owner UID.
    pub fn open_existing_for_owner(
        data_dir: &Path,
        expected_owner_uid: u32,
    ) -> Result<Self, ProviderError> {
        Self::open_existing_inner(data_dir, Some(expected_owner_uid))
    }

    fn open_existing_inner(
        data_dir: &Path,
        expected_owner_uid: Option<u32>,
    ) -> Result<Self, ProviderError> {
        let dir = data_dir.join("profiles");
        match expected_owner_uid {
            Some(uid) => crate::providers::adapters::existing_directory_for_owner(&dir, uid)?,
            None => crate::providers::adapters::existing_directory(&dir)?,
        }
        let path = dir.join(DB_NAME);
        for suffix in ["-journal", "-wal", "-shm"] {
            let sidecar = dir.join(format!("{DB_NAME}{suffix}"));
            match expected_owner_uid {
                Some(uid) => {
                    crate::providers::adapters::check_file_for_owner(&sidecar, uid)?;
                }
                None => {
                    check_file(&sidecar)?;
                }
            }
        }
        let db_exists = match expected_owner_uid {
            Some(uid) => crate::providers::adapters::check_file_for_owner(&path, uid)?,
            None => check_file(&path)?,
        };
        if !db_exists {
            return Err(ProviderError::NotFound);
        }
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(storage)?;
        conn.busy_timeout(Duration::from_secs(2)).map_err(storage)?;
        conn.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;",
        )
        .map_err(storage)?;
        let application: i64 = conn
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(storage)?;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(storage)?;
        if application != APP_ID || !matches!(version, 1..=12) {
            return Err(ProviderError::Schema);
        }
        for name in ["profiles", "vault_meta"] {
            let table: Option<String> = conn
                .query_row(
                    "SELECT type FROM sqlite_schema WHERE name=?1",
                    [name],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?;
            if table.as_deref() != Some("table") {
                return Err(ProviderError::Schema);
            }
        }
        if version >= 2 {
            groups::verify_group_schema(&conn)?;
        }
        if version >= 3 {
            subscriptions::verify_subscription_schema(&conn)?;
        }
        if version >= 4 {
            subscription_history::verify_history_schema(&conn)?;
        }
        if version >= 5 {
            refresh_policy::verify_policy_schema(&conn)?;
        }
        if version >= 6 {
            detached_references::verify_detached_schema(&conn)?;
        }
        if version >= 7 {
            probe_history::verify_probe_schema(&conn)?;
        }
        if version >= 8 {
            session_probe_history::verify_session_probe_schema(&conn)?;
        }
        if version >= 9 {
            applications::verify(&conn)?;
        }
        if version >= 10 {
            application_environment::verify(&conn)?;
        }
        if version >= 11 {
            routing_policy::verify(&conn)?;
        }
        if version >= 12 {
            route_rules::verify(&conn)?;
        }
        Ok(Self { conn, dir })
    }
    /// Explicit initialization, never called during read-only catalog discovery.
    pub fn open(data_dir: &Path) -> Result<Self, ProviderError> {
        Self::open_for_write(data_dir, true)
    }
    pub(crate) fn open_existing_writable(data_dir: &Path) -> Result<Self, ProviderError> {
        Self::open_for_write(data_dir, false)
    }
    fn open_for_write(data_dir: &Path, initialize: bool) -> Result<Self, ProviderError> {
        let dir = data_dir.join("profiles");
        if initialize {
            secure_directory(&dir)?;
        } else {
            crate::providers::adapters::existing_directory(&dir)?;
        }
        let path = dir.join(DB_NAME);
        for suffix in ["-journal", "-wal", "-shm"] {
            check_file(&dir.join(format!("{DB_NAME}{suffix}")))?;
        }
        if !check_file(&path)? {
            if !initialize {
                return Err(ProviderError::NotFound);
            }
            // Concurrent creation is not automatically adopted: retry open.
            create_private(&path)?
                .sync_all()
                .map_err(|_| ProviderError::Storage)?;
            sync_dir(&dir)?;
        }
        let mut conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(storage)?;
        conn.busy_timeout(Duration::from_secs(2)).map_err(storage)?;
        conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL;").map_err(storage)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let application: i64 = tx
            .query_row("PRAGMA application_id", [], |r| r.get(0))
            .map_err(storage)?;
        let version: i64 = tx
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(storage)?;
        if application == 0 && version == 0 {
            if !initialize {
                return Err(ProviderError::Schema);
            }
            let objects: i64 = tx
                .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
                .map_err(storage)?;
            if objects != 0 {
                return Err(ProviderError::Schema);
            }
            tx.execute_batch(SCHEMA).map_err(storage)?;
        } else if application != APP_ID || !matches!(version, 1..=12) {
            return Err(ProviderError::Schema);
        }
        // Verify schema is usable without interpreting arbitrary SQL or views.
        let table: Option<String> = tx
            .query_row(
                "SELECT type FROM sqlite_schema WHERE name='profiles'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        if table.as_deref() != Some("table") {
            return Err(ProviderError::Schema);
        }
        tx.prepare("SELECT id,key_fingerprint FROM vault_meta LIMIT 0")
            .map_err(storage)?;
        tx.prepare("SELECT id,revision,spec,credential FROM profiles LIMIT 0")
            .map_err(storage)?;
        if version >= 2 {
            groups::verify_group_schema(&tx)?;
        }
        if version >= 3 {
            subscriptions::verify_subscription_schema(&tx)?;
        }
        if version >= 4 {
            subscription_history::verify_history_schema(&tx)?;
        }
        if version >= 5 {
            refresh_policy::verify_policy_schema(&tx)?;
        }
        if version >= 6 {
            detached_references::verify_detached_schema(&tx)?;
        }
        if version >= 7 {
            probe_history::verify_probe_schema(&tx)?;
        }
        if version >= 8 {
            session_probe_history::verify_session_probe_schema(&tx)?;
        }
        if version >= 9 {
            applications::verify(&tx)?;
        }
        if version >= 10 {
            application_environment::verify(&tx)?;
        }
        if version >= 11 {
            routing_policy::verify(&tx)?;
        }
        if version >= 12 {
            route_rules::verify(&tx)?;
        }
        tx.commit().map_err(storage)?;
        sync_dir(&dir)?;
        Ok(Self { conn, dir })
    }
}
fn encode(spec: &ProfileSpec) -> Result<String, ProviderError> {
    spec.validate()?;
    serde_json::to_string(spec).map_err(|_| ProviderError::InvalidField("spec"))
}
fn decode(row: (String, i64, String, bool)) -> Result<Profile, ProviderError> {
    let (id, revision, spec, has_credential) = row;
    let id = ProfileId::parse(&id).map_err(|_| ProviderError::Storage)?;
    if revision <= 0 || spec.len() > 4096 {
        return Err(ProviderError::Storage);
    }
    let spec: ProfileSpec = serde_json::from_str(&spec).map_err(|_| ProviderError::Storage)?;
    spec.validate().map_err(|_| ProviderError::Storage)?;
    Ok(Profile {
        id,
        revision: revision as u64,
        spec,
        has_credential,
    })
}
fn get(conn: &Connection, id: &ProfileId) -> Result<Profile, ProviderError> {
    let raw = conn
        .query_row(
            "SELECT id,revision,spec,credential IS NOT NULL FROM profiles WHERE id=?1",
            [id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or(ProviderError::NotFound)?;
    decode(raw)
}
fn fingerprint(conn: &Connection) -> Result<Option<Vec<u8>>, ProviderError> {
    conn.query_row(
        "SELECT key_fingerprint FROM vault_meta WHERE id=1",
        [],
        |r| r.get(0),
    )
    .optional()
    .map_err(storage)
}
pub(super) fn verify_key(conn: &Connection, key: &[u8; 32]) -> Result<(), ProviderError> {
    let expected = fingerprint(conn)?.ok_or(ProviderError::Credential)?;
    let actual = ring::digest::digest(&ring::digest::SHA256, key);
    if expected.as_slice() != actual.as_ref() {
        return Err(ProviderError::Credential);
    }
    Ok(())
}
pub(super) fn key_for_write(
    conn: &Connection,
    dir: &Path,
) -> Result<zeroize::Zeroizing<[u8; 32]>, ProviderError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(storage)?;
    let has_profile_secret: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE credential IS NOT NULL)",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    let has_env_secret: bool = if version >= 10 {
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM application_env_overrides WHERE value_ciphertext IS NOT NULL)",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?
    } else {
        false
    };
    let has_secret = has_profile_secret || has_env_secret;
    let recorded = fingerprint(conn)?.is_some();
    if has_secret && !recorded {
        return Err(ProviderError::Credential);
    }
    let key = load_key(dir, !recorded && !has_secret)?;
    if recorded {
        verify_key(conn, &key)?;
    } else {
        let digest = ring::digest::digest(&ring::digest::SHA256, &*key);
        conn.execute(
            "INSERT INTO vault_meta(id,key_fingerprint) VALUES(1,?1)",
            [digest.as_ref()],
        )
        .map_err(storage)?;
    }
    Ok(key)
}
impl ProfileRepository for SqliteProfiles {
    fn create(
        &mut self,
        spec: &ProfileSpec,
        secret: Option<&Credential>,
    ) -> Result<Profile, ProviderError> {
        let encoded = encode(spec)?;
        let mut random = [0u8; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| ProviderError::Storage)?;
        let id = ProfileId::parse(&hex::encode(random))?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let count: i64 = tx
            .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
            .map_err(storage)?;
        if count >= MAX_PROFILES {
            return Err(ProviderError::Capacity);
        }
        let cipher = if let Some(secret) = secret {
            Some(encrypt(
                &*key_for_write(&tx, &self.dir)?,
                &id,
                spec,
                secret,
            )?)
        } else {
            None
        };
        tx.execute(
            "INSERT INTO profiles(id,revision,spec,credential) VALUES(?1,1,?2,?3)",
            params![id.as_str(), encoded, cipher],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(Profile {
            id,
            revision: 1,
            spec: spec.clone(),
            has_credential: secret.is_some(),
        })
    }
    fn get(&self, id: &ProfileId) -> Result<Profile, ProviderError> {
        get(&self.conn, id)
    }
    fn list(&self, limit: u16, after: Option<&ProfileId>) -> Result<Vec<Profile>, ProviderError> {
        if !(1..=100).contains(&limit) {
            return Err(ProviderError::InvalidField("limit"));
        }
        let mut stmt=self.conn.prepare("SELECT id,revision,spec,credential IS NOT NULL FROM profiles WHERE id>?1 ORDER BY id LIMIT ?2").map_err(storage)?;
        let rows = stmt
            .query_map(params![after.map_or("", ProfileId::as_str), limit], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .map_err(storage)?;
        rows.map(|r| decode(r.map_err(storage)?)).collect()
    }
    fn update(
        &mut self,
        id: &ProfileId,
        expected_revision: u64,
        spec: &ProfileSpec,
        secret: CredentialChange<'_>,
    ) -> Result<Profile, ProviderError> {
        let encoded = encode(spec)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let old = get(&tx, id)?;
        if old.revision != expected_revision || old.revision >= i64::MAX as u64 {
            return Err(ProviderError::Conflict);
        }
        let has_credential = match secret {
            CredentialChange::Keep => {
                if old.has_credential && !old.spec.same_endpoint(spec) {
                    return Err(ProviderError::InvalidField("credential_change_required"));
                }
                tx.execute(
                    "UPDATE profiles SET spec=?2,revision=revision+1 WHERE id=?1",
                    params![id.as_str(), encoded],
                )
                .map_err(storage)?;
                old.has_credential
            }
            CredentialChange::Replace(secret) => {
                let encrypted = encrypt(&*key_for_write(&tx, &self.dir)?, id, spec, secret)?;
                tx.execute(
                    "UPDATE profiles SET spec=?2,revision=revision+1,credential=?3 WHERE id=?1",
                    params![id.as_str(), encoded, encrypted],
                )
                .map_err(storage)?;
                true
            }
            CredentialChange::Remove => {
                tx.execute(
                    "UPDATE profiles SET spec=?2,revision=revision+1,credential=NULL WHERE id=?1",
                    params![id.as_str(), encoded],
                )
                .map_err(storage)?;
                false
            }
        };
        tx.commit().map_err(storage)?;
        Ok(Profile {
            id: id.clone(),
            revision: expected_revision + 1,
            spec: spec.clone(),
            has_credential,
        })
    }
    fn delete(&mut self, id: &ProfileId, expected_revision: u64) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        if get(&tx, id)?.revision != expected_revision {
            return Err(ProviderError::Conflict);
        }
        let version = groups::schema_version(&tx)?;
        if version >= 2 {
            let referenced: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM profile_group_members WHERE profile_id=?1)",
                    [id.as_str()],
                    |row| row.get(0),
                )
                .map_err(storage)?;
            if referenced {
                return Err(ProviderError::InvalidField("profile_has_group_membership"));
            }
        }
        if version >= 3 {
            let referenced: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM subscription_references WHERE profile_id=?1)",
                    [id.as_str()],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if referenced {
                return Err(ProviderError::InvalidField(
                    "profile_has_subscription_reference",
                ));
            }
        }
        if version >= 9 {
            let referenced:bool=tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM applications WHERE profile_id=?1) OR EXISTS(SELECT 1 FROM application_group_policies WHERE profile_id=?1)",
                [id.as_str()],|r|r.get(0)).map_err(storage)?;
            if referenced {
                return Err(ProviderError::InvalidField("profile_has_application_rules"));
            }
        }
        if version >= 11 {
            let referenced: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM whole_device_policy WHERE profile_id=?1)",
                    [id.as_str()],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if referenced {
                return Err(ProviderError::InvalidField(
                    "profile_has_whole_device_policy",
                ));
            }
        }
        tx.execute("DELETE FROM profiles WHERE id=?1", [id.as_str()])
            .map_err(storage)?;
        tx.commit().map_err(storage)
    }
    fn credential(
        &self,
        id: &ProfileId,
        expected_revision: u64,
    ) -> Result<Option<Credential>, ProviderError> {
        // One SELECT keeps ciphertext and its authenticated endpoint in the same snapshot.
        let (revision, raw, encrypted): (i64, String, Option<Vec<u8>>) = self
            .conn
            .query_row(
                "SELECT revision,spec,credential FROM profiles WHERE id=?1",
                [id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(storage)?
            .ok_or(ProviderError::NotFound)?;
        if revision <= 0 || revision as u64 != expected_revision {
            return Err(ProviderError::Conflict);
        }
        let spec: ProfileSpec = serde_json::from_str(&raw).map_err(|_| ProviderError::Storage)?;
        spec.validate().map_err(|_| ProviderError::Storage)?;
        encrypted
            .map(|data| {
                let key = load_key(&self.dir, false)?;
                verify_key(&self.conn, &key)?;
                decrypt(&key, id, &spec, &data)
            })
            .transpose()
    }
}
