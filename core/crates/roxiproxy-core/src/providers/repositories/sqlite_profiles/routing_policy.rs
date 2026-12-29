use super::{SqliteProfiles, groups::schema_version, storage};
use crate::providers::{
    errors::ProviderError,
    models::{DnsPolicyMode, Profile, ProfileId, WholeDevicePolicy},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const SCHEMA: &str = "
CREATE TABLE whole_device_policy(
 id INTEGER PRIMARY KEY CHECK(id=1),
 revision INTEGER NOT NULL CHECK(revision>0),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 profile_id TEXT REFERENCES profiles(id) ON DELETE RESTRICT,
 profile_revision INTEGER CHECK(profile_revision IS NULL OR profile_revision>0),
 lan_bypass INTEGER NOT NULL CHECK(lan_bypass IN (0,1)),
 allow_ipv6 INTEGER NOT NULL CHECK(allow_ipv6 IN (0,1)),
 allow_udp INTEGER NOT NULL CHECK(allow_udp IN (0,1)),
 allow_quic INTEGER NOT NULL CHECK(allow_quic IN (0,1)),
 dns_mode TEXT NOT NULL CHECK(dns_mode IN ('provider_only','block_all')),
 CHECK((enabled=0 AND profile_id IS NULL AND profile_revision IS NULL)
    OR (enabled=1 AND profile_id IS NOT NULL AND profile_revision>0)),
 CHECK(allow_quic=0 OR allow_udp=1)
) STRICT;
INSERT INTO whole_device_policy(id,revision,enabled,profile_id,profile_revision,lan_bypass,allow_ipv6,allow_udp,allow_quic,dns_mode)
 VALUES(1,1,0,NULL,NULL,1,1,1,0,'provider_only');
PRAGMA user_version=11;
";

pub(super) fn verify(conn: &Connection) -> Result<(), ProviderError> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name='whole_device_policy'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if kind.as_deref() != Some("table") {
        return Err(ProviderError::Schema);
    }
    conn.prepare(
        "SELECT id,revision,enabled,profile_id,profile_revision,lan_bypass,allow_ipv6,allow_udp,allow_quic,dns_mode \
         FROM whole_device_policy LIMIT 0",
    )
    .map_err(storage)?;

    let mut stmt = conn
        .prepare("PRAGMA foreign_key_list(whole_device_policy)")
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
            "profiles".into(),
            "profile_id".into(),
            "id".into(),
            "RESTRICT".into(),
        )]
    {
        return Err(ProviderError::Schema);
    }
    Ok(())
}

fn require(conn: &Connection) -> Result<(), ProviderError> {
    if !matches!(schema_version(conn)?, 11..=12) {
        return Err(ProviderError::Schema);
    }
    verify(conn)
}

fn decode_row(conn: &Connection) -> Result<WholeDevicePolicy, ProviderError> {
    let row: (i64, bool, Option<String>, Option<i64>, bool, bool, bool, bool, String) = conn
        .query_row(
            "SELECT revision,enabled,profile_id,profile_revision,lan_bypass,allow_ipv6,allow_udp,allow_quic,dns_mode \
             FROM whole_device_policy WHERE id=1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(ProviderError::Schema)?;
    if row.0 <= 0 {
        return Err(ProviderError::Storage);
    }
    let profile_id = row
        .2
        .map(|s| ProfileId::parse(&s).map_err(|_| ProviderError::Storage))
        .transpose()?;
    let profile_revision = row
        .3
        .map(|r| {
            if r > 0 {
                Ok(r as u64)
            } else {
                Err(ProviderError::Storage)
            }
        })
        .transpose()?;
    let dns_mode = DnsPolicyMode::parse(&row.8).map_err(|_| ProviderError::Storage)?;
    let policy = WholeDevicePolicy {
        revision: row.0 as u64,
        enabled: row.1,
        profile_id,
        profile_revision,
        lan_bypass: row.4,
        allow_ipv6: row.5,
        allow_udp: row.6,
        allow_quic: row.7,
        dns_mode,
    };
    policy.validate().map_err(|_| ProviderError::Storage)?;
    Ok(policy)
}

impl SqliteProfiles {
    /// Explicit opt-in upgrade from schema v10 to v11 (idempotent if already v11).
    pub fn initialize_routing_policy(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        match schema_version(&tx)? {
            10 => {
                super::application_environment::verify(&tx)?;
                tx.execute_batch(SCHEMA).map_err(storage)?;
            }
            11 | 12 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify(&tx)?;
        let current = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(current)
    }

    pub fn routing_policy_enabled(&self) -> Result<bool, ProviderError> {
        if matches!(schema_version(&self.conn)?, 11..=12) {
            verify(&self.conn)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Read whole-device policy without requiring v11 migration or mutating older stores.
    pub fn get_whole_device_policy(
        &self,
    ) -> Result<(bool, WholeDevicePolicy, Option<Profile>), ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        let ver = schema_version(&tx)?;
        if ver < 11 {
            tx.commit().map_err(storage)?;
            return Ok((false, WholeDevicePolicy::default_disabled(), None));
        }
        require(&tx)?;
        let policy = decode_row(&tx)?;
        let profile = if let Some(ref pid) = policy.profile_id {
            Some(super::get(&tx, pid)?)
        } else {
            None
        };
        tx.commit().map_err(storage)?;
        Ok((true, policy, profile))
    }

    pub fn set_whole_device_policy(
        &mut self,
        expected_revision: u64,
        target: &crate::providers::models::WholeDevicePolicyTarget<'_>,
    ) -> Result<(WholeDevicePolicy, Profile), ProviderError> {
        if expected_revision == 0
            || expected_revision >= i64::MAX as u64
            || target.profile_revision == 0
            || (target.allow_quic && !target.allow_udp)
        {
            return Err(ProviderError::InvalidField("whole_device_policy"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let existing = decode_row(&tx)?;
        if existing.revision != expected_revision {
            return Err(ProviderError::Conflict);
        }
        let profile = super::get(&tx, target.profile_id)?;
        if profile.revision != target.profile_revision {
            return Err(ProviderError::Conflict);
        }
        let prof_rev_i64 = i64::try_from(target.profile_revision)
            .map_err(|_| ProviderError::InvalidField("revision"))?;
        tx.execute(
            "UPDATE whole_device_policy \
             SET revision=revision+1, enabled=1, profile_id=?1, profile_revision=?2, \
                 lan_bypass=?3, allow_ipv6=?4, allow_udp=?5, allow_quic=?6, dns_mode=?7 \
             WHERE id=1",
            params![
                target.profile_id.as_str(),
                prof_rev_i64,
                target.lan_bypass,
                target.allow_ipv6,
                target.allow_udp,
                target.allow_quic,
                target.dns_mode.as_str(),
            ],
        )
        .map_err(storage)?;
        let updated = decode_row(&tx)?;
        tx.commit().map_err(storage)?;
        Ok((updated, profile))
    }

    pub fn clear_whole_device_policy(
        &mut self,
        expected_revision: u64,
    ) -> Result<WholeDevicePolicy, ProviderError> {
        if expected_revision == 0 || expected_revision >= i64::MAX as u64 {
            return Err(ProviderError::InvalidField("revision"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let existing = decode_row(&tx)?;
        if existing.revision != expected_revision {
            return Err(ProviderError::Conflict);
        }
        tx.execute(
            "UPDATE whole_device_policy \
             SET revision=revision+1, enabled=0, profile_id=NULL, profile_revision=NULL \
             WHERE id=1",
            [],
        )
        .map_err(storage)?;
        let updated = decode_row(&tx)?;
        tx.commit().map_err(storage)?;
        Ok(updated)
    }
}
