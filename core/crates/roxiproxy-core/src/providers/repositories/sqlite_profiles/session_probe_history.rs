use super::{SqliteProfiles, get, groups::schema_version, storage};
use crate::providers::{
    actions::summarize_probe_history,
    dto::{NativeProbeReport, ProbeAttempt, SessionProbeAttempt, SessionProbeHistory},
    errors::ProviderError,
    models::{EngineId, Profile, ProfileId, Protocol, SessionProbeScope},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::time::Duration;

const SCHEMA:&str="
CREATE TABLE native_session_probe_history(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,
 profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL CHECK(revision>0),
 instance_id TEXT NOT NULL CHECK(length(instance_id)=32),
 incarnation TEXT NOT NULL CHECK(length(incarnation)=32),
 listener_generation TEXT NOT NULL CHECK(length(listener_generation)=32),
 destination TEXT NOT NULL CHECK(length(destination) BETWEEN 1 AND 261),
 protocol TEXT NOT NULL CHECK(protocol IN ('socks5','http','https')),
 completed_at_ms INTEGER NOT NULL CHECK(completed_at_ms>=0),
 duration_ms INTEGER NOT NULL CHECK(duration_ms>=0),
 status INTEGER CHECK(status BETWEEN 100 AND 599),
 latency_ms INTEGER CHECK(latency_ms>=0),
 error_code TEXT CHECK(length(error_code) BETWEEN 1 AND 64),
 CHECK((status IS NOT NULL AND latency_ms IS NOT NULL AND
 ((status BETWEEN 200 AND 299 AND error_code IS NULL) OR
 ((status<200 OR status>=300) AND error_code='PROBE_HTTP_STATUS_FAILED')))
 OR (status IS NULL AND latency_ms IS NULL AND error_code IS NOT NULL))
) STRICT;
CREATE INDEX native_session_history_by_profile ON native_session_probe_history(profile_id,sequence DESC);
PRAGMA user_version=8;
";
pub(super) fn verify_session_probe_schema(conn: &Connection) -> Result<(), ProviderError> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name='native_session_probe_history'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if kind.as_deref() != Some("table") {
        return Err(ProviderError::Schema);
    }
    conn.prepare("SELECT sequence,profile_id,revision,instance_id,incarnation,listener_generation,destination,protocol,completed_at_ms,duration_ms,status,latency_ms,error_code FROM native_session_probe_history LIMIT 0").map_err(storage)?;
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_list(native_session_probe_history)")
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
            "CASCADE".into(),
        )]
    {
        return Err(ProviderError::Schema);
    }
    Ok(())
}
fn require(conn: &Connection) -> Result<(), ProviderError> {
    if !matches!(schema_version(conn)?, 8..=10) {
        return Err(ProviderError::Schema);
    }
    verify_session_probe_schema(conn)
}
impl SqliteProfiles {
    pub fn initialize_session_probe_history(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        super::probe_history::verify_probe_schema(&tx)?;
        match schema_version(&tx)? {
            7 => tx.execute_batch(SCHEMA).map_err(storage)?,
            8..=10 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify_session_probe_schema(&tx)?;
        let version = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(version)
    }
    pub fn session_probe_history_enabled(&self) -> Result<bool, ProviderError> {
        if matches!(schema_version(&self.conn)?, 8..=10) {
            require(&self.conn)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub(crate) fn record_session_probe(
        &mut self,
        profile: &Profile,
        scope: &SessionProbeScope,
        generation: &ProfileId,
        elapsed: Duration,
        completed: i64,
        result: &Result<NativeProbeReport, ProviderError>,
    ) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let current = get(&tx, &scope.profile_id)?;
        if current != *profile
            || scope.profile_id != profile.id
            || scope.revision != profile.revision
        {
            return Err(ProviderError::Conflict);
        }
        if profile.spec.engine != EngineId::Native {
            return Err(ProviderError::UnsupportedProvider);
        }
        let protocol = match profile.spec.protocol {
            Protocol::Socks5 => "socks5",
            Protocol::Http => "http",
            Protocol::Https => "https",
            _ => return Err(ProviderError::UnsupportedProvider),
        };
        let target = scope.destination.authority();
        let duration = i64::try_from(elapsed.as_millis()).map_err(|_| ProviderError::Storage)?;
        let (status, latency, error) = match result {
            Ok(r) => {
                // Listener-facing transport is SOCKS5 even for an HTTP upstream.
                if r.profile_id != profile.id.as_str()
                    || r.revision != profile.revision
                    || r.protocol != Protocol::Socks5
                    || r.destination != target
                    || !r.route_verified
                    || r.response_success != (200..300).contains(&r.status)
                    || !(100..=599).contains(&r.status)
                {
                    return Err(ProviderError::InvalidField("session_probe_observation"));
                }
                (
                    Some(r.status),
                    Some(i64::try_from(r.latency_ms).map_err(|_| ProviderError::Storage)?),
                    if r.response_success {
                        None
                    } else {
                        Some("PROBE_HTTP_STATUS_FAILED")
                    },
                )
            }
            Err(e) => (None, None, Some(e.code())),
        };
        tx.execute("INSERT INTO native_session_probe_history(profile_id,revision,instance_id,incarnation,listener_generation,destination,protocol,completed_at_ms,duration_ms,status,latency_ms,error_code) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",params![profile.id.as_str(),profile.revision as i64,scope.instance_id.as_str(),scope.incarnation.as_str(),generation.as_str(),target,protocol,completed,duration,status,latency,error]).map_err(storage)?;
        tx.execute("DELETE FROM native_session_probe_history WHERE profile_id=?1 AND sequence NOT IN (SELECT sequence FROM native_session_probe_history WHERE profile_id=?1 ORDER BY sequence DESC LIMIT 64)",[profile.id.as_str()]).map_err(storage)?;
        tx.commit().map_err(storage)
    }
    pub fn session_probe_history(
        &self,
        scope: &SessionProbeScope,
        limit: u16,
        before: Option<i64>,
    ) -> Result<SessionProbeHistory, ProviderError> {
        if scope.revision == 0
            || scope.revision > i64::MAX as u64
            || !(1..=50).contains(&limit)
            || before.is_some_and(|x| x <= 0)
        {
            return Err(ProviderError::InvalidField("probe_history_page"));
        }
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require(&tx)?;
        let current = get(&tx, &scope.profile_id)?;
        let target = scope.destination.authority();
        let all = {
            let mut stmt=tx.prepare("SELECT sequence,protocol,completed_at_ms,duration_ms,status,latency_ms,error_code,listener_generation FROM native_session_probe_history WHERE profile_id=?1 AND revision=?2 AND instance_id=?3 AND incarnation=?4 AND destination=?5 ORDER BY sequence DESC LIMIT 65").map_err(storage)?;
            stmt.query_map(
                params![
                    scope.profile_id.as_str(),
                    scope.revision as i64,
                    scope.instance_id.as_str(),
                    scope.incarnation.as_str(),
                    target
                ],
                |r| {
                    Ok(SessionProbeAttempt {
                        listener_generation: r.get(7)?,
                        observation: ProbeAttempt {
                            sequence: r.get(0)?,
                            protocol: r.get(1)?,
                            completed_at_ms: r.get(2)?,
                            duration_ms: r.get(3)?,
                            status: r.get(4)?,
                            latency_ms: r.get(5)?,
                            error_code: r.get(6)?,
                        },
                    })
                },
            )
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?
        };
        let metrics = summarize_probe_history(
            &all.iter()
                .map(|r| r.observation.clone())
                .collect::<Vec<_>>(),
        )?;
        let mut attempts: Vec<_> = all
            .into_iter()
            .filter(|r| before.is_none_or(|x| r.observation.sequence < x))
            .take(usize::from(limit) + 1)
            .collect();
        let more = attempts.len() > usize::from(limit);
        attempts.truncate(usize::from(limit));
        let next_before = if more {
            attempts.last().map(|r| r.observation.sequence)
        } else {
            None
        };
        tx.commit().map_err(storage)?;
        Ok(SessionProbeHistory {
            profile_id: scope.profile_id.as_str().into(),
            revision: scope.revision,
            current_revision: current.revision,
            instance_id: scope.instance_id.as_str().into(),
            incarnation: scope.incarnation.as_str().into(),
            destination: target,
            attempts,
            next_before,
            metrics,
            route_authorized: false,
        })
    }
}
