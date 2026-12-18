use super::{SqliteProfiles, get, groups::schema_version, storage};
use crate::providers::{
    dto::{NativeProbeReport, ProbeAttempt, ProbeFreshness, ProbeHistory},
    errors::ProviderError,
    models::{Destination, EngineId, Profile, ProfileId, Protocol},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "
CREATE TABLE native_probe_history(
 sequence INTEGER PRIMARY KEY AUTOINCREMENT,
 profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL CHECK(revision>0),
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
CREATE INDEX native_probe_history_by_profile ON native_probe_history(profile_id,sequence DESC);
PRAGMA user_version=7;
";
const TTL_MS: i64 = 60000;
pub(super) fn verify_probe_schema(conn: &Connection) -> Result<(), ProviderError> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name='native_probe_history'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if kind.as_deref() != Some("table") {
        return Err(ProviderError::Schema);
    }
    conn.prepare("SELECT sequence,profile_id,revision,destination,protocol,completed_at_ms,duration_ms,status,latency_ms,error_code FROM native_probe_history LIMIT 0").map_err(storage)?;
    let mut stmt = conn
        .prepare("PRAGMA foreign_key_list(native_probe_history)")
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
    if !matches!(schema_version(conn)?, 7..=10) {
        return Err(ProviderError::Schema);
    }
    verify_probe_schema(conn)
}
fn now_ms() -> Result<i64, ProviderError> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ProviderError::Storage)?
            .as_millis(),
    )
    .map_err(|_| ProviderError::Storage)
}
fn protocol(p: &Profile) -> Result<&'static str, ProviderError> {
    if p.spec.engine != EngineId::Native {
        return Err(ProviderError::UnsupportedProvider);
    }
    match p.spec.protocol {
        Protocol::Socks5 => Ok("socks5"),
        Protocol::Http => Ok("http"),
        Protocol::Https => Ok("https"),
        _ => Err(ProviderError::UnsupportedProvider),
    }
}
fn decode(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProbeAttempt> {
    Ok(ProbeAttempt {
        sequence: r.get(0)?,
        protocol: r.get(1)?,
        completed_at_ms: r.get(2)?,
        duration_ms: r.get(3)?,
        status: r.get(4)?,
        latency_ms: r.get(5)?,
        error_code: r.get(6)?,
    })
}
fn freshness(
    latest: Option<&ProbeAttempt>,
    current: bool,
    now: i64,
) -> (ProbeFreshness, Option<i64>) {
    let Some(last) = latest else {
        return (ProbeFreshness::Unchecked, None);
    };
    if !current {
        return (ProbeFreshness::StaleRevision, None);
    }
    if last.completed_at_ms > now {
        return (ProbeFreshness::ClockUncertain, None);
    }
    let age = now - last.completed_at_ms;
    (
        if age >= TTL_MS {
            ProbeFreshness::Expired
        } else if last.error_code.is_some() {
            ProbeFreshness::RecentFailure
        } else {
            ProbeFreshness::RecentSuccess
        },
        Some(age),
    )
}
impl SqliteProfiles {
    pub fn initialize_probe_history(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        super::detached_references::verify_detached_schema(&tx)?;
        match schema_version(&tx)? {
            6 => tx.execute_batch(SCHEMA).map_err(storage)?,
            7..=10 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify_probe_schema(&tx)?;
        let version = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(version)
    }
    pub fn probe_history_enabled(&self) -> Result<bool, ProviderError> {
        if matches!(schema_version(&self.conn)?, 7..=10) {
            verify_probe_schema(&self.conn)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    /// Store only the result of the trusted, existing probe action. Never
    /// admit a record for a changed/deleted profile or a different target.
    pub(crate) fn record_probe(
        &mut self,
        profile: &Profile,
        destination: &Destination,
        elapsed: Duration,
        completed: i64,
        result: &Result<NativeProbeReport, ProviderError>,
    ) -> Result<(), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let current = get(&tx, &profile.id)?;
        if current != *profile {
            return Err(ProviderError::Conflict);
        }
        let protocol = protocol(profile)?;
        let target = destination.authority();
        let duration = i64::try_from(elapsed.as_millis()).map_err(|_| ProviderError::Storage)?;
        let (status, latency, error) = match result {
            Ok(report) => {
                if report.profile_id != profile.id.as_str()
                    || report.revision != profile.revision
                    || report.protocol != profile.spec.protocol
                    || report.destination != target
                    || !report.route_verified
                    || report.response_success != (200..300).contains(&report.status)
                    || !(100..=599).contains(&report.status)
                {
                    return Err(ProviderError::InvalidField("probe_observation"));
                }
                (
                    Some(report.status),
                    Some(i64::try_from(report.latency_ms).map_err(|_| ProviderError::Storage)?),
                    if report.response_success {
                        None
                    } else {
                        Some("PROBE_HTTP_STATUS_FAILED")
                    },
                )
            }
            Err(error) => (None, None, Some(error.code())),
        };
        tx.execute("INSERT INTO native_probe_history(profile_id,revision,destination,protocol,completed_at_ms,duration_ms,status,latency_ms,error_code) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",params![profile.id.as_str(),profile.revision as i64,target,protocol,completed,duration,status,latency,error]).map_err(storage)?;
        tx.execute("DELETE FROM native_probe_history WHERE profile_id=?1 AND sequence NOT IN (SELECT sequence FROM native_probe_history WHERE profile_id=?1 ORDER BY sequence DESC LIMIT 64)",[profile.id.as_str()]).map_err(storage)?;
        tx.commit().map_err(storage)
    }
    pub fn probe_history(
        &self,
        id: &ProfileId,
        revision: u64,
        destination: &Destination,
        limit: u16,
        before: Option<i64>,
    ) -> Result<ProbeHistory, ProviderError> {
        if revision == 0
            || revision > i64::MAX as u64
            || !(1..=50).contains(&limit)
            || before.is_some_and(|n| n <= 0)
        {
            return Err(ProviderError::InvalidField("probe_history_page"));
        }
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        require(&tx)?;
        let current = get(&tx, id)?;
        let target = destination.authority();
        let all = {
            let mut stmt=tx.prepare("SELECT sequence,protocol,completed_at_ms,duration_ms,status,latency_ms,error_code FROM native_probe_history WHERE profile_id=?1 AND revision=?2 AND destination=?3 ORDER BY sequence DESC LIMIT 65").map_err(storage)?;
            stmt.query_map(params![id.as_str(), revision as i64, target], decode)
                .map_err(storage)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(storage)?
        };
        let metrics = crate::providers::actions::summarize_probe_history(&all)?;
        let latest = all.first().cloned();
        let mut attempts: Vec<_> = all
            .into_iter()
            .filter(|r| before.is_none_or(|cursor| r.sequence < cursor))
            .take(usize::from(limit) + 1)
            .collect();
        let more = attempts.len() > usize::from(limit);
        attempts.truncate(usize::from(limit));
        let next_before = if more {
            attempts.last().map(|r| r.sequence)
        } else {
            None
        };
        let (freshness, age_ms) =
            freshness(latest.as_ref(), current.revision == revision, now_ms()?);
        tx.commit().map_err(storage)?;
        Ok(ProbeHistory {
            profile_id: id.as_str().into(),
            revision,
            current_revision: current.revision,
            destination: target,
            attempts,
            next_before,
            latest,
            freshness,
            age_ms,
            route_authorized: false,
            metrics,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_freshness_boundary_and_clock_guard() {
        let a = ProbeAttempt {
            sequence: 1,
            protocol: "socks5".into(),
            completed_at_ms: 1000,
            duration_ms: 2,
            status: Some(204),
            latency_ms: Some(2),
            error_code: None,
        };
        assert_eq!(
            freshness(Some(&a), true, 60999).0,
            ProbeFreshness::RecentSuccess
        );
        assert_eq!(freshness(Some(&a), true, 61000).0, ProbeFreshness::Expired);
        assert_eq!(
            freshness(Some(&a), false, 1000).0,
            ProbeFreshness::StaleRevision
        );
        assert_eq!(
            freshness(Some(&a), true, 999).0,
            ProbeFreshness::ClockUncertain
        );
    }
}
