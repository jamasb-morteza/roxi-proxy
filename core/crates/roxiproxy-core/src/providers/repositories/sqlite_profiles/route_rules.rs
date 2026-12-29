use super::{SqliteProfiles, groups::schema_version, storage};
use crate::providers::{
    errors::ProviderError,
    models::{
        DnsRuleStrategy, MAX_ROUTE_RULES, RouteMatcher, RouteRule, RouteRuleAction, RouteRuleMode,
        RouteRuleScope, RouteRuleSettings, is_valid_rule_id, is_valid_sha256_hex,
    },
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const SCHEMA: &str = "
CREATE TABLE route_rule_settings(
 id INTEGER PRIMARY KEY CHECK(id=1),
 revision INTEGER NOT NULL CHECK(revision>0),
 mode TEXT NOT NULL CHECK(mode IN ('global','include_only')),
 local_bypass INTEGER NOT NULL CHECK(local_bypass IN (0,1)),
 iran_bypass INTEGER NOT NULL CHECK(iran_bypass IN (0,1)),
 dns_strategy TEXT NOT NULL CHECK(dns_strategy IN ('provider_only','split_by_rule','block_all')),
 iran_bundle_sha256 TEXT CHECK(iran_bundle_sha256 IS NULL OR length(iran_bundle_sha256)=64)
) STRICT;
INSERT INTO route_rule_settings(id,revision,mode,local_bypass,iran_bypass,dns_strategy,iran_bundle_sha256)
 VALUES(1,1,'global',1,0,'provider_only',NULL);
CREATE TABLE route_rules(
 id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),
 priority INTEGER NOT NULL CHECK(priority BETWEEN 1 AND 100000),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 scope_kind TEXT NOT NULL CHECK(scope_kind IN ('whole_device','application_group','application')),
 scope_id TEXT,
 matcher_kind TEXT NOT NULL CHECK(matcher_kind IN ('any','domain_exact','domain_suffix','domain_keyword','ip_cidr_v4','ip_cidr_v6','country_rule_set')),
 matcher_value TEXT NOT NULL CHECK(length(matcher_value) BETWEEN 1 AND 253),
 action TEXT NOT NULL CHECK(action IN ('include','exclude','block')),
 note TEXT CHECK(note IS NULL OR length(note)<=128),
 CHECK((scope_kind='whole_device' AND scope_id IS NULL) OR (scope_kind<>'whole_device' AND scope_id IS NOT NULL AND length(scope_id) BETWEEN 1 AND 512)),
 CHECK(NOT (scope_kind='whole_device' AND matcher_kind='any'))
) STRICT;
CREATE INDEX idx_route_rules_order ON route_rules(priority,id);
PRAGMA user_version=12;
";

pub(super) fn verify(conn: &Connection) -> Result<(), ProviderError> {
    for (table, sql) in [
        (
            "route_rule_settings",
            "SELECT id,revision,mode,local_bypass,iran_bypass,dns_strategy,iran_bundle_sha256 FROM route_rule_settings LIMIT 0",
        ),
        (
            "route_rules",
            "SELECT id,priority,enabled,scope_kind,scope_id,matcher_kind,matcher_value,action,note FROM route_rules LIMIT 0",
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
    let idx_kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_schema WHERE name='idx_route_rules_order'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(storage)?;
    if idx_kind.as_deref() != Some("index") {
        return Err(ProviderError::Schema);
    }
    Ok(())
}

fn require(conn: &Connection) -> Result<(), ProviderError> {
    if schema_version(conn)? != 12 {
        return Err(ProviderError::Schema);
    }
    verify(conn)
}

fn random_rule_id() -> Result<String, ProviderError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ProviderError::Storage)?;
    Ok(hex::encode(bytes))
}

fn decode_settings(conn: &Connection) -> Result<RouteRuleSettings, ProviderError> {
    let row: (i64, String, bool, bool, String, Option<String>) = conn
        .query_row(
            "SELECT revision,mode,local_bypass,iran_bypass,dns_strategy,iran_bundle_sha256 \
             FROM route_rule_settings WHERE id=1",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(storage)?
        .ok_or(ProviderError::Schema)?;
    if row.0 <= 0 {
        return Err(ProviderError::Storage);
    }
    let mode = RouteRuleMode::parse(&row.1).map_err(|_| ProviderError::Storage)?;
    let dns_strategy = DnsRuleStrategy::parse(&row.4).map_err(|_| ProviderError::Storage)?;
    let settings = RouteRuleSettings {
        revision: row.0 as u64,
        mode,
        local_bypass: row.2,
        iran_bypass: row.3,
        dns_strategy,
        iran_bundle_sha256: row.5,
    };
    settings.validate().map_err(|_| ProviderError::Storage)?;
    Ok(settings)
}

type RawRuleRow = (
    String,
    i64,
    bool,
    String,
    Option<String>,
    String,
    String,
    String,
    Option<String>,
);

fn decode_rules(conn: &Connection) -> Result<Vec<RouteRule>, ProviderError> {
    let rows = {
        let mut stmt = conn
            .prepare(
                "SELECT id,priority,enabled,scope_kind,scope_id,matcher_kind,matcher_value,action,note \
                 FROM route_rules ORDER BY priority ASC, id ASC LIMIT ?1",
            )
            .map_err(storage)?;
        stmt.query_map([MAX_ROUTE_RULES as i64 + 1], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, Option<String>>(8)?,
            ))
        })
        .map_err(storage)?
        .collect::<Result<Vec<RawRuleRow>, _>>()
        .map_err(storage)?
    };
    if rows.len() > MAX_ROUTE_RULES {
        return Err(ProviderError::Storage);
    }
    let mut rules = Vec::with_capacity(rows.len());
    for (
        id,
        prio_i64,
        enabled,
        scope_kind,
        scope_id,
        matcher_kind,
        matcher_value,
        action_s,
        note,
    ) in rows
    {
        let priority = u32::try_from(prio_i64).map_err(|_| ProviderError::Storage)?;
        let scope = RouteRuleScope::from_parts(&scope_kind, scope_id.as_deref())
            .map_err(|_| ProviderError::Storage)?;
        let matcher = RouteMatcher::from_kind_value(&matcher_kind, &matcher_value)
            .map_err(|_| ProviderError::Storage)?;
        let action = RouteRuleAction::parse(&action_s).map_err(|_| ProviderError::Storage)?;
        let rule = RouteRule {
            id,
            priority,
            enabled,
            scope,
            matcher,
            action,
            note,
        };
        rule.validate().map_err(|_| ProviderError::Storage)?;
        rules.push(rule);
    }
    Ok(rules)
}

fn insert_rule_in_tx(conn: &Connection, rule: &RouteRule) -> Result<(), ProviderError> {
    let assigned_id = if rule.id.is_empty() {
        random_rule_id()?
    } else {
        if !is_valid_rule_id(&rule.id) {
            return Err(ProviderError::InvalidField("rule_id"));
        }
        rule.id.clone()
    };
    let candidate = RouteRule {
        id: assigned_id,
        ..rule.clone()
    };
    candidate.validate()?;
    let matcher_val = candidate.matcher.matcher_value();
    conn.execute(
        "INSERT INTO route_rules(id,priority,enabled,scope_kind,scope_id,matcher_kind,matcher_value,action,note) \
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            candidate.id,
            i64::from(candidate.priority),
            candidate.enabled,
            candidate.scope.scope_kind(),
            candidate.scope.scope_id(),
            candidate.matcher.matcher_kind(),
            matcher_val,
            candidate.action.as_str(),
            candidate.note,
        ],
    )
    .map_err(|e| match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::ConstraintViolation) => ProviderError::Conflict,
        _ => storage(e),
    })?;
    Ok(())
}

impl SqliteProfiles {
    /// Explicit opt-in upgrade from schema v11 to v12 (idempotent if already v12).
    pub fn initialize_route_rules(&mut self) -> Result<u32, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        match schema_version(&tx)? {
            11 => {
                super::routing_policy::verify(&tx)?;
                tx.execute_batch(SCHEMA).map_err(storage)?;
            }
            12 => {}
            _ => return Err(ProviderError::Schema),
        }
        verify(&tx)?;
        let current = schema_version(&tx)? as u32;
        tx.commit().map_err(storage)?;
        Ok(current)
    }

    pub fn route_rules_enabled(&self) -> Result<bool, ProviderError> {
        if schema_version(&self.conn)? == 12 {
            verify(&self.conn)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Read route rule settings and saved rules without mutating older stores.
    pub fn get_route_rules(
        &self,
    ) -> Result<(bool, RouteRuleSettings, Vec<RouteRule>), ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        let ver = schema_version(&tx)?;
        if ver < 12 {
            tx.commit().map_err(storage)?;
            return Ok((false, RouteRuleSettings::default_settings(), Vec::new()));
        }
        require(&tx)?;
        let settings = decode_settings(&tx)?;
        let rules = decode_rules(&tx)?;
        tx.commit().map_err(storage)?;
        Ok((true, settings, rules))
    }

    pub fn update_route_rule_settings(
        &mut self,
        expected_revision: u64,
        next: &RouteRuleSettings,
    ) -> Result<RouteRuleSettings, ProviderError> {
        if expected_revision == 0 || expected_revision >= i64::MAX as u64 {
            return Err(ProviderError::InvalidField("revision"));
        }
        if let Some(ref sha) = next.iran_bundle_sha256
            && !is_valid_sha256_hex(sha)
        {
            return Err(ProviderError::InvalidField("iran_bundle_sha256"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let existing = decode_settings(&tx)?;
        if existing.revision != expected_revision {
            return Err(ProviderError::Conflict);
        }
        tx.execute(
            "UPDATE route_rule_settings \
             SET revision=revision+1, mode=?1, local_bypass=?2, iran_bypass=?3, \
                 dns_strategy=?4, iran_bundle_sha256=?5 WHERE id=1",
            params![
                next.mode.as_str(),
                next.local_bypass,
                next.iran_bypass,
                next.dns_strategy.as_str(),
                next.iran_bundle_sha256,
            ],
        )
        .map_err(storage)?;
        let updated = decode_settings(&tx)?;
        tx.commit().map_err(storage)?;
        Ok(updated)
    }

    pub fn add_route_rule(
        &mut self,
        expected_revision: u64,
        rule: &RouteRule,
    ) -> Result<(RouteRuleSettings, Vec<RouteRule>), ProviderError> {
        self.add_route_rules_batch(expected_revision, std::slice::from_ref(rule))
    }

    pub fn add_route_rules_batch(
        &mut self,
        expected_revision: u64,
        rules: &[RouteRule],
    ) -> Result<(RouteRuleSettings, Vec<RouteRule>), ProviderError> {
        if expected_revision == 0 || expected_revision >= i64::MAX as u64 {
            return Err(ProviderError::InvalidField("revision"));
        }
        if rules.is_empty() {
            return Err(ProviderError::InvalidField("route_rules"));
        }
        for r in rules {
            r.validate_without_id()?;
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let existing = decode_settings(&tx)?;
        if existing.revision != expected_revision {
            return Err(ProviderError::Conflict);
        }
        let current_count: i64 = tx
            .query_row("SELECT count(*) FROM route_rules", [], |r| r.get(0))
            .map_err(storage)?;
        let next_count = usize::try_from(current_count)
            .map_err(|_| ProviderError::Storage)?
            .saturating_add(rules.len());
        if next_count > MAX_ROUTE_RULES {
            return Err(ProviderError::Capacity);
        }
        for r in rules {
            insert_rule_in_tx(&tx, r)?;
        }
        tx.execute(
            "UPDATE route_rule_settings SET revision=revision+1 WHERE id=1",
            [],
        )
        .map_err(storage)?;
        let updated = decode_settings(&tx)?;
        let all_rules = decode_rules(&tx)?;
        tx.commit().map_err(storage)?;
        Ok((updated, all_rules))
    }

    pub fn remove_route_rule(
        &mut self,
        expected_revision: u64,
        rule_id: &str,
    ) -> Result<(RouteRuleSettings, Vec<RouteRule>), ProviderError> {
        if expected_revision == 0 || expected_revision >= i64::MAX as u64 {
            return Err(ProviderError::InvalidField("revision"));
        }
        if !is_valid_rule_id(rule_id) {
            return Err(ProviderError::InvalidField("rule_id"));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        require(&tx)?;
        let existing = decode_settings(&tx)?;
        if existing.revision != expected_revision {
            return Err(ProviderError::Conflict);
        }
        let deleted = tx
            .execute("DELETE FROM route_rules WHERE id=?1", [rule_id])
            .map_err(storage)?;
        if deleted == 0 {
            return Err(ProviderError::NotFound);
        }
        tx.execute(
            "UPDATE route_rule_settings SET revision=revision+1 WHERE id=1",
            [],
        )
        .map_err(storage)?;
        let updated = decode_settings(&tx)?;
        let all_rules = decode_rules(&tx)?;
        tx.commit().map_err(storage)?;
        Ok((updated, all_rules))
    }
}
