use super::{
    MAX_PROFILES, SqliteProfiles, encode, encrypt, groups::schema_version, key_for_write,
    metadata_snapshot::snapshot as profile_snapshot, storage,
};
use crate::providers::{
    errors::ProviderError,
    models::{
        ApplicationCompatibility, ApplicationGroup, ApplicationGroupId, ApplicationId,
        ApplicationMode, ApplicationPolicy, CoreMigrationSnapshot, DnsPolicyMode, DnsRuleStrategy,
        GroupId, LegacyMigrationPlan, MAX_APPLICATION_GROUPS, MAX_APPLICATIONS, MAX_GROUP_MEMBERS,
        MAX_GROUPS, MAX_ROUTE_RULES, ProfileGroup, ProfileId, RouteMatcher, RouteRule,
        RouteRuleAction, RouteRuleMode, RouteRuleScope, RouteRuleSettings, SavedApplication,
        SavedApplicationGroupPolicy, WholeDevicePolicy,
    },
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{collections::BTreeMap, io::ErrorKind, path::Path};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MigrationWriteCounts {
    pub created_profiles: usize,
    pub created_profile_groups: usize,
    pub created_app_groups: usize,
    pub created_apps: usize,
    pub updated_whole_device_policy: bool,
    pub updated_route_rule_settings: bool,
    pub created_route_rules: usize,
}

fn snapshot_from_conn(conn: &Connection) -> Result<CoreMigrationSnapshot, ProviderError> {
    let ver = u32::try_from(schema_version(conn)?).map_err(|_| ProviderError::Schema)?;
    let mut snap = CoreMigrationSnapshot::empty();
    snap.schema_version = ver;

    for profile in profile_snapshot(conn)? {
        snap.profiles
            .insert(profile.id.as_str().to_owned(), profile);
    }

    if ver >= 2 {
        let mut stmt = conn
            .prepare("SELECT id,revision,label FROM profile_groups ORDER BY id")
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        for (id_s, rev, label) in rows {
            if rev <= 0 {
                return Err(ProviderError::Storage);
            }
            let id = GroupId::parse(&id_s).map_err(|_| ProviderError::Storage)?;
            let mut mstmt = conn
                .prepare(
                    "SELECT profile_id FROM profile_group_members WHERE group_id=?1 ORDER BY profile_id",
                )
                .map_err(storage)?;
            let members = mstmt
                .query_map([id.as_str()], |r| r.get::<_, String>(0))
                .map_err(storage)?
                .map(|r| ProfileId::parse(&r.map_err(storage)?).map_err(|_| ProviderError::Storage))
                .collect::<Result<Vec<_>, _>>()?;
            if members.len() > MAX_GROUP_MEMBERS {
                return Err(ProviderError::Storage);
            }
            snap.profile_groups.insert(
                id_s,
                ProfileGroup {
                    id,
                    revision: rev as u64,
                    label,
                    members,
                },
            );
        }
    }

    if ver >= 9 {
        let mut stmt = conn
            .prepare("SELECT id,revision,label FROM application_groups ORDER BY id")
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        for (id_s, rev, label) in rows {
            if rev <= 0 {
                return Err(ProviderError::Storage);
            }
            let id = ApplicationGroupId::parse(&id_s).map_err(|_| ProviderError::Storage)?;
            snap.app_groups.insert(
                id_s,
                ApplicationGroup {
                    id,
                    revision: rev as u64,
                    label,
                },
            );
        }

        let mut pstmt = conn
            .prepare(
                "SELECT group_id,profile_id,profile_revision,mode,compatibility \
                 FROM application_group_policies ORDER BY group_id",
            )
            .map_err(storage)?;
        let prows = pstmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        for (gid_s, pid_s, prev, mode_s, compat_s) in prows {
            let group_id = ApplicationGroupId::parse(&gid_s).map_err(|_| ProviderError::Storage)?;
            let policy = decode_app_policy(pid_s, prev, mode_s, compat_s)?;
            snap.app_group_policies.insert(
                gid_s,
                SavedApplicationGroupPolicy {
                    group_id,
                    revision: 1,
                    policy,
                },
            );
        }

        let mut astmt = conn
            .prepare(
                "SELECT id,revision,label_override,group_id,profile_id,profile_revision,mode,compatibility \
                 FROM applications ORDER BY id",
            )
            .map_err(storage)?;
        let arows = astmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            })
            .map_err(storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        for (id_s, rev, label_override, gid_s, pid_s, prev, mode_s, compat_s) in arows {
            if rev <= 0 {
                return Err(ProviderError::Storage);
            }
            let id = ApplicationId::parse(&id_s).map_err(|_| ProviderError::Storage)?;
            let group_id = gid_s
                .map(|g| ApplicationGroupId::parse(&g).map_err(|_| ProviderError::Storage))
                .transpose()?;
            let policy = match (mode_s, compat_s) {
                (Some(m), Some(c)) => Some(decode_app_policy(pid_s, prev, m, c)?),
                (None, None) if pid_s.is_none() && prev.is_none() => None,
                _ => return Err(ProviderError::Storage),
            };
            snap.applications.insert(
                id_s,
                SavedApplication {
                    id,
                    revision: rev as u64,
                    label_override,
                    group_id,
                    policy,
                },
            );
        }
    }

    if ver >= 11 {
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
        let policy = WholeDevicePolicy {
            revision: row.0 as u64,
            enabled: row.1,
            profile_id: row
                .2
                .map(|s| ProfileId::parse(&s).map_err(|_| ProviderError::Storage))
                .transpose()?,
            profile_revision: row
                .3
                .map(|r| {
                    if r > 0 {
                        Ok(r as u64)
                    } else {
                        Err(ProviderError::Storage)
                    }
                })
                .transpose()?,
            lan_bypass: row.4,
            allow_ipv6: row.5,
            allow_udp: row.6,
            allow_quic: row.7,
            dns_mode: DnsPolicyMode::parse(&row.8).map_err(|_| ProviderError::Storage)?,
        };
        policy.validate().map_err(|_| ProviderError::Storage)?;
        snap.whole_device_policy = policy;
    }

    if ver >= 12 {
        let srow: (i64, bool, bool, String, String, Option<String>) = conn
            .query_row(
                "SELECT revision,local_bypass,iran_bypass,mode,dns_strategy,iran_bundle_sha256 \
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
        if srow.0 <= 0 {
            return Err(ProviderError::Storage);
        }
        let settings = RouteRuleSettings {
            revision: srow.0 as u64,
            mode: RouteRuleMode::parse(&srow.3).map_err(|_| ProviderError::Storage)?,
            local_bypass: srow.1,
            iran_bypass: srow.2,
            dns_strategy: DnsRuleStrategy::parse(&srow.4).map_err(|_| ProviderError::Storage)?,
            iran_bundle_sha256: srow.5,
        };
        settings.validate().map_err(|_| ProviderError::Storage)?;
        snap.route_rules_enabled = true;
        snap.route_rule_settings = settings;

        let mut rstmt = conn
            .prepare(
                "SELECT id,priority,enabled,scope_kind,scope_id,matcher_kind,matcher_value,action,note \
                 FROM route_rules ORDER BY priority ASC, id ASC",
            )
            .map_err(storage)?;
        let rrows = rstmt
            .query_map([], |r| {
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
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage)?;
        for (id, prio, enabled, sk, sid, mk, mv, act, note) in rrows {
            let rule = RouteRule {
                id: id.clone(),
                priority: u32::try_from(prio).map_err(|_| ProviderError::Storage)?,
                enabled,
                scope: RouteRuleScope::from_parts(&sk, sid.as_deref())
                    .map_err(|_| ProviderError::Storage)?,
                matcher: RouteMatcher::from_kind_value(&mk, &mv)
                    .map_err(|_| ProviderError::Storage)?,
                action: RouteRuleAction::parse(&act).map_err(|_| ProviderError::Storage)?,
                note,
            };
            rule.validate().map_err(|_| ProviderError::Storage)?;
            snap.route_rules.insert(id, rule);
        }
    }

    Ok(snap)
}

fn decode_app_policy(
    profile: Option<String>,
    revision: Option<i64>,
    mode: String,
    compatibility: String,
) -> Result<ApplicationPolicy, ProviderError> {
    let mode = ApplicationMode::parse(&mode).map_err(|_| ProviderError::Storage)?;
    let compatibility =
        ApplicationCompatibility::parse(&compatibility).map_err(|_| ProviderError::Storage)?;
    let profile_id = profile
        .map(|s| ProfileId::parse(&s).map_err(|_| ProviderError::Storage))
        .transpose()?;
    let profile_revision = revision
        .map(|r| {
            if r > 0 {
                Ok(r as u64)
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

fn conflict_if_constraint(error: rusqlite::Error) -> ProviderError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::ConstraintViolation) => ProviderError::Conflict,
        _ => storage(error),
    }
}

impl SqliteProfiles {
    /// Read a canonical migration snapshot without creating directories or writing to SQLite.
    pub fn read_migration_snapshot(
        data_dir: &Path,
    ) -> Result<CoreMigrationSnapshot, ProviderError> {
        let dir = data_dir.join("profiles");
        match std::fs::symlink_metadata(&dir) {
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(CoreMigrationSnapshot::empty());
            }
            Err(_) => return Err(ProviderError::Storage),
            Ok(_) => {}
        }
        let repo = Self::open_existing(data_dir)?;
        let tx = repo.conn.unchecked_transaction().map_err(storage)?;
        let snap = snapshot_from_conn(&tx)?;
        tx.commit().map_err(storage)?;
        Ok(snap)
    }

    /// Sequentially advance any existing schema v1..=12 database to v12 (idempotent).
    pub fn ensure_schema_v12(&mut self) -> Result<u32, ProviderError> {
        self.initialize_groups()?;
        self.initialize_subscriptions()?;
        self.initialize_subscription_history()?;
        self.initialize_refresh_policy()?;
        self.initialize_detached_references()?;
        self.initialize_probe_history()?;
        self.initialize_session_probe_history()?;
        self.initialize_applications()?;
        self.initialize_application_environment()?;
        self.initialize_routing_policy()?;
        self.initialize_route_rules()
    }

    /// Apply a reviewed legacy migration plan inside ONE IMMEDIATE transaction.
    pub fn apply_legacy_migration_atomic(
        &mut self,
        plan: &LegacyMigrationPlan,
        verify_snapshot: impl FnOnce(&CoreMigrationSnapshot) -> Result<(), ProviderError>,
    ) -> Result<MigrationWriteCounts, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        if schema_version(&tx)? != 12 {
            return Err(ProviderError::Schema);
        }
        let locked = snapshot_from_conn(&tx)?;
        verify_snapshot(&locked)?;

        if locked.profiles.len().saturating_add(plan.profiles.len()) > MAX_PROFILES as usize
            || locked
                .profile_groups
                .len()
                .saturating_add(plan.profile_groups.len())
                > MAX_GROUPS as usize
            || locked
                .app_groups
                .len()
                .saturating_add(plan.app_groups.len())
                > MAX_APPLICATION_GROUPS as usize
            || locked.applications.len().saturating_add(plan.apps.len()) > MAX_APPLICATIONS
            || locked
                .route_rules
                .len()
                .saturating_add(plan.route_rules.len())
                > MAX_ROUTE_RULES
        {
            return Err(ProviderError::Capacity);
        }

        let needs_key = plan
            .profiles
            .iter()
            .any(|item| item.connection.credential.is_some());
        let vault_key = if needs_key {
            Some(key_for_write(&tx, &self.dir)?)
        } else {
            None
        };

        let mut profile_revisions: BTreeMap<String, u64> = locked
            .profiles
            .iter()
            .map(|(id, p)| (id.clone(), p.revision))
            .collect();

        let mut counts = MigrationWriteCounts::default();

        for item in &plan.profiles {
            let encoded = encode(&item.connection.spec)?;
            let cipher = match (&item.connection.credential, &vault_key) {
                (Some(secret), Some(key)) => {
                    Some(encrypt(key, &item.id, &item.connection.spec, secret)?)
                }
                (None, _) => None,
                (Some(_), None) => return Err(ProviderError::Credential),
            };
            tx.execute(
                "INSERT INTO profiles(id,revision,spec,credential) VALUES(?1,1,?2,?3)",
                params![item.id.as_str(), encoded, cipher],
            )
            .map_err(conflict_if_constraint)?;
            profile_revisions.insert(item.id.as_str().to_owned(), 1);
            counts.created_profiles += 1;
        }

        for group in &plan.profile_groups {
            if group.members.len() > MAX_GROUP_MEMBERS {
                return Err(ProviderError::Capacity);
            }
            tx.execute(
                "INSERT INTO profile_groups(id,revision,label) VALUES(?1,1,?2)",
                params![group.id.as_str(), group.label],
            )
            .map_err(conflict_if_constraint)?;
            for member in &group.members {
                tx.execute(
                    "INSERT INTO profile_group_members(group_id,profile_id) VALUES(?1,?2)",
                    params![group.id.as_str(), member.as_str()],
                )
                .map_err(conflict_if_constraint)?;
            }
            counts.created_profile_groups += 1;
        }

        for group in &plan.app_groups {
            tx.execute(
                "INSERT INTO application_groups(id,revision,label) VALUES(?1,1,?2)",
                params![group.id.as_str(), group.label],
            )
            .map_err(conflict_if_constraint)?;
            if let Some(ref policy) = group.policy {
                let (pid, prev) = resolve_policy_profile_ref(policy, &profile_revisions)?;
                tx.execute(
                    "INSERT INTO application_group_policies(group_id,profile_id,profile_revision,mode,compatibility) \
                     VALUES(?1,?2,?3,?4,?5)",
                    params![
                        group.id.as_str(),
                        pid,
                        prev,
                        policy.mode.as_str(),
                        policy.compatibility.as_str(),
                    ],
                )
                .map_err(conflict_if_constraint)?;
            }
            counts.created_app_groups += 1;
        }

        for app in &plan.apps {
            let (pid, prev, mode, compat) = match &app.policy {
                Some(policy) => {
                    let (pid, prev) = resolve_policy_profile_ref(policy, &profile_revisions)?;
                    (
                        pid,
                        prev,
                        Some(policy.mode.as_str()),
                        Some(policy.compatibility.as_str()),
                    )
                }
                None => (None, None, None, None),
            };
            tx.execute(
                "INSERT INTO applications(id,revision,label_override,group_id,profile_id,profile_revision,mode,compatibility,source,desktop_file,executable) \
                 VALUES(?1,1,?2,?3,?4,?5,?6,?7,'legacy_migration',NULL,NULL)",
                params![
                    app.id.as_str(),
                    app.label_override,
                    app.group_id.as_ref().map(ApplicationGroupId::as_str),
                    pid,
                    prev,
                    mode,
                    compat,
                ],
            )
            .map_err(conflict_if_constraint)?;
            counts.created_apps += 1;
        }

        if let Some(ref wd) = plan.whole_device_policy {
            let rev = *profile_revisions
                .get(wd.profile_id.as_str())
                .ok_or(ProviderError::NotFound)?;
            let rev_i64 = i64::try_from(rev).map_err(|_| ProviderError::Storage)?;
            tx.execute(
                "UPDATE whole_device_policy \
                 SET revision=revision+1, enabled=1, profile_id=?1, profile_revision=?2, \
                     lan_bypass=1, allow_ipv6=1, allow_udp=1, allow_quic=0, dns_mode='provider_only' \
                 WHERE id=1",
                params![wd.profile_id.as_str(), rev_i64],
            )
            .map_err(conflict_if_constraint)?;
            counts.updated_whole_device_policy = true;
        }

        if let Some(ref rs) = plan.route_rule_settings {
            tx.execute(
                "UPDATE route_rule_settings \
                 SET revision=revision+1, mode=?1, iran_bypass=?2 WHERE id=1",
                params![rs.mode.as_str(), rs.iran_bypass],
            )
            .map_err(conflict_if_constraint)?;
            counts.updated_route_rule_settings = true;
        } else if !plan.route_rules.is_empty() {
            tx.execute(
                "UPDATE route_rule_settings SET revision=revision+1 WHERE id=1",
                [],
            )
            .map_err(storage)?;
        }

        for item in &plan.route_rules {
            let r = &item.rule;
            r.validate()?;
            let matcher_val = r.matcher.matcher_value();
            tx.execute(
                "INSERT INTO route_rules(id,priority,enabled,scope_kind,scope_id,matcher_kind,matcher_value,action,note) \
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    r.id,
                    i64::from(r.priority),
                    r.enabled,
                    r.scope.scope_kind(),
                    r.scope.scope_id(),
                    r.matcher.matcher_kind(),
                    matcher_val,
                    r.action.as_str(),
                    r.note,
                ],
            )
            .map_err(conflict_if_constraint)?;
            counts.created_route_rules += 1;
        }

        tx.commit().map_err(storage)?;
        Ok(counts)
    }
}

fn resolve_policy_profile_ref<'a>(
    policy: &'a ApplicationPolicy,
    revisions: &BTreeMap<String, u64>,
) -> Result<(Option<&'a str>, Option<i64>), ProviderError> {
    if policy.mode == ApplicationMode::Direct {
        return Ok((None, None));
    }
    let pid = policy
        .profile_id
        .as_ref()
        .ok_or(ProviderError::InvalidField("profile_id"))?;
    let rev = *revisions.get(pid.as_str()).ok_or(ProviderError::NotFound)?;
    let rev_i64 = i64::try_from(rev).map_err(|_| ProviderError::Storage)?;
    Ok((Some(pid.as_str()), Some(rev_i64)))
}
