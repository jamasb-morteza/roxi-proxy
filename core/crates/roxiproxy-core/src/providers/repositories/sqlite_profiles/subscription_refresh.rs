use super::{
    MAX_PROFILES, SqliteProfiles, encode,
    metadata_snapshot::snapshot,
    storage,
    subscriptions::{load, require_subscriptions},
};
use crate::providers::{
    dto::{RefreshRow, RefreshState},
    errors::ProviderError,
    models::{ProfileId, RefreshItem, RefreshSnapshot, SubscriptionId, SubscriptionReference},
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, TransactionBehavior, params};
use std::collections::HashSet;

fn read_snapshot(conn: &Connection, id: &SubscriptionId) -> Result<RefreshSnapshot, ProviderError> {
    require_subscriptions(conn)?;
    let source = load(conn, id)?;
    let profiles = snapshot(conn)?;
    let detached = super::detached_references::read(conn, id)?;
    let mut shared = HashSet::new();
    for reference in &source.references {
        let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM subscription_references WHERE profile_id=?1 AND subscription_id<>?2)",params![reference.profile_id.as_str(),id.as_str()],|r|r.get(0)).map_err(storage)?;
        if exists {
            shared.insert(reference.profile_id.clone());
        }
    }
    Ok(RefreshSnapshot {
        source,
        profiles,
        detached,
        shared,
    })
}
impl SqliteProfiles {
    pub(crate) fn subscription_snapshot(
        &self,
        id: &SubscriptionId,
    ) -> Result<RefreshSnapshot, ProviderError> {
        let tx = self.conn.unchecked_transaction().map_err(storage)?;
        let result = read_snapshot(&tx, id)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub(crate) fn apply_subscription_snapshot(
        &mut self,
        id: &SubscriptionId,
        started: std::time::Instant,
        plan: impl FnOnce(&RefreshSnapshot) -> Result<Vec<RefreshItem>, ProviderError>,
    ) -> Result<(u64, Vec<RefreshRow>), ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let current = read_snapshot(&tx, id)?;
        let items = plan(&current)?;
        if current.profiles.len() + items.iter().filter(|x| x.existing.is_none()).count()
            > MAX_PROFILES as usize
        {
            return Err(ProviderError::Capacity);
        }
        let mut refs = Vec::new();
        let mut rows = Vec::new();
        let rng = SystemRandom::new();
        for item in items {
            let (pid, revision, state) = if let Some(old) = item.existing {
                if old.spec == item.spec {
                    (
                        old.id,
                        old.revision,
                        if item.reattached {
                            RefreshState::Reattached
                        } else {
                            RefreshState::Unchanged
                        },
                    )
                } else {
                    if current.shared.contains(&old.id)
                        || old.has_credential && !old.spec.same_endpoint(&item.spec)
                    {
                        return Err(ProviderError::InvalidField("refresh_profile_dependency"));
                    }
                    if old.revision >= i64::MAX as u64 {
                        return Err(ProviderError::Conflict);
                    }
                    tx.execute(
                        "UPDATE profiles SET spec=?2,revision=revision+1 WHERE id=?1",
                        params![old.id.as_str(), encode(&item.spec)?],
                    )
                    .map_err(storage)?;
                    (old.id, old.revision + 1, RefreshState::Updated)
                }
            } else {
                let mut bytes = [0u8; 16];
                rng.fill(&mut bytes).map_err(|_| ProviderError::Storage)?;
                let pid = ProfileId::parse(&hex::encode(bytes))?;
                tx.execute(
                    "INSERT INTO profiles(id,revision,spec,credential) VALUES(?1,1,?2,NULL)",
                    params![pid.as_str(), encode(&item.spec)?],
                )
                .map_err(storage)?;
                (pid, 1, RefreshState::Added)
            };
            rows.push(RefreshRow {
                source_key: item.source_key.clone(),
                profile_id: Some(pid.as_str().into()),
                profile_revision: Some(revision),
                state,
            });
            refs.push(SubscriptionReference {
                source_key: item.source_key,
                profile_id: pid,
            });
        }
        let retained: HashSet<_> = refs.iter().map(|r| r.source_key.as_str()).collect();
        for old in &current.source.references {
            if !retained.contains(old.source_key.as_str()) {
                let p = super::get(&tx, &old.profile_id)?;
                rows.push(RefreshRow {
                    source_key: old.source_key.clone(),
                    profile_id: Some(p.id.as_str().into()),
                    profile_revision: Some(p.revision),
                    state: RefreshState::Detached,
                });
            }
        }
        refs.sort_by(|a, b| a.source_key.cmp(&b.source_key));
        super::detached_references::reconcile(&tx, id, &current.source.references, &refs)?;
        let changed = refs != current.source.references
            || rows.iter().any(|r| r.state == RefreshState::Updated);
        let mut revision = current.source.revision;
        if changed {
            if revision >= i64::MAX as u64 {
                return Err(ProviderError::Conflict);
            }
            if refs != current.source.references {
                tx.execute(
                    "DELETE FROM subscription_references WHERE subscription_id=?1",
                    [id.as_str()],
                )
                .map_err(storage)?;
                for r in refs {
                    tx.execute("INSERT INTO subscription_references(subscription_id,source_key,profile_id) VALUES(?1,?2,?3)",params![id.as_str(),r.source_key,r.profile_id.as_str()]).map_err(storage)?;
                }
            }
            tx.execute(
                "UPDATE subscriptions SET revision=revision+1 WHERE id=?1",
                [id.as_str()],
            )
            .map_err(storage)?;
            revision += 1;
        }
        super::subscription_history::record(
            &tx,
            id,
            current.source.revision,
            started,
            Ok((revision, &rows)),
        )?;
        tx.commit().map_err(storage)?;
        Ok((revision, rows))
    }
}
