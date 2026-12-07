use super::{MAX_PROFILES, SqliteProfiles, encode, metadata_snapshot::snapshot, storage};
use crate::providers::{
    errors::ProviderError,
    models::{Profile, ProfileId, ProfileSpec},
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{TransactionBehavior, params};

impl SqliteProfiles {
    /// Plan against the same snapshot held by the immediate transaction.
    /// No credentials, overwrites, deletes or membership mutations.
    pub(crate) fn append_metadata_batch(
        &mut self,
        plan: impl FnOnce(&[Profile]) -> Result<Vec<(usize, ProfileSpec)>, ProviderError>,
    ) -> Result<Vec<(usize, ProfileId)>, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let existing = snapshot(&tx)?;
        let selected = plan(&existing)?;
        if existing.len() + selected.len() > MAX_PROFILES as usize {
            return Err(ProviderError::Capacity);
        }
        let rng = SystemRandom::new();
        let mut inserted = Vec::with_capacity(selected.len());
        for (index, spec) in selected {
            let encoded = encode(&spec)?;
            let mut random = [0u8; 16];
            rng.fill(&mut random).map_err(|_| ProviderError::Storage)?;
            let id = ProfileId::parse(&hex::encode(random))?;
            tx.execute(
                "INSERT INTO profiles(id,revision,spec,credential) VALUES(?1,1,?2,NULL)",
                params![id.as_str(), encoded],
            )
            .map_err(storage)?;
            inserted.push((index, id));
        }
        tx.commit().map_err(storage)?;
        Ok(inserted)
    }
}

impl SqliteProfiles {
    /// Apply exact reviewed replacements without touching membership or
    /// credential columns. Revalidate each row in the write transaction.
    pub(crate) fn replace_metadata_batch(
        &mut self,
        plan: impl FnOnce(
            &[Profile],
        )
            -> Result<Vec<crate::providers::models::MetadataChange>, ProviderError>,
    ) -> Result<Vec<(usize, Profile)>, ProviderError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let existing = snapshot(&tx)?;
        let selected = plan(&existing)?;
        let mut updated = Vec::with_capacity(selected.len());
        for change in selected {
            let old = super::get(&tx, &change.id)?;
            if old.revision != change.expected_revision || old.revision >= i64::MAX as u64 {
                return Err(ProviderError::Conflict);
            }
            if old.has_credential && !old.spec.same_endpoint(&change.spec) {
                return Err(ProviderError::InvalidField("credential_change_required"));
            }
            let encoded = encode(&change.spec)?;
            tx.execute(
                "UPDATE profiles SET spec=?2,revision=revision+1 WHERE id=?1",
                params![change.id.as_str(), encoded],
            )
            .map_err(storage)?;
            updated.push((change.index, super::get(&tx, &change.id)?));
        }
        tx.commit().map_err(storage)?;
        Ok(updated)
    }
}
