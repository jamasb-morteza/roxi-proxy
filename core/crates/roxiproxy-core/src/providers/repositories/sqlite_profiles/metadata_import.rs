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
