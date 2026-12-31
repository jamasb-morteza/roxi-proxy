use super::{
    MAX_PROFILES, SqliteProfiles, encode, encrypt, key_for_write, metadata_snapshot::snapshot,
    storage,
};
use crate::providers::{
    errors::ProviderError,
    models::{Credential, ProfileId, ProfileSpec},
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{TransactionBehavior, params};

impl SqliteProfiles {
    /// Append the reviewed VLESS import atomically, encrypting every secret
    /// within the same transaction as the profile rows.
    pub(crate) fn append_subscription_batch(
        &mut self,
        plan: impl FnOnce(
            &[crate::providers::models::Profile],
        ) -> Result<Vec<(usize, ProfileSpec, Credential)>, ProviderError>,
    ) -> Result<Vec<(usize, ProfileId)>, ProviderError> {
        self.append_link_batch(|existing| {
            Ok(plan(existing)?
                .into_iter()
                .map(|(index, spec, credential)| (index, spec, Some(credential)))
                .collect())
        })
    }

    pub(crate) fn append_link_batch(
        &mut self,
        plan: impl FnOnce(
            &[crate::providers::models::Profile],
        )
            -> Result<Vec<(usize, ProfileSpec, Option<Credential>)>, ProviderError>,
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
        if selected.is_empty() {
            tx.commit().map_err(storage)?;
            return Ok(Vec::new());
        }
        let has_credentials = selected.iter().any(|(_, _, cred)| cred.is_some());
        let key = if has_credentials {
            Some(key_for_write(&tx, &self.dir)?)
        } else {
            None
        };
        let rng = SystemRandom::new();
        let mut inserted = Vec::with_capacity(selected.len());
        for (index, spec, credential) in selected {
            let encoded = encode(&spec)?;
            let mut random = [0u8; 16];
            rng.fill(&mut random).map_err(|_| ProviderError::Storage)?;
            let id = ProfileId::parse(&hex::encode(random))?;
            let encrypted = match (credential.as_ref(), key.as_ref()) {
                (Some(secret), Some(key)) => Some(encrypt(key, &id, &spec, secret)?),
                _ => None,
            };
            tx.execute(
                "INSERT INTO profiles(id,revision,spec,credential) VALUES(?1,1,?2,?3)",
                params![id.as_str(), encoded, encrypted],
            )
            .map_err(storage)?;
            inserted.push((index, id));
        }
        tx.commit().map_err(storage)?;
        Ok(inserted)
    }
}
