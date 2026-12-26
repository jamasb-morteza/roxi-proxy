use super::{
    MAX_PROFILES, SqliteProfiles, encode, encrypt, key_for_write, metadata_snapshot::snapshot,
    storage,
};
use crate::providers::{
    errors::ProviderError,
    models::{Credential, Profile, ProfileId, ProfileSpec},
};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{TransactionBehavior, params};

impl SqliteProfiles {
    /// Atomically verify the reviewed snapshot inside an IMMEDIATE transaction
    /// and insert one manually created profile with its optional encrypted credential.
    pub(crate) fn create_reviewed_manual(
        &mut self,
        spec: &ProfileSpec,
        credential: Option<&Credential>,
        verify_snapshot: impl FnOnce(&[Profile]) -> Result<(), ProviderError>,
    ) -> Result<Profile, ProviderError> {
        let encoded = encode(spec)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let existing = snapshot(&tx)?;
        verify_snapshot(&existing)?;
        if existing.len() >= MAX_PROFILES as usize {
            return Err(ProviderError::Capacity);
        }
        let mut random = [0u8; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| ProviderError::Storage)?;
        let id = ProfileId::parse(&hex::encode(random))?;
        let cipher = if let Some(secret) = credential {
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
            has_credential: credential.is_some(),
        })
    }
}
