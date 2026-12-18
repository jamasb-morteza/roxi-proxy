use super::filesystem::{
    ensure_trusted_helper_directory, read_verified_file_bytes, sha256_hex,
    write_atomic_regular_file,
};
use crate::{
    adapters::{InstallLock, exists, sync_dir},
    errors::InstallError,
    network_helper::models::{
        HELPER_TRANSACTION_SCHEMA_VERSION, HelperTransactionIntent, InstalledHelperRecord,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs,
    path::{Path, PathBuf},
};

const MAX_JOURNAL_BYTES: u64 = 64 * 1024;
const INSTALLED_FILE: &str = "installed.json";
const TRANSACTION_FILE: &str = "transaction.json";
const LOCK_FILE: &str = "packaging.lock";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    schema_version: u16,
    payload: T,
    checksum: String,
}

fn read_envelope<T: DeserializeOwned + Serialize>(
    path: &Path,
    expected_uid: u32,
) -> Result<Option<T>, InstallError> {
    if !exists(path)? {
        return Ok(None);
    }
    let bytes = read_verified_file_bytes(path, MAX_JOURNAL_BYTES, expected_uid, 0o600)?;
    let env: Envelope<T> =
        serde_json::from_slice(&bytes).map_err(|_| InstallError::InvalidJournal)?;
    if env.schema_version != HELPER_TRANSACTION_SCHEMA_VERSION {
        return Err(InstallError::InvalidJournal);
    }
    let encoded = serde_json::to_vec(&env.payload).map_err(|_| InstallError::InvalidJournal)?;
    if sha256_hex(&encoded) != env.checksum {
        return Err(InstallError::InvalidJournal);
    }
    Ok(Some(env.payload))
}

fn write_envelope<T: Serialize>(
    path: &Path,
    payload: &T,
    expected_uid: u32,
    replace: bool,
) -> Result<(), InstallError> {
    let encoded = serde_json::to_vec(payload).map_err(|_| InstallError::InvalidJournal)?;
    let env = Envelope {
        schema_version: HELPER_TRANSACTION_SCHEMA_VERSION,
        payload,
        checksum: sha256_hex(&encoded),
    };
    let bytes = serde_json::to_vec(&env).map_err(|_| InstallError::InvalidJournal)?;
    write_atomic_regular_file(path, &bytes, 0o600, expected_uid, replace)
}

pub fn read_installed_readonly(
    packaging_dir: &Path,
    expected_uid: u32,
) -> Result<Option<InstalledHelperRecord>, InstallError> {
    let Some(record) =
        read_envelope::<InstalledHelperRecord>(&packaging_dir.join(INSTALLED_FILE), expected_uid)?
    else {
        return Ok(None);
    };
    record.validate()?;
    Ok(Some(record))
}

pub fn read_transaction_readonly(
    packaging_dir: &Path,
    expected_uid: u32,
) -> Result<Option<HelperTransactionIntent>, InstallError> {
    let Some(intent) = read_envelope::<HelperTransactionIntent>(
        &packaging_dir.join(TRANSACTION_FILE),
        expected_uid,
    )?
    else {
        return Ok(None);
    };
    intent.validate()?;
    Ok(Some(intent))
}

/// Exclusive checksummed metadata store for helper packaging operations.
pub struct HelperPackagingStore {
    packaging_dir: PathBuf,
    expected_uid: u32,
    _lock: InstallLock,
}

impl HelperPackagingStore {
    pub fn open(
        packaging_dir: &Path,
        expected_uid: u32,
        fixture: bool,
    ) -> Result<Self, InstallError> {
        ensure_trusted_helper_directory(packaging_dir, expected_uid, 0o700, fixture)?;
        let lock = InstallLock::acquire(&packaging_dir.join(LOCK_FILE))?;
        Ok(Self {
            packaging_dir: packaging_dir.to_path_buf(),
            expected_uid,
            _lock: lock,
        })
    }

    pub fn read_installed(&self) -> Result<Option<InstalledHelperRecord>, InstallError> {
        read_installed_readonly(&self.packaging_dir, self.expected_uid)
    }

    pub fn read_transaction(&self) -> Result<Option<HelperTransactionIntent>, InstallError> {
        read_transaction_readonly(&self.packaging_dir, self.expected_uid)
    }

    pub fn require_no_transaction(&self) -> Result<(), InstallError> {
        if self.read_transaction()?.is_some() {
            return Err(InstallError::RecoveryRequired);
        }
        Ok(())
    }

    pub fn begin_transaction(&self, intent: &HelperTransactionIntent) -> Result<(), InstallError> {
        intent.validate()?;
        self.require_no_transaction()?;
        write_envelope(
            &self.packaging_dir.join(TRANSACTION_FILE),
            intent,
            self.expected_uid,
            false,
        )
    }

    pub fn update_transaction(&self, intent: &HelperTransactionIntent) -> Result<(), InstallError> {
        intent.validate()?;
        let existing = self
            .read_transaction()?
            .ok_or(InstallError::InvalidJournal)?;
        if existing.generation != intent.generation || existing.operation != intent.operation {
            return Err(InstallError::InvalidJournal);
        }
        write_envelope(
            &self.packaging_dir.join(TRANSACTION_FILE),
            intent,
            self.expected_uid,
            true,
        )
    }

    pub fn clear_transaction(
        &self,
        expected: &HelperTransactionIntent,
    ) -> Result<(), InstallError> {
        if self.read_transaction()?.as_ref() != Some(expected) {
            return Err(InstallError::InvalidJournal);
        }
        fs::remove_file(self.packaging_dir.join(TRANSACTION_FILE))?;
        sync_dir(&self.packaging_dir)
    }

    pub fn save_installed(&self, record: &InstalledHelperRecord) -> Result<(), InstallError> {
        record.validate()?;
        write_envelope(
            &self.packaging_dir.join(INSTALLED_FILE),
            record,
            self.expected_uid,
            true,
        )
    }

    pub fn clear_installed(&self) -> Result<(), InstallError> {
        let path = self.packaging_dir.join(INSTALLED_FILE);
        if exists(&path)? {
            let _ = read_installed_readonly(&self.packaging_dir, self.expected_uid)?;
            fs::remove_file(path)?;
            sync_dir(&self.packaging_dir)?;
        }
        Ok(())
    }
}
