use crate::errors::InstallError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const HELPER_TRANSACTION_SCHEMA_VERSION: u16 = 1;

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperTransactionOp {
    Install,
    Upgrade,
    Rollback,
    Uninstall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperTransactionPhase {
    Staged,
    UnitsPublished,
    Switched,
    RollbackFailed,
}

/// Durable write-ahead intent for privileged network-helper packaging transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperTransactionIntent {
    pub schema_version: u16,
    pub operation: HelperTransactionOp,
    pub phase: HelperTransactionPhase,
    pub generation: u64,
    pub previous_version: Option<String>,
    pub target_version: Option<String>,
    pub previous_sha256: Option<String>,
    pub target_sha256: Option<String>,
    pub allowed_uid: u32,
    pub socket_gid: u32,
    pub mounted_by_transaction: bool,
    pub previous_service_unit_sha256: Option<String>,
    pub previous_mount_unit_sha256: Option<String>,
    pub previous_slice_unit_sha256: Option<String>,
    pub target_service_unit_sha256: Option<String>,
    pub target_mount_unit_sha256: Option<String>,
    pub target_slice_unit_sha256: Option<String>,
}

impl HelperTransactionIntent {
    pub fn validate(&self) -> Result<(), InstallError> {
        if self.schema_version != HELPER_TRANSACTION_SCHEMA_VERSION
            || self.generation == 0
            || self.allowed_uid == 0
            || self.socket_gid == 0
        {
            return Err(InstallError::InvalidJournal);
        }
        for ver in [&self.previous_version, &self.target_version]
            .into_iter()
            .flatten()
        {
            semver::Version::parse(ver).map_err(|_| InstallError::InvalidJournal)?;
        }
        for digest in [
            &self.previous_sha256,
            &self.target_sha256,
            &self.previous_service_unit_sha256,
            &self.previous_mount_unit_sha256,
            &self.previous_slice_unit_sha256,
            &self.target_service_unit_sha256,
            &self.target_mount_unit_sha256,
            &self.target_slice_unit_sha256,
        ]
        .into_iter()
        .flatten()
        {
            if !valid_sha256_hex(digest) {
                return Err(InstallError::InvalidJournal);
            }
        }
        match self.operation {
            HelperTransactionOp::Install => {
                if self.previous_version.is_some()
                    || self.previous_sha256.is_some()
                    || self.target_version.is_none()
                    || self.target_sha256.is_none()
                {
                    return Err(InstallError::InvalidJournal);
                }
            }
            HelperTransactionOp::Upgrade | HelperTransactionOp::Rollback => {
                if self.previous_version.is_none()
                    || self.previous_sha256.is_none()
                    || self.target_version.is_none()
                    || self.target_sha256.is_none()
                    || self.previous_service_unit_sha256.is_none()
                    || self.previous_mount_unit_sha256.is_none()
                    || self.previous_slice_unit_sha256.is_none()
                    || self.target_service_unit_sha256.is_none()
                    || self.target_mount_unit_sha256.is_none()
                    || self.target_slice_unit_sha256.is_none()
                {
                    return Err(InstallError::InvalidJournal);
                }
            }
            HelperTransactionOp::Uninstall => {
                if self.previous_version.is_none()
                    || self.previous_sha256.is_none()
                    || self.target_version.is_some()
                    || self.target_sha256.is_some()
                {
                    return Err(InstallError::InvalidJournal);
                }
            }
        }
        Ok(())
    }
}

/// Durable active packaging metadata for the root-owned network helper installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledHelperRecord {
    pub schema_version: u16,
    pub generation: u64,
    pub active_version: String,
    pub active_sha256: String,
    pub allowed_uid: u32,
    pub socket_gid: u32,
    pub service_unit_sha256: String,
    pub mount_unit_sha256: String,
    pub slice_unit_sha256: String,
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
}

impl InstalledHelperRecord {
    pub fn validate(&self) -> Result<(), InstallError> {
        if self.schema_version != HELPER_TRANSACTION_SCHEMA_VERSION
            || self.generation == 0
            || self.allowed_uid == 0
            || self.socket_gid == 0
            || !valid_sha256_hex(&self.active_sha256)
            || !valid_sha256_hex(&self.service_unit_sha256)
            || !valid_sha256_hex(&self.mount_unit_sha256)
            || !valid_sha256_hex(&self.slice_unit_sha256)
            || !self.state_dir.is_absolute()
            || !self.socket_path.is_absolute()
        {
            return Err(InstallError::InvalidJournal);
        }
        semver::Version::parse(&self.active_version).map_err(|_| InstallError::InvalidJournal)?;
        Ok(())
    }
}
