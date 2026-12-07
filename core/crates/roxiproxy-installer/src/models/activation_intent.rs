use crate::errors::InstallError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationKind {
    Switch,
    Repair,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationIntent {
    pub schema_version: u32,
    pub kind: ActivationKind,
    pub previous: String,
    pub target: String,
    pub key_id: String,
}

impl ActivationIntent {
    pub fn versions(&self) -> Result<(semver::Version, semver::Version), InstallError> {
        let old =
            semver::Version::parse(&self.previous).map_err(|_| InstallError::InvalidJournal)?;
        let new = semver::Version::parse(&self.target).map_err(|_| InstallError::InvalidJournal)?;
        if self.schema_version != 1
            || old.to_string() != self.previous
            || new.to_string() != self.target
            || (self.kind == ActivationKind::Repair) != (old == new)
            || self.key_id.len() != 64
            || !self.key_id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(InstallError::InvalidJournal);
        }
        Ok((old, new))
    }
}
