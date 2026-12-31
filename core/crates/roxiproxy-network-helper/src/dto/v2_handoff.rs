//! Ephemeral in-memory `daemon <-> helper` incarnation handoff DTOs (`RP-06B.07`).
//! Never persisted to disk and never logs raw secret bytes.
use roxiproxy_ipc::dto::NetworkHelperRefusalCode;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

pub const DAEMON_HANDOFF_SCHEMA_VERSION: u16 = 1;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonIncarnationRegistration {
    pub schema_version: u16,
    pub secret_hex: String,
}

impl Drop for DaemonIncarnationRegistration {
    fn drop(&mut self) {
        self.secret_hex.zeroize();
    }
}

impl fmt::Debug for DaemonIncarnationRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonIncarnationRegistration")
            .field("schema_version", &self.schema_version)
            .field("secret_redacted", &true)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonIncarnationRegistrationReply {
    Registered {
        incarnation_id_hex: String,
    },
    Refused {
        code: NetworkHelperRefusalCode,
        detail: String,
    },
}

impl DaemonIncarnationRegistrationReply {
    pub fn refused(code: NetworkHelperRefusalCode, detail: impl Into<String>) -> Self {
        Self::Refused {
            code,
            detail: detail.into(),
        }
    }
}
