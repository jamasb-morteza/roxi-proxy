use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonPhase {
    Ready,
    Stopping,
}

/// Snapshot or change from the current daemon lifetime. Sequence is local to that lifetime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonEvent {
    pub schema_version: u16,
    pub sequence: u64,
    pub phase: DaemonPhase,
    pub active_sessions: usize,
}
