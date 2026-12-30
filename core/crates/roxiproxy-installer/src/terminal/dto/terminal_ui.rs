use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOperationHeader {
    pub component: String,
    pub operation: String,
    pub version: Option<String>,
    pub target: String,
    pub source: Option<String>,
    pub trust_badge: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalStageStatus {
    Pending,
    Running,
    Done,
    Skipped,
    Failed,
    Recovering,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalStageRow {
    pub code: String,
    pub label: String,
    pub status: TerminalStageStatus,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalLogSeverity {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalLogEntry {
    pub timestamp_utc: String,
    pub severity: TerminalLogSeverity,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOutcomeSummary {
    pub succeeded: bool,
    pub reused: bool,
    pub headline: String,
    pub version: Option<String>,
    pub detail: Option<String>,
    pub error_code: Option<String>,
    pub recovery_hint: Option<String>,
    pub next_step: Option<String>,
}
