use super::ApplicationPolicyInfo;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationPreflightInput {
    pub application_id: String,
    pub profile_id: String,
    pub profile_revision: u64,
    pub host: String,
    pub port: u16,
    pub timeout_ms: u64,
    pub alternative: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationPreflightReview {
    pub schema_version: u16,
    pub application_id: String,
    pub application_revision: u64,
    pub group_id: Option<String>,
    pub group_revision: Option<u64>,
    pub effective_source: Option<&'static str>,
    pub effective_policy: Option<ApplicationPolicyInfo>,
    pub profile_id: String,
    pub profile_revision: u64,
    pub profile_label: String,
    pub destination: String,
    pub timeout_ms: u64,
    pub selection: &'static str,
    pub review_token: String,
    pub execution_authorized: bool,
    pub direct_fallback: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationPreflightApp {
    pub id: String,
    pub revision: u64,
    pub label: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplicationPreflightApps {
    pub apps: Vec<ApplicationPreflightApp>,
    pub next_after: Option<String>,
}
