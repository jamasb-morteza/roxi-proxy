use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct DetachedReference {
    pub source_key: String,
    pub profile_id: String,
    pub profile_revision: u64,
}
#[derive(Debug, Serialize)]
pub struct DetachedReferences {
    pub subscription_id: String,
    pub references: Vec<DetachedReference>,
    pub next_after: Option<String>,
}
