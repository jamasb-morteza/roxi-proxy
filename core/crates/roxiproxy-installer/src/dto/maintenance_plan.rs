use serde::Serialize;

#[derive(Debug, Default, Serialize)]
pub struct MaintenancePlan {
    pub current_version: Option<String>,
    pub update_version: Option<String>,
    pub repair_available: bool,
    pub rollback_versions: Vec<String>,
    pub recovery_version: Option<String>,
}
