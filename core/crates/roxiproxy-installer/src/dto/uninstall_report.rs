use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct UninstallReport {
    pub state: &'static str,
    pub removed_versions: Vec<String>,
    pub retained_entries: usize,
    pub configuration_preserved: bool,
}
