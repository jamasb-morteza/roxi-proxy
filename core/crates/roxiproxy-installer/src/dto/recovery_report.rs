use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct RecoveryReport {
    pub state: &'static str,
    pub version: Option<String>,
    pub ready: bool,
    pub cleaned: usize,
    pub retained: usize,
}
