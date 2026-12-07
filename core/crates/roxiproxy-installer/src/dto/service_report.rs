use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceOperation {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
}

#[derive(Debug, Serialize)]
pub struct ServiceReport {
    pub state: &'static str,
    pub ready: bool,
    pub version: Option<String>,
    pub main_pid: Option<u32>,
    pub enabled: bool,
}
