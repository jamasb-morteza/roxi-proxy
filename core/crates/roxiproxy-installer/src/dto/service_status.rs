use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ServiceStatus {
    pub ownership: &'static str,
    pub active: Option<String>,
    pub main_pid: Option<u32>,
    pub enabled: Option<bool>,
    pub version: Option<String>,
    pub ipc_protocol: Option<u16>,
    pub ready: bool,
    pub actions: Vec<&'static str>,
    pub detail: Option<&'static str>,
}

impl ServiceStatus {
    pub fn unavailable(ownership: &'static str, detail: &'static str) -> Self {
        Self {
            ownership,
            active: None,
            main_pid: None,
            enabled: None,
            version: None,
            ipc_protocol: None,
            ready: false,
            actions: vec![],
            detail: Some(detail),
        }
    }
}
