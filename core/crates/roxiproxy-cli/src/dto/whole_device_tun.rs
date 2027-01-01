use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WholeDeviceTunStatusReport {
    pub known: bool,
    pub available: bool,
    pub active: bool,
    pub interface_up: bool,
    pub interface_name: String,
    pub profile_id: String,
    pub profile_revision: u64,
    pub loopback_port: Option<u16>,
    pub route_mode: String,
    pub udp_mode: String,
    pub bypass_count: u16,
    pub kill_switch_armed: bool,
    pub detail: String,
}

impl WholeDeviceTunStatusReport {
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            known: false,
            available: false,
            active: false,
            interface_up: false,
            interface_name: String::new(),
            profile_id: String::new(),
            profile_revision: 0,
            loopback_port: None,
            route_mode: "global".to_owned(),
            udp_mode: "rejected_except_dns".to_owned(),
            bypass_count: 0,
            kill_switch_armed: false,
            detail: detail.into(),
        }
    }
}
