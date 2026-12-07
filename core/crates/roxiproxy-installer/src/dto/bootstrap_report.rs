use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapState {
    Ready,
    RecoveryRequired,
    InstalledUnverified,
    Missing,
    Conflict,
    Incompatible,
    Unresponsive,
    RuntimeUnavailable,
    UnsafeRuntime,
    Installed,
}

#[derive(Debug, Serialize)]
pub struct BootstrapReport {
    pub state: BootstrapState,
    pub can_install: bool,
    pub consent_required: bool,
    pub source: Option<&'static str>,
    pub core_version: Option<String>,
    pub ipc_protocol: Option<u16>,
    pub detail: Option<&'static str>,
}
impl BootstrapReport {
    pub fn new(state: BootstrapState, detail: Option<&'static str>) -> Self {
        let missing = state == BootstrapState::Missing;
        Self {
            state,
            can_install: missing,
            consent_required: missing,
            source: None,
            core_version: None,
            ipc_protocol: None,
            detail,
        }
    }
}
