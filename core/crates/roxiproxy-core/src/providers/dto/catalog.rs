use crate::providers::{
    actions::{engine_registry, provider_registry},
    models::*,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Catalog {
    pub schema_version: u32,
    pub engines: Vec<EngineEntry>,
    pub providers: Vec<ProviderEntry>,
}
#[derive(Debug, Serialize)]
pub struct EngineEntry {
    pub id: EngineId,
    pub name: &'static str,
    pub executable: Option<&'static str>,
    pub delivery: Delivery,
    pub priority: Priority,
    pub managed_install_supported: bool,
}
#[derive(Debug, Serialize)]
pub struct ProviderEntry {
    pub engine: EngineId,
    pub protocol: Protocol,
    pub intended_output: RouteOutput,
    pub priority: Priority,
    pub verified_capabilities: RouteCapabilities,
    pub adapter_implemented: bool,
    pub tunnel_connector_implemented: bool,
    pub supervised_launch_implemented: bool,
    pub config_generator_implemented: bool,
}
impl Catalog {
    pub fn current() -> Self {
        Self {
            schema_version: 1,
            engines: engine_registry()
                .iter()
                .map(|e| EngineEntry {
                    id: e.id,
                    name: e.name,
                    executable: e.executable,
                    delivery: e.delivery,
                    priority: e.priority,
                    managed_install_supported: false,
                })
                .collect(),
            providers: provider_registry()
                .iter()
                .map(|p| ProviderEntry {
                    engine: p.engine,
                    protocol: p.protocol,
                    intended_output: p.intended_output,
                    priority: p.priority,
                    verified_capabilities: p.verified_capabilities,
                    adapter_implemented: p.adapter_implemented,
                    config_generator_implemented: cfg!(target_os = "linux")
                        && matches!(p.engine, EngineId::SingBox | EngineId::Xray)
                        && matches!(
                            p.protocol,
                            Protocol::Vmess
                                | Protocol::Vless
                                | Protocol::Trojan
                                | Protocol::Shadowsocks
                        ),
                    supervised_launch_implemented: cfg!(target_os = "linux")
                        && p.engine == EngineId::OpenSsh
                        && p.protocol == Protocol::Ssh,
                    tunnel_connector_implemented: cfg!(target_os = "linux")
                        && p.engine == EngineId::Native
                        && matches!(
                            p.protocol,
                            Protocol::Socks5 | Protocol::Http | Protocol::Https
                        ),
                })
                .collect(),
        }
    }
}
