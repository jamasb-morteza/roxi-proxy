use crate::providers::models::*;
const B: Priority = Priority::Baseline;
const D: Priority = Priority::Deferred;
const E: Delivery = Delivery::Executable;
const ENGINES: [EngineDefinition; 9] = [
    EngineDefinition {
        id: EngineId::Native,
        name: "Native proxy providers",
        executable: None,
        delivery: Delivery::Native,
        priority: B,
    },
    EngineDefinition {
        id: EngineId::OpenSsh,
        name: "OpenSSH",
        executable: Some("ssh"),
        delivery: E,
        priority: B,
    },
    EngineDefinition {
        id: EngineId::SingBox,
        name: "sing-box",
        executable: Some("sing-box"),
        delivery: E,
        priority: B,
    },
    EngineDefinition {
        id: EngineId::Xray,
        name: "Xray Core",
        executable: Some("xray"),
        delivery: E,
        priority: B,
    },
    EngineDefinition {
        id: EngineId::Mihomo,
        name: "Mihomo",
        executable: Some("mihomo"),
        delivery: E,
        priority: D,
    },
    EngineDefinition {
        id: EngineId::Hysteria2,
        name: "Hysteria 2",
        executable: Some("hysteria"),
        delivery: E,
        priority: D,
    },
    EngineDefinition {
        id: EngineId::Tuic,
        name: "TUIC",
        executable: Some("tuic-client"),
        delivery: E,
        priority: D,
    },
    EngineDefinition {
        id: EngineId::WireGuard,
        name: "WireGuard",
        executable: Some("wg"),
        delivery: Delivery::OsCapability,
        priority: D,
    },
    EngineDefinition {
        id: EngineId::OpenVpn,
        name: "OpenVPN",
        executable: Some("openvpn"),
        delivery: E,
        priority: D,
    },
];
const fn p(
    engine: EngineId,
    protocol: Protocol,
    intended_output: RouteOutput,
    priority: Priority,
) -> ProviderDefinition {
    ProviderDefinition {
        engine,
        protocol,
        intended_output,
        priority,
        verified_capabilities: RouteCapabilities::UNKNOWN,
        adapter_implemented: false,
    }
}
use EngineId as I;
use Protocol as P;
use RouteOutput as O;
const PROVIDERS: [ProviderDefinition; 19] = [
    p(I::Native, P::Socks5, O::Socks5, B),
    p(I::Native, P::Http, O::HttpConnect, B),
    p(I::Native, P::Https, O::HttpsConnect, B),
    p(I::OpenSsh, P::Ssh, O::Socks5, B),
    p(I::SingBox, P::Vmess, O::Socks5, B),
    p(I::SingBox, P::Vless, O::Socks5, B),
    p(I::SingBox, P::Trojan, O::Socks5, B),
    p(I::SingBox, P::Shadowsocks, O::Socks5, B),
    p(I::Xray, P::Vmess, O::Socks5, B),
    p(I::Xray, P::Vless, O::Socks5, B),
    p(I::Xray, P::Trojan, O::Socks5, B),
    p(I::Xray, P::Shadowsocks, O::Socks5, B),
    p(I::Mihomo, P::Vmess, O::Socks5, D),
    p(I::Mihomo, P::Vless, O::Socks5, D),
    p(I::Mihomo, P::Trojan, O::Socks5, D),
    p(I::Hysteria2, P::Hysteria2, O::Socks5, D),
    p(I::Tuic, P::Tuic, O::Socks5, D),
    p(I::WireGuard, P::Wireguard, O::Interface, D),
    p(I::OpenVpn, P::Openvpn, O::Interface, D),
];
pub fn engine_registry() -> &'static [EngineDefinition] {
    &ENGINES
}
pub fn provider_registry() -> &'static [ProviderDefinition] {
    &PROVIDERS
}
pub fn find_provider(engine: EngineId, protocol: Protocol) -> Option<&'static ProviderDefinition> {
    PROVIDERS
        .iter()
        .find(|p| p.engine == engine && p.protocol == protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    #[test]
    fn registry_is_unique_complete_and_fail_closed() {
        assert_eq!(engine_registry().len(), EngineId::ALL.len());
        let engines: HashSet<_> = engine_registry().iter().map(|e| e.id).collect();
        assert_eq!(engines.len(), 9);
        let mut pairs = HashSet::new();
        for p in provider_registry() {
            assert!(engines.contains(&p.engine));
            assert!(pairs.insert((p.engine, p.protocol)));
            assert!(!p.adapter_implemented);
            assert!(!p.verified_capabilities.satisfies(RouteRequirement {
                ipv4: true,
                ipv6: false,
                tcp: true,
                udp: false,
                remote_dns: true
            }));
        }
        assert!(find_provider(I::Xray, P::Ssh).is_none());
        assert_eq!(
            find_provider(I::WireGuard, P::Wireguard)
                .unwrap()
                .intended_output,
            O::Interface
        );
    }
}
