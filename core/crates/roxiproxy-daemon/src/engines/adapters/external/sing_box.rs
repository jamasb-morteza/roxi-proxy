use super::options::{Auth, Options, Protection, Wire};
use roxiproxy_core::providers::models::Profile;
use serde_json::{Value, json};
use std::net::SocketAddr;

pub(super) fn config(p: &Profile, o: &Options, endpoint: SocketAddr) -> Value {
    let mut outbound = match &o.auth {
        Auth::Vmess { uuid } => json!({"type":"vmess","uuid":uuid,"security":"auto","alter_id":0}),
        Auth::Vless { uuid, flow, .. } => {
            let mut v = json!({"type":"vless","uuid":uuid});
            if flow.is_some() {
                v["flow"] = json!("xtls-rprx-vision")
            }
            v
        }
        Auth::Trojan { password } => json!({"type":"trojan","password":password}),
        Auth::Shadowsocks { password, method } => {
            json!({"type":"shadowsocks","password":password,"method":method.name()})
        }
    };
    outbound["tag"] = json!("upstream");
    outbound["server"] = json!(p.spec.host);
    outbound["server_port"] = json!(p.spec.port);
    outbound["network"] = json!("tcp");
    // Resolve only the configured upstream hostname with the system resolver.
    // The destination domain is passed through the proxy protocol.
    if p.spec.host.parse::<std::net::IpAddr>().is_err() {
        outbound["domain_resolver"] = json!("system");
    }
    match &o.transport {
        Wire::Tcp => (),
        Wire::Websocket { path, host } => {
            outbound["transport"] = json!({"type":"ws","path":path});
            if let Some(host) = host {
                outbound["transport"]["headers"] = json!({"Host":host});
            }
        }
        Wire::Grpc { service_name } => {
            outbound["transport"] = json!({"type":"grpc","service_name":service_name})
        }
    }
    match &o.security {
        Protection::None => (),
        Protection::Tls {
            server_name,
            alpn,
            fingerprint,
        } => {
            outbound["tls"] = json!({"enabled":true,"server_name":server_name,"insecure":false});
            if let Some(alpn) = alpn {
                outbound["tls"]["alpn"] = json!(alpn);
            }
            if let Some(fingerprint) = fingerprint {
                outbound["tls"]["utls"] = json!({"enabled":true,"fingerprint":fingerprint.name()});
            }
        }
        Protection::Reality {
            server_name,
            public_key,
            short_id,
            fingerprint,
        } => {
            outbound["tls"] = json!({"enabled":true,"server_name":server_name,"insecure":false,"utls":{"enabled":true,"fingerprint":fingerprint.name()},"reality":{"enabled":true,"public_key":public_key,"short_id":short_id}})
        }
    }
    json!({"log":{"disabled":true},"dns":{"servers":[{"type":"local","tag":"system"}],"final":"system"},
        "inbounds":[{"type":"socks","tag":"local","listen":"127.0.0.1","listen_port":endpoint.port()}],
        "outbounds":[outbound],"route":{"rules":[{"network":"udp","action":"reject"}],"final":"upstream"}})
}
