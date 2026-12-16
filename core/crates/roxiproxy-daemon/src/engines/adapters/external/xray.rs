use super::options::{Auth, Options, Protection, Wire};
use roxiproxy_core::providers::models::Profile;
use serde_json::{Value, json};
use std::net::SocketAddr;

pub(super) fn config(p: &Profile, o: &Options, endpoint: SocketAddr) -> Value {
    let (protocol, mut settings) = match &o.auth {
        Auth::Vmess { uuid } => ("vmess", json!({"id":uuid,"security":"auto"})),
        Auth::Vless {
            uuid,
            flow,
            encryption,
        } => {
            let mut v = json!({"id":uuid,"encryption":encryption.as_deref().unwrap_or("none")});
            if flow.is_some() {
                v["flow"] = json!("xtls-rprx-vision")
            }
            ("vless", v)
        }
        Auth::Trojan { password } => ("trojan", json!({"password":password})),
        Auth::Shadowsocks { password, method } => (
            "shadowsocks",
            json!({"password":password,"method":method.name()}),
        ),
    };
    settings["address"] = json!(p.spec.host);
    settings["port"] = json!(p.spec.port);
    let mut stream = json!({"network":"raw","security":"none"});
    match &o.transport {
        Wire::Tcp => (),
        Wire::Websocket { path, host } => {
            stream["network"] = json!("ws");
            stream["wsSettings"] = json!({"path":path});
            if let Some(host) = host {
                stream["wsSettings"]["host"] = json!(host);
            }
        }
        Wire::Grpc { service_name } => {
            stream["network"] = json!("grpc");
            stream["grpcSettings"] = json!({"serviceName":service_name});
        }
    }
    match &o.security {
        Protection::None => (),
        Protection::Tls {
            server_name,
            alpn,
            fingerprint,
        } => {
            stream["security"] = json!("tls");
            stream["tlsSettings"] = json!({"serverName":server_name,"allowInsecure":false});
            if let Some(alpn) = alpn {
                stream["tlsSettings"]["alpn"] = json!(alpn);
            }
            if let Some(fingerprint) = fingerprint {
                stream["tlsSettings"]["fingerprint"] = json!(fingerprint.name());
            }
        }
        Protection::Reality {
            server_name,
            public_key,
            short_id,
            fingerprint,
        } => {
            stream["security"] = json!("reality");
            stream["realitySettings"] = json!({"serverName":server_name,"password":public_key,"shortId":short_id,"fingerprint":fingerprint.name()});
        }
    }
    json!({"log":{"loglevel":"none"},"inbounds":[{"tag":"local","listen":"127.0.0.1","port":endpoint.port(),"protocol":"socks","settings":{"auth":"noauth","udp":false}}],
        "outbounds":[{"tag":"upstream","protocol":protocol,"settings":settings,"streamSettings":stream}],"routing":{"domainStrategy":"AsIs"}})
}
