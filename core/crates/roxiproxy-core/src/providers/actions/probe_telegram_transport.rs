use crate::providers::{
    adapters::native::probe_loopback_mtproto, dto::TelegramTransportReport, errors::ProviderError,
    models::Destination,
};
use std::{
    net::Ipv4Addr,
    time::{Duration, Instant},
};

/// Explicitly selected observed Telegram production endpoint. No account data,
/// key generation, direct fallback, automatic DC selection or retries.
pub async fn probe_telegram_transport(
    port: u16,
    dc: Ipv4Addr,
    timeout_ms: u64,
    consent: bool,
) -> Result<TelegramTransportReport, ProviderError> {
    if !consent {
        return Err(ProviderError::ConsentRequired);
    }
    if port == 0 || !(100..=15000).contains(&timeout_ms) {
        return Err(ProviderError::InvalidField("telegram_probe"));
    }
    // Conservative allowlist, not a DC discovery service.
    let [a, b, c, _] = dc.octets();
    if !(a == 149 && b == 154 && (160..=175).contains(&c)) {
        return Err(ProviderError::InvalidField("telegram_dc"));
    }
    let destination = Destination::new(&dc.to_string(), 443)?;
    let started = Instant::now();
    probe_loopback_mtproto(port, &destination, Duration::from_millis(timeout_ms)).await?;
    Ok(TelegramTransportReport {
        destination: destination.authority(),
        local_proxy_port: port,
        latency_ms: started.elapsed().as_millis() as u64,
        nonce_matched: true,
        authenticated: false,
        scope: "Unauthenticated MTProto req_pq_multi/resPQ challenge over explicitly selected loopback SOCKS5 endpoint; no server authentication, session, account or app route guarantee.",
    })
}
