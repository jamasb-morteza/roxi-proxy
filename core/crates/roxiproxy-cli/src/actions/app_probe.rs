//! Honest pure-Rust application connectivity check backed by Rust Core IPC v8.
//! Never falls back to direct internet or fakes application-specific coverage.
use crate::{actions, dto::ErrorResponse};
use roxiproxy_core::{paths::AppPaths, providers::actions::list_applications_fast};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
pub struct AppProbeTarget {
    pub name: &'static str,
    pub host: &'static str,
    pub success: bool,
    pub http_status: u16,
    pub latency_ms: Option<u64>,
    pub message: String,
}

#[derive(Serialize)]
pub struct AppProbeSample {
    pub supported: bool,
    pub success: bool,
    pub status: &'static str,
    pub checked_at: f64,
    pub latency_ms: Option<u64>,
    pub message: String,
    pub route_mode: &'static str,
    pub route_source: &'static str,
    pub transport: &'static str,
    pub scope: &'static str,
    pub targets: Vec<AppProbeTarget>,
}

#[derive(Serialize)]
pub struct AppProbeResponse {
    pub sample: AppProbeSample,
}

fn unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn normalized_app_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("desktop:") || trimmed.starts_with("exec:") {
        trimmed.to_owned()
    } else {
        format!("desktop:{trimmed}")
    }
}

pub async fn probe_application(
    paths: &AppPaths,
    raw_app_id: &str,
) -> Result<AppProbeResponse, ErrorResponse> {
    let app_id = normalized_app_id(raw_app_id);
    let now = unix_secs();
    let short_id = app_id.strip_prefix("desktop:").unwrap_or(&app_id);

    if short_id == "org.telegram.desktop.desktop" {
        return Ok(AppProbeResponse {
            sample: AppProbeSample {
                supported: false,
                success: false,
                status: "unsupported",
                checked_at: now,
                latency_ms: None,
                message: "Telegram Desktop uses native MTProto/DC transport. Use the MTProto probe instead of HTTPS.".into(),
                route_mode: "unsupported",
                route_source: "core",
                transport: "mtproto",
                scope: "Telegram native MTProto is not attested by generic HTTPS probes.",
                targets: Vec::new(),
            },
        });
    }

    let inv = list_applications_fast(paths)?;
    let app = inv.applications.iter().find(|a| a.application.id == app_id);
    let (profile_id, profile_rev, route_source) = if let Some(pol) = app
        .and_then(|a| a.effective_policy.as_ref())
        .and_then(|p| p.profile_id.as_ref().zip(p.profile_revision))
    {
        (pol.0.clone(), pol.1, "application_policy")
    } else {
        let dp = actions::desktop_proxy::status(paths).await;
        if dp.managed && dp.active {
            return Ok(AppProbeResponse {
                sample: AppProbeSample {
                    supported: true,
                    success: true,
                    status: "desktop_proxy_active",
                    checked_at: now,
                    latency_ms: None,
                    message: "Desktop proxy is active in Rust Core; app-specific endpoint coverage is not attested.".into(),
                    route_mode: "desktop_proxy",
                    route_source: "desktop_proxy",
                    transport: "socks5",
                    scope: "Checks Core policy state only; does not prove login or UDP/QUIC coverage.",
                    targets: Vec::new(),
                },
            });
        }
        return Ok(AppProbeResponse {
            sample: AppProbeSample {
                supported: true,
                success: false,
                status: "unconfigured",
                checked_at: now,
                latency_ms: None,
                message: "No Core connection is assigned to this application yet.".into(),
                route_mode: "unconfigured",
                route_source: "core",
                transport: "unavailable",
                scope: "Assign a connection in this tab or enable Desktop proxy first.",
                targets: Vec::new(),
            },
        });
    };

    match actions::profiles::probe_profile(paths, &profile_id, profile_rev, true).await {
        Ok(result) => {
            let status_code = result.status.unwrap_or(0);
            let msg = if result.success {
                format!(
                    "Assigned Core route reachable (HTTP {status_code}, {} ms).",
                    result.latency_ms
                )
            } else {
                format!(
                    "Assigned Core route failed ({}).",
                    result.error_code.as_deref().unwrap_or("probe_failed")
                )
            };
            Ok(AppProbeResponse {
                sample: AppProbeSample {
                    supported: true,
                    success: result.success,
                    status: if result.success { "ok" } else { "failed" },
                    checked_at: now,
                    latency_ms: Some(result.latency_ms),
                    message: msg.clone(),
                    route_mode: "application_proxy",
                    route_source,
                    transport: "core_ipc_v8",
                    scope: "Verifies the assigned Core profile's HTTPS route only; does not attest account login, UDP/QUIC, or child-process confinement.",
                    targets: vec![AppProbeTarget {
                        name: "Assigned Core route",
                        host: "profile",
                        success: result.success,
                        http_status: status_code,
                        latency_ms: Some(result.latency_ms),
                        message: msg,
                    }],
                },
            })
        }
        Err(error) => Ok(AppProbeResponse {
            sample: AppProbeSample {
                supported: true,
                success: false,
                status: "failed",
                checked_at: now,
                latency_ms: None,
                message: format!("Core route check failed ({}).", error.code),
                route_mode: "application_proxy",
                route_source,
                transport: "core_ipc_v8",
                scope: "Core daemon IPC v8 probe did not succeed; no direct fallback attempted.",
                targets: Vec::new(),
            },
        }),
    }
}
