//! Privileged whole-device TUN manager backed by pinned `/usr/bin/sing-box`.
//!
//! Security & safety invariants:
//! - Never accepts proxy credentials, raw JSON configs, or shell commands over IPC.
//! - Generates a strict `0600` config forwarding TCP + hijacked DNS to the daemon's
//!   owner-only loopback endpoint (`127.0.0.1:<port>`). Non-DNS UDP is rejected so
//!   TCP-only upstream proxies never leak or hang on QUIC.
//! - Excludes RFC1918/loopback/link-local AND resolved upstream server IP(s) via
//!   `route_exclude_address` to prevent routing loops.
//! - Tracks the child PID + `start_ticks` + `boot_id` in a `0600` recovery record so
//!   helper restart, service shutdown, or explicit `stop` always tears down `roxi0`.
//! - Arms a fail-closed kill switch (`tun_kill_switch`) once `roxi0` is up. If the TUN
//!   engine dies, traffic outside local networks and the upstream server becomes
//!   unreachable instead of leaking; only reconnect or an explicit disconnect (or a
//!   graceful helper shutdown) lifts it.
use super::tun_kill_switch::{KillSwitch, SING_BOX_RULE_INDEX, SING_BOX_TABLE_INDEX, plan_rules};
use crate::handlers::privileged_service::trusted_executable_at;
use roxiproxy_ipc::dto::{
    MAX_TUN_BYPASS_IPS, NetworkHelperRefusalCode, NetworkHelperReplyV2, TunRouteModeV2,
    WholeDeviceTunStatusV2Dto, is_valid_bypass_ip, is_valid_identifier,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{ErrorKind, Read, Write},
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

pub const TUN_INTERFACE_NAME: &str = "roxi0";
pub const TUN_IPV4_CIDR: &str = "198.18.0.1/30";
pub const TUN_IPV4_DNS: &str = "198.18.0.2";
pub const TUN_IPV6_CIDR: &str = "fdfe:dcba:9876::1/126";
pub const SING_BOX_BINARY: &str = "/usr/bin/sing-box";
pub const IP_BINARY: &str = "/usr/bin/ip";
pub const RESOLVECTL_BINARY: &str = "/usr/bin/resolvectl";
const CONFIG_FILE: &str = "tun-config.json";
const RECORD_FILE: &str = "whole-device-tun.json";
const START_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_TIMEOUT: Duration = Duration::from_secs(3);

const BASE_EXCLUDE_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TunRecoveryRecord {
    boot_id: String,
    pid: u32,
    start_ticks: u64,
    interface_name: String,
    profile_id: String,
    profile_revision: u64,
    loopback_port: u16,
    route_mode: TunRouteModeV2,
    bypass_count: u16,
    owner_uid: u32,
}

struct ActiveTun {
    child: Child,
    record: TunRecoveryRecord,
}

pub struct WholeDeviceTunManager {
    state_dir: PathBuf,
    allowed_uid: u32,
    fixture: bool,
    active: Mutex<Option<ActiveTun>>,
    kill_switch: KillSwitch,
}

const KILL_SWITCH_BLOCKING_DETAIL: &str = "Whole-device TUN stopped unexpectedly; the kill switch is blocking internet traffic. Reconnect, or disconnect to restore direct internet.";

pub fn ipv6_enabled() -> bool {
    let all = fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6");
    let default = fs::read_to_string("/proc/sys/net/ipv6/conf/default/disable_ipv6");
    matches!((all, default), (Ok(a), Ok(d)) if a.trim() == "0" && d.trim() == "0")
}

pub fn build_sing_box_tun_config(
    interface_name: &str,
    loopback_port: u16,
    bypass_ips: &[IpAddr],
    enable_ipv6: bool,
) -> Value {
    let mut excludes: BTreeSet<String> = BASE_EXCLUDE_CIDRS
        .iter()
        .filter(|cidr| enable_ipv6 || !cidr.contains(':'))
        .map(|cidr| (*cidr).to_owned())
        .collect();
    for ip in bypass_ips {
        match ip {
            IpAddr::V4(_) => {
                excludes.insert(format!("{ip}/32"));
            }
            IpAddr::V6(_) if enable_ipv6 => {
                excludes.insert(format!("{ip}/128"));
            }
            IpAddr::V6(_) => {}
        }
    }
    let exclude_list: Vec<String> = excludes.into_iter().collect();
    let addresses = if enable_ipv6 {
        json!([TUN_IPV4_CIDR, TUN_IPV6_CIDR])
    } else {
        json!([TUN_IPV4_CIDR])
    };

    json!({
        "log": {
            "level": "warn",
            "disabled": false
        },
        "dns": {
            "servers": [
                {
                    "type": "tcp",
                    "tag": "dns_proxy",
                    "server": "1.1.1.1",
                    "detour": "proxy"
                }
            ],
            "final": "dns_proxy"
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": interface_name,
                "address": addresses,
                "mtu": 1400,
                "auto_route": true,
                "strict_route": true,
                "stack": "gvisor",
                "iproute2_table_index": SING_BOX_TABLE_INDEX,
                "iproute2_rule_index": SING_BOX_RULE_INDEX,
                "route_exclude_address": exclude_list
            }
        ],
        "outbounds": [
            {
                "type": "socks",
                "tag": "proxy",
                "server": "127.0.0.1",
                "server_port": loopback_port,
                "version": "5"
            }
        ],
        "route": {
            "rules": [
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "network": "udp", "action": "reject" }
            ],
            "final": "proxy"
        }
    })
}

fn read_boot_id() -> Option<String> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let cleaned = raw.trim().replace('-', "");
    if cleaned.len() == 32 && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(cleaned.to_ascii_lowercase())
    } else {
        None
    }
}

fn read_proc_start_ticks(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, tail) = raw.rsplit_once(')')?;
    tail.split_whitespace().nth(19)?.parse().ok()
}

fn interface_exists(ifname: &str) -> bool {
    Path::new("/sys/class/net").join(ifname).exists()
}

fn interface_is_up(ifname: &str) -> bool {
    let path = Path::new("/sys/class/net").join(ifname).join("flags");
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let trimmed = raw.trim();
    let hex_str = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    u64::from_str_radix(hex_str, 16).is_ok_and(|flags| flags & 0x1 != 0)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| "failed to create private TUN state file")?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| "failed to restrict TUN state file permissions")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "failed to flush private TUN state file")?;
    drop(file);
    fs::rename(&tmp, path).map_err(|_| "failed to commit private TUN state file")
}

fn read_recovery_record(path: &Path) -> Option<TunRecoveryRecord> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 || meta.len() > 16_384 {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let rec: TunRecoveryRecord = serde_json::from_slice(&bytes).ok()?;
    if rec.interface_name != TUN_INTERFACE_NAME
        || rec.pid == 0
        || rec.loopback_port == 0
        || !is_valid_identifier(&rec.profile_id, 128)
    {
        return None;
    }
    Some(rec)
}

fn terminate_verified_pid(pid: u32, expected_start_ticks: u64) {
    if read_proc_start_ticks(pid) != Some(expected_start_ticks) {
        return;
    }
    if let Ok(raw_pid) = i32::try_from(pid)
        && let Some(rpid) = rustix::process::Pid::from_raw(raw_pid)
    {
        let _ = rustix::process::kill_process(rpid, rustix::process::Signal::TERM);
    }
    let deadline = Instant::now() + STOP_TIMEOUT;
    while Instant::now() < deadline {
        if read_proc_start_ticks(pid) != Some(expected_start_ticks) {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if read_proc_start_ticks(pid) == Some(expected_start_ticks)
        && let Ok(raw_pid) = i32::try_from(pid)
        && let Some(rpid) = rustix::process::Pid::from_raw(raw_pid)
    {
        let _ = rustix::process::kill_process(rpid, rustix::process::Signal::KILL);
        thread::sleep(Duration::from_millis(100));
    }
}

fn delete_tun_interface_fallback(ifname: &str) {
    if !interface_exists(ifname) {
        return;
    }
    let ip_path = Path::new(IP_BINARY);
    if trusted_executable_at(ip_path, Path::new("/"), 0) {
        let _ = Command::new(ip_path)
            .args(["link", "delete", ifname])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && interface_exists(ifname) {
        thread::sleep(Duration::from_millis(50));
    }
}

fn configure_systemd_resolved(ifname: &str) -> bool {
    let resolvectl = Path::new(RESOLVECTL_BINARY);
    if !trusted_executable_at(resolvectl, Path::new("/"), 0) {
        return false;
    }
    let ok_dns = Command::new(resolvectl)
        .args(["dns", ifname, TUN_IPV4_DNS])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let ok_domain = Command::new(resolvectl)
        .args(["domain", ifname, "~."])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let ok_default = Command::new(resolvectl)
        .args(["default-route", ifname, "yes"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    ok_dns && ok_domain && ok_default
}

fn sanitize_stderr(child: &mut Child) -> String {
    let Some(mut stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = [0u8; 256];
    let n = stderr.read(&mut buf).unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..n]);
    text.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(160)
        .collect()
}

pub fn validate_start_params(
    profile_id: &str,
    profile_revision: u64,
    loopback_port: u16,
    bypass_ips: &[IpAddr],
) -> Result<(), &'static str> {
    if !is_valid_identifier(profile_id, 128) || profile_revision == 0 {
        return Err("invalid profile id or revision");
    }
    if loopback_port == 0 {
        return Err("loopback endpoint port must be non-zero");
    }
    if bypass_ips.is_empty() || bypass_ips.len() > MAX_TUN_BYPASS_IPS {
        return Err("bypass_ips must contain 1 to 32 resolved upstream addresses");
    }
    if !bypass_ips.iter().copied().all(is_valid_bypass_ip) {
        return Err("bypass_ips contains an invalid address");
    }
    Ok(())
}

impl WholeDeviceTunManager {
    pub fn new(state_dir: PathBuf, allowed_uid: u32, fixture: bool) -> Self {
        Self {
            kill_switch: KillSwitch::new(state_dir.clone()),
            state_dir,
            allowed_uid,
            fixture,
            active: Mutex::new(None),
        }
    }

    fn config_path(&self) -> PathBuf {
        self.state_dir.join(CONFIG_FILE)
    }

    fn record_path(&self) -> PathBuf {
        self.state_dir.join(RECORD_FILE)
    }

    fn remove_state_files(&self) {
        let _ = fs::remove_file(self.config_path());
        let _ = fs::remove_file(self.record_path());
    }

    /// Cleans up any stale whole-device TUN left behind by a prior helper crash/restart.
    /// An armed kill switch is deliberately kept (fail-closed); status reports it and
    /// an explicit disconnect removes it.
    pub fn cleanup_stale(&self) {
        if let Some(rec) = read_recovery_record(&self.record_path())
            && read_boot_id().as_deref() == Some(rec.boot_id.as_str())
        {
            terminate_verified_pid(rec.pid, rec.start_ticks);
            delete_tun_interface_fallback(&rec.interface_name);
        }
        self.remove_state_files();
    }

    pub fn kill_switch_armed(&self) -> bool {
        !self.fixture && self.kill_switch.is_armed()
    }

    fn blocked_status(&self) -> WholeDeviceTunStatusV2Dto {
        let mut dto = WholeDeviceTunStatusV2Dto::inactive(KILL_SWITCH_BLOCKING_DETAIL);
        if let Some(record) = self.kill_switch.record() {
            dto.profile_id = record.profile_id;
            dto.profile_revision = record.profile_revision;
        }
        dto.kill_switch_armed = true;
        dto
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self.status(),
            NetworkHelperReplyV2::WholeDeviceTunStatus(s) if s.active && s.interface_up
        )
    }

    pub fn status(&self) -> NetworkHelperReplyV2 {
        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(_) => {
                return NetworkHelperReplyV2::WholeDeviceTunStatus(
                    WholeDeviceTunStatusV2Dto::inactive("TUN state lock poisoned"),
                );
            }
        };
        if let Some(active) = guard.as_mut() {
            let exited = active.child.try_wait().ok().flatten().is_some();
            if exited {
                let ifname = active.record.interface_name.clone();
                guard.take();
                delete_tun_interface_fallback(&ifname);
                self.remove_state_files();
                if self.kill_switch_armed() {
                    return NetworkHelperReplyV2::WholeDeviceTunStatus(self.blocked_status());
                }
                return NetworkHelperReplyV2::WholeDeviceTunStatus(
                    WholeDeviceTunStatusV2Dto::inactive("TUN process exited unexpectedly"),
                );
            }
            let up = interface_is_up(&active.record.interface_name);
            return NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto {
                active: up,
                interface_up: up,
                interface_name: active.record.interface_name.clone(),
                profile_id: active.record.profile_id.clone(),
                profile_revision: active.record.profile_revision,
                loopback_port: Some(active.record.loopback_port),
                route_mode: active.record.route_mode,
                udp_mode: "rejected_except_dns".to_owned(),
                bypass_count: active.record.bypass_count,
                detail: if up {
                    "Whole-device TUN active (TCP + hijacked DNS; non-DNS UDP rejected).".to_owned()
                } else {
                    "TUN process is running but interface is not up.".to_owned()
                },
                kill_switch_armed: self.kill_switch_armed(),
            });
        }
        drop(guard);
        if self.kill_switch_armed() {
            return NetworkHelperReplyV2::WholeDeviceTunStatus(self.blocked_status());
        }
        NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto::inactive(
            if interface_exists(TUN_INTERFACE_NAME) {
                "Unexpected roxi0 interface present without helper record."
            } else {
                "Whole-device TUN is inactive."
            },
        ))
    }

    pub fn start(
        &self,
        profile_id: &str,
        profile_revision: u64,
        loopback_port: u16,
        bypass_ips: &[IpAddr],
        route_mode: TunRouteModeV2,
    ) -> NetworkHelperReplyV2 {
        if let Err(msg) =
            validate_start_params(profile_id, profile_revision, loopback_port, bypass_ips)
        {
            return NetworkHelperReplyV2::refused(NetworkHelperRefusalCode::InvalidRequest, msg);
        }
        let sing_box = Path::new(SING_BOX_BINARY);
        if !self.fixture && !trusted_executable_at(sing_box, Path::new("/"), 0) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ExecutableRejected,
                "sing-box binary is missing or failed root trust verification",
            );
        }
        if !sing_box.exists() {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ExecutableRejected,
                "sing-box binary is not installed",
            );
        }
        if !Path::new("/dev/net/tun").exists() {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "/dev/net/tun is unavailable",
            );
        }

        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "TUN state lock poisoned",
                );
            }
        };

        // Tear down dead leftover handle if present; refuse if an active or foreign TUN exists.
        if let Some(existing) = guard.as_mut() {
            if existing.child.try_wait().ok().flatten().is_none() {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::ScopeOccupied,
                    "whole-device TUN is already active; disconnect first",
                );
            }
            let ifname = existing.record.interface_name.clone();
            guard.take();
            delete_tun_interface_fallback(&ifname);
            self.remove_state_files();
        }
        if interface_exists(TUN_INTERFACE_NAME) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ForeignObjectConflict,
                "interface roxi0 already exists without helper ownership",
            );
        }

        let enable_ipv6 = ipv6_enabled();
        if !enable_ipv6 && !bypass_ips.iter().any(IpAddr::is_ipv4) {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::InvalidRequest,
                "IPv6 is disabled on this host and the upstream profile has no IPv4 bypass address",
            );
        }
        let config =
            build_sing_box_tun_config(TUN_INTERFACE_NAME, loopback_port, bypass_ips, enable_ipv6);
        let config_bytes = match serde_json::to_vec_pretty(&config) {
            Ok(bytes) => bytes,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::InvalidRequest,
                    "failed to serialize sing-box TUN config",
                );
            }
        };
        let cfg_path = self.config_path();
        if let Err(detail) = write_private_file(&cfg_path, &config_bytes) {
            return NetworkHelperReplyV2::refused(NetworkHelperRefusalCode::AnchorInvalid, detail);
        }

        // Verify generated config offline before spawning.
        let check_ok = Command::new(sing_box)
            .args(["check", "-c"])
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !check_ok {
            let _ = fs::remove_file(&cfg_path);
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::InvalidRequest,
                "generated sing-box TUN config failed validation",
            );
        }

        let mut child = match Command::new(sing_box)
            .args(["run", "-c"])
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                let _ = fs::remove_file(&cfg_path);
                let detail = if err.kind() == ErrorKind::NotFound {
                    "sing-box executable not found".to_owned()
                } else {
                    format!("failed to spawn sing-box ({})", err.kind())
                };
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::ExecutableRejected,
                    detail,
                );
            }
        };

        let pid = child.id();
        let boot_id = read_boot_id().unwrap_or_default();
        let start_ticks = read_proc_start_ticks(pid).unwrap_or(0);
        let record = TunRecoveryRecord {
            boot_id,
            pid,
            start_ticks,
            interface_name: TUN_INTERFACE_NAME.to_owned(),
            profile_id: profile_id.to_owned(),
            profile_revision,
            loopback_port,
            route_mode,
            bypass_count: bypass_ips.len() as u16,
            owner_uid: self.allowed_uid,
        };
        if let Ok(rec_bytes) = serde_json::to_vec_pretty(&record)
            && let Err(detail) = write_private_file(&self.record_path(), &rec_bytes)
        {
            let _ = child.kill();
            let _ = child.wait();
            delete_tun_interface_fallback(TUN_INTERFACE_NAME);
            self.remove_state_files();
            return NetworkHelperReplyV2::refused(NetworkHelperRefusalCode::AnchorInvalid, detail);
        }

        let deadline = Instant::now() + START_TIMEOUT;
        let mut ready = false;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = child.try_wait() {
                let stderr_note = sanitize_stderr(&mut child);
                delete_tun_interface_fallback(TUN_INTERFACE_NAME);
                self.remove_state_files();
                let detail = if stderr_note.is_empty() {
                    format!("sing-box exited before TUN came up ({status})")
                } else {
                    format!("sing-box exited before TUN came up ({status}): {stderr_note}")
                };
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    detail,
                );
            }
            if interface_is_up(TUN_INTERFACE_NAME) {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            delete_tun_interface_fallback(TUN_INTERFACE_NAME);
            self.remove_state_files();
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::AnchorInvalid,
                "timed out waiting for roxi0 interface to come up",
            );
        }

        // Brief stability check to catch immediate post-create crashes.
        thread::sleep(Duration::from_millis(150));
        if let Ok(Some(status)) = child.try_wait() {
            let stderr_note = sanitize_stderr(&mut child);
            delete_tun_interface_fallback(TUN_INTERFACE_NAME);
            self.remove_state_files();
            let detail = if stderr_note.is_empty() {
                format!("sing-box exited immediately after TUN start ({status})")
            } else {
                format!("sing-box exited immediately after TUN start ({status}): {stderr_note}")
            };
            return NetworkHelperReplyV2::refused(NetworkHelperRefusalCode::AnchorInvalid, detail);
        }

        if !self.fixture {
            let was_armed = self.kill_switch.is_armed();
            let rules = plan_rules(bypass_ips, enable_ipv6, true);
            if let Err(detail) = self.kill_switch.arm(profile_id, profile_revision, rules) {
                let _ = child.kill();
                let _ = child.wait();
                delete_tun_interface_fallback(TUN_INTERFACE_NAME);
                self.remove_state_files();
                // Never lift a kill switch that was already protecting the host; only
                // roll back rules this attempt added to an unprotected host.
                if !was_armed {
                    let _ = self.kill_switch.disarm();
                }
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    format!("{detail}; whole-device TUN was not started"),
                );
            }
        }

        let dns_note = if !self.fixture {
            if configure_systemd_resolved(TUN_INTERFACE_NAME) {
                "DNS routed via roxi0."
            } else {
                "systemd-resolved link DNS not applied."
            }
        } else {
            "fixture mode."
        };

        let ip_note = if enable_ipv6 {
            "IPv4 + IPv6."
        } else {
            "IPv4 only (IPv6 disabled on host)."
        };
        let status_dto = WholeDeviceTunStatusV2Dto {
            active: true,
            interface_up: true,
            interface_name: TUN_INTERFACE_NAME.to_owned(),
            profile_id: record.profile_id.clone(),
            profile_revision: record.profile_revision,
            loopback_port: Some(record.loopback_port),
            route_mode: record.route_mode,
            udp_mode: "rejected_except_dns".to_owned(),
            bypass_count: record.bypass_count,
            detail: format!(
                "Whole-device TUN active (TCP + hijacked DNS; {ip_note}) {dns_note} Kill switch armed."
            ),
            kill_switch_armed: self.kill_switch_armed(),
        };
        *guard = Some(ActiveTun { child, record });
        NetworkHelperReplyV2::WholeDeviceTunStatus(status_dto)
    }

    pub fn stop(&self) -> NetworkHelperReplyV2 {
        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(_) => {
                return NetworkHelperReplyV2::refused(
                    NetworkHelperRefusalCode::AnchorInvalid,
                    "TUN state lock poisoned",
                );
            }
        };
        if let Some(mut active) = guard.take() {
            let ifname = active.record.interface_name.clone();
            let pid = active.record.pid;
            let start_ticks = active.record.start_ticks;
            terminate_verified_pid(pid, start_ticks);
            let _ = active.child.kill();
            let _ = active.child.wait();
            delete_tun_interface_fallback(&ifname);
            self.remove_state_files();
        } else {
            self.cleanup_stale();
        }
        let still_up = interface_exists(TUN_INTERFACE_NAME);
        if still_up {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ForeignObjectConflict,
                "roxi0 interface could not be removed",
            );
        }
        // The TUN is gone; lifting the kill switch is the explicit, consented restore
        // of direct internet access.
        if !self.fixture
            && let Err(detail) = self.kill_switch.disarm()
        {
            return NetworkHelperReplyV2::refused(
                NetworkHelperRefusalCode::ForeignObjectConflict,
                detail,
            );
        }
        NetworkHelperReplyV2::WholeDeviceTunStatus(WholeDeviceTunStatusV2Dto::inactive(
            "Whole-device TUN disconnected and cleaned up.",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn config_excludes_rfc1918_and_resolved_bypass_ips_without_credentials() {
        let bypass = [
            IpAddr::V4(Ipv4Addr::new(31, 77, 17, 191)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ];
        let cfg = build_sing_box_tun_config(TUN_INTERFACE_NAME, 37759, &bypass, true);
        let excludes = cfg["inbounds"][0]["route_exclude_address"]
            .as_array()
            .expect("excludes");
        let list: Vec<&str> = excludes.iter().filter_map(Value::as_str).collect();
        assert!(list.contains(&"127.0.0.0/8"));
        assert!(list.contains(&"10.0.0.0/8"));
        assert!(list.contains(&"192.168.0.0/16"));
        assert!(list.contains(&"31.77.17.191/32"));
        assert!(list.contains(&"2001:db8::1/128"));
        // TUN address must not overlap 172.16.0.0/12 exclusion.
        assert_eq!(cfg["inbounds"][0]["address"][0], "198.18.0.1/30");
        assert_eq!(cfg["inbounds"][0]["address"][1], "fdfe:dcba:9876::1/126");
        assert_eq!(
            cfg["inbounds"][0]["iproute2_table_index"],
            SING_BOX_TABLE_INDEX
        );
        assert_eq!(
            cfg["inbounds"][0]["iproute2_rule_index"],
            SING_BOX_RULE_INDEX
        );
        assert_eq!(cfg["outbounds"][0]["server"], "127.0.0.1");
        assert_eq!(cfg["outbounds"][0]["server_port"], 37759);
        let serialized = serde_json::to_string(&cfg).expect("json");
        assert!(!serialized.contains("password"));
        assert!(!serialized.contains("username"));

        let v4_cfg = build_sing_box_tun_config(TUN_INTERFACE_NAME, 37759, &bypass, false);
        assert_eq!(v4_cfg["inbounds"][0]["address"], json!(["198.18.0.1/30"]));
        let v4_excludes: Vec<&str> = v4_cfg["inbounds"][0]["route_exclude_address"]
            .as_array()
            .expect("v4 excludes")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(v4_excludes.contains(&"31.77.17.191/32"));
        assert!(!v4_excludes.iter().any(|c| c.contains(':')));
    }

    #[test]
    fn validation_rejects_empty_loopback_and_unspecified_bypass_ips() {
        let ok = IpAddr::V4(Ipv4Addr::new(31, 77, 17, 191));
        assert!(validate_start_params("prof-1", 1, 37759, &[ok]).is_ok());
        assert!(validate_start_params("", 1, 37759, &[ok]).is_err());
        assert!(validate_start_params("prof-1", 0, 37759, &[ok]).is_err());
        assert!(validate_start_params("prof-1", 1, 0, &[ok]).is_err());
        assert!(validate_start_params("prof-1", 1, 37759, &[]).is_err());
        assert!(
            validate_start_params("prof-1", 1, 37759, &[IpAddr::V4(Ipv4Addr::UNSPECIFIED)])
                .is_err()
        );
        assert!(
            validate_start_params("prof-1", 1, 37759, &[IpAddr::V4(Ipv4Addr::LOCALHOST)]).is_err()
        );
    }

    #[test]
    fn generated_config_passes_installed_sing_box_check_when_available() {
        if !Path::new(SING_BOX_BINARY).exists() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("tun.json");
        let bypass = [IpAddr::V4(Ipv4Addr::new(31, 77, 17, 191))];
        let cfg = build_sing_box_tun_config(TUN_INTERFACE_NAME, 37759, &bypass, ipv6_enabled());
        fs::write(&cfg_path, serde_json::to_vec(&cfg).expect("json")).expect("write");
        let status = Command::new(SING_BOX_BINARY)
            .args(["check", "-c"])
            .arg(&cfg_path)
            .status()
            .expect("run sing-box check");
        assert!(status.success());
    }
}
