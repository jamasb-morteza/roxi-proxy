//! Fail-closed kill switch for whole-device TUN routing.
//!
//! Installs a small, helper-owned set of kernel policy rules *below* sing-box's own
//! rules (`SING_BOX_RULE_INDEX`). While sing-box is alive its rules route traffic into
//! `roxi0` first, so these rules are never reached. If sing-box crashes, is killed, or
//! removes its rules, traffic falls through to these rules: local networks and the
//! resolved upstream server stay reachable (so the tunnel can recover) and everything
//! else becomes `unreachable` instead of silently leaking over the physical uplink.
//!
//! Rules are kernel state: they survive a helper crash and are only removed by an
//! explicit disconnect, a graceful helper shutdown, or a reboot (the `boot_id` in the
//! private `0600` record detects the latter). Only rules recorded by this module are
//! ever deleted; foreign rules at other priorities are never touched.
use crate::handlers::privileged_service::trusted_executable_at;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

/// Dedicated sing-box policy-routing indexes, distinct from sing-box defaults
/// (`9000`/`2022`) so another sing-box/Throne TUN on the host cannot collide.
pub const SING_BOX_TABLE_INDEX: u32 = 2027;
pub const SING_BOX_RULE_INDEX: u32 = 9100;

const PRIO_DNS_BLOCK_UDP: u32 = 9390;
const PRIO_DNS_BLOCK_TCP: u32 = 9391;
const PRIO_ALLOW_LOCAL: u32 = 9400;
const PRIO_ALLOW_UPSTREAM: u32 = 9410;
const PRIO_BLOCK_ALL: u32 = 9499;
const RECORD_FILE: &str = "whole-device-kill-switch.json";
const IP_BINARY: &str = "/usr/bin/ip";

/// Local destinations that stay reachable while the kill switch blocks traffic.
/// The tunnel subnet is required so sing-box can validate its route next hops.
const LOCAL_ALLOW_V4: &[&str] = &[
    "198.18.0.0/30",
    "10.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];
const LOCAL_ALLOW_V6: &[&str] = &["fdfe:dcba:9876::/126", "fc00::/7", "fe80::/10"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillRule {
    pub ipv6: bool,
    pub selector: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchRecord {
    pub boot_id: String,
    pub profile_id: String,
    pub profile_revision: u64,
    pub rules: Vec<KillRule>,
}

fn rule(ipv6: bool, parts: &[&str]) -> KillRule {
    KillRule {
        ipv6,
        selector: parts.iter().map(|p| (*p).to_owned()).collect(),
    }
}

/// Pure rule planner. Inputs are validated `IpAddr`s and static CIDRs only.
pub fn plan_rules(bypass_ips: &[IpAddr], enable_ipv6: bool, block_dns: bool) -> Vec<KillRule> {
    let mut rules = Vec::new();
    let families: &[bool] = if enable_ipv6 {
        &[false, true]
    } else {
        &[false]
    };
    for &v6 in families {
        if block_dns {
            let udp = PRIO_DNS_BLOCK_UDP.to_string();
            let tcp = PRIO_DNS_BLOCK_TCP.to_string();
            rules.push(rule(
                v6,
                &[
                    "priority",
                    &udp,
                    "ipproto",
                    "udp",
                    "dport",
                    "53",
                    "unreachable",
                ],
            ));
            rules.push(rule(
                v6,
                &[
                    "priority",
                    &tcp,
                    "ipproto",
                    "tcp",
                    "dport",
                    "53",
                    "unreachable",
                ],
            ));
        }
        let local = PRIO_ALLOW_LOCAL.to_string();
        for cidr in if v6 { LOCAL_ALLOW_V6 } else { LOCAL_ALLOW_V4 } {
            rules.push(rule(
                v6,
                &["priority", &local, "to", cidr, "lookup", "main"],
            ));
        }
        let upstream = PRIO_ALLOW_UPSTREAM.to_string();
        for ip in bypass_ips.iter().filter(|ip| ip.is_ipv6() == v6) {
            let cidr = if v6 {
                format!("{ip}/128")
            } else {
                format!("{ip}/32")
            };
            rules.push(rule(
                v6,
                &["priority", &upstream, "to", &cidr, "lookup", "main"],
            ));
        }
        let block = PRIO_BLOCK_ALL.to_string();
        rules.push(rule(v6, &["priority", &block, "unreachable"]));
    }
    rules
}

fn read_boot_id() -> Option<String> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let cleaned = raw.trim().replace('-', "").to_ascii_lowercase();
    (cleaned.len() == 32 && cleaned.bytes().all(|b| b.is_ascii_hexdigit())).then_some(cleaned)
}

fn run_ip_rule(action: &str, rule: &KillRule) -> bool {
    let ip = Path::new(IP_BINARY);
    if !trusted_executable_at(ip, Path::new("/"), 0) {
        return false;
    }
    Command::new(ip)
        .arg(if rule.ipv6 { "-6" } else { "-4" })
        .args(["rule", action])
        .args(&rule.selector)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn block_rule_present(ipv6: bool) -> bool {
    let ip = Path::new(IP_BINARY);
    if !trusted_executable_at(ip, Path::new("/"), 0) {
        return false;
    }
    Command::new(ip)
        .arg(if ipv6 { "-6" } else { "-4" })
        .args(["rule", "show", "priority", &PRIO_BLOCK_ALL.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("unreachable"))
}

pub struct KillSwitch {
    state_dir: PathBuf,
}

impl KillSwitch {
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    fn record_path(&self) -> PathBuf {
        self.state_dir.join(RECORD_FILE)
    }

    fn write_record(&self, record: &KillSwitchRecord) -> Result<(), &'static str> {
        let path = self.record_path();
        let tmp = path.with_extension("tmp");
        let _ = fs::remove_file(&tmp);
        let bytes =
            serde_json::to_vec_pretty(record).map_err(|_| "failed to encode kill switch record")?;
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| "failed to create kill switch record")?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "failed to restrict kill switch record")?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| "failed to flush kill switch record")?;
        drop(file);
        fs::rename(&tmp, &path).map_err(|_| "failed to commit kill switch record")
    }

    /// Returns the current-boot record; a record from a previous boot is stale
    /// (kernel rules do not survive reboot) and is removed.
    pub fn record(&self) -> Option<KillSwitchRecord> {
        let path = self.record_path();
        let meta = fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 || meta.len() > 65_536 {
            return None;
        }
        let rec: KillSwitchRecord = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
        if read_boot_id().as_deref() != Some(rec.boot_id.as_str()) {
            let _ = fs::remove_file(&path);
            return None;
        }
        Some(rec)
    }

    /// Installs `rules` (adding new ones before removing obsolete ones, so there is
    /// never an unprotected gap) and persists the exact installed set.
    pub fn arm(
        &self,
        profile_id: &str,
        profile_revision: u64,
        rules: Vec<KillRule>,
    ) -> Result<(), &'static str> {
        let boot_id = read_boot_id().ok_or("kernel boot id unavailable")?;
        let previous = self.record().map(|r| r.rules).unwrap_or_default();
        let to_add: Vec<&KillRule> = rules.iter().filter(|r| !previous.contains(r)).collect();
        let to_del: Vec<&KillRule> = previous.iter().filter(|r| !rules.contains(r)).collect();

        // Record the union first so a crash mid-way never orphans an installed rule.
        let mut union = previous.clone();
        union.extend(to_add.iter().map(|r| (*r).clone()));
        self.write_record(&KillSwitchRecord {
            boot_id: boot_id.clone(),
            profile_id: profile_id.to_owned(),
            profile_revision,
            rules: union,
        })?;
        for r in &to_add {
            if !run_ip_rule("add", r) {
                return Err("failed to install kill switch rule");
            }
        }
        for r in &to_del {
            let _ = run_ip_rule("del", r);
        }
        self.write_record(&KillSwitchRecord {
            boot_id,
            profile_id: profile_id.to_owned(),
            profile_revision,
            rules,
        })
    }

    /// Removes exactly the recorded rules and verifies the block rule is gone.
    pub fn disarm(&self) -> Result<(), &'static str> {
        let Some(record) = self.record() else {
            let _ = fs::remove_file(self.record_path());
            return Ok(());
        };
        for r in record.rules.iter().rev() {
            // Repeat in case an interrupted arm left a duplicate of the same rule.
            for _ in 0..4 {
                if !run_ip_rule("del", r) {
                    break;
                }
            }
        }
        let families = record.rules.iter().map(|r| r.ipv6).collect::<Vec<_>>();
        if families.iter().any(|&v6| block_rule_present(v6)) {
            return Err("kill switch block rule could not be removed");
        }
        fs::remove_file(self.record_path()).map_err(|_| "failed to remove kill switch record")
    }

    pub fn is_armed(&self) -> bool {
        self.record().is_some()
    }

    pub fn record_path_for_tests(&self) -> &Path {
        &self.state_dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn selectors(rules: &[KillRule], v6: bool) -> Vec<String> {
        rules
            .iter()
            .filter(|r| r.ipv6 == v6)
            .map(|r| r.selector.join(" "))
            .collect()
    }

    #[test]
    fn plan_keeps_local_and_upstream_reachable_and_blocks_everything_else_last() {
        let bypass = [
            IpAddr::V4(Ipv4Addr::new(87, 107, 165, 106)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
        ];
        let rules = plan_rules(&bypass, false, true);
        assert!(
            rules.iter().all(|r| !r.ipv6),
            "IPv6 rules only when enabled"
        );
        let v4 = selectors(&rules, false);
        assert_eq!(
            v4.first().unwrap(),
            "priority 9390 ipproto udp dport 53 unreachable"
        );
        assert!(v4.contains(&"priority 9400 to 198.18.0.0/30 lookup main".to_owned()));
        assert!(v4.contains(&"priority 9400 to 10.0.0.0/8 lookup main".to_owned()));
        assert!(v4.contains(&"priority 9410 to 87.107.165.106/32 lookup main".to_owned()));
        assert_eq!(v4.last().unwrap(), "priority 9499 unreachable");

        let dual = plan_rules(&bypass, true, false);
        let v6 = selectors(&dual, true);
        assert!(v6.contains(&"priority 9410 to 2001:db8::7/128 lookup main".to_owned()));
        assert_eq!(v6.last().unwrap(), "priority 9499 unreachable");
        assert!(!v6.iter().any(|s| s.contains("dport 53")));
    }

    #[test]
    fn kill_switch_priorities_sit_below_sing_box_rules() {
        // sing-box installs rules at SING_BOX_RULE_INDEX..=SING_BOX_RULE_INDEX + 10.
        const {
            assert!(SING_BOX_RULE_INDEX + 10 < PRIO_DNS_BLOCK_UDP);
            assert!(PRIO_DNS_BLOCK_TCP < PRIO_ALLOW_LOCAL);
            assert!(PRIO_ALLOW_UPSTREAM < PRIO_BLOCK_ALL);
            assert!(PRIO_BLOCK_ALL < 32766); // must precede the main table rule
        }
    }

    #[test]
    fn stale_or_unsafe_record_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let ks = KillSwitch::new(dir.path().to_path_buf());
        assert!(ks.record().is_none());
        let stale = KillSwitchRecord {
            boot_id: "0".repeat(32),
            profile_id: "p".into(),
            profile_revision: 1,
            rules: plan_rules(&[IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))], false, false),
        };
        ks.write_record(&stale).unwrap();
        assert!(ks.record().is_none(), "record from another boot is stale");
        assert!(!dir.path().join(RECORD_FILE).exists());
        assert!(ks.disarm().is_ok());
        let _ = ks.record_path_for_tests();
    }
}
