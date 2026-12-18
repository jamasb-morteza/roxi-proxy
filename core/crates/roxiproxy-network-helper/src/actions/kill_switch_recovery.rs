use crate::{
    actions::native_fixture_launcher::check_fixture_context,
    adapters::{
        host_attestation::boot_id,
        multi_scope_ledger,
        multi_scope_router::{MultiScopeRouter, summary_from_plan},
    },
    dto::{
        CrashRecoveryReportDto, KernelScopeCountersDto, KillSwitchStatusDto,
        MultiScopeRoutingSummaryDto,
    },
    models::{
        KillSwitchTrigger, MULTI_SCOPE_LEDGER_VERSION, MultiScopeLedgerRecord,
        MultiScopeRoutingPlan, ScopeRoutingState,
    },
};
use std::{collections::BTreeMap, path::Path};

pub fn apply_managed_multi_scope_fixture(
    state_dir: &Path,
    plan: MultiScopeRoutingPlan,
) -> Result<(MultiScopeRouter, MultiScopeRoutingSummaryDto), String> {
    check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
    plan.validate().map_err(str::to_owned)?;
    let boot = boot_id().map_err(|_| "failed to read kernel boot_id".to_owned())?;

    let record = MultiScopeLedgerRecord {
        version: MULTI_SCOPE_LEDGER_VERSION,
        boot_id: boot,
        plan: plan.clone(),
        quarantined: false,
        last_trigger: None,
    };
    multi_scope_ledger::save(state_dir, &record)?;

    let summary = summary_from_plan(&plan);
    match MultiScopeRouter::apply_fixture(plan) {
        Ok(router) => Ok((router, summary)),
        Err(err) => {
            let _ = multi_scope_ledger::remove(state_dir);
            Err(err)
        }
    }
}

pub fn read_multi_scope_counters_fixture(
    router: &MultiScopeRouter,
) -> Result<BTreeMap<String, KernelScopeCountersDto>, String> {
    let raw = router.read_scope_counters()?;
    Ok(raw
        .into_iter()
        .map(|(scope_id, counters)| {
            (
                scope_id.clone(),
                KernelScopeCountersDto {
                    scope_id,
                    egress_packets: counters.egress_packets,
                    egress_bytes: counters.egress_bytes,
                    dropped_packets: counters.dropped_packets,
                    dropped_bytes: counters.dropped_bytes,
                    scope_attributed: true,
                },
            )
        })
        .collect())
}

pub fn engage_kill_switch_fixture(
    state_dir: &Path,
    router: &mut MultiScopeRouter,
    scope_id: &str,
    trigger: KillSwitchTrigger,
) -> Result<KillSwitchStatusDto, String> {
    check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
    let mut record = multi_scope_ledger::load(state_dir)?;
    let boot = boot_id().map_err(|_| "failed to read kernel boot_id".to_owned())?;
    if record.boot_id != boot {
        return Err("ledger boot_id mismatch during live kill switch".to_owned());
    }

    router.revoke_scope(scope_id)?;
    record.plan = router.plan().clone();
    record.last_trigger = Some(trigger);
    multi_scope_ledger::save(state_dir, &record)?;

    let summary = router.summary();
    Ok(KillSwitchStatusDto {
        scope_id: scope_id.to_owned(),
        trigger,
        active_scope_count: summary.active_scope_count,
        revoked_scope_count: summary.revoked_scope_count,
        whole_device_enabled: summary.whole_device_enabled,
        fixture_only: true,
        execution_authorized: false,
    })
}

pub fn reconcile_controller_crash_fixture(
    state_dir: &Path,
) -> Result<CrashRecoveryReportDto, String> {
    check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
    let mut record = multi_scope_ledger::load(state_dir)?;
    let current_boot = boot_id().map_err(|_| "failed to read kernel boot_id".to_owned())?;
    if record.boot_id != current_boot {
        multi_scope_ledger::remove(state_dir)?;
        return Ok(CrashRecoveryReportDto {
            table_name: record.plan.table_name,
            marker: record.plan.marker,
            prior_boot_retired: true,
            quarantined_scope_count: 0,
            released: true,
            fixture_only: true,
            execution_authorized: false,
        });
    }

    let quarantined_plan =
        MultiScopeRouter::quarantine_all_for_crash_recovery_fixture(&record.plan)?;
    let quarantined_scope_count = quarantined_plan
        .scopes
        .iter()
        .filter(|s| s.state == ScopeRoutingState::RevokedFailClosed)
        .count();
    record.plan = quarantined_plan;
    record.quarantined = true;
    record.last_trigger = Some(KillSwitchTrigger::ControllerCrashRecovery);
    multi_scope_ledger::save(state_dir, &record)?;

    Ok(CrashRecoveryReportDto {
        table_name: record.plan.table_name,
        marker: record.plan.marker,
        prior_boot_retired: false,
        quarantined_scope_count,
        released: false,
        fixture_only: true,
        execution_authorized: false,
    })
}

pub fn release_reconciled_fixture(state_dir: &Path) -> Result<CrashRecoveryReportDto, String> {
    check_fixture_context().map_err(|_| "not inside isolated fixture context".to_owned())?;
    let record = multi_scope_ledger::load(state_dir)?;
    let current_boot = boot_id().map_err(|_| "failed to read kernel boot_id".to_owned())?;
    if record.boot_id != current_boot {
        multi_scope_ledger::remove(state_dir)?;
        return Ok(CrashRecoveryReportDto {
            table_name: record.plan.table_name,
            marker: record.plan.marker,
            prior_boot_retired: true,
            quarantined_scope_count: 0,
            released: true,
            fixture_only: true,
            execution_authorized: false,
        });
    }
    if !record.quarantined {
        return Err(
            "cannot release unquarantined controller crash ledger before reconciliation".to_owned(),
        );
    }

    MultiScopeRouter::release_quarantined_fixture(&record.plan)?;
    let quarantined_scope_count = record
        .plan
        .scopes
        .iter()
        .filter(|s| s.state == ScopeRoutingState::RevokedFailClosed)
        .count();
    multi_scope_ledger::remove(state_dir)?;

    Ok(CrashRecoveryReportDto {
        table_name: record.plan.table_name,
        marker: record.plan.marker,
        prior_boot_retired: false,
        quarantined_scope_count,
        released: true,
        fixture_only: true,
        execution_authorized: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::multi_scope_router::parse_scope_counters_json;
    use crate::models::{EngineBypassSpec, LanBypassSpec, ScopeTrafficCaps, ScopedRouteEntry};
    use serde_json::json;
    use std::{
        fs,
        net::{Ipv4Addr, Ipv6Addr},
        os::unix::fs::PermissionsExt,
    };

    fn sample_plan(table_name: &str, marker: &str) -> MultiScopeRoutingPlan {
        MultiScopeRoutingPlan {
            table_name: table_name.to_owned(),
            marker: marker.to_owned(),
            engine_bypass: EngineBypassSpec {
                cgroup_rel_path: "user.slice/run-test.scope/engine_cg".to_owned(),
                egress_ifname: "rp_dir".to_owned(),
                ipv4_gateway: Ipv4Addr::new(198, 18, 10, 2),
                ipv6_gateway: "2001:db8:10::2".parse::<Ipv6Addr>().unwrap(),
                fwmark: 0x1001,
                table_id: 40001,
                priority: 15001,
            },
            lan_bypass: Some(LanBypassSpec {
                egress_ifname: "rp_lan".to_owned(),
                ipv4_cidr: "192.168.250.0/24".to_owned(),
                ipv6_cidr: "fd12:3456:789a::/64".to_owned(),
            }),
            scopes: vec![
                ScopedRouteEntry {
                    scope_id: "group-b".to_owned(),
                    cgroup_rel_path: Some("user.slice/run-test.scope/group_b_cg".to_owned()),
                    egress_ifname: "rp_p2".to_owned(),
                    ipv4_gateway: Some(Ipv4Addr::new(198, 18, 12, 2)),
                    ipv6_gateway: None,
                    fwmark: 0x1003,
                    table_id: 40003,
                    priority: 15003,
                    caps: ScopeTrafficCaps {
                        ipv4: true,
                        ipv6: false,
                        tcp: true,
                        udp: false,
                        quic: false,
                        dns: true,
                    },
                    state: ScopeRoutingState::Active,
                    is_whole_device: false,
                },
                ScopedRouteEntry {
                    scope_id: "app-a".to_owned(),
                    cgroup_rel_path: Some("user.slice/run-test.scope/app_a_cg".to_owned()),
                    egress_ifname: "rp_p1".to_owned(),
                    ipv4_gateway: Some(Ipv4Addr::new(198, 18, 11, 2)),
                    ipv6_gateway: Some("2001:db8:11::2".parse::<Ipv6Addr>().unwrap()),
                    fwmark: 0x1002,
                    table_id: 40002,
                    priority: 15002,
                    caps: ScopeTrafficCaps::ALL,
                    state: ScopeRoutingState::Active,
                    is_whole_device: false,
                },
                ScopedRouteEntry {
                    scope_id: "whole-device".to_owned(),
                    cgroup_rel_path: None,
                    egress_ifname: "rp_wd".to_owned(),
                    ipv4_gateway: Some(Ipv4Addr::new(198, 18, 13, 2)),
                    ipv6_gateway: Some("2001:db8:13::2".parse::<Ipv6Addr>().unwrap()),
                    fwmark: 0x1004,
                    table_id: 40004,
                    priority: 15004,
                    caps: ScopeTrafficCaps {
                        quic: false,
                        ..ScopeTrafficCaps::ALL
                    },
                    state: ScopeRoutingState::Active,
                    is_whole_device: true,
                },
            ],
        }
    }

    #[test]
    fn parse_scope_counters_json_separates_per_scope_egress_and_drops() {
        let snapshot = json!({
            "nftables": [
                {"metainfo": {"version": "1.1.7"}},
                {"rule": {"comment": "rp:accept:app-a", "expr": [{"counter": {"packets": 4, "bytes": 320}}]}},
                {"rule": {"comment": "rp:drop:group-b", "expr": [{"counter": {"packets": 2, "bytes": 128}}]}},
                {"rule": {"comment": "rp:drop:group-b", "expr": [{"counter": {"packets": 1, "bytes": 64}}]}},
                {"rule": {"comment": "rp:accept:group-b", "expr": [{"counter": {"packets": 5, "bytes": 400}}]}},
                {"rule": {"comment": "rp:accept:whole-device", "expr": [{"counter": {"packets": 0, "bytes": 0}}]}},
                {"rule": {"comment": "rp:egress:engine", "expr": [{"counter": {"packets": 7, "bytes": 700}}]}},
                {"rule": {"comment": "rp:egress:app-a", "expr": [{"counter": {"packets": 4, "bytes": 320}}]}},
                {"rule": {"comment": "rp:egress:group-b", "expr": [{"counter": {"packets": 5, "bytes": 400}}]}}
            ]
        });

        let parsed = parse_scope_counters_json(&snapshot).unwrap();
        assert_eq!(parsed["app-a"].egress_packets, 4);
        assert_eq!(parsed["app-a"].egress_bytes, 320);
        assert_eq!(parsed["app-a"].dropped_packets, 0);

        assert_eq!(parsed["group-b"].egress_packets, 5);
        assert_eq!(parsed["group-b"].dropped_packets, 3);
        assert_eq!(parsed["group-b"].dropped_bytes, 192);

        assert_eq!(parsed["whole-device"].egress_packets, 0);
        assert_eq!(parsed["engine"].egress_packets, 7);
    }

    #[test]
    fn ledger_detects_tampering_symlinks_hardlinks_and_non_fixture_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

        let plan = sample_plan("rp_ks_unit", "rp-ks:unit");
        assert!(apply_managed_multi_scope_fixture(&state, plan.clone()).is_err());
        assert!(reconcile_controller_crash_fixture(&state).is_err());
        assert!(release_reconciled_fixture(&state).is_err());

        let record = MultiScopeLedgerRecord {
            version: MULTI_SCOPE_LEDGER_VERSION,
            boot_id: [0x11; 16],
            plan,
            quarantined: false,
            last_trigger: None,
        };
        multi_scope_ledger::save(&state, &record).unwrap();
        assert_eq!(multi_scope_ledger::load(&state).unwrap(), record);

        // Tampering payload invalidates checksum.
        let file_path = state.join("multi-scope-ledger.json");
        let original = fs::read_to_string(&file_path).unwrap();
        fs::write(
            &file_path,
            original.replace("\"quarantined\":false", "\"quarantined\":true"),
        )
        .unwrap();
        assert!(multi_scope_ledger::load(&state).is_err());

        // Restore clean record, then verify hardlink refusal (`nlink == 2`).
        fs::remove_file(&file_path).unwrap();
        multi_scope_ledger::save(&state, &record).unwrap();
        let link_path = state.join("hardlink.json");
        fs::hard_link(&file_path, &link_path).unwrap();
        assert!(multi_scope_ledger::load(&state).is_err());
        fs::remove_file(&link_path).unwrap();

        // Symlink ledger refusal.
        fs::remove_file(&file_path).unwrap();
        let target = dir.path().join("decoy.json");
        fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, &file_path).unwrap();
        assert!(multi_scope_ledger::load(&state).is_err());
    }

    #[test]
    #[ignore = "internal child controller fixture invoked by actual_observability_counters_kill_switch_leak_prevention_and_sigkill_recovery"]
    fn qa_kill_switch_controller_child() {
        use std::io::Write;
        let Ok(state_str) = std::env::var("ROXI_QA_KS_STATE_DIR") else {
            return;
        };
        let Ok(plan_str) = std::env::var("ROXI_QA_KS_PLAN_FILE") else {
            return;
        };
        let raw = fs::read(&plan_str).unwrap();
        let plan: MultiScopeRoutingPlan = serde_json::from_slice(&raw).unwrap();
        let (_router, _summary) =
            apply_managed_multi_scope_fixture(Path::new(&state_str), plan).unwrap();
        println!("READY");
        let _ = std::io::stdout().flush();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }

    #[test]
    #[ignore = "requires isolated mapped user/network/mount namespace and delegated cgroup v2 scope"]
    fn actual_observability_counters_kill_switch_leak_prevention_and_sigkill_recovery() {
        use crate::adapters::{
            host_attestation::{PinnedNetwork, identity, ns_identity},
            provisioned_namespace::ProvisionedNamespace,
        };
        use roxiproxy_core::providers::{
            actions::{classify_and_redact_route_failure, evaluate_observability_report},
            models::{
                ExactProbeEvidence, KillSwitchScopeKind, RouteFailureCode, RouteFailureDomain,
                RouteObservabilityState, ScopeCounters, ScopeObservabilityInput,
            },
        };
        use std::{
            fs::File,
            io::{BufRead, BufReader, Write},
            process::{Child, Command, Stdio},
            thread,
            time::{Duration, Instant},
        };

        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        struct CgroupDirGuard(std::path::PathBuf);
        impl Drop for CgroupDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir(&self.0);
            }
        }

        const PEER_SCRIPT: &str = r#"
import os, selectors, socket, sys

tag, stat_path = sys.argv[1], sys.argv[2]
bind_specs = sys.argv[3:]
sel = selectors.DefaultSelector()
count = 0

def bump():
    global count
    count += 1
    tmp = stat_path + ".tmp"
    with open(tmp, "w") as f:
        f.write(str(count))
    os.replace(tmp, stat_path)

with open(stat_path, "w") as f:
    f.write("0")

sockets = []
for entry in bind_specs:
    ip_str, port_s, proto_mode = entry.split("@")
    port = int(port_s)
    fam = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
    kinds = []
    if "tcp" in proto_mode:
        kinds.append(socket.SOCK_STREAM)
    if "udp" in proto_mode:
        kinds.append(socket.SOCK_DGRAM)
    for kind in kinds:
        s = socket.socket(fam, kind)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip_str, port))
        if kind == socket.SOCK_STREAM:
            s.listen(16)
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ, (fam, kind, port))
        sockets.append(s)

sys.stdout.write("READY\n")
sys.stdout.flush()

while True:
    for key, _ in sel.select(timeout=0.5):
        fam, kind, port = key.data
        if kind == socket.SOCK_STREAM:
            try:
                conn, _ = key.fileobj.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(0.5)
                try:
                    data = conn.recv(256)
                except OSError:
                    data = b""
                if data:
                    bump()
                    proto = "tcp6" if fam == socket.AF_INET6 else "tcp4"
                    try:
                        conn.sendall(f"{tag}:{proto}:{port}".encode())
                    except OSError:
                        pass
        else:
            try:
                data, peer = key.fileobj.recvfrom(256)
            except OSError:
                continue
            if data:
                bump()
                proto = "udp6" if fam == socket.AF_INET6 else "udp4"
                try:
                    key.fileobj.sendto(f"{tag}:{proto}:{port}".encode(), peer)
                except OSError:
                    pass
"#;

        const PROBE_SCRIPT: &str = r#"
import socket, sys
fam_s, proto, host, port_s = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
fam = socket.AF_INET6 if fam_s == "6" else socket.AF_INET
kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
with socket.socket(fam, kind) as s:
    s.settimeout(0.35)
    try:
        if kind == socket.SOCK_STREAM:
            s.connect((host, int(port_s)))
            s.sendall(b"probe")
            data = s.recv(128)
        else:
            s.sendto(b"probe", (host, int(port_s)))
            data, _ = s.recvfrom(128)
    except (TimeoutError, OSError):
        sys.exit(42)
    if not data:
        sys.exit(42)
    sys.stdout.write(data.decode())
"#;

        const PERSISTENT_WORKER_SCRIPT: &str = r#"
import socket, sys
sys.stdout.write("WORKER_READY\n")
sys.stdout.flush()
for line in sys.stdin:
    parts = line.strip().split()
    if not parts:
        continue
    if parts[0] == "QUIT":
        break
    fam_s, proto, host, port_s = parts
    fam = socket.AF_INET6 if fam_s == "6" else socket.AF_INET
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    with socket.socket(fam, kind) as s:
        s.settimeout(0.35)
        try:
            if kind == socket.SOCK_STREAM:
                s.connect((host, int(port_s)))
                s.sendall(b"probe")
                data = s.recv(128)
            else:
                s.sendto(b"probe", (host, int(port_s)))
                data, _ = s.recvfrom(128)
            sys.stdout.write((data.decode() if data else "EMPTY") + "\n")
        except (TimeoutError, OSError):
            sys.stdout.write("BLOCKED\n")
        sys.stdout.flush()
"#;

        fn read_count(path: &Path) -> u64 {
            fs::read_to_string(path).unwrap().trim().parse().unwrap()
        }

        fn net_ip(net: &PinnedNetwork, args: &[&str]) {
            let out = net.command("/usr/bin/ip", args, None).unwrap();
            assert!(
                out.status.success(),
                "net_ip {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn peer_ip(pid: u32, args: &[&str]) {
            let pid_s = pid.to_string();
            let mut full = vec!["-t", pid_s.as_str(), "-n", "/usr/bin/ip"];
            full.extend_from_slice(args);
            let out = Command::new("/usr/bin/nsenter")
                .args(&full)
                .env_clear()
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "peer_ip {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn disable_peer_sysctls(pid: u32) {
            let pid_s = pid.to_string();
            let out = Command::new("/usr/bin/nsenter")
                .args([
                    "-t",
                    &pid_s,
                    "-n",
                    "/usr/bin/bash",
                    "-c",
                    "echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad && \
                     echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad && \
                     echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter && \
                     echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter",
                ])
                .env_clear()
                .output()
                .unwrap();
            assert!(out.status.success());
        }

        fn spawn_peer(
            tag: &str,
            stat_path: &Path,
            bind_specs: &[&str],
            outer_net: (u64, u64),
        ) -> (Child, u32) {
            let mut cmd = Command::new("/usr/bin/setpriv");
            cmd.args([
                "--pdeathsig",
                "KILL",
                "/usr/bin/unshare",
                "--net",
                "/usr/bin/bash",
                "-euc",
                "IFS= read -r _; exec \"$@\"",
                "roxiproxy-qa-peer",
                "/usr/bin/python3",
                "-I",
                "-c",
                PEER_SCRIPT,
                tag,
                stat_path.to_str().unwrap(),
            ])
            .args(bind_specs)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let pid = child.id();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                assert!(Instant::now() < deadline, "peer {tag} netns did not appear");
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("peer {tag} exited early before gate with {status}");
                }
                if let Ok(ns) = ns_identity(Path::new(&format!("/proc/{pid}/ns/net")))
                    && ns != outer_net
                {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            (child, pid)
        }

        fn finish_peer_ready(child: &mut Child, tag: &str) {
            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY", "peer {tag} failed READY");
            drop(reader);
        }

        fn spawn_local_lo_responder(stat_path: &Path) -> Child {
            let mut cmd = Command::new("/usr/bin/setpriv");
            cmd.args([
                "--pdeathsig",
                "KILL",
                "/usr/bin/python3",
                "-I",
                "-c",
                PEER_SCRIPT,
                "LO",
                stat_path.to_str().unwrap(),
                "127.0.0.1@4100@tcp_udp",
                "::1@4100@tcp_udp",
            ])
            .env_clear()
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY");
            drop(reader);
            child
        }

        fn setup_routed_peer(
            net: &PinnedNetwork,
            outer_net: (u64, u64),
            tag: &str,
            stat_path: &Path,
            host_if: &str,
            peer_if: &str,
            subnet_octet: u8,
        ) -> (Child, u32, Ipv4Addr, Ipv6Addr) {
            let v4_host = format!("198.18.{subnet_octet}.1/30");
            let v4_peer_cidr = format!("198.18.{subnet_octet}.2/30");
            let v4_host_ip = format!("198.18.{subnet_octet}.1");
            let v4_peer_gw = Ipv4Addr::new(198, 18, subnet_octet, 2);

            let v6_host = format!("2001:db8:{subnet_octet}::1/64");
            let v6_peer_cidr = format!("2001:db8:{subnet_octet}::2/64");
            let v6_host_ip = format!("2001:db8:{subnet_octet}::1");
            let v6_peer_gw = format!("2001:db8:{subnet_octet}::2")
                .parse::<Ipv6Addr>()
                .unwrap();

            let (mut child, pid) = spawn_peer(
                tag,
                stat_path,
                &[
                    "203.0.113.10@4100@tcp_udp",
                    "203.0.113.10@53@tcp_udp",
                    "203.0.113.10@443@udp",
                    "2001:db8:cafe::10@4100@tcp_udp",
                    "2001:db8:cafe::10@53@tcp_udp",
                    "2001:db8:cafe::10@443@udp",
                ],
                outer_net,
            );
            disable_peer_sysctls(pid);
            let pid_s = pid.to_string();
            net_ip(
                net,
                &[
                    "link", "add", host_if, "type", "veth", "peer", "name", peer_if,
                ],
            );
            net_ip(net, &["link", "set", peer_if, "netns", &pid_s]);
            net_ip(net, &["link", "set", host_if, "up"]);
            net_ip(net, &["addr", "add", &v4_host, "dev", host_if]);
            net_ip(
                net,
                &["-6", "addr", "add", &v6_host, "dev", host_if, "nodad"],
            );

            peer_ip(pid, &["link", "set", "lo", "up"]);
            peer_ip(pid, &["link", "set", peer_if, "up"]);
            peer_ip(pid, &["addr", "add", &v4_peer_cidr, "dev", peer_if]);
            peer_ip(pid, &["addr", "add", "203.0.113.10/32", "dev", "lo"]);
            peer_ip(
                pid,
                &["-6", "addr", "add", &v6_peer_cidr, "dev", peer_if, "nodad"],
            );
            peer_ip(
                pid,
                &[
                    "-6",
                    "addr",
                    "add",
                    "2001:db8:cafe::10/128",
                    "dev",
                    "lo",
                    "nodad",
                ],
            );
            peer_ip(
                pid,
                &[
                    "-4",
                    "route",
                    "replace",
                    "default",
                    "via",
                    &v4_host_ip,
                    "dev",
                    peer_if,
                ],
            );
            peer_ip(
                pid,
                &[
                    "-6",
                    "route",
                    "replace",
                    "default",
                    "via",
                    &v6_host_ip,
                    "dev",
                    peer_if,
                ],
            );
            finish_peer_ready(&mut child, tag);
            (child, pid, v4_peer_gw, v6_peer_gw)
        }

        fn place_in_cgroup(pid: u32, cg: &Path) {
            fs::write(cg.join("cgroup.procs"), pid.to_string()).unwrap();
            let expected_cg = format!(
                "0::/{}",
                cg.strip_prefix("/sys/fs/cgroup").unwrap().display()
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                assert!(
                    Instant::now() < deadline,
                    "process failed to settle in cgroup"
                );
                if fs::read_to_string(format!("/proc/{pid}/cgroup"))
                    .map(|s| s.trim() == expected_cg)
                    .unwrap_or(false)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn run_probe(
            cgroup_dir: Option<&Path>,
            family: &str,
            proto: &str,
            host: &str,
            port: &str,
        ) -> Option<String> {
            let mut cmd = Command::new("/usr/bin/bash");
            cmd.arg("-euc")
                .arg("IFS= read -r _; exec \"$@\"")
                .arg("roxiproxy-qa-probe")
                .args([
                    "/usr/bin/setpriv",
                    "--pdeathsig",
                    "KILL",
                    "--bounding-set=-all",
                    "--inh-caps=-all",
                    "--ambient-caps=-all",
                    "--no-new-privs",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    PROBE_SCRIPT,
                    family,
                    proto,
                    host,
                    port,
                ])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            if let Some(cg) = cgroup_dir {
                place_in_cgroup(child.id(), cg);
            }
            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();
            let out = child.wait_with_output().unwrap();
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                assert_eq!(out.status.code(), Some(42));
                None
            }
        }

        fn spawn_persistent_worker(
            cgroup_dir: &Path,
        ) -> (
            Child,
            std::process::ChildStdin,
            BufReader<std::process::ChildStdout>,
        ) {
            let mut cmd = Command::new("/usr/bin/bash");
            cmd.arg("-euc")
                .arg("IFS= read -r _; exec \"$@\"")
                .arg("roxiproxy-qa-worker")
                .args([
                    "/usr/bin/setpriv",
                    "--pdeathsig",
                    "KILL",
                    "--bounding-set=-all",
                    "--inh-caps=-all",
                    "--ambient-caps=-all",
                    "--no-new-privs",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    PERSISTENT_WORKER_SCRIPT,
                ])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            place_in_cgroup(child.id(), cgroup_dir);
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"GO\n").unwrap();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "WORKER_READY");
            (child, stdin, reader)
        }

        fn worker_probe(
            stdin: &mut std::process::ChildStdin,
            reader: &mut BufReader<std::process::ChildStdout>,
            fam: &str,
            proto: &str,
            host: &str,
            port: &str,
        ) -> String {
            writeln!(stdin, "{fam} {proto} {host} {port}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            line.trim().to_owned()
        }

        check_fixture_context().unwrap();
        let parent_cg = ProvisionedNamespace::fixture_parent().unwrap();
        let net_path = Path::new("/proc/self/ns/net");
        let net = PinnedNetwork::capture(
            File::open(net_path).unwrap(),
            ns_identity(net_path).unwrap(),
            &[],
        )
        .unwrap();
        let outer_net = identity(&net.file).unwrap();

        assert!(
            net.command(
                "/usr/bin/bash",
                &[
                    "-c",
                    "echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad && \
                     echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad && \
                     echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter && \
                     echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter",
                ],
                None,
            )
            .unwrap()
            .status
            .success()
        );
        net_ip(&net, &["link", "set", "lo", "up"]);

        // Foreign table that must remain completely untouched across every scenario.
        assert!(
            net.command(
                "/usr/bin/nft",
                &["-f", "-"],
                Some(
                    "create table inet foreign_keep { comment \"unrelated-host-owner\"; }\n\
                     add chain inet foreign_keep input { type filter hook input priority 10; policy accept; }\n",
                ),
            )
            .unwrap()
            .status
            .success()
        );

        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let dir_stat = dir.path().join("dir.count");
        let p1_stat = dir.path().join("p1.count");
        let p2_stat = dir.path().join("p2.count");
        let wd_stat = dir.path().join("wd.count");
        let lan_stat = dir.path().join("lan.count");
        let lo_stat = dir.path().join("lo.count");

        let (dir_child, _dir_pid, dir_gw4, dir_gw6) =
            setup_routed_peer(&net, outer_net, "DIR", &dir_stat, "rp_dir", "peer_dir", 10);
        let _dir_guard = ChildGuard(dir_child);
        let (p1_child, _p1_pid, p1_gw4, p1_gw6) =
            setup_routed_peer(&net, outer_net, "P1", &p1_stat, "rp_p1", "peer_p1", 11);
        let _p1_guard = ChildGuard(p1_child);
        let (p2_child, _p2_pid, p2_gw4, _p2_gw6) =
            setup_routed_peer(&net, outer_net, "P2", &p2_stat, "rp_p2", "peer_p2", 12);
        let _p2_guard = ChildGuard(p2_child);
        let (wd_child, _wd_pid, wd_gw4, wd_gw6) =
            setup_routed_peer(&net, outer_net, "WD", &wd_stat, "rp_wd", "peer_wd", 13);
        let _wd_guard = ChildGuard(wd_child);

        let (mut lan_child, lan_pid) = spawn_peer(
            "LAN",
            &lan_stat,
            &[
                "192.168.250.2@4100@tcp_udp",
                "fd12:3456:789a::2@4100@tcp_udp",
            ],
            outer_net,
        );
        disable_peer_sysctls(lan_pid);
        let lan_pid_s = lan_pid.to_string();
        net_ip(
            &net,
            &[
                "link", "add", "rp_lan", "type", "veth", "peer", "name", "peer_lan",
            ],
        );
        net_ip(&net, &["link", "set", "peer_lan", "netns", &lan_pid_s]);
        net_ip(&net, &["link", "set", "rp_lan", "up"]);
        net_ip(&net, &["addr", "add", "192.168.250.1/24", "dev", "rp_lan"]);
        net_ip(
            &net,
            &[
                "-6",
                "addr",
                "add",
                "fd12:3456:789a::1/64",
                "dev",
                "rp_lan",
                "nodad",
            ],
        );
        peer_ip(lan_pid, &["link", "set", "lo", "up"]);
        peer_ip(lan_pid, &["link", "set", "peer_lan", "up"]);
        peer_ip(
            lan_pid,
            &["addr", "add", "192.168.250.2/24", "dev", "peer_lan"],
        );
        peer_ip(
            lan_pid,
            &[
                "-6",
                "addr",
                "add",
                "fd12:3456:789a::2/64",
                "dev",
                "peer_lan",
                "nodad",
            ],
        );
        finish_peer_ready(&mut lan_child, "LAN");
        let _lan_guard = ChildGuard(lan_child);
        let _lo_guard = ChildGuard(spawn_local_lo_responder(&lo_stat));

        let dir_gw4_s = dir_gw4.to_string();
        let dir_gw6_s = dir_gw6.to_string();
        net_ip(
            &net,
            &[
                "-4", "route", "replace", "default", "via", &dir_gw4_s, "dev", "rp_dir",
            ],
        );
        net_ip(
            &net,
            &[
                "-6", "route", "replace", "default", "via", &dir_gw6_s, "dev", "rp_dir",
            ],
        );

        let engine_cg = parent_cg.join("ks_engine_cg");
        let app_a_cg = parent_cg.join("ks_app_a_cg");
        let group_b_cg = parent_cg.join("ks_group_b_cg");
        for cg in [&engine_cg, &app_a_cg, &group_b_cg] {
            let _ = fs::remove_dir(cg);
            fs::create_dir(cg).unwrap();
        }
        let _cg_guards = (
            CgroupDirGuard(engine_cg.clone()),
            CgroupDirGuard(app_a_cg.clone()),
            CgroupDirGuard(group_b_cg.clone()),
        );
        let rel = |p: &Path| {
            p.strip_prefix("/sys/fs/cgroup")
                .unwrap()
                .to_string_lossy()
                .into_owned()
        };

        let make_plan = |table_name: &str, marker: &str| MultiScopeRoutingPlan {
            table_name: table_name.to_owned(),
            marker: marker.to_owned(),
            engine_bypass: EngineBypassSpec {
                cgroup_rel_path: rel(&engine_cg),
                egress_ifname: "rp_dir".to_owned(),
                ipv4_gateway: dir_gw4,
                ipv6_gateway: dir_gw6,
                fwmark: 0x2001,
                table_id: 41001,
                priority: 16001,
            },
            lan_bypass: Some(LanBypassSpec {
                egress_ifname: "rp_lan".to_owned(),
                ipv4_cidr: "192.168.250.0/24".to_owned(),
                ipv6_cidr: "fd12:3456:789a::/64".to_owned(),
            }),
            scopes: vec![
                ScopedRouteEntry {
                    scope_id: "group-b".to_owned(),
                    cgroup_rel_path: Some(rel(&group_b_cg)),
                    egress_ifname: "rp_p2".to_owned(),
                    ipv4_gateway: Some(p2_gw4),
                    ipv6_gateway: None,
                    fwmark: 0x2003,
                    table_id: 41003,
                    priority: 16003,
                    caps: ScopeTrafficCaps {
                        ipv4: true,
                        ipv6: false,
                        tcp: true,
                        udp: false,
                        quic: false,
                        dns: true,
                    },
                    state: ScopeRoutingState::Active,
                    is_whole_device: false,
                },
                ScopedRouteEntry {
                    scope_id: "app-a".to_owned(),
                    cgroup_rel_path: Some(rel(&app_a_cg)),
                    egress_ifname: "rp_p1".to_owned(),
                    ipv4_gateway: Some(p1_gw4),
                    ipv6_gateway: Some(p1_gw6),
                    fwmark: 0x2002,
                    table_id: 41002,
                    priority: 16002,
                    caps: ScopeTrafficCaps::ALL,
                    state: ScopeRoutingState::Active,
                    is_whole_device: false,
                },
                ScopedRouteEntry {
                    scope_id: "whole-device".to_owned(),
                    cgroup_rel_path: None,
                    egress_ifname: "rp_wd".to_owned(),
                    ipv4_gateway: Some(wd_gw4),
                    ipv6_gateway: Some(wd_gw6),
                    fwmark: 0x2004,
                    table_id: 41004,
                    priority: 16004,
                    caps: ScopeTrafficCaps {
                        quic: false,
                        ..ScopeTrafficCaps::ALL
                    },
                    state: ScopeRoutingState::Active,
                    is_whole_device: true,
                },
            ],
        };

        let sample_probe = |ok: bool| ExactProbeEvidence {
            profile_id: "0123456789abcdef0123456789abcdef".into(),
            profile_revision: 1,
            destination: "203.0.113.10:4100".into(),
            protocol: "tcp".into(),
            route_verified: ok,
            response_success: ok,
            latency_ms: 4,
            checked_at_ms: 1_700_000_000_000,
        };

        // --- Scenario 1: Configured -> Active -> EffectivelyRouted + per-scope nft counters ---
        let cfg_obs = evaluate_observability_report(
            "app-a".into(),
            KillSwitchScopeKind::Application,
            Some("0123456789abcdef0123456789abcdef".into()),
            Some(1),
            &ScopeObservabilityInput {
                configured: true,
                active: false,
                revision_current: true,
                kill_switch_engaged: false,
                crash_recovery_required: false,
                launch_guard_only: true,
                runtime_kill_switch_enforced: false,
                exact_probe: None,
                counters: None,
                reported_failure: None,
            },
        );
        assert_eq!(cfg_obs.state, RouteObservabilityState::Configured);

        let plan1 = make_plan("rp_ks_qa", "rp-ks:qa-1");
        let (mut router, _) = apply_managed_multi_scope_fixture(&state_dir, plan1).unwrap();

        let c0 = read_multi_scope_counters_fixture(&router).unwrap();
        assert_eq!(c0["app-a"].egress_packets, 0);
        assert_eq!(c0["group-b"].egress_packets, 0);
        assert_eq!(c0["whole-device"].egress_packets, 0);

        // Exact probe verified + zero counter -> DegradedUnverified (inconclusive), NOT EffectivelyRouted.
        let zero_obs = evaluate_observability_report(
            "app-a".into(),
            KillSwitchScopeKind::Application,
            None,
            None,
            &ScopeObservabilityInput {
                configured: true,
                active: true,
                revision_current: true,
                kill_switch_engaged: false,
                crash_recovery_required: false,
                launch_guard_only: false,
                runtime_kill_switch_enforced: true,
                exact_probe: Some(sample_probe(true)),
                counters: Some(ScopeCounters {
                    egress_packets: c0["app-a"].egress_packets,
                    egress_bytes: c0["app-a"].egress_bytes,
                    dropped_packets: c0["app-a"].dropped_packets,
                    dropped_bytes: c0["app-a"].dropped_bytes,
                    leak_packets: 0,
                    scope_attributed: c0["app-a"].scope_attributed,
                }),
                reported_failure: None,
            },
        );
        assert_eq!(zero_obs.state, RouteObservabilityState::DegradedUnverified);

        // Traffic only on group-b proves isolated per-scope egress counter attribution (`app-a` stays 0).
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("P2:tcp4:4100")
        );
        let c1 = read_multi_scope_counters_fixture(&router).unwrap();
        assert!(c1["group-b"].egress_packets > 0 && c1["group-b"].egress_bytes > 0);
        assert_eq!(c1["app-a"].egress_packets, 0);

        // Probe app-a, ambient WD, and engine -> all gain independent egress counters & EffectivelyRouted.
        assert_eq!(
            run_probe(Some(&app_a_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("P1:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("WD:tcp4:4100")
        );
        assert_eq!(
            run_probe(Some(&engine_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("DIR:tcp4:4100")
        );

        let c2 = read_multi_scope_counters_fixture(&router).unwrap();
        assert!(c2["app-a"].egress_packets > 0);
        assert!(c2["whole-device"].egress_packets > 0);
        assert!(c2["engine"].egress_packets > 0);
        for id in ["app-a", "group-b", "whole-device"] {
            let dto = &c2[id];
            let obs = evaluate_observability_report(
                id.into(),
                if id == "group-b" {
                    KillSwitchScopeKind::ApplicationGroup
                } else if id == "whole-device" {
                    KillSwitchScopeKind::WholeDevice
                } else {
                    KillSwitchScopeKind::Application
                },
                None,
                None,
                &ScopeObservabilityInput {
                    configured: true,
                    active: true,
                    revision_current: true,
                    kill_switch_engaged: false,
                    crash_recovery_required: false,
                    launch_guard_only: false,
                    runtime_kill_switch_enforced: true,
                    exact_probe: Some(sample_probe(true)),
                    counters: Some(ScopeCounters {
                        egress_packets: dto.egress_packets,
                        egress_bytes: dto.egress_bytes,
                        dropped_packets: dto.dropped_packets,
                        dropped_bytes: dto.dropped_bytes,
                        leak_packets: 0,
                        scope_attributed: dto.scope_attributed,
                    }),
                    reported_failure: None,
                },
            );
            assert_eq!(obs.state, RouteObservabilityState::EffectivelyRouted);
        }

        // --- Scenario 2: DNS/IPv6 leak prevention + independent failure taxonomy ---
        let p2_b = read_count(&p2_stat);
        let wd_b = read_count(&wd_stat);
        let dir_b = read_count(&dir_stat);
        let drop_b = c2["group-b"].dropped_packets;
        assert_eq!(
            run_probe(Some(&group_b_cg), "6", "tcp", "2001:db8:cafe::10", "4100"),
            None
        );
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "udp", "203.0.113.10", "53"),
            None
        );
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "udp", "203.0.113.10", "443"),
            None
        );
        assert_eq!(read_count(&p2_stat), p2_b);
        assert_eq!(read_count(&wd_stat), wd_b);
        assert_eq!(read_count(&dir_stat), dir_b);
        let c3 = read_multi_scope_counters_fixture(&router).unwrap();
        assert!(c3["group-b"].dropped_packets > drop_b);

        for (domain, code, raw) in [
            (
                RouteFailureDomain::Runtime,
                RouteFailureCode::RuntimeProcessCrashed,
                "engine exited code 1 token=t1",
            ),
            (
                RouteFailureDomain::Auth,
                RouteFailureCode::ProxyAuthRejected,
                "Proxy-Authorization: Basic dXNlcjpwYXNz",
            ),
            (
                RouteFailureDomain::Proxy,
                RouteFailureCode::ProxyConnectRefused,
                "socks5://user:pass@10.0.0.2:1080 connection refused",
            ),
            (
                RouteFailureDomain::DnsTls,
                RouteFailureCode::DnsLeakDetected,
                "unexpected DNS query outside provider",
            ),
            (
                RouteFailureDomain::Route,
                RouteFailureCode::RouteKillSwitchEngaged,
                "app-a kill switch active",
            ),
        ] {
            let f = classify_and_redact_route_failure(domain, code, raw);
            assert_eq!((f.domain, f.code), (domain, code));
            assert!(!f.summary.contains("dXNlcjpwYXNz"));
            assert!(!f.summary.contains("pass"));
        }

        // --- Scenario 3: Runtime Kill Switch (AppA live process -> GroupB -> WholeDevice) ---
        let (worker_child, mut worker_in, mut worker_out) = spawn_persistent_worker(&app_a_cg);
        let _worker_guard = ChildGuard(worker_child);
        assert_eq!(
            worker_probe(
                &mut worker_in,
                &mut worker_out,
                "4",
                "tcp",
                "203.0.113.10",
                "4100"
            ),
            "P1:tcp4:4100"
        );

        let ks_app = engage_kill_switch_fixture(
            &state_dir,
            &mut router,
            "app-a",
            KillSwitchTrigger::ProxyProcessDied,
        )
        .unwrap();
        assert_eq!(ks_app.revoked_scope_count, 1);

        let p1_b = read_count(&p1_stat);
        let wd_b = read_count(&wd_stat);
        let dir_b = read_count(&dir_stat);
        // The ALREADY-RUNNING process inside `app_a_cg` fails closed immediately (Launch Guard != Kill Switch).
        assert_eq!(
            worker_probe(
                &mut worker_in,
                &mut worker_out,
                "4",
                "tcp",
                "203.0.113.10",
                "4100"
            ),
            "BLOCKED"
        );
        assert_eq!(
            worker_probe(
                &mut worker_in,
                &mut worker_out,
                "6",
                "udp",
                "2001:db8:cafe::10",
                "53"
            ),
            "BLOCKED"
        );
        assert_eq!(
            worker_probe(
                &mut worker_in,
                &mut worker_out,
                "4",
                "udp",
                "203.0.113.10",
                "443"
            ),
            "BLOCKED"
        );
        let _ = writeln!(worker_in, "QUIT");
        let _ = worker_in.flush();
        assert_eq!(read_count(&p1_stat), p1_b);
        assert_eq!(read_count(&wd_stat), wd_b);
        assert_eq!(read_count(&dir_stat), dir_b);
        let c4 = read_multi_scope_counters_fixture(&router).unwrap();
        assert!(c4["app-a"].dropped_packets > 0);
        let ks_obs = evaluate_observability_report(
            "app-a".into(),
            KillSwitchScopeKind::Application,
            None,
            None,
            &ScopeObservabilityInput {
                configured: true,
                active: false,
                revision_current: true,
                kill_switch_engaged: true,
                crash_recovery_required: false,
                launch_guard_only: false,
                runtime_kill_switch_enforced: true,
                exact_probe: None,
                counters: Some(ScopeCounters {
                    egress_packets: c4["app-a"].egress_packets,
                    egress_bytes: c4["app-a"].egress_bytes,
                    dropped_packets: c4["app-a"].dropped_packets,
                    dropped_bytes: c4["app-a"].dropped_bytes,
                    leak_packets: 0,
                    scope_attributed: true,
                }),
                reported_failure: Some((
                    RouteFailureDomain::Route,
                    RouteFailureCode::RouteKillSwitchEngaged,
                    "proxy exited cleanly".into(),
                )),
            },
        );
        assert_eq!(ks_obs.state, RouteObservabilityState::BlockedFailClosed);

        // GroupB & WholeDevice remain active until their own kill switches are engaged.
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("P2:tcp4:4100")
        );
        let _ = engage_kill_switch_fixture(
            &state_dir,
            &mut router,
            "group-b",
            KillSwitchTrigger::ExactProbeFailed,
        )
        .unwrap();
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "tcp", "203.0.113.10", "4100"),
            None
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("WD:tcp4:4100")
        );

        let _ = engage_kill_switch_fixture(
            &state_dir,
            &mut router,
            "whole-device",
            KillSwitchTrigger::ManualEmergencyStop,
        )
        .unwrap();
        let wd_b = read_count(&wd_stat);
        let dir_b = read_count(&dir_stat);
        assert_eq!(run_probe(None, "4", "tcp", "203.0.113.10", "4100"), None);
        assert_eq!(run_probe(None, "6", "udp", "2001:db8:cafe::10", "53"), None);
        assert_eq!(read_count(&wd_stat), wd_b);
        assert_eq!(read_count(&dir_stat), dir_b);
        // Engine bypass & loopback still operate!
        assert_eq!(
            run_probe(Some(&engine_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("DIR:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "127.0.0.1", "4100").as_deref(),
            Some("LO:tcp4:4100")
        );

        router.teardown().unwrap();
        multi_scope_ledger::remove(&state_dir).unwrap();

        // --- Scenario 4: Real Controller SIGKILL Crash Recovery & Foreign/Prior-Boot Safety ---
        let crash_state = dir.path().join("crash_state");
        fs::create_dir(&crash_state).unwrap();
        fs::set_permissions(&crash_state, fs::Permissions::from_mode(0o700)).unwrap();
        let crash_plan = make_plan("rp_ks_crash", "rp-ks:crash");
        let plan_file = dir.path().join("crash_plan.json");
        fs::write(&plan_file, serde_json::to_vec(&crash_plan).unwrap()).unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut ctrl = Command::new(exe)
            .args([
                "--exact",
                "actions::kill_switch_recovery::tests::qa_kill_switch_controller_child",
                "--ignored",
                "--nocapture",
            ])
            .env_clear()
            .env(
                "ROXI_QA_PARENT_NET",
                std::env::var("ROXI_QA_PARENT_NET").unwrap(),
            )
            .env(
                "ROXI_QA_PARENT_USER",
                std::env::var("ROXI_QA_PARENT_USER").unwrap(),
            )
            .env(
                "ROXI_QA_PARENT_MOUNT",
                std::env::var("ROXI_QA_PARENT_MOUNT").unwrap(),
            )
            .env("ROXI_QA_KS_STATE_DIR", &crash_state)
            .env("ROXI_QA_KS_PLAN_FILE", &plan_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut reader = BufReader::new(ctrl.stdout.take().unwrap());
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0, "qa_kill_switch_controller_child exited before READY");
                if line.trim() == "READY" {
                    break;
                }
            }
        }

        // Confirm traffic flowing under live controller before SIGKILL.
        assert_eq!(
            run_probe(Some(&app_a_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("P1:tcp4:4100")
        );
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("P2:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("WD:tcp4:4100")
        );

        // Kill controller with SIGKILL!
        ctrl.kill().unwrap();
        let _ = ctrl.wait();

        // Release before quarantine must be refused!
        assert!(release_reconciled_fixture(&crash_state).is_err());

        // Crash recovery reconciles all active scopes to fail-closed quarantine.
        let rec = reconcile_controller_crash_fixture(&crash_state).unwrap();
        assert!(!rec.prior_boot_retired && !rec.released);
        assert_eq!(rec.quarantined_scope_count, 3);

        let p1_b = read_count(&p1_stat);
        let p2_b = read_count(&p2_stat);
        let wd_b = read_count(&wd_stat);
        let dir_b = read_count(&dir_stat);
        assert_eq!(
            run_probe(Some(&app_a_cg), "4", "tcp", "203.0.113.10", "4100"),
            None
        );
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "tcp", "203.0.113.10", "4100"),
            None
        );
        assert_eq!(run_probe(None, "4", "tcp", "203.0.113.10", "4100"), None);
        assert_eq!(read_count(&p1_stat), p1_b);
        assert_eq!(read_count(&p2_stat), p2_b);
        assert_eq!(read_count(&wd_stat), wd_b);
        assert_eq!(read_count(&dir_stat), dir_b);

        // Release quarantined resources and confirm foreign_keep preserved & ledger deleted.
        let rel_res = release_reconciled_fixture(&crash_state).unwrap();
        assert!(rel_res.released);
        assert!(!crash_state.join("multi-scope-ledger.json").exists());

        let tables = net.nft_json(&["list", "tables"]).unwrap();
        let names: Vec<_> = tables["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e.get("table").and_then(|t| t["name"].as_str()))
            .collect();
        assert!(!names.contains(&"rp_ks_crash"));
        assert!(names.contains(&"foreign_keep"));

        // Mismatched-marker foreign table refusal: never modifies or deletes foreign_keep.
        let foreign_state = dir.path().join("foreign_state");
        fs::create_dir(&foreign_state).unwrap();
        fs::set_permissions(&foreign_state, fs::Permissions::from_mode(0o700)).unwrap();
        let boot = crate::adapters::host_attestation::boot_id().unwrap();
        multi_scope_ledger::save(
            &foreign_state,
            &MultiScopeLedgerRecord {
                version: MULTI_SCOPE_LEDGER_VERSION,
                boot_id: boot,
                plan: make_plan("foreign_keep", "forged-marker"),
                quarantined: false,
                last_trigger: None,
            },
        )
        .unwrap();
        assert!(reconcile_controller_crash_fixture(&foreign_state).is_err());

        // Prior-boot ledger retires cleanly without mutating current kernel.
        let prior_state = dir.path().join("prior_state");
        fs::create_dir(&prior_state).unwrap();
        fs::set_permissions(&prior_state, fs::Permissions::from_mode(0o700)).unwrap();
        multi_scope_ledger::save(
            &prior_state,
            &MultiScopeLedgerRecord {
                version: MULTI_SCOPE_LEDGER_VERSION,
                boot_id: [0xaa; 16],
                plan: make_plan("foreign_keep", "forged-marker"),
                quarantined: false,
                last_trigger: None,
            },
        )
        .unwrap();
        let retired = reconcile_controller_crash_fixture(&prior_state).unwrap();
        assert!(retired.prior_boot_retired && retired.released);
        assert!(!prior_state.join("multi-scope-ledger.json").exists());

        let tables_after = net.nft_json(&["list", "tables"]).unwrap();
        assert!(
            tables_after["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e.get("table").and_then(|t| t["name"].as_str()) == Some("foreign_keep"))
        );
    }
}
