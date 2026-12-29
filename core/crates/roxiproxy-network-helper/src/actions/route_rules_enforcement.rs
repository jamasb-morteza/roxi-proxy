use crate::{
    adapters::route_rules_router::{RouteRulesRouter, summary_from_plan},
    dto::RouteRulesEnforcementSummaryDto,
    models::RouteRulesEnforcementPlan,
};

pub fn apply_route_rules_fixture(
    plan: RouteRulesEnforcementPlan,
) -> Result<(RouteRulesRouter, RouteRulesEnforcementSummaryDto), String> {
    let summary = summary_from_plan(&plan);
    let router = RouteRulesRouter::apply_fixture(plan)?;
    Ok((router, summary))
}

pub fn replace_route_rules_fixture(
    router: &mut RouteRulesRouter,
    next: RouteRulesEnforcementPlan,
) -> Result<RouteRulesEnforcementSummaryDto, String> {
    router.replace_rules(next)?;
    Ok(router.summary())
}

pub fn teardown_route_rules_fixture(
    router: RouteRulesRouter,
) -> Result<RouteRulesEnforcementSummaryDto, String> {
    let summary = router.summary();
    router.teardown()?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        adapters::route_rules_router::render_route_rules_nft_script,
        models::{
            CountryBypassSpec, DestinationRuleAction, DestinationRuleEntry, DirectBypassSpec,
            EngineBypassSpec, KernelDnsStrategy, KernelRuleMode, LanBypassSpec,
            MultiScopeRoutingPlan, ScopeRoutingState, ScopeTrafficCaps, ScopedRouteEntry,
        },
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_plan() -> RouteRulesEnforcementPlan {
        RouteRulesEnforcementPlan {
            base: MultiScopeRoutingPlan {
                table_name: "rp_rules_qa".to_owned(),
                marker: "rp-rules:qa-1".to_owned(),
                engine_bypass: EngineBypassSpec {
                    cgroup_rel_path: "user.slice/run-test.scope/engine_cg".to_owned(),
                    egress_ifname: "rp_dir".to_owned(),
                    ipv4_gateway: Ipv4Addr::new(198, 18, 10, 2),
                    ipv6_gateway: "2001:db8:10::2".parse::<Ipv6Addr>().unwrap(),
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
                        scope_id: "app-b".to_owned(),
                        cgroup_rel_path: Some("user.slice/run-test.scope/app_b_cg".to_owned()),
                        egress_ifname: "rp_app".to_owned(),
                        ipv4_gateway: Some(Ipv4Addr::new(198, 18, 11, 2)),
                        ipv6_gateway: Some("2001:db8:11::2".parse::<Ipv6Addr>().unwrap()),
                        fwmark: 0x2003,
                        table_id: 41003,
                        priority: 16003,
                        caps: ScopeTrafficCaps::ALL,
                        state: ScopeRoutingState::Active,
                        is_whole_device: false,
                    },
                    ScopedRouteEntry {
                        scope_id: "whole-device".to_owned(),
                        cgroup_rel_path: None,
                        egress_ifname: "rp_wd".to_owned(),
                        ipv4_gateway: Some(Ipv4Addr::new(198, 18, 12, 2)),
                        ipv6_gateway: Some("2001:db8:12::2".parse::<Ipv6Addr>().unwrap()),
                        fwmark: 0x2004,
                        table_id: 41004,
                        priority: 16004,
                        caps: ScopeTrafficCaps::ALL,
                        state: ScopeRoutingState::Active,
                        is_whole_device: true,
                    },
                ],
            },
            mode: KernelRuleMode::Global,
            dns_strategy: KernelDnsStrategy::ProviderOnly,
            direct_bypass: DirectBypassSpec {
                egress_ifname: "rp_dir".to_owned(),
                ipv4_gateway: Ipv4Addr::new(198, 18, 10, 2),
                ipv6_gateway: "2001:db8:10::2".parse::<Ipv6Addr>().unwrap(),
                fwmark: 0x2002,
                table_id: 41002,
                priority: 16002,
            },
            iran_bypass: Some(CountryBypassSpec {
                tag: "iran".to_owned(),
                ipv4_cidrs: vec!["5.160.0.0/16".to_owned()],
                ipv6_cidrs: vec!["2001:db8:98::/64".to_owned()],
            }),
            rules: vec![
                DestinationRuleEntry {
                    rule_id: "blk_sink".to_owned(),
                    cgroup_rel_path: None,
                    target_scope_id: None,
                    cidr: "198.51.100.250/32".to_owned(),
                    is_ipv6: false,
                    action: DestinationRuleAction::Block,
                },
                DestinationRuleEntry {
                    rule_id: "app_a_exclude".to_owned(),
                    cgroup_rel_path: Some("user.slice/run-test.scope/app_a_cg".to_owned()),
                    target_scope_id: None,
                    cidr: "203.0.113.10/32".to_owned(),
                    is_ipv6: false,
                    action: DestinationRuleAction::Exclude,
                },
                DestinationRuleEntry {
                    rule_id: "app_b_include_ir".to_owned(),
                    cgroup_rel_path: Some("user.slice/run-test.scope/app_b_cg".to_owned()),
                    target_scope_id: Some("app-b".to_owned()),
                    cidr: "5.160.10.2/32".to_owned(),
                    is_ipv6: false,
                    action: DestinationRuleAction::Include,
                },
            ],
        }
    }

    #[test]
    fn route_rules_plan_validation_and_canonical_nft_ordering() {
        let plan = sample_plan();
        assert_eq!(plan.validate(), Ok(()));

        let nft = render_route_rules_nft_script(&plan, false);
        let pos_engine = nft.find("rp:accept:engine").unwrap();
        let pos_block = nft.find("rp:drop:rule_blk_sink").unwrap();
        let pos_dns_wd = nft.find("rp:accept:dns_wd").unwrap();
        let pos_split_excl = nft.find("rp:accept:rule_app_a_exclude").unwrap();
        let pos_split_incl = nft.find("rp:accept:rule_app_b_include_ir").unwrap();
        let pos_local = nft.find("rp:accept:local_bypass").unwrap();
        let pos_iran = nft.find("rp:accept:country_iran").unwrap();
        let pos_wd = nft.find("rp:accept:whole-device").unwrap();

        assert!(pos_engine < pos_block);
        assert!(pos_block < pos_dns_wd);
        assert!(pos_dns_wd < pos_split_excl);
        assert!(pos_split_excl < pos_split_incl);
        assert!(pos_split_incl < pos_local);
        assert!(pos_local < pos_iran);
        assert!(pos_iran < pos_wd);

        // BlockAll DNS drops port 53 before user rules.
        let mut block_dns = plan.clone();
        block_dns.dns_strategy = KernelDnsStrategy::BlockAll;
        let nft_block = render_route_rules_nft_script(&block_dns, true);
        assert!(nft_block.contains("rp:drop:dns_block_all"));

        // IncludeOnly routes unmatched traffic direct while keeping ProviderOnly DNS on WD.
        let mut inc_only = plan.clone();
        inc_only.mode = KernelRuleMode::IncludeOnly;
        let nft_inc = render_route_rules_nft_script(&inc_only, true);
        assert!(nft_inc.contains("rp:accept:mode_include_only_direct"));
        assert!(nft_inc.contains("rp:accept:dns_wd"));

        // Reject invalid plans.
        let mut bad_direct = plan.clone();
        bad_direct.direct_bypass.egress_ifname = "rp_wd".to_owned();
        assert!(bad_direct.validate().is_err());

        let mut bad_inc = plan.clone();
        bad_inc.rules[2].target_scope_id = Some("unknown".to_owned());
        assert!(bad_inc.validate().is_err());

        let mut bad_blk = plan;
        bad_blk.rules[0].target_scope_id = Some("whole-device".to_owned());
        assert!(bad_blk.validate().is_err());
    }

    #[test]
    #[ignore = "opt-in isolated kernel QA via scripts/qa_native_route_rules.sh"]
    fn actual_route_rules_split_tunnel_iran_local_dns_and_include_only() {
        use crate::actions::native_fixture_launcher::check_fixture_context;
        use crate::adapters::host_attestation::{PinnedNetwork, ns_identity};
        use std::{
            fs::{self, File},
            io::{BufRead, BufReader, Write},
            path::{Path, PathBuf},
            process::{Child, Command, Stdio},
            time::{Duration, Instant},
        };

        check_fixture_context().expect("must run inside scripts/qa_native_route_rules.sh");

        const PEER_SCRIPT: &str = r#"
import json, os, selectors, socket, sys

tag = sys.argv[1]
stat_path = sys.argv[2]
specs = sys.argv[3:]

print(os.getpid(), flush=True)
if sys.stdin.readline().strip() != "GO":
    sys.exit(2)

sel = selectors.DefaultSelector()
counts = {}

def record(key):
    counts[key] = counts.get(key, 0) + 1
    tmp = stat_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(counts, f, sort_keys=True)
    os.replace(tmp, stat_path)

for spec in specs:
    addr, port_s, protos = spec.split("@")
    port = int(port_s)
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    if "tcp" in protos:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, port))
        s.listen(32)
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ, ("tcp", addr, port))
    if "udp" in protos:
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, port))
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ, ("udp", addr, port))

print("READY", flush=True)
while True:
    for key, _ in sel.select(timeout=0.5):
        proto, addr, port = key.data
        if proto == "tcp":
            try:
                conn, _ = key.fileobj.accept()
            except OSError:
                continue
            try:
                conn.settimeout(1.0)
                data = conn.recv(256)
                record(f"tcp:{addr}:{port}")
                conn.sendall(f"{tag}:{data.decode(errors='ignore')}".encode())
            except OSError:
                pass
            finally:
                conn.close()
        else:
            try:
                data, peer = key.fileobj.recvfrom(512)
                record(f"udp:{addr}:{port}")
                key.fileobj.sendto(f"{tag}:{data.decode(errors='ignore')}".encode(), peer)
            except OSError:
                pass
"#;

        const PROBE_SCRIPT: &str = r#"
import socket, sys
fam_s, proto, host, port_s = sys.argv[1:5]
fam = socket.AF_INET6 if fam_s == "v6" else socket.AF_INET
port = int(port_s)
if proto == "tcp":
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(0.8)
    s.connect((host, port))
    s.sendall(b"ping")
    data = s.recv(128)
    s.close()
    print(data.decode(), flush=True)
else:
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(0.8)
    s.sendto(b"ping", (host, port))
    data, _ = s.recvfrom(128)
    s.close()
    print(data.decode(), flush=True)
"#;

        fn net_ip(net: &PinnedNetwork, args: &[&str]) {
            let out = net.command("/usr/bin/ip", args, None).unwrap();
            assert!(
                out.status.success(),
                "ip {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn peer_ip(pid: u32, args: &[&str]) {
            let target = pid.to_string();
            let mut full = vec![
                "--net",
                "--preserve-credentials",
                "-t",
                &target,
                "/usr/bin/ip",
            ];
            full.extend_from_slice(args);
            let out = Command::new("/usr/bin/nsenter")
                .args(&full)
                .env_clear()
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "peer ip {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn disable_sysctls(pid: Option<u32>) {
            let script = "for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > \"$f\" 2>/dev/null || true; done; \
                          for f in /proc/sys/net/ipv6/conf/*/accept_dad; do echo 0 > \"$f\" 2>/dev/null || true; done";
            let out = if let Some(p) = pid {
                Command::new("/usr/bin/nsenter")
                    .args([
                        "--net",
                        "--preserve-credentials",
                        "-t",
                        &p.to_string(),
                        "/usr/bin/bash",
                        "-c",
                        script,
                    ])
                    .env_clear()
                    .output()
                    .unwrap()
            } else {
                Command::new("/usr/bin/bash")
                    .args(["-c", script])
                    .env_clear()
                    .output()
                    .unwrap()
            };
            assert!(out.status.success());
        }

        #[allow(clippy::too_many_arguments)]
        fn setup_peer(
            net: &PinnedNetwork,
            outer_net: (u64, u64),
            tag: &str,
            stat_path: &Path,
            host_if: &str,
            peer_if: &str,
            subnet_octet: u8,
            loopback_v4: &[&str],
            loopback_v6: &[&str],
            specs: &[&str],
        ) -> (Child, Ipv4Addr, Ipv6Addr) {
            let mut cmd = Command::new("/usr/bin/unshare");
            cmd.args([
                "--net",
                "/usr/bin/python3",
                "-I",
                "-c",
                PEER_SCRIPT,
                tag,
                stat_path.to_str().unwrap(),
            ])
            .args(specs)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let mut stdout = child.stdout.take().unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(&mut stdout);
            reader.read_line(&mut line).unwrap();
            let pid: u32 = line.trim().parse().expect("peer pid");
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                assert!(Instant::now() < deadline, "peer netns wait timed out");
                let peer_ns = PathBuf::from(format!("/proc/{pid}/ns/net"));
                if let Ok(id) = ns_identity(&peer_ns)
                    && id != outer_net
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            disable_sysctls(Some(pid));

            let v4_host = format!("198.18.{subnet_octet}.1/30");
            let v4_peer = format!("198.18.{subnet_octet}.2/30");
            let v4_host_ip = format!("198.18.{subnet_octet}.1");
            let v4_gw = Ipv4Addr::new(198, 18, subnet_octet, 2);

            let v6_host = format!("2001:db8:{subnet_octet}::1/64");
            let v6_peer = format!("2001:db8:{subnet_octet}::2/64");
            let v6_host_ip = format!("2001:db8:{subnet_octet}::1");
            let v6_gw = format!("2001:db8:{subnet_octet}::2")
                .parse::<Ipv6Addr>()
                .unwrap();

            net_ip(
                net,
                &[
                    "link", "add", host_if, "type", "veth", "peer", "name", peer_if,
                ],
            );
            net_ip(net, &["link", "set", peer_if, "netns", &pid.to_string()]);
            net_ip(net, &["link", "set", host_if, "up"]);
            net_ip(net, &["addr", "add", &v4_host, "dev", host_if]);
            net_ip(
                net,
                &["-6", "addr", "add", &v6_host, "dev", host_if, "nodad"],
            );

            peer_ip(pid, &["link", "set", "lo", "up"]);
            peer_ip(pid, &["link", "set", peer_if, "up"]);
            peer_ip(pid, &["addr", "add", &v4_peer, "dev", peer_if]);
            peer_ip(
                pid,
                &["-6", "addr", "add", &v6_peer, "dev", peer_if, "nodad"],
            );
            for ip4 in loopback_v4 {
                peer_ip(pid, &["addr", "add", &format!("{ip4}/32"), "dev", "lo"]);
            }
            for ip6 in loopback_v6 {
                peer_ip(
                    pid,
                    &[
                        "-6",
                        "addr",
                        "add",
                        &format!("{ip6}/128"),
                        "dev",
                        "lo",
                        "nodad",
                    ],
                );
            }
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

            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();
            let mut ready = String::new();
            reader.read_line(&mut ready).unwrap();
            assert_eq!(ready.trim(), "READY", "peer {tag} failed READY");
            (child, v4_gw, v6_gw)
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
                .arg("roxiproxy-qa-rules-probe")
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
                let pid = child.id();
                fs::write(cg.join("cgroup.procs"), pid.to_string()).unwrap();
                let expected = format!(
                    "0::/{}",
                    cg.strip_prefix("/sys/fs/cgroup").unwrap().display()
                );
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    assert!(Instant::now() < deadline, "probe cgroup wait timed out");
                    if fs::read_to_string(format!("/proc/{pid}/cgroup"))
                        .map(|s| s.trim() == expected)
                        .unwrap_or(false)
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();
            let out = child.wait_with_output().unwrap();
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
            } else {
                None
            }
        }

        struct ChildGuard(Option<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut child) = self.0.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        struct CgroupGuard(Vec<PathBuf>);
        impl Drop for CgroupGuard {
            fn drop(&mut self) {
                for dir in &self.0 {
                    let _ = fs::remove_dir(dir);
                }
            }
        }

        // Prepare delegated cgroups for engine, app_a, app_b, and default.
        let self_cg = fs::read_to_string("/proc/self/cgroup").unwrap();
        let rel_root = self_cg
            .trim()
            .strip_prefix("0::/")
            .expect("delegated cgroup v2");
        let cg_base = PathBuf::from("/sys/fs/cgroup").join(rel_root);
        let cg_engine = cg_base.join("rules_engine");
        let cg_app_a = cg_base.join("rules_app_a");
        let cg_app_b = cg_base.join("rules_app_b");
        for dir in [&cg_engine, &cg_app_a, &cg_app_b] {
            let _ = fs::remove_dir(dir);
            fs::create_dir(dir).unwrap();
        }
        let _cg_guard = CgroupGuard(vec![cg_engine.clone(), cg_app_a.clone(), cg_app_b.clone()]);
        let rel_of = |p: &Path| {
            p.strip_prefix("/sys/fs/cgroup")
                .unwrap()
                .to_string_lossy()
                .into_owned()
        };

        let net_path = Path::new("/proc/self/ns/net");
        let outer_net = ns_identity(net_path).unwrap();
        let net_file = File::open(net_path).unwrap();
        let net = PinnedNetwork::capture(net_file, outer_net, &[]).unwrap();
        net_ip(&net, &["link", "set", "lo", "up"]);
        disable_sysctls(None);

        // Install an unrelated foreign nftables table to prove preservation on teardown.
        let foreign = net
            .command(
                "/usr/bin/nft",
                &["-f", "-"],
                Some("create table inet foreign_keep { comment \"foreign\"; }\n"),
            )
            .unwrap();
        assert!(foreign.status.success());

        let tmp = tempfile::tempdir().unwrap();
        let all_v4 = [
            "203.0.113.10",
            "192.168.250.10",
            "5.160.10.2",
            "198.51.100.250",
            "198.51.100.50",
        ];
        let all_v6 = [
            "2001:db8:cafe::10",
            "fd12:3456:789a::10",
            "2001:db8:98::42",
            "2001:db8:beef::50",
        ];
        let specs = [
            "203.0.113.10@4100@tcp_udp",
            "203.0.113.10@53@tcp_udp",
            "192.168.250.10@4100@tcp",
            "5.160.10.2@4100@tcp",
            "5.160.10.2@53@tcp_udp",
            "198.51.100.250@4100@tcp",
            "198.51.100.50@4100@tcp",
            "2001:db8:cafe::10@4100@tcp",
            "fd12:3456:789a::10@4100@tcp",
            "2001:db8:98::42@4100@tcp",
            "2001:db8:beef::50@4100@tcp",
        ];

        let (p_dir, dir_v4, dir_v6) = setup_peer(
            &net,
            outer_net,
            "DIR",
            &tmp.path().join("dir.json"),
            "rp_dir",
            "pr_dir",
            10,
            &all_v4,
            &all_v6,
            &specs,
        );
        let _p_dir_guard = ChildGuard(Some(p_dir));
        let dir_v4_s = dir_v4.to_string();
        let dir_v6_s = dir_v6.to_string();
        net_ip(
            &net,
            &[
                "-4", "route", "replace", "default", "via", &dir_v4_s, "dev", "rp_dir",
            ],
        );
        net_ip(
            &net,
            &[
                "-6", "route", "replace", "default", "via", &dir_v6_s, "dev", "rp_dir",
            ],
        );

        let (p_app, app_v4, app_v6) = setup_peer(
            &net,
            outer_net,
            "APP",
            &tmp.path().join("app.json"),
            "rp_app",
            "pr_app",
            11,
            &all_v4,
            &all_v6,
            &specs,
        );
        let _p_app_guard = ChildGuard(Some(p_app));
        let (p_wd, wd_v4, wd_v6) = setup_peer(
            &net,
            outer_net,
            "WD",
            &tmp.path().join("wd.json"),
            "rp_wd",
            "pr_wd",
            12,
            &all_v4,
            &all_v6,
            &specs,
        );
        let _p_wd_guard = ChildGuard(Some(p_wd));

        // Dedicated LAN peer on rp_lan (192.168.250.0/24 and fd12:3456:789a::/64).
        let mut p_lan_cmd = Command::new("/usr/bin/unshare");
        p_lan_cmd
            .args([
                "--net",
                "/usr/bin/python3",
                "-I",
                "-c",
                PEER_SCRIPT,
                "LAN",
                tmp.path().join("lan.json").to_str().unwrap(),
                "192.168.250.10@4100@tcp",
                "fd12:3456:789a::10@4100@tcp",
            ])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut p_lan = p_lan_cmd.spawn().unwrap();
        let mut lan_stdout = p_lan.stdout.take().unwrap();
        let mut lan_line = String::new();
        let mut lan_reader = BufReader::new(&mut lan_stdout);
        lan_reader.read_line(&mut lan_line).unwrap();
        let lan_pid: u32 = lan_line.trim().parse().expect("lan pid");
        let lan_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < lan_deadline, "lan netns wait timed out");
            let peer_ns = PathBuf::from(format!("/proc/{lan_pid}/ns/net"));
            if let Ok(id) = ns_identity(&peer_ns)
                && id != outer_net
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        disable_sysctls(Some(lan_pid));
        net_ip(
            &net,
            &[
                "link", "add", "rp_lan", "type", "veth", "peer", "name", "pr_lan",
            ],
        );
        net_ip(
            &net,
            &["link", "set", "pr_lan", "netns", &lan_pid.to_string()],
        );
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
        peer_ip(lan_pid, &["link", "set", "pr_lan", "up"]);
        peer_ip(
            lan_pid,
            &["addr", "add", "192.168.250.10/24", "dev", "pr_lan"],
        );
        peer_ip(
            lan_pid,
            &[
                "-6",
                "addr",
                "add",
                "fd12:3456:789a::10/64",
                "dev",
                "pr_lan",
                "nodad",
            ],
        );
        p_lan.stdin.take().unwrap().write_all(b"GO\n").unwrap();
        let mut lan_ready = String::new();
        lan_reader.read_line(&mut lan_ready).unwrap();
        assert_eq!(lan_ready.trim(), "READY", "peer LAN failed READY");
        let _p_lan_guard = ChildGuard(Some(p_lan));

        let base_plan = RouteRulesEnforcementPlan {
            base: MultiScopeRoutingPlan {
                table_name: "rp_rules_qa".to_owned(),
                marker: "rp-rules:qa-live".to_owned(),
                engine_bypass: EngineBypassSpec {
                    cgroup_rel_path: rel_of(&cg_engine),
                    egress_ifname: "rp_dir".to_owned(),
                    ipv4_gateway: dir_v4,
                    ipv6_gateway: dir_v6,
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
                        scope_id: "app-b".to_owned(),
                        cgroup_rel_path: Some(rel_of(&cg_app_b)),
                        egress_ifname: "rp_app".to_owned(),
                        ipv4_gateway: Some(app_v4),
                        ipv6_gateway: Some(app_v6),
                        fwmark: 0x2003,
                        table_id: 41003,
                        priority: 16003,
                        caps: ScopeTrafficCaps::ALL,
                        state: ScopeRoutingState::Active,
                        is_whole_device: false,
                    },
                    ScopedRouteEntry {
                        scope_id: "whole-device".to_owned(),
                        cgroup_rel_path: None,
                        egress_ifname: "rp_wd".to_owned(),
                        ipv4_gateway: Some(wd_v4),
                        ipv6_gateway: Some(wd_v6),
                        fwmark: 0x2004,
                        table_id: 41004,
                        priority: 16004,
                        caps: ScopeTrafficCaps::ALL,
                        state: ScopeRoutingState::Active,
                        is_whole_device: true,
                    },
                ],
            },
            mode: KernelRuleMode::Global,
            dns_strategy: KernelDnsStrategy::ProviderOnly,
            direct_bypass: DirectBypassSpec {
                egress_ifname: "rp_dir".to_owned(),
                ipv4_gateway: dir_v4,
                ipv6_gateway: dir_v6,
                fwmark: 0x2002,
                table_id: 41002,
                priority: 16002,
            },
            iran_bypass: Some(CountryBypassSpec {
                tag: "iran".to_owned(),
                ipv4_cidrs: vec!["5.160.0.0/16".to_owned()],
                ipv6_cidrs: vec!["2001:db8:98::/64".to_owned()],
            }),
            rules: vec![
                DestinationRuleEntry {
                    rule_id: "blk_sink".to_owned(),
                    cgroup_rel_path: None,
                    target_scope_id: None,
                    cidr: "198.51.100.250/32".to_owned(),
                    is_ipv6: false,
                    action: DestinationRuleAction::Block,
                },
                DestinationRuleEntry {
                    rule_id: "app_a_exclude".to_owned(),
                    cgroup_rel_path: Some(rel_of(&cg_app_a)),
                    target_scope_id: None,
                    cidr: "203.0.113.10/32".to_owned(),
                    is_ipv6: false,
                    action: DestinationRuleAction::Exclude,
                },
                DestinationRuleEntry {
                    rule_id: "app_b_include_ir".to_owned(),
                    cgroup_rel_path: Some(rel_of(&cg_app_b)),
                    target_scope_id: Some("app-b".to_owned()),
                    cidr: "5.160.10.2/32".to_owned(),
                    is_ipv6: false,
                    action: DestinationRuleAction::Include,
                },
            ],
        };

        let (mut router, summary) = apply_route_rules_fixture(base_plan.clone()).unwrap();
        assert!(
            summary.fixture_only && !summary.execution_authorized && !summary.host_network_mutated
        );

        // Scenario 1: Global mode + Local + Iran + Explicit Block + Engine Bypass + Split-Tunneling
        assert_eq!(
            run_probe(None, "v4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("WD:ping")
        );
        assert_eq!(
            run_probe(None, "v6", "tcp", "2001:db8:cafe::10", "4100").as_deref(),
            Some("WD:ping")
        );
        assert_eq!(
            run_probe(None, "v4", "tcp", "192.168.250.10", "4100").as_deref(),
            Some("LAN:ping")
        );
        assert_eq!(
            run_probe(None, "v6", "tcp", "fd12:3456:789a::10", "4100").as_deref(),
            Some("LAN:ping")
        );
        assert_eq!(
            run_probe(None, "v4", "tcp", "5.160.10.2", "4100").as_deref(),
            Some("DIR:ping")
        );
        assert_eq!(
            run_probe(None, "v6", "tcp", "2001:db8:98::42", "4100").as_deref(),
            Some("DIR:ping")
        );
        // Explicit Block drops fail-closed; Engine bypass still reaches DIR.
        assert_eq!(run_probe(None, "v4", "tcp", "198.51.100.250", "4100"), None);
        assert_eq!(
            run_probe(Some(&cg_engine), "v4", "tcp", "198.51.100.250", "4100").as_deref(),
            Some("DIR:ping")
        );
        // Split-tunneling: app-a excludes foreign IP -> DIR; app-b routes foreign & Iran IP -> APP.
        assert_eq!(
            run_probe(Some(&cg_app_a), "v4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("DIR:ping")
        );
        assert_eq!(
            run_probe(Some(&cg_app_b), "v4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("APP:ping")
        );
        assert_eq!(
            run_probe(Some(&cg_app_b), "v4", "tcp", "5.160.10.2", "4100").as_deref(),
            Some("APP:ping")
        );
        // ProviderOnly DNS: even DNS to an Iran-bypass IP goes via WD (zero DNS leak to DIR!).
        assert_eq!(
            run_probe(None, "v4", "udp", "5.160.10.2", "53").as_deref(),
            Some("WD:ping")
        );
        let counters = router.read_counters().unwrap();
        assert!(counters["rule_blk_sink"].dropped_packets > 0);
        assert!(counters["direct"].egress_packets > 0);
        assert!(counters["whole-device"].egress_packets > 0);
        assert!(counters["app-b"].egress_packets > 0);

        // Scenario 2: SplitByRule DNS routes Iran DNS to DIR and foreign DNS to WD.
        let mut split_dns = base_plan.clone();
        split_dns.dns_strategy = KernelDnsStrategy::SplitByRule;
        replace_route_rules_fixture(&mut router, split_dns).unwrap();
        assert_eq!(
            run_probe(None, "v4", "udp", "5.160.10.2", "53").as_deref(),
            Some("DIR:ping")
        );
        assert_eq!(
            run_probe(None, "v4", "udp", "203.0.113.10", "53").as_deref(),
            Some("WD:ping")
        );

        // Scenario 3: BlockAll DNS drops both UDP/53 and TCP/53 fail-closed.
        let mut block_dns = base_plan.clone();
        block_dns.dns_strategy = KernelDnsStrategy::BlockAll;
        replace_route_rules_fixture(&mut router, block_dns).unwrap();
        assert_eq!(run_probe(None, "v4", "udp", "203.0.113.10", "53"), None);
        assert_eq!(run_probe(None, "v4", "tcp", "5.160.10.2", "53"), None);
        let block_counters = router.read_counters().unwrap();
        assert!(block_counters["dns_block_all"].dropped_packets >= 2);

        // Scenario 4: IncludeOnly mode routes unmatched foreign traffic to DIR and explicit Includes to WD.
        let mut inc_only = base_plan;
        inc_only.mode = KernelRuleMode::IncludeOnly;
        inc_only.dns_strategy = KernelDnsStrategy::ProviderOnly;
        inc_only.rules = vec![
            DestinationRuleEntry {
                rule_id: "inc_v4".to_owned(),
                cgroup_rel_path: None,
                target_scope_id: Some("whole-device".to_owned()),
                cidr: "198.51.100.50/32".to_owned(),
                is_ipv6: false,
                action: DestinationRuleAction::Include,
            },
            DestinationRuleEntry {
                rule_id: "inc_v6".to_owned(),
                cgroup_rel_path: None,
                target_scope_id: Some("whole-device".to_owned()),
                cidr: "2001:db8:beef::50/128".to_owned(),
                is_ipv6: true,
                action: DestinationRuleAction::Include,
            },
        ];
        replace_route_rules_fixture(&mut router, inc_only).unwrap();
        assert_eq!(
            run_probe(None, "v4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("DIR:ping")
        );
        assert_eq!(
            run_probe(None, "v4", "tcp", "198.51.100.50", "4100").as_deref(),
            Some("WD:ping")
        );
        assert_eq!(
            run_probe(None, "v6", "tcp", "2001:db8:beef::50", "4100").as_deref(),
            Some("WD:ping")
        );
        // ProviderOnly DNS still forces port 53 via WD even in IncludeOnly mode.
        assert_eq!(
            run_probe(None, "v4", "udp", "203.0.113.10", "53").as_deref(),
            Some("WD:ping")
        );

        // Scenario 5: Clean teardown preserves inet foreign_keep.
        teardown_route_rules_fixture(router).unwrap();
        let tables = net.nft_json(&["list", "tables"]).unwrap();
        let table_names: Vec<&str> = tables["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e.get("table").and_then(|t| t["name"].as_str()))
            .collect();
        assert!(table_names.contains(&"foreign_keep"));
        assert!(!table_names.contains(&"rp_rules_qa"));
    }
}
