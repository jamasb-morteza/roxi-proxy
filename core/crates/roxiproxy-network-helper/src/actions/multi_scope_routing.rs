use crate::{
    adapters::multi_scope_router::{MultiScopeRouter, summary_from_plan},
    dto::MultiScopeRoutingSummaryDto,
    models::MultiScopeRoutingPlan,
};

pub fn apply_multi_scope_fixture(
    plan: MultiScopeRoutingPlan,
) -> Result<(MultiScopeRouter, MultiScopeRoutingSummaryDto), String> {
    let summary = summary_from_plan(&plan);
    let router = MultiScopeRouter::apply_fixture(plan)?;
    Ok((router, summary))
}

pub fn revoke_multi_scope_fixture(
    router: &mut MultiScopeRouter,
    scope_id: &str,
) -> Result<MultiScopeRoutingSummaryDto, String> {
    router.revoke_scope(scope_id)?;
    Ok(router.summary())
}

pub fn teardown_multi_scope_fixture(
    router: MultiScopeRouter,
) -> Result<MultiScopeRoutingSummaryDto, String> {
    let summary = router.summary();
    router.teardown()?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::multi_scope_router::render_nft_script;
    use crate::models::{
        EngineBypassSpec, LanBypassSpec, ScopeRoutingState, ScopeTrafficCaps, ScopedRouteEntry,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_plan() -> MultiScopeRoutingPlan {
        MultiScopeRoutingPlan {
            table_name: "rp_multi_qa".to_owned(),
            marker: "rp-multi:qa-1".to_owned(),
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
    fn valid_multi_scope_plan_and_rendered_precedence() {
        let plan = sample_plan();
        assert_eq!(plan.validate(), Ok(()));

        let nft_create = render_nft_script(&plan, false);
        assert!(nft_create.contains("create table inet rp_multi_qa"));
        let pos_ndp = nft_create.find("icmpv6 type").unwrap();
        let pos_lo = nft_create.find("oifname \"lo\" accept").unwrap();
        let pos_eng = nft_create.find("engine_cg\" meta mark set 0x1001").unwrap();
        let pos_lan = nft_create.find("ip daddr 192.168.250.0/24").unwrap();
        let pos_grp_v6_drop = nft_create
            .find("group_b_cg\" meta nfproto ipv6 counter drop")
            .unwrap();
        let pos_grp_mark = nft_create
            .find("group_b_cg\" meta mark set 0x1003")
            .unwrap();
        let pos_app_mark = nft_create.find("app_a_cg\" meta mark set 0x1002").unwrap();
        let pos_wd_quic_drop = nft_create
            .find("route_out udp dport 443 counter drop")
            .unwrap();
        let pos_wd_mark = nft_create
            .find("route_out meta mark set 0x1004 counter accept")
            .unwrap();

        assert!(pos_ndp < pos_lo);
        assert!(pos_lo < pos_eng);
        assert!(pos_eng < pos_lan);
        assert!(pos_lan < pos_grp_v6_drop);
        assert!(pos_grp_v6_drop < pos_grp_mark);
        assert!(pos_grp_mark < pos_app_mark);
        assert!(pos_app_mark < pos_wd_quic_drop);
        assert!(pos_wd_quic_drop < pos_wd_mark);

        let mut revoked = plan.clone();
        revoked.scopes[1].state = ScopeRoutingState::RevokedFailClosed;
        let nft_replace = render_nft_script(&revoked, true);
        assert!(nft_replace.starts_with("flush chain inet rp_multi_qa route_out\n"));
        assert!(nft_replace.contains("app_a_cg\" counter drop"));
        assert!(!nft_replace.contains("meta mark 0x1002 oifname \"rp_p1\""));
    }

    #[test]
    fn plan_validation_rejects_conflicts_and_unsafe_inputs() {
        let base = sample_plan();

        let mut if_collide = base.clone();
        if_collide.scopes[1].egress_ifname = "rp_dir".to_owned();
        assert!(if_collide.validate().is_err());

        let mut dup_mark = base.clone();
        dup_mark.scopes[1].fwmark = base.engine_bypass.fwmark;
        assert!(dup_mark.validate().is_err());

        let mut dup_table = base.clone();
        dup_table.scopes[0].table_id = dup_table.scopes[1].table_id;
        assert!(dup_table.validate().is_err());

        let mut dup_prio = base.clone();
        dup_prio.scopes[0].priority = base.engine_bypass.priority;
        assert!(dup_prio.validate().is_err());

        let mut multi_wd = base.clone();
        multi_wd.scopes[0].is_whole_device = true;
        multi_wd.scopes[0].cgroup_rel_path = None;
        assert!(multi_wd.validate().is_err());

        let mut overlap_cg = base.clone();
        overlap_cg.scopes[0].cgroup_rel_path =
            Some("user.slice/run-test.scope/engine_cg/nested".to_owned());
        assert!(overlap_cg.validate().is_err());

        let mut bad_quic = base.clone();
        bad_quic.scopes[1].caps = ScopeTrafficCaps {
            udp: false,
            quic: true,
            ..ScopeTrafficCaps::ALL
        };
        assert!(bad_quic.validate().is_err());

        let mut bad_lo = base.clone();
        bad_lo.engine_bypass.egress_ifname = "lo".to_owned();
        assert!(bad_lo.validate().is_err());

        let mut wd_with_cg = base.clone();
        wd_with_cg.scopes[2].cgroup_rel_path = Some("user.slice/run-test.scope/wd".to_owned());
        assert!(wd_with_cg.validate().is_err());

        let mut app_without_cg = base;
        app_without_cg.scopes[1].cgroup_rel_path = None;
        assert!(app_without_cg.validate().is_err());
    }

    #[test]
    #[ignore = "requires isolated mapped user/network/mount namespace and delegated cgroup v2 scope"]
    fn actual_simultaneous_app_group_whole_device_and_engine_bypass_routing() {
        use crate::actions::native_fixture_launcher::check_fixture_context;
        use crate::adapters::{
            host_attestation::{PinnedNetwork, identity, ns_identity},
            provisioned_namespace::ProvisionedNamespace,
        };
        use std::{
            fs::{self, File},
            io::{BufRead, BufReader, Write},
            os::unix::fs::PermissionsExt,
            path::{Path, PathBuf},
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

        struct CgroupDirGuard(PathBuf);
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
            assert!(
                out.status.success(),
                "peer sysctl failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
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

        fn finish_peer_ready(child: &mut Child, tag: &str) {
            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY", "peer {tag} failed READY");
            drop(reader);
        }

        #[allow(clippy::too_many_arguments)]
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
                let pid = child.id();
                fs::write(cg.join("cgroup.procs"), pid.to_string()).unwrap();
                let expected_cg = format!(
                    "0::/{}",
                    cg.strip_prefix("/sys/fs/cgroup").unwrap().display()
                );
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    assert!(
                        Instant::now() < deadline,
                        "probe failed to settle in cgroup"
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
            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();
            let out = child.wait_with_output().unwrap();
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                assert_eq!(
                    out.status.code(),
                    Some(42),
                    "unexpected probe stderr: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                None
            }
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

        // Pre-existing unrelated nftables table must survive apply, revoke, and teardown.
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

        // LAN peer on dedicated RFC1918 + ULA subnet directly reachable on rp_lan.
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

        // Adversarial main routing table: direct un-marked egress defaults via rp_dir (DIR).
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

        // Delegated leaf cgroups under fixture parent scope (unclassified/ambient stays in parent_cg).
        let engine_cg = parent_cg.join("engine_cg");
        let app_a_cg = parent_cg.join("app_a_cg");
        let group_b_cg = parent_cg.join("group_b_cg");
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

        let engine_spec = EngineBypassSpec {
            cgroup_rel_path: rel(&engine_cg),
            egress_ifname: "rp_dir".to_owned(),
            ipv4_gateway: dir_gw4,
            ipv6_gateway: dir_gw6,
            fwmark: 0x1001,
            table_id: 40001,
            priority: 15001,
        };
        let lan_spec = LanBypassSpec {
            egress_ifname: "rp_lan".to_owned(),
            ipv4_cidr: "192.168.250.0/24".to_owned(),
            ipv6_cidr: "fd12:3456:789a::/64".to_owned(),
        };
        let wd_scope = ScopedRouteEntry {
            scope_id: "whole-device".to_owned(),
            cgroup_rel_path: None,
            egress_ifname: "rp_wd".to_owned(),
            ipv4_gateway: Some(wd_gw4),
            ipv6_gateway: Some(wd_gw6),
            fwmark: 0x1004,
            table_id: 40004,
            priority: 15004,
            caps: ScopeTrafficCaps {
                quic: false,
                ..ScopeTrafficCaps::ALL
            },
            state: ScopeRoutingState::Active,
            is_whole_device: true,
        };

        // Scenario 1: Standalone Whole-Device with zero app/group scopes configured.
        let plan1 = MultiScopeRoutingPlan {
            table_name: "rp_multi_qa".to_owned(),
            marker: "rp-multi:phase1".to_owned(),
            engine_bypass: engine_spec.clone(),
            lan_bypass: Some(lan_spec.clone()),
            scopes: vec![wd_scope.clone()],
        };
        let (router1, summary1) = apply_multi_scope_fixture(plan1).unwrap();
        assert!(summary1.whole_device_enabled);
        assert!(summary1.lan_bypass_enabled);
        assert!(summary1.fixture_only);
        assert!(!summary1.execution_authorized);
        assert_eq!(summary1.active_scope_count, 1);

        assert_eq!(
            run_probe(None, "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("WD:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "4", "udp", "203.0.113.10", "4100").as_deref(),
            Some("WD:udp4:4100")
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "203.0.113.10", "53").as_deref(),
            Some("WD:tcp4:53")
        );
        assert_eq!(
            run_probe(None, "4", "udp", "203.0.113.10", "53").as_deref(),
            Some("WD:udp4:53")
        );
        assert_eq!(
            run_probe(None, "6", "tcp", "2001:db8:cafe::10", "4100").as_deref(),
            Some("WD:tcp6:4100")
        );
        assert_eq!(
            run_probe(None, "6", "udp", "2001:db8:cafe::10", "4100").as_deref(),
            Some("WD:udp6:4100")
        );
        assert_eq!(
            run_probe(None, "6", "tcp", "2001:db8:cafe::10", "53").as_deref(),
            Some("WD:tcp6:53")
        );
        assert_eq!(
            run_probe(None, "6", "udp", "2001:db8:cafe::10", "53").as_deref(),
            Some("WD:udp6:53")
        );
        // QUIC (udp/443) disabled on Whole-Device -> fail closed, 0 leakage to WD or DIR.
        let wd_b = read_count(&wd_stat);
        let dir_b = read_count(&dir_stat);
        assert_eq!(run_probe(None, "4", "udp", "203.0.113.10", "443"), None);
        assert_eq!(
            run_probe(None, "6", "udp", "2001:db8:cafe::10", "443"),
            None
        );
        assert_eq!(read_count(&wd_stat), wd_b);
        assert_eq!(read_count(&dir_stat), dir_b);

        // LAN & Loopback bypass in standalone Whole-Device mode.
        assert_eq!(
            run_probe(None, "4", "tcp", "192.168.250.2", "4100").as_deref(),
            Some("LAN:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "6", "udp", "fd12:3456:789a::2", "4100").as_deref(),
            Some("LAN:udp6:4100")
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "127.0.0.1", "4100").as_deref(),
            Some("LO:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "6", "udp", "::1", "4100").as_deref(),
            Some("LO:udp6:4100")
        );

        // Scenario 2: Engine recursion bypass while Whole-Device is active -> DIR without hitting WD.
        let wd_before_engine = read_count(&wd_stat);
        assert_eq!(
            run_probe(Some(&engine_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("DIR:tcp4:4100")
        );
        assert_eq!(
            run_probe(Some(&engine_cg), "4", "udp", "203.0.113.10", "443").as_deref(),
            Some("DIR:udp4:443")
        );
        assert_eq!(
            run_probe(Some(&engine_cg), "6", "udp", "2001:db8:cafe::10", "53").as_deref(),
            Some("DIR:udp6:53")
        );
        assert_eq!(
            run_probe(Some(&engine_cg), "6", "tcp", "2001:db8:cafe::10", "4100").as_deref(),
            Some("DIR:tcp6:4100")
        );
        assert_eq!(read_count(&wd_stat), wd_before_engine);

        teardown_multi_scope_fixture(router1).unwrap();

        // Scenario 3: Simultaneous 4-scope coexistence (Engine->DIR, GroupB->P2, AppA->P1, Ambient->WD, LAN, LO).
        let plan_multi = MultiScopeRoutingPlan {
            table_name: "rp_multi_qa".to_owned(),
            marker: "rp-multi:phase3".to_owned(),
            engine_bypass: engine_spec,
            lan_bypass: Some(lan_spec),
            scopes: vec![
                ScopedRouteEntry {
                    scope_id: "group-b".to_owned(),
                    cgroup_rel_path: Some(rel(&group_b_cg)),
                    egress_ifname: "rp_p2".to_owned(),
                    ipv4_gateway: Some(p2_gw4),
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
                    cgroup_rel_path: Some(rel(&app_a_cg)),
                    egress_ifname: "rp_p1".to_owned(),
                    ipv4_gateway: Some(p1_gw4),
                    ipv6_gateway: Some(p1_gw6),
                    fwmark: 0x1002,
                    table_id: 40002,
                    priority: 15002,
                    caps: ScopeTrafficCaps::ALL,
                    state: ScopeRoutingState::Active,
                    is_whole_device: false,
                },
                wd_scope,
            ],
        };

        let (mut router, summary_multi) = apply_multi_scope_fixture(plan_multi).unwrap();
        assert_eq!(summary_multi.active_scope_count, 3);
        assert_eq!(summary_multi.revoked_scope_count, 0);

        // AppA ("P1") allows dual-stack TCP, UDP, DNS, and QUIC.
        assert_eq!(
            run_probe(Some(&app_a_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("P1:tcp4:4100")
        );
        assert_eq!(
            run_probe(Some(&app_a_cg), "4", "udp", "203.0.113.10", "443").as_deref(),
            Some("P1:udp4:443")
        );
        assert_eq!(
            run_probe(Some(&app_a_cg), "6", "tcp", "2001:db8:cafe::10", "53").as_deref(),
            Some("P1:tcp6:53")
        );
        assert_eq!(
            run_probe(Some(&app_a_cg), "6", "udp", "2001:db8:cafe::10", "443").as_deref(),
            Some("P1:udp6:443")
        );
        assert_eq!(
            run_probe(Some(&app_a_cg), "4", "tcp", "192.168.250.2", "4100").as_deref(),
            Some("LAN:tcp4:4100")
        );

        // GroupB ("P2"): IPv4 TCP & IPv4 TCP/53 allowed; IPv6, UDP, UDP/53, and QUIC fail closed with 0 leakage!
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("P2:tcp4:4100")
        );
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "tcp", "203.0.113.10", "53").as_deref(),
            Some("P2:tcp4:53")
        );
        let p2_b = read_count(&p2_stat);
        let wd_b = read_count(&wd_stat);
        let dir_b = read_count(&dir_stat);
        assert_eq!(
            run_probe(Some(&group_b_cg), "6", "tcp", "2001:db8:cafe::10", "4100"),
            None
        );
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "udp", "203.0.113.10", "4100"),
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

        // Ambient -> WD (QUIC blocked); Engine -> DIR (no hits on P1/P2/WD).
        assert_eq!(
            run_probe(None, "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("WD:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "6", "udp", "2001:db8:cafe::10", "53").as_deref(),
            Some("WD:udp6:53")
        );
        assert_eq!(run_probe(None, "4", "udp", "203.0.113.10", "443"), None);

        let p1_b = read_count(&p1_stat);
        let p2_b = read_count(&p2_stat);
        let wd_b = read_count(&wd_stat);
        assert_eq!(
            run_probe(Some(&engine_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("DIR:tcp4:4100")
        );
        assert_eq!(
            run_probe(Some(&engine_cg), "6", "udp", "2001:db8:cafe::10", "443").as_deref(),
            Some("DIR:udp6:443")
        );
        assert_eq!(read_count(&p1_stat), p1_b);
        assert_eq!(read_count(&p2_stat), p2_b);
        assert_eq!(read_count(&wd_stat), wd_b);

        // Scenario 4: Revoke AppA cleanly -> AppA fails closed with ZERO fallback to WD/DIR while others stay active!
        let summary_rev = revoke_multi_scope_fixture(&mut router, "app-a").unwrap();
        assert_eq!(summary_rev.revoked_scope_count, 1);
        assert_eq!(summary_rev.active_scope_count, 2);
        assert!(summary_rev.whole_device_enabled);

        let p1_b = read_count(&p1_stat);
        let wd_b = read_count(&wd_stat);
        let dir_b = read_count(&dir_stat);
        for (fam, proto, host, port) in [
            ("4", "tcp", "203.0.113.10", "4100"),
            ("4", "udp", "203.0.113.10", "4100"),
            ("4", "udp", "203.0.113.10", "443"),
            ("6", "tcp", "2001:db8:cafe::10", "4100"),
            ("6", "udp", "2001:db8:cafe::10", "53"),
            ("6", "udp", "2001:db8:cafe::10", "443"),
        ] {
            assert_eq!(run_probe(Some(&app_a_cg), fam, proto, host, port), None);
        }
        assert_eq!(read_count(&p1_stat), p1_b);
        assert_eq!(read_count(&wd_stat), wd_b);
        assert_eq!(read_count(&dir_stat), dir_b);

        // Remaining active scopes keep flowing cleanly!
        assert_eq!(
            run_probe(Some(&group_b_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("P2:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("WD:tcp4:4100")
        );
        assert_eq!(
            run_probe(Some(&engine_cg), "4", "tcp", "203.0.113.10", "4100").as_deref(),
            Some("DIR:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "192.168.250.2", "4100").as_deref(),
            Some("LAN:tcp4:4100")
        );
        assert_eq!(
            run_probe(None, "4", "tcp", "127.0.0.1", "4100").as_deref(),
            Some("LO:tcp4:4100")
        );

        // Scenario 5: Clean teardown removes owned table/rules/routes while preserving inet foreign_keep.
        let summary_end = teardown_multi_scope_fixture(router).unwrap();
        assert_eq!(summary_end.revoked_scope_count, 1);

        let tables = net.nft_json(&["list", "tables"]).unwrap();
        let names: Vec<_> = tables["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e.get("table").and_then(|t| t["name"].as_str()))
            .collect();
        assert!(!names.contains(&"rp_multi_qa"));
        assert!(names.contains(&"foreign_keep"));

        for fam in ["-4", "-6"] {
            let rules_out = net
                .command("/usr/bin/ip", &[fam, "rule", "show"], None)
                .unwrap();
            let rules_s = String::from_utf8_lossy(&rules_out.stdout);
            for prio in ["15001:", "15002:", "15003:", "15004:"] {
                assert!(!rules_s.contains(prio), "leaked {fam} rule {prio}");
            }
            for tbl in ["40001", "40002", "40003", "40004"] {
                let routes_out = net
                    .command("/usr/bin/ip", &[fam, "route", "show", "table", tbl], None)
                    .unwrap();
                assert!(
                    routes_out.stdout.is_empty(),
                    "leaked {fam} routes in table {tbl}"
                );
            }
        }
    }
}
