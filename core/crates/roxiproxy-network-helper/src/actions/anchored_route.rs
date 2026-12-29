//! Use-case actions for attested, anchored-namespace selected-provider routing.
//! Enforces strict lock ordering: `ProvisionLedger` (inside `AnchoredRouteBackend`)
//! is always opened before `OwnershipJournal`.
use super::{LifecycleError, OwnershipJournal, RouteLifecycle};
use crate::{
    adapters::anchored_route::AnchoredRouteBackend,
    contracts::BackendError,
    dto::{AnchoredRoutePlanDto, AnchoredRouteRecoveryReport, CombinedRecoveryRequest},
    models::{RouteKey, RouteSpec, SelectedProviderPlan},
};
use std::path::Path;

fn validate_pending(
    pending: Option<(RouteSpec, AnchoredRoutePlanDto)>,
) -> Result<Option<(RouteSpec, SelectedProviderPlan)>, LifecycleError> {
    match pending {
        None => Ok(None),
        Some((spec, dto)) => {
            let plan = SelectedProviderPlan::try_from(dto).map_err(|_| LifecycleError::Invalid)?;
            Ok(Some((spec, plan)))
        }
    }
}

/// Trusted root controller entrypoint. Opens `AnchoredRouteBackend`
/// (`ProvisionLedger` lock + prior-boot retirement) BEFORE `OwnershipJournal`.
pub fn open_anchored_route_lifecycle(
    state: &Path,
    allowed_uid: u32,
    pending: Option<(RouteSpec, AnchoredRoutePlanDto)>,
) -> Result<RouteLifecycle<AnchoredRouteBackend>, LifecycleError> {
    let pending_plan = validate_pending(pending)?;
    let backend = AnchoredRouteBackend::new(state, allowed_uid, pending_plan)
        .map_err(|_| LifecycleError::RecoveryRequired)?;
    let journal = OwnershipJournal::open(state)?;
    RouteLifecycle::open(backend, journal)
}

/// Isolated QA fixture entrypoint. Requires mapped non-root user/mount/net
/// namespaces and a delegated systemd user scope.
pub fn open_anchored_route_lifecycle_fixture(
    state: &Path,
    allowed_uid: u32,
    pending: Option<(RouteSpec, AnchoredRoutePlanDto)>,
) -> Result<RouteLifecycle<AnchoredRouteBackend>, LifecycleError> {
    let pending_plan = validate_pending(pending)?;
    let backend = AnchoredRouteBackend::for_fixture(state, allowed_uid, pending_plan)
        .map_err(|_| LifecycleError::RecoveryRequired)?;
    let journal = OwnershipJournal::open(state)?;
    RouteLifecycle::open(backend, journal)
}

/// Recover crashed route state for `key`, release the empty route guard, drop
/// journal/ledger locks, and finish releasing the empty anchored scope.
pub fn reconcile_and_release_anchored_route(
    state: &Path,
    allowed_uid: u32,
    key: RouteKey,
) -> Result<AnchoredRouteRecoveryReport, BackendError> {
    reconcile_and_release_in(state, allowed_uid, key, false)
}

pub fn reconcile_and_release_anchored_route_fixture(
    state: &Path,
    allowed_uid: u32,
    key: RouteKey,
) -> Result<AnchoredRouteRecoveryReport, BackendError> {
    reconcile_and_release_in(state, allowed_uid, key, true)
}

fn reconcile_and_release_in(
    state: &Path,
    allowed_uid: u32,
    key: RouteKey,
    fixture: bool,
) -> Result<AnchoredRouteRecoveryReport, BackendError> {
    let mut lifecycle = if fixture {
        open_anchored_route_lifecycle_fixture(state, allowed_uid, None)
    } else {
        open_anchored_route_lifecycle(state, allowed_uid, None)
    }
    .map_err(|_| BackendError)?;

    let recovered = lifecycle.recovered_entries();
    let recovered_keys: Vec<RouteKey> = recovered.iter().map(|spec| spec.key).collect();
    let mut released_key = None;
    if let Some(spec) = recovered.into_iter().find(|spec| spec.key == key) {
        lifecycle
            .release_recovered(spec)
            .map_err(|_| BackendError)?;
        released_key = Some(key);
    }
    drop(lifecycle);

    let req = CombinedRecoveryRequest { key, allowed_uid };
    let status = if fixture {
        super::recover_associated_scope_fixture(state, req)?
    } else {
        super::recover_associated_scope(state, req)?
    };
    Ok(AnchoredRouteRecoveryReport {
        recovered_keys,
        released_key,
        scope_status: Some(status),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::{Ipv4RouteTargetDto, Ipv6RouteTargetDto};
    use std::{
        fs,
        net::{Ipv4Addr, Ipv6Addr},
        os::unix::fs::PermissionsExt,
    };

    #[test]
    fn actions_refuse_unauthorized_callers_and_invalid_dto_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let key = RouteKey {
            slot: 1,
            generation: 1,
        };
        assert!(matches!(
            open_anchored_route_lifecycle(dir.path(), 1000, None),
            Err(LifecycleError::RecoveryRequired)
        ));
        assert!(matches!(
            open_anchored_route_lifecycle_fixture(dir.path(), 1000, None),
            Err(LifecycleError::RecoveryRequired)
        ));
        assert_eq!(
            reconcile_and_release_anchored_route(dir.path(), 1000, key),
            Err(BackendError)
        );
        assert_eq!(
            reconcile_and_release_anchored_route_fixture(dir.path(), 1000, key),
            Err(BackendError)
        );
        assert!(!dir.path().join("provisioning").exists());
        assert!(!dir.path().join("ownership.json").exists());

        // Invalid DTO (`lo` egress interface) rejects with LifecycleError::Invalid before backend open.
        let bad_dto = AnchoredRoutePlanDto {
            egress_ifname: "lo".to_owned(),
            ipv4: Some(Ipv4RouteTargetDto {
                destination: Ipv4Addr::new(198, 18, 100, 2),
                prefix_len: 32,
                gateway: None,
                source: None,
            }),
            ipv6: Some(Ipv6RouteTargetDto {
                destination: "fd00:100::2".parse::<Ipv6Addr>().unwrap(),
                prefix_len: 128,
                gateway: None,
                source: None,
            }),
        };
        let dummy_spec = RouteSpec {
            key,
            owner: crate::models::RouteOwner {
                peer: crate::models::Owner {
                    uid: 1000,
                    pid: 123,
                },
                start_ticks: 1,
                scope_device: 1,
                scope_inode: 2,
                net_device: 3,
                net_inode: 4,
                user_device: 5,
                user_inode: 6,
                boot_id: [1; 16],
            },
            revisions: crate::models::RevisionFence {
                application: 1,
                group: None,
                profile: 1,
            },
        };
        assert!(matches!(
            open_anchored_route_lifecycle_fixture(dir.path(), 1000, Some((dummy_spec, bad_dto))),
            Err(LifecycleError::Invalid)
        ));
    }

    #[test]
    #[ignore = "requires isolated mapped user/network/mount namespace and delegated cgroup v2 scope"]
    fn actual_anchored_selected_provider_route_lifecycle_and_sigkill_recovery() {
        use super::super::ownership_journal::{JournalEntry, JournalIntent, JournalPayload};
        use crate::{
            actions::recover_associated_scope_fixture,
            adapters::{
                anchored_route::{RouteBinding, save_route_binding},
                host_attestation::{
                    PinnedNetwork, boot_id, identity, mapped_parent_uid, ns_identity,
                },
                host_recovery::HostRecoveryBackend,
                namespace_anchor::AnchorLocation,
                provision_ledger::ProvisionLedger,
                provisioned_namespace::{
                    ProvisionedNamespace, provision_marker, scope_empty, scope_path,
                },
            },
            dto::CombinedRecoveryStatus,
            models::{
                AnchorIdentity, AnchoredRouteIdentity, Owner, ProvisionPhase, ProvisionRecord,
                RevisionFence, RouteAssociation, RouteOwner, RoutePhase, SelectedProviderPlan,
            },
        };
        use serde::{Deserialize, Serialize};
        use std::{
            collections::BTreeMap,
            fs::File,
            io::{BufRead, BufReader, Write},
            net::{Ipv4Addr, Ipv6Addr},
            os::unix::fs::PermissionsExt,
            path::PathBuf,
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

        struct PidGuard(u32);
        impl Drop for PidGuard {
            fn drop(&mut self) {
                if let Some(pid) = rustix::process::Pid::from_raw(self.0 as i32) {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
            }
        }

        #[derive(Serialize, Deserialize)]
        struct CrashReady {
            spec: RouteSpec,
            member_pid: u32,
            peer_sel_pid: u32,
            peer_dir_pid: u32,
        }

        const PEER_SCRIPT: &str = r#"
import os, selectors, socket, sys

tag, stat_path = sys.argv[1], sys.argv[2]
bind_ips = sys.argv[3:]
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
for ip_str in bind_ips:
    fam = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(fam, kind)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((ip_str, 4100))
        if kind == socket.SOCK_STREAM:
            s.listen(16)
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ, (fam, kind))
        sockets.append(s)

sys.stdout.write("READY\n")
sys.stdout.flush()

while True:
    for key, _ in sel.select(timeout=0.5):
        fam, kind = key.data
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
                        conn.sendall(f"{tag}:{proto}".encode())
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
                    key.fileobj.sendto(f"{tag}:{proto}".encode(), peer)
                except OSError:
                    pass
"#;

        const PROBE_SCRIPT: &str = r#"
import socket, sys
fam_s, proto, host, port_s = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
fam = socket.AF_INET6 if fam_s == "6" else socket.AF_INET
kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
with socket.socket(fam, kind) as s:
    s.settimeout(0.45)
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
    sys.stdout.write(data.decode())
"#;

        fn read_start_ticks(pid: u32) -> u64 {
            fs::read_to_string(format!("/proc/{pid}/stat"))
                .unwrap()
                .rsplit_once(')')
                .unwrap()
                .1
                .split_whitespace()
                .nth(19)
                .unwrap()
                .parse()
                .unwrap()
        }

        fn wait_empty(scope_dir: &Path) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !scope_empty(scope_dir).unwrap() {
                assert!(Instant::now() < deadline, "scope did not become empty");
                thread::sleep(Duration::from_millis(10));
            }
        }

        fn spawn_in_scope(
            net: &PinnedNetwork,
            scope_dir: &Path,
            program: &str,
            args: &[&str],
            pdeathsig_kill: bool,
            wait_settled: bool,
        ) -> Child {
            use std::os::fd::AsRawFd;
            let net_target = format!(
                "--net=/proc/{}/fd/{}",
                std::process::id(),
                net.file.as_raw_fd()
            );
            let mut cmd = Command::new("/usr/bin/bash");
            cmd.arg("-euc")
                .arg("IFS= read -r _; exec \"$@\"")
                .arg("roxiproxy-qa-gate")
                .args(["/usr/bin/nsenter", &net_target, "--", "/usr/bin/setpriv"]);
            if pdeathsig_kill {
                cmd.args([
                    "--pdeathsig",
                    "KILL",
                    "--bounding-set=-all",
                    "--inh-caps=-all",
                    "--ambient-caps=-all",
                    "--no-new-privs",
                ]);
            } else {
                cmd.args([
                    "--bounding-set=-all",
                    "--inh-caps=-all",
                    "--ambient-caps=-all",
                    "--no-new-privs",
                ]);
            }
            cmd.arg(program)
                .args(args)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let pid = child.id();
            fs::write(scope_dir.join("cgroup.procs"), pid.to_string()).unwrap();

            let expected_cg = format!(
                "0::/{}",
                scope_dir.strip_prefix("/sys/fs/cgroup").unwrap().display()
            );
            let expected_net = identity(&net.file).unwrap();
            let expected_exe = fs::canonicalize(program).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                assert!(Instant::now() < deadline, "scoped process did not settle");
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("scoped child exited before gate with {status}");
                }
                let cg_ok = fs::read_to_string(format!("/proc/{pid}/cgroup"))
                    .map(|c| c.trim() == expected_cg)
                    .unwrap_or(false);
                if cg_ok {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();

            if wait_settled {
                loop {
                    assert!(
                        Instant::now() < deadline,
                        "scoped child did not enter netns/program"
                    );
                    let net_ok = File::open(format!("/proc/{pid}/ns/net"))
                        .ok()
                        .and_then(|f| identity(&f).ok())
                        .is_some_and(|id| id == expected_net);
                    let exe_ok = fs::read_link(format!("/proc/{pid}/exe")).ok().as_deref()
                        == Some(expected_exe.as_path());
                    if net_ok && exe_ok {
                        break;
                    }
                    if let Some(status) = child.try_wait().unwrap() {
                        panic!("scoped child exited early after gate with {status}");
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            child
        }

        fn run_scoped_probe(
            net: &PinnedNetwork,
            scope_dir: &Path,
            family: &str,
            proto: &str,
            host: &str,
        ) -> Option<String> {
            let child = spawn_in_scope(
                net,
                scope_dir,
                "/usr/bin/python3",
                &["-I", "-c", PROBE_SCRIPT, family, proto, host, "4100"],
                true,
                false,
            );
            let out = child.wait_with_output().unwrap();
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                assert_eq!(
                    out.status.code(),
                    Some(42),
                    "unexpected probe failure: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                None
            }
        }

        fn run_unconfined_probe(
            net: &PinnedNetwork,
            family: &str,
            proto: &str,
            host: &str,
        ) -> Option<String> {
            let out = net
                .command(
                    "/usr/bin/python3",
                    &["-I", "-c", PROBE_SCRIPT, family, proto, host, "4100"],
                    None,
                )
                .unwrap();
            if out.status.success() {
                Some(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                assert_eq!(out.status.code(), Some(42));
                None
            }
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

        fn net_ip(net: &PinnedNetwork, args: &[&str]) {
            let out = net.command("/usr/bin/ip", args, None).unwrap();
            assert!(
                out.status.success(),
                "net_ip {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn spawn_peer_gate(
            tag: &str,
            stat_path: &Path,
            bind_ips: &[&str],
            keep_on_parent_death: bool,
            outer_net: (u64, u64),
        ) -> (Child, u32) {
            let mut cmd = if keep_on_parent_death {
                let mut c = Command::new("/usr/bin/setpriv");
                c.args(["--pdeathsig", "KILL", "/usr/bin/unshare"]);
                c
            } else {
                Command::new("/usr/bin/unshare")
            };
            cmd.args([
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
            .args(bind_ips)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            let pid = child.id();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                assert!(Instant::now() < deadline, "peer netns did not appear");
                if let Some(status) = child.try_wait().unwrap() {
                    panic!("peer exited early before gate with {status}");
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

        fn disable_ipv6_dad_in_peer(pid: u32) {
            let pid_s = pid.to_string();
            let out = Command::new("/usr/bin/nsenter")
                .args([
                    "-t",
                    &pid_s,
                    "-n",
                    "/usr/bin/bash",
                    "-c",
                    "echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad && echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad && echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter && echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter",
                ])
                .env_clear()
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "peer accept_dad=0 failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn finish_peer_ready(child: &mut Child) {
            child.stdin.take().unwrap().write_all(b"GO\n").unwrap();
            let mut line = String::new();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.trim(), "READY");
            drop(reader);
        }

        fn setup_dual_topology(
            net: &PinnedNetwork,
            state_dir: &Path,
            keep_on_parent_death: bool,
        ) -> ((Child, u32, PathBuf), (Child, u32, PathBuf)) {
            let outer_net = identity(&net.file).unwrap();
            let sel_stat = state_dir.join("sel.count");
            let dir_stat = state_dir.join("dir.count");
            let (mut sel_child, sel_pid) = spawn_peer_gate(
                "SELECTED",
                &sel_stat,
                &["198.18.100.2", "fd00:100::2"],
                keep_on_parent_death,
                outer_net,
            );
            let (mut dir_child, dir_pid) = spawn_peer_gate(
                "DIRECT_LEAK",
                &dir_stat,
                &["198.18.100.2", "198.18.200.2", "fd00:100::2", "fd00:200::2"],
                keep_on_parent_death,
                outer_net,
            );

            assert!(
                net.command(
                    "/usr/bin/bash",
                    &[
                        "-c",
                        "echo 0 > /proc/sys/net/ipv6/conf/default/accept_dad && echo 0 > /proc/sys/net/ipv6/conf/all/accept_dad && echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter && echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter",
                    ],
                    None,
                )
                .unwrap()
                .status
                .success()
            );
            disable_ipv6_dad_in_peer(sel_pid);
            disable_ipv6_dad_in_peer(dir_pid);

            net_ip(net, &["link", "set", "lo", "up"]);
            net_ip(net, &["addr", "add", "198.18.100.1/32", "dev", "lo"]);
            net_ip(
                net,
                &["-6", "addr", "add", "fd00:100::1/128", "dev", "lo", "nodad"],
            );
            let sel_pid_s = sel_pid.to_string();
            net_ip(
                net,
                &[
                    "link", "add", "rp_sel", "type", "veth", "peer", "name", "peer_sel",
                ],
            );
            net_ip(net, &["link", "set", "peer_sel", "netns", &sel_pid_s]);
            net_ip(net, &["link", "set", "rp_sel", "up"]);
            net_ip(net, &["addr", "add", "198.18.11.1/24", "dev", "rp_sel"]);
            net_ip(
                net,
                &[
                    "-6",
                    "addr",
                    "add",
                    "fd00:11::1/64",
                    "dev",
                    "rp_sel",
                    "nodad",
                ],
            );

            peer_ip(sel_pid, &["link", "set", "lo", "up"]);
            peer_ip(sel_pid, &["link", "set", "peer_sel", "up"]);
            peer_ip(
                sel_pid,
                &["addr", "add", "198.18.11.2/24", "dev", "peer_sel"],
            );
            peer_ip(sel_pid, &["addr", "add", "198.18.100.2/32", "dev", "lo"]);
            peer_ip(
                sel_pid,
                &[
                    "-6",
                    "addr",
                    "add",
                    "fd00:11::2/64",
                    "dev",
                    "peer_sel",
                    "nodad",
                ],
            );
            peer_ip(
                sel_pid,
                &["-6", "addr", "add", "fd00:100::2/128", "dev", "lo", "nodad"],
            );
            peer_ip(
                sel_pid,
                &[
                    "-4",
                    "route",
                    "add",
                    "198.18.100.1/32",
                    "via",
                    "198.18.11.1",
                    "dev",
                    "peer_sel",
                ],
            );
            peer_ip(
                sel_pid,
                &[
                    "-6",
                    "route",
                    "add",
                    "fd00:100::1/128",
                    "via",
                    "fd00:11::1",
                    "dev",
                    "peer_sel",
                ],
            );

            let dir_pid_s = dir_pid.to_string();
            net_ip(
                net,
                &[
                    "link", "add", "rp_dir", "type", "veth", "peer", "name", "peer_dir",
                ],
            );
            net_ip(net, &["link", "set", "peer_dir", "netns", &dir_pid_s]);
            net_ip(net, &["link", "set", "rp_dir", "up"]);
            net_ip(net, &["addr", "add", "198.18.12.1/24", "dev", "rp_dir"]);
            net_ip(
                net,
                &[
                    "-6",
                    "addr",
                    "add",
                    "fd00:12::1/64",
                    "dev",
                    "rp_dir",
                    "nodad",
                ],
            );

            peer_ip(dir_pid, &["link", "set", "lo", "up"]);
            peer_ip(dir_pid, &["link", "set", "peer_dir", "up"]);
            peer_ip(
                dir_pid,
                &["addr", "add", "198.18.12.2/24", "dev", "peer_dir"],
            );
            for v4 in ["198.18.100.2/32", "198.18.200.2/32"] {
                peer_ip(dir_pid, &["addr", "add", v4, "dev", "lo"]);
            }
            peer_ip(
                dir_pid,
                &[
                    "-6",
                    "addr",
                    "add",
                    "fd00:12::2/64",
                    "dev",
                    "peer_dir",
                    "nodad",
                ],
            );
            for v6 in ["fd00:100::2/128", "fd00:200::2/128"] {
                peer_ip(dir_pid, &["-6", "addr", "add", v6, "dev", "lo", "nodad"]);
            }
            peer_ip(
                dir_pid,
                &[
                    "-4",
                    "route",
                    "add",
                    "198.18.100.1/32",
                    "via",
                    "198.18.12.1",
                    "dev",
                    "peer_dir",
                ],
            );
            peer_ip(
                dir_pid,
                &[
                    "-6",
                    "route",
                    "add",
                    "fd00:100::1/128",
                    "via",
                    "fd00:12::1",
                    "dev",
                    "peer_dir",
                ],
            );

            finish_peer_ready(&mut sel_child);
            finish_peer_ready(&mut dir_child);

            // Adversarial `main` table: ALL selected and unselected destinations default via rp_dir!
            for v4_dst in ["198.18.100.2/32", "198.18.200.2/32"] {
                net_ip(
                    net,
                    &[
                        "-4",
                        "route",
                        "add",
                        v4_dst,
                        "via",
                        "198.18.12.2",
                        "dev",
                        "rp_dir",
                        "src",
                        "198.18.100.1",
                    ],
                );
            }
            for v6_dst in ["fd00:100::2/128", "fd00:200::2/128"] {
                net_ip(
                    net,
                    &[
                        "-6",
                        "route",
                        "add",
                        v6_dst,
                        "via",
                        "fd00:12::2",
                        "dev",
                        "rp_dir",
                        "src",
                        "fd00:100::1",
                    ],
                );
            }

            // Passive packet-probe table inside `peer_dir` netns: catches ANY raw SYN or UDP packet on port 4100.
            let dir_probe = "create table inet qa_dir_probe\n\
                add chain inet qa_dir_probe input { type filter hook input priority 0; policy accept; }\n\
                add rule inet qa_dir_probe input tcp dport 4100 counter\n\
                add rule inet qa_dir_probe input udp dport 4100 counter\n";
            let mut probe_cmd = Command::new("/usr/bin/nsenter")
                .args(["-t", &dir_pid_s, "-n", "/usr/bin/nft", "-f", "-"])
                .env_clear()
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            probe_cmd
                .stdin
                .take()
                .unwrap()
                .write_all(dir_probe.as_bytes())
                .unwrap();
            assert!(probe_cmd.wait().unwrap().success());

            // Pre-existing foreign objects inside the anchored netns that must NEVER be touched.
            let foreign_nft = "create table inet rp_foreign { comment \"foreign\"; }\n\
                add chain inet rp_foreign output { type filter hook output priority 300; policy accept; }\n";
            assert!(
                net.command("/usr/bin/nft", &["-f", "-"], Some(foreign_nft))
                    .unwrap()
                    .status
                    .success()
            );
            net_ip(
                net,
                &["-4", "rule", "add", "priority", "29999", "table", "59999"],
            );
            net_ip(
                net,
                &[
                    "-4",
                    "route",
                    "add",
                    "198.18.250.0/24",
                    "via",
                    "198.18.12.2",
                    "dev",
                    "rp_dir",
                    "table",
                    "59999",
                ],
            );

            (
                (sel_child, sel_pid, sel_stat),
                (dir_child, dir_pid, dir_stat),
            )
        }

        fn dir_probe_packet_sum(dir_pid: u32) -> u64 {
            let pid_s = dir_pid.to_string();
            let out = Command::new("/usr/bin/nsenter")
                .args([
                    "-t",
                    &pid_s,
                    "-n",
                    "/usr/bin/nft",
                    "-j",
                    "list",
                    "table",
                    "inet",
                    "qa_dir_probe",
                ])
                .env_clear()
                .output()
                .unwrap();
            assert!(out.status.success());
            let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            json["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|e| e.get("rule"))
                .flat_map(|r| r["expr"].as_array().unwrap().iter())
                .filter_map(|ex| ex.get("counter"))
                .map(|c| c["packets"].as_u64().unwrap())
                .sum()
        }

        fn dual_plan_dto() -> AnchoredRoutePlanDto {
            AnchoredRoutePlanDto {
                egress_ifname: "rp_sel".to_owned(),
                ipv4: Some(Ipv4RouteTargetDto {
                    destination: Ipv4Addr::new(198, 18, 100, 2),
                    prefix_len: 32,
                    gateway: Some(Ipv4Addr::new(198, 18, 11, 2)),
                    source: Some(Ipv4Addr::new(198, 18, 100, 1)),
                }),
                ipv6: Some(Ipv6RouteTargetDto {
                    destination: "fd00:100::2".parse::<Ipv6Addr>().unwrap(),
                    prefix_len: 128,
                    gateway: Some("fd00:11::2".parse::<Ipv6Addr>().unwrap()),
                    source: Some("fd00:100::1".parse::<Ipv6Addr>().unwrap()),
                }),
            }
        }

        fn build_spec(lease: &ProvisionedNamespace, pid: u32, uid: u32) -> RouteSpec {
            let rec = lease.record();
            let scope_id = rec.scope.unwrap();
            let net_id = rec.network.unwrap();
            let (user_device, user_inode) =
                ns_identity(Path::new(&format!("/proc/{pid}/ns/user"))).unwrap();
            RouteSpec {
                key: rec.key,
                owner: RouteOwner {
                    peer: Owner { uid, pid },
                    start_ticks: read_start_ticks(pid),
                    scope_device: scope_id.0,
                    scope_inode: scope_id.1,
                    net_device: net_id.0,
                    net_inode: net_id.1,
                    user_device,
                    user_inode,
                    boot_id: rec.boot_id,
                },
                revisions: RevisionFence {
                    application: 10,
                    group: Some(20),
                    profile: 30,
                },
            }
        }

        fn open_anchored_net(state: &Path, key: RouteKey) -> (ProvisionRecord, PinnedNetwork) {
            let ledger = ProvisionLedger::open(state).unwrap();
            let rec = ledger.find(key).unwrap().unwrap();
            let anchor = AnchorLocation::new(state, rec, true).unwrap();
            let net = anchor
                .open(rec.anchor.unwrap(), rec.network.unwrap())
                .unwrap();
            (rec, net)
        }

        crate::actions::native_fixture_launcher::check_fixture_context().unwrap();
        let parent_uid = mapped_parent_uid().unwrap();
        let parent = ProvisionedNamespace::fixture_parent().unwrap();

        // Subprocess controller mode for Scenario 2 (SIGKILL while Active).
        if let Some(state_dir) = std::env::var_os("ROXI_QA_ANCHORED_CRASH_STATE") {
            let state = Path::new(&state_dir);
            let slot: u64 = std::env::var("ROXI_QA_ANCHORED_CRASH_SLOT")
                .unwrap()
                .parse()
                .unwrap();
            let key = RouteKey {
                slot,
                generation: 1,
            };
            let mut lease = ProvisionedNamespace::provision_anchored_fixture(state, key).unwrap();
            let scope_dir = lease.scope_path_ref().to_path_buf();
            let rec = lease.record();
            let net = AnchorLocation::new(state, rec, true)
                .unwrap()
                .open(rec.anchor.unwrap(), rec.network.unwrap())
                .unwrap();
            // Spawn peers and live confined member WITHOUT pdeathsig so they survive controller SIGKILL.
            let ((sel_c, sel_pid, _), (dir_c, dir_pid, _)) =
                setup_dual_topology(&net, state, false);
            let member = spawn_in_scope(&net, &scope_dir, "/usr/bin/sleep", &["60"], false, true);
            let spec = build_spec(&lease, member.id(), parent_uid);
            lease.associate_route(spec, parent_uid).unwrap();
            lease.into_route_handover().unwrap();

            let dto = dual_plan_dto();
            let mut lifecycle =
                open_anchored_route_lifecycle_fixture(state, parent_uid, Some((spec, dto)))
                    .unwrap();
            let now = Instant::now();
            let receipt = lifecycle
                .admit(spec, spec.owner, spec.revisions, true, now)
                .unwrap();
            lifecycle
                .apply(receipt, spec.owner, spec.revisions, now)
                .unwrap();
            drop(lifecycle);
            assert_eq!(
                run_scoped_probe(&net, &scope_dir, "4", "tcp", "198.18.100.2").as_deref(),
                Some("SELECTED:tcp4")
            );
            // Forget local Child handles (so no Drop kills them) and write PIDs for parent cleanup.
            let ready = CrashReady {
                spec,
                member_pid: member.id(),
                peer_sel_pid: sel_pid,
                peer_dir_pid: dir_pid,
            };
            std::mem::forget(member);
            std::mem::forget(sel_c);
            std::mem::forget(dir_c);
            fs::write(state.join("qa-ready"), serde_json::to_vec(&ready).unwrap()).unwrap();
            loop {
                thread::sleep(Duration::from_secs(1));
            }
        }

        // === Scenario 1: Dual-stack selected-provider lifecycle + leak prevention + clean revoke & release ===
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 61,
                generation: 1,
            };
            let mut lease =
                ProvisionedNamespace::provision_anchored_fixture(state.path(), key).unwrap();
            let scope_dir = lease.scope_path_ref().to_path_buf();
            let rec0 = lease.record();
            let net = AnchorLocation::new(state.path(), rec0, true)
                .unwrap()
                .open(rec0.anchor.unwrap(), rec0.network.unwrap())
                .unwrap();
            let ((_sel_g, _sel_pid, _sel_stat), (_dir_g, dir_pid, dir_stat)) =
                setup_dual_topology(&net, state.path(), true);
            let _sel_g = ChildGuard(_sel_g);
            let _dir_g = ChildGuard(_dir_g);

            let mut member = ChildGuard(spawn_in_scope(
                &net,
                &scope_dir,
                "/usr/bin/sleep",
                &["60"],
                true,
                true,
            ));
            let spec = build_spec(&lease, member.0.id(), parent_uid);
            lease.associate_route(spec, parent_uid).unwrap();
            let rec = lease.into_route_handover().unwrap();
            let id = AnchoredRouteIdentity::derive(&spec);
            let prov_table = format!("rp_recover_{}", &provision_marker(rec)[4..]);

            // Before apply: inert quarantine drops all probes from confined member.
            for (fam, proto, host) in [
                ("4", "tcp", "198.18.100.2"),
                ("4", "udp", "198.18.100.2"),
                ("6", "tcp", "fd00:100::2"),
                ("6", "udp", "fd00:100::2"),
            ] {
                assert_eq!(run_scoped_probe(&net, &scope_dir, fam, proto, host), None);
            }
            assert_eq!(dir_probe_packet_sum(dir_pid), 0);

            let foreign_nft_before = net
                .nft_json(&["list", "table", "inet", "rp_foreign"])
                .unwrap();
            let foreign_rule_before = net
                .command("/usr/bin/ip", &["-N", "-j", "-4", "rule", "show"], None)
                .unwrap()
                .stdout;
            let foreign_route_before = net
                .command(
                    "/usr/bin/ip",
                    &["-N", "-j", "-4", "route", "show", "table", "59999"],
                    None,
                )
                .unwrap()
                .stdout;

            let dto = dual_plan_dto();
            let mut lifecycle =
                open_anchored_route_lifecycle_fixture(state.path(), parent_uid, Some((spec, dto)))
                    .unwrap();
            let now = Instant::now();
            let receipt = lifecycle
                .admit(spec, spec.owner, spec.revisions, true, now)
                .unwrap();
            lifecycle
                .apply(receipt, spec.owner, spec.revisions, now)
                .unwrap();

            // Active: all 4 dual-stack probes from confined member succeed via rp_sel!
            for (fam, proto, host, expected) in [
                ("4", "tcp", "198.18.100.2", "SELECTED:tcp4"),
                ("4", "udp", "198.18.100.2", "SELECTED:udp4"),
                ("6", "tcp", "fd00:100::2", "SELECTED:tcp6"),
                ("6", "udp", "fd00:100::2", "SELECTED:udp6"),
            ] {
                assert_eq!(
                    run_scoped_probe(&net, &scope_dir, fam, proto, host).as_deref(),
                    Some(expected)
                );
            }

            // Unselected destinations and unconfined same-netns callers remain strictly blocked!
            for (fam, proto, host) in [
                ("4", "tcp", "198.18.200.2"),
                ("4", "udp", "198.18.200.2"),
                ("6", "tcp", "fd00:200::2"),
                ("6", "udp", "fd00:200::2"),
            ] {
                assert_eq!(run_scoped_probe(&net, &scope_dir, fam, proto, host), None);
            }
            for (fam, proto, host) in [("4", "tcp", "198.18.100.2"), ("6", "udp", "fd00:100::2")] {
                assert_eq!(run_unconfined_probe(&net, fam, proto, host), None);
            }
            assert_eq!(fs::read_to_string(&dir_stat).unwrap(), "0");
            assert_eq!(dir_probe_packet_sum(dir_pid), 0);

            // Verify inert guard dropped atomically upon activation and active route tables exist.
            let tables_raw = String::from_utf8(
                net.command("/usr/bin/nft", &["list", "tables"], None)
                    .unwrap()
                    .stdout,
            )
            .unwrap();
            assert!(!tables_raw.contains(&prov_table));
            assert!(tables_raw.contains(&format!("table inet {}", id.table_name)));
            assert!(tables_raw.contains(&format!("table ip {}", id.table_name)));
            assert!(tables_raw.contains(&format!("table ip6 {}", id.table_name)));

            // Revoke while confined member is still alive!
            lifecycle.revoke(spec, spec.owner).unwrap();
            for (fam, proto, host) in [
                ("4", "tcp", "198.18.100.2"),
                ("4", "udp", "198.18.100.2"),
                ("6", "tcp", "fd00:100::2"),
                ("6", "udp", "fd00:100::2"),
            ] {
                assert_eq!(run_scoped_probe(&net, &scope_dir, fam, proto, host), None);
            }
            assert_eq!(dir_probe_packet_sum(dir_pid), 0);

            let tables_after_revoke = String::from_utf8(
                net.command("/usr/bin/nft", &["list", "tables"], None)
                    .unwrap()
                    .stdout,
            )
            .unwrap();
            assert!(tables_after_revoke.contains(&prov_table));
            assert!(tables_after_revoke.contains(&format!("table inet {}", id.table_name)));
            assert!(!tables_after_revoke.contains(&format!("table ip {}", id.table_name)));
            assert!(!tables_after_revoke.contains(&format!("table ip6 {}", id.table_name)));

            // Release must fail while member is alive, then succeed cleanly once empty.
            assert!(matches!(
                lifecycle.release(spec, spec.owner),
                Err(LifecycleError::RecoveryRequired)
            ));
            // Oops! Notice `release()` sets `RecoveryRequired` if `release_block_if_empty` fails,
            // so test kill+reconcile+release cleanly right after verifying populated refusal on Scenario 2,
            // OR let's keep Scenario 1 focused on clean release after member stops! Wait: calling release()
            // while populated transitions to RecoveryRequired (by design of RouteLifecycle). Let's verify clean
            // release here AFTER stopping `member`, and test populated refusal explicitly in Scenario 2!
            // Actually, since `release()` was already called above and transitioned to RecoveryRequired,
            // wait: if we drop lifecycle, reopen via `reconcile_and_release_anchored_route_fixture`, that ALSO works,
            // OR move the populated-release refusal check solely to Scenario 2 so Scenario 1 tests clean `lifecycle.release()`!
            // Wait — testing clean `lifecycle.release()` BEFORE any RecoveryRequired in Scenario 1 is much cleaner!
            drop(lifecycle);
            let mut lifecycle =
                open_anchored_route_lifecycle_fixture(state.path(), parent_uid, None).unwrap();
            let _ = member.0.kill();
            let _ = member.0.wait();
            wait_empty(&scope_dir);
            lifecycle.release_recovered(spec).unwrap();
            drop(lifecycle);

            // Check foreign untouched, then finish empty-scope release!
            assert_eq!(
                net.nft_json(&["list", "table", "inet", "rp_foreign"])
                    .unwrap(),
                foreign_nft_before
            );
            assert_eq!(
                net.command("/usr/bin/ip", &["-N", "-j", "-4", "rule", "show"], None)
                    .unwrap()
                    .stdout,
                foreign_rule_before
            );
            assert_eq!(
                net.command(
                    "/usr/bin/ip",
                    &["-N", "-j", "-4", "route", "show", "table", "59999"],
                    None,
                )
                .unwrap()
                .stdout,
                foreign_route_before
            );
            drop(net);

            assert_eq!(
                recover_associated_scope_fixture(
                    state.path(),
                    CombinedRecoveryRequest {
                        key,
                        allowed_uid: parent_uid,
                    },
                )
                .unwrap(),
                CombinedRecoveryStatus::ReleasedEmptyAssociatedScope
            );
            let backend =
                HostRecoveryBackend::for_fixture(state.path(), &parent, parent_uid).unwrap();
            let mgr = RouteLifecycle::open(backend, OwnershipJournal::open(state.path()).unwrap())
                .unwrap();
            assert_eq!(mgr.next_generation(61), Some(2));
        }

        // === Scenario 1B: Direct clean `lifecycle.release(spec, owner)` on empty scope without RecoveryRequired ===
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 68,
                generation: 1,
            };
            let mut lease =
                ProvisionedNamespace::provision_anchored_fixture(state.path(), key).unwrap();
            let scope_dir = lease.scope_path_ref().to_path_buf();
            let rec0 = lease.record();
            let net = AnchorLocation::new(state.path(), rec0, true)
                .unwrap()
                .open(rec0.anchor.unwrap(), rec0.network.unwrap())
                .unwrap();
            let ((sel_c, _, _), (dir_c, _, _)) = setup_dual_topology(&net, state.path(), true);
            let _sel_g = ChildGuard(sel_c);
            let _dir_g = ChildGuard(dir_c);
            let mut member = ChildGuard(spawn_in_scope(
                &net,
                &scope_dir,
                "/usr/bin/sleep",
                &["60"],
                true,
                true,
            ));
            let spec = build_spec(&lease, member.0.id(), parent_uid);
            lease.associate_route(spec, parent_uid).unwrap();
            lease.into_route_handover().unwrap();

            let mut lifecycle = open_anchored_route_lifecycle_fixture(
                state.path(),
                parent_uid,
                Some((spec, dual_plan_dto())),
            )
            .unwrap();
            let now = Instant::now();
            let receipt = lifecycle
                .admit(spec, spec.owner, spec.revisions, true, now)
                .unwrap();
            lifecycle
                .apply(receipt, spec.owner, spec.revisions, now)
                .unwrap();
            lifecycle.revoke(spec, spec.owner).unwrap();
            let _ = member.0.kill();
            let _ = member.0.wait();
            wait_empty(&scope_dir);
            lifecycle.release(spec, spec.owner).unwrap();
            assert_eq!(lifecycle.next_generation(68), Some(2));
            drop(lifecycle);
            drop(net);

            assert_eq!(
                recover_associated_scope_fixture(
                    state.path(),
                    CombinedRecoveryRequest {
                        key,
                        allowed_uid: parent_uid,
                    },
                )
                .unwrap(),
                CombinedRecoveryStatus::ReleasedEmptyAssociatedScope
            );
        }

        // === Scenario 2: Controller SIGKILL while Active + surviving member + restart recovery + release ===
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 62,
                generation: 1,
            };
            let mut controller = ChildGuard(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "actions::anchored_route::tests::actual_anchored_selected_provider_route_lifecycle_and_sigkill_recovery",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("ROXI_QA_ANCHORED_CRASH_STATE", state.path())
                    .env("ROXI_QA_ANCHORED_CRASH_SLOT", "62")
                    .stdin(Stdio::null())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap(),
            );
            let deadline = Instant::now() + Duration::from_secs(15);
            while !state.path().join("qa-ready").exists() {
                assert!(
                    Instant::now() < deadline && controller.0.try_wait().unwrap().is_none(),
                    "Scenario 2 controller exited early"
                );
                thread::sleep(Duration::from_millis(10));
            }
            let ready: CrashReady =
                serde_json::from_slice(&fs::read(state.path().join("qa-ready")).unwrap()).unwrap();
            let _member_guard = PidGuard(ready.member_pid);
            let _sel_guard = PidGuard(ready.peer_sel_pid);
            let _dir_guard = PidGuard(ready.peer_dir_pid);

            controller.0.kill().unwrap();
            controller.0.wait().unwrap();

            let scope_dir = scope_path(&parent, key);
            assert!(!scope_empty(&scope_dir).unwrap());

            // Pin the anchored namespace FD before `open_anchored_route_lifecycle_fixture`
            // acquires the exclusive `ProvisionLedger` lock for the lifecycle.
            let (rec, net) = open_anchored_net(state.path(), key);

            // Recover without any in-memory pending plan!
            let mut lifecycle =
                open_anchored_route_lifecycle_fixture(state.path(), parent_uid, None).unwrap();
            assert_eq!(lifecycle.recovered_entries(), vec![ready.spec]);

            // Surviving member still inside scope is now strictly cut off!
            let id = AnchoredRouteIdentity::derive(&ready.spec);
            for (fam, proto, host) in [
                ("4", "tcp", "198.18.100.2"),
                ("4", "udp", "198.18.100.2"),
                ("6", "tcp", "fd00:100::2"),
                ("6", "udp", "fd00:100::2"),
            ] {
                assert_eq!(run_scoped_probe(&net, &scope_dir, fam, proto, host), None);
            }
            assert_eq!(dir_probe_packet_sum(ready.peer_dir_pid), 0);

            let tables_raw = String::from_utf8(
                net.command("/usr/bin/nft", &["list", "tables"], None)
                    .unwrap()
                    .stdout,
            )
            .unwrap();
            let prov_table = format!("rp_recover_{}", &provision_marker(rec)[4..]);
            assert!(tables_raw.contains(&prov_table));
            assert!(tables_raw.contains(&format!("table inet {}", id.table_name)));
            assert!(!tables_raw.contains(&format!("table ip {}", id.table_name)));
            assert!(!tables_raw.contains(&format!("table ip6 {}", id.table_name)));
            assert!(tables_raw.contains("table inet rp_foreign"));
            drop(net);

            // Release while surviving member is still alive must refuse cleanly.
            assert!(matches!(
                lifecycle.release_recovered(ready.spec),
                Err(LifecycleError::RecoveryRequired)
            ));
            drop(lifecycle);

            // Kill surviving member, wait empty, and run combined release.
            rustix::process::kill_process(
                rustix::process::Pid::from_raw(ready.member_pid as i32).unwrap(),
                rustix::process::Signal::KILL,
            )
            .unwrap();
            wait_empty(&scope_dir);

            let report =
                reconcile_and_release_anchored_route_fixture(state.path(), parent_uid, key)
                    .unwrap();
            assert_eq!(report.recovered_keys, vec![key]);
            assert_eq!(report.released_key, Some(key));
            assert_eq!(
                report.scope_status,
                Some(CombinedRecoveryStatus::ReleasedEmptyAssociatedScope)
            );
            assert!(!scope_dir.exists());

            let backend =
                HostRecoveryBackend::for_fixture(state.path(), &parent, parent_uid).unwrap();
            let mgr = RouteLifecycle::open(backend, OwnershipJournal::open(state.path()).unwrap())
                .unwrap();
            assert_eq!(mgr.next_generation(62), Some(2));
        }

        // === Scenario 3a: Foreign same-name `inet rp_route` table collision -> untouched ===
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 63,
                generation: 1,
            };
            let mut lease =
                ProvisionedNamespace::provision_anchored_fixture(state.path(), key).unwrap();
            let scope_dir = lease.scope_path_ref().to_path_buf();
            let rec0 = lease.record();
            let net = AnchorLocation::new(state.path(), rec0, true)
                .unwrap()
                .open(rec0.anchor.unwrap(), rec0.network.unwrap())
                .unwrap();
            let ((sel_c, _, _), (dir_c, _, _)) = setup_dual_topology(&net, state.path(), true);
            let _sel_g = ChildGuard(sel_c);
            let _dir_g = ChildGuard(dir_c);
            let member = ChildGuard(spawn_in_scope(
                &net,
                &scope_dir,
                "/usr/bin/sleep",
                &["60"],
                true,
                true,
            ));
            let spec = build_spec(&lease, member.0.id(), parent_uid);
            lease.associate_route(spec, parent_uid).unwrap();
            lease.into_route_handover().unwrap();

            let id = AnchoredRouteIdentity::derive(&spec);
            assert!(
                net.command(
                    "/usr/bin/nft",
                    &["-f", "-",],
                    Some(&format!(
                        "create table inet {} {{ comment \"foreign\"; }}\n",
                        id.table_name
                    )),
                )
                .unwrap()
                .status
                .success()
            );
            let before = net
                .nft_json(&["list", "table", "inet", &id.table_name])
                .unwrap();

            // First, pre-existing foreign table rejects startup cleanly without mutation.
            assert!(matches!(
                open_anchored_route_lifecycle_fixture(
                    state.path(),
                    parent_uid,
                    Some((spec, dual_plan_dto())),
                ),
                Err(LifecycleError::RecoveryRequired)
            ));
            assert_eq!(
                net.nft_json(&["list", "table", "inet", &id.table_name])
                    .unwrap(),
                before
            );

            // Second, concurrent foreign table injected after open rejects `apply()` untouched.
            assert!(
                net.command(
                    "/usr/bin/nft",
                    &["delete", "table", "inet", &id.table_name],
                    None,
                )
                .unwrap()
                .status
                .success()
            );
            let mut lifecycle = open_anchored_route_lifecycle_fixture(
                state.path(),
                parent_uid,
                Some((spec, dual_plan_dto())),
            )
            .unwrap();
            assert!(
                net.command(
                    "/usr/bin/nft",
                    &["-f", "-"],
                    Some(&format!(
                        "create table inet {} {{ comment \"foreign\"; }}\n",
                        id.table_name
                    )),
                )
                .unwrap()
                .status
                .success()
            );
            let before_apply = net
                .nft_json(&["list", "table", "inet", &id.table_name])
                .unwrap();
            let now = Instant::now();
            let receipt = lifecycle
                .admit(spec, spec.owner, spec.revisions, true, now)
                .unwrap();
            assert!(matches!(
                lifecycle.apply(receipt, spec.owner, spec.revisions, now),
                Err(LifecycleError::RecoveryRequired)
            ));
            assert_eq!(
                net.nft_json(&["list", "table", "inet", &id.table_name])
                    .unwrap(),
                before_apply
            );
        }

        // === Scenario 3b: Preflight IPv6 rule collision + Partial-install crash recovery ===
        {
            // 3b-1: Foreign `-6 rule` at `id.priority` refuses `install` with zero IPv4 mutation.
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 64,
                generation: 1,
            };
            let mut lease =
                ProvisionedNamespace::provision_anchored_fixture(state.path(), key).unwrap();
            let scope_dir = lease.scope_path_ref().to_path_buf();
            let rec0 = lease.record();
            let net = AnchorLocation::new(state.path(), rec0, true)
                .unwrap()
                .open(rec0.anchor.unwrap(), rec0.network.unwrap())
                .unwrap();
            let ((sel_c, _, _), (dir_c, _, _)) = setup_dual_topology(&net, state.path(), true);
            let _sel_g = ChildGuard(sel_c);
            let _dir_g = ChildGuard(dir_c);
            let member = ChildGuard(spawn_in_scope(
                &net,
                &scope_dir,
                "/usr/bin/sleep",
                &["60"],
                true,
                true,
            ));
            let spec = build_spec(&lease, member.0.id(), parent_uid);
            lease.associate_route(spec, parent_uid).unwrap();
            lease.into_route_handover().unwrap();

            let id = AnchoredRouteIdentity::derive(&spec);
            let prio_s = id.priority.to_string();
            net_ip(
                &net,
                &["-6", "rule", "add", "priority", &prio_s, "lookup", "59998"],
            );
            assert!(matches!(
                open_anchored_route_lifecycle_fixture(
                    state.path(),
                    parent_uid,
                    Some((spec, dual_plan_dto())),
                ),
                Err(LifecycleError::RecoveryRequired)
            ));
            net_ip(
                &net,
                &["-6", "rule", "del", "priority", &prio_s, "lookup", "59998"],
            );

            let mut lifecycle = open_anchored_route_lifecycle_fixture(
                state.path(),
                parent_uid,
                Some((spec, dual_plan_dto())),
            )
            .unwrap();
            net_ip(
                &net,
                &["-6", "rule", "add", "priority", &prio_s, "lookup", "59998"],
            );
            let now = Instant::now();
            let receipt = lifecycle
                .admit(spec, spec.owner, spec.revisions, true, now)
                .unwrap();
            assert!(matches!(
                lifecycle.apply(receipt, spec.owner, spec.revisions, now),
                Err(LifecycleError::RecoveryRequired)
            ));
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(
                    &net.command(
                        "/usr/bin/ip",
                        &["-N", "-j", "-4", "route", "show", "table", "all"],
                        None,
                    )
                    .unwrap()
                    .stdout
                )
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["table"].as_str() == Some(&id.table_id_str()))
                .count(),
                0
            );
            let v6_rules_str = String::from_utf8(
                net.command("/usr/bin/ip", &["-6", "rule", "show"], None)
                    .unwrap()
                    .stdout,
            )
            .unwrap();
            assert!(v6_rules_str.contains(&format!("{prio_s}:")));
            drop(lifecycle);
            drop(net);

            // 3b-2: Partial-install crash recovery (Blocked `inet rp_route` + IPv4 routes only -> clean reconcile & release).
            let state2 = tempfile::tempdir().unwrap();
            fs::set_permissions(state2.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key2 = RouteKey {
                slot: 65,
                generation: 1,
            };
            let mut lease2 =
                ProvisionedNamespace::provision_anchored_fixture(state2.path(), key2).unwrap();
            let scope_dir2 = lease2.scope_path_ref().to_path_buf();
            let rec2 = lease2.record();
            let net2 = AnchorLocation::new(state2.path(), rec2, true)
                .unwrap()
                .open(rec2.anchor.unwrap(), rec2.network.unwrap())
                .unwrap();
            let ((sel_c2, _, _), (dir_c2, _, _)) = setup_dual_topology(&net2, state2.path(), true);
            let _sel_g2 = ChildGuard(sel_c2);
            let _dir_g2 = ChildGuard(dir_c2);
            let mut member2 = ChildGuard(spawn_in_scope(
                &net2,
                &scope_dir2,
                "/usr/bin/sleep",
                &["60"],
                true,
                true,
            ));
            let spec2 = build_spec(&lease2, member2.0.id(), parent_uid);
            lease2.associate_route(spec2, parent_uid).unwrap();
            lease2.into_route_handover().unwrap();

            let id2 = AnchoredRouteIdentity::derive(&spec2);
            let sel_ifindex: u64 = serde_json::from_slice::<serde_json::Value>(
                &net2
                    .command(
                        "/usr/bin/ip",
                        &["-N", "-j", "link", "show", "dev", "rp_sel"],
                        None,
                    )
                    .unwrap()
                    .stdout,
            )
            .unwrap()[0]["ifindex"]
                .as_u64()
                .unwrap();
            let plan2 = SelectedProviderPlan::try_from(dual_plan_dto()).unwrap();
            save_route_binding(
                state2.path(),
                &RouteBinding {
                    version: 1,
                    spec: spec2,
                    identity: id2.clone(),
                    plan: plan2,
                    egress_ifindex: sel_ifindex,
                },
            )
            .unwrap();
            let blocked_nft = format!(
                "create table inet {} {{ comment \"{}\"; }}\n\
                 add chain inet {} input {{ type filter hook input priority 0; policy drop; }}\n\
                 add chain inet {} output {{ type filter hook output priority 0; policy drop; }}\n\
                 add chain inet {} forward {{ type filter hook forward priority 0; policy drop; }}\n\
                 add chain inet {} egress {{ type filter hook postrouting priority 0; policy drop; }}\n",
                id2.table_name,
                id2.marker,
                id2.table_name,
                id2.table_name,
                id2.table_name,
                id2.table_name
            );
            assert!(
                net2.command("/usr/bin/nft", &["-f", "-"], Some(&blocked_nft))
                    .unwrap()
                    .status
                    .success()
            );
            net_ip(
                &net2,
                &[
                    "-4",
                    "route",
                    "add",
                    "unreachable",
                    "default",
                    "table",
                    &id2.table_id_str(),
                    "metric",
                    "32767",
                    "proto",
                    &id2.protocol_str(),
                ],
            );
            let mut journal = OwnershipJournal::open(state2.path()).unwrap();
            let mut payload = JournalPayload::default();
            payload.generations.insert(key2.slot, key2.generation);
            payload.entries.insert(
                key2.slot,
                JournalEntry {
                    spec: spec2,
                    phase: RoutePhase::Blocked,
                    intent: JournalIntent::Install,
                },
            );
            journal.commit(payload).unwrap();
            drop(journal);
            drop(net2);

            let _ = member2.0.kill();
            let _ = member2.0.wait();
            wait_empty(&scope_dir2);

            let report =
                reconcile_and_release_anchored_route_fixture(state2.path(), parent_uid, key2)
                    .unwrap();
            assert_eq!(report.recovered_keys, vec![key2]);
            assert_eq!(report.released_key, Some(key2));
            assert_eq!(
                report.scope_status,
                Some(CombinedRecoveryStatus::ReleasedEmptyAssociatedScope)
            );
        }

        // === Scenario 3c: Numeric-ID-only refusal on recovery (zero nft `rp_route` tables) ===
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 66,
                generation: 1,
            };
            let mut lease =
                ProvisionedNamespace::provision_anchored_fixture(state.path(), key).unwrap();
            let scope_dir = lease.scope_path_ref().to_path_buf();
            let rec0 = lease.record();
            let net = AnchorLocation::new(state.path(), rec0, true)
                .unwrap()
                .open(rec0.anchor.unwrap(), rec0.network.unwrap())
                .unwrap();
            let ((sel_c, _, _), (dir_c, _, _)) = setup_dual_topology(&net, state.path(), true);
            let _sel_g = ChildGuard(sel_c);
            let _dir_g = ChildGuard(dir_c);
            let mut member = ChildGuard(spawn_in_scope(
                &net,
                &scope_dir,
                "/usr/bin/sleep",
                &["60"],
                true,
                true,
            ));
            let spec = build_spec(&lease, member.0.id(), parent_uid);
            lease.associate_route(spec, parent_uid).unwrap();
            lease.into_route_handover().unwrap();

            let id = AnchoredRouteIdentity::derive(&spec);
            let sel_ifindex: u64 = serde_json::from_slice::<serde_json::Value>(
                &net.command(
                    "/usr/bin/ip",
                    &["-N", "-j", "link", "show", "dev", "rp_sel"],
                    None,
                )
                .unwrap()
                .stdout,
            )
            .unwrap()[0]["ifindex"]
                .as_u64()
                .unwrap();
            let plan = SelectedProviderPlan::try_from(dual_plan_dto()).unwrap();
            save_route_binding(
                state.path(),
                &RouteBinding {
                    version: 1,
                    spec,
                    identity: id.clone(),
                    plan,
                    egress_ifindex: sel_ifindex,
                },
            )
            .unwrap();
            // Create numeric routes/rules WITHOUT any `rp_route` nft table!
            net_ip(
                &net,
                &[
                    "-4",
                    "route",
                    "add",
                    "unreachable",
                    "default",
                    "table",
                    &id.table_id_str(),
                    "metric",
                    "32767",
                    "proto",
                    &id.protocol_str(),
                ],
            );
            net_ip(
                &net,
                &[
                    "-4",
                    "rule",
                    "add",
                    "priority",
                    &id.priority.to_string(),
                    "fwmark",
                    &id.fwmark_hex(),
                    "lookup",
                    &id.table_id_str(),
                ],
            );
            let before_routes = net
                .command(
                    "/usr/bin/ip",
                    &[
                        "-N",
                        "-j",
                        "-4",
                        "route",
                        "show",
                        "table",
                        &id.table_id_str(),
                    ],
                    None,
                )
                .unwrap()
                .stdout;

            let mut journal = OwnershipJournal::open(state.path()).unwrap();
            let mut payload = JournalPayload::default();
            payload.generations.insert(key.slot, key.generation);
            payload.entries.insert(
                key.slot,
                JournalEntry {
                    spec,
                    phase: RoutePhase::Active,
                    intent: JournalIntent::None,
                },
            );
            journal.commit(payload).unwrap();
            drop(journal);
            let _ = member.0.kill();
            let _ = member.0.wait();
            wait_empty(&scope_dir);

            assert!(matches!(
                open_anchored_route_lifecycle_fixture(state.path(), parent_uid, None),
                Err(LifecycleError::RecoveryRequired)
            ));
            // Must NOT have deleted routes inferred from numeric IDs alone!
            assert_eq!(
                net.command(
                    "/usr/bin/ip",
                    &[
                        "-N",
                        "-j",
                        "-4",
                        "route",
                        "show",
                        "table",
                        &id.table_id_str()
                    ],
                    None,
                )
                .unwrap()
                .stdout,
                before_routes
            );
        }

        // === Scenario 3d: Tampered `inet rp_route` refusal on recovery ===
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 69,
                generation: 1,
            };
            let mut lease =
                ProvisionedNamespace::provision_anchored_fixture(state.path(), key).unwrap();
            let scope_dir = lease.scope_path_ref().to_path_buf();
            let rec0 = lease.record();
            let net = AnchorLocation::new(state.path(), rec0, true)
                .unwrap()
                .open(rec0.anchor.unwrap(), rec0.network.unwrap())
                .unwrap();
            let ((sel_c, _, _), (dir_c, _, _)) = setup_dual_topology(&net, state.path(), true);
            let _sel_g = ChildGuard(sel_c);
            let _dir_g = ChildGuard(dir_c);
            let mut member = ChildGuard(spawn_in_scope(
                &net,
                &scope_dir,
                "/usr/bin/sleep",
                &["60"],
                true,
                true,
            ));
            let spec = build_spec(&lease, member.0.id(), parent_uid);
            lease.associate_route(spec, parent_uid).unwrap();
            lease.into_route_handover().unwrap();

            let mut lifecycle = open_anchored_route_lifecycle_fixture(
                state.path(),
                parent_uid,
                Some((spec, dual_plan_dto())),
            )
            .unwrap();
            let now = Instant::now();
            let receipt = lifecycle
                .admit(spec, spec.owner, spec.revisions, true, now)
                .unwrap();
            lifecycle
                .apply(receipt, spec.owner, spec.revisions, now)
                .unwrap();
            drop(lifecycle);

            let id = AnchoredRouteIdentity::derive(&spec);
            assert!(
                net.command(
                    "/usr/bin/nft",
                    &["add", "rule", "inet", &id.table_name, "output", "accept"],
                    None,
                )
                .unwrap()
                .status
                .success()
            );
            let tampered = net
                .nft_json(&["list", "table", "inet", &id.table_name])
                .unwrap();

            let _ = member.0.kill();
            let _ = member.0.wait();
            wait_empty(&scope_dir);

            assert!(matches!(
                open_anchored_route_lifecycle_fixture(state.path(), parent_uid, None),
                Err(LifecycleError::RecoveryRequired)
            ));
            assert_eq!(
                net.nft_json(&["list", "table", "inet", &id.table_name])
                    .unwrap(),
                tampered
            );
        }

        // === Scenario 4: Prior-boot `RouteAssociated` + `OwnershipJournal` + `RouteBinding` retirement ===
        {
            let state = tempfile::tempdir().unwrap();
            fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let key = RouteKey {
                slot: 67,
                generation: 4,
            };
            let mut old_boot = boot_id().unwrap();
            old_boot[0] ^= 0x80;
            let spec = RouteSpec {
                key,
                owner: RouteOwner {
                    peer: Owner {
                        uid: parent_uid,
                        pid: 4242,
                    },
                    start_ticks: 77,
                    scope_device: 11,
                    scope_inode: 12,
                    net_device: 13,
                    net_inode: 14,
                    user_device: 15,
                    user_inode: 16,
                    boot_id: old_boot,
                },
                revisions: RevisionFence {
                    application: 5,
                    group: Some(6),
                    profile: 7,
                },
            };
            let record = ProvisionRecord {
                version: 1,
                key,
                boot_id: old_boot,
                phase: ProvisionPhase::RouteAssociated,
                scope: Some((11, 12)),
                network: Some((13, 14)),
                anchor: Some(AnchorIdentity {
                    directory: (21, 22),
                    placeholder: (21, 23),
                    mount_namespace: (30, 24),
                    parent_mount: 25,
                    mount: Some(26),
                }),
                route_association: Some(RouteAssociation {
                    owner: spec.owner,
                    revisions: spec.revisions,
                }),
            };
            let ledger = ProvisionLedger::open(state.path()).unwrap();
            ledger.seed_record_for_tests(record).unwrap();
            drop(ledger);

            let plan = SelectedProviderPlan::try_from(dual_plan_dto()).unwrap();
            save_route_binding(
                state.path(),
                &RouteBinding {
                    version: 1,
                    spec,
                    identity: AnchoredRouteIdentity::derive(&spec),
                    plan,
                    egress_ifindex: 9,
                },
            )
            .unwrap();

            let mut journal = OwnershipJournal::open(state.path()).unwrap();
            let mut payload = JournalPayload::default();
            payload.generations.insert(key.slot, key.generation);
            payload.entries = BTreeMap::from([(
                key.slot,
                JournalEntry {
                    spec,
                    phase: RoutePhase::Active,
                    intent: JournalIntent::None,
                },
            )]);
            journal.commit(payload).unwrap();
            drop(journal);

            let lifecycle =
                open_anchored_route_lifecycle_fixture(state.path(), parent_uid, None).unwrap();
            assert_eq!(lifecycle.next_generation(67), Some(5));
            assert!(lifecycle.recovered_entries().is_empty());
            drop(lifecycle);
            assert!(!state.path().join("anchored-routes/67-4.json").exists());
        }
    }
}
