#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    actions::observe_application_traffic, adapters::applications::process_start_time,
};
use roxiproxy_network_helper::{
    actions::observe_fixture_flow,
    dto::{FlowOutcome, InterfaceKind},
};
use std::{
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn command(path: &str, args: &[&str]) {
    let output = Command::new(path).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{path} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn ip(args: &[&str]) {
    command("/usr/bin/ip", args);
}
fn peer_ip(pid: u32, args: &[&str]) {
    let p = pid.to_string();
    let mut full = vec!["-t", &p, "-n", "/usr/bin/ip"];
    full.extend_from_slice(args);
    command("/usr/bin/nsenter", &full);
}
fn guard_fixture() {
    let map = std::fs::read_to_string("/proc/self/uid_map").unwrap();
    let f: Vec<_> = map.split_whitespace().collect();
    assert_eq!(f.len(), 3);
    assert_eq!(f[0], "0");
    assert_ne!(f[1], "0");
    assert_eq!(f[2], "1");
    assert_eq!(rustix::process::geteuid().as_raw(), 0);
    for kind in ["net", "user"] {
        let parent = std::env::var(format!("ROXI_QA_PARENT_{}", kind.to_uppercase())).unwrap();
        assert_ne!(
            std::fs::read_link(format!("/proc/self/ns/{kind}"))
                .unwrap()
                .to_string_lossy(),
            parent
        );
    }
    let links = Command::new("/usr/bin/ip")
        .args(["-j", "link", "show"])
        .output()
        .unwrap();
    let links: Vec<serde_json::Value> = serde_json::from_slice(&links.stdout).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["ifname"], "lo");
}
fn read_ready(child: &mut Guard) {
    let mut line = String::new();
    BufReader::new(child.0.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "READY");
}
async fn owned(local: SocketAddr, peer: SocketAddr, protocol: &str) -> (u32, u64, u64, String) {
    let pid = std::process::id();
    let start = process_start_time(pid).unwrap();
    let r = observe_application_traffic(pid, start, None, 100)
        .await
        .unwrap();
    let socket = r
        .sockets
        .iter()
        .find(|s| {
            s.protocol == protocol
                && s.local == local.to_string()
                && s.peer == peer.to_string()
                && s.state == "ESTAB"
        })
        .unwrap_or_else(|| panic!("missing socket {local} -> {peer}: {:?}", r.sockets));
    (pid, start, socket.inode, socket.cookie.clone())
}
async fn tcp_evidence(client: &mut TcpStream, server: &mut TcpStream, expected: &str, wrong: &str) {
    let (pid, start, inode, cookie) = owned(
        client.local_addr().unwrap(),
        client.peer_addr().unwrap(),
        "tcp",
    )
    .await;
    let transfer = async {
        for _ in 0..50 {
            client.write_all(b"fixture-flow").await.unwrap();
            let mut bytes = [0; 12];
            server.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"fixture-flow");
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
    };
    let (report, ()) = tokio::join!(
        observe_fixture_flow(pid, start, inode, &cookie, expected, 600),
        transfer
    );
    let r = report.expect("loopback capture");
    println!("loopback {}", serde_json::to_string(&r).unwrap());
    assert_eq!(r.outcome, FlowOutcome::ExpectedInterfaceObserved);
    assert_eq!(r.interfaces.len(), 1);
    assert_eq!(r.interfaces[0].kind, InterfaceKind::Loopback);
    assert!(r.interfaces[0].packets > 0 && r.interfaces[0].observed_ip_bytes > 0);
    assert!(!r.provider_egress_verified);
    assert!(
        observe_fixture_flow(pid, start, inode, &cookie, wrong, 100)
            .await
            .is_err()
    );
    assert!(
        observe_fixture_flow(pid, start + 1, inode, &cookie, expected, 100)
            .await
            .is_err()
    );
    let idle = observe_fixture_flow(pid, start, inode, &cookie, expected, 200)
        .await
        .unwrap();
    assert_eq!(idle.outcome, FlowOutcome::Inconclusive);
}

async fn descendant_and_collision() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = sink.local_addr().unwrap();
    let port = destination.port().to_string();
    let mut child = Guard(
        Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-u",
                "-c",
                r#"
import socket, sys, time
peer=('127.0.0.1',int(sys.argv[1]))
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('127.0.0.1',0))
s.connect(peer)
print(s.getsockname()[1],flush=True)
assert sys.stdin.readline().strip()=='GO'
for _ in range(60):
    s.send(b'fixture')
    time.sleep(.035)
time.sleep(20)
"#,
                &port,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let child_local = SocketAddr::from(([127, 0, 0, 1], line.trim().parse::<u16>().unwrap()));
    let (pid, start, inode, cookie) = owned(child_local, destination, "udp").await;
    child.0.stdin.as_mut().unwrap().write_all(b"GO\n").unwrap();
    // Different source port, same destination, simultaneous traffic.
    let noise = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    noise.connect(destination).await.unwrap();
    let other = async {
        for _ in 0..50 {
            noise.send(&[0; 100]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
    };
    let (r, ()) = tokio::join!(
        observe_fixture_flow(pid, start, inode, &cookie, "lo", 600),
        other
    );
    let r = r.expect("descendant flow");
    println!("descendant {}", serde_json::to_string(&r).unwrap());
    assert_eq!(r.owner_pid, child.0.id());
    assert_ne!(r.owner_pid, r.root_pid);
    assert_eq!(r.outcome, FlowOutcome::ExpectedInterfaceObserved);
    assert_eq!(
        r.interfaces[0].observed_ip_bytes,
        r.interfaces[0].packets * 35
    );
    drop(child);

    let mut duplicate = Guard(
        Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-u",
                "-c",
                r#"
import socket, sys, time
peer=('127.0.0.1',int(sys.argv[1]))
a=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
a.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
a.bind(('127.0.0.1',0))
a.connect(peer)
b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
b.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
b.bind(a.getsockname())
b.connect(peer)
print(a.getsockname()[1],flush=True)
time.sleep(20)
"#,
                &port,
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    line.clear();
    BufReader::new(duplicate.0.stdout.as_mut().unwrap())
        .read_line(&mut line)
        .unwrap();
    let collision = SocketAddr::from(([127, 0, 0, 1], line.trim().parse::<u16>().unwrap()));
    let (pid, start, inode, cookie) = owned(collision, destination, "udp").await;
    let r = observe_application_traffic(pid, start, None, 100)
        .await
        .unwrap();
    assert_eq!(
        r.sockets
            .iter()
            .filter(|s| s.local == collision.to_string() && s.peer == destination.to_string())
            .count(),
        2
    );
    assert!(
        observe_fixture_flow(pid, start, inode, &cookie, "lo", 100)
            .await
            .is_err()
    );
    println!("duplicate connected UDP tuple: refused");
}

#[tokio::test]
async fn refuses_non_fixture_context() {
    // Default unprivileged workspace runs never open AF_PACKET or alter network.
    if rustix::process::geteuid().as_raw() != 0 {
        assert!(observe_fixture_flow(1, 1, 1, "1", "lo", 100).await.is_err());
    }
}

#[tokio::test]
#[ignore = "requires isolated mapped-user network namespace and tcpdump/ip/nsenter"]
async fn actual_loopback_veth_tun_flow_evidence() {
    guard_fixture();
    ip(&["link", "set", "lo", "up"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    tcp_evidence(&mut client, &mut server, "lo", "not_a_fixture_interface").await;
    descendant_and_collision().await;

    // Relay runs in another disposable netns. No physical NIC or default
    // route exists in either namespace.
    let mut relay=Guard(Command::new("/usr/bin/unshare").args(["--net","/usr/bin/python3","-I","-u","-c",r#"
import socket, sys, selectors
print('READY',flush=True)
assert sys.stdin.readline().strip()=='GO'
sel=selectors.DefaultSelector()
for family, addr in [(socket.AF_INET,'192.0.2.2'),(socket.AF_INET6,'2001:db8:1::2')]:
    s=socket.socket(family,socket.SOCK_DGRAM);s.bind((addr,23456));sel.register(s,selectors.EVENT_READ)
print('READY',flush=True)
while True:
    for key,_ in sel.select(1):
        data,peer=key.fileobj.recvfrom(1024)
        key.fileobj.sendto(data,peer)
"#]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
    read_ready(&mut relay);
    let relay_pid = relay.0.id();
    assert_ne!(
        std::fs::read_link(format!("/proc/{relay_pid}/ns/net")).unwrap(),
        std::fs::read_link("/proc/self/ns/net").unwrap()
    );
    ip(&[
        "link",
        "add",
        "qa_selected",
        "type",
        "veth",
        "peer",
        "name",
        "qa_relay",
    ]);
    ip(&["link", "set", "qa_relay", "netns", &relay_pid.to_string()]);
    ip(&["addr", "add", "192.0.2.1/24", "dev", "qa_selected"]);
    ip(&[
        "-6",
        "addr",
        "add",
        "2001:db8:1::1/64",
        "dev",
        "qa_selected",
        "nodad",
    ]);
    ip(&["link", "set", "qa_selected", "up"]);
    peer_ip(relay_pid, &["link", "set", "lo", "up"]);
    peer_ip(
        relay_pid,
        &["addr", "add", "192.0.2.2/24", "dev", "qa_relay"],
    );
    peer_ip(
        relay_pid,
        &[
            "-6",
            "addr",
            "add",
            "2001:db8:1::2/64",
            "dev",
            "qa_relay",
            "nodad",
        ],
    );
    peer_ip(relay_pid, &["link", "set", "qa_relay", "up"]);
    relay.0.stdin.as_mut().unwrap().write_all(b"GO\n").unwrap();
    read_ready(&mut relay);

    for (bind, peer) in [
        ("192.0.2.1:0", "192.0.2.2:23456"),
        ("[2001:db8:1::1]:0", "[2001:db8:1::2]:23456"),
    ] {
        let sock = UdpSocket::bind(bind).await.unwrap();
        sock.connect(peer).await.unwrap();
        sock.send(b"init").await.unwrap();
        let mut buf = [0; 32];
        tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (pid, start, inode, cookie) =
            owned(sock.local_addr().unwrap(), sock.peer_addr().unwrap(), "udp").await;
        for expected in ["qa_selected", "lo"] {
            let tx = async {
                for _ in 0..50 {
                    sock.send(b"fixture").await.unwrap();
                    tokio::time::sleep(Duration::from_millis(35)).await;
                }
            };
            let (r, ()) = tokio::join!(
                observe_fixture_flow(pid, start, inode, &cookie, expected, 600),
                tx
            );
            let r = r.expect("veth flow");
            println!("veth {} {}", peer, serde_json::to_string(&r).unwrap());
            assert_eq!(
                r.outcome,
                if expected == "qa_selected" {
                    FlowOutcome::ExpectedInterfaceObserved
                } else {
                    FlowOutcome::UnexpectedInterfaceObserved
                }
            );
            assert_eq!(r.interfaces.len(), 1);
            assert_eq!(r.interfaces[0].kind, InterfaceKind::Veth);
            assert!(!r.provider_egress_verified);
        }
    }

    // Real TUN, attached only to a sink in this private namespace.
    ip(&["tuntap", "add", "dev", "qa_tun", "mode", "tun"]);
    let mut sink = Guard(
        Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-u",
                "-c",
                r#"
import os, fcntl, struct
fd=os.open('/dev/net/tun',os.O_RDWR)
fcntl.ioctl(fd,0x400454ca,struct.pack('16sH',b'qa_tun',0x1001)+b'\0'*22)
print('READY',flush=True)
while True:
    os.read(fd,65535)
"#,
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    read_ready(&mut sink);
    ip(&["addr", "add", "198.51.100.1/24", "dev", "qa_tun"]);
    ip(&["link", "set", "qa_tun", "up"]);
    let sock = UdpSocket::bind("198.51.100.1:0").await.unwrap();
    sock.connect("198.51.100.2:23456").await.unwrap();
    let (pid, start, inode, cookie) =
        owned(sock.local_addr().unwrap(), sock.peer_addr().unwrap(), "udp").await;
    let tx = async {
        for _ in 0..50 {
            sock.send(b"fixture").await.unwrap();
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
    };
    let (r, ()) = tokio::join!(
        observe_fixture_flow(pid, start, inode, &cookie, "qa_tun", 600),
        tx
    );
    let r = r.expect("TUN flow");
    println!("tun {}", serde_json::to_string(&r).unwrap());
    assert_eq!(r.outcome, FlowOutcome::ExpectedInterfaceObserved);
    assert_eq!(r.interfaces.len(), 1);
    assert_eq!(r.interfaces[0].kind, InterfaceKind::Tun);
    assert!(!r.provider_egress_verified);

    // Exceed the explicit packet budget: positive packet evidence may remain,
    // but no complete observation window or successful expected-only outcome.
    let flood = async {
        for _ in 0..400 {
            sock.send(b"fixture").await.unwrap();
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    };
    let (limited, ()) = tokio::join!(
        observe_fixture_flow(pid, start, inode, &cookie, "qa_tun", 800),
        flood
    );
    let limited = limited.expect("bounded capture");
    println!("limit {}", serde_json::to_string(&limited).unwrap());
    assert!(limited.capture_limit_reached);
    assert!(!limited.complete_window);
    assert_eq!(limited.outcome, FlowOutcome::Inconclusive);
    assert_eq!(limited.interfaces[0].packets, 64);

    // Refuse an unexpected topology even with an otherwise valid socket.
    ip(&["link", "add", "qa_foreign", "type", "dummy"]);
    assert!(
        observe_fixture_flow(pid, start, inode, &cookie, "qa_tun", 100)
            .await
            .is_err()
    );
    ip(&["link", "del", "qa_foreign"]);
    drop(sock);
    drop(sink);
    ip(&["tuntap", "del", "dev", "qa_tun", "mode", "tun"]);
    drop(relay);
}
