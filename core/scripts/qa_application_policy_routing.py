#!/usr/bin/env python3
"""Disposable Linux routing proof; never operate on the host network.

Launch via systemd-run --user --scope -p Delegate=yes unshare -Urn,
with ROXI_QA_PARENT_NET and ROXI_QA_PARENT_USER set in the outer shell.
All peers are synthetic echo services, not proxy providers.
"""
import contextlib
import json
import os
from pathlib import Path
import re
import selectors
import socket
import subprocess as sp
import sys
import tempfile
import time

TARGETS = ("198.18.100.2", "fd00:100::2")
SOURCES = ("198.18.100.1", "fd00:100::1")
PORTS = (18080, 53, 443)
SCRIPT = str(Path(__file__).resolve())


def run(*args, **kwargs):
    return sp.check_output(args, text=True, timeout=10, **kwargs).strip()


def ip(*args):
    return run("ip", *args)


def nft(*args):
    return run("nft", *args)


def ready(proc, stream, expected):
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        if not selector.select(timeout=5):
            raise RuntimeError("fixture startup timed out")
        line = stream.readline()
    if expected not in line:
        raise RuntimeError(f"fixture startup failed: {line!r}")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def family(address):
    return socket.AF_INET6 if ":" in address else socket.AF_INET


def peer(label):
    # First wait for the controller to configure interfaces in this namespace.
    print("WAITING", flush=True)
    if sys.stdin.readline().strip() != "start":
        raise RuntimeError("controller disappeared")
    with contextlib.ExitStack() as stack, selectors.DefaultSelector() as selector:
        for address in TARGETS:
            for port in PORTS:
                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    sock = stack.enter_context(socket.socket(family(address), kind))
                    sock.bind((address, port))
                    if kind == socket.SOCK_STREAM:
                        sock.listen()
                    selector.register(sock, selectors.EVENT_READ, kind)
        print("READY", flush=True)
        while True:
            for key, _ in selector.select():
                sock = key.fileobj
                if key.data == socket.SOCK_STREAM:
                    connection, _ = sock.accept()
                    with connection:
                        connection.settimeout(1)
                        if connection.recv(128):
                            connection.sendall(label.encode())
                else:
                    data, sender = sock.recvfrom(128)
                    if data:
                        sock.sendto(label.encode(), sender)


def client(cgroup, address, port, protocol):
    if cgroup != "-":
        Path(cgroup, "cgroup.procs").write_text(str(os.getpid()))
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    try:
        with socket.socket(family(address), kind) as sock:
            sock.settimeout(1.5)
            sock.connect((address, int(port)))
            sock.sendall(b"roxiproxy-qa")
            reply = sock.recv(128)
            print(reply.decode())
    except OSError as exc:
        print(str(exc), file=sys.stderr)
        print("BLOCKED")


def configure_peer(stack, name, number, label):
    proc = sp.Popen(["unshare", "-n", sys.executable, SCRIPT, "peer", label],
                    stdin=sp.PIPE, stdout=sp.PIPE, text=True)
    stack.callback(stop, proc)
    ready(proc, proc.stdout, "WAITING")
    peername = name + "p"
    ip("link", "add", name, "type", "veth", "peer", "name", peername)
    ip("link", "set", peername, "netns", str(proc.pid))
    v4 = f"198.18.{number}"
    v6 = f"fd00:{number}::"
    ip("addr", "add", v4 + ".1/24", "dev", name)
    ip("-6", "addr", "add", v6 + "1/64", "dev", name, "nodad")
    ip("link", "set", name, "up")

    def inside(*args):
        run("nsenter", "-t", str(proc.pid), "-n", "ip", *args)

    inside("link", "set", "lo", "up")
    inside("addr", "add", v4 + ".2/24", "dev", peername)
    inside("-6", "addr", "add", v6 + "2/64", "dev", peername, "nodad")
    inside("link", "set", peername, "up")
    inside("addr", "add", TARGETS[0] + "/32", "dev", "lo")
    inside("-6", "addr", "add", TARGETS[1] + "/128", "dev", "lo", "nodad")
    inside("route", "add", SOURCES[0] + "/32", "via", v4 + ".1")
    inside("-6", "route", "add", SOURCES[1] + "/128", "via", v6 + "1")
    proc.stdin.write("start\n")
    proc.stdin.flush()
    ready(proc, proc.stdout, "READY")
    return proc, (v4 + ".2", v6 + "2")


def route(target, source, gateway, device, table=None, action="add"):
    version = "-6" if ":" in target else "-4"
    prefix = target + ("/128" if version == "-6" else "/32")
    args = [version, "route", action, prefix, "via", gateway, "dev", device,
            "src", source]
    if table:
        args += ["table", table]
    ip(*args)


def cases():
    # UDP/53 and UDP/443 are transport-level probes, not DNS or QUIC sessions.
    for address in TARGETS:
        for proto, port in (("tcp", 18080), ("udp", 18080),
                            ("tcp", 53), ("udp", 53), ("udp", 443)):
            yield address, port, proto


def check(group, expected):
    for address, port, proto in cases():
        actual = run(sys.executable, SCRIPT, "client", str(group), address, str(port), proto)
        if actual != expected:
            raise AssertionError((address, port, proto, expected, actual))
    print(f"PASS: {expected}: 10 IPv4/IPv6 TCP/UDP probes", flush=True)


def main():
    if os.readlink("/proc/self/ns/net") == os.environ["ROXI_QA_PARENT_NET"]:
        raise RuntimeError("refusing parent network namespace")
    if os.readlink("/proc/self/ns/user") == os.environ["ROXI_QA_PARENT_USER"]:
        raise RuntimeError("refusing parent user namespace")
    if os.geteuid() != 0 or [i["ifname"] for i in json.loads(ip("-j", "link"))] != ["lo"]:
        raise RuntimeError("expected fresh isolated namespace")
    scope = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::")
    if not re.fullmatch(r"/[a-zA-Z0-9_@.\-/]+/run-[a-zA-Z0-9_.-]+\.scope", scope):
        raise RuntimeError("expected disposable delegated scope")
    group = Path("/sys/fs/cgroup" + scope) / "roxiproxy-policy-qa"
    group.mkdir()
    with contextlib.ExitStack() as stack:
        stack.callback(group.rmdir)
        ip("link", "set", "lo", "up")
        ip("addr", "add", SOURCES[0] + "/32", "dev", "lo")
        ip("-6", "addr", "add", SOURCES[1] + "/128", "dev", "lo", "nodad")
        selected, selected_gateway = configure_peer(stack, "qa_selected", 11, "SELECTED")
        _, direct_gateway = configure_peer(stack, "qa_direct", 12, "DIRECT")
        for target, source, selected_gw, direct_gw in zip(TARGETS, SOURCES, selected_gateway, direct_gateway):
            version = "-6" if ":" in target else "-4"
            route(target, source, direct_gw, "qa_direct")
            route(target, source, selected_gw, "qa_selected", "142")
            ip(version, "route", "add", "unreachable", "default", "table", "142", "metric", "32767")
            ip(version, "rule", "add", "priority", "1042", "fwmark", "42", "lookup", "142")
        # Reverse-path validation must accept replies from the policy-selected
        # path although the unmarked main route points at the control peer.
        for interface in ("all", "qa_selected", "qa_direct"):
            run("sysctl", "-w", f"net.ipv4.conf.{interface}.rp_filter=0")
        time.sleep(2)
        path = (scope + "/" + group.name).lstrip("/")
        match = f'socket cgroupv2 level {len(path.split("/"))} "{path}"'
        nft("add table inet roxiqa_policy")
        stack.callback(nft, "delete table inet roxiqa_policy")
        for family_name in ("ip", "ip6"):
            nft(f"add table {family_name} roxiqa_classify")
            stack.callback(nft, f"delete table {family_name} roxiqa_classify")
            nft(f"add chain {family_name} roxiqa_classify output {{ type route hook output priority mangle; policy accept; }}")
            nft(f"add rule {family_name} roxiqa_classify output {match} counter meta mark set 42")
        nft("add chain inet roxiqa_policy guard { type filter hook output priority filter; policy accept; }")
        nft("add chain inet roxiqa_policy egress { type filter hook postrouting priority filter; policy accept; }")
        nft('add rule inet roxiqa_policy egress meta mark 42 oifname != "qa_selected" counter drop')
        nft(f"add rule inet roxiqa_policy guard {match} meta mark != 42 counter drop")
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as captures:
            pcaps = {}
            processes = {}
            for dev in ("qa_selected", "qa_direct"):
                pcap = str(Path(tmp) / (dev + ".pcap"))
                pcaps[dev] = pcap
                proc = sp.Popen(["tcpdump", "-U", "-i", dev, "-w", pcap,
                                 "tcp or udp"], stderr=sp.PIPE, text=True)
                captures.callback(stop, proc)
                ready(proc, proc.stderr, "listening on")
                processes[dev] = proc
            check("-", "DIRECT")
            try:
                check(group, "SELECTED")
            except Exception:
                for proc in processes.values():
                    stop(proc)
                print(nft("list ruleset"))
                print(ip("-4", "route", "show", "table", "142"))
                print(ip("-4", "rule", "show"))
                print(ip("-4", "route", "get", TARGETS[0], "from", SOURCES[0], "mark", "42"))
                for dev, pcap in pcaps.items():
                    print(dev, run("tcpdump", "-nn", "-r", pcap))
                raise
            # Simulate revocation: guard denies all attributed packets even
            # while the selected route and service remain available.
            nft(f"insert rule inet roxiqa_policy guard {match} counter drop")
            check(group, "BLOCKED")
            # Remove the revocation rule only for the independent failure test.
            rules = json.loads(nft("-j", "list", "chain", "inet", "roxiqa_policy", "guard"))
            first = next(item["rule"] for item in rules["nftables"] if "rule" in item)
            nft(f'delete rule inet roxiqa_policy guard handle {first["handle"]}')
            # Simulate selected upstream/helper death; routes disappear with
            # its veth, and the unreachable default prevents fall-through.
            time.sleep(2)
            stop(selected)
            check(group, "BLOCKED")
            check("-", "DIRECT")
            time.sleep(2)
            for proc in processes.values():
                stop(proc)
            # Each capture must include exactly the expected outgoing UDP
            # datagrams and TCP SYNs. DNS-port payloads may be decoded by
            # tcpdump as DNS, so filter by protocol rather than printed label.
            destination = "(dst host 198.18.100.2 or dst host fd00:100::2)"
            for device, expected_udp, expected_syn in (
                ("qa_direct", 12, 8), ("qa_selected", 6, 4)
            ):
                udp = run("tcpdump", "-nn", "-r", pcaps[device], destination + " and udp")
                tcp = run("tcpdump", "-nn", "-r", pcaps[device], destination + " and tcp")
                count = len(udp.splitlines()) if udp else 0
                syn = sum("Flags [S]" in line for line in tcp.splitlines())
                if (count, syn) != (expected_udp, expected_syn):
                    raise AssertionError((device, count, syn, expected_udp, expected_syn))
                print(f"PASS: {device}: {count} UDP requests, {syn} TCP SYNs")
            print("PASS: no additional attributed requests escaped to direct egress")
        if (group / "cgroup.procs").read_text().strip():
            raise RuntimeError("owned cgroup not empty")
    if group.exists():
        raise RuntimeError("owned cgroup not removed")
    print("PASS: owned cgroup removed; peer namespaces terminated")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    elif sys.argv[1] == "peer":
        peer(sys.argv[2])
    elif sys.argv[1] == "client":
        client(*sys.argv[2:])
    else:
        raise SystemExit("unknown fixture mode")
