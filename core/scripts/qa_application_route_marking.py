#!/usr/bin/env python3
"""Run only in a fresh delegated user scope and isolated network namespace."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import time

def run(*args):
    return sp.check_output(args, text=True).strip()

def main():
    assert os.readlink("/proc/self/ns/net") != os.environ["ROXI_QA_PARENT_NET"]
    assert os.readlink("/proc/self/ns/user") != os.environ["ROXI_QA_PARENT_USER"]
    assert os.geteuid() == 0
    assert run("ip", "-j", "link") and [i["ifname"] for i in json.loads(run("ip", "-j", "link"))] == ["lo"]
    scope = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::")
    assert re.fullmatch(r"/[a-zA-Z0-9_@.\-/]+/run-[a-zA-Z0-9_.-]+\.scope", scope)
    group = Path("/sys/fs/cgroup" + scope) / "roxiproxy-qa"
    group.mkdir()
    capture = None
    try:
        run("ip", "link", "set", "lo", "up")
        run("nft", "add table inet roxiqa")
        run("nft", "add chain inet roxiqa output { type route hook output priority mangle; policy accept; }")
        path = (scope + "/roxiproxy-qa").lstrip("/")
        level = len(path.split("/"))
        run("nft", f'add rule inet roxiqa output socket cgroupv2 level {level} "{path}" counter meta mark set 42')
        run("nft", "add rule inet roxiqa output meta mark 42 counter")
        # Route marking is tested against a local-only UDP receiver. No claim
        # of transparent proxying or fail-closed external traffic.
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(3)
        port = receiver.getsockname()[1]
        with tempfile.TemporaryDirectory() as tmp:
            pcap = str(Path(tmp) / "traffic.pcap")
            capture = sp.Popen(["tcpdump", "-U", "-i", "lo", "-w", pcap, "-c", "3", "udp", "dst", "port", str(port)], stderr=sp.PIPE)
            assert b"listening on" in capture.stderr.readline()
            payload = "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(sys.argv[2].encode(),('127.0.0.1',int(sys.argv[1])))"
            run(sys.executable, "-c", payload, str(port), "control")
            child = """import os,subprocess,sys
from pathlib import Path
Path(sys.argv[1]).write_text(str(os.getpid()))
print(Path('/proc/self/cgroup').read_text().strip(), flush=True)
subprocess.check_call([sys.executable,'-c',sys.argv[2],sys.argv[3],'child'])
exec(sys.argv[2].replace('sys.argv[2].encode()', 'b"parent"').replace('int(sys.argv[1])','int(sys.argv[3])'))
"""
            output = run(sys.executable, "-c", child, str(group / "cgroup.procs"), payload, str(port))
            assert output == "0::" + scope + "/roxiproxy-qa", output
            received = {receiver.recvfrom(100)[0] for _ in range(3)}
            assert received == {b"control", b"parent", b"child"}, received
            assert capture.wait(timeout=5) == 0
            packets = run("tcpdump", "-nn", "-r", pcap)
            assert len(packets.splitlines()) == 3, packets
            rules = json.loads(run("nft", "-j", "list", "chain", "inet", "roxiqa", "output"))
            counts = [expr["counter"]["packets"] for item in rules["nftables"] for expr in item.get("rule", {}).get("expr", []) if "counter" in expr]
            assert counts == [2, 2], counts
            print("PASS: parent and child marked; sibling control unmarked; 3 captured UDP packets; counters", counts)
        assert not (group / "cgroup.procs").read_text().strip()
    finally:
        if capture is not None and capture.poll() is None:
            capture.terminate()
            capture.wait(timeout=5)
        try:
            run("nft", "delete table inet roxiqa")
        finally:
            group.rmdir()
    assert not group.exists()
    print("PASS: owned cgroup and namespace-local nft table removed")

if __name__ == "__main__":
    main()
