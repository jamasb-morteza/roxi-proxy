#!/usr/bin/env python3
"""Prove a private app-to-relay topology independently of the firewall."""
import contextlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
import qa_application_policy_routing as q

def main():
    for kind in ("net", "user"):
        if os.readlink("/proc/self/ns/" + kind) == os.environ["ROXI_QA_PARENT_" + kind.upper()]:
            raise RuntimeError("parent namespace refused")
    if os.geteuid() != 0 or [i["ifname"] for i in json.loads(q.ip("-j", "link"))] != ["lo"]:
        raise RuntimeError("fresh disposable namespace required")
    binary = Path(sys.argv[1]).resolve()
    with contextlib.ExitStack() as stack:
        q.ip("link", "set", "lo", "up")
        q.ip("addr", "add", q.SOURCES[0] + "/32", "dev", "lo")
        q.ip("-6", "addr", "add", q.SOURCES[1] + "/128", "dev", "lo", "nodad")
        _, direct = q.configure_peer(stack, "qa_direct", 12, "DIRECT")
        for target, source, gateway in zip(q.TARGETS, q.SOURCES, direct):
            q.route(target, source, gateway, "qa_direct")

        app = sp.Popen(["unshare", "-n", sys.executable, "-c",
                       "import time; print('READY',flush=True); time.sleep(180)"], stdout=sp.PIPE, text=True)
        stack.callback(q.stop, app)
        q.ready(app, app.stdout, "READY")
        relay = sp.Popen(["unshare", "-n", sys.executable, q.SCRIPT, "peer", "SELECTED"],
                         stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        stack.callback(q.stop, relay)
        q.ready(relay, relay.stdout, "WAITING")
        q.ip("link", "add", "qa_selected", "type", "veth", "peer", "name", "qa_relay")
        q.ip("link", "set", "qa_selected", "netns", str(app.pid))
        q.ip("link", "set", "qa_relay", "netns", str(relay.pid))

        def inside(proc, *args):
            return q.run("nsenter", "-t", str(proc.pid), "-n", *args)

        for proc, dev, v4, v6 in ((app, "qa_selected", "198.18.11.1", "fd00:11::1"),
                                  (relay, "qa_relay", "198.18.11.2", "fd00:11::2")):
            inside(proc, "ip", "link", "set", "lo", "up")
            inside(proc, "ip", "addr", "add", v4 + "/24", "dev", dev)
            inside(proc, "ip", "-6", "addr", "add", v6 + "/64", "dev", dev, "nodad")
            inside(proc, "ip", "link", "set", dev, "up")
        for proc, addresses in ((app, q.SOURCES), (relay, q.TARGETS)):
            inside(proc, "ip", "addr", "add", addresses[0] + "/32", "dev", "lo")
            inside(proc, "ip", "-6", "addr", "add", addresses[1] + "/128", "dev", "lo", "nodad")
        inside(app, "ip", "-4", "route", "add", q.TARGETS[0] + "/32", "via", "198.18.11.2", "src", q.SOURCES[0])
        inside(app, "ip", "-6", "route", "add", q.TARGETS[1] + "/128", "via", "fd00:11::2", "src", q.SOURCES[1])
        inside(relay, "ip", "-4", "route", "add", q.SOURCES[0] + "/32", "via", "198.18.11.1")
        inside(relay, "ip", "-6", "route", "add", q.SOURCES[1] + "/128", "via", "fd00:11::1")
        relay.stdin.write("start\n")
        relay.stdin.flush()
        q.ready(relay, relay.stdout, "READY")
        time.sleep(2)

        # The controller cannot admit the shared/direct namespace.
        shared = sp.run([str(binary), str(relay.pid)], input="", capture_output=True, text=True, timeout=5)
        assert shared.returncode != 0 and "READY" not in shared.stdout
        controller = sp.Popen(["nsenter", "-t", str(app.pid), "-n", str(binary), str(relay.pid)],
                              stdin=sp.PIPE, stdout=sp.PIPE, text=True)
        stack.callback(q.stop, controller)
        q.ready(controller, controller.stdout, "READY")
        def ask(request, expected):
            controller.stdin.write(request + "\n")
            controller.stdin.flush()
            q.ready(controller, controller.stdout, expected)

        # Real unexpected topology is refused.
        inside(app, "ip", "link", "add", "qa_extra", "type", "dummy")
        ask("verify", "Err(BackendError)")
        inside(app, "ip", "link", "del", "qa_extra")
        inside(app, "ip", "route", "add", "blackhole", "default")
        ask("verify", "Err(BackendError)")
        inside(app, "ip", "route", "del", "blackhole", "default")
        ask("verify", "Ok(())")
        print("PASS: shared namespace, additional interface and default route rejected", flush=True)

        def check_app(expected):
            for addr, port, proto in q.cases():
                actual = inside(app, "setpriv", "--bounding-set=-all", "--inh-caps=-all",
                                "--ambient-caps=-all", "--no-new-privs",
                                sys.executable, q.SCRIPT, "client", "-", addr, str(port), proto)
                assert actual == expected, (addr, port, proto, expected, actual)
            print("PASS: private app " + expected + ": 10 IPv4/IPv6 TCP/UDP probes", flush=True)

        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as captures:
            pcaps, processes = {}, []
            for proc, dev in ((None, "qa_direct"), (app, "qa_selected")):
                pcap = str(Path(tmp) / (dev + ".pcap"))
                pcaps[dev] = pcap
                prefix = [] if proc is None else ["nsenter", "-t", str(proc.pid), "-n"]
                child = sp.Popen(prefix + ["tcpdump", "-U", "-i", dev, "-w", pcap, "tcp or udp"],
                                 stderr=sp.PIPE, text=True)
                captures.callback(q.stop, child)
                q.ready(child, child.stderr, "listening on")
                processes.append(child)

            q.check("-", "DIRECT")
            inside(app, "nft", "add table inet roxi_boundary")
            inside(app, "nft", "add chain inet roxi_boundary guard { type filter hook output priority filter; policy accept; }")
            inside(app, "nft", 'add rule inet roxi_boundary guard oifname != "qa_selected" counter drop')
            check_app("SELECTED")
            # Remove the only firewall table while the route is active.
            inside(app, "nft", "delete table inet roxi_boundary")
            assert inside(app, "nft", "list tables") == ""
            check_app("SELECTED")
            # Revoke while no firewall exists. Only the physical link matters.
            ask("revoke", "Ok(())")
            ask("revoke", "Ok(())")
            assert inside(app, "nft", "list tables") == ""
            check_app("BLOCKED")
            denied = sp.run(["nsenter", "-t", str(app.pid), "-n", "setpriv", "--bounding-set=-all",
                             "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs",
                             "ip", "link", "set", "dev", "qa_selected", "up"], capture_output=True)
            assert denied.returncode != 0
            check_app("BLOCKED")
            q.check("-", "DIRECT")
            time.sleep(2)
            for child in processes:
                q.stop(child)
            destination = "(dst host 198.18.100.2 or dst host fd00:100::2)"
            for dev in pcaps:
                udp = q.run("tcpdump", "-nn", "-r", pcaps[dev], destination + " and udp")
                tcp = q.run("tcpdump", "-nn", "-r", pcaps[dev], destination + " and tcp")
                counts = (len(udp.splitlines()), sum("Flags [S]" in line for line in tcp.splitlines()))
                assert counts == (12, 8), (dev, counts)
                print(f"PASS: {dev}: {counts[0]} UDP, {counts[1]} SYN", flush=True)
        controller.stdin.write("quit\n")
        controller.stdin.flush()
        assert controller.wait(timeout=5) == 0
        print("PASS: firewall-independent private topology and physical revocation", flush=True)

if __name__ == "__main__":
    main()
