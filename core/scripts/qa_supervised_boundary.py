#!/usr/bin/env python3
"""Prove a private app-to-relay topology independently of the firewall."""
import contextlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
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

        def launch():
            controller = sp.Popen(["nsenter", "-t", str(app.pid), "-n", str(binary), str(relay.pid)],
                                  stdin=sp.PIPE, stdout=sp.PIPE, text=True)
            stack.callback(q.stop, controller)
            line = controller.stdout.readline().strip()
            assert line.startswith("READY "), line
            child = int(line.split()[1])
            status = Path(f"/proc/{child}/status").read_text()
            assert all(int(next(l.split()[1] for l in status.splitlines() if l.startswith(k+":")),16)==0
                       for k in ("CapEff","CapPrm","CapBnd","CapInh","CapAmb"))
            assert "NoNewPrivs:\t1" in status
            assert os.readlink(f"/proc/{child}/ns/net") == os.readlink(f"/proc/{app.pid}/ns/net")
            return controller,child

        def dead(pid):
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                try:
                    status=Path(f"/proc/{pid}/status").read_text()
                    if any(l.startswith("State:") and "Z (zombie)" in l for l in status.splitlines()):
                        return
                except FileNotFoundError:
                    return
                time.sleep(.05)
            raise AssertionError(f"managed process {pid} still alive")

        def blocked():
            for addr,port,proto in q.cases():
                actual=inside(app,"setpriv","--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all",
                              "--no-new-privs",sys.executable,q.SCRIPT,"client","-",addr,str(port),proto)
                assert actual=="BLOCKED",(addr,port,proto,actual)
            print("PASS: 10 blocked IPv4/IPv6 TCP/UDP probes",flush=True)

        controller,child=launch()
        # Parent-death signal must kill the managed process even on SIGKILL.
        controller.kill()
        controller.wait(timeout=5)
        dead(child)
        print("PASS: SIGKILL of supervisor terminates confined child",flush=True)
        # Namespace remains private, but the link persists after hard death.
        # Start a fresh fixture controller and test independent relay loss.
        controller,child=launch()
        q.stop(relay)
        q.ready(controller,controller.stdout,"REVOKED")
        assert controller.wait(timeout=5)==0
        dead(child)
        links=json.loads(inside(app,"ip","-j","link","show"))
        assert all(link["ifname"]=="lo" or (link["ifname"]=="qa_selected" and "UP" not in link["flags"]) for link in links)
        blocked()
        q.check("-","DIRECT")
        print("PASS: relay loss kills child and disconnects local link",flush=True)

if __name__ == "__main__":
    main()
