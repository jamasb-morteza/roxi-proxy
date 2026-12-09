#!/usr/bin/env python3
"""Isolated namespace ownership, descendant teardown and inherited TCP FD."""
import contextlib
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time
import qa_application_policy_routing as q

def children(pid):
    return [int(p) for p in Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]

def dead(pid):
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        try:
            raw=Path(f"/proc/{pid}/stat").read_text()
            if raw.rsplit(")",1)[1].split()[0] in ("Z","X"):
                return
        except FileNotFoundError:
            return
        time.sleep(.02)
    raise AssertionError(f"process {pid} survived")

def main():
    for kind in ("net","user"):
        assert os.readlink("/proc/self/ns/"+kind)!=os.environ["ROXI_QA_PARENT_"+kind.upper()]
    assert os.geteuid()==0 and len(q.ip("-o","link","show").splitlines())==1
    q.ip("link","set","lo","up")
    binary=str(Path(sys.argv[1]).resolve())
    with contextlib.ExitStack() as stack:
        server=stack.enter_context(socket.socket())
        server.bind(("127.0.0.1",0)); server.listen()
        inherited=stack.enter_context(socket.create_connection(server.getsockname(),timeout=2))
        accepted,_=server.accept(); stack.enter_context(accepted)
        socket_id=os.readlink(f"/proc/self/fd/{inherited.fileno()}")
        rejected=sp.run([binary],input="",capture_output=True,text=True,pass_fds=(inherited.fileno(),),timeout=8)
        assert rejected.returncode!=0 and "READY" not in rejected.stdout
        assert "refused inherited fd" in rejected.stderr
        print("PASS: native trampoline rejects inherited TCP socket before launch",flush=True)
        def launch():
            proc=sp.Popen([binary],stdin=sp.PIPE,stdout=sp.PIPE,text=True,stderr=sp.PIPE)
            stack.callback(q.stop,proc)
            line=proc.stdout.readline().strip()
            assert line.startswith("READY "),line
            wrapper,init=map(int,line.split()[1:])
            descendant,=children(init)
            assert os.readlink(f"/proc/{init}/ns/net")!=os.readlink("/proc/self/ns/net")
            assert os.readlink(f"/proc/{init}/ns/pid")!=os.readlink("/proc/self/ns/pid")
            assert os.readlink(f"/proc/{init}/ns/net")==os.readlink(f"/proc/{descendant}/ns/net")
            assert os.getsid(descendant)==descendant
            for pid in (wrapper,init,descendant):
                fds=[os.readlink(str(fd)) for fd in Path(f"/proc/{pid}/fd").iterdir()]
                assert socket_id not in fds,(pid,fds)
            for pid in (init,descendant):
                status=Path(f"/proc/{pid}/status").read_text()
                assert "Seccomp:\t2" in status and "NoNewPrivs:\t1" in status
            return proc,wrapper,init,descendant

        proc,wrapper,init,desc=launch()
        print("PASS: native trampoline owns private PID/net namespace and detached descendant",flush=True)
        contender=sp.run([binary],input="",capture_output=True,text=True,timeout=5)
        assert contender.returncode!=0 and "READY" not in contender.stdout
        print("PASS: exclusive cooperating launch lease",flush=True)
        proc.stdin.write("quit\n"); proc.stdin.flush()
        assert proc.wait(timeout=8)==0
        for pid in (wrapper,init,desc): dead(pid)
        print("PASS: explicit stop kills detached descendants",flush=True)
        proc,wrapper,init,desc=launch()
        proc.kill(); proc.wait(timeout=5)
        for pid in (wrapper,init,desc): dead(pid)
        print("PASS: supervisor SIGKILL terminates wrapper, init and detached descendant",flush=True)
        # A new lease is obtainable after the crashed supervisor is gone.
        proc,wrapper,init,desc=launch()
        proc.stdin.close()
        assert proc.wait(timeout=8)==0
        for pid in (wrapper,init,desc): dead(pid)
        print("PASS: EOF and subsequent launch recovery",flush=True)

if __name__=="__main__":
    main()
