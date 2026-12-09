#!/usr/bin/env python3
"""Fixed owned namespace and authenticated CONNECT relay acceptance."""
import contextlib
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time
import qa_application_policy_routing as q
from qa_owned_namespace import children, dead

def main():
    for kind in ("net", "user"):
        assert os.readlink("/proc/self/ns/"+kind) != os.environ["ROXI_QA_PARENT_"+kind.upper()]
    assert os.geteuid()==0 and len(q.ip("-o","link","show").splitlines())==1
    binary=str(Path(sys.argv[1]).resolve())
    with contextlib.ExitStack() as stack:
        q.ip("link","set","lo","up")
        q.ip("addr","add",q.SOURCES[0]+"/32","dev","lo")
        q.ip("-6","addr","add",q.SOURCES[1]+"/128","dev","lo","nodad")
        _,direct=q.configure_peer(stack,"qa_direct",12,"DIRECT")
        for target,source,gateway in zip(q.TARGETS,q.SOURCES,direct):
            q.route(target,source,gateway,"qa_direct")
        rejected=sp.run([binary,"reject"],input="",capture_output=True,text=True,timeout=15)
        assert rejected.returncode!=0 and "READY" not in rejected.stdout
        assert "qa_selected" not in q.ip("-o","link","show")
        print("PASS: wrong client credential rejected before readiness",flush=True)
        def launch():
            proc=sp.Popen([binary],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
            stack.callback(q.stop,proc)
            line=proc.stdout.readline().strip()
            assert line.startswith("READY "),line
            app,relay,egress=map(int,line.split()[1:])
            desc,=children(app)
            assert len({os.readlink(f"/proc/{p}/ns/net") for p in (app,relay,egress,os.getpid())})==4
            return proc,app,relay,egress,desc
        def inside(pid,*args):
            return q.run("nsenter","-t",str(pid),"-n",*args)
        def no_direct(app):
            assert len(json.loads(inside(app,"ip","-j","link","show")))==2
            for addr,port,proto in q.cases():
                result=inside(app,"setpriv","--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all",
                              "--no-new-privs",sys.executable,q.SCRIPT,"client","-",addr,str(port),proto)
                assert result=="BLOCKED",(addr,port,proto,result)
            print("PASS: 10 direct IPv4/IPv6 TCP/UDP bypass attempts blocked",flush=True)
        proc,app,relay,egress,desc=launch()
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as caps:
            pcaps={};captures=[]
            for pid,dev in ((None,"qa_direct"),(relay,"qa_upstream")):
                path=str(Path(tmp)/(dev+".pcap"));pcaps[dev]=path
                prefix=[] if pid is None else ["nsenter","-t",str(pid),"-n"]
                child=sp.Popen(prefix+["tcpdump","-U","-i",dev,"-w",path,"tcp or udp"],stderr=sp.PIPE,text=True)
                caps.callback(q.stop,child);q.ready(child,child.stderr,"listening on");captures.append(child)
            no_direct(app)
            time.sleep(1)
            for child in captures:q.stop(child)
            direct_packets=q.run("tcpdump","-nn","-r",pcaps["qa_direct"],"dst host 198.18.100.2 or dst host fd00:100::2")
            selected=q.run("tcpdump","-nn","-r",pcaps["qa_upstream"],"dst host 198.18.100.2 and tcp dst port 18080")
            assert not direct_packets and len(selected.splitlines())>0
            print("PASS: actual proxy upstream packets, zero direct egress packets",flush=True)
        os.kill(relay,signal.SIGKILL)
        q.ready(proc,proc.stdout,"REVOKED")
        assert proc.wait(timeout=8)==0
        for pid in (app,relay,egress,desc):dead(pid)
        print("PASS: relay failure terminates app, detached descendant and egress",flush=True)
        proc,app,relay,egress,desc=launch()
        os.kill(egress,signal.SIGKILL)
        q.ready(proc,proc.stdout,"REVOKED")
        assert proc.wait(timeout=8)==0
        for pid in (app,relay,egress,desc):dead(pid)
        print("PASS: upstream failure revokes owned application",flush=True)
        proc,app,relay,egress,desc=launch()
        proc.kill();proc.wait(timeout=5)
        for pid in (app,relay,egress,desc):dead(pid)
        print("PASS: supervisor SIGKILL terminates all owned peers and application",flush=True)
        q.check("-","DIRECT")

if __name__=="__main__":
    main()
