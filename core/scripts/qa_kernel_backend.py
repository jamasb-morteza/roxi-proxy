#!/usr/bin/env python3
"""Actual Rust RouteLifecycle + Linux backend in disposable namespace."""
import contextlib
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time
import qa_application_policy_routing as q

def main():
    if any(os.readlink("/proc/self/ns/"+k)==os.environ["ROXI_QA_PARENT_"+k.upper()] for k in ("net","user")):
        raise RuntimeError("parent namespace")
    if os.geteuid()!=0 or q.ip("-o","link","show").count("LOOPBACK")!=1 or len(q.ip("-o","link","show").splitlines())!=1:
        raise RuntimeError("not fresh")
    scope=Path("/sys/fs/cgroup"+Path("/proc/self/cgroup").read_text().strip().removeprefix("0::"))
    if not scope.name.startswith("run-") or not scope.name.endswith(".scope"):
        raise RuntimeError("not delegated scope")
    group=scope/"roxiproxy-policy-qa"
    group.mkdir()
    with contextlib.ExitStack() as stack:
        stack.callback(group.rmdir)
        q.ip("link","set","lo","up")
        q.ip("addr","add",q.SOURCES[0]+"/32","dev","lo")
        q.ip("-6","addr","add",q.SOURCES[1]+"/128","dev","lo","nodad")
        selected,_=q.configure_peer(stack,"qa_selected",11,"SELECTED")
        _,direct=q.configure_peer(stack,"qa_direct",12,"DIRECT")
        for target,source,gateway in zip(q.TARGETS,q.SOURCES,direct):
            q.route(target,source,gateway,"qa_direct")
        for interface in ("all","qa_selected","qa_direct"):
            q.run("sysctl","-w",f"net.ipv4.conf.{interface}.rp_filter=0")
        time.sleep(2)
        binary=Path(sys.argv[1]).resolve()
        def start():
            proc=sp.Popen([str(binary)],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
            stack.callback(q.stop,proc)
            q.ready(proc,proc.stdout,"READY")
            return proc
        def ask(proc,request,expected):
            proc.stdin.write(request+"\n")
            proc.stdin.flush()
            q.ready(proc,proc.stdout,expected)
        q.nft("add table inet roxiqa_kernel")
        collision=start()
        ask(collision,"collision","COLLISION")
        assert collision.wait(timeout=5)==0
        assert "table inet roxiqa_kernel" in q.nft("list tables")
        q.nft("delete table inet roxiqa_kernel")
        print("PASS: existing nft table preserved on collision",flush=True)
        q.nft("add table inet roxiqa_foreign")
        proc=start()
        contender=sp.run([str(binary)],input="",capture_output=True,text=True,timeout=5)
        assert contender.returncode != 0 and "READY" not in contender.stdout
        print("PASS: exclusive scope lease denies second controller",flush=True)
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as captures:
            pcaps={}
            processes={}
            for dev in ("qa_selected","qa_direct"):
                pcap=str(Path(tmp)/(dev+".pcap"))
                pcaps[dev]=pcap
                child=sp.Popen(["tcpdump","-U","-i",dev,"-w",pcap,"tcp or udp"],stderr=sp.PIPE,text=True)
                captures.callback(q.stop,child)
                q.ready(child,child.stderr,"listening on")
                processes[dev]=child
            q.check("-","DIRECT")
            ask(proc,"apply","Ok(())")
            q.check(group,"SELECTED")
            ask(proc,"revoke","Ok(())")
            q.check(group,"BLOCKED")
            # Guard release must fail with a live member.
            member=sp.Popen([sys.executable,"-c","import os,time,pathlib,sys; pathlib.Path(sys.argv[1], 'cgroup.procs').write_text(str(os.getpid())); print('READY',flush=True); time.sleep(60)",str(group)],stdout=sp.PIPE,text=True)
            stack.callback(q.stop,member)
            q.ready(member,member.stdout,"READY")
            ask(proc,"release","Err(RecoveryRequired)")
            q.stop(member)
            deadline=time.monotonic()+3
            while "populated 0" not in (group/"cgroup.events").read_text().splitlines():
                if time.monotonic()>deadline: raise RuntimeError("scope did not drain")
                time.sleep(0.05)
            ask(proc,"release","Ok(())")
            q.check("-","DIRECT")
            # Real partial setup failure: first unreachable route succeeds,
            # selected interface lookup fails, rollback must remove the route.
            q.ip("link","set","qa_selected","name","qa_missing")
            ask(proc,"apply","Err(SetupFailed)")
            q.check(group,"BLOCKED")
            for family in ("-4","-6"):
                assert "1042:" not in q.ip(family,"rule","show")
                assert "table 142" not in q.ip(family,"route","show","table","all")
            ask(proc,"release","Ok(())")
            q.ip("link","set","qa_missing","name","qa_selected")
            print("PASS: actual partial kernel setup rollback, guard retained",flush=True)
            # External removal of an owned rule, route and classifier.
            ask(proc,"apply","Ok(())")
            q.ip("-4","rule","del","priority","1042","fwmark","42","lookup","142")
            q.ip("-6","route","del",q.TARGETS[1]+"/128","table","142")
            q.nft("delete table ip roxiqa_kernel")
            ask(proc,"revoke","Ok(())")
            ask(proc,"revoke","Ok(())")
            q.check(group,"BLOCKED")
            ask(proc,"release","Ok(())")
            print("PASS: missing rule/route/classifier and repeated revoke",flush=True)
            # Foreign same-name replacement: do not delete it, block before
            # reporting uncertainty, leave all resources for manual recovery.
            ask(proc,"apply","Ok(())")
            q.nft("delete table ip roxiqa_kernel")
            q.nft("create table ip roxiqa_kernel")
            q.nft("add chain ip roxiqa_kernel foreign")
            before=q.nft("-a","-s","list table ip roxiqa_kernel")
            ask(proc,"revoke","Err(RecoveryRequired)")
            assert before==q.nft("-a","-s","list table ip roxiqa_kernel")
            q.check(group,"BLOCKED")
            # In this isolated QA only, the external actor removes its own table.
            q.nft("delete table ip roxiqa_kernel")
            ask(proc,"revoke","Ok(())")
            ask(proc,"release","Ok(())")
            print("PASS: same-name replacement preserved, safe recovery after removal",flush=True)
            ask(proc,"apply","Ok(())")
            q.ip("-4","rule","del","priority","1042","fwmark","42","lookup","142")
            q.ip("-4","rule","add","priority","1042","fwmark","43","lookup","main")
            before=q.ip("-4","rule","show")
            ask(proc,"revoke","Err(RecoveryRequired)")
            assert [l for l in before.splitlines() if l.startswith("1042:")]==[l for l in q.ip("-4","rule","show").splitlines() if l.startswith("1042:")]
            q.check(group,"BLOCKED")
            q.ip("-4","rule","del","priority","1042","fwmark","43","lookup","main")
            ask(proc,"revoke","Ok(())")
            ask(proc,"release","Ok(())")
            print("PASS: foreign priority collision preserved and recovered",flush=True)
            ask(proc,"apply","Ok(())")
            q.nft("delete table inet roxiqa_kernel")
            ask(proc,"revoke","Ok(())")
            q.check(group,"BLOCKED")
            ask(proc,"release","Ok(())")
            print("PASS: deleted guard recreated before route withdrawal",flush=True)
            time.sleep(2)
            for child in processes.values(): q.stop(child)
            destination="(dst host 198.18.100.2 or dst host fd00:100::2)"
            for dev,udp_count,syn_count in (("qa_direct",12,8),("qa_selected",6,4)):
                udp=q.run("tcpdump","-nn","-r",pcaps[dev],destination+" and udp")
                tcp=q.run("tcpdump","-nn","-r",pcaps[dev],destination+" and tcp")
                assert (len(udp.splitlines()),sum("Flags [S]" in l for l in tcp.splitlines()))==(udp_count,syn_count)
                print(f"PASS: {dev}: {udp_count} UDP, {syn_count} SYN",flush=True)
        assert "table inet roxiqa_foreign" in q.nft("list tables")
        assert "roxiqa_kernel" not in q.nft("list tables")
        for family in ("-4","-6"):
            assert "1042:" not in q.ip(family,"rule","show")
        q.nft("delete table inet roxiqa_foreign")
        proc.stdin.write("quit\n");proc.stdin.flush()
        assert proc.wait(timeout=5)==0
        print("PASS: actual Rust lifecycle, guard retention, foreign table preservation and cleanup",flush=True)
if __name__=="__main__":
    main()
