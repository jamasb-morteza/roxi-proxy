"""Actual isolated daemon/CLI/QML acceptance using an inert local refusal."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time

PLUGIN=Path(__file__).resolve().parents[2]
BUILD=PLUGIN.parent/"core/target/debug"

with tempfile.TemporaryDirectory(prefix="roxiproxy-monitor-ui-") as directory, socket.socket() as upstream:
    root=Path(directory);home=root/"home";runtime=root/"runtime"
    home.mkdir();runtime.mkdir(mode=0o700)
    shell=root/"monitoring_shell.qml"
    shutil.copyfile(Path(__file__).with_name(shell.name),shell)
    shutil.copytree(PLUGIN/"native",root/"native")
    for name in ("Commons","Ui","services"):
        (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
    env=os.environ.copy()
    for key in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):env.pop(key,None)
    env.update(HOME=str(home),XDG_RUNTIME_DIR=str(runtime),QT_QPA_PLATFORM="offscreen",QT_QUICK_BACKEND="software",PATH="/usr/bin:/bin",XDG_CACHE_HOME=str(root/"cache"))
    cli=home/".local/bin/roxiproxy";cli.parent.mkdir(parents=True);cli.symlink_to(BUILD/"roxiproxy")
    def command(*args,input=None):
        result=subprocess.run([str(cli),*args,"--json"],env=env,input=input,capture_output=True,text=True,timeout=10)
        assert result.returncode==0,result.stdout+result.stderr
        return json.loads(result.stdout)["data"]
    upstream.bind(("127.0.0.1",0));upstream.listen(4);upstream.settimeout(15)
    requests=[];errors=[]
    def reject():
        try:
            for _ in range(2):
                conn,_=upstream.accept()
                with conn:
                    conn.settimeout(5);header=b""
                    while not header.endswith(b"\r\n\r\n"):
                        b=conn.recv(1);assert b and len(header)<8192;header+=b
                    assert header.startswith(b"CONNECT fixture.invalid:443 HTTP/1.1\r\n")
                    requests.append(header)
                    conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        except Exception as error:errors.append(str(error))
    worker=threading.Thread(target=reject,daemon=True);worker.start()
    spec=dict(label="QA",engine="native",protocol="http",host="127.0.0.1",port=upstream.getsockname()[1],transport="tcp",security="none")
    p=command("profile","create","--consent",input=json.dumps(spec))
    q=command("profile","create","--consent",input=json.dumps(dict(spec,label="Absent")))
    command("group","init","--consent")
    group=command("group","create","--label","QA group","--consent")
    group=command("group","replace-members",group["id"],"--revision","1","--member",p["id"],"--member",q["id"],"--consent")
    for cmd in ("init","init-history","init-policy","init-detached"):
        command("subscription",cmd,"--consent")
    command("profile","init-probe-history","--consent")
    command("profile","init-session-history","--consent")
    db=home/".local/share/roxiproxy/profiles/profiles.sqlite3"
    daemon=subprocess.Popen([str(BUILD/"roxiproxy-daemon")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
        until=time.monotonic()+5
        while not (runtime/"roxiproxy/core.sock").exists():
            assert daemon.poll() is None and time.monotonic()<until
            time.sleep(.025)
        session=command("native-diagnostic","start",p["id"],"--profile-id",p["id"],"--revision","1","--host","fixture.invalid","--consent")
        result=subprocess.run(["quickshell","--no-color","-p",str(shell)],env=env|{"ROXI_TEST_GROUP":json.dumps(group)},capture_output=True,text=True,timeout=25)
        output=result.stdout+result.stderr
        assert result.returncode==0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output,output
        assert not any(term in output for term in ("ReferenceError:","TypeError:","Binding loop detected","Unable to assign")),output
        worker.join(timeout=3)
        assert len(requests)==2 and not errors,errors
        assert command("native-diagnostic","monitor-status")["policies"]==[]
        i=session["identity"]
        before=db.read_bytes()
        history=command("profile","session-history",i["profile_id"],"--revision",str(i["revision"]),"--instance-id",i["instance_id"],"--incarnation",i["incarnation"],"--host","fixture.invalid")
        assert history["metrics"]["samples"]==2 and history["metrics"]["failures"]==2
        assert history["metrics"]["latency"]["avg_ms"] is None
        assert db.read_bytes()==before
        command("native-diagnostic","stop",i["instance_id"],"--incarnation",i["incarnation"],"--profile-id",i["profile_id"],"--revision",str(i["revision"]),"--consent")
        print(next(line for line in output.splitlines() if "ROXI_PASS" in line),flush=True)
    finally:
        daemon.terminate();daemon.communicate(timeout=10)
    assert daemon.returncode==0
