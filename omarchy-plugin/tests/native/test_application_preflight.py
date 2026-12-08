"""Actual isolated CLI/QML review and recovery with two local proxy refusals."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading

PLUGIN=Path(__file__).resolve().parents[2]
BUILD=PLUGIN.parent/"core/target/debug"

with tempfile.TemporaryDirectory(prefix="roxiproxy-preflight-ui-") as directory, socket.socket() as primary, socket.socket() as alternative:
    root=Path(directory);home=root/"home";runtime=root/"runtime"
    home.mkdir();runtime.mkdir(mode=0o700)
    shell=root/"application_preflight_shell.qml"
    shutil.copyfile(Path(__file__).with_name(shell.name),shell)
    shutil.copytree(PLUGIN/"native",root/"native")
    for name in ("Commons","Ui","services"):
        (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
    env=os.environ.copy()
    for key in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):env.pop(key,None)
    env.update(HOME=str(home),XDG_RUNTIME_DIR=str(runtime),QT_QPA_PLATFORM="offscreen",QT_QUICK_BACKEND="software",PATH="/usr/bin:/bin",XDG_CACHE_HOME=str(root/"cache"),XDG_DATA_DIRS=str(root/"empty-system-data"))
    cli=home/".local/bin/roxiproxy";cli.parent.mkdir(parents=True);cli.symlink_to(BUILD/"roxiproxy")
    def command(*args,input=None):
        output=subprocess.run([str(cli),*args,"--json"],env=env,input=input,capture_output=True,text=True,check=True,timeout=10)
        return json.loads(output.stdout)["data"]
    errors=[];requests=[]
    def reject(upstream,index):
        try:
            conn,_=upstream.accept()
            with conn:
                conn.settimeout(4);header=b""
                while not header.endswith(b"\r\n\r\n"):
                    data=conn.recv(1);assert data and len(header)<8192;header+=data
                assert header.startswith(b"CONNECT fixture.invalid:443 HTTP/1.1\r\n")
                requests.append(index);conn.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        except Exception as error:errors.append(str(error))
    profiles=[];workers=[]
    for index,upstream in enumerate((primary,alternative)):
        upstream.bind(("127.0.0.1",0));upstream.listen(2);upstream.settimeout(20)
        spec=dict(label=["Primary","Alternative"][index],engine="native",protocol="http",host="127.0.0.1",port=upstream.getsockname()[1],transport="tcp",security="none")
        p=command("profile","create","--consent",input=json.dumps(spec))
        profiles.append(dict(id=p["id"],revision=1,label=spec["label"],engine="native",protocol="http"))
        thread=threading.Thread(target=reject,args=(upstream,index),daemon=True);thread.start();workers.append(thread)
    apps=home/".local/share/applications";apps.mkdir(parents=True)
    sentinel=home/"unexpected-launch"
    desktop=apps/"preflight-ui.desktop"
    original=f"[Desktop Entry]\nType=Application\nName=Preflight QA\nExec=/usr/bin/touch {sentinel}\n"
    desktop.write_text(original)
    command("group","init","--consent")
    for op in ("init","init-history","init-policy","init-detached"):
        command("subscription",op,"--consent")
    for op in ("init-probe-history","init-session-history"):
        command("profile",op,"--consent")
    command("application","init","--consent")
    app="desktop:preflight-ui.desktop"
    command("application","add",app,"--consent")
    command("application","set-rule",app,"--revision","1","--profile-id",profiles[0]["id"],"--profile-revision","1","--consent")
    result=subprocess.run(["quickshell","--no-color","-p",str(shell)],env=env|{"ROXI_TEST_PROFILES":json.dumps(profiles)},capture_output=True,text=True,timeout=25)
    output=result.stdout+result.stderr
    assert result.returncode==0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output,output
    assert not any(term in output for term in ("ReferenceError:","TypeError:","Binding loop detected","Unable to assign")),output
    for worker in workers:worker.join(timeout=3)
    assert requests==[0,1] and not errors,(requests,errors)
    plan=command("application","plan-launch",app)
    assert plan["policy"]["profile_id"]==profiles[0]["id"] and plan["execution_authorized"] is False
    assert desktop.read_text()==original and not sentinel.exists()
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line))
