"""Actual local CLI group inventory in an isolated HOME; no user store changes."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

PLUGIN=Path(__file__).resolve().parents[2]
BUILD=PLUGIN.parent/"core/target/debug"

def check(env,shell,expected):
    result=subprocess.run(["quickshell","--no-color","-p",str(shell)],
                          env=env|{"ROXI_GROUP_EXPECT":expected},capture_output=True,text=True,timeout=25)
    output=result.stdout+result.stderr
    assert result.returncode==0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output,output
    assert not any(term in output for term in ("ReferenceError:","TypeError:","Binding loop detected","Unable to assign")),output
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line),flush=True)

with tempfile.TemporaryDirectory(prefix="roxiproxy-group-ui-") as directory:
    root=Path(directory);home=root/"home";runtime=root/"runtime"
    home.mkdir();runtime.mkdir(mode=0o700)
    shell=root/"group_inventory_shell.qml"
    shutil.copyfile(Path(__file__).with_name(shell.name),shell)
    shutil.copytree(PLUGIN/"native",root/"native")
    for name in ("Commons","Ui","services"):
        (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
    env=os.environ.copy()
    for key in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):env.pop(key,None)
    env.update(HOME=str(home),XDG_RUNTIME_DIR=str(runtime),QT_QPA_PLATFORM="offscreen",QT_QUICK_BACKEND="software",PATH="/usr/bin:/bin",XDG_CACHE_HOME=str(root/"cache"))
    cli=home/".local/bin/roxiproxy";cli.parent.mkdir(parents=True);cli.symlink_to(BUILD/"roxiproxy")
    def command(*args,input=None):
        output=subprocess.run([str(cli),*args,"--json"],env=env,input=input,capture_output=True,text=True,check=True)
        return json.loads(output.stdout)["data"]
    data=home/".local/share/roxiproxy"
    check(env,shell,"missing")
    assert not data.exists()
    command("profile","create","--consent",input=json.dumps({"label":"QA metadata","engine":"native","protocol":"socks5","host":"fixture.invalid","port":1080,"transport":"tcp","security":"none"}))
    db=data/"profiles/profiles.sqlite3"
    digest=lambda:hashlib.sha256(db.read_bytes()).digest()
    before=digest()
    check(env,shell,"old")
    assert digest()==before
    command("group","init","--consent")
    for i in range(11):command("group","create","--label",f"QA group {i}","--consent")
    before=digest()
    check(env,shell,"pages")
    assert digest()==before
    cli.unlink()
    bad={"schema_version":1,"ok":True,"data":{"groups":[{"id":"1"*32,"label":"Bad","revision":1,"members":["2"*32,"2"*32]}],"next_after":None}}
    cli.write_text("#!/bin/sh\nprintf '%s' "+shlex.quote(json.dumps(bad))+"\n")
    cli.chmod(0o700)
    check(env,shell,"invalid")
    print("Group inventory QML acceptance: PASS")
