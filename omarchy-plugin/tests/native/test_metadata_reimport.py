"""Actual QML metadata preview and append via local CLI in isolated storage."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN=Path(__file__).resolve().parents[2]
BUILD=PLUGIN.parent/"core/target/debug"

with tempfile.TemporaryDirectory(prefix="roxiproxy-reimport-ui-") as directory:
    root=Path(directory);home=root/"home";runtime=root/"runtime"
    home.mkdir();runtime.mkdir(mode=0o700)
    shell=root/"metadata_reimport_shell.qml"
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
    spec={"label":"QA metadata","engine":"native","protocol":"socks5","host":"fixture.invalid","port":1080,"transport":"tcp","security":"none"}
    saved=command("profile","create","--consent",input=json.dumps(spec))
    other=command("profile","create","--consent",input=json.dumps(dict(spec,port=1081)))
    command("group","init","--consent")
    group=command("group","create","--label","QA group","--consent")
    membership=command("group","replace-members",group["id"],"--revision","1","--member",saved["id"],"--member",other["id"],"--consent")
    new=dict(spec,label="Renamed QA")
    raw=json.dumps({"schema_version":1,"updates":[{"id":saved["id"],"expected_revision":1,"spec":new},{"id":other["id"],"expected_revision":1,"spec":other["spec"]}]})
    result=subprocess.run(["quickshell","--no-color","-p",str(shell)],
        env=env|{"ROXI_TEST_BATCH":raw},capture_output=True,text=True,timeout=25)
    output=result.stdout+result.stderr
    assert result.returncode==0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output,output
    assert not any(term in output for term in ("ReferenceError:","TypeError:","Binding loop detected","Unable to assign")),output
    assert command("profile","show",saved["id"])==dict(saved,revision=2,spec=new)
    assert command("profile","show",other["id"])==other
    assert command("group","show",group["id"])==membership
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line))
