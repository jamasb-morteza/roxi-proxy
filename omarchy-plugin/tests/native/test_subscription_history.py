"""Actual QML subscription history from isolated local CLI/SQLite."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN=Path(__file__).resolve().parents[2]
BUILD=PLUGIN.parent/"core/target/debug"

with tempfile.TemporaryDirectory(prefix="roxiproxy-sub-history-ui-") as directory:
    root=Path(directory);home=root/"home";runtime=root/"runtime"
    home.mkdir();runtime.mkdir(mode=0o700)
    shell=root/"subscription_history_shell.qml"
    shutil.copyfile(Path(__file__).with_name(shell.name),shell)
    shutil.copytree(PLUGIN/"native",root/"native")
    for name in ("Commons","Ui","services"):
        (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
    env=os.environ.copy()
    for key in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):env.pop(key,None)
    env.update(HOME=str(home),XDG_RUNTIME_DIR=str(runtime),QT_QPA_PLATFORM="offscreen",QT_QUICK_BACKEND="software",PATH="/usr/bin:/bin",XDG_CACHE_HOME=str(root/"cache"))
    cli=home/".local/bin/roxiproxy";cli.parent.mkdir(parents=True);cli.symlink_to(BUILD/"roxiproxy")
    def command(*args,input=None,success=True):
        result=subprocess.run([str(cli),*args,"--json"],env=env,input=input,capture_output=True,text=True)
        assert (result.returncode==0)==success,result.stderr
        return json.loads(result.stdout)
    command("group","init","--consent")
    command("subscription","init","--consent")
    source=command("subscription","create","--label","QA source","--consent")["data"]["id"]
    db=home/".local/share/roxiproxy/profiles/profiles.sqlite3"
    def check(mode):
        before=db.read_bytes()
        result=subprocess.run(["quickshell","--no-color","-p",str(shell)],
            env=env|{"ROXI_TEST_SOURCE":source,"ROXI_TEST_MODE":mode},capture_output=True,text=True,timeout=25)
        output=result.stdout+result.stderr
        assert result.returncode==0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output,output
        assert not any(term in output for term in ("ReferenceError:","TypeError:","Binding loop detected","Unable to assign")),output
        assert db.read_bytes()==before
        print(next(line for line in output.splitlines() if "ROXI_PASS" in line),flush=True)
    check("v3")
    command("subscription","init-history","--consent")
    raw=json.dumps({"schema_version":1,"subscription_id":source,"expected_revision":1,"items":[]})
    token=command("subscription","preview-refresh",input=raw)["data"]["review_token"]
    for _ in range(11):
        command("subscription","apply-refresh","--review-token",token,"--consent",input=raw)
    command("subscription","apply-refresh","--review-token","0"*64,"--consent",input=raw,success=False)
    check("v4")
