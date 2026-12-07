"""Real QML process/argv/refresh tests with explicit fake service responses."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]
FIXTURE = '''#!/usr/bin/python3
import json,os,sys
from pathlib import Path
root=Path(__file__).resolve().parent.parent
action=os.environ["ROXI_TEST_ACTION"]
outcome=os.environ["ROXI_TEST_OUTCOME"]
args=sys.argv[1:]
with (root/"calls.jsonl").open("a") as f: f.write(json.dumps(args)+"\\n")
done=root/"done"
active=action!="start"
enabled=action=="disable"
if done.exists() and outcome=="confirmed":
    if action=="stop": active=False
    elif action in ("start","restart"): active=True
    elif action=="enable": enabled=True
    elif action=="disable": enabled=False
pid=1234 if active else None
if args==["status","--bundle",str(root/"payload")]:
    service=dict(ownership="managed",active="active" if active else "inactive",main_pid=pid,enabled=enabled,version="0.1.0",ipc_protocol=2 if active else None,ready=active,actions=["stop","restart"] if active else ["start"],detail=None)
    service["actions"].append("disable" if enabled else "enable")
    if outcome=="blocked":
        service=dict(ownership="foreign",active=None,main_pid=None,enabled=None,version=None,ipc_protocol=None,ready=False,actions=[],detail="SERVICE_CONFLICT")
    data=dict(state="ready" if active else "installed_unverified",core_version="0.1.0" if active else None,can_install=False,consent_required=False,detail="IPC_VERIFIED" if active else "START_OR_REPAIR_REQUIRED",source=None,service=service,ipc_protocol=2 if active else None)
    print(json.dumps(dict(ok=True,data=data)))
elif args==["service",action,"--consent"]:
    done.touch()
    if outcome=="failed":
        print(json.dumps(dict(ok=False,error=dict(code="SERVICE_COMMAND_FAILED"))));sys.exit(1)
    state=dict(start="running",restart="running",stop="stopped",enable="enabled",disable="disabled")[action]
    print(json.dumps(dict(ok=True,data=dict(state=state,ready=action!="stop",main_pid=None if action=="stop" else 1234,enabled=action=="enable",version="0.1.0"))))
else: sys.exit(2)
'''

def main():
    for action,outcome in [("start","confirmed"),("stop","confirmed"),("restart","confirmed"),("enable","confirmed"),("disable","confirmed"),("stop","failed"),("stop","unverified"),("stop","blocked")]:
        with tempfile.TemporaryDirectory(prefix="roxiproxy-service-ui-") as directory:
            root=Path(directory)
            (root/"home").mkdir(); (root/"runtime").mkdir(mode=0o700)
            shutil.copytree(PLUGIN/"native",root/"native")
            shell=root/"shell.qml"; shutil.copyfile(Path(__file__).with_name("service_shell.qml"),shell)
            for name in ("Commons","Ui","services"):
                (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
            (root/"bin").mkdir(); bootstrap=root/"bin/roxiproxy-bootstrap";bootstrap.write_text(FIXTURE);bootstrap.chmod(0o700)
            env=os.environ.copy()
            for key in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):env.pop(key,None)
            env.update(HOME=str(root/"home"),XDG_RUNTIME_DIR=str(root/"runtime"),QT_QPA_PLATFORM="offscreen",ROXI_TEST_ACTION=action,ROXI_TEST_OUTCOME=outcome)
            p=subprocess.run(["quickshell","--no-color","-p",str(shell)],env=env,capture_output=True,text=True,timeout=25)
            output=p.stdout+p.stderr
            assert p.returncode==0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output,output
            calls=[json.loads(line) for line in (root/"calls.jsonl").read_text().splitlines()]
            status=["status","--bundle",str(root/"payload")]
            assert calls==([status] if outcome=="blocked" else [status,["service",action,"--consent"],status]),calls
            print(next(line for line in output.splitlines() if "ROXI_PASS" in line),flush=True)
    print("Service management fixture acceptance: PASS")
if __name__=="__main__": main()
