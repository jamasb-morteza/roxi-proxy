"""Quickshell process and typed action tests with explicit fake maintenance responses."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN=Path(__file__).resolve().parents[2]
FIXTURE='''#!/usr/bin/python3
import json,os,sys
from pathlib import Path
root=Path(__file__).resolve().parent.parent
a=os.environ["ROXI_TEST_ACTION"];t=os.environ["ROXI_TEST_TARGET"];outcome=os.environ["ROXI_TEST_OUTCOME"]
args=sys.argv[1:]
with (root/"calls.jsonl").open("a") as f:f.write(json.dumps(args)+"\\n")
done=root/"done";bundle=str(root/"payload")
current="0.1.1" if a=="rollback" else "0.1.0"
if a=="recover": current="0.1.1"
if args==["status","--bundle",bundle]:
    v=t if done.exists() and outcome=="confirmed" else current
    recovering=a=="recover" and not done.exists()
    plan=dict(current_version=v,update_version=None,repair_available=False,rollback_versions=[],recovery_version=None)
    if not done.exists() and outcome!="blocked":
        if a=="update":plan["update_version"]=t
        if a=="repair":plan["repair_available"]=True
        if a=="rollback":plan["rollback_versions"]=[t]
        if a=="recover":plan["recovery_version"]=t
    service=dict(ownership="managed",active="active",main_pid=1234,enabled=False,version=v,ipc_protocol=2,ready=True,actions=["stop","restart","enable"],detail=None)
    data=dict(state="recovery_required" if recovering else "ready",core_version=None if recovering else v,can_install=False,consent_required=False,detail="RECOVERY_REQUIRED" if recovering else "IPC_VERIFIED",source=None,ipc_protocol=None if recovering else 2,service=None if recovering else service,maintenance=plan)
    print(json.dumps(dict(ok=True,data=data)))
else:
    expected=[a,"--consent"] if a=="recover" else [a,"--version",t,"--consent"] if a=="rollback" else [a,"--bundle",bundle,"--consent"]
    if args!=expected:sys.exit(2)
    done.touch()
    if outcome=="failed":
        print(json.dumps(dict(ok=False,error=dict(code="ACTIVATION_ROLLED_BACK"))));sys.exit(1)
    data=dict(state=dict(update="updated",repair="repaired",rollback="rolled_back",recover="previous_version_restored")[a],version=t,ready=True,previous_version=current,quarantine=None,cleaned=0,retained=0)
    print(json.dumps(dict(ok=True,data=data)))
'''

def main():
    for action,target,outcome in [("update","0.1.1","confirmed"),("repair","0.1.0","confirmed"),("rollback","0.1.0","confirmed"),("recover","0.1.0","confirmed"),("update","0.1.1","failed"),("update","0.1.1","unverified"),("recover","0.1.0","blocked")]:
        with tempfile.TemporaryDirectory(prefix="roxiproxy-maintenance-ui-") as directory:
            root=Path(directory);(root/"home").mkdir();(root/"runtime").mkdir(mode=0o700)
            shutil.copytree(PLUGIN/"native",root/"native")
            shell=root/"shell.qml";shutil.copyfile(Path(__file__).with_name("maintenance_shell.qml"),shell)
            for name in ("Commons","Ui","services"):
                (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
            (root/"bin").mkdir();bootstrap=root/"bin/roxiproxy-bootstrap";bootstrap.write_text(FIXTURE);bootstrap.chmod(0o700)
            env=os.environ.copy()
            for k in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):env.pop(k,None)
            env.update(HOME=str(root/"home"),XDG_RUNTIME_DIR=str(root/"runtime"),QT_QPA_PLATFORM="offscreen",ROXI_TEST_ACTION=action,ROXI_TEST_TARGET=target,ROXI_TEST_OUTCOME=outcome)
            p=subprocess.run(["quickshell","--no-color","-p",str(shell)],env=env,capture_output=True,text=True,timeout=25)
            output=p.stdout+p.stderr
            assert p.returncode==0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output,output
            calls=[json.loads(line) for line in (root/"calls.jsonl").read_text().splitlines()]
            status=["status","--bundle",str(root/"payload")]
            mutation=[action,"--consent"] if action=="recover" else [action,"--version",target,"--consent"] if action=="rollback" else [action,"--bundle",str(root/"payload"),"--consent"]
            assert calls==([status] if outcome=="blocked" else [status,mutation,status]),calls
            print(next(line for line in output.splitlines() if "ROXI_PASS" in line),flush=True)
    print("Maintenance fixture acceptance: PASS")
if __name__=="__main__":main()
