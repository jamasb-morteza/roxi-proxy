"""Offscreen acceptance of the actual shared Whole Device status card."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN=Path(__file__).resolve().parents[2]

with tempfile.TemporaryDirectory(prefix="roxiproxy-device-qa-") as directory:
    root=Path(directory)
    (root/"home").mkdir()
    (root/"runtime").mkdir(mode=0o700)
    shutil.copytree(PLUGIN/"whole-device",root/"whole-device")
    shell=root/"shell.qml"
    shutil.copyfile(Path(__file__).with_name("whole_device_shell.qml"),shell)
    for name in ("Commons","Ui","services"):
        (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
    env=os.environ.copy()
    for key in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):
        env.pop(key,None)
    env.update(HOME=str(root/"home"),XDG_RUNTIME_DIR=str(root/"runtime"),QT_QPA_PLATFORM="offscreen",QT_QUICK_BACKEND="software")
    run=subprocess.run(["quickshell","--no-color","-p",str(shell)],env=env,capture_output=True,text=True,timeout=15)
    out=run.stdout+run.stderr
    assert run.returncode==0 and "ROXI_PASS" in out and "ROXI_FAIL" not in out,out
    assert not any(term in out for term in ("ReferenceError:","TypeError:","Binding loop detected","Unable to assign")),out
    print(next(line for line in out.splitlines() if "ROXI_PASS" in line))
