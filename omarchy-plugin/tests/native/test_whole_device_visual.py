"""Render the production status card with real Quickshell at two widths."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

PLUGIN=Path(__file__).resolve().parents[2]

with tempfile.TemporaryDirectory(prefix="roxiproxy-device-visual-") as directory:
    root=Path(directory)
    (root/"home").mkdir()
    (root/"runtime").mkdir(mode=0o700)
    shutil.copytree(PLUGIN/"whole-device",root/"whole-device")
    shell=root/"shell.qml"
    shutil.copyfile(Path(__file__).with_name("whole_device_visual_shell.qml"),shell)
    for name in ("Commons","Ui","services"):
        (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
    env=os.environ.copy()
    for key in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):
        env.pop(key,None)
    env.update(HOME=str(root/"home"),XDG_RUNTIME_DIR=str(root/"runtime"),QT_QPA_PLATFORM="offscreen",QT_QUICK_BACKEND="software")
    for width in (320,520):
        shot=root/f"card-{width}.png"
        result=subprocess.run(["quickshell","--no-color","-p",str(shell)],env=env|{"ROXI_TEST_WIDTH":str(width),"ROXI_TEST_SCREENSHOT":str(shot)},capture_output=True,text=True,timeout=15)
        out=result.stdout+result.stderr
        assert result.returncode==0 and "ROXI_PASS" in out and "ROXI_FAIL" not in out,out
        assert not any(term in out for term in ("ReferenceError:","TypeError:","Binding loop detected","Unable to assign")),out
        data=shot.read_bytes()
        assert data[:8]==b"\x89PNG\r\n\x1a\n"
        w,h=struct.unpack(">II",data[16:24])
        assert w==width-24 and 200<h<650,(w,h)
        print(f"Whole Device card render {w}x{h}: PASS")
