"""Actual QML subscription import preview/apply through an isolated Rust CLI store."""
import json
import base64
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

PLUGIN=Path(__file__).resolve().parents[2]
BUILD=PLUGIN.parent/"core/target/debug"

with tempfile.TemporaryDirectory(prefix="roxiproxy-subscription-import-ui-") as directory:
    root=Path(directory);home=root/"home";runtime=root/"runtime"
    home.mkdir();runtime.mkdir(mode=0o700)
    shell=root/"subscription_import_shell.qml"
    shutil.copyfile(Path(__file__).with_name(shell.name),shell)
    shutil.copytree(PLUGIN/"native",root/"native")
    shutil.copytree(PLUGIN/"i18n",root/"i18n")
    for name in ("Commons","Ui","services"):
        (root/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
    env=os.environ.copy()
    for key in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_STATE_HOME","XDG_CACHE_HOME"):
        env.pop(key,None)
    env.update(HOME=str(home),XDG_RUNTIME_DIR=str(runtime),QT_QPA_PLATFORM="offscreen",QT_QUICK_BACKEND="software",PATH="/usr/bin:/bin",XDG_CACHE_HOME=str(root/"cache"))
    cli=home/".local/bin/roxiproxy";cli.parent.mkdir(parents=True);cli.symlink_to(BUILD/"roxiproxy")
    key=base64.urlsafe_b64encode(bytes([0x42])*1184).decode().rstrip("=")
    link=f"vless://f7af8e27-47c3-4f89-847b-9ecfaeb2a462@quantum.example:443?encryption=mlkem768x25519plus.native.1rtt.{key}&type=tcp#%3Cimg%20src%3Dx%3E"
    source=link+"\n"+link
    result=subprocess.run(["quickshell","--no-color","-p",str(shell)],
        env=env|{"ROXI_TEST_SUBSCRIPTION":source,"ROXI_TEST_KEY":key},capture_output=True,text=True,timeout=35)
    output=result.stdout+result.stderr
    assert result.returncode==0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output,output
    assert not any(term in output for term in ("ReferenceError:","TypeError:","Binding loop detected","Unable to assign","QML .* Error")),output
    db=home/".local/share/roxiproxy/profiles/profiles.sqlite3"
    assert db.is_file(),"import did not initialize the isolated profile store"
    with sqlite3.connect(db) as connection:
        rows=connection.execute("SELECT spec,credential FROM profiles").fetchall()
    assert len(rows)==1 and rows[0][1] is not None,rows
    assert b"f7af8e27-47c3-4f89-847b-9ecfaeb2a462" not in rows[0][1]
    assert key.encode() not in rows[0][1]
    assert json.loads((PLUGIN/"i18n/en.json").read_text())["subscriptionImport.open"]
    assert json.loads((PLUGIN/"i18n/fa.json").read_text())["subscriptionImport.open"]
    view=(PLUGIN/"native/views/SubscriptionImport.qml").read_text()
    assert "textFormat:Text.PlainText" in view and "modelData.label" in view
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line),flush=True)
