"""Compile the real plugin widget with Qt's native file/folder dialog module."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]

with tempfile.TemporaryDirectory(prefix="roxiproxy-native-file-dialogs-") as directory:
    root = Path(directory)
    shell = root / "shell.qml"
    shutil.copyfile(Path(__file__).with_name("bar_widget_dialogs_shell.qml"), shell)
    shutil.copytree(PLUGIN / "native", root / "native")
    shutil.copyfile(PLUGIN / "BarWidget.qml", root / "BarWidget.qml")
    shutil.copyfile(PLUGIN / "GroupTree.qml", root / "GroupTree.qml")
    (root / "proxyctl").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (root / "proxyctl").chmod(0o755)
    shutil.copytree(PLUGIN / "whole-device", root / "whole-device")
    for component in ("Commons", "Ui", "services"):
        (root / component).symlink_to(Path("/home/jamasb/omarchy/shell") / component,
                                      target_is_directory=True)
    env = os.environ.copy()
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        env.pop(key, None)
    env.update(HOME=str(root / "home"), XDG_RUNTIME_DIR=f"/run/user/{os.getuid()}",
               WAYLAND_DISPLAY="wayland-1", DISPLAY=":0",
               DBUS_SESSION_BUS_ADDRESS=f"unix:path=/run/user/{os.getuid()}/bus",
               QT_QPA_PLATFORM="wayland", QT_QUICK_BACKEND="software")
    (root / "home").mkdir()
    result = subprocess.run(["quickshell", "--no-color", "-p", str(shell)],
                            env=env, capture_output=True, text=True, timeout=20)
    output = result.stdout + result.stderr
    assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
    assert not any(term in output for term in ("ReferenceError:", "TypeError:",
                                                "Binding loop detected", "Unable to assign")), output
    scroll_result = next(line for line in output.splitlines() if "ROXI_PASS app details scroll viewport" in line)
    print(scroll_result, flush=True)
    print("Native QtQuick file/folder picker integration: PASS", flush=True)
