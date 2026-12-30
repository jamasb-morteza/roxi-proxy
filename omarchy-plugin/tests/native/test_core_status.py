"""Isolated QML acceptance test for the minimal CoreStatus tab and advanced disclosure."""
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]

READY_PAYLOAD = json.dumps({
    "ok": True,
    "data": {
        "state": "ready",
        "core_version": "0.1.0",
        "can_install": False,
        "consent_required": False,
        "detail": "IPC_VERIFIED",
        "installation": None,
        "ipc_protocol": 2,
        "maintenance": None,
        "source": None,
        "service": {
            "ownership": "managed",
            "active": "active",
            "enabled": True,
            "main_pid": 1234,
            "version": "0.1.0",
            "ipc_protocol": 2,
            "ready": True,
            "actions": [],
            "detail": "TRUST_NOT_CONFIGURED",
        },
        "operation_history": {
            "schema_version": 1,
            "records": [{
                "id": 1,
                "kind": "install",
                "version": "0.1.0",
                "outcome": "succeeded",
                "error_code": None,
                "updated_at_ms": 1735560000000,
                "phases": [{"stage": "installed", "at_ms": 1735560000000}],
                "transfer": None,
            }],
        },
    },
})

with tempfile.TemporaryDirectory(prefix="roxiproxy-core-status-ui-") as directory:
    root = Path(directory)
    home = root / "home"
    runtime = root / "runtime"
    home.mkdir()
    runtime.mkdir(mode=0o700)
    shell = root / "core_status_shell.qml"
    shutil.copyfile(Path(__file__).with_name(shell.name), shell)
    shutil.copytree(PLUGIN / "native", root / "native")
    shutil.copytree(PLUGIN / "i18n", root / "i18n")
    (root / "payload").mkdir()
    bin_dir = root / "bin"
    bin_dir.mkdir()
    bootstrap = bin_dir / "roxiproxy-bootstrap"
    bootstrap.write_text(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(READY_PAYLOAD)}\n", encoding="utf-8")
    bootstrap.chmod(0o700)
    for name in ("Commons", "Ui", "services"):
        (root / name).symlink_to(Path("/usr/share/omarchy/shell") / name, target_is_directory=True)

    env = os.environ.copy()
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        env.pop(key, None)
    env.update(
        HOME=str(home),
        XDG_RUNTIME_DIR=str(runtime),
        QT_QPA_PLATFORM="offscreen",
        QT_QUICK_BACKEND="software",
        PATH="/usr/bin:/bin",
        XDG_CACHE_HOME=str(root / "cache"),
    )

    result = subprocess.run(
        ["quickshell", "--no-color", "-p", str(shell)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
    assert not any(
        term in output
        for term in ("ReferenceError:", "TypeError:", "Binding loop detected", "Unable to assign")
    ), output

    en = json.loads((PLUGIN / "i18n/en.json").read_text(encoding="utf-8"))
    fa = json.loads((PLUGIN / "i18n/fa.json").read_text(encoding="utf-8"))
    en_core = {k for k in en if k.startswith("coreStatus.")}
    fa_core = {k for k in fa if k.startswith("coreStatus.")}
    assert en_core and en_core == fa_core, (en_core - fa_core, fa_core - en_core)

    combo = (PLUGIN / "native/views/ThemedComboBox.qml").read_text(encoding="utf-8")
    assert "textFormat: Text.PlainText" in combo
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)
