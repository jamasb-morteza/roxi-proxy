"""Actual QML manual connection preview/create through an isolated Rust CLI store."""
import base64
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]
BUILD = PLUGIN.parent / "core/target/debug"

with tempfile.TemporaryDirectory(prefix="roxiproxy-manual-connection-ui-") as directory:
    root = Path(directory)
    home = root / "home"
    runtime = root / "runtime"
    home.mkdir()
    runtime.mkdir(mode=0o700)
    shell = root / "manual_connection_shell.qml"
    shutil.copyfile(Path(__file__).with_name(shell.name), shell)
    shutil.copytree(PLUGIN / "native", root / "native")
    shutil.copytree(PLUGIN / "i18n", root / "i18n")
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
    cli = home / ".local/bin/roxiproxy"
    cli.parent.mkdir(parents=True)
    cli.symlink_to(BUILD / "roxiproxy")
    mlkem_key = base64.urlsafe_b64encode(bytes([0x42]) * 1184).decode().rstrip("=")
    ssh_host_key = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([0x33]) * 32).decode()

    result = subprocess.run(
        ["quickshell", "--no-color", "-p", str(shell)],
        env=env | {"ROXI_TEST_MLKEM": mlkem_key, "ROXI_TEST_SSH_HOST_KEY": ssh_host_key},
        capture_output=True,
        text=True,
        timeout=35,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
    assert not any(
        term in output
        for term in ("ReferenceError:", "TypeError:", "Binding loop detected", "Unable to assign")
    ), output

    db = home / ".local/share/roxiproxy/profiles/profiles.sqlite3"
    assert db.is_file(), "manual creation did not initialize the isolated profile store"
    with sqlite3.connect(db) as connection:
        rows = connection.execute("SELECT spec, credential FROM profiles").fetchall()
    assert len(rows) == 3 and all(row[1] is not None for row in rows), rows

    raw_db = db.read_bytes()
    for secret in (
        b"super-secret-socks-password",
        b"super-secret-ssh-password",
        b"f7af8e27-47c3-4f89-847b-9ecfaeb2a462",
        mlkem_key.encode(),
    ):
        assert secret not in raw_db, f"plaintext secret leaked into sqlite db: {secret!r}"

    en = json.loads((PLUGIN / "i18n/en.json").read_text(encoding="utf-8"))
    fa = json.loads((PLUGIN / "i18n/fa.json").read_text(encoding="utf-8"))
    en_manual = {k for k in en if k.startswith("manualConnection.")}
    fa_manual = {k for k in fa if k.startswith("manualConnection.")}
    assert en_manual and en_manual == fa_manual, (en_manual - fa_manual, fa_manual - en_manual)

    view = (PLUGIN / "native/views/ManualConnection.qml").read_text(encoding="utf-8")
    assert "textFormat: Text.PlainText" in view
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)
