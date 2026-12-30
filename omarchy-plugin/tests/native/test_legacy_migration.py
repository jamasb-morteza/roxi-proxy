"""Actual QML legacy migration preview/apply through an isolated Rust CLI store."""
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

SOCKS_SECRET = "ui-legacy-socks-secret-never-leak"
SUB_URL = "https://sub.fixture.test/ui-secret-subscription"
VLESS_UUID = "f7af8e27-47c3-4f89-847b-9ecfaeb2a462"

with tempfile.TemporaryDirectory(prefix="roxiproxy-legacy-migration-ui-") as directory:
    root = Path(directory)
    home = root / "home"
    runtime = root / "runtime"
    legacy = root / "legacy"
    missing = root / "missing-legacy"
    home.mkdir()
    runtime.mkdir(mode=0o700)
    legacy.mkdir(mode=0o700)

    mlkem_key = base64.urlsafe_b64encode(bytes([0x42]) * 1184).decode().rstrip("=")
    legacy_state = {
        "profiles": {
            "00000000000000000000000000000001": {
                "name": "<img src=x>",
                "engine": "sing-box",
                "group": "pg-ui",
                "config": {
                    "type": "socks",
                    "version": "5",
                    "server": "socks.ui.test",
                    "server_port": 1080,
                    "username": "alice",
                    "password": SOCKS_SECRET,
                },
            },
            "00000000000000000000000000000002": {
                "name": "UI Xray MLKEM",
                "engine": "xray",
                "config": {
                    "protocol": "vless",
                    "settings": {
                        "address": "mlkem.ui.test",
                        "port": 443,
                        "id": VLESS_UUID,
                        "encryption": f"mlkem768x25519plus.native.1rtt.{mlkem_key}",
                        "flow": "xtls-rprx-vision",
                    },
                    "streamSettings": {"network": "tcp", "security": "none"},
                },
            },
            "legacy-ssh-ui": {
                "name": "UI SSH Missing Key",
                "engine": "ssh",
                "config": {"server": "ssh.ui.test", "server_port": 22, "user": "ops"},
            },
            "legacy-mixed-bidi": {
                "name": "✅ حجم 30.0 GB | 93 روز",
                "engine": "xray",
                "config": {
                    "protocol": "vless",
                    "settings": {"address": "bidi.ui.test", "port": 443, "id": VLESS_UUID},
                    "streamSettings": {"network": "xhttp", "security": "tls"},
                },
            },
        },
        "groups": {
            "profiles": {"pg-ui": "UI Profiles"},
            "apps": {"ag-ui": "UI Apps"},
        },
        "appGroupSettings": {
            "ag-ui": {"profile": "00000000000000000000000000000001", "electron": True}
        },
        "apps": {
            "fixture.desktop": {
                "label": "Fixture App",
                "group": "ag-ui",
                "profile": "00000000000000000000000000000001",
                "electron": False,
                "routingMode": "application_proxy",
            }
        },
        "subscriptions": {
            "pg-ui": {"url": SUB_URL, "updated_at": 1700000000}
        },
        "systemTun": {
            "profile": "00000000000000000000000000000001",
            "mode": "include",
            "iran": False,
            "include": "allowed.ui.test\n",
            "exclude": "198.51.100.7\n",
        },
    }
    state_bytes = json.dumps(legacy_state, indent=2).encode("utf-8")
    state_path = legacy / "state.json"
    state_path.write_bytes(state_bytes)

    shell = root / "legacy_migration_shell.qml"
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
        ROXI_TEST_LEGACY_DIR=str(legacy),
        ROXI_TEST_MISSING_DIR=str(missing),
        ROXI_TEST_SOCKS_SECRET=SOCKS_SECRET,
        ROXI_TEST_MLKEM=mlkem_key,
        ROXI_TEST_SUB_URL=SUB_URL,
    )
    cli = home / ".local/bin/roxiproxy"
    cli.parent.mkdir(parents=True)
    cli.symlink_to(BUILD / "roxiproxy")

    result = subprocess.run(
        ["quickshell", "--no-color", "-p", str(shell)],
        env=env,
        capture_output=True,
        text=True,
        timeout=40,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
    assert not any(
        term in output
        for term in ("ReferenceError:", "TypeError:", "Binding loop detected", "Unable to assign")
    ), output

    # Legacy state.json remains byte-for-byte unchanged.
    assert state_path.read_bytes() == state_bytes

    # Private backup directory and sanitized manifest permissions/redaction.
    migrations_dir = home / ".local/state/roxiproxy/migrations"
    backups = list(migrations_dir.glob("backup-*"))
    assert len(backups) == 1, backups
    backup_dir = backups[0]
    assert (backup_dir.stat().st_mode & 0o777) == 0o700
    for filename in ("legacy-state.json", "manifest.json"):
        target = backup_dir / filename
        assert target.is_file()
        assert (target.stat().st_mode & 0o777) == 0o600
    manifest_text = (backup_dir / "manifest.json").read_text(encoding="utf-8")
    for secret in (SOCKS_SECRET, SUB_URL, VLESS_UUID, mlkem_key):
        assert secret not in manifest_text, f"secret leaked into manifest: {secret!r}"

    # Verify SQLite v12 schema, migrated records, and zero plaintext secrets/URLs.
    db = home / ".local/share/roxiproxy/profiles/profiles.sqlite3"
    assert db.is_file()
    with sqlite3.connect(db) as connection:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        assert version == 12, version
        profiles = connection.execute("SELECT id, credential FROM profiles").fetchall()
        assert len(profiles) == 2 and all(row[1] is not None for row in profiles)
        assert connection.execute("SELECT count(*) FROM profile_groups").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM application_groups").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM applications").fetchone()[0] == 1
        assert connection.execute("SELECT enabled FROM whole_device_policy WHERE id=1").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM route_rules").fetchone()[0] == 2

    raw_db = db.read_bytes()
    for secret in (SOCKS_SECRET.encode(), SUB_URL.encode(), VLESS_UUID.encode(), mlkem_key.encode()):
        assert secret not in raw_db, f"plaintext secret leaked into sqlite db: {secret!r}"

    # Verify i18n parity and Text.PlainText.
    en = json.loads((PLUGIN / "i18n/en.json").read_text(encoding="utf-8"))
    fa = json.loads((PLUGIN / "i18n/fa.json").read_text(encoding="utf-8"))
    en_mig = {k for k in en if k.startswith("legacyMigration.")}
    fa_mig = {k for k in fa if k.startswith("legacyMigration.")}
    assert en_mig and en_mig == fa_mig, (en_mig - fa_mig, fa_mig - en_mig)

    view = (PLUGIN / "native/views/LegacyMigration.qml").read_text(encoding="utf-8")
    assert "textFormat: Text.PlainText" in view
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)
