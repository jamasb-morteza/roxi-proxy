"""Exercise the native recovery panel against the real private response CLI."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from uuid import uuid4

PLUGIN = Path(__file__).resolve().parents[2]


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-recovery-ui-") as directory:
        root = Path(directory)
        home = root / "home"
        runtime = root / "runtime"
        home.mkdir()
        runtime.mkdir(mode=0o700)
        shell = root / "shell.qml"
        shutil.copyfile(Path(__file__).with_name("launch_recovery_shell.qml"), shell)
        shutil.copytree(PLUGIN / "native", root / "native")
        for component in ("Commons", "Ui"):
            (root / component).symlink_to(Path("/home/jamasb/omarchy/shell") / component,
                                          target_is_directory=True)

        env = os.environ.copy()
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            env.pop(key, None)
        env.update(
            HOME=str(home), XDG_RUNTIME_DIR=f"/run/user/{os.getuid()}",
            WAYLAND_DISPLAY="wayland-1", DISPLAY=":0",
            DBUS_SESSION_BUS_ADDRESS=f"unix:path=/run/user/{os.getuid()}/bus",
            ROXI_RECOVERY_RUNTIME_DIR=str(runtime),
            XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
            XDG_CACHE_HOME=str(root / "cache"), XDG_DATA_DIRS=str(root / "empty-system-data"),
            QT_QPA_PLATFORM="wayland", QT_QUICK_BACKEND="software", PATH="/usr/bin:/bin",
        )
        from sys import path as python_path
        python_path.insert(0, str(PLUGIN))
        import recovery_dialog
        os.environ["XDG_RUNTIME_DIR"] = f"/run/user/{os.getuid()}"
        os.environ["ROXI_RECOVERY_RUNTIME_DIR"] = str(runtime)

        request_id = uuid4().hex
        failed_id = "a" * 32
        alternative_id = "b" * 32
        payload = {
            "schema_version": 1,
            "request_id": request_id,
            "created_at": int(time.time()),
            "expires_at": int(time.time()) + 60,
            "app_name": "Antigravity",
            "connection_name": "Broken route",
            "reason": "HTTPS connectivity check failed",
            "failed_profile_id": failed_id,
            "profiles": [
                {"id": failed_id, "name": "Broken route", "group": "QA", "last_probe": {"success": False, "message": "Timeout"}},
                {"id": alternative_id, "name": "Working route", "group": "Production", "last_probe": {"success": True, "latency_ms": 124, "message": "Connected"}},
            ],
        }
        request_path, response_path = recovery_dialog._paths(request_id)
        recovery_dialog._create_private_json(request_path, payload, recovery_dialog.MAX_REQUEST_BYTES)
        env.update(
            ROXI_TEST_PAYLOAD=json.dumps(payload),
            ROXI_EXPECT_PROFILE=alternative_id,
            ROXI_TEST_SELECTION="direct",
            ROXI_PROXYCTL=str(PLUGIN / "proxyctl"),
        )
        result = subprocess.run(
            ["quickshell", "--no-color", "-p", str(shell)],
            env=env, capture_output=True, text=True, timeout=20,
        )
        output = result.stdout + result.stderr
        assert result.returncode == 0, output
        assert "ROXI_FAIL" not in output, output
        assert response_path.exists(), output
        response = recovery_dialog._read_private_json(response_path, recovery_dialog.MAX_RESPONSE_BYTES)
        assert response["request_id"] == request_id
        assert response["selection"] == "direct"
        print("Native recovery panel + authenticated private response bridge: PASS", flush=True)


if __name__ == "__main__":
    main()
