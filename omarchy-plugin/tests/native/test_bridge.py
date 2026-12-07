"""Opt-in development tests; no Python is required by the native QML bridge."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

PLUGIN = Path(__file__).resolve().parents[2]
BUILD = PLUGIN.parent / "core/target/debug"


def check(env, shell, state, detail="", version=""):
    result = subprocess.run(
        ["quickshell", "--no-color", "-p", str(shell)],
        env=env | {"ROXI_EXPECT_STATE": state, "ROXI_EXPECT_DETAIL": detail,
                   "ROXI_EXPECT_VERSION": version},
        capture_output=True, text=True, timeout=50,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
    assert output.count("ROXI_PASS") == 2, output
    print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-qml-") as directory:
        root = Path(directory)
        home = root / "home"
        runtime = root / "runtime"
        home.mkdir()
        runtime.mkdir(mode=0o700)
        shell = root / "shell.qml"
        shutil.copyfile(Path(__file__).with_name("shell.qml"), shell)
        shutil.copytree(PLUGIN / "native", root / "native")
        manifest = json.loads((PLUGIN / "manifest.json").read_text())
        assert manifest["entryPoints"]["barWidget"] == "BarWidget.qml"
        # Use the actual installed Omarchy components, not test stubs.
        host = Path("/usr/share/omarchy/shell")
        for component in ("Commons", "Ui", "services"):
            (root / component).symlink_to(host / component, target_is_directory=True)
        bin_dir = root / "bin"
        bin_dir.mkdir()
        bootstrap = bin_dir / "roxiproxy-bootstrap"
        env = os.environ.copy()
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            env.pop(key, None)
        env.update(HOME=str(home), XDG_RUNTIME_DIR=str(runtime), QT_QPA_PLATFORM="offscreen",
                   PATH="/usr/bin:/bin", XDG_CACHE_HOME=str(root / "cache"),
                   XDG_CONFIG_HOME=str(home / ".config"))
        # No bootstrap distributed: a real launch failure, not a mock status.
        check(env, shell, "error", "BOOTSTRAP_UNAVAILABLE")
        bootstrap.symlink_to(BUILD / "roxiproxy-bootstrap")
        check(env, shell, "missing", "TRUST_NOT_CONFIGURED")
        data = home / ".local/share/roxiproxy"
        data.mkdir(parents=True)
        (data / "activation.json").write_text("{}")
        check(env, shell, "recovery_required", "RECOVERY_REQUIRED")
        (data / "activation.json").unlink()
        (data / "current").symlink_to("versions/0.1.0")
        check(env, shell, "installed_unverified", "START_OR_REPAIR_REQUIRED")
        (data / "current").unlink()
        config = home / ".config/roxiproxy"
        config.mkdir(parents=True)
        (config / "config.toml").write_text("invalid TOML [[")
        check(env, shell, "error", "CORE_PATH_ERROR")
        (config / "config.toml").unlink()
        daemon = subprocess.Popen([str(BUILD / "roxiproxy-daemon")], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            until = time.monotonic() + 5
            while not (runtime / "roxiproxy/core.sock").exists():
                assert daemon.poll() is None and time.monotonic() < until
                time.sleep(.05)
            check(env, shell, "ready", "", "0.1.0")
        finally:
            if daemon.poll() is None:
                daemon.terminate()
            daemon.communicate(timeout=5)
        assert daemon.returncode == 0
        # Invalid envelopes are test-only fixtures, never installed into the plugin.
        bootstrap.unlink()
        for content, code, detail in [
            ("not-json", 0, "INVALID_RESPONSE"),
            (json.dumps({"ok": False, "error": {"code": "INVALID_TOML"}}), 1, "INVALID_TOML"),
            (json.dumps({"ok": True, "data": {"state": "ready", "can_install": False,
              "consent_required": False, "core_version": "0.1.0", "detail": None,
              "source": None}}), 0, "INVALID_RESPONSE"),
            (json.dumps({"ok": True, "data": {"state": "ready", "can_install": False,
              "consent_required": False, "core_version": "0.1.0", "detail": "IPC_VERIFIED",
              "source": None}}), 1, "INVALID_RESPONSE"),
        ]:
            import shlex
            bootstrap.write_text("#!/bin/sh\nprintf '%s' " + shlex.quote(content) + "\nexit " + str(code) + "\n")
            bootstrap.chmod(0o700)
            check(env, shell, "error", detail)
        assert not (home / ".local/bin").exists()
        print("Native Quickshell bridge acceptance: PASS", flush=True)


if __name__ == "__main__":
    main()
