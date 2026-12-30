"""Isolated real-CLI Quickshell acceptance test for the native QML RouteRules editor."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]
REPO = PLUGIN.parent
CLI_BIN = REPO / "core/target/debug/roxiproxy"


def run_cli(env, *args, stdin_bytes=b""):
    proc = subprocess.run(
        [str(CLI_BIN), *args, "--json"],
        env=env,
        input=stdin_bytes,
        capture_output=True,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()
    return json.loads(proc.stdout.decode())


def main() -> None:
    assert CLI_BIN.is_file(), f"missing built roxiproxy binary: {CLI_BIN}"
    with tempfile.TemporaryDirectory(prefix="roxiproxy-route-rules-ui-") as directory:
        root = Path(directory)
        home = root / "home"
        runtime = root / "runtime"
        bin_dir = home / ".local/bin"
        home.mkdir()
        runtime.mkdir(mode=0o700)
        bin_dir.mkdir(parents=True)
        (bin_dir / "roxiproxy").symlink_to(CLI_BIN)

        env = os.environ.copy()
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            env.pop(key, None)
        env.update(
            HOME=str(home),
            XDG_RUNTIME_DIR=str(runtime),
            XDG_DATA_DIRS=str(root / "empty-system-data"),
            XDG_CACHE_HOME=str(root / "cache"),
            QT_QPA_PLATFORM="offscreen",
            QT_QUICK_BACKEND="software",
            PATH="/usr/bin:/bin",
        )

        # Initialize isolated SQLite database sequentially to schema v12.
        spec = json.dumps({
            "label": "Exit-A",
            "engine": "native",
            "protocol": "socks5",
            "host": "127.0.0.1",
            "port": 1080,
            "transport": "tcp",
            "security": "none",
        }).encode()
        created = run_cli(env, "profile", "create", "--consent", stdin_bytes=spec)
        pid = created["data"]["id"]
        for cmd in (
            ("group", "init", "--consent"),
            ("subscription", "init", "--consent"),
            ("subscription", "init-history", "--consent"),
            ("subscription", "init-policy", "--consent"),
            ("subscription", "init-detached", "--consent"),
            ("profile", "init-probe-history", "--consent"),
            ("profile", "init-session-history", "--consent"),
            ("application", "init", "--consent"),
            ("application", "env-init", "--consent"),
            ("routing", "init", "--consent"),
            ("routing", "rules-init", "--consent"),
            (
                "routing", "whole-device-set",
                "--profile-id", pid,
                "--profile-revision", "1",
                "--expected-revision", "1",
                "--consent",
            ),
        ):
            run_cli(env, *cmd)

        shell = root / "route_rules_shell.qml"
        shutil.copyfile(Path(__file__).with_name(shell.name), shell)
        shutil.copytree(PLUGIN / "native", root / "native")
        shutil.copytree(PLUGIN / "i18n", root / "i18n")
        for name in ("Commons", "Ui", "services"):
            (root / name).symlink_to(Path("/usr/share/omarchy/shell") / name, target_is_directory=True)

        result = subprocess.run(
            ["quickshell", "--no-color", "-p", str(shell)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        output = result.stdout + result.stderr
        assert result.returncode == 0 and "ROXI_PASS RouteRules" in output and "ROXI_FAIL" not in output, output
        assert not any(
            term in output
            for term in ("ReferenceError:", "TypeError:", "Binding loop detected", "Unable to assign")
        ), output
        print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)

        en = json.loads((PLUGIN / "i18n/en.json").read_text(encoding="utf-8"))
        fa = json.loads((PLUGIN / "i18n/fa.json").read_text(encoding="utf-8"))
        en_keys = {k for k in en if k.startswith("routeRules.")}
        fa_keys = {k for k in fa if k.startswith("routeRules.")}
        assert en_keys and en_keys == fa_keys, (en_keys - fa_keys, fa_keys - en_keys)
        print(f"i18n routeRules.* parity: PASS ({len(en_keys)} keys)", flush=True)


if __name__ == "__main__":
    main()
