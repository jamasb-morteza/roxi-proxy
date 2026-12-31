"""Isolated offscreen Quickshell test for GroupedConnectionPicker (LTR/RTL, collapse, BiDi, keyboard)."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-grouped-picker-") as directory:
        root = Path(directory)
        (root / "home").mkdir()
        (root / "runtime").mkdir(mode=0o700)
        shutil.copyfile(PLUGIN / "native/views/GroupedConnectionPicker.qml", root / "GroupedConnectionPicker.qml")
        shell = root / "shell.qml"
        shutil.copyfile(Path(__file__).with_name("grouped_picker_shell.qml"), shell)
        for name in ("Commons", "Ui", "services"):
            (root / name).symlink_to(Path("/usr/share/omarchy/shell") / name, target_is_directory=True)
        env = os.environ.copy()
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            env.pop(key, None)
        env.update(
            HOME=str(root / "home"),
            XDG_RUNTIME_DIR=str(root / "runtime"),
            QT_QPA_PLATFORM="offscreen",
            QT_QUICK_BACKEND="software",
            XDG_CACHE_HOME=str(root / "cache"),
        )
        for rtl in ("0", "1"):
            result = subprocess.run(
                ["quickshell", "--no-color", "-p", str(shell)],
                env=env | {"ROXI_TEST_RTL": rtl},
                capture_output=True,
                text=True,
                timeout=20,
            )
            output = result.stdout + result.stderr
            assert result.returncode == 0 and "ROXI_PASS grouped_picker" in output and "ROXI_FAIL" not in output, output
            assert not any(
                term in output
                for term in ("ReferenceError:", "TypeError:", "Binding loop detected", "Unable to assign")
            ), output
            print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)


if __name__ == "__main__":
    main()
