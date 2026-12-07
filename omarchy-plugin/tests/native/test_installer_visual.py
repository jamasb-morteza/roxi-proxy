"""Render the actual shared QML installer card in isolated Qt offscreen windows."""
import argparse
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, help="optionally retain rendered PNGs in an existing QA directory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="roxiproxy-installer-visual-") as directory:
        root = Path(directory)
        (root / "home").mkdir()
        (root / "runtime").mkdir(mode=0o700)
        shutil.copytree(PLUGIN / "native", root / "native")
        shell = root / "shell.qml"
        shutil.copyfile(Path(__file__).with_name("installer_visual_shell.qml"), shell)
        for name in ("Commons", "Ui", "services"):
            (root / name).symlink_to(Path("/usr/share/omarchy/shell") / name, target_is_directory=True)
        env = os.environ.copy()
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            env.pop(key, None)
        env.update(HOME=str(root / "home"), XDG_RUNTIME_DIR=str(root / "runtime"),
                   QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software")
        for width, light in [(320, False), (520, True)]:
            name = f"installer-{width}-{'light' if light else 'dark'}.png"
            screenshot = root / name
            result = subprocess.run(["quickshell", "--no-color", "-p", str(shell)],
                env=env | {"ROXI_TEST_WIDTH": str(width), "ROXI_TEST_LIGHT": str(int(light)),
                           "ROXI_TEST_SCREENSHOT": str(screenshot)},
                capture_output=True, text=True, timeout=15)
            output = result.stdout + result.stderr
            assert result.returncode == 0 and "ROXI_PASS visual card" in output and "ROXI_FAIL" not in output, output
            assert not any(term in output for term in ("ReferenceError:", "TypeError:", "Binding loop detected", "Unable to assign")), output
            data = screenshot.read_bytes()
            assert data[:8] == b"\x89PNG\r\n\x1a\n"
            w, h = struct.unpack(">II", data[16:24])
            assert w == width and 300 < h < 1500, (w, h)
            if args.output_dir:
                target = args.output_dir / name
                with target.open("xb") as file:
                    file.write(data)
                print(target, flush=True)
            print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)


if __name__ == "__main__":
    main()
