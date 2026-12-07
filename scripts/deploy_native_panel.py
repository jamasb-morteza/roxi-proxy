#!/usr/bin/env python3
"""Add the native management tab to an existing legacy Omarchy installation.

Do not replace the legacy Python backend, installed engines, settings, or
unrelated local UI changes. No Core installation, process start or routing
change is performed by this development-only deployment.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "omarchy-plugin"


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise RuntimeError("Legacy widget structure changed; manual merge required")
    return text.replace(old, new, 1)


def merge(text):
    if 'import "native/handlers"' in text:
        raise RuntimeError("Native panel already present; refuse to overwrite local changes")
    text = replace_once(text, "import qs.Ui as Ui\n",
                        'import qs.Ui as Ui\nimport "native/handlers" as NativeHandlers\nimport "native/views" as NativeViews\n')
    text = replace_once(text,
                        "  onActiveTabChanged: { deletionPopover.close(); addAppPopover.close() }",
                        """  property bool nativeLegacyRefreshNeeded: false
  onActiveTabChanged: {
    deletionPopover.close(); addAppPopover.close()
    if (root.opened && root.activeTab === 4) nativeCore.refresh()
    else if (root.opened && root.nativeLegacyRefreshNeeded && !worker.running) {
      root.nativeLegacyRefreshNeeded = false
      root.invoke("list", [])
    }
  }""")
    text = replace_once(text, '    panel.open = true\n    invoke("list", [])',
                        '    panel.open = true\n    root.nativeLegacyRefreshNeeded = root.activeTab === 4\n    if (root.nativeLegacyRefreshNeeded) nativeCore.refresh()\n    else invoke("list", [])')
    text = replace_once(text, "  Commons.Translations { id: strings;",
                        """  NativeHandlers.CoreBridge { id: nativeCore; externalBusy: nativeEngines.busy }
  NativeHandlers.EngineBridge { id: nativeEngines; blocked: nativeCore.localBusy || worker.running }

  Commons.Translations { id: strings;""")
    text = replace_once(text, 'model: ["Apps", "Connections", "Whole device", "Advanced"]',
                        'model: ["Apps", "Connections", "Whole device", "Advanced", "Core"]')
    text = replace_once(text, 'iconText: ["󰀻", "󰌘", "󰖟", "󰒓"][index]',
                        'iconText: ["󰀻", "󰌘", "󰖟", "󰒓", "󰘚"][index]')
    source = (SOURCE / "BarWidget.qml").read_text()
    start = source.index("      Controls.ScrollView {\n        id: coreScroll")
    end = source.index("\n      Label {", start)
    core = source[start:end]
    if core.count("coreStatus.implicitHeight") != 2:
        raise RuntimeError("Unexpected Core scroll layout")
    core = core.replace("coreStatus.implicitHeight", "nativeBody.implicitHeight")
    core = replace_once(core, """        NativeViews.CoreStatus {
          id: coreStatus
          width: coreScroll.availableWidth
          bridge: nativeCore
          showProfiles: true
        }""", """        ColumnLayout {
          id: nativeBody
          width: coreScroll.availableWidth
          NativeViews.CoreStatus {
            Layout.fillWidth: true
            bridge: nativeCore
            showProfiles: true
          }
          Ui.PanelSeparator { Layout.fillWidth: true }
          NativeViews.EngineManager {
            Layout.fillWidth: true
            bridge: nativeEngines
          }
        }""")
    text = replace_once(text, '      Label {\n        Layout.fillWidth: true\n        visible: worker.running || root.status !== ""',
                        core + '\n      Label {\n        Layout.fillWidth: true\n        visible: root.activeTab !== 4 && (worker.running || root.status !== "")')
    return text


def hash_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_stage(stage):
    subprocess.run(["omarchy-plugin-validate", str(stage)], check=True)
    # qmlformat parses the entire widget without requiring a Wayland display.
    subprocess.run(["/usr/lib/qt6/bin/qmlformat", str(stage / "BarWidget.qml")],
                   stdout=subprocess.DEVNULL, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consent", action="store_true", help="publish the additive panel update")
    args = parser.parse_args()
    live = Path.home() / ".config/omarchy/plugins/jamasb.app-proxy"
    widget = live / "BarWidget.qml"
    bootstrap = live / "bin/roxiproxy-bootstrap"
    if live.is_symlink() or widget.is_symlink() or not widget.is_file():
        raise RuntimeError("Unexpected installed widget path")
    if json.loads((live / "manifest.json").read_text())["id"] != "jamasb.app-proxy":
        raise RuntimeError("Unexpected plugin")
    if (live / "native").exists() or (live / "native").is_symlink() or bootstrap.exists() or bootstrap.is_symlink():
        raise RuntimeError("Native files already present; refuse to replace")
    if (live / "bin").is_symlink() or not (live / "bin").is_dir():
        raise RuntimeError("Unexpected installed bin directory")
    before = widget.read_bytes()
    merged = merge(before.decode("utf-8"))
    binary = ROOT / "core/target/debug/roxiproxy-bootstrap"
    if not binary.is_file() or binary.stat().st_size > 64 * 1024 * 1024:
        raise RuntimeError("Build compact local bootstrap first")
    with tempfile.TemporaryDirectory(prefix="roxiproxy-panel-stage-", dir=live.parent.parent) as tmp:
        stage = Path(tmp) / live.name
        stage.mkdir()
        shutil.copy2(live / "manifest.json", stage / "manifest.json")
        (stage / "BarWidget.qml").write_text(merged)
        shutil.copytree(SOURCE / "native", stage / "native")
        (stage / "bin").mkdir()
        shutil.copy2(binary, stage / "bin/roxiproxy-bootstrap")
        validate_stage(stage)
        if not args.consent:
            print("Panel merge validated; installed plugin unchanged")
            return
        if widget.read_bytes() != before:
            raise RuntimeError("Widget changed during staging")
        backup = Path(tempfile.mkdtemp(prefix="roxiproxy-plugin-backup-", dir=live.parent.parent))
        shutil.copy2(widget, backup / "BarWidget.qml")
        # Install dependencies first and publish the widget last. Never replace
        # any existing legacy path. The backup is outside the plugin registry.
        old_mode = stat.S_IMODE(widget.stat().st_mode)
        published_native = published_bootstrap = published_widget = False
        try:
            os.rename(stage / "native", live / "native")
            published_native = True
            os.rename(stage / "bin/roxiproxy-bootstrap", bootstrap)
            published_bootstrap = True
            (stage / "BarWidget.qml").chmod(old_mode)
            os.replace(stage / "BarWidget.qml", widget)
            published_widget = True
            subprocess.run(["omarchy-plugin-validate", str(live)], check=True)
            print("Installed panel:", widget)
            print("Backup:", backup / "BarWidget.qml")
            print("Bootstrap SHA256:", hash_file(bootstrap))
        except BaseException:
            if published_widget:
                shutil.copy2(backup / "BarWidget.qml", stage / "restore.qml")
                os.replace(stage / "restore.qml", widget)
            if published_bootstrap:
                bootstrap.unlink()
            if published_native:
                shutil.rmtree(live / "native")
            raise


if __name__ == "__main__":
    main()
