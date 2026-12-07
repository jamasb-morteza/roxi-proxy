import json
from pathlib import Path
import tempfile
import unittest
from application_detection import detect_desktop


class RuntimeDetectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binary = self.root / 'application'
        self.binary.write_bytes(b'\x7fELF\0' * 8)
        self.desktop = self.root / 'test.desktop'
        self.desktop.write_text(f'[Desktop Entry]\nName=Test\nExec="{self.binary}" %U\n')

    def assert_runtime(self, runtime):
        result = detect_desktop(self.desktop)
        self.assertEqual(result['runtime'], runtime, result)
        return result

    def marker(self, *markers):
        self.binary.write_bytes(b'\x7fELF\0' + b'\0'.join(markers))

    def test_electron(self):
        (self.root / 'resources').mkdir()
        (self.root / 'resources/app.asar').write_bytes(b'fixture')
        self.assert_runtime('Electron')

    def test_tauri(self):
        self.marker(b'tauri_runtime', b'__TAURI_INTERNALS__', b'libwebkit2gtk-4.1.so')
        self.assert_runtime('Tauri')

    def test_wails(self):
        self.marker(b'github.com/wailsapp/wails/v2', b'libwebkit2gtk-4.1.so')
        self.assert_runtime('Wails')

    def test_neutralino(self):
        (self.root / 'resources.neu').touch()
        self.assert_runtime('Neutralinojs')

    def test_nwjs(self):
        (self.root / 'package.nw').touch()
        self.assert_runtime('NW.js')

    def test_cef(self):
        self.marker(b'libcef.so')
        self.assert_runtime('CEF')

    def test_webview(self):
        self.marker(b'libwebkit2gtk-4.1.so')
        self.assert_runtime('WebView')

    def test_pwa(self):
        self.desktop.write_text('[Desktop Entry]\nExec=chromium --app-id=abcdefghijklmnop\n')
        self.assertEqual(self.assert_runtime('PWA')['confidence'], 'high')

    def test_browser_app_not_verified(self):
        self.desktop.write_text('[Desktop Entry]\nExec=chromium --app=https://example.invalid\n')
        self.assertEqual(self.assert_runtime('PWA')['confidence'], 'medium')

    def test_unknown(self):
        self.assert_runtime('Unknown')

    def test_wrapper_is_never_executed(self):
        sentinel = self.root / 'executed'
        wrapper = self.root / 'wrapper'
        wrapper.write_text(f'#!/bin/sh\ntouch "{sentinel}"\nexec "{self.binary}" "$@"\n')
        self.marker(b'github.com/wailsapp/wails/v2')
        self.desktop.write_text(f'[Desktop Entry]\nExec="{wrapper}"\n')
        self.assert_runtime('Wails')
        self.assertFalse(sentinel.exists())

    def test_managed_launcher(self):
        self.marker(b'libcef.so')
        self.desktop.write_text(f'# Managed by jamasb.app-proxy\n[Desktop Entry]\nExec="/tmp/proxyctl" default-run test.desktop "{self.binary}" %U\n')
        self.assert_runtime('CEF')

    def test_framework_over_engine(self):
        self.marker(b'tauri_runtime', b'__TAURI_INTERNALS__', b'libcef.so')
        self.assert_runtime('Tauri')

    def test_ambiguous(self):
        self.marker(b'github.com/wailsapp/wails/v2', b'tauri_runtime', b'__TAURI_INTERNALS__')
        self.assert_runtime('Unknown')

    def test_appimage_uninspected(self):
        self.binary.write_bytes(b'\x7fELF\0\0\0\0AI\x02')
        self.assertIn('AppImage compressed contents not inspected', self.assert_runtime('Unknown')['warnings'])

    def test_malformed_desktop(self):
        self.desktop.write_text('[Desktop Entry]\nExec="unterminated\n')
        self.assert_runtime('Unknown')

    def test_desktop_not_shell(self):
        self.desktop.write_text('[Desktop Entry]\nExec=sh -c "electron --app-id=x"\n')
        self.assert_runtime('Unknown')


if __name__ == '__main__':
    unittest.main()
