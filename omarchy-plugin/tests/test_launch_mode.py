import unittest
from unittest.mock import patch
from application_detection.launch_mode import parse_mode, electron_enabled

class LaunchModeTests(unittest.TestCase):
    def test_legacy_modes(self):
        self.assertIs(parse_mode('true'), True)
        self.assertIs(parse_mode('false'), False)
        self.assertTrue(electron_enabled(True))
        self.assertFalse(electron_enabled(False))
    def test_auto(self):
        self.assertEqual(parse_mode('auto'), 'auto')
        for runtime, confidence, expected in [('Electron','high',True), ('Electron','medium',False), ('Tauri','high',False), ('PWA','high',False), ('Unknown','unknown',False)]:
            with self.subTest(runtime=runtime,confidence=confidence), patch('application_detection.launch_mode.detect_desktop',return_value={'runtime':runtime,'confidence':confidence}):
                self.assertEqual(electron_enabled('auto','app.desktop'),expected)
        self.assertFalse(electron_enabled('auto'))
    def test_invalid(self):
        with self.assertRaises(ValueError): parse_mode('network')
