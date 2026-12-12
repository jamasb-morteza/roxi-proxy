"""Policy matrix and real CLI/desktop launcher lifecycle in disposable XDG state."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import routing_policy

PLUGIN = Path(__file__).resolve().parents[1]


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.state = {"profiles": {"a": {}, "g": {}, "s": {}},
                      "appGroupSettings": {"group": {"profile": "g", "electron": True}},
                      "systemTun": {"profile": "s"}}
        self.app = {"group": "group", "profile": "a", "electron": False}

    def test_legacy_group_precedence_preserved(self):
        route = routing_policy.resolve(self.state, self.app)
        self.assertEqual((route["profile"], route["policySource"]), ("g", "group"))

    def test_explicit_application_overrides_group(self):
        route = routing_policy.resolve(self.state, dict(self.app, routingMode="application_proxy"))
        self.assertEqual((route["profile"], route["policySource"], route["electron"]), ("a", "application", False))

    def test_automatic_inherits_group_or_system_not_retained_individual(self):
        app = dict(self.app, routingMode="automatic")
        self.assertEqual(routing_policy.resolve(self.state, app)["profile"], "g")
        app.pop("group")
        route = routing_policy.resolve(self.state, app)
        self.assertEqual(route["effectiveMode"], "follow_system")
        self.assertIsNone(route["profile"])

    def test_follow_system_no_app_proxy_even_with_active_tun(self):
        route = routing_policy.resolve(self.state, dict(self.app, routingMode="follow_system"), {"active": True, "known": True})
        self.assertEqual(route["effectiveMode"], "follow_system")
        self.assertIsNone(route["profile"])
        self.assertEqual(route["systemProfileCandidate"], "s")

    def test_unsupported_missing_and_exported_route_are_refused(self):
        for app in [dict(self.app, routingMode="direct"), dict(self.app, routingMode="network_proxy"),
                    dict(self.app, routingMode="typo"), dict(self.app, routingMode=""), dict(self.app, routingMode="unmanaged"), dict(self.app, profile="missing", routingMode="application_proxy"),
                    dict(self.app, routingMode="follow_system", path="/usr/bin/test")]:
            self.assertTrue(routing_policy.resolve(self.state, app)["blocked"], app)

    def test_uncertain_tun_is_blocked_in_display(self):
        for status in [{"known": False}, {"known": True, "serviceActive": True, "active": False}]:
            self.assertTrue(routing_policy.resolve(self.state, dict(self.app, routingMode="follow_system"), status)["blocked"])

    def test_old_unmanaged_app_not_rewritten(self):
        self.assertFalse(routing_policy.resolve(self.state, {})["managed"])

    def test_save_unsupported_refuses_without_mutation(self):
        for mode in ["direct", "network_proxy", "unknown"]:
            app = self.app.copy()
            with self.assertRaises(ValueError):
                routing_policy.set_mode(self.state, app, mode)
            self.assertEqual(app, self.app)


class LauncherTests(unittest.TestCase):
    def test_real_cli_managed_wrapper_and_follow_system(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config" / "omarchy-app-proxy"
            data = root / "data" / "applications"
            tools = root / "bin"
            for path in [config, data, tools]:
                path.mkdir(parents=True)
            state = config / "state.json"
            state.write_text(json.dumps({"profiles": {}, "apps": {"qa.desktop": {"label": "QA", "electron": True}}}))
            desktop = data / "qa.desktop"
            original = "[Desktop Entry]\nName=QA\nExec=/usr/bin/true\nType=Application\n"
            desktop.write_text(original)
            log = root / "engine-attempt"
            for name, script in {
                "systemctl": 'printf "%s\\n" "$QA_TUN_STATE"',
                "ip": 'printf "%s\\n" "$QA_TUN_LINK"',
                "systemd-run": 'touch "$QA_ENGINE_LOG"; exit 99',
                "notify-send": "exit 0",
            }.items():
                path = tools / name
                path.write_text("#!/bin/sh\n" + script + "\n")
                path.chmod(0o700)
            capture = root / "capture"
            fixture = root / "fixture"
            fixture.write_text("#!/usr/bin/python3\nimport os,sys,json\nfrom pathlib import Path\nPath(os.environ['QA_CAPTURE']).write_text(json.dumps({'argv':sys.argv[1:],'proxy':[k for k in os.environ if k.lower() in ('http_proxy','https_proxy','all_proxy','no_proxy')]}))\n")
            fixture.chmod(0o700)
            env = os.environ | {"XDG_CONFIG_HOME": str(root / "config"), "XDG_DATA_HOME": str(root / "data"),
                "XDG_DATA_DIRS": str(root / "empty"), "PATH": str(tools) + ":/usr/bin",
                "QA_ENGINE_LOG": str(log), "QA_CAPTURE": str(capture), "QA_TUN_STATE": "active",
                "QA_TUN_LINK": '[{"ifname":"omapp0","flags":["UP"]}]', "HTTPS_PROXY": "http://127.0.0.1:9"}
            def call(*args, expected=0):
                result = subprocess.run([str(PLUGIN / "proxyctl"), *args], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                return result
            call("app-routing-mode", "qa.desktop", "follow_system")
            self.assertIn("default-run qa.desktop", desktop.read_text())
            call("default-run", "qa.desktop", str(fixture), "--proxy-server=old", "--keep")
            self.assertEqual(json.loads(capture.read_text()), {"argv": ["--no-proxy-server", "--keep"], "proxy": []})
            capture.unlink()
            env["QA_TUN_STATE"] = "activating"
            call("default-run", "qa.desktop", str(fixture), expected=1)
            self.assertFalse(capture.exists())
            env["QA_TUN_STATE"] = "inactive"
            env["QA_TUN_LINK"] = "[]"
            call("default-run", "qa.desktop", str(fixture), "--proxy-server=old", "--keep")
            self.assertEqual(json.loads(capture.read_text()), {"argv": ["--keep"], "proxy": []})
            self.assertFalse(log.exists())
            call("clear", "qa.desktop")
            self.assertEqual(desktop.read_text(), original)
            self.assertNotIn("routingMode", json.loads(state.read_text())["apps"]["qa.desktop"])
