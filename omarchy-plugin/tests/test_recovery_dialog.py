"""Private recovery handoff and durable probe-history tests."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from uuid import uuid4

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN))
import probe_store
import recovery_dialog


class RecoveryDialogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="roxiproxy-recovery-test-")
        self.runtime = Path(self.temp.name)
        self.runtime.chmod(0o700)
        self.previous_runtime = os.environ.get("ROXI_RECOVERY_RUNTIME_DIR")
        self.previous_probe_root = probe_store.ROOT
        self.previous_probe_path = probe_store.PATH
        os.environ["ROXI_RECOVERY_RUNTIME_DIR"] = str(self.runtime)

    def tearDown(self):
        if self.previous_runtime is None:
            os.environ.pop("ROXI_RECOVERY_RUNTIME_DIR", None)
        else:
            os.environ["ROXI_RECOVERY_RUNTIME_DIR"] = self.previous_runtime
        probe_store.ROOT = self.previous_probe_root
        probe_store.PATH = self.previous_probe_path
        self.temp.cleanup()

    def test_native_selection_round_trip_is_private_and_cleaned(self):
        alternative = "b" * 32
        def summon(payload):
            self.assertEqual(payload["app_name"], "Antigravity")
            self.assertEqual(payload["profiles"][0]["id"], alternative)
            recovery_dialog.resolve_request(payload["request_id"], alternative)

        selected = recovery_dialog.request_choice(
            app_name="Antigravity", connection_name="Finland", reason="HTTPS timeout",
            failed_profile_id="a" * 32,
            profiles=[{"id": alternative, "name": "Working route", "last_probe": {"success": True}}],
            timeout=1, summon=summon,
        )
        self.assertEqual(selected, alternative)
        self.assertFalse(any(self.runtime.iterdir()))

    def test_response_publication_is_exclusive_under_concurrent_writers(self):
        request_id = uuid4().hex
        request_path, response_path = recovery_dialog._paths(request_id)
        recovery_dialog._create_private_json(request_path, {
            "request_id": request_id, "expires_at": 4_000_000_000,
            "profiles": [{"id": "b" * 32}],
        }, recovery_dialog.MAX_REQUEST_BYTES)
        def resolve(selection):
            try:
                recovery_dialog.resolve_request(request_id, selection)
                return selection
            except FileExistsError:
                return None
        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = list(executor.map(resolve, ["direct", "cancel"]))
        winners = [value for value in outcomes if value is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(recovery_dialog._read_private_json(response_path, recovery_dialog.MAX_RESPONSE_BYTES)["selection"], winners[0])
        self.assertEqual(set(self.runtime.iterdir()), {request_path, response_path})

    def test_mismatched_response_request_id_is_rejected(self):
        def summon(payload):
            _, response_path = recovery_dialog._paths(payload["request_id"])
            recovery_dialog._create_private_json(response_path, {
                "request_id": "c" * 32, "selection": "direct",
            }, recovery_dialog.MAX_RESPONSE_BYTES)
        with self.assertRaisesRegex(ValueError, "does not match"):
            recovery_dialog.request_choice(app_name="QA", connection_name="QA", reason="failed",
                failed_profile_id="a" * 32, profiles=[], timeout=1, summon=summon)
        self.assertFalse(any(self.runtime.iterdir()))

    def test_unlisted_profile_is_rejected(self):
        request_id = uuid4().hex
        request_path, _ = recovery_dialog._paths(request_id)
        recovery_dialog._create_private_json(request_path, {
            "request_id": request_id, "expires_at": 4_000_000_000,
            "profiles": [{"id": "b" * 32}],
        }, recovery_dialog.MAX_REQUEST_BYTES)
        with self.assertRaisesRegex(ValueError, "shown in the recovery window"):
            recovery_dialog.resolve_request(request_id, "c" * 32)

    def test_invalid_request_id_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Invalid recovery request id"):
            recovery_dialog.resolve_request("../../state", "direct")

    @patch("recovery_dialog.shutil.which", return_value="/usr/bin/omarchy-shell")
    @patch("recovery_dialog.subprocess.run")
    def test_native_panel_is_summoned_through_omarchy_shell(self, run, which):
        run.return_value.returncode = 0
        run.return_value.stdout = "ok\n"
        run.return_value.stderr = ""
        payload = {"request_id": "a" * 32, "profiles": []}
        recovery_dialog._summon_native_panel(payload)
        command = run.call_args.args[0]
        self.assertEqual(command[:3], ["/usr/bin/omarchy-shell", "shell", "summon"])
        self.assertEqual(command[3], "jamasb.app-proxy")
        self.assertEqual(json.loads(command[4]), payload)
        self.assertEqual(run.call_args.kwargs["timeout"], 10)

    def test_missing_native_shell_never_selects_direct_automatically(self):
        def unavailable(payload):
            raise recovery_dialog.RecoveryUiUnavailable("shell unavailable")
        with self.assertRaises(recovery_dialog.RecoveryUiUnavailable):
            recovery_dialog.request_choice(
                app_name="App", connection_name="Proxy", reason="failed",
                failed_profile_id="a" * 32, profiles=[], timeout=1, summon=unavailable,
            )
        self.assertFalse(any(self.runtime.iterdir()))

    def test_probe_history_keeps_only_latest_non_secret_sample(self):
        root = self.runtime / "config"
        probe_store.ROOT = root
        probe_store.PATH = root / "probe-history.json"
        probe_store.save("a" * 32, {"success": True, "latency_ms": 91, "checked_at": 100, "message": "Connected", "password": "never persist"})
        probe_store.save("a" * 32, {"success": False, "latency_ms": None, "checked_at": 101, "message": "Timeout"})
        history = probe_store.all_for({"a" * 32: {}, "b" * 32: {}})
        self.assertEqual(history["a" * 32]["checked_at"], 101)
        self.assertNotIn("password", history["a" * 32])
        self.assertEqual(set(history), {"a" * 32})
        self.assertEqual(probe_store.PATH.stat().st_mode & 0o777, 0o600)
        self.assertEqual((root / "probe-history.lock").stat().st_mode & 0o777, 0o600)

    def test_installed_probe_records_are_read_without_migration(self):
        root = self.runtime / "compat"
        probe_store.ROOT = root
        probe_store.PATH = root / "probe-history.json"
        legacy = root / "last-probes"
        legacy.mkdir(parents=True)
        key = "a" * 32
        path = legacy / (key + ".json")
        old = json.dumps({"success": True, "checked_at": 200, "latency_ms": 42, "message": "Connected"})
        path.write_text(old)
        self.assertEqual(probe_store.load(key)["checked_at"], 200)
        probe_store.save(key, {"success": False, "checked_at": 100, "message": "Older"})
        self.assertTrue(probe_store.load(key)["success"])
        probe_store.save(key, {"success": False, "checked_at": 300, "message": "Newer"})
        self.assertFalse(probe_store.load(key)["success"])
        self.assertEqual(path.read_text(), old)
        self.assertIsNone(probe_store.load("../bad"))
        with self.assertRaises(ValueError):
            probe_store.save("../bad", {})

    def test_concurrent_probe_writes_do_not_lose_other_profiles(self):
        root = self.runtime / "concurrent-config"
        probe_store.ROOT = root
        probe_store.PATH = root / "probe-history.json"
        profile_ids = [f"{index:032x}" for index in range(24)]
        with ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(lambda profile_id: probe_store.save(profile_id, {
                "success": True, "latency_ms": 10, "checked_at": 200, "message": "Connected",
            }), profile_ids))
        self.assertEqual(set(probe_store.all_for()), set(profile_ids))


if __name__ == "__main__":
    unittest.main()
