"""Atomic, permission-restricted and sanitized application probe history."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN))
import application_probe_store as store


class ApplicationProbeStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.previous_root, self.previous_path = store.ROOT, store.PATH
        store.ROOT = Path(self.temp.name)
        store.PATH = store.ROOT / "application-probe-history.json"

    def tearDown(self):
        store.ROOT, store.PATH = self.previous_root, self.previous_path
        self.temp.cleanup()

    def sample(self, checked_at=100):
        return {
            "supported": True, "success": True, "status": "reachable",
            "checked_at": checked_at, "latency_ms": 125,
            "message": "2/2 application endpoints reachable.",
            "route_mode": "application_proxy", "route_source": "application",
            "transport": "HTTP", "profile_id": "a" * 32,
            "scope": "Unauthenticated HTTPS only.",
            "targets": [{
                "name": "OpenAI API", "host": "api.openai.com", "success": True,
                "http_status": 401, "tls_verified": True, "latency_ms": 55,
                "message": "HTTPS reachable (HTTP 401).",
            }],
        }

    def test_round_trip_sanitizes_and_restricts_permissions(self):
        saved = store.save("chatgpt.desktop", self.sample())
        loaded = store.load("chatgpt.desktop")
        self.assertEqual(saved, loaded)
        self.assertEqual(store.PATH.stat().st_mode & 0o777, 0o600)
        self.assertEqual((store.ROOT / "application-probe-history.lock").stat().st_mode & 0o777, 0o600)
        raw = json.loads(store.PATH.read_text())
        self.assertNotIn("url", raw["chatgpt.desktop"]["targets"][0])
        self.assertNotIn("password", raw["chatgpt.desktop"])

    def test_old_interface_delta_is_not_route_attestation(self):
        old = self.sample()
        old["targets"][0]["routed_via_tun"] = True
        store.PATH.write_text(json.dumps({"chatgpt.desktop": old}))
        target = store.load("chatgpt.desktop")["targets"][0]
        self.assertFalse(target["routed_via_tun"])
        self.assertTrue(target["tun_activity_observed"])

    def test_stale_result_does_not_overwrite_newer_result(self):
        store.save("chatgpt.desktop", self.sample(200))
        older = self.sample(100) | {"success": False}
        store.save("chatgpt.desktop", older)
        self.assertTrue(store.load("chatgpt.desktop")["success"])

    def test_unknown_app_ids_and_invalid_profile_ids_are_rejected_or_redacted(self):
        with self.assertRaises(ValueError):
            store.save("../chatgpt.desktop", self.sample())
        value = self.sample() | {"profile_id": "secret-password"}
        store.save("chatgpt.desktop", value)
        self.assertIsNone(store.load("chatgpt.desktop")["profile_id"])

    def test_concurrent_writes_remain_valid(self):
        app_ids = [f"qa-{index}.desktop" for index in range(12)]
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda item: store.save(item, self.sample(100 + int(item[3:-8]))), app_ids))
        self.assertEqual(set(store.all_for()), set(app_ids))
        json.loads(store.PATH.read_text())

    def test_invalid_records_are_ignored(self):
        store.ROOT.mkdir(parents=True, exist_ok=True)
        store.PATH.write_text(json.dumps({"chatgpt.desktop": "not-a-sample", "../bad.desktop": self.sample()}))
        self.assertEqual(store.all_for(), {})


if __name__ == "__main__":
    unittest.main()
