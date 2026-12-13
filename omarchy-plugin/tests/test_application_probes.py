"""Application-specific HTTPS probes and route-attestation policy."""
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN))
import application_probes


class CurlProbeTests(unittest.TestCase):
    @patch("application_probes.subprocess.run")
    def test_http_proxy_requires_connect_and_accepts_unauthenticated_api_status(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout="401\n0\n200\n0.125", stderr="")
        sample = application_probes.check_target(
            "https://api.openai.com/v1/models", port=12345, scheme="http")
        self.assertTrue(sample["success"])
        self.assertEqual(sample["http_status"], 401)
        args = run.call_args.args[0]
        self.assertEqual(args[:2], ["curl", "-q"])
        self.assertIn("http://127.0.0.1:12345", args)
        self.assertEqual(args[args.index("--noproxy") + 1], "")

    @patch("application_probes.subprocess.run")
    def test_http_proxy_connect_refusal_is_not_success(self, run):
        run.return_value = SimpleNamespace(returncode=56, stdout="000\n-1\n407\n0.01", stderr="")
        sample = application_probes.check_target(
            "https://api.openai.com/v1/models", port=12345, scheme="http")
        self.assertFalse(sample["success"])
        self.assertIn("CONNECT failed", sample["message"])

    @patch("application_probes.subprocess.run")
    def test_socks_probe_uses_exact_selected_endpoint(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout="404\n0\n000\n0.2", stderr="")
        sample = application_probes.check_target(
            "https://cloudcode-pa.googleapis.com/", port=23456, scheme="socks5h")
        self.assertTrue(sample["success"])
        self.assertEqual(sample["http_status"], 404)
        args = run.call_args.args[0]
        self.assertIn("socks5h://127.0.0.1:23456", args)
        self.assertEqual(args[args.index("--noproxy") + 1], "")

    @patch("application_probes.subprocess.run")
    def test_tls_verification_is_required(self, run):
        run.return_value = SimpleNamespace(returncode=60, stdout="000\n60\n000\n0.1", stderr="")
        sample = application_probes.check_target("https://auth.openai.com/")
        self.assertFalse(sample["success"])
        self.assertFalse(sample["tls_verified"])

    @patch("application_probes.subprocess.run")
    def test_5xx_is_degraded_not_healthy(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout="503\n0\n000\n0.1", stderr="")
        sample = application_probes.check_target("https://auth.openai.com/")
        self.assertFalse(sample["success"])
        self.assertIn("503", sample["message"])

    @patch.dict("os.environ", {"HTTPS_PROXY": "http://127.0.0.1:9", "NO_PROXY": "*", "ALL_PROXY": "socks5h://127.0.0.1:9"}, clear=False)
    @patch("application_probes.subprocess.run")
    def test_probe_ignores_inherited_proxy_environment(self, run):
        run.return_value = SimpleNamespace(returncode=0, stdout="204\n0\n000\n0.1", stderr="")
        application_probes.check_target("https://www.gstatic.com/generate_204")
        env = run.call_args.kwargs["env"]
        self.assertFalse(any(key.upper() in application_probes.PROXY_ENVIRONMENT for key in env))
        args = run.call_args.args[0]
        self.assertEqual(args[args.index("--noproxy") + 1], "*")

    @patch("application_probes.tun_counters", side_effect=[(100, 200), (150, 260)])
    @patch("application_probes.subprocess.run")
    def test_tun_probe_requires_observed_interface_traffic(self, run, counters):
        run.return_value = SimpleNamespace(returncode=0, stdout="200\n0\n000\n0.1", stderr="")
        sample = application_probes.check_target("https://auth.openai.com/", require_tun=True)
        self.assertTrue(sample["success"])
        self.assertFalse(sample["routed_via_tun"])
        self.assertTrue(sample["tun_activity_observed"])
        self.assertIn("path is unverified", sample["message"])

    @patch("application_probes.tun_counters", side_effect=[(100, 200), (100, 200)])
    @patch("application_probes.subprocess.run")
    def test_tun_probe_rejects_success_without_tun_counter_delta(self, run, counters):
        run.return_value = SimpleNamespace(returncode=0, stdout="200\n0\n000\n0.1", stderr="")
        sample = application_probes.check_target("https://auth.openai.com/", require_tun=True)
        self.assertFalse(sample["success"])
        self.assertFalse(sample["routed_via_tun"])
        self.assertFalse(sample["tun_activity_observed"])
        self.assertIn("not attested", sample["message"])


class ApplicationRouteTests(unittest.TestCase):
    def setUp(self):
        self.entry = {"chatgpt.desktop": ("ChatGPT", Path("/usr/share/applications/chatgpt.desktop")),
                      "antigravity.desktop": ("Antigravity", Path("/usr/share/applications/antigravity.desktop"))}
        self.tun = {"known": True, "active": True, "serviceActive": True, "interfaceUp": True}
        self.state = {"profiles": {"p": {"engine": "sing-box"}},
                      "apps": {}, "systemTun": {"profile": "p", "mode": "global", "include": "", "exclude": ""}}

    @patch("application_probes.check_target")
    def test_unmanaged_chatgpt_uses_active_global_tun(self, check):
        check.side_effect = [
            {"name": "api.openai.com", "host": "api.openai.com", "success": True, "http_status": 401},
            {"name": "auth.openai.com", "host": "auth.openai.com", "success": True, "http_status": 200},
        ]
        sample = application_probes.probe_application(
            "chatgpt.desktop", self.state, self.entry, self.tun,
            runtime_proxy=lambda *_: self.fail("TUN route must not start another app proxy"),
            scheme_for_app=lambda *_: self.fail("TUN route does not need an app scheme"),
        )
        self.assertTrue(sample["success"])
        self.assertEqual(sample["transport"], "WHOLE_DEVICE_TUN")
        self.assertEqual(sample["profile_id"], "p")
        self.assertTrue(all(call.kwargs["require_tun"] for call in check.call_args_list))

    @patch("application_probes.check_target")
    def test_antigravity_uses_its_saved_application_proxy(self, check):
        self.state["apps"]["antigravity.desktop"] = {"profile": "p"}
        check.return_value = {"success": True, "host": "antigravity.google", "http_status": 200}
        sample = application_probes.probe_application(
            "antigravity.desktop", self.state, self.entry,
            {"known": True, "active": False},
            runtime_proxy=lambda profile_id, profile: 43210,
            scheme_for_app=lambda command, engine: "socks5h",
        )
        self.assertTrue(sample["success"])
        self.assertEqual(sample["transport"], "SOCKS5")
        self.assertEqual(sample["profile_id"], "p")
        self.assertTrue(all(call.kwargs["port"] == 43210 for call in check.call_args_list))
        self.assertTrue(all(call.kwargs["scheme"] == "socks5h" for call in check.call_args_list))

    @patch("application_probes.check_target")
    def test_follow_system_refuses_when_tun_is_inactive(self, check):
        self.state["apps"]["chatgpt.desktop"] = {"routingMode": "follow_system"}
        sample = application_probes.probe_application(
            "chatgpt.desktop", self.state, self.entry,
            {"known": True, "active": False},
            runtime_proxy=lambda *_: self.fail("No app proxy should start"),
            scheme_for_app=lambda *_: None,
        )
        self.assertFalse(sample["success"])
        self.assertIn("No active", sample["message"])
        check.assert_not_called()

    @patch("application_probes.check_target")
    def test_include_only_requires_every_target_to_be_covered(self, check):
        self.state["systemTun"].update(mode="include", include="api.openai.com", exclude="")
        sample = application_probes.probe_application(
            "chatgpt.desktop", self.state, self.entry, self.tun,
            runtime_proxy=lambda *_: None, scheme_for_app=lambda *_: None)
        self.assertFalse(sample["success"])
        self.assertIn("not covered", sample["message"])
        check.assert_not_called()

    @patch("application_probes.check_target")
    def test_include_only_domain_suffix_covers_all_targets(self, check):
        self.state["systemTun"].update(mode="include", include="openai.com", exclude="")
        check.return_value = {"success": True, "host": "api.openai.com", "http_status": 401}
        sample = application_probes.probe_application(
            "chatgpt.desktop", self.state, self.entry, self.tun,
            runtime_proxy=lambda *_: None, scheme_for_app=lambda *_: None)
        self.assertTrue(sample["success"])
        self.assertTrue(all(call.kwargs["require_tun"] for call in check.call_args_list))

    @patch("application_probes.check_target")
    def test_unsupported_telegram_does_not_fake_https_as_mtproto(self, check):
        sample = application_probes.probe_application(
            "org.telegram.desktop.desktop", self.state, {}, self.tun,
            runtime_proxy=lambda *_: None, scheme_for_app=lambda *_: None)
        self.assertFalse(sample["success"])
        self.assertFalse(sample["supported"])
        self.assertEqual(sample["status"], "unsupported")
        self.assertIn("MTProto", sample["message"])
        check.assert_not_called()

    def test_unknown_application_probe_is_rejected(self):
        with self.assertRaises(ValueError):
            application_probes.probe_application(
                "unknown.desktop", self.state, self.entry, self.tun,
                runtime_proxy=lambda *_: None, scheme_for_app=lambda *_: None)


if __name__ == "__main__":
    unittest.main()
