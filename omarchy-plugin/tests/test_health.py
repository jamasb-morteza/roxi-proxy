"""Sanitized, bounded local SOCKS HTTPS probe result classification."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN))
import health


class HealthProbeTests(unittest.TestCase):
    @patch("health.subprocess.run")
    def test_exact_204_is_success(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "204\n"
        run.return_value.stderr = ""
        result = health.check_proxy(12345)
        self.assertTrue(result["success"])
        self.assertEqual(result["message"], "Connected")
        self.assertIn("--proxy", run.call_args.args[0])
        self.assertIn("socks5h://127.0.0.1:12345", run.call_args.args[0])

    @patch("health.subprocess.run")
    def test_http_probe_uses_exact_endpoint_and_ignores_curlrc(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "204\n"
        run.return_value.stderr = ""
        self.assertTrue(health.check_proxy(12345, "http")["success"])
        args = run.call_args.args[0]
        self.assertEqual(args[:2], ["curl", "-q"])
        self.assertIn("http://127.0.0.1:12345", args)
        self.assertEqual(args[args.index("--noproxy") + 1], "")
        with self.assertRaises(ValueError):
            health.check_proxy(12345, "https")

    @patch("health.subprocess.run")
    def test_timeout_is_specific_and_sanitized(self, run):
        run.return_value.returncode = 28
        run.return_value.stdout = "000\nOperation timed out after 8000 milliseconds"
        run.return_value.stderr = ""
        result = health.check_proxy(12345)
        self.assertFalse(result["success"])
        self.assertEqual(result["message"], "Connection timed out")

    @patch("health.subprocess.run")
    def test_connection_refused_is_specific(self, run):
        run.return_value.returncode = 7
        run.return_value.stdout = "000\nFailed to connect"
        run.return_value.stderr = "Connection refused"
        self.assertEqual(health.check_proxy(12345)["message"], "Could not connect to the local proxy endpoint")

    @patch("health.subprocess.run")
    def test_non_204_response_is_not_success(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "502\n"
        run.return_value.stderr = ""
        result = health.check_proxy(12345)
        self.assertFalse(result["success"])
        self.assertEqual(result["message"], "Unexpected HTTPS response (HTTP 502)")

    @patch("health.subprocess.run", side_effect=TimeoutError)
    def test_probe_runner_failure_is_bounded_result(self, run):
        result = health.check_proxy(12345)
        self.assertFalse(result["success"])
        self.assertEqual(result["message"], "Could not run the HTTPS check")


if __name__ == "__main__":
    unittest.main()
