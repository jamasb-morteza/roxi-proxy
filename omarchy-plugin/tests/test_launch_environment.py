"""One-run system-routing environment must not retain an app-level proxy."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN))
import launch_environment


class DirectLaunchTests(unittest.TestCase):
    def test_electron_removes_inherited_and_inline_proxy_settings(self):
        environment = {
            "ALL_PROXY": "socks5h://127.0.0.1:1234",
            "HTTPS_PROXY": "socks5h://127.0.0.1:1234",
            "NO_PROXY": "localhost",
            "PATH": "/usr/bin",
            "LANG": "en_US.UTF-8",
        }
        command = ["/usr/bin/env", "HTTP_PROXY=http://127.0.0.1:8080", "FOO=bar",
                   "/opt/example/app", "--proxy-server", "socks5://127.0.0.1:99",
                   "--proxy-bypass-list=localhost", "--proxy-auto-detect", "--profile-directory=Default"]
        clean_environment, clean_command = launch_environment.prepare_direct(command, True, environment)
        self.assertNotIn("ALL_PROXY", clean_environment)
        self.assertNotIn("HTTPS_PROXY", clean_environment)
        self.assertNotIn("NO_PROXY", clean_environment)
        self.assertEqual(clean_environment["PATH"], "/usr/bin")
        self.assertEqual(clean_environment["LANG"], "en_US.UTF-8")
        self.assertEqual(clean_command, ["/usr/bin/env", "FOO=bar", "/opt/example/app",
                                         "--no-proxy-server", "--profile-directory=Default"])
        self.assertEqual(command[1], "HTTP_PROXY=http://127.0.0.1:8080")

    def test_direct_electron_removes_standalone_proxy_switches(self):
        _, command = launch_environment.prepare_direct(
            ["/usr/bin/example", "--proxy-server=socks5://127.0.0.1:99", "--no-proxy-server", "--app=main"],
            True, {},
        )
        self.assertEqual(command, ["/usr/bin/example", "--no-proxy-server", "--app=main"])

    def test_non_electron_clears_environment_without_rewriting_argv(self):
        original = ["/usr/bin/env", "HTTPS_PROXY=socks5://localhost:99", "APP_MODE=normal", "/usr/bin/native-app", "--proxy-mode=custom"]
        environment, command = launch_environment.prepare_direct(
            original, False, {"all_proxy": "socks5://localhost:99", "PATH": "/usr/bin"},
        )
        self.assertEqual(command, ["/usr/bin/env", "APP_MODE=normal", "/usr/bin/native-app", "--proxy-mode=custom"])
        self.assertNotIn("all_proxy", environment)
        self.assertEqual(environment["PATH"], "/usr/bin")

    def test_unsupported_env_wrapper_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported env switches"):
            launch_environment.prepare_direct(["env", "-S", "example --proxy-server=..."], True, {})


class SelectedProxyTests(unittest.TestCase):
    def test_chatgpt_env_prefix_and_conflicting_electron_options(self):
        command = ["env", "CODEX_CLI_PATH=/usr/lib/chatgpt/resources/codex",
                   "HTTPS_PROXY=http://old:8080", "no_proxy=*", "chatgpt",
                   "--proxy-server=http://old:8080", "--proxy-pac-url", "http://old/pac",
                   "--no-proxy-server", "--proxy-auto-detect", "--proxy-bypass-list=*",
                   "--enable-quic", "--disable-quic", "--profile-directory=Default"]
        env, argv = launch_environment.prepare_proxy(43210, command, True,
            {"HTTPS_PROXY": "old", "No_Proxy": "*", "FTP_PROXY": "old", "PATH": "/usr/bin"})
        self.assertEqual(argv, ["env", "CODEX_CLI_PATH=/usr/lib/chatgpt/resources/codex",
                                "chatgpt", "--proxy-server=socks5://127.0.0.1:43210",
                                "--disable-quic", "--profile-directory=Default"])
        self.assertEqual(env["https_proxy"], "socks5h://127.0.0.1:43210")
        self.assertEqual(env["HTTPS_PROXY"], env["https_proxy"])
        self.assertNotIn("No_Proxy", env)
        self.assertNotIn("FTP_PROXY", env)
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertIn("HTTPS_PROXY=http://old:8080", command)

    def test_preserves_non_proxy_payload_and_end_of_options(self):
        original = ["env", "--", "FOO=bar", "app", "HTTP_PROXY=payload",
                    "--", "--proxy-server=payload"]
        _, argv = launch_environment.prepare_proxy(9, original, True, {})
        self.assertEqual(argv, ["env", "--", "FOO=bar", "app",
                               "--proxy-server=socks5://127.0.0.1:9", "--disable-quic",
                               "HTTP_PROXY=payload", "--", "--proxy-server=payload"])

    def test_standard_app_does_not_get_chromium_flags(self):
        _, argv = launch_environment.prepare_proxy(9,
            ["env", "HTTP_PROXY=old", "Telegram", "--", "HTTP_PROXY=payload"], False, {})
        self.assertEqual(argv, ["env", "Telegram", "--", "HTTP_PROXY=payload"])

    def test_unsupported_wrapper_missing_value_and_invalid_port_fail_closed(self):
        for command, electron in [
            (["env", "-i", "app"], False),
            (["env", "-u", "HTTPS_PROXY", "app"], True),
            (["app", "--proxy-server", "--no-proxy-server"], True),
            ([], False),
        ]:
            with self.subTest(command=command), self.assertRaises(ValueError):
                launch_environment.prepare_proxy(9, command, electron, {})
        for port in [0, 65536, True, "1234"]:
            with self.subTest(port=port), self.assertRaises(ValueError):
                launch_environment.prepare_proxy(port, ["app"], False, {})

    @patch("launch_environment.shutil.which", return_value="/usr/bin/chatgpt")
    def test_chatgpt_requires_mixed_http_endpoint(self, _):
        command = ["env", "CODEX_CLI_PATH=/usr/lib/chatgpt/resources/codex", "chatgpt"]
        self.assertEqual(launch_environment.application_proxy_scheme(command, "sing-box"), "http")
        for engine in ("ssh", "xray"):
            self.assertIsNone(launch_environment.application_proxy_scheme(command, engine))

    def test_http_endpoint_passed_to_chromium_and_child_environment(self):
        env, argv = launch_environment.prepare_proxy(43210, ["chatgpt"], True, {}, scheme="http")
        self.assertEqual(argv, ["chatgpt", "--proxy-server=http://127.0.0.1:43210", "--disable-quic"])
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:43210")
        self.assertEqual(env["ALL_PROXY"], env["HTTPS_PROXY"])

    def test_follow_system_preserves_application_payload(self):
        env, argv = launch_environment.prepare_direct(
            ["env", "HTTPS_PROXY=old", "chatgpt", "HTTPS_PROXY=payload", "--proxy-server=old"],
            True, {"hTtP_pRoXy": "old"}, system_only=True)
        self.assertEqual(env, {})
        self.assertEqual(argv, ["env", "chatgpt", "HTTPS_PROXY=payload"])


if __name__ == "__main__":
    unittest.main()
