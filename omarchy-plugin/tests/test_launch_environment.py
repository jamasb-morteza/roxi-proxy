"""One-run system-routing environment must not retain an app-level proxy."""
from pathlib import Path
import sys
import unittest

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


if __name__ == "__main__":
    unittest.main()
