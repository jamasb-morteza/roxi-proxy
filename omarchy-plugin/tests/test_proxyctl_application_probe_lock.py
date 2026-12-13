"""Application network probes must never hold the shared state lock."""
import fcntl
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN))
loader = SourceFileLoader("roxiproxy_proxyctl_test", str(PLUGIN / "proxyctl"))
spec = spec_from_loader(loader.name, loader)
proxyctl = module_from_spec(spec)
sys.modules[loader.name] = proxyctl
loader.exec_module(proxyctl)


class ProxyctlApplicationProbeLockTests(unittest.TestCase):
    def test_engine_start_is_locked_but_network_requests_are_not(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "config"
            root.mkdir(mode=0o700)
            state_file = Path(directory) / "state.json"
            profile_id = "a" * 32
            state_file.write_text(json.dumps({
                "profiles": {profile_id: {"engine": "sing-box", "config": {"type": "socks"}}},
                "apps": {"antigravity.desktop": {"profile": profile_id}},
                "systemTun": {"mode": "global", "profile": profile_id, "include": "", "exclude": ""},
            }))
            desktop = Path(directory) / "antigravity.desktop"
            desktop.write_text("[Desktop Entry]\nType=Application\nName=Antigravity\nExec=/opt/Antigravity/antigravity %U\n")
            lock_path = root / "lock"
            lock_states = []

            def can_acquire():
                fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        return False
                    else:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                        return True
                finally:
                    os.close(fd)

            def runtime_proxy(selected_id, profile):
                self.assertEqual(selected_id, profile_id)
                self.assertFalse(can_acquire(), "engine ownership must be resolved under the state lock")
                return 50053

            def check_target(url, **kwargs):
                lock_states.append(can_acquire())
                host = url.split("/", 3)[2]
                return {"name": host, "host": host, "success": True, "http_status": 200,
                        "tls_verified": True, "latency_ms": 1, "routed_via_tun": False,
                        "message": "HTTPS reachable."}

            with (
                patch.object(proxyctl, "ROOT", root),
                patch.object(proxyctl, "desktop_entries", return_value={
                    "antigravity.desktop": ("Antigravity", desktop)
                }),
                patch.object(proxyctl.system_tun, "status", return_value={"known": True, "active": False}),
                patch.object(proxyctl.routing_policy, "resolve", return_value={
                    "effectiveMode": "application_proxy", "profile": profile_id,
                    "blocked": False, "policySource": "application"
                }),
                patch.object(proxyctl, "runtime_proxy", side_effect=runtime_proxy),
                patch.object(proxyctl.launch_context, "application_proxy_scheme", return_value="socks5h"),
                patch.object(proxyctl.application_probes, "check_target", side_effect=check_target),
                patch.object(proxyctl.application_probe_store, "save", side_effect=lambda app_id, sample: sample),
            ):
                result = proxyctl.probe_application_route(state_file, "antigravity.desktop")

            self.assertTrue(result["sample"]["success"])
            self.assertEqual(len(lock_states), 3)
            self.assertTrue(all(lock_states), "network requests must run after releasing the state lock")


if __name__ == "__main__":
    unittest.main()
