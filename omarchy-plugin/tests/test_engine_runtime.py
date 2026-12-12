import socket
import threading
import unittest
from unittest.mock import patch
import engine_runtime


class EngineRuntimeTests(unittest.TestCase):
    def test_exact_unit_name_and_invalid_id(self):
        self.assertEqual(engine_runtime.unit_name("a"*32), "omarchy-app-proxy-"+"a"*32+".service")
        with self.assertRaises(ValueError):
            engine_runtime.unit_name("../bad")

    def test_real_loopback_socks_handshake(self):
        for reply, expected in [(b"\x05\x00", True), (b"\x05\xff", False)]:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                def respond():
                    connection, _ = listener.accept()
                    with connection:
                        connection.recv(3)
                        connection.sendall(reply)
                worker = threading.Thread(target=respond)
                worker.start()
                self.assertEqual(engine_runtime.socks_ready(listener.getsockname()[1]), expected)
                worker.join(2)
                self.assertFalse(worker.is_alive())

    def test_status_is_not_egress_proof(self):
        key = "b"*32
        with patch.object(engine_runtime, "active_units", return_value={engine_runtime.unit_name(key)}), patch.object(engine_runtime, "stored_port", return_value=12345):
            result = engine_runtime.statuses({key: {"engine": "ssh"}, "invalid": {"engine": "ssh"}})
        self.assertEqual(result["connections"], {key: {"engine": "ssh", "running": True, "port": 12345}})
