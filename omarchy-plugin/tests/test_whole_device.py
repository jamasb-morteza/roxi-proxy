import json
from pathlib import Path
import subprocess
import tempfile
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import system_tun

def result(output="",code=0):
    return subprocess.CompletedProcess([],code,stdout=output,stderr="")

class WholeDeviceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        patcher=patch.object(system_tun,"ROOT",Path(self.temp.name))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_service_without_interface_is_not_active(self):
        with patch.object(system_tun.subprocess,"run",side_effect=[result("active\n"),result("[]")]):
            status=system_tun.status()
        self.assertTrue(status["known"])
        self.assertTrue(status["serviceActive"])
        self.assertFalse(status["active"])

    def test_interface_up_and_service_active(self):
        with patch.object(system_tun.subprocess,"run",side_effect=[result("active\n"),result(json.dumps([{"ifname":"omapp0","flags":["UP"]}]))]):
            status=system_tun.status()
        self.assertTrue(status["active"])
        self.assertTrue(status["interfaceUp"])

    def test_unavailable_status_is_unknown(self):
        with patch.object(system_tun.subprocess,"run",side_effect=OSError("test")):
            status=system_tun.status()
        self.assertFalse(status["known"])
        self.assertFalse(status["active"])

    def test_polkit_errors_are_distinct_and_sanitized(self):
        for code,output,expected in [(126,"","cancelled"),(127,"","authorization failed"),(1,'{"ok":false,"error":"private test output"}',"startup failed")]:
            with patch.object(system_tun,"HELPER",Path(__file__)),patch.object(system_tun.subprocess,"run",side_effect=[result(),result(output,code)]):
                with self.assertRaisesRegex(ValueError,expected) as e:
                    system_tun.authenticate("apply")
                self.assertNotIn("private test output",str(e.exception))

if __name__=="__main__":
    unittest.main()
