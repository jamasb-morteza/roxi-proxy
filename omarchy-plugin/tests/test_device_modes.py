import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import desktop_proxy
import tun_rules

class DesktopProxyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.before={"mode":"'none'","socks_host":"'old-host'","socks_port":"2080","http_host":"'old-http'","https_host":"'old-https'","ftp_host":"'old-ftp'"}
        self.current=self.before.copy()
        for name,value in [
            ("ROOT",self.root),("read",lambda:self.current.copy()),
            ("set_value",lambda name,value:self.current.__setitem__(name,value)),
            ("command",lambda *args:"true"),("ready",lambda *args:True)]:
            p=patch.object(desktop_proxy,name,value);p.start();self.addCleanup(p.stop)
        self.profile="a"*32

    def test_enable_restore_and_owned_state(self):
        desktop_proxy.start(self.profile,12345)
        self.assertEqual(self.current,desktop_proxy.desired(12345))
        self.assertTrue(desktop_proxy.status()["active"])
        self.assertEqual(desktop_proxy.record()["profile"],self.profile)
        self.assertEqual((self.root/desktop_proxy.FILE).stat().st_mode&0o777,0o600)
        desktop_proxy.stop()
        self.assertEqual(self.current,self.before)
        self.assertFalse(desktop_proxy.status()["managed"])

    def test_refuse_external_proxy(self):
        self.current["mode"]="'auto'"
        with self.assertRaisesRegex(ValueError,"Disconnect"):
            desktop_proxy.start(self.profile,12345)
        self.assertFalse((self.root/desktop_proxy.FILE).exists())

    def test_external_change_preserves_recovery_record(self):
        desktop_proxy.start(self.profile,12345)
        self.current["socks_port"]="54321"
        self.assertTrue(desktop_proxy.status()["conflict"])
        with self.assertRaisesRegex(ValueError,"externally"):
            desktop_proxy.stop()
        self.assertEqual(self.current["socks_port"],"54321")
        self.assertTrue((self.root/desktop_proxy.FILE).exists())

    def test_partial_apply_rolls_back(self):
        def set_value(name,value):
            if name=="https_host" and value=="''":
                raise ValueError("simulated failure")
            self.current[name]=value
        with patch.object(desktop_proxy,"set_value",set_value):
            with self.assertRaisesRegex(ValueError,"simulated failure"):
                desktop_proxy.start(self.profile,12345)
        self.assertEqual(self.current,self.before)
        self.assertFalse((self.root/desktop_proxy.FILE).exists())

    def test_unavailable_endpoint_not_reported_active(self):
        desktop_proxy.start(self.profile,12345)
        with patch.object(desktop_proxy,"ready",return_value=False):
            self.assertFalse(desktop_proxy.status()["active"])
            self.assertTrue(desktop_proxy.status()["managed"])

class Ipv6PolicyTests(unittest.TestCase):
    def test_ipv4_only(self):
        with patch("pathlib.Path.read_text",side_effect=["1\n","1\n"]):
            self.assertEqual(tun_rules.tun_addresses(),["172.30.254.1/30"])

    def test_dual_stack(self):
        with patch("pathlib.Path.read_text",side_effect=["0\n","0\n"]):
            self.assertEqual(len(tun_rules.tun_addresses()),2)

    def test_mixed_policy_is_not_silently_bypassed(self):
        with patch("pathlib.Path.read_text",side_effect=["0\n","1\n"]):
            with self.assertRaisesRegex(ValueError,"Mixed IPv6"):
                tun_rules.tun_addresses()

if __name__=="__main__":
    unittest.main()
