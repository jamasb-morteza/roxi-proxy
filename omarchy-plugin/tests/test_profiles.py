import base64
import unittest

from profiles import import_profiles


class ProfileImportTests(unittest.TestCase):
    def test_base64_subscription_keeps_encrypted_vless_and_regular_profiles(self):
        links = "\n".join((
            "vless://00000000-0000-4000-8000-000000000001@example.com:443"
            "?encryption=mlkem768x25519plus.native.0rtt.example-key&type=tcp#Encrypted",
            "vless://00000000-0000-4000-8000-000000000002@example.net:443"
            "?encryption=none&security=tls&sni=example.net&type=ws&path=%2Fproxy#TLS",
        ))
        source = base64.b64encode(links.encode()).decode()

        imported = import_profiles(source)
        url_safe_imported = import_profiles(base64.urlsafe_b64encode(links.encode()).decode())

        self.assertEqual([profile[1] for profile in imported], ["xray", "sing-box"])
        self.assertEqual(url_safe_imported, imported)
        encrypted = imported[0][2]
        self.assertEqual(encrypted["protocol"], "vless")
        self.assertEqual(encrypted["settings"]["encryption"],
                         "mlkem768x25519plus.native.0rtt.example-key")
        self.assertEqual(encrypted["settings"]["id"],
                         "00000000-0000-4000-8000-000000000001")
        self.assertEqual(encrypted["streamSettings"], {"network": "tcp", "security": "none"})
        self.assertEqual(imported[1][2]["transport"], {"type": "ws", "path": "/proxy"})


if __name__ == "__main__":
    unittest.main()
