"""Opt-in real TLS + signed engine acquisition, local test CA only."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time

CORE = Path(__file__).resolve().parents[3] / "core"


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-engine-tls-") as directory:
        root = Path(directory)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=Engine QA CA", "-keyout", "ca.key", "-out", "ca.pem",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1",
                "-keyout", "server.key", "-out", "server.csr")
        (root / "extensions").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", "server.pem", "-days", "1", "-extfile", "extensions")
        openssl("genpkey", "-algorithm", "ED25519", "-out", "release.key")
        openssl("pkey", "-in", "release.key", "-pubout", "-outform", "DER", "-out", "release.der")
        public = (root / "release.der").read_bytes()
        assert len(public) == 44
        public = public[12:]
        # Valid native ELF plus inert trailing bytes; never execute this fixture.
        binary = Path("/usr/bin/true").read_bytes() + bytes(131072)
        manifest = json.dumps({
            "schema_version": 1, "product": "RoxiProxy Engine", "engine": "xray",
            "version": "2.0.0", "target": "linux-x86_64", "key_id": hashlib.sha256(public).hexdigest(),
            "artifact": {"name": "xray", "size": len(binary), "sha256": hashlib.sha256(binary).hexdigest()}
        }, separators=(",", ":")).encode()
        (root / "engine.json").write_bytes(manifest)
        openssl("pkeyutl", "-sign", "-inkey", "release.key", "-rawin", "-in", "engine.json", "-out", "sig")
        signature = (root / "sig").read_bytes().hex().encode()
        requests = []

        class Fixture(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                files = {"engine.json": manifest, "engine.sig": signature, "xray": binary}
                parts = self.path.strip("/").split("/")
                if len(parts) != 2 or parts[0] not in ("good", "bad") or parts[1] not in files:
                    self.send_error(404)
                    return
                mode, name = parts
                data = files[name]
                if mode == "bad" and name == "engine.sig":
                    data = b"00" * 64
                self.send_response(200)
                # Binary size is authenticated even if no Content-Length is sent.
                if name != "xray":
                    self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                for start in range(0, len(data), 16384):
                    self.wfile.write(data[start:start+16384])
                    self.wfile.flush()
                    if name == "xray":
                        time.sleep(.16)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(root / "server.pem", root / "server.key")
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            subprocess.run(["cargo", "test", "--locked", "--offline", "-p", "roxiproxy-installer", "--lib",
                            "actual_signed_engine_https", "--", "--ignored", "--nocapture"],
                           cwd=CORE, env=os.environ | {
                               "ROXI_TEST_TLS_CA": str(root / "ca.pem"),
                               "ROXI_TEST_TLS_URL": f"https://127.0.0.1:{server.server_port}/",
                               "ROXI_TEST_ENGINE_KEY": public.hex()
                           }, check=True, timeout=120)
            assert requests == ["/good/engine.json", "/good/engine.sig", "/good/xray", "/bad/engine.json", "/bad/engine.sig"], requests
            print("Bad signature rejected before requesting executable: PASS")
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)


if __name__ == "__main__":
    main()
