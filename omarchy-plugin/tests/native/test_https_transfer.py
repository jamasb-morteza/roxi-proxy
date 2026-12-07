"""Opt-in loopback-only HTTPS transport acceptance; no release or service mutation.
The disposable CA is injected only into the Rust test agent, never production.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import time

CORE = Path(__file__).resolve().parents[3] / "core"


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        files = {"/release.json": 1024, "/release.sig": 128, "/roxiproxy": 8192, "/roxiproxy-daemon": 4096}
        if self.path not in files:
            self.send_error(404)
            return
        size = files[self.path]
        self.send_response(200)
        if self.path != "/roxiproxy-daemon":
            self.send_header("Content-Length", str(size))
        self.end_headers()
        if self.path in ("/roxiproxy", "/roxiproxy-daemon"):
            for _ in range(size // 1024):
                self.wfile.write(b"A" * 1024)
                self.wfile.flush()
                time.sleep(.28)
        else:
            self.wfile.write(b"A" * size)

    def log_message(self, *_):
        pass


def main():
    with tempfile.TemporaryDirectory(prefix="roxiproxy-tls-qa-") as directory:
        root = Path(directory)
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=RoxiProxy QA CA", "-keyout", "ca.key", "-out", "ca.pem",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=127.0.0.1", "-keyout", "server.key", "-out", "server.csr")
        (root / "extensions").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", "server.pem", "-days", "1", "-extfile", "extensions")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "server.pem", root / "server.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            subprocess.run(["cargo","test","--locked","--offline","-p","roxiproxy-installer","--lib","real_https_transfer_samples","--","--ignored","--nocapture"],
                           cwd=CORE, env=os.environ | {"ROXI_TEST_TLS_CA":str(root/"ca.pem"),
                             "ROXI_TEST_TLS_URL":f"https://127.0.0.1:{server.server_port}/"}, check=True, timeout=90)
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)


if __name__ == "__main__":
    main()
