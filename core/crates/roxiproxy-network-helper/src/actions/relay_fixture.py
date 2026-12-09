# Fixed isolated HTTP CONNECT fixture. No configurable forwarding destination.
import hashlib
import hmac
import os
import select
import socket
import sys

def exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            raise EOFError("short fixture frame")
        data.extend(chunk)
    return bytes(data)

print("WAITING", flush=True)
key = bytes.fromhex(sys.stdin.readline().strip())
assert len(key) == 32
sys.stdin.close()
with socket.socket() as listener:
    listener.bind(("198.18.11.2", 18081))
    listener.listen(1)
    listener.settimeout(5)
    print("LISTENING", flush=True)
    conn, _ = listener.accept()
    with conn, conn.makefile("rwb", buffering=0) as stream:
        conn.settimeout(3)
        nonce = bytes.fromhex(stream.readline(128).decode().strip())
        assert len(nonce) == 32
        challenge = os.urandom(32)
        stream.write(challenge.hex().encode() + b"\n")
        proof = hmac.new(key, b"client:" + nonce + challenge, hashlib.sha256).hexdigest().encode()
        assert hmac.compare_digest(stream.readline(128).strip(), proof)
        stream.write(hmac.new(key, b"relay:" + nonce + challenge, hashlib.sha256).hexdigest().encode() + b"\n")
        assert stream.readline(256) == b"CONNECT 198.18.100.2:18080 HTTP/1.1\r\n"
        assert stream.readline(256) == b"Host: 198.18.100.2:18080\r\n"
        assert stream.readline(256) == b"\r\n"
        with socket.create_connection(("198.18.100.2", 18080), timeout=3) as upstream:
            stream.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            # Verify actual upstream egress before reporting readiness.
            request = exact(stream, 12)
            assert request == b"roxiproxy-qa"
            upstream.sendall(request)
            with upstream.makefile("rb", buffering=0) as reply:
                data = exact(reply, 8)
                assert data == b"SELECTED"
                stream.write(data)
            print("TUNNEL", flush=True)
            conn.settimeout(None)
            upstream.settimeout(None)
            while True:
                ready, _, _ = select.select([conn, upstream], [], [], 3)
                if not ready:
                    raise RuntimeError("tunnel idle")
                for src in ready:
                    data = src.recv(4096)
                    if not data:
                        sys.exit(0)
                    (upstream if src is conn else conn).sendall(data)
