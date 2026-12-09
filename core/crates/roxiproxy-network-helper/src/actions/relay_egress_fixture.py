# Synthetic destination in its own namespace.
import socket
import sys
print("WAITING", flush=True)
assert sys.stdin.readline().strip() == "start"
with socket.socket() as listener:
    listener.bind(("198.18.100.2", 18080))
    listener.listen(1)
    print("LISTENING", flush=True)
    conn, _ = listener.accept()
    with conn:
        while True:
            data = bytearray()
            while len(data) < 12:
                chunk = conn.recv(12 - len(data))
                if not chunk:
                    sys.exit(0)
                data.extend(chunk)
            assert data == b"roxiproxy-qa"
            conn.sendall(b"SELECTED")
