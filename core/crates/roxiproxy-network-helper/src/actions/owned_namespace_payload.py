import ctypes
import os
import time
import sys
import socket
import hmac
import hashlib

libc = ctypes.CDLL(None, use_errno=True)
assert libc.close_range(3, 4294967295, 0) == 0
status = open("/proc/self/status").read()
for key in ("CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"):
    assert int(next(line.split()[1] for line in status.splitlines() if line.startswith(key + ":")), 16) == 0
assert "NoNewPrivs:	1" in status
assert os.getpid() == 1
# A filter is inherited by all descendants. Reject namespace creation
# and joins, including clone namespace flags and the clone3 entry point.
import errno
sec = ctypes.CDLL("libseccomp.so.2", use_errno=True)
class ArgCmp(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]
sec.seccomp_init.argtypes = [ctypes.c_uint32]
sec.seccomp_init.restype = ctypes.c_void_p
sec.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
sec.seccomp_syscall_resolve_name.restype = ctypes.c_int
sec.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                      ctypes.c_int, ctypes.c_uint, ctypes.POINTER(ArgCmp)]
sec.seccomp_load.argtypes = [ctypes.c_void_p]
sec.seccomp_release.argtypes = [ctypes.c_void_p]
ctx = sec.seccomp_init(0x7fff0000)
assert ctx
def deny(name, error, cmp=None):
    nr = sec.seccomp_syscall_resolve_name(name.encode())
    assert nr >= 0
    assert sec.seccomp_rule_add_array(ctx, 0x00050000 | error, nr, int(cmp is not None),
                                      ctypes.byref(cmp) if cmp is not None else None) == 0
deny("unshare", errno.EPERM)
deny("setns", errno.EPERM)
deny("clone3", errno.ENOSYS)
for flag in (0x80, 0x20000, 0x02000000, 0x04000000, 0x08000000,
             0x10000000, 0x20000000, 0x40000000):
    deny("clone", errno.EPERM, ArgCmp(0, 7, flag, flag))
assert sec.seccomp_load(ctx) == 0
sec.seccomp_release(ctx)
assert libc.unshare(0x10000000) == -1 and ctypes.get_errno() == errno.EPERM
assert libc.setns(-1, 0x40000000) == -1 and ctypes.get_errno() == errno.EPERM
read_fd, write_fd = os.pipe()
child = os.fork()
if child == 0:
    os.close(read_fd)
    os.setsid()
    assert libc.unshare(0x10000000) == -1 and ctypes.get_errno() == errno.EPERM
    os.write(write_fd, b"1")
    os.close(write_fd)
    while True:
        time.sleep(1)
os.close(write_fd)
assert os.read(read_fd, 1) == b"1"
os.close(read_fd)
print("CONFINED", flush=True)
def exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.read(size - len(data))
        if not chunk:
            raise EOFError("short fixture frame")
        data.extend(chunk)
    return bytes(data)

if sys.argv[1] == "relay":
    # Credential is supplied over one-shot supervisor pipe, never argv/env.
    key = bytes.fromhex(sys.stdin.readline().strip())
    assert len(key) == 32
    sys.stdin.close()
    # Fixed TCP proxy test: challenge-response authenticates the local relay.
    # The subsequent CONNECT is for one synthetic destination only.
    with socket.create_connection(("198.18.11.2", 18081), timeout=3) as conn:
        conn.settimeout(3)
        with conn.makefile("rwb", buffering=0) as stream:
            nonce = os.urandom(32)
            stream.write(nonce.hex().encode() + b"\n")
            challenge = bytes.fromhex(stream.readline(128).decode().strip())
            assert len(challenge) == 32
            stream.write(hmac.new(key, b"client:" + nonce + challenge, hashlib.sha256).hexdigest().encode() + b"\n")
            expected = hmac.new(key, b"relay:" + nonce + challenge, hashlib.sha256).hexdigest().encode()
            assert hmac.compare_digest(stream.readline(128).strip(), expected)
            stream.write(b"CONNECT 198.18.100.2:18080 HTTP/1.1\r\nHost: 198.18.100.2:18080\r\n\r\n")
            assert stream.readline(256) == b"HTTP/1.1 200 Connection Established\r\n"
            assert stream.readline(256) == b"\r\n"
            stream.write(b"roxiproxy-qa")
            assert exact(stream, 8) == b"SELECTED"
            # Keep the authenticated tunnel alive; EOF or invalid reply is fatal.
            while True:
                time.sleep(.2)
                stream.write(b"roxiproxy-qa")
                assert exact(stream, 8) == b"SELECTED"
elif sys.argv[1] == "bridge":
    # The only intentional cross-boundary transport is this filesystem socket.
    path = sys.stdin.readline().strip()
    sys.stdin.close()
    assert path.startswith("/") and len(path) <= 100
    # A fresh private netns must have no direct interface or usable route.
    assert [line.split(":")[0].strip() for line in open("/proc/net/dev").readlines()[2:]] == ["lo"]
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(3)
        conn.connect(path)
        with conn.makefile("rwb", buffering=0) as stream:
            stream.write(b"hello")
            assert exact(stream, 5) == b"hello"
            stream.write(b"ack!!")
            # Wait for revocation; never reconnect or fall back.
            assert stream.read(1) == b""
else:
    while True:
        time.sleep(1)
