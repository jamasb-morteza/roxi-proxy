"""Per-profile user-service lifecycle and read-only runtime status."""
import os
from pathlib import Path
import re
import socket
import subprocess
import time

PREFIX = 'omarchy-app-proxy-'


def unit_name(profile_id):
    if not isinstance(profile_id, str) or not re.fullmatch(r'[a-f0-9]{32}', profile_id):
        raise ValueError('Invalid connection ID.')
    return PREFIX + profile_id + '.service'


def runtime_directory():
    return Path(os.environ['XDG_RUNTIME_DIR']) / 'omarchy-app-proxy'


def stored_port(profile_id):
    unit_name(profile_id)
    try:
        port = int((runtime_directory() / (profile_id + '.port')).read_text())
        return port if 1 <= port <= 65535 else None
    except (OSError, ValueError, KeyError):
        return None


def socks_ready(port, timeout=.35):
    if port is None:
        return False
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b'\x05\x01\x00')
            reply = b''
            while len(reply) < 2:
                chunk = sock.recv(2-len(reply))
                if not chunk:
                    break
                reply += chunk
            return reply == b'\x05\x00'
    except OSError:
        return False


def wait_ready(port, seconds=10):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if socks_ready(port):
            return True
        time.sleep(.15)
    return False


def active_units():
    result = subprocess.run(['systemctl','--user','list-units',PREFIX+'*.service',
                             '--state=running','--no-legend','--plain','--no-pager'],
                            capture_output=True,text=True,timeout=4,check=True)
    return {line.split()[0] for line in result.stdout.splitlines() if line.strip()}


def statuses(profiles):
    try:
        active = active_units()
    except (OSError, subprocess.SubprocessError):
        return {'known':False,'connections':{},'engines':{}}
    connections, engines = {}, {}
    for key, profile in profiles.items():
        try:
            unit = unit_name(key)
        except ValueError:
            continue
        if unit not in active:
            continue
        port = stored_port(key)
        engine = profile['engine']
        connections[key] = {'running':True,'engine':engine,'port':port}
        engines[engine] = engines.get(engine,0)+1
    return {'known':True,'connections':connections,'engines':engines}
