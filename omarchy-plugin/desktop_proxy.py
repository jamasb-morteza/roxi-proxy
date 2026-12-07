"""User-owned GSettings SOCKS proxy. No root privileges or global network routing.

Keep a private recovery record before touching settings. Refuse an existing
external proxy or unexpected edits. Never stop shared per-app engines.
"""
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile

ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home()/".config"))/"omarchy-app-proxy"
SCHEMA = "org.gnome.system.proxy"
KEYS = [("mode", SCHEMA, "mode"), ("socks_host", SCHEMA+".socks", "host"),
        ("socks_port", SCHEMA+".socks", "port"),
        *[(kind+"_host", SCHEMA+"."+kind, "host") for kind in ("http","https","ftp")]]
FILE = "desktop-proxy.json"

def command(*args):
    result = subprocess.run(["gsettings", *args], capture_output=True, text=True, timeout=3)
    if result.returncode:
        raise ValueError("Desktop proxy settings are unavailable.")
    return result.stdout.strip()

def read():
    return {name:command("get",schema,key) for name,schema,key in KEYS}

def set_value(name, value):
    _,schema,key = next(k for k in KEYS if k[0]==name)
    command("set",schema,key,value)

def record():
    path=ROOT/FILE
    if path.is_symlink():
        raise ValueError("Desktop proxy recovery record is not private.")
    if not path.exists():
        return None
    if not path.is_file() or path.stat().st_size>32768 or path.stat().st_uid!=os.getuid() or path.stat().st_mode & 0o077:
        raise ValueError("Desktop proxy recovery record is not private.")
    data=json.loads(path.read_text())
    if not isinstance(data,dict) or set(data)!={"profile","port","before","applied"} or not isinstance(data["profile"],str) or not re.fullmatch("[a-f0-9]{32}",data["profile"]) or type(data["port"]) is not int or not 1<=data["port"]<=65535:
        raise ValueError("Invalid desktop proxy recovery record.")
    if not isinstance(data["before"],dict) or set(data["before"])!={k[0] for k in KEYS} or data["applied"]!=desired(data["port"]) or data["before"]["mode"]!="'none'" or any(not isinstance(v,str) or len(v)>4096 for v in data["before"].values()):
        raise ValueError("Invalid desktop proxy recovery record.")
    return data

def desired(port):
    return {"mode":"'manual'","socks_host":"'127.0.0.1'","socks_port":str(port),
            "http_host":"''","https_host":"''","ftp_host":"''"}

def ready(profile, port):
    # Confirm the existing owned service and its SOCKS negotiation, not internet reachability.
    try:
        runtime=Path(os.environ["XDG_RUNTIME_DIR"])/"omarchy-app-proxy"
        if int((runtime/(profile+".port")).read_text())!=port:
            return False
        if subprocess.run(["systemctl","--user","is-active","--quiet","omarchy-app-proxy-"+profile+".service"],timeout=3).returncode:
            return False
        with socket.create_connection(("127.0.0.1",port),timeout=.5) as conn:
            conn.settimeout(.5)
            conn.sendall(b"\x05\x01\x00")
            return conn.recv(2,socket.MSG_WAITALL)==b"\x05\x00"
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        return False

def status():
    base={"known":False,"available":False,"managed":False,"active":False,"conflict":False,"profile":"","error":""}
    try:
        saved=record()
        base["managed"]=saved is not None
        if not shutil.which("gsettings"):
            return base
        current=read()
        base.update(known=True,available=True)
        if saved:
            base["profile"]=saved["profile"]
            base["conflict"]=any(current[k] not in (saved["before"][k],saved["applied"][k]) for k in current)
            base["active"]=current==saved["applied"] and ready(saved["profile"],saved["port"])
            if not base["active"]:
                base["error"]="Desktop proxy changed or local connection is unavailable. Disconnect to restore saved settings."
        elif current["mode"]!="'none'":
            base["conflict"]=True
            base["error"]="Another desktop proxy is enabled. Disable it before connecting."
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        base["error"]="Desktop proxy status or recovery record unavailable."
    return base

def preflight():
    s=status()
    if not s["known"] or not s["available"]:
        raise ValueError("Desktop proxy settings are unavailable.")
    if s["managed"] or s["conflict"]:
        raise ValueError("Disconnect the existing desktop proxy first.")
    for _,schema,key in KEYS:
        if command("writable",schema,key)!="true":
            raise ValueError("Desktop proxy settings are locked.")

def restore(saved):
    current=read()
    if any(current[k] not in (saved["before"][k],saved["applied"][k]) for k in current):
        raise ValueError("Desktop proxy settings changed externally. Recovery record kept; restore settings manually.")
    set_value("mode",saved["before"]["mode"])
    for name,_,_ in KEYS[1:]:
        set_value(name,saved["before"][name])
    if read()!=saved["before"]:
        raise ValueError("Desktop proxy restoration could not be verified. Recovery record kept.")
    (ROOT/FILE).unlink()

def start(profile,port):
    preflight()
    if not re.fullmatch("[a-f0-9]{32}",profile) or type(port) is not int or not 1<=port<=65535 or not ready(profile,port):
        raise ValueError("Local SOCKS connection is not ready.")
    before=read()
    if before["mode"]!="'none'":
        raise ValueError("Another desktop proxy is enabled.")
    saved={"profile":profile,"port":port,"before":before,"applied":desired(port)}
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w",dir=ROOT,delete=False) as handle:
        json.dump(saved,handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(handle.name,ROOT/FILE)
    try:
        for name,_,_ in KEYS[1:]:
            set_value(name,saved["applied"][name])
        set_value("mode",saved["applied"]["mode"])
        if read()!=saved["applied"]:
            raise ValueError("Desktop proxy settings could not be verified.")
    except BaseException:
        restore(saved)
        raise
    return "Desktop proxy enabled for compatible apps. Internet access is not verified."

def stop():
    saved=record()
    if not saved:
        raise ValueError("No RoxiProxy-managed desktop proxy to disconnect.")
    restore(saved)
    return "Previous desktop proxy settings restored."
