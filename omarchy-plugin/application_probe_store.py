"""Persist the latest bounded, non-secret application connectivity evidence."""
import fcntl
import json
import os
from pathlib import Path
import re
import tempfile
import time

ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "omarchy-app-proxy"
PATH = ROOT / "application-probe-history.json"
MAX_APPS = 200
APP_ID = re.compile(r"[A-Za-z0-9._+-]{1,128}\.desktop\Z")
PROFILE_ID = re.compile(r"[a-f0-9]{32}\Z")
HOST = re.compile(r"[A-Za-z0-9.-]{1,253}\Z")


def _app_id(value):
    return isinstance(value, str) and APP_ID.fullmatch(value) is not None


def _target(value):
    if not isinstance(value, dict):
        return None
    host = str(value.get("host") or "")
    if not HOST.fullmatch(host) or ".." in host:
        return None
    try:
        status = int(value.get("http_status") or 0)
        latency = value.get("latency_ms")
        latency = round(float(latency)) if isinstance(latency, (int, float)) else None
        if latency is not None and (latency < 0 or latency > 600000):
            latency = None
    except (ValueError, TypeError, OverflowError):
        return None
    return {
        "name": str(value.get("name") or host)[:80],
        "host": host.lower(),
        "success": value.get("success") is True,
        "http_status": status if 0 <= status <= 599 else 0,
        "tls_verified": value.get("tls_verified") is True,
        "latency_ms": latency,
        "routed_via_tun": False,  # Historical true values only measured shared interface activity.
        "tun_activity_observed": value.get("tun_activity_observed", value.get("routed_via_tun")) is True,
        "message": str(value.get("message") or "Probe completed")[:160],
    }


def _clean(sample):
    if not isinstance(sample, dict):
        return None
    try:
        checked_at = int(sample.get("checked_at") or 0)
        latency = sample.get("latency_ms")
        latency = round(float(latency)) if isinstance(latency, (int, float)) else None
        profile = sample.get("profile_id")
        if profile is not None and (not isinstance(profile, str) or not PROFILE_ID.fullmatch(profile)):
            profile = None
        targets = [_target(item) for item in sample.get("targets", [])[:8]]
        return {
            "supported": sample.get("supported") is not False,
            "success": sample.get("success") is True,
            "status": str(sample.get("status") or ("reachable" if sample.get("success") is True else "failed"))[:24],
            "latency_ms": latency if latency is None or 0 <= latency <= 600000 else None,
            "checked_at": checked_at,
            "message": str(sample.get("message") or "Probe completed")[:240],
            "route_mode": str(sample.get("route_mode") or "unknown")[:32],
            "route_source": str(sample.get("route_source") or "unknown")[:32],
            "transport": str(sample.get("transport") or "unknown")[:32],
            "profile_id": profile,
            "scope": str(sample.get("scope") or "")[:240],
            "targets": [item for item in targets if item is not None],
        }
    except (ValueError, TypeError, OverflowError, AttributeError):
        return None


def _aggregate():
    try:
        value = json.loads(PATH.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict):
        return {}
    return value


def all_for(app_ids=None):
    aggregate = _aggregate()
    keys = set(app_ids) if app_ids is not None else set(aggregate)
    result = {}
    for key in keys:
        if not _app_id(key):
            continue
        cleaned = _clean(aggregate.get(key))
        if cleaned is not None:
            result[key] = cleaned
    return result


def load(app_id):
    return all_for({app_id}).get(app_id)


def save(app_id, sample):
    if not _app_id(app_id):
        raise ValueError("Invalid application id for probe history.")
    clean = _clean(sample)
    if clean is None:
        raise ValueError("Invalid application probe result.")
    if not clean["checked_at"]:
        clean["checked_at"] = int(time.time())
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_fd = os.open(ROOT / "application-probe-history.lock",
                      os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(lock_fd, 0o600)
    with os.fdopen(lock_fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        history = {key: value for key, raw in _aggregate().items()
                   if _app_id(key) and (value := _clean(raw)) is not None}
        previous = history.get(app_id)
        if previous is None or previous["checked_at"] <= clean["checked_at"]:
            history[app_id] = clean
        if len(history) > MAX_APPS:
            history = dict(sorted(history.items(), key=lambda item: item[1]["checked_at"], reverse=True)[:MAX_APPS])
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=ROOT, delete=False) as handle:
                temporary = Path(handle.name)
                os.fchmod(handle.fileno(), 0o600)
                json.dump(history, handle, ensure_ascii=False, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, PATH)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    return clean
