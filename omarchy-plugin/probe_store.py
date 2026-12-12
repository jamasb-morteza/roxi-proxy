"""Persist only the latest non-secret connectivity result for each profile."""
import fcntl
import json
import os
from pathlib import Path
import tempfile
import time
import re

ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "omarchy-app-proxy"
PATH = ROOT / "probe-history.json"
MAX_PROFILES = 500


def _aggregate() -> dict:
    try:
        value = json.loads(PATH.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict):
        return {}
    return value


def _clean(sample):
    if not isinstance(sample, dict):
        return None
    try:
        return {"success": sample.get("success") is True,
                "latency_ms": sample.get("latency_ms") if isinstance(sample.get("latency_ms"), (int, float)) else None,
                "checked_at": int(sample.get("checked_at") or 0),
                "message": str(sample.get("message") or "Probe completed")[:500]}
    except (ValueError, TypeError, OverflowError):
        return None


def all_for(profiles: dict | None = None) -> dict:
    aggregate = _aggregate()
    legacy = ROOT / "last-probes"
    keys = set(profiles) if profiles is not None else set(aggregate) | {p.stem for p in legacy.glob("*.json")}
    result = {}
    for key in keys:
        if not isinstance(key, str) or not re.fullmatch(r"[a-f0-9]{32}", key):
            continue
        candidates = [_clean(aggregate.get(key))]
        try:
            path = legacy / (key + ".json")
            if path.stat().st_size <= 8192:
                candidates.append(_clean(json.loads(path.read_text(encoding="utf-8"))))
        except (OSError, ValueError, UnicodeError):
            pass
        valid = [item for item in candidates if item is not None]
        if valid:
            result[key] = max(valid, key=lambda item: item["checked_at"])
    return result


def load(key):
    return all_for({key: {}}).get(key)


def save(profile_id: str, sample: dict) -> dict:
    if not isinstance(profile_id, str) or not re.fullmatch(r"[a-f0-9]{32}", profile_id):
        raise ValueError("Invalid profile id for probe history.")
    clean = {
        "success": sample.get("success") is True,
        "latency_ms": sample.get("latency_ms") if isinstance(sample.get("latency_ms"), (int, float)) else None,
        "checked_at": int(sample.get("checked_at") or time.time()),
        "message": str(sample.get("message") or "Probe completed")[:500],
    }
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = ROOT / "probe-history.lock"
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(lock_fd, 0o600)
    with os.fdopen(lock_fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        history = {key: cleaned for key, value in _aggregate().items() if (cleaned := _clean(value)) is not None}
        if profile_id not in history or history[profile_id]["checked_at"] <= clean["checked_at"]:
            history[profile_id] = clean
        if len(history) > MAX_PROFILES:
            history = dict(sorted(history.items(), key=lambda item: item[1].get("checked_at", 0), reverse=True)[:MAX_PROFILES])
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
