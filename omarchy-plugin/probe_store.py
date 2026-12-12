"""Persist only the latest non-secret connectivity result for each profile."""
import fcntl
import json
import os
from pathlib import Path
import tempfile
import time

ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "omarchy-app-proxy"
PATH = ROOT / "probe-history.json"
MAX_PROFILES = 500


def all_for(profiles: dict | None = None) -> dict:
    try:
        value = json.loads(PATH.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(value, dict):
        return {}
    if profiles is not None:
        value = {key: sample for key, sample in value.items() if key in profiles}
    return value


def save(profile_id: str, sample: dict) -> None:
    if not isinstance(profile_id, str) or not profile_id or len(profile_id) > 128:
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
        history = all_for()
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
