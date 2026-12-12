"""Private request/response bridge to the native Omarchy RoxiProxy recovery panel."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
from uuid import uuid4

PLUGIN_ID = "jamasb.app-proxy"
REQUEST_TIMEOUT_SECONDS = 180
MAX_REQUEST_BYTES = 112 * 1024
MAX_RESPONSE_BYTES = 4096
_REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")


class RecoveryUiUnavailable(RuntimeError):
    """The native Omarchy recovery panel could not be opened."""


def _runtime_directory() -> Path:
    override = os.environ.get("ROXI_RECOVERY_RUNTIME_DIR")
    if override:
        directory = Path(override)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory_stat = directory.lstat()
        if (not stat.S_ISDIR(directory_stat.st_mode) or stat.S_ISLNK(directory_stat.st_mode)
                or directory_stat.st_uid != os.getuid()
                or stat.S_IMODE(directory_stat.st_mode) & 0o700 != 0o700
                or stat.S_IMODE(directory_stat.st_mode) & 0o077):
            raise RecoveryUiUnavailable("The configured recovery runtime directory is not private to this user.")
        return directory
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime:
        raise RecoveryUiUnavailable("XDG_RUNTIME_DIR is not available in this desktop session.")
    runtime_path = Path(runtime)
    try:
        runtime_stat = runtime_path.lstat()
    except OSError as error:
        raise RecoveryUiUnavailable("The desktop runtime directory is unavailable.") from error
    if (not stat.S_ISDIR(runtime_stat.st_mode) or stat.S_ISLNK(runtime_stat.st_mode)
            or runtime_stat.st_uid != os.getuid()
            or stat.S_IMODE(runtime_stat.st_mode) & 0o700 != 0o700
            or stat.S_IMODE(runtime_stat.st_mode) & 0o077):
        raise RecoveryUiUnavailable("The desktop runtime directory is not private to this user.")

    parent = runtime_path / "omarchy-app-proxy"
    parent.mkdir(mode=0o700, exist_ok=True)
    parent_stat = parent.lstat()
    if (not stat.S_ISDIR(parent_stat.st_mode) or stat.S_ISLNK(parent_stat.st_mode)
            or parent_stat.st_uid != os.getuid()
            or stat.S_IMODE(parent_stat.st_mode) & 0o700 != 0o700
            or stat.S_IMODE(parent_stat.st_mode) & 0o077):
        raise RecoveryUiUnavailable("The RoxiProxy runtime directory is not private to this user.")

    directory = parent / "recovery"
    directory.mkdir(mode=0o700, exist_ok=True)
    directory_stat = directory.lstat()
    if (not stat.S_ISDIR(directory_stat.st_mode) or stat.S_ISLNK(directory_stat.st_mode)
            or directory_stat.st_uid != os.getuid()
            or stat.S_IMODE(directory_stat.st_mode) & 0o700 != 0o700
            or stat.S_IMODE(directory_stat.st_mode) & 0o077):
        raise RecoveryUiUnavailable("The RoxiProxy recovery directory is not private to this user.")
    return directory


def _paths(request_id: str) -> tuple[Path, Path]:
    if not _REQUEST_ID.fullmatch(str(request_id)):
        raise ValueError("Invalid recovery request id.")
    directory = _runtime_directory()
    return (directory / f"{request_id}.request.json",
            directory / f"{request_id}.response.json")


def _create_private_json(path: Path, value: dict, max_bytes: int) -> None:
    payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > max_bytes:
        raise ValueError("Recovery request exceeds its size limit.")
    descriptor, name = tempfile.mkstemp(prefix=".recovery-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path, follow_symlinks=False)
    finally:
        temporary.unlink(missing_ok=True)


def _read_private_json(path: Path, max_bytes: int) -> dict:
    file_stat = path.lstat()
    if (not stat.S_ISREG(file_stat.st_mode) or stat.S_ISLNK(file_stat.st_mode)
            or file_stat.st_uid != os.getuid() or stat.S_IMODE(file_stat.st_mode) & 0o077
            or file_stat.st_size > max_bytes):
        raise ValueError("Recovery response is not a private regular file.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("Recovery response exceeds its size limit.")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("Invalid recovery response.")
    return value


def _summon_native_panel(payload: dict) -> None:
    executable = shutil.which("omarchy-shell")
    if not executable:
        raise RecoveryUiUnavailable("Omarchy shell IPC is unavailable; the application launch was canceled.")
    try:
        result = subprocess.run(
            [executable, "shell", "summon", PLUGIN_ID,
             json.dumps(payload, ensure_ascii=False, separators=(",", ":"))],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RecoveryUiUnavailable("Could not contact the Omarchy shell; the application launch was canceled.") from error
    if result.returncode != 0 or result.stdout.strip() != "ok":
        detail = (result.stderr or result.stdout).strip()
        suffix = f" ({detail[:240]})" if detail else ""
        raise RecoveryUiUnavailable("RoxiProxy's native recovery panel could not be opened" + suffix + ".")


def request_choice(
    *,
    app_name: str,
    connection_name: str,
    reason: str,
    failed_profile_id: str,
    profiles: list[dict],
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    poll_interval: float = 0.1,
    summon=_summon_native_panel,
) -> str | None:
    """Show the native panel and wait for an explicitly selected outcome.

    Returns a profile id, ``direct``, or ``None`` for cancellation/timeout.
    No automatic direct fallback is ever selected.
    """
    request_id = uuid4().hex
    created_at = int(time.time())
    payload = {
        "schema_version": 1,
        "request_id": request_id,
        "created_at": created_at,
        "expires_at": created_at + max(1, int(timeout)),
        "app_name": str(app_name)[:160],
        "connection_name": str(connection_name)[:160],
        "reason": str(reason)[:1000],
        "failed_profile_id": str(failed_profile_id),
        "profiles": [
            {
                "id": str(profile.get("id", ""))[:128],
                "name": str(profile.get("name") or "Unnamed connection")[:80],
                "engine": str(profile.get("engine") or "Unknown")[:40],
                "group": str(profile.get("group") or "Ungrouped")[:60],
                "last_probe": ({
                    "success": profile["last_probe"].get("success") is True,
                    "latency_ms": profile["last_probe"].get("latency_ms"),
                    "checked_at": profile["last_probe"].get("checked_at"),
                    "message": str(profile["last_probe"].get("message") or "")[:100],
                } if isinstance(profile.get("last_probe"), dict) else None),
            }
            for profile in profiles[:250] if isinstance(profile, dict) and profile.get("id")
        ],
    }
    request_path, response_path = _paths(request_id)
    _create_private_json(request_path, payload, MAX_REQUEST_BYTES)
    try:
        summon(payload)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                response = _read_private_json(response_path, MAX_RESPONSE_BYTES)
            except FileNotFoundError:
                time.sleep(min(poll_interval, max(0, deadline - time.monotonic())))
                continue
            if response.get("request_id") != request_id:
                raise ValueError("Recovery response does not match the request.")
            selection = response.get("selection")
            allowed = {"direct", "cancel"} | {
                str(profile.get("id")) for profile in payload["profiles"]
                if isinstance(profile, dict) and profile.get("id")
            }
            if selection not in allowed:
                raise ValueError("The recovery panel returned an unknown selection.")
            return selection
        return None
    finally:
        request_path.unlink(missing_ok=True)
        response_path.unlink(missing_ok=True)


def resolve_request(request_id: str, selection: str) -> dict:
    """Accept one UI selection for an active, unexpired request."""
    request_path, response_path = _paths(request_id)
    request = _read_private_json(request_path, MAX_REQUEST_BYTES)
    if request.get("request_id") != request_id or int(request.get("expires_at", 0)) < int(time.time()):
        raise ValueError("This recovery request has expired.")
    allowed = {"direct", "cancel"} | {
        str(profile.get("id")) for profile in request.get("profiles", [])
        if isinstance(profile, dict) and profile.get("id")
    }
    if selection not in allowed:
        raise ValueError("Choose a connection shown in the recovery window.")
    _create_private_json(response_path, {
        "request_id": request_id,
        "selection": selection,
        "resolved_at": int(time.time()),
    }, MAX_RESPONSE_BYTES)
    return {"message": "Recovery choice submitted."}
