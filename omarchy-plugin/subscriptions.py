"""Fetch bounded subscription bodies and maintain their profile groups."""
import json
import time
import subprocess
from urllib.parse import urlsplit
from uuid import uuid4

from profiles import import_profiles

LIMIT = 1024 * 1024


def subscription_url(text):
    text = text.strip()
    uri = urlsplit(text)
    return text if uri.scheme in {"http", "https"} and uri.hostname and not any(c.isspace() for c in text) else None


def download(url):
    if not subscription_url(url):
        raise ValueError("Enter an HTTP or HTTPS subscription URL.")
    try:
        with subprocess.Popen(
            ["curl", "--fail", "--silent", "--location", "--compressed",
             "--max-redirs", "5", "--connect-timeout", "5", "--max-time", "15",
             "--proto", "=http,https", "--proto-redir", "=http,https", url],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as process:
            data = process.stdout.read(LIMIT + 1)
            if len(data) > LIMIT:
                process.kill()
                raise ValueError("Subscription exceeds 1 MiB.")
            if process.wait(timeout=3):
                raise ValueError("Could not download the subscription. Check its URL and connection.")
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Could not download the subscription. Check its URL and connection.") from None
    try:
        profiles = import_profiles(data.decode("utf-8-sig"))
    except (ValueError, KeyError, TypeError):
        raise ValueError("The subscription could not be parsed. Use a share-link, base64, or outbound JSON subscription.") from None
    if not profiles or len(profiles) > 250:
        raise ValueError("A subscription must contain between 1 and 250 profiles.")
    return profiles


def identity(engine, config):
    config = dict(config)
    config.pop("tag", None)
    return engine, json.dumps(config, sort_keys=True)


def apply_subscription(state, url, imported, group_id=None, name=""):
    groups = state.setdefault("groups", {}).setdefault("profiles", {})
    subscriptions = state.setdefault("subscriptions", {})
    if group_id is None:
        group_id = next((gid for gid, sub in subscriptions.items() if sub["url"] == url), None)
    if group_id is None:
        group_id = uuid4().hex
        groups[group_id] = (name.strip() or urlsplit(url).hostname)[:60]
    if group_id not in groups:
        raise ValueError("This subscription group no longer exists.")
    profiles = state["profiles"]
    old = {identity(p["engine"], p["config"]): pid for pid, p in profiles.items() if p.get("group") == group_id}
    retained = set()
    added = 0
    for label, engine, config in imported:
        fingerprint = identity(engine, config)
        pid = old.get(fingerprint)
        if pid is None:
            pid = uuid4().hex
            old[fingerprint] = pid
            profiles[pid] = {"name": str(label)[:100], "engine": engine, "config": config, "group": group_id}
            added += 1
        retained.add(pid)
    moved = 0
    for pid, profile in profiles.items():
        if profile.get("group") == group_id and pid not in retained:
            profile.pop("group", None)
            moved += 1
    subscriptions[group_id] = {"url": url, "updated_at": int(time.time())}
    return {"message": f"Subscription updated. {len(retained)} profiles, {added} new, {moved} moved to Ungrouped."}
