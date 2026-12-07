"""Read desktop proxy client profiles without modifying their source files."""
import json
import os
from pathlib import Path
import sqlite3
from urllib.parse import quote, urlencode

from profiles import import_profiles, share

MAX_PROFILES = 250


def find_database(client, location=None):
    filename = "throne.db" if client == "throne" else "guiNDB.db"
    if location:
        folder = Path(location).expanduser()
        if folder.is_file():
            return folder
        folders = [folder, folder / "config", folder / "guiConfigs",
                   folder / "binConfigs"]
    else:
        config = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        data = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
        names = ("Throne", "throne") if client == "throne" else ("v2rayN", "v2rayn")
        folders = []
        for parent in (config, data):
            for name in names:
                folders.extend((parent / name, parent / name / "config", parent / name / "guiConfigs"))
        if client == "throne":
            folders.append(Path.home() / ".var/app/io.github.throneproj.Throne/config/Throne/config")
    return next((folder / filename for folder in folders if (folder / filename).is_file()), None)


def v2rayn_profile(row):
    row = {key.lower(): value for key, value in row.items()}
    kind = {1: "vmess", 3: "ss", 4: "socks5", 5: "vless", 6: "trojan", 10: "http"}.get(int(row["configtype"]))
    if not kind:
        raise ValueError("This v2rayN profile type requires an outbound JSON export.")
    proto = {k.lower(): v for k, v in json.loads(row.get("protoextra") or "{}").items()}
    network = row.get("network") or "tcp"
    if row.get("transportextra") and json.loads(row["transportextra"]):
        raise ValueError("This v2rayN transport needs a share link or outbound JSON export.")
    host = row["address"]
    host = f"[{host}]" if ":" in host else host
    name = row.get("remarks") or kind
    secret = row.get("password") or row.get("id") or ""
    if kind == "vmess":
        import base64
        settings = {"add": row["address"], "port": row["port"], "id": secret,
                    "aid": proto.get("alterid") or row.get("alterid") or 0, "net": network,
                    "scy": proto.get("security") or row.get("security") or "auto",
                    "tls": row.get("streamsecurity") or "", "sni": row.get("sni"),
                    "host": row.get("requesthost"), "path": row.get("path"),
                    "fp": row.get("fingerprint"), "ps": name}
        result = share("vmess://" + base64.b64encode(json.dumps(settings).encode()).decode())
    else:
        if kind in {"socks5", "http"}:
            credentials = quote(row.get("username") or "", safe="") + ":" + quote(secret, safe="")
        elif kind == "ss":
            credentials = quote(proto.get("ssmethod") or row.get("security") or "", safe="") + ":" + quote(secret, safe="")
        else:
            credentials = quote(secret, safe="")
        query = {"type": network, "security": row.get("streamsecurity") or "none",
                 "sni": row.get("sni") or "", "host": row.get("requesthost") or "",
                 "path": row.get("path") or "", "fp": row.get("fingerprint") or "",
                 "pbk": row.get("publickey") or "", "sid": row.get("shortid") or "",
                 "flow": proto.get("flow") or row.get("flow") or "",
                 "serviceName": row.get("path") or ""}
        # SOCKS, HTTP and Shadowsocks have no V2Ray transport query.
        suffix = "?" + urlencode(query) if kind in {"vless", "trojan"} else ""
        result = share(f"{kind}://{credentials}@{host}:{row['port']}{suffix}#{quote(name)}")
    name, engine, outbound = result
    if str(row.get("allowinsecure", "")).lower() == "true" and "tls" in outbound:
        outbound["tls"]["insecure"] = True
    return name, engine, outbound


def read_database(client, path):
    imported, errors = [], []
    try:
        with sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=3) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA query_only=ON")
            table = "profiles" if client == "throne" else "ProfileItem"
            rows = connection.execute(f"SELECT * FROM {table} LIMIT {MAX_PROFILES + 1}").fetchall()
            if len(rows) > MAX_PROFILES:
                raise ValueError("This database has more than 250 profiles. Import a smaller exported selection.")
            for row in rows:
                try:
                    if client == "throne":
                        profiles = import_profiles(row["outbound_json"])
                        imported.extend((row["name"] or name, engine, config) for name, engine, config in profiles)
                    else:
                        imported.append(v2rayn_profile(dict(row)))
                except (ValueError, KeyError, TypeError):
                    errors.append("A profile requires a standalone outbound export.")
    except sqlite3.Error:
        raise ValueError(f"Could not read the {client} profile database. Select its data directory or export share links.") from None
    if not imported:
        raise ValueError(f"No supported profiles found in the {client} database. Export share links or standalone outbound JSON.")
    return imported, len(errors)
