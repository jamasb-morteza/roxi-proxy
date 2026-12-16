import base64
import json
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import UUID


def decode(value):
    value = value.translate(str.maketrans("-_", "+/"))
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode()


def endpoint(host, port):
    if not host or any(c.isspace() for c in host) or not 1 <= int(port) <= 65535:
        raise ValueError("Invalid host or port.")
    return {"server": host, "server_port": int(port)}


def share(line):
    if line.startswith("vmess://"):
        data = json.loads(decode(line[8:]))
        values = {
            "type": data.get("net", "tcp"), "security": data.get("tls", ""),
            "sni": data.get("sni"), "host": data.get("host"), "path": data.get("path"),
            "fp": data.get("fp"), "headerType": data.get("type"),
        }
        outbound = {"type": "vmess", **endpoint(data["add"], data["port"]),
                    "uuid": str(UUID(data["id"])), "security": data.get("scy") or "auto",
                    "alter_id": int(data.get("aid") or 0)}
        name = data.get("ps")
    else:
        uri = urlsplit(line)
        kind = uri.scheme
        name = unquote(uri.fragment)
        user = unquote(uri.username or "")
        password = unquote(uri.password or "")
        values = {k: v[-1] for k, v in parse_qs(uri.query).items()}
        if kind == "ss":
            credentials = f"{user}:{password}" if uri.password is not None else decode(user)
            method, secret = credentials.split(":", 1)
            if values:
                raise ValueError("Shadowsocks plugins require an outbound JSON export.")
            outbound = {"type": "shadowsocks", **endpoint(uri.hostname, uri.port),
                        "method": method, "password": secret}
        elif kind in {"socks", "socks5", "socks5h", "http", "https"}:
            socks = kind.startswith("socks")
            if user and uri.password is None:
                user, password = decode(user).split(":", 1)
            port = uri.port or (1080 if socks else 443 if kind == "https" else 80)
            outbound = {"type": "socks" if socks else "http", **endpoint(uri.hostname, port)}
            if socks:
                outbound["version"] = "5"
            if kind == "https":
                outbound["tls"] = {"enabled": True}
            if user:
                outbound.update(username=user, password=password)
        elif kind == "ssh":
            if not user or password:
                raise ValueError("SSH links require a username and key-based OpenSSH authentication.")
            return name or uri.hostname, "ssh", {
                **endpoint(uri.hostname, uri.port or 22), "user": user}
        elif kind in {"vless", "trojan"}:
            if kind == "vless" and values.get("encryption", "none") not in {"", "none"}:
                network = values.get("type") or "tcp"
                security = values.get("security") or "none"
                if network not in {"tcp", "raw", "ws", "grpc"}:
                    raise ValueError("This VLESS transport requires an Xray or sing-box JSON export.")
                if security not in {"none", "tls", "reality"}:
                    raise ValueError("Unsupported VLESS transport security.")
                target = endpoint(uri.hostname, uri.port)
                settings = {
                    "address": target["server"],
                    "port": target["server_port"],
                    "id": user,
                    "encryption": values["encryption"],
                }
                if values.get("flow"):
                    settings["flow"] = values["flow"]
                stream = {"network": network, "security": security}
                if network == "ws":
                    ws = {"path": values.get("path") or "/"}
                    if values.get("host"):
                        ws["headers"] = {"Host": values["host"]}
                    stream["wsSettings"] = ws
                elif network == "grpc":
                    stream["grpcSettings"] = {"serviceName": values.get("serviceName", "")}
                if security == "tls":
                    tls = {"serverName": values.get("sni") or uri.hostname}
                    if values.get("fp"):
                        tls["fingerprint"] = values["fp"]
                    if values.get("alpn"):
                        tls["alpn"] = values["alpn"].split(",")
                    stream["tlsSettings"] = tls
                elif security == "reality":
                    reality = {"serverName": values.get("sni") or uri.hostname}
                    if values.get("fp"):
                        reality["fingerprint"] = values["fp"]
                    if values.get("pbk"):
                        reality["publicKey"] = values["pbk"]
                    if values.get("sid"):
                        reality["shortId"] = values["sid"]
                    if values.get("spx"):
                        reality["spiderX"] = values["spx"]
                    stream["realitySettings"] = reality
                return name or uri.hostname, "xray", {
                    "protocol": "vless", "settings": settings, "streamSettings": stream,
                }
            outbound = {"type": kind, **endpoint(uri.hostname, uri.port)}
            if kind == "vless":
                outbound["uuid"] = str(UUID(user))
                if values.get("flow"):
                    outbound["flow"] = values["flow"]
            else:
                outbound["password"] = user
                values.setdefault("security", "tls")
        else:
            raise ValueError("Unsupported share link.")
    if outbound["type"] in {"vless", "vmess", "trojan"}:
        transport = values.get("type") or "tcp"
        if values.get("headerType") not in {None, "", "none"}:
            raise ValueError("This transport header requires an Xray JSON export.")
        if transport == "ws":
            outbound["transport"] = {"type": "ws", "path": values.get("path") or "/"}
            if values.get("host"):
                outbound["transport"]["headers"] = {"Host": values["host"]}
        elif transport == "grpc":
            outbound["transport"] = {"type": "grpc", "service_name": values.get("serviceName", "")}
        elif transport not in {"tcp", "raw"}:
            raise ValueError("This transport requires an Xray or sing-box JSON export.")
        security = values.get("security") or "none"
        if security in {"tls", "reality"}:
            tls = {"enabled": True, "server_name": values.get("sni") or outbound["server"]}
            if values.get("fp") or security == "reality":
                tls["utls"] = {"enabled": True, "fingerprint": values.get("fp") or "chrome"}
            if security == "reality":
                tls["reality"] = {"enabled": True, "public_key": values["pbk"],
                                  "short_id": values.get("sid", "")}
            if values.get("alpn"):
                tls["alpn"] = values["alpn"].split(",")
            outbound["tls"] = tls
        elif security != "none":
            raise ValueError("Unsupported transport security.")
    return name or outbound["server"], "sing-box", outbound


def import_profiles(raw):
    raw = raw.strip().lstrip("\ufeff")
    if not raw:
        raise ValueError("No proxy data was supplied.")
    if raw[0] in "[{":
        document = json.loads(raw)
        entries = document if isinstance(document, list) else document.get("outbounds", [document])
        profiles = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Each exported profile must be a JSON object.")
            if any(key.lower() == "configtype" for key in entry):
                from source_imports import v2rayn_profile
                profiles.append(v2rayn_profile(entry))
                continue
            if "type" in entry and entry["type"] in {
                "socks", "http", "ssh", "vmess", "vless", "shadowsocks", "trojan",
                "hysteria", "hysteria2", "tuic", "anytls"
            }:
                endpoint(entry["server"], entry["server_port"])
                if entry.get("detour") or entry.get("domain_resolver"):
                    raise ValueError("Import standalone sing-box outbounds without named dependencies.")
                profiles.append((entry.get("tag") or entry["server"], "sing-box", entry))
            elif entry.get("protocol") in {"socks", "http", "vmess", "vless", "shadowsocks", "trojan"}:
                if entry.get("proxySettings") or entry.get("streamSettings", {}).get("sockopt", {}).get("dialerProxy"):
                    raise ValueError("Import standalone Xray outbounds without chaining.")
                profiles.append((entry.get("tag") or entry["protocol"], "xray", entry))
        if not profiles:
            raise ValueError("No supported standalone outbound was found.")
        return profiles
    if "://" not in raw:
        raw = decode("".join(raw.split()))
    return [share(line.strip()) for line in raw.splitlines() if line.strip()]
