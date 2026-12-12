#!/usr/bin/python3
"""Opt-in real-client loopback acceptance. Run only inside a private net namespace.

No user profile, account credentials, external DNS, or external traffic required.
The SOCKS fixture only admits the exact synthetic hostname/port.
"""
import contextlib
import http.server
import json
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import sys
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from launch_environment import application_proxy_scheme, prepare_proxy, prepare_direct
from health import check_proxy

HOST = "roxiproxy-qa.invalid"
MARKER = "roxiproxy-selected-route-verified"


def recv_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError()
        data += chunk
    return data


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Target(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.server.observations.append((self.command, self.path))
        body = b"" if self.path == "/generate_204" else ("<html><body>" + MARKER + "</body></html>").encode()
        self.send_response(204 if self.path == "/generate_204" else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.server.observations.append((self.command, self.path))
        length = min(int(self.headers.get("Content-Length", "0")), 1024 * 1024)
        self.rfile.read(length)
        body = b'{"error":{"message":"QA endpoint deliberately denies model requests"}}'
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Socks(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(8)
        try:
            version, count = recv_exact(client, 2)
            if version != 5 or 0 not in recv_exact(client, count):
                return
            client.sendall(b"\x05\x00")
            version, command, _, kind = recv_exact(client, 4)
            if version != 5 or command != 1:
                return
            if kind == 3:
                host = recv_exact(client, recv_exact(client, 1)[0]).decode("ascii")
            elif kind in (1, 4):
                host = socket.inet_ntop(socket.AF_INET if kind == 1 else socket.AF_INET6,
                                        recv_exact(client, 4 if kind == 1 else 16))
            else:
                return
            port = int.from_bytes(recv_exact(client, 2), "big")
            self.server.observations.append((host, port))
            destination = self.server.routes.get((host, port))
            admitted = not self.server.reject and destination is not None
            client.sendall(b"\x05" + (b"\x00" if admitted else b"\x02") +
                           b"\x00\x01\x00\x00\x00\x00\x00\x00")
            if not admitted:
                return
            with socket.create_connection(("127.0.0.1", destination), timeout=5) as upstream:
                sockets = [client, upstream]
                while True:
                    readable, _, _ = select.select(sockets, [], [], 5)
                    if not readable:
                        return
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        (upstream if source is client else client).sendall(data)
        except (OSError, EOFError, ValueError):
            return


@contextlib.contextmanager
def serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def mixed_engine(tmp, upstream):
    binary = Path("/usr/bin/sing-box")
    if not binary.is_file():
        raise RuntimeError("The installed sing-box executable is required for mixed-inbound QA.")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    config = Path(tmp) / "mixed.json"
    config.write_text(json.dumps({
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [{"type": "socks", "server": "127.0.0.1",
                       "server_port": upstream, "version": "5"}],
    }))
    subprocess.run([str(binary), "check", "-c", str(config)], check=True,
                   capture_output=True, timeout=10)
    with (Path(tmp) / "engine.log").open("w+") as log:
        process = subprocess.Popen([str(binary), "run", "-c", str(config)],
                                   stdout=log, stderr=log)
        try:
            for _ in range(50):
                if process.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read()[-1000:])
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("Mixed inbound did not become ready")
            yield port
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def run(argv, env, timeout=30):
    return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=timeout)


def electron_probe(tmp, env, target, proxy_port, url, label, command, scheme):
    """Try the packaged Electron network service via CDP in a fresh private profile."""
    home = Path(tmp) / (label + "-home")
    home.mkdir()
    runtime = home / "runtime"
    runtime.mkdir(mode=0o700)
    isolated = env | {"HOME": str(home), "XDG_CONFIG_HOME": str(home / "config"),
                      "XDG_CACHE_HOME": str(home / "cache"), "XDG_DATA_HOME": str(home / "data"),
                      "XDG_RUNTIME_DIR": str(runtime), "CODEX_HOME": str(home / "codex")}
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    command = [*command, "--headless", "--no-sandbox", "--disable-gpu",
               "--user-data-dir=" + str(home / "profile"),
               "--remote-debugging-address=127.0.0.1", f"--remote-debugging-port={port}"]
    e, a = prepare_proxy(proxy_port, command, True, isolated, scheme=scheme)
    js = """
const [endpoint,method,url]=process.argv.slice(1);
const ws=new WebSocket(endpoint);
const timer=setTimeout(()=>process.exit(2),5000);
ws.addEventListener('open',()=>ws.send(JSON.stringify({id:1,method,params:{url}})));
ws.addEventListener('message',event=>{
  const data=JSON.parse(event.data);
  if(data.id!==1)return;
  clearTimeout(timer);
  console.log(data.error?JSON.stringify(data.error):JSON.stringify(data.result));
  ws.close();
  process.exit(data.error?1:0);
});
ws.addEventListener('error',()=>process.exit(3));
"""
    path = "/" + label
    with (home / "app.log").open("w+") as log:
        proc = subprocess.Popen(a, env=e, stdin=subprocess.DEVNULL, stdout=log,
                                stderr=log, start_new_session=True)
        try:
            pages, version = [], {}
            for _ in range(50):
                if proc.poll() is not None:
                    break
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=.25) as result:
                        pages = json.load(result)
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=.25) as result:
                        version = json.load(result)
                    if any(p.get("type") == "page" for p in pages):
                        break
                except (OSError, ValueError):
                    pass
                time.sleep(.2)
            page = next((p for p in pages if p.get("type") == "page" and p.get("webSocketDebuggerUrl")), None)
            endpoint = page["webSocketDebuggerUrl"] if page else version.get("webSocketDebuggerUrl")
            if not endpoint:
                print(f"NOT VERIFIED {label}: no usable headless CDP endpoint", flush=True)
                return
            method = "Page.navigate" if page else "Target.createTarget"
            result = run(["/usr/bin/node", "-e", js, endpoint, method, url + path],
                         {"PATH": "/usr/bin", "HOME": str(home)}, 8)
            for _ in range(25):
                if ("GET", path) in target.observations:
                    print(f"PASS {label} packaged Electron network service selected route", flush=True)
                    return
                time.sleep(.2)
            print(f"NOT VERIFIED {label}: {method} exit={result.returncode} {result.stdout[:250]}", flush=True)
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()


def main():
    # An external interface is a hard refusal, not a skipped isolation check.
    interfaces = {p.name for p in Path("/sys/class/net").iterdir()} if Path("/sys/class/net").exists() else set()
    links = json.loads(subprocess.check_output(["ip", "-j", "link"]))
    assert {link["ifname"] for link in links} == {"lo"}, (interfaces, links)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, serve(Server(("127.0.0.1", 0), Target)) as target, serve(Server(("127.0.0.1", 0), Socks)) as proxy:
        target.observations = []
        proxy.observations = []
        proxy.target_port = target.server_address[1]
        proxy.routes = {(HOST, proxy.target_port): proxy.target_port}
        proxy.reject = False
        port = proxy.server_address[1]
        url = f"http://{HOST}:{proxy.target_port}"
        env = {"HOME": tmp, "XDG_CONFIG_HOME": tmp + "/config",
               "XDG_CACHE_HOME": tmp + "/cache", "XDG_DATA_HOME": tmp + "/data",
               "CODEX_HOME": tmp + "/codex", "PATH": "/usr/bin", "LANG": "C.UTF-8",
               "HTTPS_PROXY": "http://127.0.0.1:1", "NO_PROXY": "*"}
        # Actual CLI HTTP transfer and a real Chromium network service (not mocked).
        curl = ["env", "HTTP_PROXY=http://127.0.0.1:1", "curl", "-q", "--fail",
                "--silent", "--max-time", "8", url + "/curl"]
        e, a = prepare_proxy(port, curl, False, env)
        r = run(a, e)
        assert r.returncode == 0 and MARKER in r.stdout, (r.returncode, r.stderr[-500:])
        assert ("GET", "/curl") in target.observations
        print("PASS actual curl selected SOCKS and remote hostname", flush=True)

        def browser(path, label):
            # Chromium sandbox cannot nest in this isolated QA namespace. The outer
            # bwrap has no external interfaces, user files, or host IPC sockets.
            return ["env", "HTTP_PROXY=http://127.0.0.1:1", "/usr/bin/chromium",
                    "--headless", "--no-sandbox", "--disable-gpu",
                    "--disable-background-networking", "--disable-component-update",
                    "--no-first-run", "--no-default-browser-check",
                    "--user-data-dir=" + tmp + "/" + label,
                    "--no-proxy-server", "--proxy-server=http://127.0.0.1:1",
                    "--proxy-bypass-list=*", "--enable-quic",
                    "--dump-dom", url + path]

        e, a = prepare_proxy(port, browser("/chromium", "browser"), True, env)
        r = run(a, e, 40)
        assert r.returncode == 0 and MARKER in r.stdout, (r.returncode, r.stderr[-1000:])
        assert ("GET", "/chromium") in target.observations
        print("PASS actual Chromium selected SOCKS despite conflicting flags", flush=True)

        proxy.reject = True
        before = len(target.observations)
        e, a = prepare_proxy(port, curl[:-1] + [url + "/blocked"], False, env)
        r = run(a, e)
        assert r.returncode != 0 and len(target.observations) == before
        assert (HOST, proxy.target_port) in proxy.observations
        print("PASS selected SOCKS refusal does not fall back for curl", flush=True)
        e, a = prepare_direct(["curl", "-q", "--silent", "--fail", "--max-time", "5",
                               f"http://127.0.0.1:{proxy.target_port}/system"], False, env, system_only=True)
        count = len(proxy.observations)
        r = run(a, e)
        assert r.returncode == 0 and MARKER in r.stdout
        assert ("GET", "/system") in target.observations and len(proxy.observations) == count
        print("PASS Follow System local control does not use SOCKS", flush=True)

        proxy.reject = False
        codex = Path("/usr/lib/chatgpt/resources/codex")
        if not codex.is_file():
            print("NOT RUN bundled Codex binary absent", flush=True)
            return
        version = run([str(codex), "--version"], env)
        print("Bundled Codex:", version.stdout.strip(), flush=True)
        config = Path(env["CODEX_HOME"])
        config.mkdir(exist_ok=True)
        (config / "config.toml").write_text(
            'model = "qa-model"\nmodel_provider = "qa"\n'
            '[model_providers.qa]\nname = "QA"\nwire_api = "responses"\n'
            f'base_url = "{url}/v1"\n'
            'requires_openai_auth = false\nrequest_max_retries = 0\n')
        command = [str(codex), "exec", "--skip-git-repo-check",
                   "--sandbox", "read-only", "--cd", tmp,
                   "QA transport only; do not execute any commands."]
        e, a = prepare_proxy(port, command, False, env)
        before = len(target.observations)
        r = run(a, e, 40)
        socks_post = any(method == "POST" and path.endswith("/responses")
                         for method, path in target.observations[before:])
        print("Bundled Codex SOCKS observation:", "POST seen" if socks_post else "no POST; exit=" + str(r.returncode), flush=True)

        with mixed_engine(tmp, port) as mixed:
            scheme = application_proxy_scheme(command, "sing-box")
            assert scheme == "http" and application_proxy_scheme(command, "ssh") is None
            before = len(target.observations)
            e, a = prepare_proxy(mixed, command, False, env, scheme=scheme)
            r = run(a, e, 40)
            posts = [path for method, path in target.observations[before:]
                     if method == "POST" and path.endswith("/responses")]
            assert posts and r.returncode != 0, (r.returncode, r.stderr[-1000:])
            print(f"PASS bundled Codex actual sing-box mixed HTTP -> selected SOCKS -> target ({len(posts)} deliberately denied POSTs)", flush=True)

            e, a = prepare_proxy(mixed, browser("/chromium-mixed", "browser-mixed"),
                                 True, env, scheme=scheme)
            r = run(a, e, 40)
            assert r.returncode == 0 and MARKER in r.stdout, (r.returncode, r.stderr[-1000:])
            assert ("GET", "/chromium-mixed") in target.observations
            print("PASS real Chromium via actual sing-box mixed HTTP", flush=True)
            if "--electron" in sys.argv:
                electron_probe(tmp, env, target, mixed, url, "ChatGPT",
                    ["env", "CODEX_CLI_PATH=/usr/lib/chatgpt/resources/codex", "/usr/bin/chatgpt"], scheme)
                electron_probe(tmp, env, target, port, url, "Antigravity",
                    ["/opt/Antigravity/antigravity"], "socks5h")


            key, cert = Path(tmp) / "tls.key", Path(tmp) / "tls.crt"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                            "-nodes", "-days", "1", "-subj", "/CN=www.gstatic.com",
                            "-addext", "subjectAltName=DNS:www.gstatic.com",
                            "-keyout", str(key), "-out", str(cert)], check=True,
                           capture_output=True, timeout=15)
            tls_target = Server(("127.0.0.1", 0), Target)
            tls_target.observations = []
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            tls_target.socket = context.wrap_socket(tls_target.socket, server_side=True)
            with serve(tls_target):
                proxy.routes[("www.gstatic.com", 443)] = tls_target.server_address[1]
                old = os.environ.get("CURL_CA_BUNDLE")
                os.environ["CURL_CA_BUNDLE"] = str(cert)
                try:
                    sample = check_proxy(mixed, scheme)
                    assert sample["success"], sample
                    assert ("GET", "/generate_204") in tls_target.observations
                    # Source CLI with fixture-only systemd status. Its SOCKS
                    # readiness, HTTP/TLS preflight and final Codex traffic are real.
                    profile = "a" * 32
                    config_root = Path(tmp) / "cli-config" / "omarchy-app-proxy"
                    config_root.mkdir(parents=True)
                    state = config_root / "state.json"
                    state.write_text(json.dumps({"profiles": {profile: {
                        "engine": "sing-box", "name": "QA mixed", "config": {}}}, "apps": {}}))
                    runtime = Path(tmp) / "cli-runtime" / "omarchy-app-proxy"
                    runtime.mkdir(mode=0o700, parents=True)
                    (runtime / (profile + ".port")).write_text(str(mixed))
                    tools = Path(tmp) / "cli-tools"
                    tools.mkdir()
                    systemctl = tools / "systemctl"
                    systemctl.write_text("#!/bin/sh\n"
                        f'[ "$*" = "--user is-active --quiet omarchy-app-proxy-{profile}.service" ]\n')
                    systemctl.chmod(0o700)
                    cli_env = env | {
                        "XDG_CONFIG_HOME": str(config_root.parent),
                        "XDG_RUNTIME_DIR": str(runtime.parent),
                        "XDG_DATA_HOME": str(Path(tmp) / "cli-data"),
                        "XDG_DATA_DIRS": str(Path(tmp) / "empty"),
                        "PATH": str(tools) + ":/usr/bin",
                        "CURL_CA_BUNDLE": str(cert),
                    }
                    before = len(target.observations)
                    helper = str(Path(__file__).resolve().parents[1] / "proxyctl")
                    result = run([helper, "run", profile, "false", *command], cli_env, 40)
                    cli_posts = [path for method, path in target.observations[before:]
                                 if method == "POST" and path.endswith("/responses")]
                    history = json.loads((config_root / "probe-history.json").read_text())
                    assert history[profile]["success"] and history[profile]["message"] == "HTTP proxy: Connected"
                    assert cli_posts and result.returncode != 0, (result.returncode, result.stderr[-1000:])
                    print(f"PASS source proxyctl -> actual HTTP/TLS preflight -> bundled Codex ({len(cli_posts)} deliberate 401s; systemd status fixture)", flush=True)
                    proxy.reject = True
                    assert not check_proxy(mixed, scheme)["success"]
                    print("PASS exact HTTP CONNECT/TLS health probe and upstream refusal", flush=True)
                finally:
                    if old is None:
                        os.environ.pop("CURL_CA_BUNDLE", None)
                    else:
                        os.environ["CURL_CA_BUNDLE"] = old
        print("Fixture observations:", json.dumps(target.observations), flush=True)


if __name__ == "__main__":
    main()
