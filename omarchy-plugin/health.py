"""Bounded HTTPS connectivity checks through a selected local SOCKS or HTTP endpoint."""
import subprocess
import time


def _failure_message(returncode, status, detail):
    detail = str(detail or "").casefold()
    if returncode == 28 or "timed out" in detail or "timeout" in detail:
        return "Connection timed out"
    if returncode == 7 or "connection refused" in detail:
        return "Could not connect to the local proxy endpoint"
    if returncode in (5, 6) or "could not resolve" in detail or "name or service not known" in detail:
        return "DNS resolution failed"
    if returncode in (35, 51, 58, 60, 77) or "ssl" in detail or "certificate" in detail or "tls" in detail:
        return "TLS handshake or certificate validation failed"
    if status and status != "000":
        return f"Unexpected HTTPS response (HTTP {status})"
    return f"HTTPS check failed (curl exit {returncode})"


def check_proxy(port, scheme="socks5h"):
    if scheme not in ("socks5h", "http") or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid local proxy endpoint.")
    started = time.monotonic()
    try:
        result = subprocess.run(
            ["curl", "-q", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}\n%{errormsg}",
             "--proxy", f"{scheme}://127.0.0.1:{port}", "--noproxy", "",
             "--connect-timeout", "5", "--max-time", "8",
             "https://www.gstatic.com/generate_204"],
            capture_output=True, text=True, timeout=10)
        status, _, detail = result.stdout.partition("\n")
        success = result.returncode == 0 and status == "204"
        return {"success": success, "latency_ms": round((time.monotonic() - started) * 1000),
                "checked_at": int(time.time()),
                "message": "Connected" if success else _failure_message(result.returncode, status, detail or result.stderr)}
    except (OSError, subprocess.SubprocessError):
        return {"success": False, "latency_ms": None, "checked_at": int(time.time()),
                "message": "Could not run the HTTPS check"}
