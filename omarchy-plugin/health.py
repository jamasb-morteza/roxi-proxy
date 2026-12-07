"""Bounded HTTPS connectivity checks through a selected local SOCKS endpoint."""
import subprocess
import time


def check_proxy(port):
    started = time.monotonic()
    try:
        result = subprocess.run(
            ["curl", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}",
             "--proxy", f"socks5h://127.0.0.1:{port}", "--noproxy", "",
             "--connect-timeout", "5", "--max-time", "8",
             "https://www.gstatic.com/generate_204"],
            capture_output=True, text=True, timeout=10)
        success = result.returncode == 0 and result.stdout == "204"
        return {"success": success, "latency_ms": round((time.monotonic() - started) * 1000),
                "checked_at": int(time.time()),
                "message": "Connected" if success else "HTTPS check failed"}
    except (OSError, subprocess.SubprocessError):
        return {"success": False, "latency_ms": None, "checked_at": int(time.time()),
                "message": "Could not run the HTTPS check"}
