"""Exercise native consent and argv serialization with explicitly fake mutation fixtures.
Actual Rust installer lifecycle acceptance is covered separately in core.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PLUGIN = Path(__file__).resolve().parents[2]

# Only runs in the isolated fixture. It never writes to the real install location.
FIXTURE = '''#!/usr/bin/python3
import json, os, sys, time
from pathlib import Path
root = Path(__file__).resolve().parent.parent
log = root / "calls.jsonl"
source = os.environ["ROXI_TEST_SOURCE"]
success = os.environ["ROXI_TEST_SUCCESS"] == "1"
args = sys.argv[1:]
with log.open("a") as f:
    f.write(json.dumps(args) + "\\n")
bundle = str(root / "payload")
done = root / "installed"
def report(state, can=False, detail=None, version=None, source=None, plan=None):
    return {"ok": True, "data": {"state":state,"can_install":can,"consent_required":can,
        "detail":detail,"core_version":version,"source":source,"installation":plan}}
if args == ["status","--bundle",bundle]:
    if done.exists():
        r = report("ready",detail="IPC_VERIFIED",version="0.1.0") if success else report("installed_unverified",detail="START_OR_REPAIR_REQUIRED")
    else:
        r = report("missing",can=True,plan={"version":"0.1.0","target":"linux-x86_64","source":source,
            "payload_bytes":4096 if source=="bundled" else None,"detail":None})
    print(json.dumps(r))
elif args == ["install","--bundle",bundle,"--consent"] + (["--offline"] if source=="bundled" else []):
    def event(stage):
        print(json.dumps({"stage":stage}), file=sys.stderr, flush=True)
        time.sleep(.04)
    print("arbitrary stderr (not UI text)",file=sys.stderr,flush=True)
    event("service_ready") # out of order
    event("discovering")
    event("discovering") # duplicate
    event("bundled_payload" if source=="bundled" else "downloading")
    if source=="online":
        def sample(file,received,total,rate=None,eta=None,complete=False):
            print(json.dumps({"transfer":dict(file=file,received=received,total=total,bytes_per_second=rate,eta_seconds=eta,complete=complete)}),file=sys.stderr,flush=True)
            time.sleep(.02)
        sample("roxiproxy",0,4096) # out of order
        sample("release.json",0,1024)
        sample("release.json",512,1024,256,2)
        sample("release.json",256,1024) # backwards
        sample("release.json",1025,1024) # exceeds total
        sample("release.json",1024,1024,512,0,True)
        sample("release.sig",0,128)
        sample("release.sig",128,128,complete=True)
        sample("roxiproxy",0,4096)
        sample("roxiproxy",2048,4096,1024,2)
        sample("roxiproxy",4096,4096,2048,0,True)
        sample("roxiproxy-daemon",0,None)
        sample("roxiproxy-daemon",1024,None,512,10) # invalid ETA
        sample("roxiproxy-daemon",1024,None,512)
        sample("roxiproxy-daemon",2048,None,1024,complete=True)

    print(json.dumps({"stage":"verifying","extra":"untrusted"}),file=sys.stderr,flush=True)
    event("verifying")
    event("installing")
    event("installed")
    event("starting_service")
    done.touch()
    if success:
        event("enabling_service")
        event("service_ready")
        print(json.dumps(report("ready",detail="IPC_VERIFIED",version="0.1.0",source="bundled" if source=="bundled" else "downloaded")))
    else:
        print(json.dumps({"ok":False,"error":{"code":"SERVICE_NOT_READY"}}))
        sys.exit(1)
else:
    sys.exit(2)
'''

def main():
    for source, success in (("bundled", True), ("online", False)):
        with tempfile.TemporaryDirectory(prefix="roxiproxy-consent-") as directory:
            root = Path(directory)
            home = root / "home"
            runtime = root / "runtime"
            home.mkdir()
            runtime.mkdir(mode=0o700)
            shutil.copytree(PLUGIN / "native", root / "native")
            shell = root / "shell.qml"
            shutil.copyfile(Path(__file__).with_name("install_shell.qml"), shell)
            for name in ("Commons", "Ui", "services"):
                (root / name).symlink_to(Path("/usr/share/omarchy/shell") / name, target_is_directory=True)
            (root / "bin").mkdir()
            bootstrap = root / "bin/roxiproxy-bootstrap"
            bootstrap.write_text(FIXTURE)
            bootstrap.chmod(0o700)
            env = os.environ.copy()
            for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
                env.pop(key, None)
            env.update(HOME=str(home), XDG_RUNTIME_DIR=str(runtime), QT_QPA_PLATFORM="offscreen",
                       ROXI_TEST_SOURCE=source, ROXI_TEST_SUCCESS="1" if success else "0")
            result = subprocess.run(["quickshell", "--no-color", "-p", str(shell)], env=env,
                                    capture_output=True, text=True, timeout=25)
            output = result.stdout + result.stderr
            assert result.returncode == 0 and "ROXI_PASS" in output and "ROXI_FAIL" not in output, output
            calls = [json.loads(line) for line in (root / "calls.jsonl").read_text().splitlines()]
            status = ["status", "--bundle", str(root / "payload")]
            install = ["install", "--bundle", str(root / "payload"), "--consent"]
            if source == "bundled":
                install.append("--offline")
            assert calls == [status, install, status], calls
            print(next(line for line in output.splitlines() if "ROXI_PASS" in line), flush=True)
    print("Consent/argv/post-install refresh fixture acceptance: PASS", flush=True)

if __name__ == "__main__":
    main()
