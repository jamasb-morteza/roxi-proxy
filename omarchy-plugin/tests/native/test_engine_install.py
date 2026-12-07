"""Opt-in real bootstrap command acceptance with signed native test fixtures.

No engine is executed. All installed versions and the disposable trust key are
kept in an isolated HOME. The normal bootstrap build is restored.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

CORE = Path(__file__).resolve().parents[3] / "core"
BUILD = CORE / "target/debug/roxiproxy-bootstrap"
PIN = "ROXIPROXY_ENGINE_PUBLIC_KEY"
CARGO = ["cargo", "build", "--locked", "--offline", "-p", "roxiproxy-installer", "--bin", "roxiproxy-bootstrap"]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--output-dir",type=Path)
    args=parser.parse_args()
    output_dir=args.output_dir
    clean = {k: v for k, v in os.environ.items() if k not in (PIN,"ROXIPROXY_SING_BOX_VERSION","ROXIPROXY_XRAY_VERSION")}
    with tempfile.TemporaryDirectory(prefix="roxiproxy-engine-qa-") as directory:
        root = Path(directory)
        home = root / "home"
        home.mkdir()
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        key = root / "private.pem"
        pub = root / "public.der"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True)
        subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(pub)], check=True)
        der = pub.read_bytes()
        assert len(der) == 44 and der[:12].hex() == "302a300506032b6570032100"
        public = der[12:]
        env = os.environ.copy()
        for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", PIN):
            env.pop(name, None)
        env.update(HOME=str(home), XDG_RUNTIME_DIR=str(runtime))
        providers = home / ".local/share/roxiproxy/providers"

        def run(binary, command, *args, success=True):
            result = subprocess.run([str(binary), command, *args], env=env, capture_output=True, text=True, timeout=30)
            assert result.returncode == (0 if success else 1), result
            envelope = json.loads(result.stdout)
            assert envelope["ok"] is success, envelope
            return envelope.get("data") if success else envelope["error"], result.stderr

        subprocess.run(CARGO, cwd=CORE, env=clean, check=True)
        error, _ = run(BUILD, "engine-status", "sing-box", "--version", "1.0.0", success=False)
        assert error["code"] == "TRUST_NOT_CONFIGURED"
        assert not providers.exists()
        catalog,_=run(BUILD,"engine-catalog","--bundle",str(root/"absent"))
        assert catalog["schema_version"]==1 and len(catalog["engines"])==9
        assert all(e["plan"] is None for e in catalog["engines"])
        assert not providers.exists()
        pinned = clean | {PIN: public.hex(),"ROXIPROXY_SING_BOX_VERSION":"1.0.0","ROXIPROXY_XRAY_VERSION":"2.0.0"}
        bootstrap = root / "roxiproxy-bootstrap"
        try:
            subprocess.run(CARGO, cwd=CORE, env=pinned, check=True)
            shutil.copy2(BUILD, bootstrap)
        finally:
            subprocess.run(CARGO, cwd=CORE, env=clean, check=True)

        def bundle_for(engine, version):
            bundle = root / (engine + "-" + version)
            bundle.mkdir()
            # Native ELF fixture, NOT an upstream engine. Never launch it.
            shutil.copyfile("/usr/bin/true", bundle / engine)
            raw = (bundle / engine).read_bytes()
            manifest = {
                "schema_version": 1, "product": "RoxiProxy Engine",
                "engine": engine, "version": version, "target": "linux-x86_64",
                "key_id": hashlib.sha256(public).hexdigest(),
                "artifact": {"name": engine, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            }
            (bundle / "engine.json").write_text(json.dumps(manifest, separators=(",", ":")))
            sig = bundle / "raw.sig"
            subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in",
                            str(bundle / "engine.json"), "-out", str(sig)], check=True)
            (bundle / "engine.sig").write_text(sig.read_bytes().hex())
            sig.unlink()
            return bundle, raw

        bundles={}
        for engine, version in (("sing-box", "1.0.0"), ("sing-box", "1.0.1"), ("xray", "2.0.0")):
            bundle, raw = bundle_for(engine, version)
            bundles[(engine,version)]=bundle
            args = (engine, "--version", version)
            install_args = (*args, "--bundle", str(bundle))
            status, _ = run(bootstrap, "engine-status", *args)
            assert status["state"] == "not_installed"
            plan, _ = run(bootstrap, "engine-plan", *install_args)
            assert plan["state"] == "available_verified" and plan["verified_size"] == len(raw)
            error, _ = run(bootstrap, "engine-install", *install_args, success=False)
            assert error["code"] == "CONSENT_REQUIRED"
            dest = providers / engine / "versions" / version
            assert not dest.exists()
            report, stderr = run(bootstrap, "engine-install", *install_args, "--consent")
            assert report["state"] == "installed_verified"
            assert not report["runnable"] and not report["process_started"]
            assert [json.loads(line)["engine_stage"] for line in stderr.splitlines()] == ["verifying", "installing", "installed"]
            assert (dest / engine).read_bytes() == raw
            assert (dest / engine).stat().st_mode & 0o7777 == 0o700
            status, _ = run(bootstrap, "engine-status", *args)
            assert status["state"] == "installed_verified"
            repeat, _ = run(bootstrap, "engine-install", *install_args, "--consent")
            assert repeat["state"] == "already_installed"
            assert not (providers / engine / "current").exists()
            print(f"Actual signed fixture {engine} {version}: plan, consent, publication, status, idempotence PASS", flush=True)

        # Independently exercise the actual QML manager, same real signed bootstrap
        # and a fresh private HOME, not an already-installed CLI fixture.
        ui = root / "ui"
        ui.mkdir()
        (ui/"home").mkdir()
        (ui/"runtime").mkdir(mode=0o700)
        (ui/"bin").mkdir()
        (ui/"payload/engines").mkdir(parents=True)
        shutil.copy2(bootstrap,ui/"bin/roxiproxy-bootstrap")
        plugin = CORE.parent / "omarchy-plugin"
        shutil.copytree(plugin/"native",ui/"native")
        shutil.copyfile(Path(__file__).with_name("engine_manager_shell.qml"),ui/"shell.qml")
        for name in ("Commons","Ui","services"):
            (ui/name).symlink_to(Path("/usr/share/omarchy/shell")/name,target_is_directory=True)
        for engine,version in (("sing-box","1.0.0"),("xray","2.0.0")):
            shutil.copytree(bundles[(engine,version)],ui/"payload/engines"/engine)
        result=subprocess.run(["quickshell","--no-color","-p",str(ui/"shell.qml")],
            env=env|{"HOME":str(ui/"home"),"XDG_RUNTIME_DIR":str(ui/"runtime"),
                     "QT_QPA_PLATFORM":"offscreen","QT_QUICK_BACKEND":"software","ROXI_TEST_SCREENSHOT_DIR":str(ui)},
            capture_output=True,text=True,timeout=70)
        output=result.stdout+result.stderr
        assert result.returncode==0 and "ROXI_PASS actual signed Engine Manager" in output and "ROXI_PASS actual responsive" in output and "ROXI_PASS actual QML version inventory" in output and "ROXI_FAIL" not in output,output
        assert not any(term in output for term in ("ReferenceError:", "TypeError:", "Binding loop detected", "Unable to assign")),output
        installed=ui/"home/.local/share/roxiproxy/providers/sing-box/versions/1.0.0/sing-box"
        assert installed.read_bytes()==(bundles[("sing-box","1.0.0")]/"sing-box").read_bytes()
        assert not (ui/"home/.local/share/roxiproxy/providers/xray").exists()
        for name in ("engines-wide.png","engines-narrow.png"):
            data=(ui/name).read_bytes()
            assert data[:8]==b"\x89PNG\r\n\x1a\n"
            if output_dir:
                with (output_dir/name).open("xb") as file:file.write(data)
        for line in output.splitlines():
            if "ROXI_PASS" in line:print(line,flush=True)
        # Actual CLI maintenance (not simulated). Preserve one version for
        # subsequent assertions and restore the tampered Xray fixture.
        ver,_=run(bootstrap,"engine-versions","sing-box")
        assert len(ver["entries"])==2 and all(e["verified"] for e in ver["entries"])
        assert len(ver["operation_history"]["records"])==4
        args=("sing-box","--version","1.0.1")
        selected,_=run(bootstrap,"engine-select",*args,"--consent")
        assert selected["state"]=="selected"
        error,_=run(bootstrap,"engine-uninstall",*args,"--consent",success=False)
        assert error["code"]=="VERSION_CONFLICT"
        unselected,_=run(bootstrap,"engine-unselect",*args,"--consent")
        assert unselected["state"]=="unselected"
        # Tamper/repair preserves bytes, including unknown local files.
        dest=providers/"xray/versions/2.0.0"
        (dest/"xray").write_bytes(b"damaged")
        (dest/"private-note").write_text("preserve")
        report,_=run(bootstrap,"engine-repair","xray","--version","2.0.0","--bundle",str(bundles[("xray","2.0.0")]),"--consent")
        assert report["state"]=="repaired" and report["preserved_quarantine"]
        assert (dest/"xray").read_bytes()==(bundles[("xray","2.0.0")]/"xray").read_bytes()
        saved=list((providers/"xray").glob(".repair-*/previous/private-note"))
        assert len(saved)==1 and saved[0].read_text()=="preserve"
        history,_=run(bootstrap,"engine-versions","xray")
        assert history["operation_history"]["records"][-1]["kind"]=="repair"
        assert history["operation_history"]["records"][-1]["outcome"]=="succeeded"
        print("Actual CLI maintenance, repair quarantine and durable history: PASS")
        key.unlink()
        dest = providers / "xray/versions/2.0.0/xray"
        dest.write_bytes(b"tampered")
        error, _ = run(bootstrap, "engine-status", "xray", "--version", "2.0.0", success=False)
        assert error["code"] in ("ARTIFACT_SIZE", "ARTIFACT_HASH")
        assert dest.read_bytes() == b"tampered"
        assert (providers / "sing-box/versions/1.0.0/sing-box").exists()
        assert (providers / "sing-box/versions/1.0.1/sing-box").exists()
        assert not (home / ".local/bin").exists()
        assert not (runtime / "roxiproxy").exists()
        print("Independent versions, tamper refusal, no activation or global entrypoints: PASS")


if __name__ == "__main__":
    main()
