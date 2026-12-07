"""Bounded static heuristics; never execute an inspected application or wrapper."""
import json
import os
import re
import shlex
import shutil
import stat
from pathlib import Path

MAX_SCRIPT = 128 * 1024
MAX_BINARY = 32 * 1024 * 1024
RUNTIMES = ('Electron', 'Tauri', 'Wails', 'Neutralinojs', 'NW.js', 'CEF', 'WebView', 'PWA')
BROWSER = re.compile(r'^(?:google-chrome(?:-stable|-beta|-unstable)?|chromium(?:-browser)?|chrome|brave(?:-browser(?:-stable)?)?|microsoft-edge(?:-stable|-beta|-dev)?|vivaldi(?:-stable)?)$')
ELECTRON = re.compile(r'^electron(?:[-.]?\d+(?:\.\d+)*)?$')


def read_regular(path, limit, tail=0):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                return b''
            data = f.read(limit)
            if tail and info.st_size > limit:
                f.seek(max(limit, info.st_size - tail))
                data += f.read(tail)
            return data
    except (OSError, ValueError):
        return b''


def argv_for(path):
    data = read_regular(path, MAX_SCRIPT).decode('utf-8', 'replace')
    main = re.search(r'^\[Desktop Entry\]\s*\n(.*?)(?=^\[|\Z)', data, re.M | re.S)
    if not main:
        return []
    entry = re.search(r'^Exec=(.*)$', main[1], re.M)
    if not entry:
        return []
    try:
        # Freedesktop Exec quoting is not a shell; never evaluate substitutions.
        args = shlex.split(entry[1])
    except ValueError:
        return []
    if len(args) >= 4 and Path(args[0]).name == 'proxyctl' and args[1] == 'default-run':
        args = args[3:]
    return args


def unwrap(args):
    args = list(args)
    if args and Path(args[0]).name == 'env':
        args.pop(0)
        while args and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*', args[0]):
            args.pop(0)
        if args and args[0] == '--':
            args.pop(0)
    return args


def executable(value):
    if not value or value.startswith(('-', '%', '$')):
        return None
    try:
        p = Path(value) if value.startswith('/') else Path(shutil.which(value) or '')
        return p.resolve(strict=True) if p.is_file() else None
    except (OSError, ValueError, RuntimeError):
        return None


def exists(path):
    try:
        return path.is_file() or path.is_dir()
    except OSError:
        return False


def detect_desktop(path):
    args = unwrap(argv_for(path))
    scores = {}
    evidence = {}
    warnings = []
    seen = set()
    def add(runtime, score, reason):
        scores[runtime] = max(score, scores.get(runtime, 0))
        if reason not in evidence.setdefault(runtime, []):
            evidence[runtime].append(reason)
    def inspect_args(argv, depth=0):
        argv = unwrap(argv)
        if not argv or depth > 3 or len(seen) >= 8:
            return
        name = Path(argv[0]).name.lower()
        if ELECTRON.fullmatch(name):
            add('Electron', 98, 'Electron executable')
        if name in ('nw', 'nwjs', 'nw.js'):
            add('NW.js', 90, 'NW.js executable')
        if name in ('omarchy-launch-webapp', 'omarchy-launch-web-app'):
            add('PWA', 70, 'Web-app launcher (manifest not verified)')
        if BROWSER.fullmatch(name):
            if any(a.startswith('--app-id=') or a == '--app-id' for a in argv[1:]):
                add('PWA', 98, 'Browser app-id launcher')
            elif any(a.startswith('--app=') or a == '--app' for a in argv[1:]):
                add('PWA', 70, 'Browser app window (manifest not verified)')
        for arg in argv[1:]:
            if arg.startswith('/') and arg.endswith('/app.asar') and exists(Path(arg)):
                add('Electron', 95, 'Explicit app.asar resource')
        p = executable(argv[0])
        if p is None or p in seen:
            return
        seen.add(p)
        head = read_regular(p, MAX_SCRIPT)
        if head.startswith(b'#!'):
            script = head.decode('utf-8', 'replace')
            if re.search(r'(?m)^\s*(?:export\s+)?ELECTRON_(?:FORCE_IS_PACKAGED|IS_DEV|OZONE_PLATFORM_HINT)=', script):
                add('Electron', 75, 'Electron-specific wrapper variables')
            if re.search(r'(?m)^\s*exec\s+[^\n]*\$@', script) is None:
                warnings.append('Wrapper argument forwarding not established')
            # Resolve only literal simple assignments and literal exec targets. No shell evaluation.
            values = {}
            for line in script.splitlines():
                m = re.fullmatch(r'\s*([A-Za-z_]\w*)=[\"\']?(/[^\"\'`$\n]+)[\"\']?\s*', line)
                if m:
                    values[m[1]] = m[2]
                m = re.match(r'^\s*exec\s+([^\n]+)', line)
                if not m:
                    continue
                try:
                    tokens = shlex.split(m[1], comments=True)
                except ValueError:
                    continue
                if tokens:
                    first = re.fullmatch(r'\$\{?(\w+)\}?', tokens[0])
                    if first and first[1] in values:
                        tokens[0] = values[first[1]]
                    if re.fullmatch(r'[A-Za-z0-9_./+ -]+', tokens[0]):
                        inspect_args(tokens, depth + 1)
            if p.parent.name == 'bin' and p.parent.parent not in (Path('/usr'), Path('/usr/local')):
                bundle = p.parent.parent
                inspect_resources(bundle)
                if 'ELECTRON_RUN_AS_NODE=' in script and (bundle / 'resources/app/package.json').is_file():
                    add('Electron', 96, 'Electron CLI wrapper and packaged app')
            # Package-layout fallback restricted to a directory named for this launcher.
            for root in (Path('/usr/lib'), Path('/usr/share'), Path('/opt')):
                directory = root / p.name
                if directory.is_dir():
                    inspect_resources(directory)
            return
        if not head.startswith(b'\x7fELF'):
            return
        if head[8:11] == b'AI\x02' or p.suffix.lower() == '.appimage':
            warnings.append('AppImage compressed contents not inspected')
            return
        if p.parent not in (Path('/usr/bin'), Path('/bin'), Path('/usr/sbin'), Path('/usr/lib'), Path('/usr/local/bin')):
            inspect_resources(p.parent)
            if p.parent.name == 'bin':
                inspect_resources(p.parent.parent)
        # Avoid scanning Chromium-sized executable on every refresh when a definitive resource exists.
        if scores.get('Electron', 0) >= 95 and len(scores) == 1:
            return
        data = read_regular(p, MAX_BINARY, MAX_BINARY)
        if any(m in data for m in (b'github.com/wailsapp/wails/v2', b'github.com/wailsapp/wails/v3', b'github.com/wailsapp/wails/')):
            add('Wails', 97, 'Wails Go module signature')
        tauri = sum(m in data for m in (b'tauri_runtime', b'tauri-runtime', b'tauri::', b'__TAURI_INTERNALS__', b'tauri-plugin-', b'tauri://', b'tauri::app'))
        if tauri >= 2:
            add('Tauri', 96, 'Multiple Tauri runtime signatures')
        elif tauri == 1:
            add('Tauri', 65, 'Single Tauri runtime signature')
        if b'Neutralino' in data and any(m in data for m in (b'resources.neu', b'neutralino.config.json', b'NL_OS', b'neutralinojs')):
            add('Neutralinojs', 94, 'Neutralino runtime signatures')
        if b'libnw.so' in data or (b'nw::' in data and b'node-webkit' in data):
            add('NW.js', 95, 'NW.js binary signature')
        if b'libcef.so' in data:
            add('CEF', 90, 'CEF library reference')
        if any(m in data for m in (b'libwebkit2gtk-', b'libwebkitgtk-', b'libQt6WebEngineCore.so', b'libQt5WebEngineCore.so', b'libQt6WebView.so', b'libQt5WebView.so')):
            add('WebView', 78, 'WebView / WebEngine library reference')
        if b'ELECTRON_RUN_AS_NODE' in data and (b'Electron' in data or b'electron/js2c' in data):
            add('Electron', 95, 'Electron binary signatures')
    def inspect_resources(directory):
        if directory in (Path('/'), Path('/usr'), Path('/usr/lib'), Path('/usr/share'), Path('/opt'), Path.home()):
            return
        if any(exists(directory / name) for name in ('resources/app.asar', 'app.asar')):
            add('Electron', 98, 'app.asar resource beside executable')
        if any(exists(directory / name) for name in ('libnw.so', 'package.nw', 'app.nw')):
            add('NW.js', 94, 'NW.js package resource')
        if exists(directory / 'resources.neu') or exists(directory / 'neutralino.config.json'):
            add('Neutralinojs', 94, 'Neutralino package resource')
        if exists(directory / 'libcef.so'):
            add('CEF', 93, 'Bundled libcef.so')
        for file in ('resources/app/package.json', 'package.json'):
            try:
                obj = json.loads(read_regular(directory / file, MAX_SCRIPT))
                if not isinstance(obj, dict):
                    continue
                deps = set((obj.get('dependencies') or {}).keys()) | set((obj.get('devDependencies') or {}).keys())
                if 'electron' in deps:
                    add('Electron', 85, 'Electron dependency in package.json')
                if '@tauri-apps/api' in deps:
                    add('Tauri', 85, 'Tauri API dependency')
                if '@neutralinojs/lib' in deps:
                    add('Neutralinojs', 85, 'Neutralino API dependency')
                if 'nw' in deps:
                    add('NW.js', 85, 'NW.js dependency')
            except (ValueError, TypeError, AttributeError):
                pass
    inspect_args(args)
    # A specific framework beats a generic embedded web engine; conflicting strong framework evidence is ambiguous.
    specific = {k:v for k,v in scores.items() if k != 'WebView'}
    # CEF may be an engine inside a specific framework (e.g. Tauri); prefer the framework.
    if any(specific.get(k, 0) >= 85 for k in ('Tauri', 'Wails', 'Neutralinojs')):
        specific.pop('CEF', None)
    candidates = specific or scores
    ranked = sorted(candidates, key=lambda k: (-candidates[k], k))
    if not ranked or (len(ranked) > 1 and candidates[ranked[0]] >= 85 and candidates[ranked[1]] >= 85 and abs(candidates[ranked[0]] - candidates[ranked[1]]) <= 8):
        return {'runtime':'Unknown','confidence':'unknown','evidence':[], 'warnings': list(dict.fromkeys(warnings + (['Conflicting framework evidence'] if ranked else []))), 'strategy':'manual'}
    runtime = ranked[0]
    score = candidates[runtime]
    strategy = 'chromium-flags' if runtime in ('Electron','NW.js','PWA') and score >= 90 else 'review-env-or-tun'
    return {'runtime':runtime,'confidence':'high' if score >= 90 else 'medium' if score >= 65 else 'low', 'evidence':evidence[runtime], 'warnings':list(dict.fromkeys(warnings)), 'strategy':strategy}
