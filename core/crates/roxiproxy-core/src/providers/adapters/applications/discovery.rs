use crate::providers::{
    dto::{ApplicationEntryPaths, DiscoveredApplication, RuntimeDetection},
    errors::ProviderError,
    models::{ApplicationRuntime, MAX_APPLICATIONS, RuntimeConfidence},
};
use ring::digest::{SHA256, digest};
use std::{
    collections::{BTreeMap, HashSet},
    env, fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const MAX_DESKTOP_BYTES: usize = 128 * 1024;
const MAX_BINARY_BYTES: usize = 32 * 1024 * 1024;
const MAX_SCRIPT_BYTES: usize = 128 * 1024;
const MAX_DESKTOP_FILES: usize = 2048;
const MAX_USER_BINARIES: usize = 512;
const MAX_DEPTH: usize = 8;
pub(super) const BROWSERS: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "google-chrome-beta",
    "chromium",
    "chromium-browser",
    "chrome",
    "brave",
    "brave-browser",
    "brave-browser-stable",
    "microsoft-edge",
    "microsoft-edge-stable",
    "vivaldi",
    "vivaldi-stable",
];
fn read_regular(path: &Path, limit: usize) -> Vec<u8> {
    use rustix::fs::{Mode, OFlags, open};
    let Ok(fd) = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return Vec::new();
    };
    let file = fs::File::from(fd);
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= limit as u64)
    {
        return Vec::new();
    }
    let mut data = Vec::new();
    if file.take(limit as u64 + 1).read_to_end(&mut data).is_err() || data.len() > limit {
        return Vec::new();
    }
    data
}
fn is_executable(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}
fn resolve_executable(value: &str) -> Option<PathBuf> {
    if value.is_empty() || value.starts_with('-') || value.starts_with('%') || value.contains('$') {
        return None;
    }
    if value.contains('/') {
        let p = PathBuf::from(value);
        return p
            .is_absolute()
            .then(|| fs::canonicalize(p).ok())
            .flatten()
            .filter(|p| is_executable(p));
    }
    env::var_os("PATH")?
        .to_string_lossy()
        .split(':')
        .filter(|p| !p.is_empty())
        .map(|p| Path::new(p).join(value))
        .find_map(|p| fs::canonicalize(p).ok().filter(|p| is_executable(p)))
}
fn parse_entry(raw: &[u8]) -> Option<(String, String, String, String, Vec<String>)> {
    if raw.len() > MAX_DESKTOP_BYTES {
        return None;
    }
    let text = std::str::from_utf8(raw).ok()?;
    let main = text.split("[Desktop Entry]").nth(1)?.split("\n[").next()?;
    let mut fields = BTreeMap::new();
    for line in main.lines() {
        if let Some((k, v)) = line.split_once('=') {
            fields.insert(k.trim(), v.trim());
        }
    }
    if fields.get("Type").is_some_and(|v| *v != "Application")
        || fields
            .get("Hidden")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        || fields
            .get("NoDisplay")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        return None;
    }
    let name = fields.get("Name")?.to_string();
    let exec = fields.get("Exec")?.to_string();
    let tokens = shlex::split(&exec)?;
    if tokens.is_empty() || tokens.len() > 128 {
        return None;
    }
    let argv = tokens
        .into_iter()
        .filter_map(|v| {
            if matches!(v.as_str(), "%f" | "%F" | "%u" | "%U" | "%i" | "%c" | "%k") {
                return None;
            }
            if v.starts_with('%') && v.len() == 2 {
                return None;
            }
            Some(v.replace("%%", "%"))
        })
        .collect::<Vec<_>>();
    if argv.is_empty() {
        return None;
    }
    let comment = fields
        .get("Comment")
        .copied()
        .unwrap_or("")
        .chars()
        .take(500)
        .collect::<String>();
    let icon = fields
        .get("Icon")
        .copied()
        .filter(|v| {
            !v.is_empty()
                && v.len() <= 4096
                && (v.starts_with('/')
                    || v.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '@')
                    }))
        })
        .unwrap_or("application-x-executable")
        .to_string();
    Some((name, comment, icon, exec, argv))
}
fn unwrapped(argv: &[String]) -> Vec<String> {
    if argv
        .first()
        .is_some_and(|v| Path::new(v).file_name().is_some_and(|n| n == "env"))
    {
        let mut index = 1;
        while index < argv.len() && (argv[index].contains('=') && !argv[index].starts_with('=')) {
            index += 1
        }
        if index < argv.len() && argv[index] == "--" {
            index += 1
        }
        return argv[index..].to_vec();
    }
    argv.to_vec()
}
pub(super) fn source_for(argv: &[String]) -> String {
    let args = unwrapped(argv);
    match args
        .first()
        .map(|v| {
            Path::new(v)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase()
        })
        .as_deref()
    {
        Some("flatpak") if args.get(1).is_some_and(|v| v == "run") => "flatpak".into(),
        Some("snap") if args.get(1).is_some_and(|v| v == "run") => "snap".into(),
        Some("omarchy-launch-webapp" | "omarchy-launch-web-app") => "pwa".into(),
        Some(v) if v.ends_with(".appimage") => "appimage".into(),
        _ => {
            if args.iter().any(|v| {
                v.starts_with("--app-id=")
                    || v == "--app-id"
                    || v.starts_with("--app=")
                    || v == "--app"
            }) {
                "pwa".into()
            } else {
                "desktop".into()
            }
        }
    }
}
pub(super) fn runtime(argv: &[String], exe: Option<&Path>, source: &str) -> RuntimeDetection {
    let args = unwrapped(argv);
    let name = args
        .first()
        .and_then(|v| Path::new(v).file_name())
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let mut found: Vec<(ApplicationRuntime, u8, &'static str)> = Vec::new();
    let mut warnings = Vec::new();
    if source == "pwa"
        || BROWSERS.contains(&name.as_str())
            && args.iter().any(|a| {
                a.starts_with("--app-id=")
                    || a == "--app-id"
                    || a.starts_with("--app=")
                    || a == "--app"
            })
    {
        let score = if args
            .iter()
            .any(|a| a.starts_with("--app-id=") || a == "--app-id")
        {
            98
        } else {
            70
        };
        found.push((ApplicationRuntime::Pwa, score, "Browser app launcher"));
    }
    if name.starts_with("electron") {
        found.push((ApplicationRuntime::Electron, 98, "Electron executable"));
    }
    let mut files = Vec::new();
    if let Some(exe) = exe {
        files.push(exe.to_path_buf());
    }
    if let Some(exe) = exe
        && let Some(parent) = exe.parent()
    {
        files.push(parent.join("resources/app.asar"));
        files.push(parent.join("resources/app/package.json"));
        files.push(parent.join("package.json"));
    }
    for arg in args.iter().skip(1) {
        if arg.ends_with("/app.asar") && Path::new(arg).is_file() {
            found.push((
                ApplicationRuntime::Electron,
                95,
                "Explicit app.asar resource",
            ));
        }
    }
    let mut binary = Vec::new();
    if let Some(exe) = exe {
        let data = read_regular(exe, MAX_SCRIPT_BYTES);
        if data.starts_with(b"#!") {
            let script = String::from_utf8_lossy(&data);
            if script.contains("ELECTRON_FORCE_IS_PACKAGED")
                || script.contains("ELECTRON_IS_DEV")
                || script.contains("ELECTRON_OZONE_PLATFORM_HINT")
            {
                found.push((
                    ApplicationRuntime::Electron,
                    75,
                    "Electron wrapper environment",
                ));
            }
            if !script
                .lines()
                .any(|line| line.trim_start().starts_with("exec ") && line.contains("$@"))
            {
                warnings.push("Wrapper argument forwarding not established".into());
            }
            for line in script
                .lines()
                .filter(|line| line.trim_start().starts_with("exec "))
                .take(8)
            {
                if let Some(tokens) = shlex::split(line.trim().strip_prefix("exec ").unwrap_or(""))
                    && let Some(target) = tokens.first().and_then(|v| resolve_executable(v))
                {
                    files.push(target);
                }
            }
        } else {
            let data = read_regular(exe, MAX_BINARY_BYTES);
            if data.len() >= 4 && data.starts_with(b"\x7fELF") {
                binary = data;
            }
        }
    }
    for path in files {
        if path.file_name().is_some_and(|n| n == "app.asar") && path.is_file() {
            found.push((
                ApplicationRuntime::Electron,
                98,
                "app.asar beside executable",
            ));
        }
        if path.file_name().is_some_and(|n| n == "package.json")
            && let Ok(value) =
                serde_json::from_slice::<serde_json::Value>(&read_regular(&path, MAX_SCRIPT_BYTES))
        {
            let deps = value
                .get("dependencies")
                .and_then(|v| v.as_object())
                .into_iter()
                .flatten()
                .chain(
                    value
                        .get("devDependencies")
                        .and_then(|v| v.as_object())
                        .into_iter()
                        .flatten(),
                )
                .map(|(k, _)| k.as_str())
                .collect::<HashSet<_>>();
            if deps.contains("electron") {
                found.push((
                    ApplicationRuntime::Electron,
                    85,
                    "Electron package dependency",
                ));
            }
            if deps.contains("@tauri-apps/api") {
                found.push((ApplicationRuntime::Tauri, 85, "Tauri API dependency"));
            }
            if deps.contains("@neutralinojs/lib") {
                found.push((
                    ApplicationRuntime::Neutralinojs,
                    85,
                    "Neutralino API dependency",
                ));
            }
            if deps.contains("nw") {
                found.push((ApplicationRuntime::Nwjs, 85, "NW.js dependency"));
            }
        }
    }
    if binary.is_empty()
        && let Some(exe) = exe
    {
        binary = read_regular(exe, MAX_BINARY_BYTES);
    }
    if !binary.is_empty() {
        if binary
            .windows(b"github.com/wailsapp/wails/v2".len())
            .any(|w| w == b"github.com/wailsapp/wails/v2")
        {
            found.push((ApplicationRuntime::Wails, 97, "Wails Go module signature"));
        }
        let tauri = [
            b"tauri_runtime".as_slice(),
            b"tauri-runtime",
            b"tauri::",
            b"__TAURI_INTERNALS__",
            b"tauri-plugin-",
            b"tauri://",
        ]
        .iter()
        .filter(|m| binary.windows(m.len()).any(|w| w == **m))
        .count();
        if tauri >= 2 {
            found.push((
                ApplicationRuntime::Tauri,
                96,
                "Multiple Tauri runtime signatures",
            ));
        } else if tauri == 1 {
            found.push((
                ApplicationRuntime::Tauri,
                65,
                "Single Tauri runtime signature",
            ));
        }
        if binary
            .windows(b"Neutralino".len())
            .any(|w| w == b"Neutralino")
            && [
                b"resources.neu".as_slice(),
                b"neutralino.config.json",
                b"NL_OS",
                b"neutralinojs",
            ]
            .iter()
            .any(|m| binary.windows(m.len()).any(|w| w == *m))
        {
            found.push((
                ApplicationRuntime::Neutralinojs,
                94,
                "Neutralino runtime signatures",
            ));
        }
        if binary.windows(b"libnw.so".len()).any(|w| w == b"libnw.so")
            || (binary.windows(b"nw::".len()).any(|w| w == b"nw::")
                && binary
                    .windows(b"node-webkit".len())
                    .any(|w| w == b"node-webkit"))
        {
            found.push((ApplicationRuntime::Nwjs, 95, "NW.js binary signature"));
        }
        if binary
            .windows(b"libcef.so".len())
            .any(|w| w == b"libcef.so")
        {
            found.push((ApplicationRuntime::Cef, 90, "CEF library reference"));
        }
        if [
            b"libwebkit2gtk-".as_slice(),
            b"libwebkitgtk-",
            b"libQt6WebEngineCore.so",
            b"libQt5WebEngineCore.so",
            b"libQt6WebView.so",
            b"libQt5WebView.so",
        ]
        .iter()
        .any(|m| binary.windows(m.len()).any(|w| w == *m))
        {
            found.push((
                ApplicationRuntime::WebView,
                78,
                "WebView/WebEngine library reference",
            ));
        }
        if binary
            .windows(b"ELECTRON_RUN_AS_NODE".len())
            .any(|w| w == b"ELECTRON_RUN_AS_NODE")
            && (binary.windows(b"Electron".len()).any(|w| w == b"Electron")
                || binary
                    .windows(b"electron/js2c".len())
                    .any(|w| w == b"electron/js2c"))
        {
            found.push((
                ApplicationRuntime::Electron,
                95,
                "Electron binary signature",
            ));
        }
    }
    found.sort_by_key(|(runtime, score, _)| (std::cmp::Reverse(*score), runtime.as_str()));
    let mut unique = Vec::new();
    for item in found {
        if !unique
            .iter()
            .any(|(r, _, _): &(ApplicationRuntime, u8, &'static str)| *r == item.0)
        {
            unique.push(item);
        }
    }
    let specific = unique
        .iter()
        .filter(|(r, _, _)| *r != ApplicationRuntime::WebView)
        .cloned()
        .collect::<Vec<_>>();
    let candidates = if specific.is_empty() {
        unique
    } else {
        specific
    };
    let ambiguous = candidates.len() > 1
        && candidates[0].1 >= 85
        && candidates[1].1 >= 85
        && candidates[0].1.abs_diff(candidates[1].1) <= 8;
    let (runtime, confidence, evidence) = if candidates.is_empty() {
        (
            if exe.is_some() {
                ApplicationRuntime::Native
            } else {
                ApplicationRuntime::Unknown
            },
            if exe.is_some() {
                RuntimeConfidence::Low
            } else {
                RuntimeConfidence::Unknown
            },
            Vec::new(),
        )
    } else if ambiguous {
        warnings.push("Conflicting framework evidence".into());
        (
            ApplicationRuntime::Unknown,
            RuntimeConfidence::Unknown,
            Vec::new(),
        )
    } else {
        let (r, s, e) = candidates[0];
        (
            r,
            if s >= 90 {
                RuntimeConfidence::High
            } else if s >= 65 {
                RuntimeConfidence::Medium
            } else {
                RuntimeConfidence::Low
            },
            vec![e.to_string()],
        )
    };
    if runtime == ApplicationRuntime::Unknown {
        warnings.push("Runtime not established by static inspection".into());
    }
    let strategy = if matches!(
        runtime,
        ApplicationRuntime::Electron | ApplicationRuntime::Nwjs | ApplicationRuntime::Pwa
    ) && confidence == RuntimeConfidence::High
    {
        "chromium_flags"
    } else if exe.is_some() {
        "environment"
    } else {
        "manual"
    };
    RuntimeDetection {
        runtime,
        confidence,
        evidence,
        warnings,
        strategy,
    }
}
pub(super) fn desktop_key(root: &Path, path: &Path) -> Option<String> {
    let rel = path
        .strip_prefix(root)
        .ok()?
        .to_string_lossy()
        .replace('/', "-");
    if rel.len() > 480
        || !rel.ends_with(".desktop")
        || !rel
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return None;
    }
    Some(format!("desktop:{rel}"))
}
pub(super) fn walk_desktops(root: &Path, dir: &Path, depth: usize, files: &mut Vec<PathBuf>) {
    if depth > MAX_DEPTH || files.len() >= MAX_DESKTOP_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if files.len() >= MAX_DESKTOP_FILES {
            break;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_desktops(root, &path, depth + 1, files);
        } else if meta.is_file()
            && path.extension().is_some_and(|e| e == "desktop")
            && path.starts_with(root)
        {
            files.push(path);
        }
    }
}
fn unscanned_runtime() -> RuntimeDetection {
    RuntimeDetection {
        runtime: ApplicationRuntime::Unknown,
        confidence: RuntimeConfidence::Unknown,
        evidence: Vec::new(),
        warnings: Vec::new(),
        strategy: "manual",
    }
}
fn desktop_app(path: &Path, id: String) -> Option<DiscoveredApplication> {
    desktop_app_inner(path, id, true)
}
fn desktop_app_inner(path: &Path, id: String, scan_runtime: bool) -> Option<DiscoveredApplication> {
    let raw = read_regular(path, MAX_DESKTOP_BYTES);
    let (name, description, icon, _exec, argv) = parse_entry(&raw)?;
    let source = source_for(&argv);
    let args = unwrapped(&argv);
    let executable = args.first().and_then(|v| resolve_executable(v));
    let detection = if scan_runtime {
        runtime(&argv, executable.as_deref(), &source)
    } else {
        unscanned_runtime()
    };
    Some(DiscoveredApplication {
        id,
        label: name,
        description,
        icon,
        source,
        desktop_file: Some(path.to_string_lossy().into_owned()),
        executable: executable.map(|p| p.to_string_lossy().into_owned()),
        argv,
        runtime: detection,
        running_processes: Vec::new(),
    })
}
fn stable_executable_id(path: &Path) -> String {
    let hash = digest(&SHA256, path.to_string_lossy().as_bytes());
    format!("exec:{}", hex::encode(&hash.as_ref()[..16]))
}
pub(super) fn user_executables(home: &Path, wanted: Option<&str>) -> Vec<DiscoveredApplication> {
    user_executables_inner(home, wanted, true)
}
fn user_executables_inner(
    home: &Path,
    wanted: Option<&str>,
    scan_runtime: bool,
) -> Vec<DiscoveredApplication> {
    let mut output = Vec::new();
    let mut seen = HashSet::new();
    for dir in [
        home.join(".local/bin"),
        home.join("Applications"),
        home.join("Downloads"),
    ]
    .iter()
    {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if seen.len() >= MAX_USER_BINARIES {
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || !is_executable(&path) {
                continue;
            }
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let appimage = name.to_ascii_lowercase().ends_with(".appimage");
            if !appimage && dir.file_name().is_some_and(|n| n == "Downloads") {
                continue;
            }
            let Ok(real) = fs::canonicalize(&path) else {
                continue;
            };
            if !seen.insert(real.clone()) {
                continue;
            }
            let id = stable_executable_id(&real);
            if wanted.is_some_and(|wanted| wanted != id) {
                continue;
            }
            let argv = vec![real.to_string_lossy().into_owned()];
            let source = if appimage {
                "appimage"
            } else {
                "user-executable"
            }
            .to_string();
            let detection = if scan_runtime {
                runtime(&argv, Some(&real), &source)
            } else {
                unscanned_runtime()
            };
            output.push(DiscoveredApplication {
                id,
                label: real
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                description: String::new(),
                icon: "application-x-executable".into(),
                source,
                desktop_file: None,
                executable: Some(real.to_string_lossy().into_owned()),
                argv,
                runtime: detection,
                running_processes: Vec::new(),
            });
        }
    }
    output
}
pub fn discover_from_directories(
    home: &Path,
    roots: &[PathBuf],
) -> Result<Vec<DiscoveredApplication>, ProviderError> {
    discover_from_directories_inner(home, roots, true)
}
fn discover_from_directories_inner(
    home: &Path,
    roots: &[PathBuf],
    scan_runtime: bool,
) -> Result<Vec<DiscoveredApplication>, ProviderError> {
    let mut seen = HashSet::new();
    let mut apps = Vec::new();
    for root in roots {
        let mut files = Vec::new();
        walk_desktops(root, root, 0, &mut files);
        files.sort();
        for path in files {
            let Some(id) = desktop_key(root, &path) else {
                continue;
            };
            if !seen.insert(id.clone()) {
                continue;
            }
            if let Some(app) = desktop_app_inner(&path, id, scan_runtime) {
                apps.push(app)
            }
            if apps.len() >= MAX_APPLICATIONS {
                break;
            }
        }
    }
    apps.extend(user_executables_inner(home, None, scan_runtime));
    apps.sort_by(|a, b| {
        a.label
            .to_lowercase()
            .cmp(&b.label.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    apps.truncate(MAX_APPLICATIONS);
    Ok(apps)
}
pub fn discover_applications() -> Result<Vec<DiscoveredApplication>, ProviderError> {
    discover_applications_inner(true)
}
/// Fast desktop/user-executable discovery that skips 32 MiB ELF runtime scanning.
pub fn discover_applications_fast() -> Result<Vec<DiscoveredApplication>, ProviderError> {
    discover_applications_inner(false)
}
fn discover_applications_inner(
    scan_runtime: bool,
) -> Result<Vec<DiscoveredApplication>, ProviderError> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(ProviderError::InvalidField("home"))?;
    let data_home = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".local/share"));
    discover_from_directories_inner(&home, &desktop_roots(&home, &data_home), scan_runtime)
}

fn desktop_entry_paths(path: &Path) -> Option<ApplicationEntryPaths> {
    let raw = read_regular(path, MAX_DESKTOP_BYTES);
    let (_name, _description, _icon, _exec, argv) = parse_entry(&raw)?;
    let args = unwrapped(&argv);
    let executable = args.first().and_then(|v| resolve_executable(v));
    Some(ApplicationEntryPaths {
        desktop_file: Some(path.to_string_lossy().into_owned()),
        executable: executable.map(|p| p.to_string_lossy().into_owned()),
    })
}
fn find_user_executable_path(home: &Path, wanted: &str) -> Option<PathBuf> {
    let mut seen = HashSet::new();
    for dir in [
        home.join(".local/bin"),
        home.join("Applications"),
        home.join("Downloads"),
    ]
    .iter()
    {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if seen.len() >= MAX_USER_BINARIES {
                break;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() || !is_executable(&path) {
                continue;
            }
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let appimage = name.to_ascii_lowercase().ends_with(".appimage");
            if !appimage && dir.file_name().is_some_and(|n| n == "Downloads") {
                continue;
            }
            let Ok(real) = fs::canonicalize(&path) else {
                continue;
            };
            if !seen.insert(real.clone()) {
                continue;
            }
            if stable_executable_id(&real) == wanted {
                return Some(real);
            }
        }
    }
    None
}
/// Lightweight path-only lookup for preflight review and periodic rechecks.
/// Preserves desktop shadowing and `exec:` matching rules without scanning
/// target binaries for runtime classification.
pub fn discover_application_paths_for_review(
    paths: &crate::paths::AppPaths,
    id: &str,
) -> Result<ApplicationEntryPaths, ProviderError> {
    let home = paths
        .bin_dir()
        .parent()
        .and_then(Path::parent)
        .ok_or(ProviderError::InvalidField("home"))?;
    let data_home = paths
        .data_dir()
        .parent()
        .ok_or(ProviderError::InvalidField("data_home"))?;
    if id.starts_with("exec:") {
        let executable = find_user_executable_path(home, id).ok_or(ProviderError::NotFound)?;
        return Ok(ApplicationEntryPaths {
            desktop_file: None,
            executable: Some(executable.to_string_lossy().into_owned()),
        });
    }
    for root in desktop_roots(home, data_home) {
        let mut files = Vec::new();
        walk_desktops(&root, &root, 0, &mut files);
        files.sort();
        for path in files {
            if desktop_key(&root, &path).as_deref() == Some(id) {
                // Even hidden/malformed higher-priority entries shadow the
                // lower-priority source, matching full discovery.
                return desktop_entry_paths(&path).ok_or(ProviderError::NotFound);
            }
        }
    }
    Err(ProviderError::NotFound)
}
/// The review and route adapter must use the same explicit account paths as
/// the repository, rather than silently switching to the ambient HOME.
pub fn discover_application_for_paths(
    paths: &crate::paths::AppPaths,
    id: &str,
) -> Result<DiscoveredApplication, ProviderError> {
    let home = paths
        .bin_dir()
        .parent()
        .and_then(Path::parent)
        .ok_or(ProviderError::InvalidField("home"))?;
    let data_home = paths
        .data_dir()
        .parent()
        .ok_or(ProviderError::InvalidField("data_home"))?;
    if id.starts_with("exec:") {
        return user_executables(home, Some(id))
            .into_iter()
            .find(|app| app.id == id)
            .ok_or(ProviderError::NotFound);
    }
    for root in desktop_roots(home, data_home) {
        let mut files = Vec::new();
        walk_desktops(&root, &root, 0, &mut files);
        files.sort();
        for path in files {
            if desktop_key(&root, &path).as_deref() == Some(id) {
                // Even hidden/malformed higher-priority entries shadow the
                // lower-priority source, matching full discovery.
                return desktop_app(&path, id.to_owned()).ok_or(ProviderError::NotFound);
            }
        }
    }
    Err(ProviderError::NotFound)
}
pub(super) fn desktop_roots(home: &Path, data_home: &Path) -> Vec<PathBuf> {
    let mut roots = vec![data_home.join("applications")];
    let dirs = env::var("XDG_DATA_DIRS").unwrap_or_else(|_| "/usr/local/share:/usr/share".into());
    roots.extend(
        dirs.split(':')
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("applications")),
    );
    roots.extend([
        home.join(".local/share/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ]);
    roots.retain(|p| p.is_dir());
    let mut unique = HashSet::new();
    roots.retain(|p| unique.insert(p.clone()));
    roots
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovers_shadowed_desktop_entries_once_and_never_executes_wrappers() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let low = temp.path().join("system");
        let high = temp.path().join("user");
        fs::create_dir_all(home.join(".local/bin")).unwrap();
        fs::create_dir_all(low.join("applications/sub")).unwrap();
        fs::create_dir_all(high.join("applications/sub")).unwrap();
        let wrapper = home.join(".local/bin/wrapper");
        let sentinel = home.join("executed");
        fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\ntouch {}\nexec /bin/true \"$@\"\n",
                sentinel.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(
            low.join("applications/sub/test.desktop"),
            "[Desktop Entry]\nType=Application\nName=Old\nExec=/bin/true\n",
        )
        .unwrap();
        fs::write(
            high.join("applications/sub/test.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Test\nExec={} %U\n",
                wrapper.display()
            ),
        )
        .unwrap();
        let apps = discover_from_directories(
            &home,
            &[high.join("applications"), low.join("applications")],
        )
        .unwrap();
        let app = apps
            .iter()
            .find(|a| a.id == "desktop:sub-test.desktop")
            .unwrap();
        assert_eq!(app.label, "Test");
        assert_eq!(app.source, "desktop");
        assert!(!sentinel.exists());
    }
    #[test]
    fn runtime_detection_is_static_and_ambiguous_frameworks_fail_closed() {
        let electron = runtime(&["electron".into()], None, "desktop");
        assert_eq!(electron.runtime, ApplicationRuntime::Electron);
        assert_eq!(electron.confidence, RuntimeConfidence::High);
        let pwa = runtime(
            &["chromium".into(), "--app-id=abcdefghijklmnop".into()],
            None,
            "pwa",
        );
        assert_eq!(pwa.runtime, ApplicationRuntime::Pwa);
        let temp = tempfile::tempdir().unwrap();
        let exe = temp.path().join("app");
        fs::write(
            &exe,
            b"\x7fELF\0github.com/wailsapp/wails/v2\0tauri_runtime\0__TAURI_INTERNALS__",
        )
        .unwrap();
        let result = runtime(&[exe.to_string_lossy().into_owned()], Some(&exe), "desktop");
        assert_eq!(result.runtime, ApplicationRuntime::Unknown);
        assert!(result.warnings.iter().any(|w| w.contains("Conflicting")));
    }
    #[test]
    fn review_paths_match_discovery_respect_shadowing_and_find_user_exec() {
        use crate::paths::{AppPaths, XdgEnvironment};
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let data_home = home.join(".local/share");
        let apps_dir = data_home.join("applications");
        let bin_dir = home.join(".local/bin");
        fs::create_dir_all(&apps_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        let exe = bin_dir.join("sample-app");
        fs::write(&exe, b"\x7fELF\0sample-app").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let desktop = apps_dir.join("sample.desktop");
        fs::write(
            &desktop,
            format!(
                "[Desktop Entry]\nType=Application\nName=Sample\nExec={} %U\n",
                exe.display()
            ),
        )
        .unwrap();
        let paths = AppPaths::from_environment(XdgEnvironment {
            home: Some(home.clone()),
            data_home: Some(data_home),
            ..Default::default()
        })
        .unwrap();
        let full = discover_application_for_paths(&paths, "desktop:sample.desktop").unwrap();
        let lite = discover_application_paths_for_review(&paths, "desktop:sample.desktop").unwrap();
        assert_eq!(lite.desktop_file, full.desktop_file);
        assert_eq!(lite.executable, full.executable);

        let real_exe = fs::canonicalize(&exe).unwrap();
        let exec_id = stable_executable_id(&real_exe);
        let exec_lite = discover_application_paths_for_review(&paths, &exec_id).unwrap();
        assert_eq!(exec_lite.desktop_file, None);
        assert_eq!(
            exec_lite.executable.as_deref(),
            Some(real_exe.to_str().unwrap())
        );

        fs::write(
            &desktop,
            "[Desktop Entry]\nType=Application\nName=Hidden\nHidden=true\nExec=/bin/true\n",
        )
        .unwrap();
        assert!(matches!(
            discover_application_paths_for_review(&paths, "desktop:sample.desktop"),
            Err(ProviderError::NotFound)
        ));
    }
}
