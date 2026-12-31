//! Pure-Rust per-app launcher backed by Rust Core IPC v9 endpoints.
//! Safely resolves the real `.desktop` entry (skipping legacy `proxyctl` wrappers),
//! clears conflicting proxy env vars, sets owner-only loopback SOCKS5 settings
//! (plus Chromium/Electron flags when appropriate), and spawns detached without a shell.
use crate::dto::ErrorResponse;
use roxiproxy_core::paths::AppPaths;
use serde::Serialize;
use std::{
    fs,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
};

const PROXY_ENV_KEYS: [&str; 6] = [
    "ALL_PROXY",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
    "SOCKS_PROXY",
];
const PROXY_VALUE_FLAGS: [&str; 3] = ["--proxy-server", "--proxy-pac-url", "--proxy-bypass-list"];
const PROXY_SWITCHES: [&str; 4] = [
    "--no-proxy-server",
    "--proxy-auto-detect",
    "--enable-quic",
    "--disable-quic",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppLaunchReport {
    pub application_id: String,
    pub profile_id: String,
    pub revision: u64,
    pub instance_id: String,
    pub port: u16,
    pub pid: u32,
    pub executable: String,
    pub electron_flags_applied: bool,
    pub endpoint_reused: bool,
    pub backend: &'static str,
}

fn err(code: &'static str, message: impl Into<String>) -> ErrorResponse {
    ErrorResponse {
        code,
        message: message.into(),
    }
}

fn normalize_desktop_filename(app_id: &str) -> Result<String, ErrorResponse> {
    let raw = app_id.strip_prefix("desktop:").unwrap_or(app_id);
    if raw.is_empty()
        || raw.len() > 200
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains("..")
        || !raw.ends_with(".desktop")
    {
        return Err(err("INVALID_APPLICATION", "Invalid desktop application ID"));
    }
    Ok(raw.to_owned())
}

fn find_exec_line(content: &str) -> Option<String> {
    let mut in_entry = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if in_entry && let Some(val) = trimmed.strip_prefix("Exec=") {
            return Some(val.trim().to_owned());
        }
    }
    None
}

fn resolve_desktop_exec(paths: &AppPaths, filename: &str) -> Result<String, ErrorResponse> {
    let user_path = paths
        .data_dir()
        .parent()
        .map(|d| d.join("applications").join(filename));
    let sys_path = Path::new("/usr/share/applications").join(filename);
    let mut candidates = Vec::new();
    if let Some(p) = user_path {
        candidates.push(p);
    }
    candidates.push(sys_path);

    for path in candidates {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let Some(exec) = find_exec_line(&content) else {
            continue;
        };
        if exec.contains("roxiproxy") && exec.contains("app-launch") {
            continue;
        }
        if exec.contains("proxyctl") {
            if let Some(unwrapped) = super::app_launcher::unwrap_legacy_desktop(&content)
                && let Some(clean_exec) = find_exec_line(&unwrapped)
                && !clean_exec.contains("antigravity-smart-launcher.sh")
            {
                return Ok(clean_exec);
            }
            continue;
        }
        return Ok(exec);
    }
    if let Some(prev) = super::app_launcher::stored_unwrapped_desktop(paths, filename)
        && let Some(exec) = find_exec_line(&prev)
        && !exec.contains("proxyctl")
        && !exec.contains("roxiproxy")
    {
        return Ok(exec);
    }
    Err(err(
        "APPLICATION_NOT_FOUND",
        "Could not find an unwrapped .desktop launcher for this application",
    ))
}

fn tokenize_exec(exec: &str) -> Result<Vec<String>, ErrorResponse> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;
    for ch in exec.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        match quote {
            Some(q) if ch == q => quote = None,
            Some('"') if ch == '\\' => escape = true,
            Some(_) => cur.push(ch),
            None if ch == '\\' => escape = true,
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if escape || quote.is_some() {
        return Err(err(
            "INVALID_DESKTOP_EXEC",
            "Malformed Exec= line in desktop entry",
        ));
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    // Strip desktop field codes cleanly.
    tokens.retain(|t| !matches!(t.as_str(), "%f" | "%F" | "%u" | "%U" | "%i" | "%c" | "%k"));
    if tokens.is_empty() {
        return Err(err("INVALID_DESKTOP_EXEC", "Desktop entry Exec= is empty"));
    }
    Ok(tokens)
}

fn split_env_prefix(tokens: Vec<String>) -> (Vec<(String, String)>, Vec<String>) {
    if tokens
        .first()
        .is_none_or(|t| Path::new(t).file_name().and_then(|n| n.to_str()) != Some("env"))
    {
        return (Vec::new(), tokens);
    }
    let mut idx = 1;
    if tokens.get(idx).map(String::as_str) == Some("--") {
        idx += 1;
    }
    let mut envs = Vec::new();
    while let Some(tok) = tokens.get(idx) {
        let Some((k, v)) = tok.split_once('=') else {
            break;
        };
        if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            if !PROXY_ENV_KEYS.iter().any(|p| p.eq_ignore_ascii_case(k)) {
                envs.push((k.to_owned(), v.to_owned()));
            }
            idx += 1;
        } else {
            break;
        }
    }
    (envs, tokens[idx..].to_vec())
}

fn looks_like_electron(exe: &str) -> bool {
    let lower = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(exe)
        .to_ascii_lowercase();
    [
        "antigravity",
        "chatgpt",
        "chromium",
        "google-chrome",
        "chrome",
        "brave",
        "electron",
        "code",
        "t3code",
        "discord",
        "slack",
        "obsidian",
        "spotify",
        "vesktop",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn strip_electron_proxy_flags(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            out.extend_from_slice(&args[i..]);
            break;
        }
        if PROXY_VALUE_FLAGS.contains(&a.as_str()) {
            i += 2;
            continue;
        }
        let is_value_eq = PROXY_VALUE_FLAGS
            .iter()
            .any(|p| a.starts_with(p) && a.as_bytes().get(p.len()) == Some(&b'='));
        if !is_value_eq && !PROXY_SWITCHES.contains(&a.as_str()) {
            out.push(a.clone());
        }
        i += 1;
    }
    out
}

fn resolve_policy_from_store(
    paths: &AppPaths,
    app_id: &str,
) -> Result<(String, u64), ErrorResponse> {
    use roxiproxy_core::providers::{models::ApplicationMode, repositories::SqliteProfiles};
    let store = SqliteProfiles::open_existing(paths.data_dir()).map_err(|_| {
        err(
            "PROFILE_STORE_UNAVAILABLE",
            "Cannot open Rust Core profile store to resolve application policy",
        )
    })?;
    let apps = store.list_saved_applications().map_err(|_| {
        err(
            "POLICY_READ_FAILED",
            "Cannot read saved application policies from Rust Core",
        )
    })?;
    let Some(app) = apps.into_iter().find(|a| a.id.as_str() == app_id) else {
        return Err(err(
            "APPLICATION_POLICY_NOT_FOUND",
            "No saved Rust Core policy exists for this application",
        ));
    };
    if let Some(policy) = app.policy {
        if matches!(policy.mode, ApplicationMode::Direct) {
            return Err(err(
                "DIRECT_POLICY_BLOCKED",
                "Application policy is set to Direct; refusing to launch through a proxy wrapper",
            ));
        }
        if let (Some(pid), Some(rev)) = (policy.profile_id, policy.profile_revision) {
            return Ok((pid.as_str().to_owned(), rev));
        }
    }
    if let Some(group_id) = app.group_id {
        let group_policies = store.list_application_group_policies().map_err(|_| {
            err(
                "POLICY_READ_FAILED",
                "Cannot read application group policies from Rust Core",
            )
        })?;
        if let Some(gp) = group_policies.into_iter().find(|g| g.group_id == group_id) {
            if matches!(gp.policy.mode, ApplicationMode::Direct) {
                return Err(err(
                    "DIRECT_POLICY_BLOCKED",
                    "Application group policy is set to Direct; refusing to launch through a proxy wrapper",
                ));
            }
            if let (Some(pid), Some(rev)) = (gp.policy.profile_id, gp.policy.profile_revision) {
                return Ok((pid.as_str().to_owned(), rev));
            }
        }
    }
    Err(err(
        "NO_POLICY_CONFIGURED",
        "Neither the application nor its group has an assigned Core connection",
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn launch(
    paths: &AppPaths,
    app_id: &str,
    profile_id: Option<&str>,
    revision: Option<u64>,
    follow_policy: bool,
    electron_mode: &str,
    consent: bool,
    extra_args: &[String],
) -> Result<AppLaunchReport, ErrorResponse> {
    if !consent {
        return Err(err(
            "CONSENT_REQUIRED",
            "Explicit consent is required to launch an application via Rust Core",
        ));
    }
    let electron_opt = match electron_mode {
        "auto" => None,
        "true" => Some(true),
        "false" => Some(false),
        _ => {
            return Err(err(
                "INVALID_MODE",
                "electron mode must be auto, true, or false",
            ));
        }
    };
    let filename = normalize_desktop_filename(app_id)?;
    let (resolved_profile, resolved_revision) = if follow_policy {
        resolve_policy_from_store(paths, &format!("desktop:{filename}"))?
    } else {
        match (profile_id, revision) {
            (Some(pid), Some(rev)) if rev > 0 => (pid.to_owned(), rev),
            _ => {
                return Err(err(
                    "INVALID_ARGUMENTS",
                    "Provide either --follow-policy or both --profile and --revision",
                ));
            }
        }
    };
    let exec_line = resolve_desktop_exec(paths, &filename)?;
    let tokens = tokenize_exec(&exec_line)?;
    let (extra_env, mut argv) = split_env_prefix(tokens);
    if argv.is_empty() {
        return Err(err(
            "INVALID_DESKTOP_EXEC",
            "Desktop entry has no executable",
        ));
    }
    let exe = argv.remove(0);
    argv.extend(extra_args.iter().cloned());

    let use_electron = electron_opt.unwrap_or_else(|| looks_like_electron(&exe));
    let endpoint =
        super::profile_endpoint::start(paths, &resolved_profile, resolved_revision, true).await?;
    // Every Core endpoint serves mixed HTTP CONNECT + SOCKS5 on loopback.
    // Using `http://` ensures clients like Codex CLI (which send HTTP CONNECT)
    // and Electron/Node/curl all tunnel cleanly with remote DNS resolution.
    let proxy_url = format!("http://127.0.0.1:{}", endpoint.port);

    let mut cmd = Command::new(&exe);
    // Remove any conflicting inherited proxy variables first.
    for (k, _) in std::env::vars() {
        if PROXY_ENV_KEYS.iter().any(|p| p.eq_ignore_ascii_case(&k)) {
            cmd.env_remove(&k);
        }
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    for key in [
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
    ] {
        cmd.env(key, &proxy_url);
    }
    cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
    cmd.env("no_proxy", "localhost,127.0.0.1,::1");

    if use_electron {
        let mut flags = vec![
            format!("--proxy-server=http://127.0.0.1:{}", endpoint.port),
            "--disable-quic".to_owned(),
        ];
        flags.extend(strip_electron_proxy_flags(&argv));
        cmd.args(flags);
    } else {
        cmd.args(argv);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);

    let child = cmd
        .spawn()
        .map_err(|_| err("LAUNCH_FAILED", format!("Failed to launch {exe}")))?;
    let pid = child.id();
    drop(child);

    Ok(AppLaunchReport {
        application_id: format!("desktop:{filename}"),
        profile_id: endpoint.profile_id,
        revision: endpoint.revision,
        instance_id: endpoint.instance_id,
        port: endpoint.port,
        pid,
        executable: exe,
        electron_flags_applied: use_electron,
        endpoint_reused: endpoint.reused,
        backend: "rust_core",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_and_strip_flags_are_safe() {
        let toks = tokenize_exec("env CODEX_CLI_PATH=/usr/lib/codex \"/usr/bin/chatgpt\" --foo %U")
            .ok()
            .unwrap();
        let (envs, rest) = split_env_prefix(toks);
        assert_eq!(
            envs,
            vec![("CODEX_CLI_PATH".to_owned(), "/usr/lib/codex".to_owned())]
        );
        assert_eq!(rest, vec!["/usr/bin/chatgpt", "--foo"]);
        let cleaned = strip_electron_proxy_flags(&[
            "--proxy-server=http://bad".into(),
            "--disable-quic".into(),
            "--user-data-dir=/tmp/a".into(),
        ]);
        assert_eq!(cleaned, vec!["--user-data-dir=/tmp/a"]);
        assert!(looks_like_electron("/usr/bin/chatgpt"));
        assert!(!looks_like_electron("/usr/bin/curl"));
        assert!(normalize_desktop_filename("../evil.desktop").is_err());
        assert_eq!(
            normalize_desktop_filename("desktop:chatgpt.desktop").ok(),
            Some("chatgpt.desktop".to_owned())
        );
        let legacy = "[Desktop Entry]\nName=T3 Code\nExec=\"/home/u/.config/omarchy/plugins/jamasb.app-proxy/proxyctl\" default-run t3code.desktop \"/home/u/T3-Code.AppImage\" %U\n";
        let unwrapped = crate::actions::app_launcher::unwrap_legacy_desktop(legacy).unwrap();
        assert_eq!(
            find_exec_line(&unwrapped).as_deref(),
            Some("\"/home/u/T3-Code.AppImage\" %U")
        );
    }
}
