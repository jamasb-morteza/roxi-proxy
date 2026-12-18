use super::discovery;
use crate::{
    paths::AppPaths,
    providers::{
        dto::{
            AsarEvidenceDto, InstanceSeparationDto, InterpreterContractDto, LauncherChainHopDto,
            LauncherResolutionReport, ResolutionWarningDto, RuntimeDetection, XdgIdentityDto,
        },
        errors::ProviderError,
        models::{
            ApplicationId, ApplicationRuntime, ArgumentForwarding, EnvVarName, FileIdentityStamp,
            InstanceDiscriminator, InstanceDiscriminatorKind, InvocationKind, LauncherHopKind,
            MAX_FIELD_CODES, MAX_LAUNCHER_CHAIN_HOPS, MAX_SHADOWED_DESKTOP_PATHS,
            MAX_WRAPPER_EXEC_LINES, MAX_WRAPPER_SCRIPT_BYTES, PROXY_ADAPTER_VARS, ResolutionStatus,
            SingleInstanceRisk, XdgSourceTier, compute_instance_fingerprint,
            is_browser_host_executable, is_shared_host_executable, normalize_url_origin,
        },
    },
};
use ring::digest::{SHA256, digest};
use rustix::fs::{Mode, OFlags, open};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

const MAX_DESKTOP_BYTES: usize = 128 * 1024;
const ASAR_HEADER_MAGIC: [u8; 4] = [0x04, 0x00, 0x00, 0x00];
const STANDARD_FIELD_CODES: &[&str] = &["%f", "%F", "%u", "%U", "%i", "%c", "%k"];
const DEPRECATED_FIELD_CODES: &[&str] = &["%d", "%D", "%n", "%N", "%v", "%m"];
const POSIX_SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ash", "ksh"];
const SCRIPT_INTERPRETERS: &[&str] = &[
    "python", "python3", "python2", "node", "nodejs", "ruby", "perl", "pwsh",
];

struct DesktopMetadata {
    stamp: FileIdentityStamp,
    exec_line: String,
    try_exec: Option<String>,
    working_directory: Option<String>,
    startup_wm_class: Option<String>,
    dbus_activatable: bool,
    terminal: bool,
}

#[derive(Default)]
struct WarningCollector {
    seen: HashSet<(&'static str, String)>,
    items: Vec<ResolutionWarningDto>,
    blocked: bool,
    ambiguous: bool,
}

impl WarningCollector {
    fn warn(&mut self, code: &'static str, detail: impl Into<String>) {
        let detail = detail.into();
        if self.seen.insert((code, detail.clone())) {
            self.items.push(ResolutionWarningDto { code, detail });
        }
    }

    fn block(&mut self, code: &'static str, detail: impl Into<String>) {
        self.blocked = true;
        self.warn(code, detail);
    }

    fn ambiguous(&mut self, code: &'static str, detail: impl Into<String>) {
        self.ambiguous = true;
        self.warn(code, detail);
    }
}

fn open_regular_prefix(path: &Path, prefix_bytes: usize) -> Option<(Vec<u8>, FileIdentityStamp)> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = fs::File::from(fd);
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let stamp = FileIdentityStamp::from_metadata(&meta);
    let mut data = Vec::with_capacity(prefix_bytes.min(64));
    if file
        .take(prefix_bytes as u64)
        .read_to_end(&mut data)
        .is_err()
    {
        return None;
    }
    Some((data, stamp))
}

fn open_regular_nofollow(path: &Path, read_limit: usize) -> Option<(Vec<u8>, FileIdentityStamp)> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let file = fs::File::from(fd);
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let stamp = FileIdentityStamp::from_metadata(&meta);
    let cap = read_limit.min(meta.len() as usize);
    let mut data = Vec::with_capacity(cap.min(8192));
    if file
        .take(read_limit as u64 + 1)
        .read_to_end(&mut data)
        .is_err()
        || data.len() > read_limit
    {
        return None;
    }
    Some((data, stamp))
}

fn is_safe_executable(stamp: &FileIdentityStamp) -> bool {
    let euid = rustix::process::geteuid().as_raw();
    stamp.mode & 0o111 != 0 && stamp.mode & 0o6022 == 0 && (stamp.uid == 0 || stamp.uid == euid)
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_executable_in_path(value: &str, path_env: Option<&str>) -> Option<PathBuf> {
    if value.is_empty()
        || value.starts_with('-')
        || value.starts_with('%')
        || value.contains('$')
        || value.contains('\0')
    {
        return None;
    }
    if value.contains('/') {
        let p = PathBuf::from(value);
        return (p.is_absolute() && fs::symlink_metadata(&p).is_ok()).then_some(p);
    }
    let env_path = path_env?;
    env_path
        .split(':')
        .filter(|dir| !dir.is_empty())
        .map(|dir| Path::new(dir).join(value))
        .find(|cand| fs::symlink_metadata(cand).is_ok())
}

fn is_proxy_var_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    PROXY_ADAPTER_VARS.contains(&upper.as_str())
}

fn classify_xdg_tier(home: &Path, root: &Path, root_index: usize) -> XdgSourceTier {
    let s = root.to_string_lossy();
    let user_flatpak = home.join(".local/share/flatpak");
    if root.starts_with(&user_flatpak) || s.contains("/.local/share/flatpak/") {
        XdgSourceTier::FlatpakUser
    } else if s.contains("/flatpak/") {
        XdgSourceTier::FlatpakSystem
    } else if s.contains("/snapd/") {
        XdgSourceTier::Snap
    } else if root_index == 0 {
        XdgSourceTier::UserDataHome
    } else {
        XdgSourceTier::XdgDataDirs
    }
}

fn parse_desktop_metadata(raw: &[u8], stamp: FileIdentityStamp) -> Option<DesktopMetadata> {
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
    let _name = fields.get("Name")?;
    let exec_line = (*fields.get("Exec")?).to_owned();
    Some(DesktopMetadata {
        stamp,
        exec_line,
        try_exec: fields
            .get("TryExec")
            .filter(|v| !v.is_empty())
            .map(|v| (*v).to_owned()),
        working_directory: fields
            .get("Path")
            .filter(|v| !v.is_empty())
            .map(|v| (*v).to_owned()),
        startup_wm_class: fields
            .get("StartupWMClass")
            .filter(|v| !v.is_empty())
            .map(|v| (*v).to_owned()),
        dbus_activatable: fields
            .get("DBusActivatable")
            .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        terminal: fields
            .get("Terminal")
            .is_some_and(|v| v.eq_ignore_ascii_case("true")),
    })
}

fn process_exec_field_codes(
    tokens: Vec<String>,
    warnings: &mut WarningCollector,
) -> (Vec<String>, Vec<String>) {
    let mut field_codes = Vec::new();
    let mut cleaned = Vec::with_capacity(tokens.len());

    for token in tokens {
        let mut rebuilt = String::with_capacity(token.len());
        let chars: Vec<char> = token.chars().collect();
        let mut i = 0;
        let mut token_codes = Vec::new();
        while i < chars.len() {
            if chars[i] == '%' {
                if i + 1 >= chars.len() {
                    warnings.block(
                        "INVALID_FIELD_CODE",
                        "Desktop Exec token ends with bare `%`.",
                    );
                    if field_codes.len() < MAX_FIELD_CODES {
                        field_codes.push("%".to_owned());
                    }
                    i += 1;
                    continue;
                }
                let code_char = chars[i + 1];
                if code_char == '%' {
                    rebuilt.push('%');
                    i += 2;
                    continue;
                }
                let code = format!("%{code_char}");
                if STANDARD_FIELD_CODES.contains(&code.as_str()) {
                    token_codes.push(code);
                } else if DEPRECATED_FIELD_CODES.contains(&code.as_str()) {
                    warnings.warn(
                        "DEPRECATED_FIELD_CODE",
                        format!("Desktop Exec uses deprecated XDG field code `{code}`."),
                    );
                    token_codes.push(code);
                } else {
                    warnings.block(
                        "INVALID_FIELD_CODE",
                        format!("Desktop Exec uses unsupported field code `{code}`."),
                    );
                    token_codes.push(code);
                }
                i += 2;
            } else {
                rebuilt.push(chars[i]);
                i += 1;
            }
        }
        let is_standalone_field_code = !token_codes.is_empty() && rebuilt.is_empty();
        for code in token_codes {
            if field_codes.len() < MAX_FIELD_CODES && !field_codes.contains(&code) {
                field_codes.push(code);
            }
        }
        if !is_standalone_field_code && (!rebuilt.is_empty() || token.is_empty()) {
            cleaned.push(rebuilt);
        }
    }
    (cleaned, field_codes)
}

fn split_desktop_env_tokens<'a>(
    tokens: &'a [String],
    warnings: &mut WarningCollector,
) -> (Vec<String>, Option<(&'a str, &'a [String])>) {
    let mut env_names = Vec::new();
    if tokens.is_empty() {
        warnings.block("UNRESOLVED_EXECUTABLE", "Desktop Exec yielded no tokens.");
        return (env_names, None);
    }
    let first_is_env = Path::new(&tokens[0])
        .file_name()
        .is_some_and(|n| n == "env");
    if !first_is_env {
        return (env_names, Some((&tokens[0], &tokens[1..])));
    }
    let mut idx = 1;
    let mut stopped_at_end_opts = false;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if tok == "--" {
            stopped_at_end_opts = true;
            idx += 1;
            break;
        }
        if tok.starts_with('-') {
            warnings.block(
                "UNSUPPORTED_ENV_PREFIX",
                "Desktop Exec `env` prefix uses an unsupported option flag.",
            );
            return (env_names, None);
        }
        if let Some((name, _val)) = tok.split_once('=') {
            let Ok(var) = EnvVarName::parse(name) else {
                warnings.block(
                    "UNSUPPORTED_ENV_PREFIX",
                    "Desktop Exec `env` prefix contains an invalid variable name.",
                );
                return (env_names, None);
            };
            if !env_names.contains(&var.as_str().to_owned()) {
                env_names.push(var.as_str().to_owned());
            }
            if var.is_watched_runtime_var() || is_proxy_var_name(var.as_str()) {
                warnings.warn(
                    "DESKTOP_ENV_OVERRIDE",
                    format!(
                        "Desktop Exec `env` assigns watched variable `{}`; value redacted.",
                        var.as_str()
                    ),
                );
            }
            idx += 1;
        } else {
            break;
        }
    }
    if !stopped_at_end_opts && idx < tokens.len() && tokens[idx] == "--" {
        idx += 1;
    }
    if idx >= tokens.len() || tokens[idx].is_empty() || tokens[idx].starts_with('-') {
        warnings.block(
            "UNSUPPORTED_ENV_PREFIX",
            "Desktop Exec `env` prefix did not resolve to a runnable program.",
        );
        return (env_names, None);
    }
    (env_names, Some((&tokens[idx], &tokens[idx + 1..])))
}

fn parse_shebang(text: &str) -> Option<String> {
    let first_line = text.lines().next()?.strip_prefix("#!")?.trim();
    if first_line.is_empty() {
        return None;
    }
    let parts = shlex::split(first_line)?;
    if parts.is_empty() {
        return None;
    }
    if Path::new(&parts[0]).file_name().is_some_and(|n| n == "env") {
        parts
            .iter()
            .skip(1)
            .find(|p| !p.starts_with('-') && !p.contains('='))
            .cloned()
    } else {
        Some(parts[0].clone())
    }
}

fn is_posix_shell(interp: &str) -> bool {
    let base = Path::new(interp)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    POSIX_SHELLS.contains(&base.as_str())
}

fn is_script_interpreter(name: &str) -> bool {
    let lower = Path::new(name)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    SCRIPT_INTERPRETERS.contains(&lower.as_str())
        || lower.starts_with("python3.")
        || lower.starts_with("python2.")
}

fn join_shell_continuations(script: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for raw_line in script.lines().skip(1) {
        let trimmed_end = raw_line.trim_end();
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            current.push_str(prefix);
            current.push(' ');
        } else {
            current.push_str(raw_line);
            lines.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn is_safe_self_dir_expr(expr: &str) -> bool {
    let stripped = expr.trim().trim_matches('"').trim();
    matches!(
        stripped,
        "$(dirname \"$0\")"
            | "$(dirname '$0')"
            | "$(dirname $0)"
            | "$(dirname -- \"$0\")"
            | "$(dirname -- '$0')"
            | "$(dirname -- $0)"
            | "$(dirname \"$(readlink -f \"$0\")\")"
            | "$(dirname \"$(readlink -f -- \"$0\")\")"
            | "$(dirname $(readlink -f $0))"
    )
}

fn expand_known_vars(input: &str, vars: &BTreeMap<String, String>) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '{' {
                if let Some(close_rel) = chars[i + 2..].iter().position(|c| *c == '}') {
                    let name: String = chars[i + 2..i + 2 + close_rel].iter().collect();
                    if let Some(val) = vars.get(&name) {
                        out.push_str(val);
                    } else {
                        out.push('$');
                        out.push('{');
                        out.push_str(&name);
                        out.push('}');
                    }
                    i += 3 + close_rel;
                    continue;
                }
            } else if chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_' {
                let mut end = i + 2;
                while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_')
                {
                    end += 1;
                }
                let name: String = chars[i + 1..end].iter().collect();
                if let Some(val) = vars.get(&name) {
                    out.push_str(val);
                } else {
                    out.push('$');
                    out.push_str(&name);
                }
                i = end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn record_wrapper_var(name: &str, var_names: &mut Vec<String>, warnings: &mut WarningCollector) {
    if let Ok(var) = EnvVarName::parse(name) {
        if !var_names.contains(&var.as_str().to_owned()) {
            var_names.push(var.as_str().to_owned());
        }
        if var.is_watched_runtime_var() || is_proxy_var_name(var.as_str()) {
            warnings.warn(
                "WRAPPER_ENV_OVERRIDE",
                format!(
                    "Wrapper shell script modifies watched variable `{}`; value redacted.",
                    var.as_str()
                ),
            );
        }
    }
}

fn detect_hardcoded_proxy_tokens(line: &str, warnings: &mut WarningCollector) {
    for indicator in ["--proxy-server", "--proxy-pac-url"] {
        if line.contains(indicator) {
            warnings.warn(
                "WRAPPER_HARDCODED_PROXY",
                format!("Wrapper sets hardcoded proxy option `{indicator}`; value redacted."),
            );
        }
    }
    for var in [
        "HTTP_PROXY=",
        "http_proxy=",
        "HTTPS_PROXY=",
        "https_proxy=",
        "ALL_PROXY=",
        "all_proxy=",
    ] {
        if line.contains(var) {
            let key = var.trim_end_matches('=');
            warnings.warn(
                "WRAPPER_HARDCODED_PROXY",
                format!("Wrapper assigns hardcoded proxy variable `{key}`; value redacted."),
            );
        }
    }
}

fn check_dynamic_shell_syntax(line: &str, warnings: &mut WarningCollector) {
    let trimmed = line.trim_start();
    if trimmed.starts_with("eval ") || trimmed == "eval" || trimmed.contains("; eval ") {
        warnings.block(
            "WRAPPER_DYNAMIC_SHELL",
            "Wrapper invokes `eval`, which cannot be verified statically.",
        );
    }
    if line.contains('`') {
        warnings.block(
            "WRAPPER_DYNAMIC_SHELL",
            "Wrapper contains backtick command substitution.",
        );
    }
    if let Some((_lhs, rhs)) = trimmed.split_once('=')
        && is_safe_self_dir_expr(rhs)
    {
        return;
    }
    if line.contains("$(") {
        warnings.block(
            "WRAPPER_DYNAMIC_SHELL",
            "Wrapper contains non-whitelisted `$(...)` command substitution.",
        );
    }
}

struct WrapperAnalysis {
    env_var_names: Vec<String>,
    forwarding: ArgumentForwarding,
    target: Option<(String, Vec<String>)>,
}

fn extract_exec_line<'a>(
    line: &'a str,
    env_var_names: &mut Vec<String>,
    warnings: &mut WarningCollector,
) -> Option<&'a str> {
    let mut rest = line.trim_start();
    let mut inline_vars = Vec::new();
    loop {
        if let Some(after) = rest.strip_prefix("exec ") {
            for name in inline_vars {
                record_wrapper_var(name, env_var_names, warnings);
            }
            return Some(after.trim_start());
        }
        let (lhs, _) = rest.split_once('=')?;
        let valid_name =
            !lhs.is_empty() && !lhs.contains(char::is_whitespace) && EnvVarName::parse(lhs).is_ok();
        if !valid_name {
            return None;
        }
        let (_assign, after_assign) = split_first_shell_word(rest)?;
        inline_vars.push(lhs);
        rest = after_assign.trim_start();
    }
}

fn split_first_shell_word(text: &str) -> Option<(&str, &str)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                }
            }
            Some('"') => {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = None;
                }
            }
            None => {
                if ch == '\\' {
                    escaped = true;
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch.is_whitespace() {
                    return Some((&text[..idx], &text[idx..]));
                }
            }
            _ => {}
        }
    }
    (!text.is_empty()).then_some((text, ""))
}

fn analyze_shell_wrapper(
    script_path: &Path,
    script: &str,
    forwarded_args: &[String],
    path_env: Option<&str>,
    hop_warnings: &mut Vec<String>,
    warnings: &mut WarningCollector,
) -> WrapperAnalysis {
    let self_dir = fs::canonicalize(script_path)
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()))
        .or_else(|| {
            script_path
                .parent()
                .map(|d| d.to_string_lossy().into_owned())
        })
        .unwrap_or_default();
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut env_var_names = Vec::new();
    let mut exec_targets: Vec<(String, Vec<String>)> = Vec::new();
    let mut forwardings = Vec::new();
    let mut exec_count = 0usize;

    for raw_line in join_shell_continuations(script) {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("flags.conf")
            || trimmed.starts_with("source ")
            || trimmed.starts_with(". ")
        {
            warnings.warn(
                "WRAPPER_EXTERNAL_CONFIG",
                "Wrapper references an external flag/config include (not evaluated).",
            );
            hop_warnings.push("Wrapper references external config/flags file.".into());
        }
        detect_hardcoded_proxy_tokens(trimmed, warnings);
        check_dynamic_shell_syntax(trimmed, warnings);

        if let Some(after_export) = trimmed.strip_prefix("export ") {
            for word in shlex::split(after_export).unwrap_or_default() {
                if let Some((name, val)) = word.split_once('=') {
                    record_wrapper_var(name, &mut env_var_names, warnings);
                    let resolved_val = if is_safe_self_dir_expr(val) {
                        self_dir.clone()
                    } else {
                        expand_known_vars(val, &vars)
                    };
                    vars.insert(name.to_owned(), resolved_val);
                } else {
                    record_wrapper_var(&word, &mut env_var_names, warnings);
                }
            }
            continue;
        }

        if let Some(after_unset) = trimmed.strip_prefix("unset ") {
            for word in shlex::split(after_unset).unwrap_or_default() {
                if !word.starts_with('-') {
                    record_wrapper_var(&word, &mut env_var_names, warnings);
                    vars.remove(&word);
                }
            }
            continue;
        }

        if let Some(exec_body) = extract_exec_line(trimmed, &mut env_var_names, warnings) {
            exec_count += 1;
            if exec_count > MAX_WRAPPER_EXEC_LINES {
                warnings.ambiguous(
                    "WRAPPER_MULTIPLE_EXEC_TARGETS",
                    "Wrapper contains too many `exec` statements.",
                );
                break;
            }
            let forwarding = if exec_body.contains("\"$@\"") || exec_body.contains("\"${@}\"") {
                ArgumentForwarding::VerifiedQuoted
            } else if exec_body.contains("$@")
                || exec_body.contains("$*")
                || exec_body.contains("\"$*\"")
            {
                warnings.warn(
                    "WRAPPER_UNQUOTED_ARGS",
                    "Wrapper forwards arguments via unquoted `$@`/`$*`.",
                );
                hop_warnings.push("Unquoted argument forwarding in wrapper.".into());
                ArgumentForwarding::Unquoted
            } else {
                warnings.warn(
                    "WRAPPER_NO_ARG_FORWARDING",
                    "Wrapper `exec` line does not forward desktop arguments.",
                );
                hop_warnings.push("Wrapper exec omits $@ forwarding.".into());
                ArgumentForwarding::NotEstablished
            };
            forwardings.push(forwarding);

            let Some(tokens) = shlex::split(exec_body) else {
                warnings.block(
                    "WRAPPER_DYNAMIC_SHELL",
                    "Wrapper `exec` line could not be tokenized statically.",
                );
                continue;
            };
            let mut idx = 0;
            while idx < tokens.len() {
                match tokens[idx].as_str() {
                    "-l" | "-c" => idx += 1,
                    "-a" => idx = (idx + 2).min(tokens.len()),
                    "--" => {
                        idx += 1;
                        break;
                    }
                    t if t.starts_with('-') => idx += 1,
                    _ => break,
                }
            }
            if idx < tokens.len()
                && Path::new(&tokens[idx])
                    .file_name()
                    .is_some_and(|n| n == "env")
            {
                idx += 1;
                while idx < tokens.len() {
                    if let Some((name, _)) = tokens[idx].split_once('=') {
                        record_wrapper_var(name, &mut env_var_names, warnings);
                        idx += 1;
                    } else if tokens[idx] == "--" {
                        idx += 1;
                        break;
                    } else {
                        break;
                    }
                }
            }
            if idx >= tokens.len() {
                warnings.block("WRAPPER_NO_EXEC_REPLACE", "Wrapper `exec` has no command.");
                continue;
            }
            let target_raw = expand_known_vars(&tokens[idx], &vars);
            if target_raw.contains('$') {
                warnings.block(
                    "WRAPPER_DYNAMIC_SHELL",
                    "Wrapper `exec` target contains an unresolved shell variable.",
                );
                continue;
            }
            let mut merged_args = Vec::new();
            for arg in &tokens[idx + 1..] {
                if matches!(arg.as_str(), "$@" | "${@}" | "$*") {
                    merged_args.extend(forwarded_args.iter().cloned());
                } else {
                    merged_args.push(expand_known_vars(arg, &vars));
                }
            }
            exec_targets.push((target_raw, merged_args));
            continue;
        }

        if let Some((lhs, rhs)) = trimmed.split_once('=')
            && !lhs.contains(char::is_whitespace)
            && EnvVarName::parse(lhs).is_ok()
        {
            if is_safe_self_dir_expr(rhs) {
                vars.insert(lhs.to_owned(), self_dir.clone());
            } else if let Some(parsed) = shlex::split(rhs)
                && parsed.len() == 1
            {
                let value = if rhs.trim_start().starts_with('\'') {
                    parsed[0].clone()
                } else {
                    expand_known_vars(&parsed[0], &vars)
                };
                vars.insert(lhs.to_owned(), value);
            }
        }
    }

    if exec_targets.is_empty() && !warnings.blocked {
        warnings.block(
            "WRAPPER_NO_EXEC_REPLACE",
            "Shell wrapper contains no static `exec` handoff.",
        );
    }

    let resolved_targets: Vec<(String, Vec<String>)> = exec_targets
        .into_iter()
        .map(|(target, args)| {
            let resolved = resolve_executable_in_path(&target, path_env)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(target);
            (resolved, args)
        })
        .collect();
    let distinct_targets: HashSet<&str> =
        resolved_targets.iter().map(|(t, _)| t.as_str()).collect();
    if distinct_targets.len() > 1 {
        warnings.ambiguous(
            "WRAPPER_MULTIPLE_EXEC_TARGETS",
            format!(
                "Shell wrapper has {} distinct `exec` targets.",
                distinct_targets.len()
            ),
        );
    }

    let final_forwarding = if forwardings.is_empty() {
        ArgumentForwarding::NotEstablished
    } else if forwardings
        .iter()
        .all(|f| *f == ArgumentForwarding::VerifiedQuoted)
    {
        ArgumentForwarding::VerifiedQuoted
    } else if forwardings.contains(&ArgumentForwarding::Unquoted) {
        ArgumentForwarding::Unquoted
    } else {
        ArgumentForwarding::NotEstablished
    };

    let target = if distinct_targets.len() == 1 && !warnings.blocked {
        resolved_targets.into_iter().next()
    } else {
        None
    };

    WrapperAnalysis {
        env_var_names,
        forwarding: final_forwarding,
        target,
    }
}

fn inspect_asar_evidence(
    effective_argv: &[String],
    real_executable: Option<&Path>,
) -> Vec<AsarEvidenceDto> {
    let mut seen_paths = HashSet::new();
    let mut evidence = Vec::new();
    let mut push_asar = |path: PathBuf, source: &'static str| {
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        if !seen_paths.insert(canonical.clone()) {
            return;
        }
        if let Some((magic, stamp)) = open_regular_prefix(&canonical, 4) {
            evidence.push(AsarEvidenceDto {
                path: canonical.to_string_lossy().into_owned(),
                source,
                stamp: Some(stamp),
                header_magic_valid: magic == ASAR_HEADER_MAGIC,
            });
        }
    };

    for arg in effective_argv.iter().skip(1) {
        if arg.ends_with(".asar") && !arg.starts_with('-') {
            push_asar(PathBuf::from(arg), "argv_payload");
        }
    }
    if let Some(real) = real_executable
        && let Some(parent) = real.parent()
    {
        push_asar(parent.join("resources/app.asar"), "adjacent_resource");
        if let Some(grandparent) = parent.parent() {
            push_asar(grandparent.join("resources/app.asar"), "adjacent_resource");
        }
    }
    evidence
}

fn resolve_through_symlinks(
    start: &Path,
    chain: &mut Vec<LauncherChainHopDto>,
    visited: &mut HashSet<(u64, u64)>,
    hops_used: &mut usize,
    warnings: &mut WarningCollector,
) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if *hops_used >= MAX_LAUNCHER_CHAIN_HOPS {
            warnings.block(
                "CHAIN_DEPTH_EXCEEDED",
                "Launcher symlink resolution exceeded bounded hop limit.",
            );
            return None;
        }
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            chain.push(LauncherChainHopDto {
                index: chain.len(),
                kind: LauncherHopKind::Unresolved,
                path: cur.to_string_lossy().into_owned(),
                target_path: None,
                stamp: None,
                executable_safe: None,
                shebang_interpreter: None,
                wrapper_env_var_names: Vec::new(),
                argument_forwarding: ArgumentForwarding::NotApplicable,
                warnings: Vec::new(),
            });
            warnings.block(
                "UNRESOLVED_EXECUTABLE",
                format!("Executable path does not exist: {}", cur.display()),
            );
            return None;
        };
        if !meta.file_type().is_symlink() {
            return Some(cur);
        }
        if !visited.insert((meta.dev(), meta.ino())) {
            warnings.block("SYMLINK_CYCLE", "Detected symlink loop in launcher chain.");
            return None;
        }
        let Ok(target) = fs::read_link(&cur) else {
            warnings.block("UNRESOLVED_EXECUTABLE", "Failed to read symlink target.");
            return None;
        };
        let next = if target.is_absolute() {
            target
        } else {
            cur.parent().unwrap_or_else(|| Path::new("/")).join(target)
        };
        let next_clean = lexical_clean(&next);
        chain.push(LauncherChainHopDto {
            index: chain.len(),
            kind: LauncherHopKind::Symlink,
            path: cur.to_string_lossy().into_owned(),
            target_path: Some(next_clean.to_string_lossy().into_owned()),
            stamp: Some(FileIdentityStamp::from_metadata(&meta)),
            executable_safe: None,
            shebang_interpreter: None,
            wrapper_env_var_names: Vec::new(),
            argument_forwarding: ArgumentForwarding::NotApplicable,
            warnings: Vec::new(),
        });
        *hops_used += 1;
        cur = next_clean;
    }
}

fn flag_arg_value<'a>(args: &'a [String], index: &mut usize, flag_name: &str) -> Option<&'a str> {
    let tok = &args[*index];
    if let Some(rest) = tok.strip_prefix(flag_name) {
        if let Some(val) = rest.strip_prefix('=') {
            return (!val.is_empty()).then_some(val);
        }
        if rest.is_empty() && *index + 1 < args.len() {
            *index += 1;
            let val = args[*index].as_str();
            return (!val.is_empty()).then_some(val);
        }
    }
    None
}

/// Extracts strictly bounded structural instance discriminators from tokenized `argv`
/// (reused for both static resolution and `/proc/<pid>/cmdline` inspection).
/// Never includes raw credentials, env values, or full query URLs.
pub(super) fn extract_instance_discriminators(
    argv: &[String],
    real_exe_basename: &str,
    asar_paths: &[String],
    startup_wm_class: Option<&str>,
) -> Vec<InstanceDiscriminator> {
    let mut set = BTreeSet::new();
    let base_lower = real_exe_basename.to_ascii_lowercase();
    let is_firefox = matches!(
        base_lower.as_str(),
        "firefox" | "firefox-esr" | "librewolf" | "zen" | "zen-browser"
    );

    let mut i = 1;
    while i < argv.len() {
        let tok = &argv[i];
        if tok == "--" {
            break;
        }
        if let Some(val) = flag_arg_value(argv, &mut i, "--user-data-dir") {
            let normalized = fs::canonicalize(val)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| val.to_owned());
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::UserDataDir,
                value: normalized,
            });
        } else if let Some(val) = flag_arg_value(argv, &mut i, "--profile-directory") {
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::ProfileDirectory,
                value: val.to_owned(),
            });
        } else if let Some(val) = flag_arg_value(argv, &mut i, "--app-id") {
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::PwaAppId,
                value: val.to_owned(),
            });
        } else if let Some(val) = flag_arg_value(argv, &mut i, "--app") {
            if let Some(origin) = normalize_url_origin(val) {
                set.insert(InstanceDiscriminator {
                    kind: InstanceDiscriminatorKind::PwaOrigin,
                    value: origin,
                });
            }
        } else if let Some(val) = flag_arg_value(argv, &mut i, "--class") {
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::StartupWmClass,
                value: val.to_owned(),
            });
        } else if is_firefox && matches!(tok.as_str(), "-P" | "-profile") {
            if i + 1 < argv.len() && !argv[i + 1].is_empty() {
                i += 1;
                set.insert(InstanceDiscriminator {
                    kind: InstanceDiscriminatorKind::FirefoxProfile,
                    value: argv[i].clone(),
                });
            }
        } else if is_firefox && let Some(val) = flag_arg_value(argv, &mut i, "--profile") {
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::FirefoxProfile,
                value: val.to_owned(),
            });
        } else if tok.ends_with(".asar") && !tok.starts_with('-') {
            let normalized = fs::canonicalize(tok)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| tok.clone());
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::AppAsar,
                value: normalized,
            });
        } else if base_lower == "java" && tok == "-jar" && i + 1 < argv.len() {
            i += 1;
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::JavaJar,
                value: argv[i].clone(),
            });
        }
        i += 1;
    }

    for path in asar_paths {
        set.insert(InstanceDiscriminator {
            kind: InstanceDiscriminatorKind::AppAsar,
            value: path.clone(),
        });
    }

    if base_lower == "flatpak" && argv.get(1).is_some_and(|a| a == "run") {
        if let Some(app_id) = argv.iter().skip(2).find(|a| !a.starts_with('-')) {
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::FlatpakAppId,
                value: app_id.clone(),
            });
        }
    } else if base_lower == "snap" && argv.get(1).is_some_and(|a| a == "run") {
        if let Some(snap_app) = argv.iter().skip(2).find(|a| !a.starts_with('-')) {
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::SnapApp,
                value: snap_app.clone(),
            });
        }
    } else if is_script_interpreter(&base_lower) || is_posix_shell(&base_lower) {
        let mut idx = 1;
        while idx < argv.len() {
            let arg = &argv[idx];
            if arg == "--" {
                if idx + 1 < argv.len() && argv[idx + 1] != "-" {
                    set.insert(InstanceDiscriminator {
                        kind: InstanceDiscriminatorKind::InterpreterScript,
                        value: argv[idx + 1].clone(),
                    });
                }
                break;
            }
            if matches!(arg.as_str(), "-c" | "-e") {
                break;
            }
            if matches!(arg.as_str(), "-m" | "-W" | "-X" | "-Q" | "--require" | "-r") {
                idx += 2;
                continue;
            }
            if arg.starts_with('-') {
                idx += 1;
                continue;
            }
            set.insert(InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::InterpreterScript,
                value: arg.clone(),
            });
            break;
        }
    }

    if let Some(wm_class) = startup_wm_class
        && !wm_class.is_empty()
    {
        set.insert(InstanceDiscriminator {
            kind: InstanceDiscriminatorKind::StartupWmClass,
            value: wm_class.to_owned(),
        });
    }

    set.into_iter().collect()
}

pub fn resolve_application_identity_for_paths(
    paths: &AppPaths,
    app_id: &str,
) -> Result<LauncherResolutionReport, ProviderError> {
    let id = ApplicationId::parse(app_id)?;
    let home = paths
        .bin_dir()
        .parent()
        .and_then(Path::parent)
        .ok_or(ProviderError::InvalidField("home"))?;
    let data_home = paths
        .data_dir()
        .parent()
        .ok_or(ProviderError::InvalidField("data_home"))?;
    let roots = discovery::desktop_roots(home, data_home);
    let path_env = std::env::var("PATH").ok();
    resolve_application_identity_from_roots(home, &roots, id.as_str(), path_env.as_deref())
}

pub fn resolve_application_identity_from_roots(
    home: &Path,
    roots: &[PathBuf],
    app_id: &str,
    path_env: Option<&str>,
) -> Result<LauncherResolutionReport, ProviderError> {
    resolve_application_identity_from_roots_with_override(home, roots, app_id, path_env, None)
}

pub(super) fn resolve_application_identity_from_roots_with_override(
    home: &Path,
    roots: &[PathBuf],
    app_id: &str,
    path_env: Option<&str>,
    desktop_stamp_override: Option<(&Path, FileIdentityStamp)>,
) -> Result<LauncherResolutionReport, ProviderError> {
    let id = ApplicationId::parse(app_id)?;
    let mut warnings = WarningCollector::default();
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut hops_used = 0usize;

    let (
        xdg_identity,
        mut start_target,
        mut current_args,
        mut invocation_kind,
        mut interpreter_contract,
    ) = if id.as_str().starts_with("exec:") {
        let app = discovery::user_executables(home, Some(id.as_str()))
            .into_iter()
            .find(|a| a.id == id.as_str())
            .ok_or(ProviderError::NotFound)?;
        let exe = app
            .executable
            .map(PathBuf::from)
            .ok_or(ProviderError::NotFound)?;
        let xdg = XdgIdentityDto {
            application_id: id.as_str().to_owned(),
            canonical_desktop_id: None,
            source_tier: XdgSourceTier::UserExecutable,
            desktop_file: None,
            desktop_stamp: None,
            shadowed_desktop_files: Vec::new(),
            try_exec: None,
            try_exec_exists: None,
            working_directory: None,
            startup_wm_class: None,
            dbus_activatable: false,
            terminal: false,
            field_codes: Vec::new(),
            desktop_env_var_names: Vec::new(),
        };
        (xdg, Some(exe), Vec::new(), InvocationKind::DirectElf, None)
    } else {
        let mut desktop_matches: Vec<(usize, PathBuf)> = Vec::new();
        for (root_idx, root) in roots.iter().enumerate() {
            let mut files = Vec::new();
            discovery::walk_desktops(root, root, 0, &mut files);
            files.sort();
            for path in files {
                if discovery::desktop_key(root, &path).as_deref() == Some(id.as_str()) {
                    desktop_matches.push((root_idx, path));
                }
            }
        }
        let Some((root_idx, effective_desktop)) = desktop_matches.first().cloned() else {
            return Err(ProviderError::NotFound);
        };
        let shadowed: Vec<String> = desktop_matches
            .iter()
            .skip(1)
            .take(MAX_SHADOWED_DESKTOP_PATHS)
            .map(|(_, p)| p.to_string_lossy().into_owned())
            .collect();
        let (raw_desktop, observed_stamp) =
            open_regular_nofollow(&effective_desktop, MAX_DESKTOP_BYTES)
                .ok_or(ProviderError::NotFound)?;
        let desktop_stamp = match desktop_stamp_override {
            Some((over_path, over_stamp)) if over_path == effective_desktop => over_stamp,
            _ => observed_stamp,
        };
        let meta =
            parse_desktop_metadata(&raw_desktop, desktop_stamp).ok_or(ProviderError::NotFound)?;
        let source_tier = classify_xdg_tier(home, &roots[root_idx], root_idx);

        let try_exec_exists = meta
            .try_exec
            .as_deref()
            .map(|t| resolve_executable_in_path(t, path_env).is_some());
        if try_exec_exists == Some(false) {
            warnings.warn(
                "MISSING_TRY_EXEC",
                "Desktop TryExec target is not present on PATH.",
            );
        }
        if meta.dbus_activatable {
            warnings.warn(
                "DBUS_ACTIVATABLE_BYPASS",
                "Desktop entry sets DBusActivatable=true and may bypass CLI launcher wrappers.",
            );
        }

        let exec_tokens = if meta.exec_line.contains(['\0', '\r', '\n']) {
            warnings.block(
                "UNRESOLVED_EXECUTABLE",
                "Desktop Exec line contains invalid control characters.",
            );
            Vec::new()
        } else {
            match shlex::split(&meta.exec_line) {
                Some(tokens) if !tokens.is_empty() && tokens.len() <= 128 => tokens,
                _ => {
                    warnings.block(
                        "UNRESOLVED_EXECUTABLE",
                        "Desktop Exec line could not be tokenized safely.",
                    );
                    Vec::new()
                }
            }
        };

        let (cleaned_tokens, field_codes) = process_exec_field_codes(exec_tokens, &mut warnings);
        let (desktop_env_var_names, split_res) =
            split_desktop_env_tokens(&cleaned_tokens, &mut warnings);
        let resolved_start = split_res.and_then(|(prog, args)| {
            let resolved = resolve_executable_in_path(prog, path_env);
            if resolved.is_none() {
                warnings.block(
                    "UNRESOLVED_EXECUTABLE",
                    format!("Program `{prog}` referenced by desktop Exec could not be located."),
                );
            }
            resolved.map(|p| (p, args.to_vec()))
        });

        let (start_path, start_args) = match resolved_start {
            Some((p, a)) => (Some(p), a),
            None => (None, Vec::new()),
        };

        chain.push(LauncherChainHopDto {
            index: 0,
            kind: LauncherHopKind::DesktopEntry,
            path: effective_desktop.to_string_lossy().into_owned(),
            target_path: start_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            stamp: Some(meta.stamp.clone()),
            executable_safe: None,
            shebang_interpreter: None,
            wrapper_env_var_names: desktop_env_var_names.clone(),
            argument_forwarding: ArgumentForwarding::NotApplicable,
            warnings: Vec::new(),
        });

        let xdg = XdgIdentityDto {
            application_id: id.as_str().to_owned(),
            canonical_desktop_id: Some(id.as_str().to_owned()),
            source_tier,
            desktop_file: Some(effective_desktop.to_string_lossy().into_owned()),
            desktop_stamp: Some(meta.stamp),
            shadowed_desktop_files: shadowed,
            try_exec: meta.try_exec,
            try_exec_exists,
            working_directory: meta.working_directory,
            startup_wm_class: meta.startup_wm_class,
            dbus_activatable: meta.dbus_activatable,
            terminal: meta.terminal,
            field_codes,
            desktop_env_var_names,
        };
        (
            xdg,
            start_path,
            start_args,
            InvocationKind::DirectElf,
            None::<InterpreterContractDto>,
        )
    };

    let mut real_executable: Option<PathBuf> = None;
    let mut real_executable_stamp: Option<FileIdentityStamp> = None;
    let mut real_executable_safe = false;
    let mut seen_wrapper = false;

    while let Some(next_candidate) = start_target.take() {
        let Some(file_path) = resolve_through_symlinks(
            &next_candidate,
            &mut chain,
            &mut visited,
            &mut hops_used,
            &mut warnings,
        ) else {
            break;
        };
        if hops_used >= MAX_LAUNCHER_CHAIN_HOPS {
            warnings.block(
                "CHAIN_DEPTH_EXCEEDED",
                "Launcher chain resolution exceeded bounded hop limit.",
            );
            break;
        }
        let Some((head_bytes, stamp)) = open_regular_prefix(&file_path, 4) else {
            warnings.block(
                "UNRESOLVED_EXECUTABLE",
                format!(
                    "Target is not a readable regular file: {}",
                    file_path.display()
                ),
            );
            break;
        };
        if !visited.insert((stamp.device, stamp.inode)) {
            warnings.block(
                "SYMLINK_CYCLE",
                "Launcher chain revisited an already-inspected regular file.",
            );
            break;
        }
        let safe = is_safe_executable(&stamp);
        if !safe {
            warnings.block(
                "UNSAFE_EXECUTABLE_PERMISSIONS",
                format!(
                    "Executable `{}` has unsafe mode/ownership or lacks +x.",
                    file_path.display()
                ),
            );
        }

        if head_bytes.starts_with(b"\x7fELF") {
            chain.push(LauncherChainHopDto {
                index: chain.len(),
                kind: LauncherHopKind::RealElfExecutable,
                path: file_path.to_string_lossy().into_owned(),
                target_path: None,
                stamp: Some(stamp.clone()),
                executable_safe: Some(safe),
                shebang_interpreter: None,
                wrapper_env_var_names: Vec::new(),
                argument_forwarding: ArgumentForwarding::NotApplicable,
                warnings: Vec::new(),
            });
            real_executable = Some(file_path);
            real_executable_stamp = Some(stamp);
            real_executable_safe = safe && !warnings.blocked;
            if seen_wrapper && !matches!(invocation_kind, InvocationKind::InterpreterWithPayload) {
                invocation_kind = InvocationKind::WrapperToElf;
            }
            break;
        }

        if head_bytes.starts_with(b"#!") {
            let Some((script_bytes, _)) =
                open_regular_nofollow(&file_path, MAX_WRAPPER_SCRIPT_BYTES)
            else {
                warnings.block(
                    "UNRESOLVED_EXECUTABLE",
                    format!(
                        "Wrapper script exceeds size limit or became unreadable: {}",
                        file_path.display()
                    ),
                );
                break;
            };
            let script_text = String::from_utf8_lossy(&script_bytes);
            let Some(interp) = parse_shebang(&script_text) else {
                warnings.block(
                    "UNRESOLVED_EXECUTABLE",
                    format!("Invalid shebang header in {}", file_path.display()),
                );
                break;
            };
            hops_used += 1;

            if is_posix_shell(&interp) {
                seen_wrapper = true;
                let mut hop_warnings = Vec::new();
                let analysis = analyze_shell_wrapper(
                    &file_path,
                    &script_text,
                    &current_args,
                    path_env,
                    &mut hop_warnings,
                    &mut warnings,
                );
                chain.push(LauncherChainHopDto {
                    index: chain.len(),
                    kind: LauncherHopKind::ShellWrapper,
                    path: file_path.to_string_lossy().into_owned(),
                    target_path: analysis.target.as_ref().map(|(t, _)| t.clone()),
                    stamp: Some(stamp),
                    executable_safe: Some(safe),
                    shebang_interpreter: Some(interp),
                    wrapper_env_var_names: analysis.env_var_names,
                    argument_forwarding: analysis.forwarding,
                    warnings: hop_warnings,
                });
                if let Some((next_target, merged_args)) = analysis.target {
                    current_args = merged_args;
                    start_target = Some(PathBuf::from(next_target));
                    continue;
                }
                break;
            }

            let Some(interp_candidate) = resolve_executable_in_path(&interp, path_env) else {
                chain.push(LauncherChainHopDto {
                    index: chain.len(),
                    kind: LauncherHopKind::Interpreter,
                    path: file_path.to_string_lossy().into_owned(),
                    target_path: None,
                    stamp: Some(stamp),
                    executable_safe: Some(safe),
                    shebang_interpreter: Some(interp.clone()),
                    wrapper_env_var_names: Vec::new(),
                    argument_forwarding: ArgumentForwarding::NotApplicable,
                    warnings: Vec::new(),
                });
                warnings.block(
                    "UNRESOLVED_EXECUTABLE",
                    format!("Script interpreter `{interp}` could not be resolved."),
                );
                break;
            };
            let Some(interp_real) = resolve_through_symlinks(
                &interp_candidate,
                &mut chain,
                &mut visited,
                &mut hops_used,
                &mut warnings,
            ) else {
                break;
            };
            let Some((interp_head, interp_stamp)) = open_regular_prefix(&interp_real, 4) else {
                warnings.block("UNRESOLVED_EXECUTABLE", "Interpreter file unreadable.");
                break;
            };
            let interp_safe = is_safe_executable(&interp_stamp);
            if !interp_safe {
                warnings.block(
                    "UNSAFE_EXECUTABLE_PERMISSIONS",
                    format!(
                        "Interpreter `{}` has unsafe permissions.",
                        interp_real.display()
                    ),
                );
            }
            if !interp_head.starts_with(b"\x7fELF") {
                warnings.block(
                    "UNRESOLVED_EXECUTABLE",
                    "Chained non-ELF interpreter is not supported.",
                );
                break;
            }
            chain.push(LauncherChainHopDto {
                index: chain.len(),
                kind: LauncherHopKind::Interpreter,
                path: file_path.to_string_lossy().into_owned(),
                target_path: Some(interp_real.to_string_lossy().into_owned()),
                stamp: Some(stamp.clone()),
                executable_safe: Some(safe),
                shebang_interpreter: Some(interp),
                wrapper_env_var_names: Vec::new(),
                argument_forwarding: ArgumentForwarding::VerifiedQuoted,
                warnings: Vec::new(),
            });
            chain.push(LauncherChainHopDto {
                index: chain.len(),
                kind: LauncherHopKind::RealElfExecutable,
                path: interp_real.to_string_lossy().into_owned(),
                target_path: None,
                stamp: Some(interp_stamp.clone()),
                executable_safe: Some(interp_safe),
                shebang_interpreter: None,
                wrapper_env_var_names: Vec::new(),
                argument_forwarding: ArgumentForwarding::NotApplicable,
                warnings: Vec::new(),
            });
            let mut next_args = vec![file_path.to_string_lossy().into_owned()];
            next_args.extend(current_args);
            current_args = next_args;
            interpreter_contract = Some(InterpreterContractDto {
                interpreter_path: interp_real.to_string_lossy().into_owned(),
                interpreter_stamp: Some(interp_stamp.clone()),
                payload_kind: "script",
                payload_target: Some(file_path.to_string_lossy().into_owned()),
                payload_stamp: Some(stamp),
            });
            real_executable = Some(interp_real);
            real_executable_stamp = Some(interp_stamp);
            real_executable_safe = safe && interp_safe && !warnings.blocked;
            invocation_kind = InvocationKind::InterpreterWithPayload;
            break;
        }

        warnings.block(
            "UNRESOLVED_EXECUTABLE",
            format!(
                "File `{}` is neither ELF nor `#!` script.",
                file_path.display()
            ),
        );
        break;
    }

    let mut effective_argv = Vec::new();
    if let Some(ref exe) = real_executable {
        effective_argv.push(exe.to_string_lossy().into_owned());
        effective_argv.extend(current_args);
    }

    let asar_evidence = inspect_asar_evidence(&effective_argv, real_executable.as_deref());
    let asar_paths: Vec<String> = asar_evidence.iter().map(|a| a.path.clone()).collect();
    let exe_basename = real_executable
        .as_deref()
        .and_then(Path::file_name)
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();

    let source_str = if effective_argv.is_empty() {
        match xdg_identity.source_tier {
            XdgSourceTier::FlatpakUser | XdgSourceTier::FlatpakSystem => "flatpak".to_owned(),
            XdgSourceTier::Snap => "snap".to_owned(),
            XdgSourceTier::UserExecutable => "user-executable".to_owned(),
            _ => "desktop".to_owned(),
        }
    } else {
        discovery::source_for(&effective_argv)
    };
    if matches!(source_str.as_str(), "flatpak" | "snap") && real_executable.is_some() {
        invocation_kind = InvocationKind::SandboxedLauncher;
    }

    let runtime: RuntimeDetection =
        discovery::runtime(&effective_argv, real_executable.as_deref(), &source_str);
    if runtime
        .warnings
        .iter()
        .any(|w| w.contains("Conflicting framework evidence"))
    {
        warnings.ambiguous(
            "AMBIGUOUS_RUNTIME",
            "Conflicting framework signatures detected during static inspection.",
        );
    }

    let discriminators = extract_instance_discriminators(
        &effective_argv,
        &exe_basename,
        &asar_paths,
        xdg_identity.startup_wm_class.as_deref(),
    );

    if interpreter_contract.is_none()
        && let Some(ref exe) = real_executable
    {
        if let Some(asar) = asar_evidence.first() {
            interpreter_contract = Some(InterpreterContractDto {
                interpreter_path: exe.to_string_lossy().into_owned(),
                interpreter_stamp: real_executable_stamp.clone(),
                payload_kind: "app_asar",
                payload_target: Some(asar.path.clone()),
                payload_stamp: asar.stamp.clone(),
            });
        } else if let Some(flatpak) = discriminators
            .iter()
            .find(|d| d.kind == InstanceDiscriminatorKind::FlatpakAppId)
        {
            interpreter_contract = Some(InterpreterContractDto {
                interpreter_path: exe.to_string_lossy().into_owned(),
                interpreter_stamp: real_executable_stamp.clone(),
                payload_kind: "flatpak_app",
                payload_target: Some(flatpak.value.clone()),
                payload_stamp: None,
            });
        } else if let Some(snap) = discriminators
            .iter()
            .find(|d| d.kind == InstanceDiscriminatorKind::SnapApp)
        {
            interpreter_contract = Some(InterpreterContractDto {
                interpreter_path: exe.to_string_lossy().into_owned(),
                interpreter_stamp: real_executable_stamp.clone(),
                payload_kind: "snap_app",
                payload_target: Some(snap.value.clone()),
                payload_stamp: None,
            });
        } else if let Some(jar) = discriminators
            .iter()
            .find(|d| d.kind == InstanceDiscriminatorKind::JavaJar)
        {
            let jar_stamp = open_regular_prefix(Path::new(&jar.value), 4).map(|(_, s)| s);
            interpreter_contract = Some(InterpreterContractDto {
                interpreter_path: exe.to_string_lossy().into_owned(),
                interpreter_stamp: real_executable_stamp.clone(),
                payload_kind: "java_jar",
                payload_target: Some(jar.value.clone()),
                payload_stamp: jar_stamp,
            });
            if matches!(invocation_kind, InvocationKind::DirectElf) {
                invocation_kind = InvocationKind::InterpreterWithPayload;
            }
        } else if let Some(pwa) = discriminators.iter().find(|d| {
            matches!(
                d.kind,
                InstanceDiscriminatorKind::PwaAppId | InstanceDiscriminatorKind::PwaOrigin
            )
        }) {
            interpreter_contract = Some(InterpreterContractDto {
                interpreter_path: exe.to_string_lossy().into_owned(),
                interpreter_stamp: real_executable_stamp.clone(),
                payload_kind: "browser_pwa",
                payload_target: Some(pwa.value.clone()),
                payload_stamp: None,
            });
        } else if let Some(script) = discriminators
            .iter()
            .find(|d| d.kind == InstanceDiscriminatorKind::InterpreterScript)
        {
            let script_stamp = open_regular_prefix(Path::new(&script.value), 4).map(|(_, s)| s);
            interpreter_contract = Some(InterpreterContractDto {
                interpreter_path: exe.to_string_lossy().into_owned(),
                interpreter_stamp: real_executable_stamp.clone(),
                payload_kind: "script",
                payload_target: Some(script.value.clone()),
                payload_stamp: script_stamp,
            });
            if matches!(invocation_kind, InvocationKind::DirectElf) {
                invocation_kind = InvocationKind::InterpreterWithPayload;
            }
        } else if source_str == "appimage" {
            interpreter_contract = Some(InterpreterContractDto {
                interpreter_path: exe.to_string_lossy().into_owned(),
                interpreter_stamp: real_executable_stamp.clone(),
                payload_kind: "appimage",
                payload_target: Some(exe.to_string_lossy().into_owned()),
                payload_stamp: real_executable_stamp.clone(),
            });
        }
    }

    let shared_executable = real_executable.is_some()
        && (is_shared_host_executable(&exe_basename)
            || runtime.runtime == ApplicationRuntime::Electron
            || runtime.runtime == ApplicationRuntime::Pwa
            || runtime.runtime == ApplicationRuntime::Nwjs);
    let is_browser =
        is_browser_host_executable(&exe_basename) || runtime.runtime == ApplicationRuntime::Pwa;

    let has_profile_isolation = discriminators.iter().any(|d| {
        matches!(
            d.kind,
            InstanceDiscriminatorKind::UserDataDir
                | InstanceDiscriminatorKind::ProfileDirectory
                | InstanceDiscriminatorKind::FirefoxProfile
        )
    });
    let has_payload_isolation = discriminators.iter().any(|d| {
        matches!(
            d.kind,
            InstanceDiscriminatorKind::AppAsar
                | InstanceDiscriminatorKind::FlatpakAppId
                | InstanceDiscriminatorKind::SnapApp
                | InstanceDiscriminatorKind::InterpreterScript
                | InstanceDiscriminatorKind::JavaJar
        )
    });

    let mut instance_notes = Vec::new();
    let single_instance_risk = if xdg_identity.dbus_activatable {
        instance_notes.push(
            "DBusActivatable=true may trigger single-instance activation via dbus-daemon."
                .to_owned(),
        );
        SingleInstanceRisk::DbusActivatableBypass
    } else if !shared_executable {
        SingleInstanceRisk::DedicatedBinary
    } else if has_profile_isolation {
        SingleInstanceRisk::IsolatedByProfile
    } else if is_browser {
        warnings.warn(
            "SHARED_DEFAULT_PROFILE",
            "Browser/PWA launcher shares a browser executable without explicit `--user-data-dir` or Firefox profile isolation.",
        );
        instance_notes.push(
            "Shared browser host lacks `--user-data-dir` / Firefox profile flag; an already-running browser may absorb launches."
                .to_owned(),
        );
        SingleInstanceRisk::SharedDefaultProfile
    } else if has_payload_isolation {
        SingleInstanceRisk::IsolatedByPayload
    } else {
        warnings.warn(
            "AMBIGUOUS_SHARED_EXECUTABLE",
            "Shared runtime host executable has no distinguishing profile or payload discriminator.",
        );
        instance_notes.push(
            "Shared executable cannot be uniquely identified from static arguments alone."
                .to_owned(),
        );
        SingleInstanceRisk::UnknownSharedHost
    };

    let exe_key = real_executable_stamp
        .as_ref()
        .map(|s| format!("{}:{}", s.device, s.inode))
        .unwrap_or_else(|| "unresolved".to_owned());
    let instance_fingerprint = compute_instance_fingerprint(&exe_key, &discriminators);

    let status = if warnings.blocked {
        if real_executable.is_none() {
            invocation_kind = InvocationKind::Unresolved;
        }
        ResolutionStatus::Blocked
    } else if warnings.ambiguous {
        if real_executable.is_none() {
            invocation_kind = InvocationKind::Unresolved;
        }
        ResolutionStatus::Ambiguous
    } else if real_executable.is_none() || !real_executable_safe {
        if real_executable.is_none() {
            invocation_kind = InvocationKind::Unresolved;
        }
        ResolutionStatus::Blocked
    } else if !warnings.items.is_empty() {
        ResolutionStatus::ResolvedWithWarnings
    } else {
        ResolutionStatus::Resolved
    };

    let warning_items = warnings.items;
    let chain_digest_parts: Vec<(LauncherHopKind, Option<&FileIdentityStamp>)> =
        chain.iter().map(|h| (h.kind, h.stamp.as_ref())).collect();
    let digest_input = serde_json::to_vec(&(
        "roxiproxy-launcher-identity-v1",
        id.as_str(),
        &xdg_identity.canonical_desktop_id,
        &xdg_identity.desktop_stamp,
        &chain_digest_parts,
        real_executable
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        &real_executable_stamp,
        &asar_evidence,
        &interpreter_contract,
        &xdg_identity.field_codes,
        &xdg_identity.desktop_env_var_names,
        &instance_fingerprint,
        status,
    ))
    .map_err(|_| ProviderError::Storage)?;
    let review_digest = hex::encode(digest(&SHA256, &digest_input).as_ref());

    Ok(LauncherResolutionReport {
        schema_version: 1,
        application_id: id.as_str().to_owned(),
        status,
        invocation_kind,
        xdg_identity,
        chain,
        real_executable: real_executable.map(|p| p.to_string_lossy().into_owned()),
        real_executable_stamp,
        real_executable_safe,
        asar_evidence,
        interpreter_contract,
        runtime,
        instance_separation: InstanceSeparationDto {
            shared_executable,
            instance_fingerprint,
            discriminators,
            single_instance_risk,
            notes: instance_notes,
        },
        warnings: warning_items,
        review_digest,
        execution_authorized: false,
        managed_launcher: false,
    })
}
