pub const MAX_LOG_ENTRIES: usize = 256;
pub const MAX_LOG_LINE_CHARS: usize = 240;

pub fn sanitize_terminal_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars.saturating_add(4)));
    let mut chars = input.chars().peekable();
    let mut prev_space = true;

    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => {
                match chars.peek().copied() {
                    Some('[') => {
                        // CSI sequence: ESC [ <params/intermediates> <final 0x40..=0x7E>
                        chars.next();
                        for next in chars.by_ref() {
                            if ('@'..='~').contains(&next) {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        // OSC sequence: ESC ] ... (BEL or ESC \)
                        chars.next();
                        while let Some(next) = chars.next() {
                            if next == '\x07' {
                                break;
                            }
                            if next == '\x1b' && chars.peek() == Some(&'\\') {
                                chars.next();
                                break;
                            }
                        }
                    }
                    Some(_) => {
                        // Other 2-byte escape sequence
                        chars.next();
                    }
                    None => {}
                }
            }
            '\t' | '\n' | '\r' | ' ' => {
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            }
            c if c <= '\x1f'
                || c == '\x7f'
                || ('\u{0080}'..='\u{009f}').contains(&c)
                || matches!(
                    c,
                    '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                ) => {}
            c => {
                out.push(c);
                prev_space = false;
            }
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }

    let count = out.chars().count();
    if count > max_chars {
        if max_chars <= 3 {
            out.chars().take(max_chars).collect()
        } else {
            let mut truncated: String = out.chars().take(max_chars - 3).collect();
            truncated.push_str("...");
            truncated
        }
    } else {
        out
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * KIB;
    const GIB: f64 = 1024.0 * MIB;
    let value = bytes as f64;
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", value / GIB)
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MiB", value / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_duration(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds}s")
    } else {
        let mins = seconds / 60;
        let secs = seconds % 60;
        format!("{mins}m {secs}s")
    }
}

pub fn format_utc_hms(unix_secs: u64) -> String {
    let day_secs = unix_secs % 86_400;
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;
    format!("{hour:02}:{minute:02}:{second:02}")
}

pub fn stage_label(stage: &str) -> &'static str {
    match stage {
        "discovering" => "Checking existing Core",
        "bundled_payload" => "Reading bundled release",
        "downloading" => "Downloading signed release",
        "verifying" => "Verifying signature and checksums",
        "installing" => "Publishing verified files",
        "installed" => "Verified files installed",
        "starting_service" => "Starting service and checking IPC",
        "enabling_service" => "Enabling startup at login",
        "service_ready" => "Service readiness confirmed",
        "applying_maintenance" => "Applying verified maintenance",
        "status" => "Checking Core status",
        "uninstall" => "Removing managed Core files",
        "recover" => "Recovering interrupted activation",
        "engine_catalog" => "Inspecting engine catalog",
        "engine_plan" => "Checking engine release plan",
        "engine_status" => "Checking engine status",
        "engine_versions" => "Listing managed engine versions",
        "engine_probe" => "Probing engine version",
        "reused" => "Reusing verified existing Core",
        _ => "Running operation step",
    }
}

pub fn recovery_hint_for_code(code: &str) -> &'static str {
    match code {
        "CONSENT_REQUIRED" => {
            "Re-run this command with --consent after reviewing the requested operation."
        }
        "TRUST_NOT_CONFIGURED" => {
            "This build has no pinned release trust policy. Use a signed release build or roxiproxy-install with --trusted-public-key."
        }
        "INVALID_POLICY" => {
            "Check that the target version and build-time trust policy are valid for linux-x86_64."
        }
        "BOOTSTRAP_BLOCKED" => {
            "Inspect current Core status first; installation is blocked until the existing state is resolved."
        }
        "INSTALL_BUSY" => {
            "Another RoxiProxy installer operation is currently running. Wait for it to finish and retry."
        }
        "RECOVERY_REQUIRED" | "INVALID_JOURNAL" => {
            "Run `roxiproxy-bootstrap recover --consent` after verifying no other installer process is active."
        }
        "ACTIVATION_ROLLED_BACK" => {
            "The previous version was restored automatically. Review the error and retry with a verified release bundle."
        }
        "ROLLBACK_FAILED" => {
            "Automatic rollback could not complete. Run `roxiproxy-bootstrap recover --consent` before retrying."
        }
        "DOWNGRADE_FORBIDDEN" => {
            "Use `rollback` with explicit consent instead of `update` when moving to an older version."
        }
        "SERVICE_COMMAND_FAILED" | "SERVICE_NOT_READY" => {
            "Check `systemctl --user status roxiproxy.service` and confirm the daemon IPC socket is healthy."
        }
        "SERVICE_CONFLICT" => {
            "Stop or inspect the conflicting service instance before retrying this operation."
        }
        "BAD_SIGNATURE"
        | "KEY_MISMATCH"
        | "ARTIFACT_HASH"
        | "ARTIFACT_SIZE"
        | "ARTIFACT_FORMAT"
        | "INVALID_ARTIFACT"
        | "INVALID_MANIFEST"
        | "UNSUPPORTED_MANIFEST"
        | "VERSION_MISMATCH"
        | "TARGET_MISMATCH"
        | "INCOMPATIBLE_IPC"
        | "MANAGED_RELEASE_INVALID" => {
            "Do not use this bundle. Re-download the official signed release and verify its manifest and checksums."
        }
        "PAYLOAD_UNAVAILABLE" | "DOWNLOAD_FAILED" => {
            "Check network access or provide a verified local signed release bundle with --bundle."
        }
        "UNSAFE_DIRECTORY" | "INVALID_PATHS" | "ROOT_FORBIDDEN" | "CORE_PATH_ERROR" => {
            "Run as your normal user (not root) and verify XDG data/bin directories are private and free of symlinks."
        }
        "INSTALL_CONFLICT" | "VERSION_CONFLICT" | "UPGRADE_REQUIRED" => {
            "Inspect existing installed files with `roxiproxy-bootstrap status` before installing or repairing."
        }
        "INPUT_ERROR" | "SIZE_LIMIT" | "INVALID_ENCODING" => {
            "Verify the command arguments and input file encoding/size limits, then retry."
        }
        _ => {
            "Inspect `roxiproxy-bootstrap status` and re-run with `--human --logs` for sanitized diagnostics."
        }
    }
}

pub fn wrap_plain_line(text: &str, width: usize) -> Vec<String> {
    let max_w = width.max(1);
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_len = 0usize;

    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if current.is_empty() {
            if word_len <= max_w {
                current.push_str(word);
                current_len = word_len;
            } else {
                let mut chunk = String::new();
                let mut chunk_len = 0usize;
                for ch in word.chars() {
                    if chunk_len == max_w {
                        lines.push(std::mem::take(&mut chunk));
                        chunk_len = 0;
                    }
                    chunk.push(ch);
                    chunk_len += 1;
                }
                if !chunk.is_empty() {
                    current = chunk;
                    current_len = chunk_len;
                }
            }
        } else if current_len + 1 + word_len <= max_w {
            current.push(' ');
            current.push_str(word);
            current_len += 1 + word_len;
        } else {
            lines.push(std::mem::take(&mut current));
            if word_len <= max_w {
                current.push_str(word);
                current_len = word_len;
            } else {
                let mut chunk = String::new();
                let mut chunk_len = 0usize;
                for ch in word.chars() {
                    if chunk_len == max_w {
                        lines.push(std::mem::take(&mut chunk));
                        chunk_len = 0;
                    }
                    chunk.push(ch);
                    chunk_len += 1;
                }
                current = chunk;
                current_len = chunk_len;
            }
        }
    }

    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}
