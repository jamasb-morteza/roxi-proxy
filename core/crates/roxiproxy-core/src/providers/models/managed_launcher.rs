use crate::providers::{
    errors::ProviderError,
    models::{
        ApplicationGroup, ApplicationId, ApplicationMode, ApplicationPolicy, FileIdentityStamp,
        InvocationKind, OwnedScopeAnchor, Profile, ProfileId, ProxyOverlaySpec, SavedApplication,
    },
};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};

pub const MANAGED_LAUNCHER_LEDGER_SCHEMA_VERSION: u32 = 1;
pub const MAX_MANAGED_LAUNCHERS: usize = 512;
pub const MAX_LAUNCH_TARGETS: usize = 64;
pub const MAX_LAUNCH_TARGET_BYTES: usize = 4096;
pub const MAX_DESKTOP_FILE_BYTES: usize = 128 * 1024;

pub const MANAGED_MARKER_KEY: &str = "X-RoxiProxy-Managed";
pub const MANAGED_APP_ID_KEY: &str = "X-RoxiProxy-App-Id";
pub const MANAGED_GENERATION_KEY: &str = "X-RoxiProxy-Generation";
pub const MANAGED_MANIFEST_HASH_KEY: &str = "X-RoxiProxy-Manifest-Sha256";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SingleInstanceStrategy {
    DedicatedBinaryAllowed,
    IsolatedProfileAllowed,
    IsolatedPayloadAllowed,
    DbusActivationDisabled,
    BlockedSharedDefaultProfile,
    BlockedAmbiguousSharedHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SingleInstanceLaunchPolicy {
    RefuseIfRunning,
    AllowIsolatedOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedLauncherPhase {
    PendingInstall,
    Installed,
    PendingRestore,
    Restored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LauncherDriftState {
    MatchesInstalled,
    ExternallyModified,
    MissingOnDisk,
    NotInstalled,
    PendingRecovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardReleaseReason {
    PreExecAborted,
    SpawnFailed,
    ProcessExited,
    LaunchInvalidated,
}

/// Point-in-time SQLite snapshot of an application and its effective group/individual policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApplicationEffectivePolicySnapshot {
    pub application: SavedApplication,
    pub group: Option<ApplicationGroup>,
    pub group_policy: Option<ApplicationPolicy>,
    pub profile: Option<Profile>,
}

impl ApplicationEffectivePolicySnapshot {
    pub fn effective_policy(&self) -> Option<&ApplicationPolicy> {
        self.group_policy
            .as_ref()
            .or(self.application.policy.as_ref())
    }

    pub fn effective_source(&self) -> Option<&'static str> {
        if self.group_policy.is_some() {
            Some("group")
        } else if self.application.policy.is_some() {
            Some("application")
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeGuardStartRequest {
    pub application_id: ApplicationId,
    pub application_revision: u64,
    pub group_id: Option<String>,
    pub group_revision: Option<u64>,
    pub effective_mode: ApplicationMode,
    pub profile_id: Option<ProfileId>,
    pub profile_revision: Option<u64>,
    pub identity_review_digest: String,
    pub instance_fingerprint: String,
    pub real_executable_path: PathBuf,
    pub real_executable_stamp: FileIdentityStamp,
    pub invocation_kind: InvocationKind,
    pub expanded_argv_digest: String,
    pub interpreter_payload_path: Option<PathBuf>,
    pub interpreter_payload_stamp: Option<FileIdentityStamp>,
    pub explicit_direct_confirmed: bool,
}

#[derive(Debug, Clone)]
pub struct ConfinedLaunchSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_directory: Option<PathBuf>,
    pub real_executable_path: PathBuf,
    pub real_executable_stamp: FileIdentityStamp,
    pub launch_program_stamp: Option<FileIdentityStamp>,
    pub invocation_kind: InvocationKind,
    pub expanded_argv_digest: String,
}

pub fn compute_argv_digest(argv: &[String]) -> String {
    let mut data = Vec::from(b"roxiproxy-argv-v1\0".as_slice());
    for arg in argv {
        data.extend_from_slice(&(arg.len() as u64).to_be_bytes());
        data.extend_from_slice(arg.as_bytes());
    }
    hex::encode(digest(&SHA256, &data).as_ref())
}

/// Linear, non-cloneable lease proving a launch scope + pre-exec guard was started.
#[derive(Debug)]
pub struct ScopeGuardLease {
    pub lease_id: String,
    pub generation: u64,
    pub scope_anchor: Option<OwnedScopeAnchor>,
    pub proxy_overlay: Option<ProxyOverlaySpec>,
    pub guard_active: bool,
}

pub fn validate_launch_targets(targets: &[String]) -> Result<(), ProviderError> {
    if targets.len() > MAX_LAUNCH_TARGETS {
        return Err(ProviderError::InvalidField("launch_targets"));
    }
    for target in targets {
        if target.is_empty()
            || target.len() > MAX_LAUNCH_TARGET_BYTES
            || target.contains(['\0', '\r', '\n'])
        {
            return Err(ProviderError::InvalidField("launch_targets"));
        }
    }
    Ok(())
}

fn percent_decode_path(raw: &str) -> Result<String, ProviderError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProviderError::InvalidField("launch_targets"));
            }
            let hex_pair = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| ProviderError::InvalidField("launch_targets"))?;
            let byte = u8::from_str_radix(hex_pair, 16)
                .map_err(|_| ProviderError::InvalidField("launch_targets"))?;
            if matches!(byte, 0 | b'\r' | b'\n') {
                return Err(ProviderError::InvalidField("launch_targets"));
            }
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ProviderError::InvalidField("launch_targets"))
}

fn file_target_to_local_path(target: &str) -> Result<String, ProviderError> {
    if let Some(rest) = target.strip_prefix("file://") {
        let local = if let Some(after_localhost) = rest.strip_prefix("localhost/") {
            format!("/{after_localhost}")
        } else if rest.starts_with('/') {
            rest.to_owned()
        } else {
            return Err(ProviderError::InvalidField("launch_targets"));
        };
        return percent_decode_path(&local);
    }
    Ok(target.to_owned())
}

/// Expands XDG desktop `Exec` field codes discretely without invoking any shell.
pub fn expand_desktop_field_codes(
    raw_exec_tokens: &[String],
    targets: &[String],
    icon: Option<&str>,
    app_name: Option<&str>,
    desktop_file: Option<&str>,
) -> Result<Vec<String>, ProviderError> {
    validate_launch_targets(targets)?;
    let mut out = Vec::with_capacity(raw_exec_tokens.len() + targets.len());

    for tok in raw_exec_tokens {
        match tok.as_str() {
            "%U" => {
                out.extend(targets.iter().cloned());
                continue;
            }
            "%u" => {
                if let Some(first) = targets.first() {
                    out.push(first.clone());
                }
                continue;
            }
            "%F" => {
                for target in targets {
                    out.push(file_target_to_local_path(target)?);
                }
                continue;
            }
            "%f" => {
                if let Some(first) = targets.first() {
                    out.push(file_target_to_local_path(first)?);
                }
                continue;
            }
            "%i" => {
                if let Some(ic) = icon.filter(|s| !s.is_empty()) {
                    out.push("--icon".to_owned());
                    out.push(ic.to_owned());
                }
                continue;
            }
            "%c" => {
                if let Some(name) = app_name.filter(|s| !s.is_empty()) {
                    out.push(name.to_owned());
                }
                continue;
            }
            "%k" => {
                if let Some(df) = desktop_file.filter(|s| !s.is_empty()) {
                    out.push(df.to_owned());
                }
                continue;
            }
            _ => {}
        }

        let mut rebuilt = String::with_capacity(tok.len());
        let chars: Vec<char> = tok.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '%' {
                if i + 1 >= chars.len() {
                    return Err(ProviderError::InvalidField("desktop_field_code"));
                }
                let code = chars[i + 1];
                match code {
                    '%' => rebuilt.push('%'),
                    'u' => {
                        if let Some(first) = targets.first() {
                            rebuilt.push_str(first);
                        }
                    }
                    'f' => {
                        if let Some(first) = targets.first() {
                            rebuilt.push_str(&file_target_to_local_path(first)?);
                        }
                    }
                    'c' => {
                        if let Some(name) = app_name {
                            rebuilt.push_str(name);
                        }
                    }
                    'k' => {
                        if let Some(df) = desktop_file {
                            rebuilt.push_str(df);
                        }
                    }
                    _ => return Err(ProviderError::InvalidField("desktop_field_code")),
                }
                i += 2;
            } else {
                rebuilt.push(chars[i]);
                i += 1;
            }
        }
        out.push(rebuilt);
    }

    if out.is_empty() {
        return Err(ProviderError::InvalidField("desktop_field_code"));
    }
    Ok(out)
}

/// Escapes an argument for a generated `[Desktop Entry]` `Exec=` key according to the
/// XDG Desktop Entry Specification (neutralizing `%` field-code interpretation and quoting reserved chars).
pub fn escape_desktop_exec_arg(arg: &str) -> Result<String, ProviderError> {
    if arg.contains(['\0', '\r', '\n']) {
        return Err(ProviderError::InvalidField("desktop_exec_arg"));
    }
    let doubled_percent = arg.replace('%', "%%");
    let needs_quotes = doubled_percent.is_empty()
        || doubled_percent.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '\\'
                        | '>'
                        | '<'
                        | '~'
                        | '|'
                        | '&'
                        | ';'
                        | '$'
                        | '*'
                        | '?'
                        | '#'
                        | '('
                        | ')'
                        | '`'
                )
        });
    if !needs_quotes {
        return Ok(doubled_percent);
    }
    let mut quoted = String::with_capacity(doubled_percent.len() + 4);
    quoted.push('"');
    for ch in doubled_percent.chars() {
        if matches!(ch, '"' | '`' | '$' | '\\') {
            quoted.push('\\');
        }
        quoted.push(ch);
    }
    quoted.push('"');
    Ok(quoted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_desktop_field_codes_discretely_and_rejects_invalid() {
        let tokens: Vec<String> = vec![
            "/usr/bin/app".into(),
            "--title=100%%".into(),
            "%i".into(),
            "--name=%c".into(),
            "%U".into(),
        ];
        let expanded = expand_desktop_field_codes(
            &tokens,
            &[
                "https://example.com/a;rm -rf /".into(),
                "https://example.com/b".into(),
            ],
            Some("app-icon"),
            Some("Sample App"),
            Some("/tmp/app.desktop"),
        )
        .unwrap();
        assert_eq!(
            expanded,
            vec![
                "/usr/bin/app",
                "--title=100%",
                "--icon",
                "app-icon",
                "--name=Sample App",
                "https://example.com/a;rm -rf /",
                "https://example.com/b",
            ]
        );

        let file_tokens = vec!["/usr/bin/app".into(), "%F".into()];
        let file_expanded = expand_desktop_field_codes(
            &file_tokens,
            &["file:///tmp/my%20doc.txt".into()],
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(file_expanded, vec!["/usr/bin/app", "/tmp/my doc.txt"]);

        assert!(
            expand_desktop_field_codes(
                &["/usr/bin/app".into(), "--bad=%U".into()],
                &[],
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            expand_desktop_field_codes(
                &["/usr/bin/app".into(), "%d".into()],
                &[],
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            expand_desktop_field_codes(
                &["/usr/bin/app".into(), "%z".into()],
                &[],
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            expand_desktop_field_codes(
                &["/usr/bin/app".into(), "foo%".into()],
                &[],
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            expand_desktop_field_codes(
                &["/usr/bin/app".into(), "%F".into()],
                &["file://evil.example/etc/passwd".into()],
                None,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn escapes_desktop_exec_args_for_shlex_roundtrip() {
        let orig = r#"arg with spaces $HOME `id` "quoted" 100%"#;
        let escaped = escape_desktop_exec_arg(orig).unwrap();
        assert!(escaped.contains("100%%"));
        let split = shlex::split(&escaped).unwrap();
        assert_eq!(split, vec![r#"arg with spaces $HOME `id` "quoted" 100%%"#]);
        assert!(escape_desktop_exec_arg("bad\nline").is_err());
    }
}
