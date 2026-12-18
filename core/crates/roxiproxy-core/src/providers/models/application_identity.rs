use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::Ipv6Addr};

pub const MAX_LAUNCHER_CHAIN_HOPS: usize = 8;
pub const MAX_WRAPPER_SCRIPT_BYTES: usize = 128 * 1024;
pub const MAX_PROC_CMDLINE_BYTES: usize = 64 * 1024;
pub const MAX_SCOPE_PROCESSES: usize = 1024;
pub const MAX_SHADOWED_DESKTOP_PATHS: usize = 16;
pub const MAX_FIELD_CODES: usize = 32;
pub const MAX_WRAPPER_EXEC_LINES: usize = 16;

pub const SHARED_HOST_EXECUTABLES: &[&str] = &[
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
    "firefox",
    "firefox-esr",
    "librewolf",
    "zen",
    "zen-browser",
    "electron",
    "node",
    "nodejs",
    "python",
    "python3",
    "sh",
    "bash",
    "dash",
    "zsh",
    "env",
    "java",
    "flatpak",
    "snap",
    "ruby",
    "perl",
    "pwsh",
];

const BROWSER_HOST_EXECUTABLES: &[&str] = &[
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
    "firefox",
    "firefox-esr",
    "librewolf",
    "zen",
    "zen-browser",
];

/// Metadata identity stamp observed via `O_NOFOLLOW` or `/proc/<pid>/exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentityStamp {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
    pub mode: u32,
    pub uid: u32,
}

impl FileIdentityStamp {
    pub fn from_metadata(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: m.dev(),
            inode: m.ino(),
            size: m.len(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            mode: m.mode(),
            uid: m.uid(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XdgSourceTier {
    UserDataHome,
    XdgDataDirs,
    FlatpakUser,
    FlatpakSystem,
    Snap,
    UserExecutable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LauncherHopKind {
    DesktopEntry,
    Symlink,
    ShellWrapper,
    Interpreter,
    RealElfExecutable,
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArgumentForwarding {
    NotApplicable,
    VerifiedQuoted,
    Unquoted,
    NotEstablished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationKind {
    DirectElf,
    WrapperToElf,
    InterpreterWithPayload,
    SandboxedLauncher,
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionStatus {
    Resolved,
    ResolvedWithWarnings,
    Ambiguous,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SingleInstanceRisk {
    DedicatedBinary,
    IsolatedByProfile,
    IsolatedByPayload,
    SharedDefaultProfile,
    DbusActivatableBypass,
    UnknownSharedHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceDiscriminatorKind {
    AppAsar,
    UserDataDir,
    ProfileDirectory,
    PwaAppId,
    PwaOrigin,
    FirefoxProfile,
    FlatpakAppId,
    SnapApp,
    InterpreterScript,
    JavaJar,
    StartupWmClass,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InstanceDiscriminator {
    pub kind: InstanceDiscriminatorKind,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeAttributionStrength {
    OwnedCgroupV2,
    ProcessTreeOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnedScopeAnchor {
    DedicatedCgroupV2 {
        cgroup_path: String,
        cgroup_device: u64,
        cgroup_inode: u64,
        expected_root_pid: Option<(u32, u64)>,
    },
    ProcessTreeRoot {
        root_pid: u32,
        root_start_ticks: u64,
        expected_executable: Option<FileIdentityStamp>,
    },
}

pub fn is_shared_host_executable(basename: &str) -> bool {
    let lower = basename.to_ascii_lowercase();
    SHARED_HOST_EXECUTABLES.contains(&lower.as_str())
        || lower.starts_with("electron")
        || lower.starts_with("python3.")
        || lower.starts_with("python2.")
}

pub fn is_browser_host_executable(basename: &str) -> bool {
    let lower = basename.to_ascii_lowercase();
    BROWSER_HOST_EXECUTABLES.contains(&lower.as_str())
}

/// Rejects root, systemd user/session slices, `init.scope`, and malformed paths
/// so process-group attribution never claims an ambient desktop scope.
pub fn is_ambient_shared_cgroup(cgroup_path: &str) -> bool {
    if cgroup_path.is_empty() || cgroup_path == "/" || !cgroup_path.starts_with('/') {
        return true;
    }
    let segments: Vec<&str> = cgroup_path[1..].split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return true;
    }
    let Some(leaf) = segments.last().copied() else {
        return true;
    };
    leaf == "init.scope"
        || leaf.ends_with(".slice")
        || leaf.starts_with("session-")
        || leaf.starts_with("user@")
}

/// Strictly parses `http://` or `https://` URLs and returns only `<scheme>://<host>[:<port>]`,
/// stripping credentials, paths, query strings, and fragments.
pub fn normalize_url_origin(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > 2048
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let (scheme_raw, rest) = raw.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let hostport = match authority.rsplit_once('@') {
        Some((_, after)) => after,
        None => authority,
    };
    if hostport.is_empty() {
        return None;
    }
    if let Some(after_open) = hostport.strip_prefix('[') {
        let (addr_str, remainder) = after_open.split_once(']')?;
        let ip: Ipv6Addr = addr_str.parse().ok()?;
        let normalized_host = format!("[{ip}]");
        if remainder.is_empty() {
            return Some(format!("{scheme}://{normalized_host}"));
        }
        let port_str = remainder.strip_prefix(':')?;
        let port = parse_port(port_str)?;
        return Some(format!("{scheme}://{normalized_host}:{port}"));
    }

    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return None;
            }
            (h, Some(parse_port(p)?))
        }
        None => (hostport, None),
    };
    if host.is_empty()
        || host.starts_with('-')
        || host.ends_with('-')
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return None;
    }
    let lower_host = host.to_ascii_lowercase();
    match port {
        Some(p) => Some(format!("{scheme}://{lower_host}:{p}")),
        None => Some(format!("{scheme}://{lower_host}")),
    }
}

fn parse_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    (port != 0).then_some(port)
}

pub fn compute_instance_fingerprint(
    executable_key: &str,
    discriminators: &[InstanceDiscriminator],
) -> String {
    let unique: BTreeSet<&InstanceDiscriminator> = discriminators.iter().collect();
    let canonical: Vec<&InstanceDiscriminator> = unique.into_iter().collect();
    let encoded =
        serde_json::to_vec(&("roxiproxy-instance-identity-v1", executable_key, canonical))
            .unwrap_or_default();
    hex::encode(digest(&SHA256, &encoded).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ambient_shared_cgroups_and_accepts_dedicated_scope() {
        for ambient in [
            "",
            "/",
            "user.slice",
            "/init.scope",
            "/user.slice",
            "/user.slice/user-1000.slice",
            "/user.slice/user-1000.slice/session-1.scope",
            "/user.slice/user-1000.slice/user@1000.service",
            "/user.slice/user-1000.slice/user@1000.service/app.slice",
            "/../etc",
            "/user.slice//app.scope",
        ] {
            assert!(is_ambient_shared_cgroup(ambient), "should reject {ambient}");
        }
        assert!(!is_ambient_shared_cgroup(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/roxiproxy-app-1.scope"
        ));
    }

    #[test]
    fn normalizes_url_origins_and_strips_sensitive_components() {
        assert_eq!(
            normalize_url_origin("HTTPS://user:secret@ChatGPT.com:8443/c/123?token=abc#frag"),
            Some("https://chatgpt.com:8443".to_owned())
        );
        assert_eq!(
            normalize_url_origin("http://[::1]:8080/oauth/callback?code=secret"),
            Some("http://[::1]:8080".to_owned())
        );
        assert_eq!(normalize_url_origin("file:///etc/passwd"), None);
        assert_eq!(normalize_url_origin("https://bad host/a"), None);
        assert_eq!(normalize_url_origin("https://:443/a"), None);
    }

    #[test]
    fn identifies_shared_and_browser_hosts() {
        assert!(is_shared_host_executable("chromium"));
        assert!(is_browser_host_executable("Google-Chrome-Stable"));
        assert!(is_shared_host_executable("electron31"));
        assert!(is_shared_host_executable("python3.14"));
        assert!(!is_browser_host_executable("electron"));
        assert!(is_shared_host_executable("firefox"));
        assert!(!is_shared_host_executable("ChatGPT"));
    }

    #[test]
    fn instance_fingerprint_is_order_independent_and_distinct() {
        let a = vec![
            InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::ProfileDirectory,
                value: "Profile 1".into(),
            },
            InstanceDiscriminator {
                kind: InstanceDiscriminatorKind::UserDataDir,
                value: "/home/u/.config/a".into(),
            },
        ];
        let mut b = a.clone();
        b.reverse();
        assert_eq!(
            compute_instance_fingerprint("1:2", &a),
            compute_instance_fingerprint("1:2", &b)
        );
        let c = vec![InstanceDiscriminator {
            kind: InstanceDiscriminatorKind::UserDataDir,
            value: "/home/u/.config/b".into(),
        }];
        assert_ne!(
            compute_instance_fingerprint("1:2", &a),
            compute_instance_fingerprint("1:2", &c)
        );
    }
}
