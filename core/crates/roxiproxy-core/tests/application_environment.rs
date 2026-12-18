#![cfg(target_os = "linux")]
use roxiproxy_core::{
    paths::{AppPaths, XdgEnvironment},
    providers::{
        actions::{
            assemble_launch_environment, initialize_application_environment,
            inspect_application_environment, list_application_env_overrides,
            remove_application_env_override, set_application_env_override,
        },
        dto::{
            AssembleLaunchEnvironmentInput, ConflictCategory, ConflictDisposition, ConflictSource,
            SetApplicationEnvOverrideInput,
        },
        errors::ProviderError,
        models::{ApplicationId, EnvOperationKind, ProxyOverlayScheme, ProxyOverlaySpec},
        repositories::SqliteProfiles,
    },
};
use serde_json::Value;
use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};
use zeroize::Zeroizing;

fn test_paths(home: &Path) -> AppPaths {
    AppPaths::from_environment(XdgEnvironment {
        home: Some(home.to_path_buf()),
        ..Default::default()
    })
    .unwrap()
}

fn init_v9_store(paths: &AppPaths) -> SqliteProfiles {
    let mut repo = SqliteProfiles::open(paths.data_dir()).unwrap();
    assert_eq!(repo.initialize_groups().unwrap(), 2);
    assert_eq!(repo.initialize_subscriptions().unwrap(), 3);
    assert_eq!(repo.initialize_subscription_history().unwrap(), 4);
    assert_eq!(repo.initialize_refresh_policy().unwrap(), 5);
    assert_eq!(repo.initialize_detached_references().unwrap(), 6);
    assert_eq!(repo.initialize_probe_history().unwrap(), 7);
    assert_eq!(repo.initialize_session_probe_history().unwrap(), 8);
    assert_eq!(repo.initialize_applications().unwrap(), 9);
    repo
}

fn write_fixture_executable(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let script = r#"#!/usr/bin/python3
import json, os, subprocess, sys
child_code = "import json, os, sys; print(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ)}))"
out = subprocess.check_output(["/usr/bin/python3", "-I", "-c", child_code, *sys.argv[1:]], text=True)
grandchild = json.loads(out)
print(json.dumps({
    "child_argv": sys.argv[1:],
    "child_env": dict(os.environ),
    "grandchild": grandchild,
}))
"#;
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn write_desktop_entry(paths: &AppPaths, filename: &str, exec_line: &str) -> String {
    let apps_dir = paths.data_dir().parent().unwrap().join("applications");
    fs::create_dir_all(&apps_dir).unwrap();
    let desktop_path = apps_dir.join(filename);
    fs::write(
        &desktop_path,
        format!("[Desktop Entry]\nType=Application\nName={filename}\nExec={exec_line}\n"),
    )
    .unwrap();
    format!("desktop:{filename}")
}

fn register_app(
    paths: &AppPaths,
    repo: &mut SqliteProfiles,
    app_id: &str,
    exe: &Path,
    desktop_filename: &str,
) -> u64 {
    let desktop_file = paths
        .data_dir()
        .parent()
        .unwrap()
        .join("applications")
        .join(desktop_filename);
    let saved = repo
        .add_application(
            &ApplicationId::parse(app_id).unwrap(),
            "desktop",
            Some(&desktop_file.to_string_lossy()),
            Some(&exe.to_string_lossy()),
        )
        .unwrap();
    saved.revision
}

fn run_assembled(
    assembled: &roxiproxy_core::providers::models::AssembledLaunchEnvironment,
) -> Value {
    let out = Command::new(assembled.program())
        .args(assembled.args())
        .env_clear()
        .envs(assembled.env())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn codex_runtime_var_inherits_by_default_with_redacted_conflict_report() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let paths = test_paths(&home);
    let exe = home.join("opt/chatgpt/ChatGPT");
    write_fixture_executable(&exe);
    let app_id = write_desktop_entry(&paths, "chatgpt.desktop", &format!("{} %U", exe.display()));

    let mut session_env = BTreeMap::new();
    session_env.insert(
        "CODEX_CLI_PATH".to_owned(),
        "/synthetic/mise/shims/codex-secret".to_owned(),
    );
    session_env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());

    let report = inspect_application_environment(&paths, &app_id, &session_env).unwrap();
    assert!(!report.env_policy_initialized);
    assert!(!report.execution_authorized);
    assert!(!report.global_environment_mutated);
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(report.conflicts[0].name, "CODEX_CLI_PATH");
    assert_eq!(
        report.conflicts[0].category,
        ConflictCategory::RuntimeOverride
    );
    assert_eq!(report.conflicts[0].source, ConflictSource::InheritedSession);
    assert_eq!(
        report.conflicts[0].disposition,
        ConflictDisposition::InheritedUnchanged
    );
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(!report_json.contains("codex-secret"));
    assert!(!report_json.contains("/synthetic/mise"));

    let (assembled, _) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_id,
            proxy_overlay: None,
        },
        &session_env,
    )
    .unwrap();
    let observed = run_assembled(&assembled);
    assert_eq!(
        observed["child_env"]["CODEX_CLI_PATH"],
        "/synthetic/mise/shims/codex-secret"
    );
    assert_eq!(
        observed["grandchild"]["env"]["CODEX_CLI_PATH"],
        "/synthetic/mise/shims/codex-secret"
    );
}

#[test]
fn consented_per_app_unset_isolates_child_and_grandchild_without_mutating_parent_or_sibling() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let paths = test_paths(&home);
    let exe_a = home.join("opt/chatgpt/ChatGPT");
    let exe_b = home.join("opt/sibling/OtherApp");
    write_fixture_executable(&exe_a);
    write_fixture_executable(&exe_b);
    let app_a = write_desktop_entry(&paths, "chatgpt.desktop", &exe_a.to_string_lossy());
    let app_b = write_desktop_entry(&paths, "sibling.desktop", &exe_b.to_string_lossy());

    let mut repo = init_v9_store(&paths);
    let rev_a = register_app(&paths, &mut repo, &app_a, &exe_a, "chatgpt.desktop");
    let _rev_b = register_app(&paths, &mut repo, &app_b, &exe_b, "sibling.desktop");
    drop(repo);

    assert_eq!(
        initialize_application_environment(&paths, true).unwrap(),
        10
    );
    let updated = set_application_env_override(
        &paths,
        SetApplicationEnvOverrideInput {
            application_id: app_a.clone(),
            revision: rev_a,
            variable: "CODEX_CLI_PATH".to_owned(),
            operation: EnvOperationKind::Unset,
            value: None,
        },
        true,
    )
    .unwrap();
    assert_eq!(updated.revision, rev_a + 1);

    let mut session_env = BTreeMap::new();
    session_env.insert(
        "CODEX_CLI_PATH".to_owned(),
        "/synthetic/mise/shims/codex-secret".to_owned(),
    );
    session_env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());

    let (assembled_a, report_a) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_a,
            proxy_overlay: None,
        },
        &session_env,
    )
    .unwrap();
    let (assembled_b, report_b) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_b,
            proxy_overlay: None,
        },
        &session_env,
    )
    .unwrap();

    assert_eq!(
        report_a.conflicts[0].disposition,
        ConflictDisposition::UnsetByAppPolicy
    );
    assert_eq!(
        report_b.conflicts[0].disposition,
        ConflictDisposition::InheritedUnchanged
    );

    let (obs_a, obs_b) = std::thread::scope(|s| {
        let ha = s.spawn(|| run_assembled(&assembled_a));
        let hb = s.spawn(|| run_assembled(&assembled_b));
        (ha.join().unwrap(), hb.join().unwrap())
    });

    assert!(obs_a["child_env"].get("CODEX_CLI_PATH").is_none());
    assert!(obs_a["grandchild"]["env"].get("CODEX_CLI_PATH").is_none());
    assert_eq!(
        obs_b["child_env"]["CODEX_CLI_PATH"],
        "/synthetic/mise/shims/codex-secret"
    );
    assert_eq!(
        obs_b["grandchild"]["env"]["CODEX_CLI_PATH"],
        "/synthetic/mise/shims/codex-secret"
    );
}

#[test]
fn concurrent_apps_receive_distinct_proxy_endpoints_with_consistent_aliases() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let paths = test_paths(&home);
    let exe_a = home.join("opt/app-a/bin");
    let exe_b = home.join("opt/app-b/bin");
    write_fixture_executable(&exe_a);
    write_fixture_executable(&exe_b);
    let app_a = write_desktop_entry(&paths, "app-a.desktop", &exe_a.to_string_lossy());
    let app_b = write_desktop_entry(&paths, "app-b.desktop", &exe_b.to_string_lossy());

    let mut session_env = BTreeMap::new();
    session_env.insert("HTTP_PROXY".to_owned(), "http://127.0.0.1:2080".to_owned());
    session_env.insert("https_proxy".to_owned(), "http://127.0.0.1:2080".to_owned());
    session_env.insert("FTP_PROXY".to_owned(), "http://127.0.0.1:2080".to_owned());
    session_env.insert("CODEX_CLI_PATH".to_owned(), "/synthetic/codex".to_owned());
    session_env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());

    let (assembled_a, report_a) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_a,
            proxy_overlay: Some(ProxyOverlaySpec {
                scheme: ProxyOverlayScheme::Http,
                loopback_port: Some(41001),
                no_proxy: Some("localhost,127.0.0.1".to_owned()),
                apply_chromium_flags: false,
                disable_quic: false,
                explicit_direct_flag: false,
            }),
        },
        &session_env,
    )
    .unwrap();
    let (assembled_b, report_b) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_b,
            proxy_overlay: Some(ProxyOverlaySpec {
                scheme: ProxyOverlayScheme::Socks5h,
                loopback_port: Some(42002),
                no_proxy: None,
                apply_chromium_flags: false,
                disable_quic: false,
                explicit_direct_flag: false,
            }),
        },
        &session_env,
    )
    .unwrap();

    assert!(report_a.proxy_adapter_applied);
    assert_eq!(report_a.proxy_scheme, Some("http"));
    assert_eq!(report_b.proxy_scheme, Some("socks5h"));
    assert!(!serde_json::to_string(&report_a).unwrap().contains("2080"));
    assert!(!serde_json::to_string(&report_a).unwrap().contains("41001"));

    let (obs_a, obs_b) = std::thread::scope(|s| {
        let ha = s.spawn(|| run_assembled(&assembled_a));
        let hb = s.spawn(|| run_assembled(&assembled_b));
        (ha.join().unwrap(), hb.join().unwrap())
    });

    for key in [
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
    ] {
        assert_eq!(obs_a["child_env"][key], "http://127.0.0.1:41001");
        assert_eq!(obs_b["child_env"][key], "socks5h://127.0.0.1:42002");
    }
    assert_eq!(obs_a["child_env"]["NO_PROXY"], "localhost,127.0.0.1");
    assert_eq!(obs_a["child_env"]["no_proxy"], "localhost,127.0.0.1");
    assert!(obs_a["child_env"].get("FTP_PROXY").is_none());
    assert!(obs_b["child_env"].get("NO_PROXY").is_none());
    assert!(obs_b["child_env"].get("FTP_PROXY").is_none());
    assert_eq!(obs_a["child_env"]["CODEX_CLI_PATH"], "/synthetic/codex");
    assert_eq!(obs_b["child_env"]["CODEX_CLI_PATH"], "/synthetic/codex");
}

#[test]
fn chromium_flags_env_prefix_separator_and_shell_injection_resistance() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let paths = test_paths(&home);
    let exe = home.join("opt/electron/fake-electron");
    write_fixture_executable(&exe);
    let sentinel = root.path().join("should-not-exist");
    let exec_line = format!(
        "env HTTP_PROXY=http://127.0.0.1:2080 CUSTOM_FLAG=keep {} \
         --proxy-server=http://127.0.0.1:2080 --enable-quic --user-data-dir=/tmp/profile-a \
         --note \"x; touch {}\" -- --proxy-server=literal-arg",
        exe.display(),
        sentinel.display()
    );
    let app_id = write_desktop_entry(&paths, "electron.desktop", &exec_line);

    let mut session_env = BTreeMap::new();
    session_env.insert("PATH".to_owned(), "/usr/bin:/bin".to_owned());

    let (assembled, report) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_id.clone(),
            proxy_overlay: Some(ProxyOverlaySpec {
                scheme: ProxyOverlayScheme::Http,
                loopback_port: Some(41001),
                no_proxy: Some("localhost".to_owned()),
                apply_chromium_flags: true,
                disable_quic: true,
                explicit_direct_flag: false,
            }),
        },
        &session_env,
    )
    .unwrap();

    assert!(report.chromium_flags_applied);
    assert!(report.quic_disabled);
    assert!(report.conflicts.iter().any(|c| {
        c.name == "HTTP_PROXY"
            && c.category == ConflictCategory::ProxyEnvironment
            && c.source == ConflictSource::DesktopEnvPrefix
            && c.disposition == ConflictDisposition::ManagedByProxyAdapter
    }));
    assert!(report.conflicts.iter().any(|c| {
        c.name == "--proxy-server"
            && c.category == ConflictCategory::ChromiumProxyFlag
            && c.source == ConflictSource::DesktopArgv
            && c.disposition == ConflictDisposition::ManagedByProxyAdapter
    }));
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(!report_json.contains("2080"));
    assert!(!report_json.contains("keep"));

    assert_eq!(
        assembled.args(),
        &[
            "--proxy-server=http://127.0.0.1:41001",
            "--proxy-bypass-list=localhost",
            "--disable-quic",
            "--user-data-dir=/tmp/profile-a",
            "--note",
            &format!("x; touch {}", sentinel.display()),
            "--",
            "--proxy-server=literal-arg",
        ]
    );

    let observed = run_assembled(&assembled);
    assert!(!sentinel.exists());
    assert_eq!(observed["child_env"]["CUSTOM_FLAG"], "keep");
    assert_eq!(
        observed["child_env"]["HTTP_PROXY"],
        "http://127.0.0.1:41001"
    );
    assert_eq!(
        observed["grandchild"]["argv"],
        serde_json::json!(assembled.args())
    );

    // Dangling --proxy-server value flag and unsupported env -i fail closed.
    let bad_flag_app = write_desktop_entry(
        &paths,
        "bad-flag.desktop",
        &format!("{} --proxy-server --user-data-dir=/tmp/b", exe.display()),
    );
    assert!(matches!(
        assemble_launch_environment(
            &paths,
            AssembleLaunchEnvironmentInput {
                application_id: bad_flag_app,
                proxy_overlay: None,
            },
            &session_env,
        ),
        Err(ProviderError::InvalidField("chromium_proxy_flag"))
    ));

    let bad_env_app = write_desktop_entry(
        &paths,
        "bad-env.desktop",
        &format!("env -i {}", exe.display()),
    );
    assert!(matches!(
        assemble_launch_environment(
            &paths,
            AssembleLaunchEnvironmentInput {
                application_id: bad_env_app,
                proxy_overlay: None,
            },
            &session_env,
        ),
        Err(ProviderError::InvalidField("desktop_env_prefix"))
    ));
}

#[test]
fn explicit_direct_policy_strips_proxy_env_and_chromium_flags_while_keeping_runtime_vars() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let paths = test_paths(&home);
    let exe = home.join("opt/app/electron");
    write_fixture_executable(&exe);
    let app_id = write_desktop_entry(
        &paths,
        "direct.desktop",
        &format!(
            "{} --proxy-server http://127.0.0.1:2080 --keep-arg",
            exe.display()
        ),
    );

    let mut session_env = BTreeMap::new();
    session_env.insert(
        "ALL_PROXY".to_owned(),
        "socks5h://127.0.0.1:2080".to_owned(),
    );
    session_env.insert("https_proxy".to_owned(), "http://127.0.0.1:2080".to_owned());
    session_env.insert("CODEX_CLI_PATH".to_owned(), "/synthetic/codex".to_owned());

    let (assembled, report) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_id,
            proxy_overlay: Some(ProxyOverlaySpec {
                scheme: ProxyOverlayScheme::Direct,
                loopback_port: None,
                no_proxy: None,
                apply_chromium_flags: true,
                disable_quic: false,
                explicit_direct_flag: true,
            }),
        },
        &session_env,
    )
    .unwrap();

    assert_eq!(report.proxy_scheme, Some("direct"));
    assert!(report.chromium_flags_applied);
    assert!(report.conflicts.iter().any(|c| {
        c.name == "ALL_PROXY" && c.disposition == ConflictDisposition::StrippedForExplicitDirect
    }));
    assert!(report.conflicts.iter().any(|c| {
        c.name == "--proxy-server"
            && c.disposition == ConflictDisposition::StrippedForExplicitDirect
    }));
    assert!(!assembled.env().contains_key("ALL_PROXY"));
    assert!(!assembled.env().contains_key("https_proxy"));
    assert_eq!(
        assembled.env().get("CODEX_CLI_PATH").map(String::as_str),
        Some("/synthetic/codex")
    );
    assert_eq!(assembled.args(), &["--no-proxy-server", "--keep-arg"]);
}

#[test]
fn encryption_at_rest_revision_fencing_cascade_and_v9_compatibility() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let paths = test_paths(&home);
    let exe = home.join("opt/app/bin");
    write_fixture_executable(&exe);
    let app_id = write_desktop_entry(&paths, "sec.desktop", &exe.to_string_lossy());

    let mut repo = init_v9_store(&paths);
    let rev = register_app(&paths, &mut repo, &app_id, &exe, "sec.desktop");
    drop(repo);

    // v9 remains readable without automatic migration to v10.
    let v9_summary = list_application_env_overrides(&paths, &app_id).unwrap();
    assert!(!v9_summary.initialized);
    assert!(v9_summary.overrides.is_empty());
    let mut session_env = BTreeMap::new();
    session_env.insert("CODEX_CLI_PATH".to_owned(), "/synthetic/codex".to_owned());
    let (_, v9_report) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_id.clone(),
            proxy_overlay: None,
        },
        &session_env,
    )
    .unwrap();
    assert!(!v9_report.env_policy_initialized);

    // Consent required for schema upgrade and mutations.
    assert!(matches!(
        initialize_application_environment(&paths, false),
        Err(ProviderError::ConsentRequired)
    ));
    assert_eq!(
        initialize_application_environment(&paths, true).unwrap(),
        10
    );

    // Proxy-managed variable refused.
    for proxy_var in ["HTTP_PROXY", "all_proxy", "NO_PROXY", "SOCKS_PROXY"] {
        assert!(matches!(
            set_application_env_override(
                &paths,
                SetApplicationEnvOverrideInput {
                    application_id: app_id.clone(),
                    revision: rev,
                    variable: proxy_var.to_owned(),
                    operation: EnvOperationKind::Unset,
                    value: None,
                },
                true,
            ),
            Err(ProviderError::InvalidField("proxy_managed_variable"))
        ));
    }

    // Stale revision rejected.
    assert!(matches!(
        set_application_env_override(
            &paths,
            SetApplicationEnvOverrideInput {
                application_id: app_id.clone(),
                revision: rev + 99,
                variable: "MY_SECRET_ENV".to_owned(),
                operation: EnvOperationKind::Set,
                value: Some(Zeroizing::new("secret-path-marker".to_owned())),
            },
            true,
        ),
        Err(ProviderError::Conflict)
    ));

    // Encrypted Set round-trip without plaintext in sqlite or redacted reports/Debug.
    let marker = "secret-path-marker-9988";
    let saved = set_application_env_override(
        &paths,
        SetApplicationEnvOverrideInput {
            application_id: app_id.clone(),
            revision: rev,
            variable: "MY_SECRET_ENV".to_owned(),
            operation: EnvOperationKind::Set,
            value: Some(Zeroizing::new(marker.to_owned())),
        },
        true,
    )
    .unwrap();
    assert_eq!(saved.revision, rev + 1);

    let db_bytes = fs::read(paths.data_dir().join("profiles/profiles.sqlite3")).unwrap();
    assert!(
        !db_bytes
            .windows(marker.len())
            .any(|w| w == marker.as_bytes())
    );

    let summary = list_application_env_overrides(&paths, &app_id).unwrap();
    assert!(summary.initialized);
    assert_eq!(summary.overrides.len(), 1);
    assert!(summary.overrides[0].has_value);
    assert!(!serde_json::to_string(&summary).unwrap().contains(marker));

    let report = inspect_application_environment(&paths, &app_id, &session_env).unwrap();
    assert!(!serde_json::to_string(&report).unwrap().contains(marker));

    let (assembled, _) = assemble_launch_environment(
        &paths,
        AssembleLaunchEnvironmentInput {
            application_id: app_id.clone(),
            proxy_overlay: None,
        },
        &session_env,
    )
    .unwrap();
    assert_eq!(
        assembled.env().get("MY_SECRET_ENV").map(String::as_str),
        Some(marker)
    );
    assert!(!format!("{assembled:?}").contains(marker));

    // Remove override requires consent and exact revision.
    assert!(matches!(
        remove_application_env_override(&paths, &app_id, saved.revision, "MY_SECRET_ENV", false),
        Err(ProviderError::ConsentRequired)
    ));
    let removed =
        remove_application_env_override(&paths, &app_id, saved.revision, "MY_SECRET_ENV", true)
            .unwrap();
    assert_eq!(removed.revision, saved.revision + 1);

    // Re-add and verify removing application cascades to application_env_overrides.
    let readded = set_application_env_override(
        &paths,
        SetApplicationEnvOverrideInput {
            application_id: app_id.clone(),
            revision: removed.revision,
            variable: "CODEX_CLI_PATH".to_owned(),
            operation: EnvOperationKind::Unset,
            value: None,
        },
        true,
    )
    .unwrap();
    let mut repo = SqliteProfiles::open(paths.data_dir()).unwrap();
    repo.remove_application(&ApplicationId::parse(&app_id).unwrap(), readded.revision)
        .unwrap();
    drop(repo);
    assert!(matches!(
        list_application_env_overrides(&paths, &app_id),
        Err(ProviderError::NotFound)
    ));
}
