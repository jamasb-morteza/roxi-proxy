#![cfg(target_os = "linux")]
use ring::digest::{SHA256, digest};
use roxiproxy_core::{
    paths::{AppPaths, XdgEnvironment},
    providers::{
        actions::{
            assign_application_group, clear_application_group_policy, create_application_group,
            execute_guarded_launch, execute_guarded_launch_with_guard_and_roots,
            inspect_application_identity_from_roots, install_managed_launcher_with_roots,
            list_managed_launchers, preview_managed_launcher_with_roots,
            reconcile_managed_launchers, restore_managed_launcher, set_application_env_override,
            set_application_group_policy, set_application_policy,
        },
        contracts::{LaunchScopeGuard, ProfileRepository},
        dto::{
            GuardedLaunchRequest, InstallManagedLauncherInput, ManagedLauncherPreview,
            RestoreManagedLauncherInput, SetApplicationEnvOverrideInput,
        },
        errors::ProviderError,
        models::{
            ApplicationCompatibility, ApplicationId, ApplicationMode, ApplicationPolicy, EngineId,
            EnvOperationKind, GuardReleaseReason, LauncherDriftState, ManagedLauncherPhase,
            ProfileSpec, Protocol, ProxyOverlayScheme, ProxyOverlaySpec, ScopeGuardLease,
            ScopeGuardStartRequest, Security, SingleInstanceLaunchPolicy, SingleInstanceStrategy,
            Transport,
        },
        repositories::SqliteProfiles,
    },
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::Mutex,
    time::Duration,
};
use zeroize::Zeroizing;

struct ChildGuard {
    child: Child,
    stdin: Option<ChildStdin>,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_retrying_busy(cmd: &mut Command) -> Child {
    for attempt in 0..20 {
        match cmd.spawn() {
            Ok(child) => return child,
            Err(err) if err.raw_os_error() == Some(26) && attempt < 19 => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("failed to spawn fixture: {err}"),
        }
    }
    unreachable!()
}

fn test_paths(home: &Path) -> AppPaths {
    AppPaths::from_environment(XdgEnvironment {
        home: Some(home.to_path_buf()),
        ..Default::default()
    })
    .unwrap()
}

fn init_v10_store(
    paths: &AppPaths,
) -> (SqliteProfiles, roxiproxy_core::providers::models::Profile) {
    let mut repo = SqliteProfiles::open(paths.data_dir()).unwrap();
    let profile = repo
        .create(
            &ProfileSpec {
                label: "QA Native".into(),
                engine: EngineId::Native,
                protocol: Protocol::Socks5,
                host: "fixture.test".into(),
                port: 1080,
                transport: Transport::Tcp,
                security: Security::None,
            },
            None,
        )
        .unwrap();
    assert_eq!(repo.initialize_groups().unwrap(), 2);
    assert_eq!(repo.initialize_subscriptions().unwrap(), 3);
    assert_eq!(repo.initialize_subscription_history().unwrap(), 4);
    assert_eq!(repo.initialize_refresh_policy().unwrap(), 5);
    assert_eq!(repo.initialize_detached_references().unwrap(), 6);
    assert_eq!(repo.initialize_probe_history().unwrap(), 7);
    assert_eq!(repo.initialize_session_probe_history().unwrap(), 8);
    assert_eq!(repo.initialize_applications().unwrap(), 9);
    assert_eq!(repo.initialize_application_environment().unwrap(), 10);
    (repo, profile)
}

fn copy_elf(src: &Path, dst: &Path) -> PathBuf {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::copy(fs::canonicalize(src).unwrap(), dst).unwrap();
    fs::set_permissions(dst, fs::Permissions::from_mode(0o700)).unwrap();
    dst.to_path_buf()
}

fn init_isolated_python(home: &Path) -> PathBuf {
    copy_elf(Path::new("/usr/bin/python3.14"), &home.join("bin/python3"))
}

fn write_py_app(py_interp: &Path, path: &Path, output_json: Option<&Path>, wait_forever: bool) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let write_block = match output_json {
        Some(out) => format!(
            "with open({:?}, 'w') as f:\n    json.dump({{'argv': sys.argv[1:], 'env': dict(os.environ), 'cwd': os.getcwd()}}, f)\n",
            out.to_string_lossy().as_ref()
        ),
        None => String::new(),
    };
    let tail = if wait_forever {
        "time.sleep(30)"
    } else if output_json.is_some() {
        "time.sleep(0.35)"
    } else {
        "pass"
    };
    let script = format!(
        "#!{}\nimport json, os, sys, time\n{write_block}{tail}\n",
        py_interp.display()
    );
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn write_desktop(root: &Path, rel: &str, content: &str) -> PathBuf {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content).unwrap();
    p
}

fn install_from_preview(
    paths: &AppPaths,
    roots: &[PathBuf],
    preview: &ManagedLauncherPreview,
    consent: bool,
) -> Result<roxiproxy_core::providers::dto::ManagedLauncherRecordDto, ProviderError> {
    let manifest = preview.policy_manifest.as_ref().unwrap();
    install_managed_launcher_with_roots(
        paths,
        roots,
        &InstallManagedLauncherInput {
            application_id: preview.application_id.clone(),
            expected_application_revision: manifest.application_revision,
            expected_identity_digest: manifest.identity_review_digest.clone(),
            expected_manifest_sha256: manifest.manifest_sha256.clone(),
            consent,
        },
        None,
    )
}

struct MockScopeGuard {
    events: Mutex<Vec<String>>,
    overlay: Option<ProxyOverlaySpec>,
    guard_active: bool,
    fail_verify: bool,
    on_verify: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Default for MockScopeGuard {
    fn default() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            overlay: Some(ProxyOverlaySpec {
                scheme: ProxyOverlayScheme::Socks5h,
                loopback_port: Some(49152),
                no_proxy: Some("localhost,127.0.0.1".into()),
                apply_chromium_flags: true,
                disable_quic: true,
                explicit_direct_flag: false,
            }),
            guard_active: true,
            fail_verify: false,
            on_verify: None,
        }
    }
}

impl MockScopeGuard {
    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

impl LaunchScopeGuard for MockScopeGuard {
    fn start_scope_and_guard(
        &self,
        _request: &ScopeGuardStartRequest,
    ) -> Result<ScopeGuardLease, ProviderError> {
        self.events
            .lock()
            .unwrap()
            .push("start_scope_and_guard".into());
        Ok(ScopeGuardLease {
            lease_id: "lease-test-1".into(),
            generation: 1,
            scope_anchor: None,
            proxy_overlay: self.overlay.clone(),
            guard_active: self.guard_active,
        })
    }

    fn verify_guard_active(&self, lease: &ScopeGuardLease) -> Result<(), ProviderError> {
        self.events
            .lock()
            .unwrap()
            .push("verify_guard_active".into());
        if let Some(ref hook) = self.on_verify {
            hook();
        }
        if self.fail_verify || !lease.guard_active {
            return Err(ProviderError::Conflict);
        }
        Ok(())
    }

    fn revoke_and_release(
        &self,
        _lease: ScopeGuardLease,
        reason: GuardReleaseReason,
    ) -> Result<(), ProviderError> {
        let label = match reason {
            GuardReleaseReason::PreExecAborted => "pre_exec_aborted",
            GuardReleaseReason::SpawnFailed => "spawn_failed",
            GuardReleaseReason::ProcessExited => "process_exited",
            GuardReleaseReason::LaunchInvalidated => "launch_invalidated",
        };
        self.events
            .lock()
            .unwrap()
            .push(format!("revoke_and_release:{label}"));
        Ok(())
    }
}

#[test]
fn policy_generation_group_precedence_and_refuses_broad_shared_rules() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    fs::create_dir_all(&home).unwrap();
    let paths = test_paths(&home);
    let user_apps = home.join(".local/share/applications");
    fs::create_dir_all(&user_apps).unwrap();

    let (mut repo, profile) = init_v10_store(&paths);
    let py = init_isolated_python(&home);
    let exe_app = home.join("opt/my-app.py");
    write_py_app(&py, &exe_app, None, false);
    let desktop_path = write_desktop(
        &user_apps,
        "my-app.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=MyApp\nExec={} %U\n",
            exe_app.display()
        ),
    );
    let app_id = "desktop:my-app.desktop";
    let parsed_id = ApplicationId::parse(app_id).unwrap();
    repo.add_application(
        &parsed_id,
        "desktop",
        Some(desktop_path.to_str().unwrap()),
        Some(exe_app.to_str().unwrap()),
    )
    .unwrap();
    drop(repo);

    // Without policy -> EXPLICIT_POLICY_REQUIRED.
    let no_rule =
        preview_managed_launcher_with_roots(&paths, std::slice::from_ref(&user_apps), app_id, None)
            .unwrap();
    assert!(!no_rule.installable);
    assert!(!no_rule.execution_authorized);
    assert!(!no_rule.managed_launcher);
    assert!(
        no_rule
            .blocking_reasons
            .contains(&"EXPLICIT_POLICY_REQUIRED")
    );

    // Individual rule -> effective_source == "application".
    let m1 = set_application_policy(
        &paths,
        app_id,
        1,
        ApplicationPolicy {
            profile_id: Some(profile.id.clone()),
            profile_revision: Some(profile.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();
    let p_ind =
        preview_managed_launcher_with_roots(&paths, std::slice::from_ref(&user_apps), app_id, None)
            .unwrap();
    assert!(p_ind.installable);
    assert_eq!(
        p_ind.policy_manifest.as_ref().unwrap().effective_source,
        "application"
    );

    // Group overrides individual -> effective_source == "group".
    let group = create_application_group(&paths, "Work", true).unwrap();
    let mut repo2 = SqliteProfiles::open(paths.data_dir()).unwrap();
    let profile2 = repo2
        .create(
            &ProfileSpec {
                label: "Group Profile".into(),
                engine: EngineId::Native,
                protocol: Protocol::Http,
                host: "group.test".into(),
                port: 8080,
                transport: Transport::Tcp,
                security: Security::None,
            },
            None,
        )
        .unwrap();
    drop(repo2);
    set_application_group_policy(
        &paths,
        &group.id,
        group.revision,
        ApplicationPolicy {
            profile_id: Some(profile2.id.clone()),
            profile_revision: Some(profile2.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Standard,
        },
        true,
    )
    .unwrap();
    assign_application_group(&paths, app_id, m1.revision, Some(&group.id), true).unwrap();

    let p_grp =
        preview_managed_launcher_with_roots(&paths, std::slice::from_ref(&user_apps), app_id, None)
            .unwrap();
    assert!(p_grp.installable);
    let m_grp = p_grp.policy_manifest.as_ref().unwrap();
    assert_eq!(m_grp.effective_source, "group");
    assert_eq!(m_grp.profile_id.as_deref(), Some(profile2.id.as_str()));

    let m_grp_rev = m_grp.group_revision.unwrap();

    // Clearing group rule restores individual policy.
    clear_application_group_policy(&paths, &group.id, m_grp_rev, true).unwrap();
    let p_reverted =
        preview_managed_launcher_with_roots(&paths, std::slice::from_ref(&user_apps), app_id, None)
            .unwrap();
    assert_eq!(
        p_reverted
            .policy_manifest
            .as_ref()
            .unwrap()
            .effective_source,
        "application"
    );

    // Chromium PWA without --user-data-dir is refused as broad shared host.
    let chromium = copy_elf(Path::new("/bin/sh"), &home.join("opt/chromium"));
    let pwa_desktop = write_desktop(
        &user_apps,
        "pwa.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=PWA\nExec={} --app=https://chatgpt.com\n",
            chromium.display()
        ),
    );
    let mut repo3 = SqliteProfiles::open(paths.data_dir()).unwrap();
    let pwa_id = ApplicationId::parse("desktop:pwa.desktop").unwrap();
    repo3
        .add_application(
            &pwa_id,
            "pwa",
            Some(pwa_desktop.to_str().unwrap()),
            Some(chromium.to_str().unwrap()),
        )
        .unwrap();
    drop(repo3);
    set_application_policy(
        &paths,
        "desktop:pwa.desktop",
        1,
        ApplicationPolicy {
            profile_id: Some(profile.id.clone()),
            profile_revision: Some(profile.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Electron,
        },
        true,
    )
    .unwrap();
    let pwa_preview = preview_managed_launcher_with_roots(
        &paths,
        std::slice::from_ref(&user_apps),
        "desktop:pwa.desktop",
        None,
    )
    .unwrap();
    assert!(!pwa_preview.installable);
    assert!(
        pwa_preview
            .blocking_reasons
            .contains(&"SHARED_DEFAULT_PROFILE_REQUIRES_ISOLATION")
    );
    assert_eq!(
        pwa_preview
            .policy_manifest
            .unwrap()
            .single_instance_strategy,
        SingleInstanceStrategy::BlockedSharedDefaultProfile
    );

    // User exec:<hash> binary -> NON_DESKTOP_APPLICATION.
    let exec_preview = preview_managed_launcher_with_roots(
        &paths,
        &[user_apps],
        "exec:0123456789abcdef0123456789abcdef",
        None,
    )
    .unwrap();
    assert!(!exec_preview.installable);
    assert!(
        exec_preview
            .blocking_reasons
            .contains(&"NON_DESKTOP_APPLICATION")
    );
}

#[test]
fn transactional_install_backup_tamper_detection_and_byte_exact_restore() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    fs::create_dir_all(&home).unwrap();
    let paths = test_paths(&home);
    let user_apps = home.join(".local/share/applications");

    let (mut repo, profile) = init_v10_store(&paths);
    let py = init_isolated_python(&home);
    let exe_app = home.join("opt/chat.py");
    write_py_app(&py, &exe_app, None, false);
    let original_desktop_bytes = format!(
        "[Desktop Entry]\nType=Application\nName=Chat\nName[fa]=گفتگو\nIcon=chat-icon\nCategories=Network;\nDBusActivatable=true\nActions=NewWin;\nExec={} --title=100%% %i %U\n\n[Desktop Action NewWin]\nName=New Window\nExec={} --new-window\n",
        exe_app.display(),
        exe_app.display()
    );
    let desktop_path = write_desktop(&user_apps, "chat.desktop", &original_desktop_bytes);
    let app_id = "desktop:chat.desktop";
    repo.add_application(
        &ApplicationId::parse(app_id).unwrap(),
        "desktop",
        Some(desktop_path.to_str().unwrap()),
        Some(exe_app.to_str().unwrap()),
    )
    .unwrap();
    drop(repo);
    set_application_policy(
        &paths,
        app_id,
        1,
        ApplicationPolicy {
            profile_id: Some(profile.id),
            profile_revision: Some(profile.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();

    let preview =
        preview_managed_launcher_with_roots(&paths, std::slice::from_ref(&user_apps), app_id, None)
            .unwrap();
    assert!(preview.installable);
    assert!(preview.original_exists_at_target);
    let pm = preview.policy_manifest.as_ref().unwrap();
    assert!(pm.dbus_activation_disabled);
    assert_eq!(pm.stripped_desktop_actions, 1);
    assert_eq!(
        pm.single_instance_strategy,
        SingleInstanceStrategy::DbusActivationDisabled
    );
    assert_eq!(pm.preserved_field_codes, vec!["%i", "%U"]);

    // Refuses install without consent or with wrong digest.
    assert!(matches!(
        install_from_preview(&paths, std::slice::from_ref(&user_apps), &preview, false),
        Err(ProviderError::ConsentRequired)
    ));
    let mut bad_preview = preview.clone();
    bad_preview
        .policy_manifest
        .as_mut()
        .unwrap()
        .manifest_sha256 = "0".repeat(64);
    assert!(matches!(
        install_from_preview(&paths, std::slice::from_ref(&user_apps), &bad_preview, true),
        Err(ProviderError::Conflict)
    ));

    // Install succeeds and rewrites desktop atomically.
    let installed =
        install_from_preview(&paths, std::slice::from_ref(&user_apps), &preview, true).unwrap();
    assert_eq!(installed.generation, 1);
    assert_eq!(installed.phase, ManagedLauncherPhase::Installed);
    assert_eq!(installed.drift, LauncherDriftState::MatchesInstalled);
    let managed_text = fs::read_to_string(&desktop_path).unwrap();
    assert!(managed_text.contains("X-RoxiProxy-Managed=true"));
    assert!(managed_text.contains("DBusActivatable=false"));
    assert!(managed_text.contains("Name[fa]=گفتگو"));
    assert!(!managed_text.contains("[Desktop Action NewWin]"));
    assert!(managed_text.contains("-- %i %U"));

    // Duplicate install is refused.
    assert!(matches!(
        install_from_preview(&paths, std::slice::from_ref(&user_apps), &preview, true),
        Err(ProviderError::Conflict)
    ));

    // External tamper triggers drift detection and refuses overwrite without force flag.
    fs::write(
        &desktop_path,
        "[Desktop Entry]\nType=Application\nName=Tampered\nExec=/bin/false\n",
    )
    .unwrap();
    let status = list_managed_launchers(&paths).unwrap();
    assert_eq!(
        status.records[0].drift,
        LauncherDriftState::ExternallyModified
    );
    assert!(matches!(
        restore_managed_launcher(
            &paths,
            &RestoreManagedLauncherInput {
                application_id: app_id.into(),
                expected_generation: 1,
                force_overwrite_modified: false,
                consent: true,
            }
        ),
        Err(ProviderError::Conflict)
    ));

    // Forced restore restores exact original bytes and keeps monotonic next_generation.
    let restored = restore_managed_launcher(
        &paths,
        &RestoreManagedLauncherInput {
            application_id: app_id.into(),
            expected_generation: 1,
            force_overwrite_modified: true,
            consent: true,
        },
    )
    .unwrap();
    assert_eq!(restored.phase, ManagedLauncherPhase::Restored);
    assert_eq!(
        fs::read_to_string(&desktop_path).unwrap(),
        original_desktop_bytes
    );

    let preview2 =
        preview_managed_launcher_with_roots(&paths, std::slice::from_ref(&user_apps), app_id, None)
            .unwrap();
    let reinstalled =
        install_from_preview(&paths, std::slice::from_ref(&user_apps), &preview2, true).unwrap();
    assert_eq!(reinstalled.generation, 2);
}

#[test]
fn system_shadowed_desktop_install_and_clean_override_removal() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let user_apps = home.join(".local/share/applications");
    let sys_apps = temp
        .path()
        .canonicalize()
        .unwrap()
        .join("usr/share/applications");
    fs::create_dir_all(&user_apps).unwrap();
    fs::create_dir_all(&sys_apps).unwrap();
    let paths = test_paths(&home);

    let (mut repo, profile) = init_v10_store(&paths);
    let py = init_isolated_python(&home);
    let out_json = temp.path().join("sysapp-out.json");
    let exe_app = home.join("opt/sysapp.py");
    write_py_app(&py, &exe_app, Some(&out_json), false);
    let sys_desktop_body = format!(
        "[Desktop Entry]\nType=Application\nName=SysApp\nExec={} %u\n",
        exe_app.display()
    );
    let sys_desktop = write_desktop(&sys_apps, "sub/sysapp.desktop", &sys_desktop_body);
    let app_id = "desktop:sub-sysapp.desktop";
    repo.add_application(
        &ApplicationId::parse(app_id).unwrap(),
        "desktop",
        Some(sys_desktop.to_str().unwrap()),
        Some(exe_app.to_str().unwrap()),
    )
    .unwrap();
    drop(repo);
    set_application_policy(
        &paths,
        app_id,
        1,
        ApplicationPolicy {
            profile_id: Some(profile.id),
            profile_revision: Some(profile.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();

    let roots = vec![user_apps.clone(), sys_apps];
    let preview = preview_managed_launcher_with_roots(&paths, &roots, app_id, None).unwrap();
    assert!(preview.installable);
    assert!(!preview.original_exists_at_target);
    let expected_override = user_apps.join("sub/sysapp.desktop");
    assert_eq!(
        preview.target_desktop_path.as_deref(),
        Some(expected_override.to_str().unwrap())
    );

    let rec = install_from_preview(&paths, &roots, &preview, true).unwrap();
    assert!(!rec.original_existed_at_target);
    assert!(expected_override.exists());
    assert_eq!(fs::read_to_string(&sys_desktop).unwrap(), sys_desktop_body);

    // Guarded launch still resolves original system entry cleanly without self-recursion.
    let guard = MockScopeGuard {
        overlay: Some(ProxyOverlaySpec {
            scheme: ProxyOverlayScheme::Socks5h,
            loopback_port: Some(49152),
            no_proxy: Some("localhost".into()),
            apply_chromium_flags: false,
            disable_quic: false,
            explicit_direct_flag: false,
        }),
        ..Default::default()
    };
    let session = execute_guarded_launch_with_guard_and_roots(
        &paths,
        &roots,
        None,
        &GuardedLaunchRequest {
            application_id: app_id.into(),
            expected_application_revision: 2,
            expected_identity_digest: preview.policy_manifest.unwrap().identity_review_digest,
            single_instance_policy: SingleInstanceLaunchPolicy::AllowIsolatedOnly,
            explicit_direct_confirmed: false,
            launch_targets: vec!["https://roxi.test/ok".into()],
            consent: true,
        },
        &BTreeMap::new(),
        &guard,
    )
    .unwrap();
    assert!(session.wait_and_release(&guard).unwrap().success());
    let launched: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(
        launched["argv"],
        serde_json::json!(["https://roxi.test/ok"])
    );

    // Restore deletes the override file and leaves system desktop untouched.
    let restored = restore_managed_launcher(
        &paths,
        &RestoreManagedLauncherInput {
            application_id: app_id.into(),
            expected_generation: 1,
            force_overwrite_modified: false,
            consent: true,
        },
    )
    .unwrap();
    assert_eq!(restored.phase, ManagedLauncherPhase::Restored);
    assert!(!expected_override.exists());
    assert_eq!(fs::read_to_string(&sys_desktop).unwrap(), sys_desktop_body);
}

#[test]
fn crash_recovery_reconciles_pending_install_and_pending_restore_and_preserves_foreign_files() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let user_apps = home.join(".local/share/applications");
    fs::create_dir_all(&user_apps).unwrap();
    let paths = test_paths(&home);

    let (mut repo, profile) = init_v10_store(&paths);
    let py = init_isolated_python(&home);
    let exe = home.join("opt/crash.py");
    write_py_app(&py, &exe, None, false);

    let mut installed_records = Vec::new();
    let orig_body = format!(
        "[Desktop Entry]\nType=Application\nName=OrigCrash\nExec={}\n",
        exe.display()
    );
    for (idx, name) in ["app1.desktop", "app2.desktop", "app3.desktop"]
        .into_iter()
        .enumerate()
    {
        let p = write_desktop(&user_apps, name, &orig_body);
        let id = format!("desktop:{name}");
        repo.add_application(
            &ApplicationId::parse(&id).unwrap(),
            "desktop",
            Some(p.to_str().unwrap()),
            Some(exe.to_str().unwrap()),
        )
        .unwrap();
        let preview = {
            drop(repo);
            set_application_policy(
                &paths,
                &id,
                1,
                ApplicationPolicy {
                    profile_id: Some(profile.id.clone()),
                    profile_revision: Some(profile.revision),
                    mode: ApplicationMode::ApplicationProxy,
                    compatibility: ApplicationCompatibility::Auto,
                },
                true,
            )
            .unwrap();
            preview_managed_launcher_with_roots(&paths, std::slice::from_ref(&user_apps), &id, None)
                .unwrap()
        };
        let rec =
            install_from_preview(&paths, std::slice::from_ref(&user_apps), &preview, true).unwrap();
        installed_records.push((id, p, rec, idx));
        repo = SqliteProfiles::open(paths.data_dir()).unwrap();
    }
    drop(repo);

    // Leave a leftover temp file on app1 and mutate ledger to simulate:
    // - app1: PendingInstall (rollback to orig_body + remove temp file)
    // - app2: PendingRestore (complete restore to orig_body)
    // - app3: PendingInstall with foreign bytes on disk (preserve foreign file!)
    let p1 = &installed_records[0].1;
    let p2 = &installed_records[1].1;
    let p3 = &installed_records[2].1;
    fs::write(p1.parent().unwrap().join(".roxiproxy.tmp.1"), b"partial").unwrap();
    let foreign_bytes = "[Desktop Entry]\nType=Application\nName=Foreign\nExec=/bin/true\n";
    fs::write(p3, foreign_bytes).unwrap();

    let ledger_path = paths.data_dir().join("managed-launchers/ledger.json");
    let mut env_json: Value = serde_json::from_slice(&fs::read(&ledger_path).unwrap()).unwrap();
    env_json["payload"]["records"][0]["phase"] = Value::String("pending_install".into());
    env_json["payload"]["records"][1]["phase"] = Value::String("pending_restore".into());
    env_json["payload"]["records"][2]["phase"] = Value::String("pending_install".into());
    let payload_bytes = serde_json::to_vec(&env_json["payload"]).unwrap();
    env_json["payload_sha256"] =
        Value::String(hex::encode(digest(&SHA256, &payload_bytes).as_ref()));
    fs::write(&ledger_path, serde_json::to_vec_pretty(&env_json).unwrap()).unwrap();

    let rec_report = reconcile_managed_launchers(&paths).unwrap();
    assert_eq!(
        rec_report.rolled_back_installs,
        vec!["desktop:app1.desktop"]
    );
    assert_eq!(rec_report.completed_restores, vec!["desktop:app2.desktop"]);
    assert_eq!(
        rec_report.unresolved_conflicts,
        vec!["desktop:app3.desktop"]
    );

    assert_eq!(fs::read_to_string(p1).unwrap(), orig_body);
    assert_eq!(fs::read_to_string(p2).unwrap(), orig_body);
    assert_eq!(fs::read_to_string(p3).unwrap(), foreign_bytes);
    assert!(!p1.parent().unwrap().join(".roxiproxy.tmp.1").exists());

    // Tampered ledger checksum fails closed.
    let mut corrupted = env_json;
    corrupted["payload_sha256"] = Value::String("f".repeat(64));
    fs::write(&ledger_path, serde_json::to_vec_pretty(&corrupted).unwrap()).unwrap();
    assert!(matches!(
        reconcile_managed_launchers(&paths),
        Err(ProviderError::Storage)
    ));
}

#[test]
fn guarded_launch_starts_scope_and_guard_before_exec_preserves_field_codes_and_env() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let user_apps = home.join(".local/share/applications");
    let work_dir = temp.path().canonicalize().unwrap().join("workdir");
    fs::create_dir_all(&user_apps).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let paths = test_paths(&home);

    let (mut repo, profile) = init_v10_store(&paths);
    let py = init_isolated_python(&home);
    let out_json = temp.path().canonicalize().unwrap().join("launched.json");
    let exe = home.join("opt/field-app.py");
    write_py_app(&py, &exe, Some(&out_json), false);
    let app_id = "desktop:field-app.desktop";
    let desktop_path = write_desktop(
        &user_apps,
        "field-app.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=FieldApp\nIcon=field-icon\nPath={}\nExec=env CODEX_CLI_PATH=/desktop/secret {} --title=100%% --proxy-server=http://127.0.0.1:2080 %i --name=%c %U\n",
            work_dir.display(),
            exe.display()
        ),
    );
    repo.add_application(
        &ApplicationId::parse(app_id).unwrap(),
        "desktop",
        Some(desktop_path.to_str().unwrap()),
        Some(exe.to_str().unwrap()),
    )
    .unwrap();
    drop(repo);

    set_application_policy(
        &paths,
        app_id,
        1,
        ApplicationPolicy {
            profile_id: Some(profile.id),
            profile_revision: Some(profile.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Electron,
        },
        true,
    )
    .unwrap();
    set_application_env_override(
        &paths,
        SetApplicationEnvOverrideInput {
            application_id: app_id.into(),
            revision: 2,
            variable: "CODEX_CLI_PATH".into(),
            operation: EnvOperationKind::Unset,
            value: None,
        },
        true,
    )
    .unwrap();
    set_application_env_override(
        &paths,
        SetApplicationEnvOverrideInput {
            application_id: app_id.into(),
            revision: 3,
            variable: "MY_APP_FLAG".into(),
            operation: EnvOperationKind::Set,
            value: Some(Zeroizing::new("isolated-value".into())),
        },
        true,
    )
    .unwrap();

    let preview =
        preview_managed_launcher_with_roots(&paths, std::slice::from_ref(&user_apps), app_id, None)
            .unwrap();
    install_from_preview(&paths, std::slice::from_ref(&user_apps), &preview, true).unwrap();

    let guard = MockScopeGuard::default();
    let mut session_env = BTreeMap::new();
    session_env.insert("CODEX_CLI_PATH".into(), "/session/mise".into());
    session_env.insert("HTTP_PROXY".into(), "http://127.0.0.1:9999".into());

    let targets = vec![
        "https://example.com/a b".to_owned(),
        "https://example.com/q;rm -rf /".to_owned(),
    ];
    let session = execute_guarded_launch_with_guard_and_roots(
        &paths,
        std::slice::from_ref(&user_apps),
        None,
        &GuardedLaunchRequest {
            application_id: app_id.into(),
            expected_application_revision: 4,
            expected_identity_digest: preview.policy_manifest.unwrap().identity_review_digest,
            single_instance_policy: SingleInstanceLaunchPolicy::AllowIsolatedOnly,
            explicit_direct_confirmed: false,
            launch_targets: targets,
            consent: true,
        },
        &session_env,
        &guard,
    )
    .unwrap();

    let r = session.receipt();
    assert!(!r.direct_fallback);
    assert!(!r.global_environment_mutated);
    assert_eq!(r.field_codes_preserved, vec!["%i", "%c", "%U"]);
    assert!(
        r.scope_attribution
            .processes
            .iter()
            .any(|p| p.pid == r.pid && p.is_scope_root)
    );
    assert_eq!(
        guard.events(),
        vec!["start_scope_and_guard", "verify_guard_active"]
    );

    let status = session.wait_and_release(&guard).unwrap();
    assert!(status.success());
    assert_eq!(
        guard.events(),
        vec![
            "start_scope_and_guard",
            "verify_guard_active",
            "revoke_and_release:process_exited"
        ]
    );

    let out: Value = serde_json::from_str(&fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(out["cwd"], work_dir.to_string_lossy().as_ref());
    assert_eq!(
        out["argv"],
        serde_json::json!([
            "--proxy-server=socks5://127.0.0.1:49152",
            "--proxy-bypass-list=localhost,127.0.0.1",
            "--disable-quic",
            "--title=100%",
            "--icon",
            "field-icon",
            "--name=FieldApp",
            "https://example.com/a b",
            "https://example.com/q;rm -rf /",
        ])
    );
    assert!(out["env"].get("CODEX_CLI_PATH").is_none());
    assert_eq!(out["env"]["MY_APP_FLAG"], "isolated-value");
    assert_eq!(out["env"]["ALL_PROXY"], "socks5h://127.0.0.1:49152");
    assert_eq!(out["env"]["https_proxy"], "socks5h://127.0.0.1:49152");
    assert_eq!(out["env"]["NO_PROXY"], "localhost,127.0.0.1");
}

#[test]
fn guarded_launch_fails_closed_with_no_implicit_direct_fallback_and_releases_guard() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let user_apps = home.join(".local/share/applications");
    fs::create_dir_all(&user_apps).unwrap();
    let paths = test_paths(&home);

    let (mut repo, profile) = init_v10_store(&paths);
    let py = init_isolated_python(&home);
    let sentinel = temp.path().canonicalize().unwrap().join("never-spawned");
    let exe = home.join("opt/blocked.py");
    write_py_app(&py, &exe, Some(&sentinel), false);
    let app_id = "desktop:blocked.desktop";
    let desktop_path = write_desktop(
        &user_apps,
        "blocked.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=Blocked\nExec={}\n",
            exe.display()
        ),
    );
    repo.add_application(
        &ApplicationId::parse(app_id).unwrap(),
        "desktop",
        Some(desktop_path.to_str().unwrap()),
        Some(exe.to_str().unwrap()),
    )
    .unwrap();
    drop(repo);

    set_application_policy(
        &paths,
        app_id,
        1,
        ApplicationPolicy {
            profile_id: Some(profile.id),
            profile_revision: Some(profile.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();
    let digest = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&user_apps),
        app_id,
        None,
    )
    .unwrap()
    .review_digest;

    let base_req = GuardedLaunchRequest {
        application_id: app_id.into(),
        expected_application_revision: 2,
        expected_identity_digest: digest.clone(),
        single_instance_policy: SingleInstanceLaunchPolicy::AllowIsolatedOnly,
        explicit_direct_confirmed: false,
        launch_targets: Vec::new(),
        consent: true,
    };

    // Production default guard fails closed.
    assert!(matches!(
        execute_guarded_launch(&paths, &base_req, &BTreeMap::new()),
        Err(ProviderError::UnsupportedOperation)
    ));
    assert!(!sentinel.exists());

    // Guard returning Direct overlay for ApplicationProxy mode is refused without fallback.
    let direct_fallback_guard = MockScopeGuard {
        overlay: Some(ProxyOverlaySpec {
            scheme: ProxyOverlayScheme::Direct,
            loopback_port: None,
            no_proxy: None,
            apply_chromium_flags: false,
            disable_quic: false,
            explicit_direct_flag: false,
        }),
        ..Default::default()
    };
    assert!(matches!(
        execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &base_req,
            &BTreeMap::new(),
            &direct_fallback_guard,
        ),
        Err(ProviderError::Conflict)
    ));
    assert_eq!(
        direct_fallback_guard.events(),
        vec![
            "start_scope_and_guard",
            "revoke_and_release:launch_invalidated"
        ]
    );
    assert!(!sentinel.exists());

    // Guard failing verify_guard_active releases lease with PreExecAborted and never spawns.
    let fail_verify_guard = MockScopeGuard {
        fail_verify: true,
        ..Default::default()
    };
    assert!(matches!(
        execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &base_req,
            &BTreeMap::new(),
            &fail_verify_guard,
        ),
        Err(ProviderError::Conflict)
    ));
    assert_eq!(
        fail_verify_guard.events(),
        vec![
            "start_scope_and_guard",
            "verify_guard_active",
            "revoke_and_release:pre_exec_aborted"
        ]
    );
    assert!(!sentinel.exists());

    // Pre-exec DB mutation simulated inside verify_guard_active aborts spawn cleanly.
    let paths_for_hook = paths.clone();
    let app_id_for_hook = app_id.to_owned();
    let toctou_guard = MockScopeGuard {
        on_verify: Some(Box::new(move || {
            let _ = set_application_env_override(
                &paths_for_hook,
                SetApplicationEnvOverrideInput {
                    application_id: app_id_for_hook.clone(),
                    revision: 2,
                    variable: "RACE_MARKER".into(),
                    operation: EnvOperationKind::Set,
                    value: Some(Zeroizing::new("changed".into())),
                },
                true,
            );
        })),
        ..Default::default()
    };
    assert!(matches!(
        execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &base_req,
            &BTreeMap::new(),
            &toctou_guard,
        ),
        Err(ProviderError::Conflict)
    ));
    assert_eq!(
        toctou_guard.events(),
        vec![
            "start_scope_and_guard",
            "verify_guard_active",
            "revoke_and_release:pre_exec_aborted"
        ]
    );
    assert!(!sentinel.exists());

    // Direct mode requires explicit_direct_confirmed == true.
    set_application_policy(
        &paths,
        app_id,
        3,
        ApplicationPolicy {
            profile_id: None,
            profile_revision: None,
            mode: ApplicationMode::Direct,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();
    let mut direct_req = base_req;
    direct_req.expected_application_revision = 4;
    assert!(matches!(
        execute_guarded_launch_with_guard_and_roots(
            &paths,
            &[user_apps],
            None,
            &direct_req,
            &BTreeMap::new(),
            &MockScopeGuard::default(),
        ),
        Err(ProviderError::ConsentRequired)
    ));
    assert!(!sentinel.exists());
}

#[test]
fn guarded_launch_enforces_single_instance_separation_live() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let user_apps = home.join(".local/share/applications");
    fs::create_dir_all(&user_apps).unwrap();
    let paths = test_paths(&home);

    let (mut repo, profile) = init_v10_store(&paths);
    let py = init_isolated_python(&home);
    let app_a = home.join("opt/app-a.py");
    let app_b = home.join("opt/app-b.py");
    let out_a = temp.path().canonicalize().unwrap().join("out-a.json");
    write_py_app(&py, &app_a, Some(&out_a), true);
    write_py_app(&py, &app_b, None, true);

    let id_a = "desktop:app-a.desktop";
    let desk_a = write_desktop(
        &user_apps,
        "app-a.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=AppA\nExec={}\n",
            app_a.display()
        ),
    );
    repo.add_application(
        &ApplicationId::parse(id_a).unwrap(),
        "desktop",
        Some(desk_a.to_str().unwrap()),
        Some(app_a.to_str().unwrap()),
    )
    .unwrap();
    drop(repo);
    set_application_policy(
        &paths,
        id_a,
        1,
        ApplicationPolicy {
            profile_id: Some(profile.id),
            profile_revision: Some(profile.revision),
            mode: ApplicationMode::ApplicationProxy,
            compatibility: ApplicationCompatibility::Auto,
        },
        true,
    )
    .unwrap();

    let digest_a = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&user_apps),
        id_a,
        None,
    )
    .unwrap()
    .review_digest;

    // 1) Matching instance of app_a running -> refused even under AllowIsolatedOnly.
    let mut c_a = spawn_retrying_busy(
        Command::new(&app_a)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    );
    let guard_a = ChildGuard {
        stdin: c_a.stdin.take(),
        child: c_a,
    };
    for _ in 0..40 {
        if fs::read(format!("/proc/{}/cmdline", guard_a.child.id()))
            .is_ok_and(|b| String::from_utf8_lossy(&b).contains("app-a.py"))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let scope_guard = MockScopeGuard::default();
    assert!(matches!(
        execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &GuardedLaunchRequest {
                application_id: id_a.into(),
                expected_application_revision: 2,
                expected_identity_digest: digest_a.clone(),
                single_instance_policy: SingleInstanceLaunchPolicy::AllowIsolatedOnly,
                explicit_direct_confirmed: false,
                launch_targets: Vec::new(),
                consent: true,
            },
            &BTreeMap::new(),
            &scope_guard,
        ),
        Err(ProviderError::Conflict)
    ));
    drop(guard_a);
    assert!(scope_guard.events().is_empty());

    // 2) Distinct isolated instance app_b sharing `/usr/bin/python3.14` running:
    let mut c_b = spawn_retrying_busy(
        Command::new(&app_b)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    );
    let guard_b = ChildGuard {
        stdin: c_b.stdin.take(),
        child: c_b,
    };
    for _ in 0..40 {
        if fs::read(format!("/proc/{}/cmdline", guard_b.child.id()))
            .is_ok_and(|b| String::from_utf8_lossy(&b).contains("app-b.py"))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    // RefuseIfRunning blocks even isolated sibling sharing host executable.
    assert!(matches!(
        execute_guarded_launch_with_guard_and_roots(
            &paths,
            std::slice::from_ref(&user_apps),
            None,
            &GuardedLaunchRequest {
                application_id: id_a.into(),
                expected_application_revision: 2,
                expected_identity_digest: digest_a.clone(),
                single_instance_policy: SingleInstanceLaunchPolicy::RefuseIfRunning,
                explicit_direct_confirmed: false,
                launch_targets: Vec::new(),
                consent: true,
            },
            &BTreeMap::new(),
            &scope_guard,
        ),
        Err(ProviderError::Conflict)
    ));

    // AllowIsolatedOnly allows app_a when only distinct isolated app_b is running.
    let session = execute_guarded_launch_with_guard_and_roots(
        &paths,
        &[user_apps],
        None,
        &GuardedLaunchRequest {
            application_id: id_a.into(),
            expected_application_revision: 2,
            expected_identity_digest: digest_a,
            single_instance_policy: SingleInstanceLaunchPolicy::AllowIsolatedOnly,
            explicit_direct_confirmed: false,
            launch_targets: Vec::new(),
            consent: true,
        },
        &BTreeMap::new(),
        &scope_guard,
    )
    .unwrap();
    assert_eq!(
        session.receipt().single_instance_strategy,
        SingleInstanceStrategy::IsolatedPayloadAllowed
    );
    session
        .terminate_and_release(&scope_guard, GuardReleaseReason::ProcessExited)
        .unwrap();
    drop(guard_b);
}
