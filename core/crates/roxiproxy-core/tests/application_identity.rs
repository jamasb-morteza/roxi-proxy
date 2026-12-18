#![cfg(target_os = "linux")]
use roxiproxy_core::providers::{
    actions::{
        attribute_owned_scope, inspect_application_identity_from_roots,
        observe_application_instances_for_report,
    },
    dto::ObservedInstanceClassification,
    errors::ProviderError,
    models::{
        ApplicationRuntime, ArgumentForwarding, FileIdentityStamp, InstanceDiscriminatorKind,
        InvocationKind, LauncherHopKind, OwnedScopeAnchor, ResolutionStatus, RuntimeConfidence,
        ScopeAttributionStrength, SingleInstanceRisk, XdgSourceTier, is_ambient_shared_cgroup,
    },
};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    time::Duration,
};

struct SpawnedFixture {
    child: Child,
    stdin: Option<ChildStdin>,
    extra_pids: Vec<u32>,
}

impl SpawnedFixture {
    fn spawn_pipe_held(exe: &Path, argv0: &str, args: &[&str]) -> Self {
        let mut cmd = Command::new(exe);
        cmd.arg("-c").arg("read dummy").arg(argv0).args(args);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn_retrying_busy(&mut cmd);
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            extra_pids: Vec::new(),
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

fn spawn_retrying_busy(cmd: &mut Command) -> Child {
    for attempt in 0..20 {
        match cmd.spawn() {
            Ok(child) => return child,
            Err(err) if err.raw_os_error() == Some(26) && attempt < 19 => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("failed to spawn test fixture: {err}"),
        }
    }
    unreachable!()
}

impl Drop for SpawnedFixture {
    fn drop(&mut self) {
        drop(self.stdin.take());
        for pid in &self.extra_pids {
            let _ = Command::new("kill")
                .args(["-9", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn copy_elf_binary(src: &Path, dst: &Path, mode: u32) -> PathBuf {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let real_src = fs::canonicalize(src).unwrap();
    fs::copy(&real_src, dst).unwrap();
    fs::set_permissions(dst, fs::Permissions::from_mode(mode)).unwrap();
    dst.to_path_buf()
}

fn proc_start_ticks(pid: u32) -> u64 {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let close = raw.rfind(')').unwrap();
    let fields: Vec<&str> = raw[close + 1..].split_whitespace().collect();
    fields[19].parse::<u64>().unwrap()
}

fn wait_for_proc_cmdline_contains(pid: u32, needle: &str) {
    for _ in 0..40 {
        if let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline"))
            && String::from_utf8_lossy(&bytes).contains(needle)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!("process {pid} cmdline did not settle with `{needle}`");
}

fn write_desktop(root: &Path, rel: &str, body: &str) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, body).unwrap();
    path
}

#[test]
fn xdg_shadowing_metadata_field_codes_and_env_redaction() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let high_root = home.join(".local/share/applications");
    let low_root = temp.path().join("system/applications");
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(&high_root).unwrap();
    fs::create_dir_all(&low_root).unwrap();
    let work_dir = temp.path().join("workdir");
    fs::create_dir_all(&work_dir).unwrap();

    let elf = copy_elf_binary(Path::new("/bin/sh"), &bin_dir.join("sample-app"), 0o700);
    let _try_exec = copy_elf_binary(Path::new("/bin/sh"), &bin_dir.join("try-check"), 0o700);

    write_desktop(
        &low_root,
        "sub/test.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=Low\nExec={} --low\n",
            elf.display()
        ),
    );
    write_desktop(
        &high_root,
        "sub/test.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=High\nTryExec=try-check\nPath={}\nStartupWMClass=HighApp\nDBusActivatable=true\nTerminal=true\nExec=env MY_VAR=top-secret-env-value CODEX_CLI_PATH=/secret/codex {} --title 100%% %U\n",
            work_dir.display(),
            elf.display()
        ),
    );

    let report = inspect_application_identity_from_roots(
        &home,
        &[high_root.clone(), low_root.clone()],
        "desktop:sub-test.desktop",
        Some(&bin_dir.to_string_lossy()),
    )
    .unwrap();

    assert!(!report.execution_authorized);
    assert!(!report.managed_launcher);
    assert_eq!(report.status, ResolutionStatus::ResolvedWithWarnings);
    assert_eq!(report.xdg_identity.source_tier, XdgSourceTier::UserDataHome);
    assert_eq!(
        report.xdg_identity.shadowed_desktop_files,
        vec![
            low_root
                .join("sub/test.desktop")
                .to_string_lossy()
                .into_owned()
        ]
    );
    assert_eq!(report.xdg_identity.try_exec.as_deref(), Some("try-check"));
    assert_eq!(report.xdg_identity.try_exec_exists, Some(true));
    assert_eq!(
        report.xdg_identity.working_directory.as_deref(),
        Some(work_dir.to_string_lossy().as_ref())
    );
    assert_eq!(
        report.xdg_identity.startup_wm_class.as_deref(),
        Some("HighApp")
    );
    assert!(report.xdg_identity.dbus_activatable);
    assert!(report.xdg_identity.terminal);
    assert_eq!(report.xdg_identity.field_codes, vec!["%U".to_owned()]);
    assert_eq!(
        report.xdg_identity.desktop_env_var_names,
        vec!["MY_VAR".to_owned(), "CODEX_CLI_PATH".to_owned()]
    );
    assert_eq!(
        report.instance_separation.single_instance_risk,
        SingleInstanceRisk::DbusActivatableBypass
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "DBUS_ACTIVATABLE_BYPASS")
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code == "DESKTOP_ENV_OVERRIDE")
    );

    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("top-secret-env-value"));
    assert!(!json.contains("/secret/codex"));

    // Missing TryExec warning.
    write_desktop(
        &high_root,
        "missing-try.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=MissingTry\nTryExec=no-such-binary\nExec={}\n",
            elf.display()
        ),
    );
    let missing_try = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&high_root),
        "desktop:missing-try.desktop",
        Some(&bin_dir.to_string_lossy()),
    )
    .unwrap();
    assert_eq!(missing_try.xdg_identity.try_exec_exists, Some(false));
    assert!(
        missing_try
            .warnings
            .iter()
            .any(|w| w.code == "MISSING_TRY_EXEC")
    );

    // Invalid field code blocks resolution.
    write_desktop(
        &high_root,
        "bad-code.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=BadCode\nExec={} %z\n",
            elf.display()
        ),
    );
    let bad_code = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&high_root),
        "desktop:bad-code.desktop",
        Some(&bin_dir.to_string_lossy()),
    )
    .unwrap();
    assert_eq!(bad_code.status, ResolutionStatus::Blocked);
    assert!(!bad_code.execution_authorized);
    assert!(
        bad_code
            .warnings
            .iter()
            .any(|w| w.code == "INVALID_FIELD_CODE")
    );

    // `env -i` blocks resolution.
    write_desktop(
        &high_root,
        "env-i.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=EnvI\nExec=env -i {}\n",
            elf.display()
        ),
    );
    let env_i = inspect_application_identity_from_roots(
        &home,
        &[high_root],
        "desktop:env-i.desktop",
        Some(&bin_dir.to_string_lossy()),
    )
    .unwrap();
    assert_eq!(env_i.status, ResolutionStatus::Blocked);
    assert!(!env_i.execution_authorized);
    assert!(
        env_i
            .warnings
            .iter()
            .any(|w| w.code == "UNSUPPORTED_ENV_PREFIX")
    );
}

#[test]
fn static_wrapper_symlink_chain_asar_and_never_executes_wrappers() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let apps_dir = home.join(".local/share/applications");
    let bin_dir = home.join(".local/bin");
    let opt_dir = temp.path().join("opt/chatgpt");
    let resources_dir = opt_dir.join("resources");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&resources_dir).unwrap();

    let real_electron = copy_elf_binary(Path::new("/bin/sh"), &opt_dir.join("electron"), 0o700);
    let asar_path = resources_dir.join("app.asar");
    let mut asar_bytes = vec![0x04, 0x00, 0x00, 0x00];
    asar_bytes.extend_from_slice(br#"{"files":{}}"#);
    fs::write(&asar_path, &asar_bytes).unwrap();

    let sentinel = temp.path().join("wrapper-executed-sentinel");
    let wrapper_path = opt_dir.join("launcher.sh");
    fs::write(
        &wrapper_path,
        format!(
            "#!/bin/sh\ntouch {}\nHERE=\"$(dirname \"$0\")\"\nexport CODEX_CLI_PATH=/secret/mise/codex-bin\nFLAGS_FILE=\"$HOME/.config/codex-flags.conf\"\nexec \"$HERE/electron\" \"$HERE/resources/app.asar\" --proxy-server=socks5://127.0.0.1:2080 \"$@\"\n",
            sentinel.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o700)).unwrap();

    let symlink_path = bin_dir.join("chatgpt");
    symlink(&wrapper_path, &symlink_path).unwrap();

    write_desktop(
        &apps_dir,
        "chatgpt.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=ChatGPT\nStartupWMClass=ChatGPT\nExec={} %U\n",
            symlink_path.display()
        ),
    );

    let report = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:chatgpt.desktop",
        Some(&bin_dir.to_string_lossy()),
    )
    .unwrap();

    assert!(!sentinel.exists(), "wrapper script must never be executed");
    assert!(!report.execution_authorized);
    assert!(!report.managed_launcher);
    assert_eq!(report.status, ResolutionStatus::ResolvedWithWarnings);
    assert_eq!(report.invocation_kind, InvocationKind::WrapperToElf);

    let hop_kinds: Vec<LauncherHopKind> = report.chain.iter().map(|h| h.kind).collect();
    assert_eq!(
        hop_kinds,
        vec![
            LauncherHopKind::DesktopEntry,
            LauncherHopKind::Symlink,
            LauncherHopKind::ShellWrapper,
            LauncherHopKind::RealElfExecutable,
        ]
    );
    assert_eq!(
        report.chain[2].argument_forwarding,
        ArgumentForwarding::VerifiedQuoted
    );
    assert_eq!(
        report.chain[2].wrapper_env_var_names,
        vec!["CODEX_CLI_PATH".to_owned()]
    );
    assert_eq!(
        report.real_executable.as_deref(),
        Some(real_electron.to_string_lossy().as_ref())
    );
    assert!(report.real_executable_safe);

    assert_eq!(report.asar_evidence.len(), 1);
    assert!(report.asar_evidence[0].header_magic_valid);
    assert_eq!(report.asar_evidence[0].source, "argv_payload");

    let contract = report.interpreter_contract.as_ref().unwrap();
    assert_eq!(contract.payload_kind, "app_asar");
    assert_eq!(
        contract.payload_target.as_deref(),
        Some(asar_path.canonicalize().unwrap().to_string_lossy().as_ref())
    );
    assert_eq!(report.runtime.runtime, ApplicationRuntime::Electron);
    assert_eq!(report.runtime.confidence, RuntimeConfidence::High);

    for code in [
        "WRAPPER_ENV_OVERRIDE",
        "WRAPPER_EXTERNAL_CONFIG",
        "WRAPPER_HARDCODED_PROXY",
    ] {
        assert!(
            report.warnings.iter().any(|w| w.code == code),
            "expected warning {code}"
        );
    }

    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("/secret/mise/codex-bin"));
    assert!(!json.contains("2080"));

    // Editing app.asar updates its stamp and changes review_digest.
    let mut updated_asar = vec![0x04, 0x00, 0x00, 0x00];
    updated_asar.extend_from_slice(br#"{"files":{"updated":true}}"#);
    fs::write(&asar_path, updated_asar).unwrap();
    let report_after = inspect_application_identity_from_roots(
        &home,
        &[apps_dir],
        "desktop:chatgpt.desktop",
        Some(&bin_dir.to_string_lossy()),
    )
    .unwrap();
    assert_ne!(report.review_digest, report_after.review_digest);
}

#[test]
fn fail_closed_dynamic_ambiguous_unsafe_and_cycle_wrappers() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let apps_dir = home.join(".local/share/applications");
    fs::create_dir_all(&apps_dir).unwrap();

    let safe_elf = copy_elf_binary(Path::new("/bin/sh"), &temp.path().join("safe-bin"), 0o700);
    let alt_elf = copy_elf_binary(Path::new("/bin/sh"), &temp.path().join("alt-bin"), 0o700);

    // Dynamic `$(...)` wrapper -> Blocked.
    let dyn_wrapper = temp.path().join("dyn.sh");
    fs::write(
        &dyn_wrapper,
        format!("#!/bin/sh\nX=$(date)\nexec {} \"$@\"\n", safe_elf.display()),
    )
    .unwrap();
    fs::set_permissions(&dyn_wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    write_desktop(
        &apps_dir,
        "dyn.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=Dyn\nExec={}\n",
            dyn_wrapper.display()
        ),
    );
    let dyn_report = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:dyn.desktop",
        None,
    )
    .unwrap();
    assert_eq!(dyn_report.status, ResolutionStatus::Blocked);
    assert!(!dyn_report.execution_authorized);
    assert!(
        dyn_report
            .warnings
            .iter()
            .any(|w| w.code == "WRAPPER_DYNAMIC_SHELL")
    );

    // Multiple exec targets -> Ambiguous.
    let multi_wrapper = temp.path().join("multi.sh");
    fs::write(
        &multi_wrapper,
        format!(
            "#!/bin/sh\nif [ \"$1\" = a ]; then\nexec {} \"$@\"\nelse\nexec {} \"$@\"\nfi\n",
            safe_elf.display(),
            alt_elf.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&multi_wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    write_desktop(
        &apps_dir,
        "multi.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=Multi\nExec={}\n",
            multi_wrapper.display()
        ),
    );
    let multi_report = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:multi.desktop",
        None,
    )
    .unwrap();
    assert_eq!(multi_report.status, ResolutionStatus::Ambiguous);
    assert!(!multi_report.execution_authorized);
    assert!(
        multi_report
            .warnings
            .iter()
            .any(|w| w.code == "WRAPPER_MULTIPLE_EXEC_TARGETS")
    );

    // Wrapper without `exec` -> Blocked.
    let no_exec = temp.path().join("no-exec.sh");
    fs::write(&no_exec, format!("#!/bin/sh\n{}\n", safe_elf.display())).unwrap();
    fs::set_permissions(&no_exec, fs::Permissions::from_mode(0o700)).unwrap();
    write_desktop(
        &apps_dir,
        "noexec.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=NoExec\nExec={}\n",
            no_exec.display()
        ),
    );
    let no_exec_report = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:noexec.desktop",
        None,
    )
    .unwrap();
    assert_eq!(no_exec_report.status, ResolutionStatus::Blocked);
    assert!(
        no_exec_report
            .warnings
            .iter()
            .any(|w| w.code == "WRAPPER_NO_EXEC_REPLACE")
    );

    // World-writable 0o777 ELF -> Blocked.
    let world_writable = copy_elf_binary(Path::new("/bin/sh"), &temp.path().join("ww-bin"), 0o777);
    write_desktop(
        &apps_dir,
        "ww.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=WW\nExec={}\n",
            world_writable.display()
        ),
    );
    let ww_report = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:ww.desktop",
        None,
    )
    .unwrap();
    assert_eq!(ww_report.status, ResolutionStatus::Blocked);
    assert!(!ww_report.real_executable_safe);
    assert!(!ww_report.execution_authorized);
    assert!(
        ww_report
            .warnings
            .iter()
            .any(|w| w.code == "UNSAFE_EXECUTABLE_PERMISSIONS")
    );

    // Symlink cycle -> Blocked.
    let link_a = temp.path().join("loop-a");
    let link_b = temp.path().join("loop-b");
    symlink(&link_b, &link_a).unwrap();
    symlink(&link_a, &link_b).unwrap();
    write_desktop(
        &apps_dir,
        "cycle.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=Cycle\nExec={}\n",
            link_a.display()
        ),
    );
    let cycle_report = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:cycle.desktop",
        None,
    )
    .unwrap();
    assert_eq!(cycle_report.status, ResolutionStatus::Blocked);
    assert!(!cycle_report.execution_authorized);
    assert!(
        cycle_report
            .warnings
            .iter()
            .any(|w| w.code == "SYMLINK_CYCLE")
    );
}

#[test]
fn separate_profiles_and_instances_sharing_executable_live_observation() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let apps_dir = home.join(".local/share/applications");
    fs::create_dir_all(&apps_dir).unwrap();

    let chromium = copy_elf_binary(Path::new("/bin/sh"), &temp.path().join("chromium"), 0o700);
    let prof_a = temp.path().join("profile-a");
    let prof_b = temp.path().join("profile-b");
    fs::create_dir_all(&prof_a).unwrap();
    fs::create_dir_all(&prof_b).unwrap();

    write_desktop(
        &apps_dir,
        "chrome-a.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=ChromeA\nExec={} --user-data-dir={} --profile-directory=Default\n",
            chromium.display(),
            prof_a.display()
        ),
    );
    write_desktop(
        &apps_dir,
        "chrome-b.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=ChromeB\nExec={} --user-data-dir={} --profile-directory=Work\n",
            chromium.display(),
            prof_b.display()
        ),
    );
    write_desktop(
        &apps_dir,
        "pwa-shared.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=PWA\nExec={} --app=https://user:topsecret@ChatGPT.com:8443/chat?token=leak123#frag\n",
            chromium.display()
        ),
    );

    let arg_a = format!("--user-data-dir={}", prof_a.display());
    let arg_b = format!("--user-data-dir={}", prof_b.display());
    let child_a = SpawnedFixture::spawn_pipe_held(
        &chromium,
        "chromium",
        &[&arg_a, "--profile-directory=Default"],
    );
    let child_b = SpawnedFixture::spawn_pipe_held(
        &chromium,
        "chromium",
        &[&arg_b, "--profile-directory=Work"],
    );
    let child_bare = SpawnedFixture::spawn_pipe_held(&chromium, "chromium", &[]);
    wait_for_proc_cmdline_contains(child_a.pid(), "profile-a");
    wait_for_proc_cmdline_contains(child_b.pid(), "profile-b");
    wait_for_proc_cmdline_contains(child_bare.pid(), "read dummy");

    let rep_a = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:chrome-a.desktop",
        None,
    )
    .unwrap();
    let rep_b = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:chrome-b.desktop",
        None,
    )
    .unwrap();
    assert_eq!(
        rep_a.instance_separation.single_instance_risk,
        SingleInstanceRisk::IsolatedByProfile
    );
    assert_ne!(
        rep_a.instance_separation.instance_fingerprint,
        rep_b.instance_separation.instance_fingerprint
    );

    let obs_a = observe_application_instances_for_report(&rep_a).unwrap();
    assert!(
        obs_a
            .matched_instances
            .iter()
            .any(|p| p.pid == child_a.pid()
                && p.classification == ObservedInstanceClassification::MatchedInstance)
    );
    assert!(
        obs_a
            .distinct_same_executable_instances
            .iter()
            .any(|p| p.pid == child_b.pid())
    );
    assert!(
        obs_a
            .ambiguous_same_executable_instances
            .iter()
            .any(|p| p.pid == child_bare.pid())
    );

    // PWA without --user-data-dir flags SharedDefaultProfile and strips URL creds/query/fragment.
    let pwa_report = inspect_application_identity_from_roots(
        &home,
        std::slice::from_ref(&apps_dir),
        "desktop:pwa-shared.desktop",
        None,
    )
    .unwrap();
    assert_eq!(
        pwa_report.instance_separation.single_instance_risk,
        SingleInstanceRisk::SharedDefaultProfile
    );
    assert!(
        pwa_report
            .warnings
            .iter()
            .any(|w| w.code == "SHARED_DEFAULT_PROFILE")
    );
    assert!(
        pwa_report
            .instance_separation
            .discriminators
            .iter()
            .any(|d| d.kind == InstanceDiscriminatorKind::PwaOrigin
                && d.value == "https://chatgpt.com:8443")
    );
    let pwa_json = serde_json::to_string(&pwa_report).unwrap();
    assert!(!pwa_json.contains("topsecret"));
    assert!(!pwa_json.contains("leak123"));
    assert!(!pwa_json.contains("#frag"));

    drop(child_a);
    drop(child_b);
    drop(child_bare);

    // Concurrent Electron instances sharing one ELF binary separated by `app.asar`.
    let electron = copy_elf_binary(Path::new("/bin/sh"), &temp.path().join("electron"), 0o700);
    let asar_a = temp.path().join("app-a/resources/app.asar");
    let asar_b = temp.path().join("app-b/resources/app.asar");
    fs::create_dir_all(asar_a.parent().unwrap()).unwrap();
    fs::create_dir_all(asar_b.parent().unwrap()).unwrap();
    fs::write(&asar_a, b"\x04\x00\x00\x00{}").unwrap();
    fs::write(&asar_b, b"\x04\x00\x00\x00{}").unwrap();

    write_desktop(
        &apps_dir,
        "elec-a.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=ElecA\nExec={} {}\n",
            electron.display(),
            asar_a.display()
        ),
    );
    write_desktop(
        &apps_dir,
        "elec-b.desktop",
        &format!(
            "[Desktop Entry]\nType=Application\nName=ElecB\nExec={} {}\n",
            electron.display(),
            asar_b.display()
        ),
    );

    let asar_a_str = asar_a.to_string_lossy().into_owned();
    let asar_b_str = asar_b.to_string_lossy().into_owned();
    let elec_a_proc = SpawnedFixture::spawn_pipe_held(&electron, "electron", &[&asar_a_str]);
    let elec_b_proc = SpawnedFixture::spawn_pipe_held(&electron, "electron", &[&asar_b_str]);
    wait_for_proc_cmdline_contains(elec_a_proc.pid(), "app-a");
    wait_for_proc_cmdline_contains(elec_b_proc.pid(), "app-b");

    let elec_rep_a =
        inspect_application_identity_from_roots(&home, &[apps_dir], "desktop:elec-a.desktop", None)
            .unwrap();
    assert_eq!(
        elec_rep_a.instance_separation.single_instance_risk,
        SingleInstanceRisk::IsolatedByPayload
    );
    let elec_obs = observe_application_instances_for_report(&elec_rep_a).unwrap();
    assert!(
        elec_obs
            .matched_instances
            .iter()
            .any(|p| p.pid == elec_a_proc.pid())
    );
    assert!(
        elec_obs
            .distinct_same_executable_instances
            .iter()
            .any(|p| p.pid == elec_b_proc.pid())
    );
}

#[test]
fn owned_scope_attributes_descendants_not_executable_basename() {
    let temp = tempfile::tempdir().unwrap();
    let app_host = copy_elf_binary(Path::new("/bin/sh"), &temp.path().join("app-host"), 0o700);
    let meta = fs::metadata(&app_host).unwrap();
    let host_stamp = FileIdentityStamp::from_metadata(&meta);

    let py_script = "/usr/bin/python3 -c 'import os, subprocess, sys; p = subprocess.Popen([\"/bin/sleep\", \"30\"]); print(f\"{os.getpid()},{p.pid}\", flush=True); sys.stdin.read(); p.kill(); p.wait()'; true";
    let mut cmd_a = Command::new(&app_host);
    cmd_a
        .arg("-c")
        .arg(py_script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child_a = spawn_retrying_busy(&mut cmd_a);
    let mut line = String::new();
    BufReader::new(child_a.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let parts: Vec<&str> = line.trim().split(',').collect();
    let py_child_pid: u32 = parts[0].parse().unwrap();
    let sleep_grandchild_pid: u32 = parts[1].parse().unwrap();

    let mut guard_a = SpawnedFixture {
        stdin: child_a.stdin.take(),
        child: child_a,
        extra_pids: vec![sleep_grandchild_pid, py_child_pid],
    };

    // Concurrent sibling using the EXACT same `app-host` binary.
    let sibling_b = SpawnedFixture::spawn_pipe_held(&app_host, "app-host", &["--sibling"]);
    wait_for_proc_cmdline_contains(sibling_b.pid(), "--sibling");

    let start_ticks = proc_start_ticks(guard_a.pid());
    let scope_report = attribute_owned_scope(&OwnedScopeAnchor::ProcessTreeRoot {
        root_pid: guard_a.pid(),
        root_start_ticks: start_ticks,
        expected_executable: Some(host_stamp.clone()),
    })
    .unwrap();

    assert_eq!(
        scope_report.attribution_strength,
        ScopeAttributionStrength::ProcessTreeOnly
    );
    let attributed_pids: Vec<u32> = scope_report.processes.iter().map(|p| p.pid).collect();
    assert!(attributed_pids.contains(&guard_a.pid()));
    assert!(attributed_pids.contains(&py_child_pid));
    assert!(attributed_pids.contains(&sleep_grandchild_pid));
    assert!(!attributed_pids.contains(&sibling_b.pid()));
    assert!(scope_report.excluded_same_executable_outside_scope >= 1);
    assert!(scope_report.processes.iter().any(|p| p.pid == guard_a.pid()
        && p.is_scope_root
        && p.attributed_by == "owned_process_tree"));

    // Stale start ticks -> Conflict.
    assert!(matches!(
        attribute_owned_scope(&OwnedScopeAnchor::ProcessTreeRoot {
            root_pid: guard_a.pid(),
            root_start_ticks: start_ticks + 1,
            expected_executable: Some(host_stamp.clone()),
        }),
        Err(ProviderError::Conflict)
    ));

    // Wrong executable identity -> Conflict.
    let mut wrong_stamp = host_stamp;
    wrong_stamp.inode = wrong_stamp.inode.wrapping_add(999);
    assert!(matches!(
        attribute_owned_scope(&OwnedScopeAnchor::ProcessTreeRoot {
            root_pid: guard_a.pid(),
            root_start_ticks: start_ticks,
            expected_executable: Some(wrong_stamp),
        }),
        Err(ProviderError::Conflict)
    ));

    // Explicitly close pipe cleanly before Drop to ensure clean exit.
    if let Some(mut s) = guard_a.stdin.take() {
        let _ = s.write_all(b"done\n");
    }
}

#[test]
fn owned_cgroup_v2_rejects_ambient_scopes_and_verifies_pinned_scope() {
    for ambient in [
        "/",
        "/init.scope",
        "/user.slice",
        "/user.slice/user-1000.slice/session-1.scope",
        "/user.slice/user-1000.slice/user@1000.service/app.slice",
        "/user.slice/user-1000.slice/user@1000.service",
        "/../etc",
    ] {
        let err = attribute_owned_scope(&OwnedScopeAnchor::DedicatedCgroupV2 {
            cgroup_path: ambient.to_owned(),
            cgroup_device: 1,
            cgroup_inode: 2,
            expected_root_pid: None,
        })
        .unwrap_err();
        assert!(
            matches!(err, ProviderError::InvalidField("owned_cgroup_scope")),
            "expected InvalidField for {ambient}, got {err:?}"
        );
    }

    // Non-ambient missing path -> Conflict.
    let missing = attribute_owned_scope(&OwnedScopeAnchor::DedicatedCgroupV2 {
        cgroup_path: "/user.slice/roxiproxy-missing-scope-999.scope".to_owned(),
        cgroup_device: 1,
        cgroup_inode: 2,
        expected_root_pid: None,
    })
    .unwrap_err();
    assert!(matches!(missing, ProviderError::Conflict));

    // If the test runner itself runs inside a non-ambient scope (e.g. an app scope),
    // verify read-only DedicatedCgroupV2 attribution on self + child without mutating cgroups.
    let self_cg_raw = fs::read_to_string("/proc/self/cgroup").unwrap();
    if let Some(self_cg) = self_cg_raw.lines().find_map(|l| l.strip_prefix("0::"))
        && !is_ambient_shared_cgroup(self_cg)
        && let Some(rel) = self_cg.strip_prefix('/')
        && let Ok(meta) = fs::symlink_metadata(Path::new("/sys/fs/cgroup").join(rel))
    {
        let temp = tempfile::tempdir().unwrap();
        let sh_copy = copy_elf_binary(Path::new("/bin/sh"), &temp.path().join("cg-child"), 0o700);
        let child = SpawnedFixture::spawn_pipe_held(&sh_copy, "cg-child", &[]);
        let self_pid = std::process::id();
        let report = attribute_owned_scope(&OwnedScopeAnchor::DedicatedCgroupV2 {
            cgroup_path: self_cg.to_owned(),
            cgroup_device: meta.dev(),
            cgroup_inode: meta.ino(),
            expected_root_pid: Some((self_pid, proc_start_ticks(self_pid))),
        })
        .unwrap();

        assert_eq!(
            report.attribution_strength,
            ScopeAttributionStrength::OwnedCgroupV2
        );
        let pids: Vec<u32> = report.processes.iter().map(|p| p.pid).collect();
        assert!(pids.contains(&self_pid));
        assert!(pids.contains(&child.pid()));
        assert!(
            report
                .processes
                .iter()
                .all(|p| p.attributed_by == "owned_cgroup_v2")
        );

        // Tampered inode fails closed.
        assert!(matches!(
            attribute_owned_scope(&OwnedScopeAnchor::DedicatedCgroupV2 {
                cgroup_path: self_cg.to_owned(),
                cgroup_device: meta.dev(),
                cgroup_inode: meta.ino().wrapping_add(1),
                expected_root_pid: None,
            }),
            Err(ProviderError::Conflict)
        ));

        // Wrong expected_root_pid fails closed.
        assert!(matches!(
            attribute_owned_scope(&OwnedScopeAnchor::DedicatedCgroupV2 {
                cgroup_path: self_cg.to_owned(),
                cgroup_device: meta.dev(),
                cgroup_inode: meta.ino(),
                expected_root_pid: Some((999_999, 1)),
            }),
            Err(ProviderError::Conflict)
        ));
    }
}
