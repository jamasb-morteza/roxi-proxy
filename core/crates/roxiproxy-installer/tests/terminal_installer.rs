#![cfg(target_os = "linux")]

use ring::{
    digest,
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use roxiproxy_core::paths::AppPaths;
use roxiproxy_installer::{
    actions::{InstallEvent, bootstrap_install_with_events},
    dto::{BootstrapState, ReleaseFile, TransferProgress},
    models::{BootstrapPolicy, InstallPaths},
    terminal::{
        actions::{
            MAX_LOG_LINE_CHARS, recovery_hint_for_code, sanitize_terminal_text, wrap_plain_line,
        },
        adapters::TerminalRenderer,
        dto::{
            TerminalLogSeverity, TerminalOperationHeader, TerminalOutcomeSummary,
            TerminalStageStatus,
        },
        models::{TerminalCapabilities, TerminalRenderOptions},
    },
};
use roxiproxy_release::dto::{ArtifactEntry, ReleaseManifest};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct SignedFixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    xdg_data: PathBuf,
    xdg_config: PathBuf,
    xdg_state: PathBuf,
    xdg_runtime: PathBuf,
    bundle: PathBuf,
    public_key_file: PathBuf,
    public_key_hex: String,
    version: String,
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, bytes))
}

impl SignedFixture {
    fn new(version: &str) -> Self {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let xdg_data = root.path().join("data");
        let xdg_config = root.path().join("config");
        let xdg_state = root.path().join("state");
        let xdg_runtime = root.path().join("runtime");
        let bundle = root.path().join("bundle");
        for dir in [
            &home,
            &xdg_data,
            &xdg_config,
            &xdg_state,
            &xdg_runtime,
            &bundle,
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&xdg_runtime, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap()
                .as_ref(),
        )
        .unwrap();
        let public_key_hex = hex::encode(key.public_key().as_ref());
        let public_key_file = root.path().join("trusted.pub");
        fs::write(&public_key_file, &public_key_hex).unwrap();

        let bytes = fs::read("/usr/bin/true").unwrap();
        let artifacts = ["roxiproxy", "roxiproxy-daemon"]
            .into_iter()
            .map(|name| {
                fs::write(bundle.join(name), &bytes).unwrap();
                ArtifactEntry {
                    name: name.into(),
                    size: bytes.len() as u64,
                    sha256: sha(&bytes),
                }
            })
            .collect();

        let policy = BootstrapPolicy::from_pins(&public_key_hex, version, None).unwrap();
        let manifest = ReleaseManifest {
            schema_version: 1,
            product: "RoxiProxy".into(),
            version: version.into(),
            key_id: policy.trust.key_id(),
            target: "linux-x86_64".into(),
            ipc_min: 1,
            ipc_max: 2,
            artifacts,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        fs::write(bundle.join("release.json"), &manifest_bytes).unwrap();
        fs::write(
            bundle.join("release.sig"),
            hex::encode(key.sign(&manifest_bytes).as_ref()),
        )
        .unwrap();

        Self {
            _root: root,
            home,
            xdg_data,
            xdg_config,
            xdg_state,
            xdg_runtime,
            bundle,
            public_key_file,
            public_key_hex,
            version: version.into(),
        }
    }

    fn apply_env(&self, cmd: &mut Command) {
        cmd.env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_STATE_HOME", &self.xdg_state)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime);
    }

    fn app_paths(&self) -> AppPaths {
        use roxiproxy_core::paths::XdgEnvironment;
        AppPaths::from_environment(XdgEnvironment {
            home: Some(self.home.clone()),
            config_home: Some(self.xdg_config.clone()),
            data_home: Some(self.xdg_data.clone()),
            state_home: Some(self.xdg_state.clone()),
            cache_home: None,
            runtime_dir: Some(self.xdg_runtime.clone()),
        })
        .unwrap()
    }
}

fn plain_caps(width: u16, ascii_only: bool) -> TerminalCapabilities {
    let opts = TerminalRenderOptions {
        human: true,
        show_logs: true,
        no_color: false,
        ascii_only,
        width_override: Some(width),
    };
    TerminalCapabilities::detect(false, false, None, None, &opts)
}

#[test]
fn sanitizer_strips_ansi_osc_controls_bidi_and_truncates_utf8() {
    let raw = "\x1b[31;1mRed\x1b[0m \x1b]0;spoof-title\x07OK\x1b]8;;https://evil\x1b\\!\n\t\x07\x7f\u{0085}\u{202e}rtl\u{2069}   clean";
    assert_eq!(sanitize_terminal_text(raw, 200), "Red OK! rtl clean");

    let persian = "اتصال امن روکسی‌پروکسی برای تست";
    let truncated = sanitize_terminal_text(persian, 12);
    assert!(truncated.ends_with("..."));
    assert_eq!(truncated.chars().count(), 12);
}

#[test]
fn determinate_and_indeterminate_transfer_never_fabricates_percent() {
    let mut renderer = TerminalRenderer::new(Vec::new(), plain_caps(64, false), true);
    // Known total: determinate progress bar with real percentage, speed, and ETA.
    renderer.on_transfer(&TransferProgress {
        file: ReleaseFile::Daemon,
        received: 512 * 1024,
        total: Some(1024 * 1024),
        bytes_per_second: Some(256 * 1024),
        eta_seconds: Some(2),
        complete: false,
    });
    // Unknown total: indeterminate spinner, NEVER any "%" sign.
    renderer.on_transfer(&TransferProgress {
        file: ReleaseFile::SingBox,
        received: 128 * 1024,
        total: None,
        bytes_per_second: Some(64 * 1024),
        eta_seconds: None,
        complete: false,
    });
    // Invalid forged sample (received > total): silently dropped.
    renderer.on_transfer(&TransferProgress {
        file: ReleaseFile::Cli,
        received: 9999,
        total: Some(100),
        bytes_per_second: None,
        eta_seconds: None,
        complete: false,
    });
    renderer.finish();
    let out = String::from_utf8(renderer.writer().clone()).unwrap();
    assert!(out.contains("50%"), "{out}");
    assert!(out.contains("roxiproxy-daemon"), "{out}");
    assert!(out.contains("ETA 2s"), "{out}");
    assert!(out.contains("sing-box"), "{out}");
    assert!(out.contains("size unknown"), "{out}");
    let unknown_line = out.lines().find(|l| l.contains("sing-box")).unwrap();
    assert!(!unknown_line.contains('%'), "{unknown_line}");
    assert!(!out.contains("roxiproxy "), "forged sample leaked: {out}");
    assert!(!out.contains('\x1b'));
    assert!(!out.contains('\r'));
}

#[test]
fn non_tty_no_color_and_dumb_term_emit_zero_ansi_or_cr() {
    let opts = TerminalRenderOptions {
        human: true,
        show_logs: true,
        no_color: false,
        ascii_only: false,
        width_override: Some(72),
    };
    let dumb = TerminalCapabilities::detect(true, false, Some("dumb"), None, &opts);
    assert!(!dumb.is_tty && !dumb.color_enabled && !dumb.unicode_enabled);

    let no_color = TerminalCapabilities::detect(true, true, Some("xterm-256color"), None, &opts);
    assert!(no_color.is_tty && !no_color.color_enabled && no_color.unicode_enabled);

    let non_tty = TerminalCapabilities::detect(false, false, Some("xterm-256color"), None, &opts);
    assert!(!non_tty.is_tty && !non_tty.color_enabled);

    let mut renderer = TerminalRenderer::new(Vec::new(), dumb, true);
    renderer.render_header(&TerminalOperationHeader {
        component: "Core".into(),
        operation: "Install".into(),
        version: Some("0.1.0".into()),
        target: "linux-x86_64".into(),
        source: Some("/tmp/bundle".into()),
        trust_badge: "Pinned build policy".into(),
    });
    renderer.on_stage("verifying");
    renderer.record_log(
        TerminalLogSeverity::Warning,
        "TEST_WARN",
        "Plain \x1b[33myellow\x1b[0m warning",
    );
    renderer.render_summary(&TerminalOutcomeSummary {
        succeeded: false,
        reused: false,
        headline: "Failed".into(),
        version: Some("0.1.0".into()),
        detail: None,
        error_code: Some("BAD_SIGNATURE".into()),
        recovery_hint: Some(recovery_hint_for_code("BAD_SIGNATURE").into()),
        next_step: None,
    });
    let out = String::from_utf8(renderer.writer().clone()).unwrap();
    assert!(!out.contains('\x1b'), "{out}");
    assert!(!out.contains('\r'), "{out}");
    assert!(out.contains("[RUN]"), "{out}");
    assert!(out.contains("BAD_SIGNATURE"), "{out}");
    assert!(out.contains("yellow"), "{out}");
}

#[test]
fn narrow_terminal_wraps_every_line_within_width_48() {
    let mut renderer = TerminalRenderer::new(Vec::new(), plain_caps(48, true), true);
    renderer.render_header(&TerminalOperationHeader {
        component: "Core".into(),
        operation: "Install signed offline Core release".into(),
        version: Some("0.1.0".into()),
        target: "linux-x86_64".into(),
        source: Some("/very/long/path/to/a/signed/release/bundle/directory/roxiproxy-0.1.0".into()),
        trust_badge: "Explicit Ed25519 key".into(),
    });
    renderer.on_stage("verifying");
    renderer.record_log(
        TerminalLogSeverity::Info,
        "VERY_LONG_TOKEN_CODE",
        &"x".repeat(MAX_LOG_LINE_CHARS),
    );
    renderer.render_summary(&TerminalOutcomeSummary {
        succeeded: true,
        reused: false,
        headline: "Installation finished cleanly without extra issues".into(),
        version: Some("0.1.0".into()),
        detail: Some("IPC_VERIFIED".into()),
        error_code: None,
        recovery_hint: None,
        next_step: Some(recovery_hint_for_code("SERVICE_NOT_READY").into()),
    });
    let out = String::from_utf8(renderer.writer().clone()).unwrap();
    for line in out.lines() {
        assert!(
            line.chars().count() <= 48,
            "line exceeded 48 chars ({}): {line}",
            line.chars().count()
        );
    }
    assert!(wrap_plain_line("abcdefghij", 4) == vec!["abcd", "efgh", "ij"]);
}

#[test]
fn skipped_reused_stage_is_distinct_from_succeeded_stage() {
    let mut renderer = TerminalRenderer::new(Vec::new(), plain_caps(72, false), false);
    renderer.init_stages(&[
        ("discovering", "Checking existing Core"),
        ("installing", "Publishing verified files"),
    ]);
    renderer.on_stage("discovering");
    renderer.on_stage_skipped("installing", "Compatible Core already installed");
    renderer.render_summary(&TerminalOutcomeSummary {
        succeeded: true,
        reused: true,
        headline: "Reused existing Core".into(),
        version: Some("0.1.0".into()),
        detail: Some("IPC_VERIFIED".into()),
        error_code: None,
        recovery_hint: None,
        next_step: None,
    });
    assert_eq!(renderer.stages()[1].status, TerminalStageStatus::Skipped);
    let out = String::from_utf8(renderer.writer().clone()).unwrap();
    assert!(out.contains("○"), "{out}");
    assert!(out.contains("Compatible Core already installed"), "{out}");
}

#[test]
fn tty_cursor_guard_restores_cursor_on_drop() {
    let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for SharedBuf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let opts = TerminalRenderOptions {
        human: true,
        show_logs: false,
        no_color: false,
        ascii_only: false,
        width_override: Some(80),
    };
    let caps = TerminalCapabilities::detect(true, false, Some("xterm-256color"), None, &opts);
    {
        let mut renderer = TerminalRenderer::new(SharedBuf(buf.clone()), caps, false);
        renderer.on_stage("verifying");
        // Drop intentionally without calling finish()/render_summary().
    }
    let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
    assert!(out.starts_with("\x1b[?25l"), "{out:?}");
    assert!(out.ends_with("\x1b[?25h\x1b[0m"), "{out:?}");
}

#[test]
fn roxiproxy_install_human_signed_offline_installs_and_renders_clean_non_tty() {
    let fx = SignedFixture::new("0.1.0");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy-install"));
    fx.apply_env(&mut cmd);
    cmd.args([
        "--directory",
        fx.bundle.to_str().unwrap(),
        "--trusted-public-key",
        fx.public_key_file.to_str().unwrap(),
        "--version",
        &fx.version,
        "--consent",
        "--human",
        "--logs",
        "--width",
        "64",
    ]);
    let output = cmd.output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{stdout}");
    assert!(!stdout.contains('\x1b'), "{stdout}");
    assert!(!stdout.contains('\r'), "{stdout}");
    assert!(stdout.contains("RoxiProxy Installer"), "{stdout}");
    assert!(stdout.contains("Signed Core files installed"), "{stdout}");
    assert!(
        stdout.contains("Verifying signature and checksums"),
        "{stdout}"
    );
    assert!(stdout.contains("[OK]"), "{stdout}");
    for line in stdout.lines() {
        assert!(line.chars().count() <= 64, "line > 64: {line}");
    }
    assert!(
        fx.xdg_data
            .join("roxiproxy/versions/0.1.0/roxiproxy-daemon")
            .is_file()
    );
}

#[test]
fn roxiproxy_install_default_json_contract_unchanged() {
    let fx = SignedFixture::new("0.1.0");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy-install"));
    fx.apply_env(&mut cmd);
    cmd.args([
        "--directory",
        fx.bundle.to_str().unwrap(),
        "--trusted-public-key",
        fx.public_key_file.to_str().unwrap(),
        "--version",
        &fx.version,
        "--consent",
    ]);
    let output = cmd.output().unwrap();
    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["version"], "0.1.0");

    // Negative check: tampered signature with --human prints error code and recovery hint.
    let fx2 = SignedFixture::new("0.1.0");
    fs::write(fx2.bundle.join("release.sig"), "00".repeat(64)).unwrap();
    let mut bad = Command::new(env!("CARGO_BIN_EXE_roxiproxy-install"));
    fx2.apply_env(&mut bad);
    bad.args([
        "--directory",
        fx2.bundle.to_str().unwrap(),
        "--trusted-public-key",
        fx2.public_key_file.to_str().unwrap(),
        "--version",
        &fx2.version,
        "--consent",
        "--human",
    ]);
    let bad_out = bad.output().unwrap();
    let bad_stdout = String::from_utf8(bad_out.stdout).unwrap();
    assert!(!bad_out.status.success());
    assert!(bad_stdout.contains("BAD_SIGNATURE"), "{bad_stdout}");
    assert!(bad_stdout.contains("Next step:"), "{bad_stdout}");
    assert!(!bad_stdout.contains('\x1b'), "{bad_stdout}");
}

#[test]
fn roxiproxy_bootstrap_human_status_and_refused_consent_failure_hint() {
    let fx = SignedFixture::new("0.1.0");

    let mut status = Command::new(env!("CARGO_BIN_EXE_roxiproxy-bootstrap"));
    fx.apply_env(&mut status);
    status
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .args(["--human", "--logs", "status"]);
    let status_out = status.output().unwrap();
    let status_stdout = String::from_utf8(status_out.stdout).unwrap();
    assert!(status_out.status.success(), "{status_stdout}");
    assert!(!status_stdout.contains('\x1b'), "{status_stdout}");
    assert!(
        status_stdout.contains("RoxiProxy Installer"),
        "{status_stdout}"
    );
    assert!(
        status_stdout.contains("Operation completed"),
        "{status_stdout}"
    );

    let mut refused = Command::new(env!("CARGO_BIN_EXE_roxiproxy-bootstrap"));
    fx.apply_env(&mut refused);
    refused.args([
        "--human",
        "--logs",
        "install",
        "--bundle",
        fx.bundle.to_str().unwrap(),
        "--offline",
    ]);
    let refused_out = refused.output().unwrap();
    let refused_stdout = String::from_utf8(refused_out.stdout).unwrap();
    assert!(!refused_out.status.success());
    assert!(!refused_stdout.contains('\x1b'), "{refused_stdout}");
    assert!(
        refused_stdout.contains("CONSENT_REQUIRED"),
        "{refused_stdout}"
    );
    assert!(refused_stdout.contains("--consent"), "{refused_stdout}");
}

#[test]
fn roxiproxy_bootstrap_default_json_contract_unchanged() {
    let fx = SignedFixture::new("0.1.0");
    let mut status = Command::new(env!("CARGO_BIN_EXE_roxiproxy-bootstrap"));
    fx.apply_env(&mut status);
    status.arg("status");
    let status_out = status.output().unwrap();
    assert!(status_out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(json["ok"], true);
    assert!(json["data"]["state"].is_string());

    let mut refused = Command::new(env!("CARGO_BIN_EXE_roxiproxy-bootstrap"));
    fx.apply_env(&mut refused);
    refused.args([
        "install",
        "--bundle",
        fx.bundle.to_str().unwrap(),
        "--offline",
    ]);
    let refused_out = refused.output().unwrap();
    assert!(!refused_out.status.success());
    let err_json: serde_json::Value = serde_json::from_slice(&refused_out.stdout).unwrap();
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error"]["code"], "CONSENT_REQUIRED");
}

#[tokio::test]
async fn real_bootstrap_install_with_events_drives_terminal_renderer() {
    let fx = SignedFixture::new("0.1.0");
    let paths = fx.app_paths();
    let install = InstallPaths {
        data: paths.data_dir().to_path_buf(),
        bin: fx.home.join(".local/bin"),
        external_bins: vec![],
    };
    let policy = BootstrapPolicy::from_pins(&fx.public_key_hex, &fx.version, None).unwrap();
    let mut renderer = TerminalRenderer::new(Vec::new(), plain_caps(72, false), true);
    renderer.render_header(&TerminalOperationHeader {
        component: "Core".into(),
        operation: "Install signed offline Core".into(),
        version: Some(fx.version.clone()),
        target: "linux-x86_64".into(),
        source: Some(Path::new(&fx.bundle).display().to_string()),
        trust_badge: "Pinned build policy".into(),
    });
    let report =
        bootstrap_install_with_events(&paths, &install, &fx.bundle, &policy, true, true, |event| {
            match event {
                InstallEvent::Stage(stage) => renderer.on_stage(stage),
                InstallEvent::Transfer(progress) => renderer.on_transfer(&progress),
            }
        })
        .await
        .unwrap();
    assert_eq!(report.state, BootstrapState::Installed);
    renderer.render_summary(&TerminalOutcomeSummary {
        succeeded: true,
        reused: false,
        headline: "Signed Core files installed".into(),
        version: report.core_version,
        detail: report.detail.map(Into::into),
        error_code: None,
        recovery_hint: None,
        next_step: None,
    });
    let out = String::from_utf8(renderer.writer().clone()).unwrap();
    assert!(out.contains("Checking existing Core"), "{out}");
    assert!(out.contains("Reading bundled release"), "{out}");
    assert!(out.contains("Verifying signature and checksums"), "{out}");
    assert!(out.contains("Publishing verified files"), "{out}");
    assert!(out.contains("Verified files installed"), "{out}");
    assert!(!out.contains('\x1b'), "{out}");
}
