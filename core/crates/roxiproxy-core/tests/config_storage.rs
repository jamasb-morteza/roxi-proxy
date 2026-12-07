use roxiproxy_core::{
    config::{CoreConfig, LogLevel, load_config, save_config},
    errors::CoreError,
};
use std::fs;

#[test]
fn missing_uses_defaults_without_creating_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config/config.toml");
    assert_eq!(load_config(&path).unwrap(), CoreConfig::default());
    assert!(!path.parent().unwrap().exists());
}

#[test]
fn round_trip_and_replace() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config/config.toml");
    save_config(&path, &CoreConfig::default()).unwrap();
    let updated = CoreConfig {
        log_level: LogLevel::Debug,
        ipc_timeout_ms: 500,
        ..Default::default()
    };
    save_config(&path, &updated).unwrap();
    assert_eq!(load_config(&path).unwrap(), updated);
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn invalid_save_preserves_previous_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    save_config(&path, &CoreConfig::default()).unwrap();
    let before = fs::read(&path).unwrap();
    let invalid = CoreConfig {
        ipc_timeout_ms: 0,
        ..Default::default()
    };
    assert!(matches!(
        save_config(&path, &invalid),
        Err(CoreError::InvalidField("ipc_timeout_ms"))
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn malformed_and_unknown_fields_are_rejected_without_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    for text in [
        "invalid [",
        "schema_version = 1\nlog_level = 'info'\nipc_timeout_ms = 3000\nunknown = 1",
    ] {
        fs::write(&path, text).unwrap();
        assert!(matches!(load_config(&path), Err(CoreError::InvalidToml(_))));
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
}

#[test]
fn rejects_future_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::write(
        &path,
        "schema_version = 2\nlog_level = 'info'\nipc_timeout_ms = 3000",
    )
    .unwrap();
    assert!(matches!(
        load_config(&path),
        Err(CoreError::UnsupportedSchema(2))
    ));
}

#[test]
fn failed_replacement_does_not_remove_existing_directory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::create_dir(&path).unwrap();
    assert!(save_config(&path, &CoreConfig::default()).is_err());
    assert!(path.is_dir());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn newly_created_config_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config/config.toml");
    save_config(&path, &CoreConfig::default()).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}
