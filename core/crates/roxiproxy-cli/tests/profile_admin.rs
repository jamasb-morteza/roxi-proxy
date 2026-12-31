#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn invoke(home: &Path, args: &[&str], input: &[u8], expected: i32) -> Value {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy"));
    cmd.env("HOME", home)
        .env_remove("XDG_RUNTIME_DIR")
        .env("XDG_DATA_DIRS", home.join("empty-system-data"));
    for key in [
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
    ] {
        cmd.env_remove(key);
    }
    let mut child = cmd
        .args(args)
        .arg("--json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A rejected command can exit before reading stdin.
    let _ = child.stdin.take().unwrap().write_all(input);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}
fn spec() -> Value {
    json!({"label":"metadata QA","engine":"native","protocol":"socks5","host":"fixture.test","port":1080,"transport":"tcp","security":"none"})
}
#[test]
fn metadata_crud_requires_consent_and_exact_revision_without_runtime() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");
    let input = serde_json::to_vec(&spec()).unwrap();
    assert_eq!(
        invoke(&home, &["profile", "create"], &input, 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert!(!data.exists());
    let id = "1".repeat(32);
    invoke(&home, &["profile", "show", &id], b"", 1);
    invoke(
        &home,
        &["profile", "delete", &id, "--revision", "1", "--consent"],
        b"",
        1,
    );
    invoke(
        &home,
        &["profile", "update", &id, "--revision", "1", "--consent"],
        &input,
        1,
    );
    assert!(!data.exists());
    let result = invoke(&home, &["profile", "create", "--consent"], &input, 0);
    let id = result["data"]["id"].as_str().unwrap();
    assert_eq!(result["data"]["revision"], 1);
    assert_eq!(result["data"]["runtime_ready"], false);
    assert_eq!(result["data"]["has_credential"], false);
    assert_eq!(
        invoke(&home, &["profile", "show", id], b"", 0)["data"],
        result["data"]
    );
    let mut changed = spec();
    changed["label"] = json!("Renamed");
    let update = serde_json::to_vec(&changed).unwrap();
    assert_eq!(
        invoke(
            &home,
            &["profile", "update", id, "--revision", "1", "--consent"],
            &update,
            0
        )["data"]["revision"],
        2
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "update", id, "--revision", "1", "--consent"],
            &input,
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    assert_eq!(
        invoke(
            &home,
            &[
                "profile",
                "rename",
                id,
                "--revision",
                "2",
                "--label",
                "RenamedViaFlag"
            ],
            b"",
            1
        )["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert_eq!(
        invoke(
            &home,
            &[
                "profile",
                "rename",
                id,
                "--revision",
                "1",
                "--label",
                "RenamedViaFlag",
                "--consent"
            ],
            b"",
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let renamed = invoke(
        &home,
        &[
            "profile",
            "rename",
            id,
            "--revision",
            "2",
            "--label",
            "RenamedViaFlag",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(renamed["data"]["spec"]["label"], "RenamedViaFlag");
    assert_eq!(renamed["data"]["revision"], 3);
    assert_eq!(renamed["data"]["spec"]["host"], "fixture.test");
    assert_eq!(renamed["data"]["spec"]["port"], 1080);
    assert_eq!(
        invoke(
            &home,
            &["profile", "delete", id, "--revision", "1", "--consent"],
            b"",
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "delete", id, "--revision", "3", "--consent"],
            b"",
            0
        )["data"]["state"],
        "deleted"
    );
    assert_eq!(
        invoke(&home, &["profile", "show", id], b"", 1)["error"]["code"],
        "PROFILE_NOT_FOUND"
    );
}
#[test]
fn malformed_or_oversized_input_never_initializes_store() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let mut invalid = spec();
    invalid["password"] = json!("must-not-echo");
    let input = serde_json::to_vec(&invalid).unwrap();
    for input in [&input[..], &vec![b' '; 4097][..], b"{}"] {
        let r = invoke(&home, &["profile", "create", "--consent"], input, 1);
        assert_eq!(r["error"]["code"], "INVALID_PROFILE");
        assert!(!r.to_string().contains("must-not-echo"));
    }
    assert!(!home.join(".local/share/roxiproxy").exists());
}
#[test]
fn authenticated_profile_metadata_cannot_silently_change_credential_binding() {
    use roxiproxy_core::providers::{
        contracts::ProfileRepository,
        models::{Credential, ProfileSpec},
        repositories::SqliteProfiles,
    };
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");
    let mut repo = SqliteProfiles::open(&data).unwrap();
    let spec: ProfileSpec = serde_json::from_value(spec()).unwrap();
    let secret = Credential::new(b"private-fixture".to_vec()).unwrap();
    let profile = repo.create(&spec, Some(&secret)).unwrap();
    drop(repo);
    let mut altered = spec.clone();
    altered.host = "different.test".into();
    let r = invoke(
        &home,
        &[
            "profile",
            "update",
            profile.id.as_str(),
            "--revision",
            "1",
            "--consent",
        ],
        &serde_json::to_vec(&altered).unwrap(),
        1,
    );
    assert_eq!(r["error"]["code"], "INVALID_PROFILE");
    let mut renamed = spec;
    renamed.label = "Renamed".into();
    let r = invoke(
        &home,
        &[
            "profile",
            "update",
            profile.id.as_str(),
            "--revision",
            "1",
            "--consent",
        ],
        &serde_json::to_vec(&renamed).unwrap(),
        0,
    );
    assert_eq!(r["data"]["has_credential"], true);
    assert!(!r.to_string().contains("private-fixture"));
    let repo = SqliteProfiles::open_existing(&data).unwrap();
    assert_eq!(
        repo.credential(&profile.id, 2).unwrap().unwrap().expose(),
        secret.expose()
    );
}

#[test]
fn group_cli_explicit_migration_pagination_and_revision_fencing() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");
    assert_eq!(
        invoke(&home, &["group", "init"], b"", 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    invoke(&home, &["group", "list"], b"", 1);
    assert!(!data.exists());
    let profile = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let pid = profile["data"]["id"].as_str().unwrap();
    assert_eq!(
        invoke(&home, &["group", "list"], b"", 1)["error"]["code"],
        "PROVIDER_SCHEMA_UNSUPPORTED"
    );
    assert_eq!(
        invoke(&home, &["group", "init", "--consent"], b"", 0)["data"]["schema_version"],
        2
    );
    let group = invoke(
        &home,
        &["group", "create", "--label", "Work", "--consent"],
        b"",
        0,
    );
    let gid = group["data"]["id"].as_str().unwrap();
    invoke(
        &home,
        &["group", "create", "--label", "Personal", "--consent"],
        b"",
        0,
    );
    let first = invoke(&home, &["group", "list", "--limit", "1"], b"", 0);
    assert_eq!(first["data"]["groups"].as_array().unwrap().len(), 1);
    let cursor = first["data"]["next_after"].as_str().unwrap();
    let next = invoke(
        &home,
        &["group", "list", "--limit", "1", "--after", cursor],
        b"",
        0,
    );
    assert_eq!(next["data"]["groups"].as_array().unwrap().len(), 1);
    assert_ne!(
        first["data"]["groups"][0]["id"],
        next["data"]["groups"][0]["id"]
    );
    assert!(next["data"]["next_after"].is_null());
    let r = invoke(
        &home,
        &[
            "group",
            "replace-members",
            gid,
            "--revision",
            "1",
            "--member",
            pid,
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(r["data"]["revision"], 2);
    assert_eq!(r["data"]["members"], json!([pid]));
    assert_eq!(
        invoke(
            &home,
            &[
                "group",
                "rename",
                gid,
                "--revision",
                "1",
                "--label",
                "Stale",
                "--consent"
            ],
            b"",
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "delete", pid, "--revision", "1", "--consent"],
            b"",
            1
        )["error"]["code"],
        "INVALID_PROFILE"
    );
    let r = invoke(
        &home,
        &[
            "group",
            "rename",
            gid,
            "--revision",
            "2",
            "--label",
            "Renamed",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(r["data"]["revision"], 3);
    invoke(
        &home,
        &["group", "delete", gid, "--revision", "3", "--consent"],
        b"",
        0,
    );
    assert_eq!(
        invoke(&home, &["profile", "show", pid], b"", 0)["data"],
        profile["data"]
    );
    invoke(
        &home,
        &["profile", "delete", pid, "--revision", "1", "--consent"],
        b"",
        0,
    );
}

#[test]
fn metadata_preview_is_read_only_and_marks_similarity_without_merging() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");
    let mut same = spec();
    same["host"] = json!("FIXTURE.TEST.");
    same["label"] = json!("Alternate label");
    let mut different = spec();
    different["port"] = json!(1081);
    let mut invalid = spec();
    invalid["port"] = json!(0);
    let input = json!({"schema_version":1,"profiles":[spec(),same,different,invalid]});
    let raw = serde_json::to_vec(&input).unwrap();
    let fresh = invoke(&home, &["profile", "preview-import"], &raw, 0);
    assert!(!data.exists());
    assert_eq!(fresh["data"]["storage_initialized"], false);
    assert_eq!(fresh["data"]["rows"][0]["state"], "new_metadata");
    assert_eq!(fresh["data"]["rows"][1]["state"], "repeated_metadata");
    assert_eq!(fresh["data"]["rows"][1]["repeated_from"], 0);
    assert_eq!(fresh["data"]["rows"][3]["state"], "invalid");
    invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let db = data.join("profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    let existing = invoke(&home, &["profile", "preview-import"], &raw, 0);
    assert_eq!(existing["data"]["storage_initialized"], true);
    assert_eq!(existing["data"]["existing_profiles"], 1);
    assert_eq!(existing["data"]["rows"][0]["state"], "similar_metadata");
    assert_eq!(existing["data"]["rows"][1]["existing_matches"], 1);
    assert_eq!(existing["data"]["rows"][2]["state"], "new_metadata");
    assert_eq!(existing["data"]["writes_performed"], false);
    assert_eq!(existing["data"]["runtime_ready"], false);
    assert_eq!(std::fs::read(&db).unwrap(), before);
}
#[test]
fn metadata_preview_refuses_unrecognized_batches_and_partial_store() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");
    for value in [
        json!({"schema_version":2,"profiles":[spec()]}),
        json!({"schema_version":1,"profiles":[]}),
        json!({"schema_version":1,"profiles":vec![spec();129]}),
        json!({"schema_version":1,"profiles":[spec()],"extra":true}),
    ] {
        assert_eq!(
            invoke(
                &home,
                &["profile", "preview-import"],
                &serde_json::to_vec(&value).unwrap(),
                1
            )["error"]["code"],
            "INVALID_PROFILE"
        );
    }
    assert_eq!(
        invoke(&home, &["profile", "preview-import"], &vec![b' '; 65537], 1)["error"]["code"],
        "INVALID_PROFILE"
    );
    assert!(!data.exists());
    std::fs::create_dir_all(data.join("profiles")).unwrap();
    let raw = serde_json::to_vec(&json!({"schema_version":1,"profiles":[spec()]})).unwrap();
    invoke(&home, &["profile", "preview-import"], &raw, 1);
    assert!(!data.join("profiles/profiles.sqlite3").exists());
}

#[test]
fn metadata_apply_requires_review_and_appends_only_new_rows() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let data = home.join(".local/share/roxiproxy");
    let mut new = spec();
    new["port"] = json!(1081);
    let mut other = spec();
    other["port"] = json!(1082);
    let raw =
        serde_json::to_vec(&json!({"schema_version":1,"profiles":[spec(),new,new,other]})).unwrap();
    let fresh = invoke(&home, &["profile", "preview-import"], &raw, 0);
    assert!(fresh["data"]["review_token"].is_null());
    let fake = "0".repeat(64);
    invoke(
        &home,
        &[
            "profile",
            "apply-import",
            "--review-token",
            &fake,
            "--consent",
        ],
        &raw,
        1,
    );
    assert!(!data.exists());
    let saved = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let db = data.join("profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    let preview = invoke(&home, &["profile", "preview-import"], &raw, 0);
    let token = preview["data"]["review_token"].as_str().unwrap();
    assert_eq!(token.len(), 64);
    assert_eq!(
        invoke(
            &home,
            &["profile", "apply-import", "--review-token", token],
            &raw,
            1
        )["error"]["code"],
        "CONSENT_REQUIRED"
    );
    let mut changed = raw.clone();
    changed.push(b' ');
    assert_eq!(
        invoke(
            &home,
            &[
                "profile",
                "apply-import",
                "--review-token",
                token,
                "--consent"
            ],
            &changed,
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    assert_eq!(std::fs::read(&db).unwrap(), before);
    let receipt = invoke(
        &home,
        &[
            "profile",
            "apply-import",
            "--review-token",
            token,
            "--consent",
        ],
        &raw,
        0,
    );
    let rows = receipt["data"]["inserted"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["index"], 1);
    assert_eq!(rows[1]["index"], 3);
    assert_eq!(rows[0]["revision"], 1);
    assert_eq!(receipt["data"]["skipped_similar"], 1);
    assert_eq!(receipt["data"]["skipped_repeated"], 1);
    assert_eq!(receipt["data"]["runtime_ready"], false);
    assert_eq!(
        invoke(
            &home,
            &["profile", "show", saved["data"]["id"].as_str().unwrap()],
            b"",
            0
        )["data"],
        saved["data"]
    );
    let after = std::fs::read(&db).unwrap();
    assert_eq!(
        invoke(
            &home,
            &[
                "profile",
                "apply-import",
                "--review-token",
                token,
                "--consent"
            ],
            &raw,
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let reviewed = invoke(&home, &["profile", "preview-import"], &raw, 0);
    let token = reviewed["data"]["review_token"].as_str().unwrap();
    let noop = invoke(
        &home,
        &[
            "profile",
            "apply-import",
            "--review-token",
            token,
            "--consent",
        ],
        &raw,
        0,
    );
    assert!(noop["data"]["inserted"].as_array().unwrap().is_empty());
    assert_eq!(std::fs::read(&db).unwrap(), after);
    assert!(!data.join("profiles/credential.key").exists());
}

#[test]
fn metadata_apply_refuses_review_after_profile_revision_change_or_invalid_row() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let saved = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let id = saved["data"]["id"].as_str().unwrap();
    let mut new = spec();
    new["port"] = json!(1081);
    let raw = serde_json::to_vec(&json!({"schema_version":1,"profiles":[new]})).unwrap();
    let preview = invoke(&home, &["profile", "preview-import"], &raw, 0);
    let token = preview["data"]["review_token"].as_str().unwrap();
    let mut renamed = spec();
    renamed["label"] = json!("Changed");
    invoke(
        &home,
        &["profile", "update", id, "--revision", "1", "--consent"],
        &serde_json::to_vec(&renamed).unwrap(),
        0,
    );
    let db = home.join(".local/share/roxiproxy/profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    assert_eq!(
        invoke(
            &home,
            &[
                "profile",
                "apply-import",
                "--review-token",
                token,
                "--consent"
            ],
            &raw,
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let mut invalid = spec();
    invalid["port"] = json!(0);
    let raw = serde_json::to_vec(&json!({"schema_version":1,"profiles":[new,invalid]})).unwrap();
    let preview = invoke(&home, &["profile", "preview-import"], &raw, 0);
    let token = preview["data"]["review_token"].as_str().unwrap();
    assert_eq!(
        invoke(
            &home,
            &[
                "profile",
                "apply-import",
                "--review-token",
                token,
                "--consent"
            ],
            &raw,
            1
        )["error"]["code"],
        "INVALID_PROFILE"
    );
    assert_eq!(std::fs::read(&db).unwrap(), before);
}

#[test]
fn explicit_reimport_preserves_identity_membership_and_noop_revision() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let a = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let mut second = spec();
    second["port"] = json!(1081);
    let b = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&second).unwrap(),
        0,
    );
    let a_id = a["data"]["id"].as_str().unwrap();
    let b_id = b["data"]["id"].as_str().unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    let g = invoke(
        &home,
        &["group", "create", "--label", "QA group", "--consent"],
        b"",
        0,
    );
    let gid = g["data"]["id"].as_str().unwrap();
    let membership = invoke(
        &home,
        &[
            "group",
            "replace-members",
            gid,
            "--revision",
            "1",
            "--member",
            a_id,
            "--member",
            b_id,
            "--consent",
        ],
        b"",
        0,
    );
    let mut renamed = spec();
    renamed["label"] = json!("Renamed metadata");
    let raw=serde_json::to_vec(&json!({"schema_version":1,"updates":[{"id":a_id,"expected_revision":1,"spec":renamed},{"id":b_id,"expected_revision":1,"spec":second}]})).unwrap();
    let db = home.join(".local/share/roxiproxy/profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    let preview = invoke(&home, &["profile", "preview-reimport"], &raw, 0);
    assert_eq!(preview["data"]["rows"][0]["changed"], true);
    assert_eq!(preview["data"]["rows"][0]["endpoint_changed"], false);
    assert_eq!(preview["data"]["rows"][1]["changed"], false);
    assert_eq!(std::fs::read(&db).unwrap(), before);
    let token = preview["data"]["review_token"].as_str().unwrap();
    assert_eq!(
        invoke(
            &home,
            &["profile", "apply-reimport", "--review-token", token],
            &raw,
            1
        )["error"]["code"],
        "CONSENT_REQUIRED"
    );
    let result = invoke(
        &home,
        &[
            "profile",
            "apply-reimport",
            "--review-token",
            token,
            "--consent",
        ],
        &raw,
        0,
    );
    assert_eq!(
        result["data"]["updated"],
        json!([{"index":0,"id":a_id,"revision":2}])
    );
    assert_eq!(result["data"]["unchanged"], 1);
    assert_eq!(
        invoke(&home, &["group", "show", gid], b"", 0)["data"],
        membership["data"]
    );
    assert_eq!(
        invoke(&home, &["profile", "show", b_id], b"", 0)["data"],
        b["data"]
    );
    let after = invoke(&home, &["profile", "show", a_id], b"", 0);
    assert_eq!(after["data"]["spec"], renamed);
    assert_eq!(after["data"]["revision"], 2);
    assert_eq!(
        invoke(
            &home,
            &[
                "profile",
                "apply-reimport",
                "--review-token",
                token,
                "--consent"
            ],
            &raw,
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
}

#[test]
fn subscription_cli_preserves_stable_references_through_reimport() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    assert_eq!(
        invoke(&home, &["subscription", "init"], b"", 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    invoke(&home, &["subscription", "init", "--consent"], b"", 1);
    assert!(!home.join(".local/share/roxiproxy").exists());
    let row = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let pid = row["data"]["id"].as_str().unwrap();
    assert_eq!(
        invoke(&home, &["subscription", "init", "--consent"], b"", 1)["error"]["code"],
        "PROVIDER_SCHEMA_UNSUPPORTED"
    );
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    assert_eq!(
        invoke(&home, &["subscription", "init", "--consent"], b"", 0)["data"]["schema_version"],
        3
    );
    assert_eq!(
        invoke(&home, &["group", "init", "--consent"], b"", 0)["data"]["schema_version"],
        3
    );
    let source = invoke(
        &home,
        &[
            "subscription",
            "create",
            "--label",
            "QA source",
            "--consent",
        ],
        b"",
        0,
    );
    let sid = source["data"]["id"].as_str().unwrap();
    assert_eq!(source["data"]["source_kind"], "manual_metadata");
    let reference = format!("item-01={pid}");
    let saved = invoke(
        &home,
        &[
            "subscription",
            "replace-references",
            sid,
            "--revision",
            "1",
            "--reference",
            &reference,
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(saved["data"]["revision"], 2);
    assert_eq!(
        saved["data"]["references"],
        json!([{"source_key":"item-01","profile_id":pid}])
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "delete", pid, "--revision", "1", "--consent"],
            b"",
            1
        )["error"]["code"],
        "INVALID_PROFILE"
    );
    let mut renamed = spec();
    renamed["label"] = json!("QA renamed");
    let raw = serde_json::to_vec(
        &json!({"schema_version":1,"updates":[{"id":pid,"expected_revision":1,"spec":renamed}]}),
    )
    .unwrap();
    let reviewed = invoke(&home, &["profile", "preview-reimport"], &raw, 0);
    invoke(
        &home,
        &[
            "profile",
            "apply-reimport",
            "--review-token",
            reviewed["data"]["review_token"].as_str().unwrap(),
            "--consent",
        ],
        &raw,
        0,
    );
    assert_eq!(
        invoke(&home, &["subscription", "show", sid], b"", 0)["data"],
        saved["data"]
    );
    invoke(
        &home,
        &["subscription", "create", "--label", "Second", "--consent"],
        b"",
        0,
    );
    let first = invoke(&home, &["subscription", "list", "--limit", "1"], b"", 0);
    let cursor = first["data"]["next_after"].as_str().unwrap();
    let second = invoke(
        &home,
        &["subscription", "list", "--limit", "1", "--after", cursor],
        b"",
        0,
    );
    assert_eq!(second["data"]["subscriptions"].as_array().unwrap().len(), 1);
    assert_ne!(
        first["data"]["subscriptions"][0]["id"],
        second["data"]["subscriptions"][0]["id"]
    );
    assert!(second["data"]["next_after"].is_null());
    assert_eq!(
        invoke(
            &home,
            &[
                "subscription",
                "delete",
                sid,
                "--revision",
                "1",
                "--consent"
            ],
            b"",
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    invoke(
        &home,
        &[
            "subscription",
            "delete",
            sid,
            "--revision",
            "2",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(
        invoke(&home, &["profile", "show", pid], b"", 0)["data"]["revision"],
        2
    );
}

#[test]
fn subscription_refresh_cli_checks_review_and_preserves_detached_profiles() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    invoke(&home, &["subscription", "init", "--consent"], b"", 0);
    let s = invoke(
        &home,
        &[
            "subscription",
            "create",
            "--label",
            "QA source",
            "--consent",
        ],
        b"",
        0,
    );
    let sid = s["data"]["id"].as_str().unwrap();
    let raw=serde_json::to_vec(&json!({"schema_version":1,"subscription_id":sid,"expected_revision":1,"items":[{"source_key":"a","expected_profile_revision":null,"spec":spec()}]})).unwrap();
    let preview = invoke(&home, &["subscription", "preview-refresh"], &raw, 0);
    assert_eq!(preview["data"]["rows"][0]["state"], "added");
    let token = preview["data"]["review_token"].as_str().unwrap();
    assert_eq!(
        invoke(
            &home,
            &["subscription", "apply-refresh", "--review-token", token],
            &raw,
            1
        )["error"]["code"],
        "CONSENT_REQUIRED"
    );
    let mut changed = raw.clone();
    changed.push(b' ');
    assert_eq!(
        invoke(
            &home,
            &[
                "subscription",
                "apply-refresh",
                "--review-token",
                token,
                "--consent"
            ],
            &changed,
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let receipt = invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--review-token",
            token,
            "--consent",
        ],
        &raw,
        0,
    );
    let pid = receipt["data"]["rows"][0]["profile_id"].as_str().unwrap();
    assert_eq!(receipt["data"]["revision"], 2);
    let raw = serde_json::to_vec(
        &json!({"schema_version":1,"subscription_id":sid,"expected_revision":2,"items":[]}),
    )
    .unwrap();
    let preview = invoke(&home, &["subscription", "preview-refresh"], &raw, 0);
    assert_eq!(preview["data"]["rows"][0]["state"], "detached");
    let receipt = invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--review-token",
            preview["data"]["review_token"].as_str().unwrap(),
            "--consent",
        ],
        &raw,
        0,
    );
    assert_eq!(receipt["data"]["rows"][0]["profile_id"], pid);
    assert_eq!(
        invoke(&home, &["profile", "show", pid], b"", 0)["data"]["revision"],
        1
    );
    assert_eq!(
        invoke(&home, &["subscription", "show", sid], b"", 0)["data"]["references"],
        json!([])
    );
}

#[test]
fn subscription_history_cli_is_explicit_and_reports_actual_attempts() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    invoke(&home, &["subscription", "init", "--consent"], b"", 0);
    let s = invoke(
        &home,
        &[
            "subscription",
            "create",
            "--label",
            "QA source",
            "--consent",
        ],
        b"",
        0,
    );
    let sid = s["data"]["id"].as_str().unwrap();
    assert_eq!(
        invoke(&home, &["subscription", "history", sid], b"", 1)["error"]["code"],
        "PROVIDER_SCHEMA_UNSUPPORTED"
    );
    assert_eq!(
        invoke(&home, &["subscription", "init-history"], b"", 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert_eq!(
        invoke(
            &home,
            &["subscription", "init-history", "--consent"],
            b"",
            0
        )["data"]["schema_version"],
        4
    );
    assert_eq!(
        invoke(&home, &["subscription", "init", "--consent"], b"", 0)["data"]["schema_version"],
        4
    );
    let raw=serde_json::to_vec(&json!({"schema_version":1,"subscription_id":sid,"expected_revision":1,"items":[{"source_key":"a","expected_profile_revision":null,"spec":spec()}]})).unwrap();
    let p = invoke(&home, &["subscription", "preview-refresh"], &raw, 0);
    let token = p["data"]["review_token"].as_str().unwrap();
    invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--review-token",
            token,
            "--consent",
        ],
        &raw,
        0,
    );
    invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--review-token",
            token,
            "--consent",
        ],
        &raw,
        1,
    );
    let h = invoke(
        &home,
        &["subscription", "history", sid, "--limit", "1"],
        b"",
        0,
    );
    assert_eq!(h["data"]["attempts"][0]["error_code"], "PROFILE_CONFLICT");
    let before = h["data"]["next_before"].as_i64().unwrap().to_string();
    let older = invoke(
        &home,
        &["subscription", "history", sid, "--before", &before],
        b"",
        0,
    );
    assert_eq!(older["data"]["attempts"][0]["added"], 1);
    assert_eq!(older["data"]["attempts"][0]["committed_revision"], 2);
    assert!(older["data"]["last_success_at_ms"].as_i64().unwrap() > 0);
    assert!(older["data"]["last_failure_at_ms"].as_i64().unwrap() > 0);
}

#[test]
fn selected_local_source_is_reread_and_schedule_is_read_only() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    invoke(&home, &["subscription", "init", "--consent"], b"", 0);
    invoke(
        &home,
        &["subscription", "init-history", "--consent"],
        b"",
        0,
    );
    let s = invoke(
        &home,
        &[
            "subscription",
            "create",
            "--label",
            "QA source",
            "--consent",
        ],
        b"",
        0,
    );
    let sid = s["data"]["id"].as_str().unwrap();
    let raw=serde_json::to_vec(&json!({"schema_version":1,"subscription_id":sid,"expected_revision":1,"items":[{"source_key":"a","expected_profile_revision":null,"spec":spec()}]})).unwrap();
    let file = root.path().join("metadata.json");
    std::fs::write(&file, &raw).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let path = file.to_str().unwrap();
    let db = home.join(".local/share/roxiproxy/profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    let due = invoke(&home, &["subscription", "refresh-schedule", sid], b"", 0);
    assert_eq!(due["data"]["state"], "due");
    assert_eq!(due["data"]["background_worker_active"], false);
    assert_eq!(due["data"]["automatic_apply_authorized"], false);
    let preview = invoke(
        &home,
        &["subscription", "preview-refresh", "--file", path],
        b"",
        0,
    );
    assert_eq!(
        preview,
        invoke(&home, &["subscription", "preview-refresh"], &raw, 0)
    );
    let token = preview["data"]["review_token"].as_str().unwrap();
    let link = root.path().join("link.json");
    symlink(&file, &link).unwrap();
    for invalid in [link.as_path(), root.path()] {
        assert_eq!(
            invoke(
                &home,
                &[
                    "subscription",
                    "preview-refresh",
                    "--file",
                    invalid.to_str().unwrap()
                ],
                b"",
                1
            )["error"]["code"],
            "INVALID_PROFILE"
        );
    }
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
    invoke(
        &home,
        &["subscription", "preview-refresh", "--file", path],
        b"",
        1,
    );
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&file, vec![b' '; 65537]).unwrap();
    invoke(
        &home,
        &["subscription", "preview-refresh", "--file", path],
        b"",
        1,
    );
    assert_eq!(std::fs::read(&db).unwrap(), before);
    std::fs::write(&file, &raw).unwrap();
    invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--file",
            path,
            "--review-token",
            token,
        ],
        b"",
        1,
    );
    let mut changed = raw.clone();
    changed.push(b' ');
    std::fs::write(&file, &changed).unwrap();
    assert_eq!(
        invoke(
            &home,
            &[
                "subscription",
                "apply-refresh",
                "--file",
                path,
                "--review-token",
                token,
                "--consent"
            ],
            b"",
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let before = std::fs::read(&db).unwrap();
    let review = invoke(&home, &["subscription", "refresh-schedule", sid], b"", 0);
    assert_eq!(review["data"]["state"], "review_required");
    assert_eq!(review["data"]["next_review_at_ms"], serde_json::Value::Null);
    assert_eq!(std::fs::read(&db).unwrap(), before);
    std::fs::write(&file, &raw).unwrap();
    let receipt = invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--file",
            path,
            "--review-token",
            token,
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(receipt["data"]["revision"], 2);
    let before = std::fs::read(&db).unwrap();
    let waiting = invoke(&home, &["subscription", "refresh-schedule", sid], b"", 0);
    assert_eq!(waiting["data"]["state"], "waiting");
    assert_eq!(waiting["data"]["consecutive_failures"], 0);
    assert_eq!(std::fs::read(&db).unwrap(), before);
}

#[test]
fn refresh_policy_persists_with_explicit_revision_and_no_implicit_worker() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    invoke(&home, &["subscription", "init", "--consent"], b"", 0);
    invoke(
        &home,
        &["subscription", "init-history", "--consent"],
        b"",
        0,
    );
    let s = invoke(
        &home,
        &[
            "subscription",
            "create",
            "--label",
            "QA source",
            "--consent",
        ],
        b"",
        0,
    );
    let sid = s["data"]["id"].as_str().unwrap();
    invoke(&home, &["subscription", "show-policy", sid], b"", 1);
    invoke(&home, &["subscription", "init-policy"], b"", 1);
    assert_eq!(
        invoke(&home, &["subscription", "init-policy", "--consent"], b"", 0)["data"]["schema_version"],
        5
    );
    for cmd in ["init", "init-history"] {
        assert_eq!(
            invoke(&home, &["subscription", cmd, "--consent"], b"", 0)["data"]["schema_version"],
            5
        );
    }
    let initial = invoke(&home, &["subscription", "show-policy", sid], b"", 0);
    assert_eq!(initial["data"]["enabled"], false);
    assert_eq!(initial["data"]["revision"], 0);
    invoke(&home, &["subscription", "assess-policy", sid], b"", 1);
    let args = [
        "subscription",
        "set-policy",
        sid,
        "--revision",
        "0",
        "--enabled",
        "--interval-seconds",
        "120",
        "--retry-base-seconds",
        "5",
        "--retry-limit",
        "2",
    ];
    invoke(&home, &args, b"", 1);
    let mut consented = args.to_vec();
    consented.push("--consent");
    let policy = invoke(&home, &consented, b"", 0);
    assert_eq!(policy["data"]["revision"], 1);
    assert_eq!(policy["data"]["interval_seconds"], 120);
    assert_eq!(policy["data"]["enabled"], true);
    assert_eq!(
        invoke(&home, &consented, b"", 1)["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let db = home.join(".local/share/roxiproxy/profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    assert_eq!(
        invoke(&home, &["subscription", "show-policy", sid], b"", 0),
        policy
    );
    let due = invoke(&home, &["subscription", "assess-policy", sid], b"", 0);
    assert_eq!(due["data"]["state"], "due");
    assert_eq!(due["data"]["background_worker_active"], false);
    assert_eq!(due["data"]["automatic_apply_authorized"], false);
    assert_eq!(std::fs::read(&db).unwrap(), before);
    let raw = serde_json::to_vec(
        &json!({"schema_version":1,"subscription_id":sid,"expected_revision":1,"items":[]}),
    )
    .unwrap();
    let preview = invoke(&home, &["subscription", "preview-refresh"], &raw, 0);
    invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--review-token",
            preview["data"]["review_token"].as_str().unwrap(),
            "--consent",
        ],
        &raw,
        0,
    );
    assert_eq!(
        invoke(&home, &["subscription", "assess-policy", sid], b"", 0)["data"]["state"],
        "waiting"
    );
    let off = invoke(
        &home,
        &[
            "subscription",
            "set-policy",
            sid,
            "--revision",
            "1",
            "--interval-seconds",
            "120",
            "--retry-base-seconds",
            "5",
            "--retry-limit",
            "2",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(off["data"]["enabled"], false);
    assert_eq!(off["data"]["revision"], 2);
    invoke(&home, &["subscription", "assess-policy", sid], b"", 1);
    invoke(
        &home,
        &[
            "subscription",
            "delete",
            sid,
            "--revision",
            "1",
            "--consent",
        ],
        b"",
        0,
    );
    invoke(&home, &["subscription", "show-policy", sid], b"", 1);
}

#[test]
fn detached_reference_cli_reports_restored_identity() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    for cmd in ["init", "init-history", "init-policy"] {
        invoke(&home, &["subscription", cmd, "--consent"], b"", 0);
    }
    let s = invoke(
        &home,
        &[
            "subscription",
            "create",
            "--label",
            "QA source",
            "--consent",
        ],
        b"",
        0,
    );
    let sid = s["data"]["id"].as_str().unwrap();
    invoke(&home, &["subscription", "init-detached"], b"", 1);
    assert_eq!(
        invoke(
            &home,
            &["subscription", "init-detached", "--consent"],
            b"",
            0
        )["data"]["schema_version"],
        6
    );
    let raw=serde_json::to_vec(&json!({"schema_version":1,"subscription_id":sid,"expected_revision":1,"items":[{"source_key":"a","expected_profile_revision":null,"spec":spec()}]})).unwrap();
    let preview = invoke(&home, &["subscription", "preview-refresh"], &raw, 0);
    let receipt = invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--review-token",
            preview["data"]["review_token"].as_str().unwrap(),
            "--consent",
        ],
        &raw,
        0,
    );
    let pid = receipt["data"]["rows"][0]["profile_id"].as_str().unwrap();
    let raw = serde_json::to_vec(
        &json!({"schema_version":1,"subscription_id":sid,"expected_revision":2,"items":[]}),
    )
    .unwrap();
    let preview = invoke(&home, &["subscription", "preview-refresh"], &raw, 0);
    invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--review-token",
            preview["data"]["review_token"].as_str().unwrap(),
            "--consent",
        ],
        &raw,
        0,
    );
    let result = invoke(&home, &["subscription", "detached", sid], b"", 0);
    assert_eq!(
        result["data"]["references"],
        json!([{"source_key":"a","profile_id":pid,"profile_revision":1}])
    );
    let raw=serde_json::to_vec(&json!({"schema_version":1,"subscription_id":sid,"expected_revision":3,"items":[{"source_key":"a","expected_profile_revision":1,"spec":spec()}]})).unwrap();
    let preview = invoke(&home, &["subscription", "preview-refresh"], &raw, 0);
    assert_eq!(preview["data"]["rows"][0]["state"], "reattached");
    let receipt = invoke(
        &home,
        &[
            "subscription",
            "apply-refresh",
            "--review-token",
            preview["data"]["review_token"].as_str().unwrap(),
            "--consent",
        ],
        &raw,
        0,
    );
    assert_eq!(receipt["data"]["rows"][0]["profile_id"], pid);
    assert_eq!(receipt["data"]["rows"][0]["profile_revision"], 1);
    assert_eq!(
        invoke(&home, &["subscription", "detached", sid], b"", 0)["data"]["references"],
        json!([])
    );
}

#[test]
fn session_history_cli_requires_explicit_upgrade_and_exact_scope() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    for cmd in ["init", "init-history", "init-policy", "init-detached"] {
        invoke(&home, &["subscription", cmd, "--consent"], b"", 0);
    }
    invoke(
        &home,
        &["profile", "init-probe-history", "--consent"],
        b"",
        0,
    );
    let p = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let pid = p["data"]["id"].as_str().unwrap();
    let id = "a".repeat(32);
    let incarnation = "b".repeat(32);
    let query = [
        "profile",
        "session-history",
        pid,
        "--revision",
        "1",
        "--instance-id",
        &id,
        "--incarnation",
        &incarnation,
        "--host",
        "fixture.invalid",
    ];
    assert_eq!(
        invoke(&home, &query, b"", 1)["error"]["code"],
        "PROVIDER_SCHEMA_UNSUPPORTED"
    );
    assert_eq!(
        invoke(&home, &["profile", "init-session-history"], b"", 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "init-session-history", "--consent"],
            b"",
            0
        )["data"]["schema_version"],
        8
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "init-probe-history", "--consent"],
            b"",
            0
        )["data"]["schema_version"],
        8
    );
    let db = home.join(".local/share/roxiproxy/profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    let h = invoke(&home, &query, b"", 0);
    assert_eq!(h["data"]["instance_id"], id);
    assert_eq!(h["data"]["incarnation"], incarnation);
    assert_eq!(h["data"]["attempts"], json!([]));
    assert_eq!(
        h["data"]["metrics"]["success_rate_percent"],
        serde_json::Value::Null
    );
    assert_eq!(h["data"]["route_authorized"], false);
    assert_eq!(std::fs::read(&db).unwrap(), before);
}

#[test]
fn application_catalog_policy_precedence_and_launch_plan_are_metadata_only() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let dir = home.join(".local/share/applications");
    std::fs::create_dir_all(&dir).unwrap();
    let desktop = dir.join("roxiproxy-qa.desktop");
    let original = b"[Desktop Entry]\nType=Application\nName=QA application\nExec=/bin/true %U\n";
    std::fs::write(&desktop, original).unwrap();
    let app = "desktop:roxiproxy-qa.desktop";
    let p = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let pid = p["data"]["id"].as_str().unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    for cmd in ["init", "init-history", "init-policy", "init-detached"] {
        invoke(&home, &["subscription", cmd, "--consent"], b"", 0);
    }
    for cmd in ["init-probe-history", "init-session-history"] {
        invoke(&home, &["profile", cmd, "--consent"], b"", 0);
    }
    invoke(&home, &["application", "init"], b"", 1);
    assert_eq!(
        invoke(&home, &["application", "init", "--consent"], b"", 0)["data"]["schema_version"],
        9
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "init-session-history", "--consent"],
            b"",
            0
        )["data"]["schema_version"],
        9
    );
    assert_eq!(
        invoke(
            &home,
            &["profile", "init-probe-history", "--consent"],
            b"",
            0
        )["data"]["schema_version"],
        9
    );
    invoke(&home, &["application", "add", app], b"", 1);
    assert_eq!(
        invoke(&home, &["application", "add", app, "--consent"], b"", 0)["data"]["revision"],
        1
    );
    assert_eq!(
        invoke(
            &home,
            &[
                "application",
                "set-rule",
                app,
                "--revision",
                "1",
                "--profile-id",
                pid,
                "--consent"
            ],
            b"",
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let rule = invoke(
        &home,
        &[
            "application",
            "set-rule",
            app,
            "--revision",
            "1",
            "--profile-id",
            pid,
            "--profile-revision",
            "1",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(rule["data"]["revision"], 2);
    assert_eq!(rule["data"]["managed_launcher"], false);
    let group = invoke(
        &home,
        &[
            "application",
            "group-create",
            "--label",
            "QA group",
            "--consent",
        ],
        b"",
        0,
    );
    let gid = group["data"]["id"].as_str().unwrap();
    let assigned = invoke(
        &home,
        &[
            "application",
            "group-assign",
            app,
            "--revision",
            "2",
            "--group",
            gid,
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(assigned["data"]["revision"], 3);
    invoke(
        &home,
        &[
            "application",
            "set-group-rule",
            gid,
            "--revision",
            "1",
            "--mode",
            "direct",
            "--consent",
        ],
        b"",
        1,
    );
    assert_eq!(
        invoke(
            &home,
            &[
                "application",
                "set-group-rule",
                gid,
                "--revision",
                "2",
                "--mode",
                "direct",
                "--consent"
            ],
            b"",
            0
        )["data"]["revision"],
        3
    );
    let plan = invoke(&home, &["application", "plan-launch", app], b"", 0);
    assert_eq!(plan["data"]["policy"]["source"], "group");
    assert_eq!(plan["data"]["policy"]["mode"], "direct");
    assert_eq!(plan["data"]["execution_authorized"], false);
    assert_eq!(plan["data"]["direct_fallback"], false);
    assert_eq!(
        invoke(
            &home,
            &[
                "application",
                "clear-group-rule",
                gid,
                "--revision",
                "3",
                "--consent"
            ],
            b"",
            0
        )["data"]["revision"],
        4
    );
    let plan = invoke(&home, &["application", "plan-launch", app], b"", 0);
    assert_eq!(plan["data"]["policy"]["source"], "application");
    assert_eq!(plan["data"]["policy"]["profile_id"], pid);
    assert_eq!(plan["data"]["route_capabilities"]["schema_version"], 1);
    assert_eq!(
        plan["data"]["route_capabilities"]["application_proxy_supported"],
        false
    );
    assert_eq!(plan["data"]["route_capabilities"]["dns"], "unverified");
    assert_eq!(
        plan["data"]["route_capabilities"]["fail_closed"],
        "unsupported"
    );
    assert_eq!(
        plan["data"]["route_capabilities"]["credential_handoff"],
        "unsupported"
    );

    assert_eq!(
        plan["data"]["reason"],
        "APPLICATION_LAUNCH_ADAPTER_UNAVAILABLE"
    );
    invoke(
        &home,
        &["profile", "delete", pid, "--revision", "1", "--consent"],
        b"",
        1,
    );
    let mut changed = spec();
    changed["label"] = json!("changed");
    invoke(
        &home,
        &["profile", "update", pid, "--revision", "1", "--consent"],
        &serde_json::to_vec(&changed).unwrap(),
        0,
    );
    let db = home.join(".local/share/roxiproxy/profiles/profiles.sqlite3");
    let before = std::fs::read(&db).unwrap();
    let stale = invoke(&home, &["application", "plan-launch", app], b"", 0);
    assert_eq!(stale["data"]["reason"], "STALE_PROFILE_REVISION");
    assert_eq!(std::fs::read(&db).unwrap(), before);
    invoke(
        &home,
        &[
            "application",
            "group-delete",
            gid,
            "--revision",
            "4",
            "--consent",
        ],
        b"",
        0,
    );
    let inventory = invoke(&home, &["application", "list"], b"", 0);
    let item = inventory["data"]["applications"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["application"]["id"] == app)
        .unwrap();
    assert_eq!(item["revision"], 4);
    assert_eq!(item["group_id"], Value::Null);
    assert_eq!(item["effective_policy"]["profile_id"], pid);
    assert!(item["application"].get("argv").is_none());
    invoke(
        &home,
        &["application", "remove", app, "--revision", "4", "--consent"],
        b"",
        0,
    );
    invoke(
        &home,
        &["profile", "delete", pid, "--revision", "2", "--consent"],
        b"",
        0,
    );
    assert_eq!(std::fs::read(&desktop).unwrap(), original);
}

#[test]
fn application_preflight_explicit_review_real_refusal_and_policy_invalidation() {
    use std::{
        io::Read,
        net::{TcpListener, TcpStream},
        thread,
        time::{Duration, Instant},
    };
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let dir = home.join(".local/share/applications");
    std::fs::create_dir_all(&dir).unwrap();
    // Discovery must never run the discovered application.
    let sentinel = home.join("unexpected-launch");
    let desktop = dir.join("preflight-qa.desktop");
    let original = format!(
        "[Desktop Entry]\nType=Application\nName=Preflight QA\nExec=/usr/bin/touch {}\n",
        sentinel.display()
    );
    std::fs::write(&desktop, &original).unwrap();
    let app = "desktop:preflight-qa.desktop";
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    upstream.set_nonblocking(true).unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    other.set_nonblocking(true).unwrap();
    let profile = |listener: &TcpListener, label: &str| json!({"label":label,"engine":"native","protocol":"http","host":"127.0.0.1","port":listener.local_addr().unwrap().port(),"transport":"tcp","security":"none"});
    let input = serde_json::to_vec(&profile(&upstream, "Primary")).unwrap();
    let p = invoke(&home, &["profile", "create", "--consent"], &input, 0);
    let q = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&profile(&other, "Alternative")).unwrap(),
        0,
    );
    let pid = p["data"]["id"].as_str().unwrap();
    let qid = q["data"]["id"].as_str().unwrap();
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    for cmd in ["init", "init-history", "init-policy", "init-detached"] {
        invoke(&home, &["subscription", cmd, "--consent"], b"", 0);
    }
    for cmd in ["init-probe-history", "init-session-history"] {
        invoke(&home, &["profile", cmd, "--consent"], b"", 0);
    }
    invoke(&home, &["application", "init", "--consent"], b"", 0);
    invoke(&home, &["application", "add", app, "--consent"], b"", 0);
    invoke(
        &home,
        &[
            "application",
            "set-rule",
            app,
            "--revision",
            "1",
            "--profile-id",
            pid,
            "--profile-revision",
            "1",
            "--consent",
        ],
        b"",
        0,
    );
    let g = invoke(
        &home,
        &[
            "application",
            "group-create",
            "--label",
            "QA group",
            "--consent",
        ],
        b"",
        0,
    );
    let gid = g["data"]["id"].as_str().unwrap();
    invoke(
        &home,
        &[
            "application",
            "group-assign",
            app,
            "--revision",
            "2",
            "--group",
            gid,
            "--consent",
        ],
        b"",
        0,
    );
    invoke(
        &home,
        &[
            "application",
            "set-group-rule",
            gid,
            "--revision",
            "2",
            "--profile-id",
            pid,
            "--profile-revision",
            "1",
            "--consent",
        ],
        b"",
        0,
    );
    let db = home.join(".local/share/roxiproxy/profiles/profiles.sqlite3");
    let common = [
        app,
        "--profile-id",
        pid,
        "--profile-revision",
        "1",
        "--host",
        "fixture.invalid",
    ];
    let preview = |common: &[&str]| {
        let mut args = vec!["application", "preview-preflight"];
        args.extend_from_slice(common);
        invoke(&home, &args, b"", 0)["data"].clone()
    };
    let before = std::fs::read(&db).unwrap();
    let reviewed = preview(&common);
    assert_eq!(reviewed["effective_source"], "group");
    assert_eq!(reviewed["group_revision"], 3);
    assert_eq!(reviewed["application_revision"], 3);
    assert_eq!(reviewed["selection"], "effective_policy");
    assert_eq!(reviewed["execution_authorized"], false);
    assert_eq!(std::fs::read(&db).unwrap(), before);
    let token = reviewed["review_token"].as_str().unwrap();
    let mut args = vec!["application", "preflight"];
    args.extend_from_slice(&common);
    args.extend(["--review-token", token]);
    assert_eq!(
        invoke(&home, &args, b"", 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    args.push("--consent");
    let mut wrong = args.clone();
    let host_index = wrong.iter().position(|v| *v == "--host").unwrap() + 1;
    wrong[host_index] = "different.fixture.invalid";
    assert_eq!(
        invoke(&home, &wrong, b"", 1)["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let mut alternate = vec![
        app,
        "--profile-id",
        qid,
        "--profile-revision",
        "1",
        "--host",
        "fixture.invalid",
    ];
    let mut no_override = vec!["application", "preview-preflight"];
    no_override.extend_from_slice(&alternate);
    assert_eq!(
        invoke(&home, &no_override, b"", 1)["error"]["code"],
        "PROFILE_CONFLICT"
    );
    alternate.push("--alternative");
    let alt = preview(&alternate);
    assert_eq!(alt["selection"], "explicit_alternative");
    assert_eq!(alt["effective_policy"]["profile_id"], pid);
    assert_ne!(alt["review_token"], reviewed["review_token"]);
    assert!(matches!(upstream.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    assert!(matches!(other.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    assert_eq!(std::fs::read(&db).unwrap(), before);
    fn accept_request(listener: &TcpListener) -> TcpStream {
        let until = Instant::now() + Duration::from_secs(8);
        let mut conn = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "no proxy request");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("{e}"),
            }
        };
        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            conn.read_exact(&mut b).unwrap();
            header.push(b[0]);
            assert!(header.len() < 8192);
        }
        assert!(header.starts_with(b"CONNECT fixture.invalid:443 HTTP/1.1\r\n"));
        conn
    }
    let result = thread::scope(|scope| {
        let run = scope.spawn(|| invoke(&home, &args, b"", 0));
        let mut conn = accept_request(&upstream);
        conn.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
        run.join().unwrap()
    });
    let r = &result["data"];
    assert_eq!(r["state"], "probe_failed");
    assert_eq!(r["error_code"], "PROXY_REJECTED");
    assert_eq!(r["policy_current"], true);
    assert_eq!(r["observation"], Value::Null);
    assert_eq!(r["execution_authorized"], false);
    assert_eq!(r["direct_fallback"], false);
    // Explicit alternative executes only against the reviewed second profile.
    let mut recovery = vec!["application", "preflight"];
    recovery.extend_from_slice(&alternate);
    recovery.extend([
        "--review-token",
        alt["review_token"].as_str().unwrap(),
        "--consent",
    ]);
    let recovered = thread::scope(|scope| {
        let run = scope.spawn(|| invoke(&home, &recovery, b"", 0));
        let mut conn = accept_request(&other);
        conn.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
        run.join().unwrap()
    });
    assert_eq!(recovered["data"]["review"]["profile_id"], qid);
    assert_eq!(recovered["data"]["state"], "probe_failed");
    assert_eq!(preview(&common)["effective_policy"]["profile_id"], pid);
    // A group change after admission invalidates the response.
    let changed = thread::scope(|scope| {
        let run = scope.spawn(|| invoke(&home, &args, b"", 0));
        let mut conn = accept_request(&upstream);
        invoke(
            &home,
            &[
                "application",
                "clear-group-rule",
                gid,
                "--revision",
                "3",
                "--consent",
            ],
            b"",
            0,
        );
        conn.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
        run.join().unwrap()
    });
    assert_eq!(changed["data"]["state"], "invalidated");
    assert_eq!(changed["data"]["policy_current"], false);
    assert_eq!(changed["data"]["error_code"], "PREFLIGHT_CONTEXT_CHANGED");
    assert_eq!(changed["data"]["observation"], Value::Null);
    assert_eq!(changed["data"]["execution_authorized"], false);
    assert_eq!(
        invoke(&home, &args, b"", 1)["error"]["code"],
        "PROFILE_CONFLICT"
    );
    assert!(matches!(upstream.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    assert!(matches!(other.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    assert_eq!(std::fs::read_to_string(&desktop).unwrap(), original);
    assert!(!sentinel.exists());
}

#[test]
fn application_environment_cli_policy_inspection_and_redaction() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let bin = home.join(".local/bin");
    let apps_dir = home.join(".local/share/applications");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&apps_dir).unwrap();
    let exe = bin.join("fake-codex-app");
    std::fs::write(&exe, b"#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
    let desktop = apps_dir.join("codex.desktop");
    let desktop_content = format!(
        "[Desktop Entry]\nType=Application\nName=Codex\nExec={} --proxy-server=http://127.0.0.1:2080\n",
        exe.display()
    );
    std::fs::write(&desktop, &desktop_content).unwrap();
    let app = "desktop:codex.desktop";

    invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    invoke(&home, &["group", "init", "--consent"], b"", 0);
    for cmd in ["init", "init-history", "init-policy", "init-detached"] {
        invoke(&home, &["subscription", cmd, "--consent"], b"", 0);
    }
    for cmd in ["init-probe-history", "init-session-history"] {
        invoke(&home, &["profile", cmd, "--consent"], b"", 0);
    }
    invoke(&home, &["application", "init", "--consent"], b"", 0);
    invoke(&home, &["application", "add", app, "--consent"], b"", 0);

    // env-init requires consent and upgrades v9 -> v10.
    assert_eq!(
        invoke(&home, &["application", "env-init"], b"", 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    let init = invoke(&home, &["application", "env-init", "--consent"], b"", 0);
    assert_eq!(init["data"]["schema_version"], 10);

    // env-unset checks consent and exact revision.
    assert_eq!(
        invoke(
            &home,
            &[
                "application",
                "env-unset",
                app,
                "--revision",
                "1",
                "--var",
                "CODEX_CLI_PATH"
            ],
            b"",
            1
        )["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert_eq!(
        invoke(
            &home,
            &[
                "application",
                "env-unset",
                app,
                "--revision",
                "99",
                "--var",
                "CODEX_CLI_PATH",
                "--consent"
            ],
            b"",
            1
        )["error"]["code"],
        "PROFILE_CONFLICT"
    );
    let unset = invoke(
        &home,
        &[
            "application",
            "env-unset",
            app,
            "--revision",
            "1",
            "--var",
            "CODEX_CLI_PATH",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(unset["data"]["revision"], 2);

    // env-set requires --value-stdin, rejects proxy-managed vars, and redacts value.
    assert_eq!(
        invoke(
            &home,
            &[
                "application",
                "env-set",
                app,
                "--revision",
                "2",
                "--var",
                "MY_APP_FLAG",
                "--consent"
            ],
            b"cli-secret-marker-991",
            1
        )["error"]["code"],
        "INVALID_PROFILE"
    );
    assert_eq!(
        invoke(
            &home,
            &[
                "application",
                "env-set",
                app,
                "--revision",
                "2",
                "--var",
                "HTTP_PROXY",
                "--value-stdin",
                "--consent"
            ],
            b"http://127.0.0.1:2080",
            1
        )["error"]["code"],
        "INVALID_PROFILE"
    );
    let set = invoke(
        &home,
        &[
            "application",
            "env-set",
            app,
            "--revision",
            "2",
            "--var",
            "MY_APP_FLAG",
            "--value-stdin",
            "--consent",
        ],
        b"cli-secret-marker-991",
        0,
    );
    assert_eq!(set["data"]["revision"], 3);

    let list = invoke(&home, &["application", "env-list", app], b"", 0);
    assert_eq!(list["data"]["initialized"], true);
    assert_eq!(list["data"]["application_revision"], 3);
    assert_eq!(
        list["data"]["overrides"],
        json!([
            {"variable":"CODEX_CLI_PATH","operation":"unset","has_value":false},
            {"variable":"MY_APP_FLAG","operation":"set","has_value":true}
        ])
    );
    assert!(
        !serde_json::to_string(&list)
            .unwrap()
            .contains("cli-secret-marker-991")
    );

    // Run env-inspect with dirty synthetic session variables on the CLI subprocess.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy"));
    cmd.env("HOME", &home)
        .env_remove("XDG_RUNTIME_DIR")
        .env("XDG_DATA_DIRS", home.join("empty-system-data"))
        .env("CODEX_CLI_PATH", "/synthetic/mise/codex-cli-secret")
        .env("HTTP_PROXY", "http://127.0.0.1:2080")
        .args(["application", "env-inspect", app, "--json"]);
    for key in [
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
    ] {
        cmd.env_remove(key);
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(out.stderr.is_empty());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("codex-cli-secret"));
    assert!(!stdout.contains("2080"));
    assert!(!stdout.contains("cli-secret-marker-991"));
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["data"]["env_policy_initialized"], true);
    assert_eq!(report["data"]["execution_authorized"], false);
    assert_eq!(report["data"]["global_environment_mutated"], false);
    let conflicts = report["data"]["conflicts"].as_array().unwrap();
    assert!(conflicts.iter().any(|c| {
        c["name"] == "CODEX_CLI_PATH"
            && c["category"] == "runtime_override"
            && c["disposition"] == "unset_by_app_policy"
    }));
    assert!(conflicts.iter().any(|c| {
        c["name"] == "HTTP_PROXY"
            && c["category"] == "proxy_environment"
            && c["disposition"] == "inherited_unchanged"
    }));
    assert!(conflicts.iter().any(|c| {
        c["name"] == "--proxy-server"
            && c["category"] == "chromium_proxy_flag"
            && c["disposition"] == "inherited_unchanged"
    }));

    let removed = invoke(
        &home,
        &[
            "application",
            "env-remove",
            app,
            "--revision",
            "3",
            "--var",
            "MY_APP_FLAG",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(removed["data"]["revision"], 4);
    assert_eq!(std::fs::read_to_string(&desktop).unwrap(), desktop_content);
}

#[test]
fn application_identity_cli_resolution_wrapper_asar_and_redaction() {
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        process::{Command, Stdio},
        time::Duration,
    };

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let apps_dir = home.join(".local/share/applications");
    let bin_dir = home.join(".local/bin");
    let opt_dir = home.join("opt/chat");
    let res_dir = opt_dir.join("resources");
    std::fs::create_dir_all(&apps_dir).unwrap();
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&res_dir).unwrap();

    let real_electron = opt_dir.join("fake-electron");
    std::fs::copy(std::fs::canonicalize("/bin/sh").unwrap(), &real_electron).unwrap();
    std::fs::set_permissions(&real_electron, std::fs::Permissions::from_mode(0o700)).unwrap();

    let asar = res_dir.join("app.asar");
    std::fs::write(&asar, b"\x04\x00\x00\x00{\"files\":{}}").unwrap();

    let wrapper = opt_dir.join("launch.sh");
    std::fs::write(
        &wrapper,
        "#!/bin/sh\nHERE=\"$(dirname \"$0\")\"\nexport CODEX_CLI_PATH=/secret/override-value\nexec \"$HERE/fake-electron\" \"$HERE/resources/app.asar\" --proxy-server=socks5://127.0.0.1:2080 \"$@\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o700)).unwrap();

    let link = bin_dir.join("chat-wrapper");
    symlink(&wrapper, &link).unwrap();

    let desktop = apps_dir.join("chat.desktop");
    let desktop_content = format!(
        "[Desktop Entry]\nType=Application\nName=Chat\nStartupWMClass=ChatApp\nExec={} %U\n",
        link.display()
    );
    std::fs::write(&desktop, &desktop_content).unwrap();

    // Spawn two live fake-electron instances sharing the binary with distinct app.asar args.
    let other_asar = home.join("opt/other/app.asar");
    std::fs::create_dir_all(other_asar.parent().unwrap()).unwrap();
    std::fs::write(&other_asar, b"\x04\x00\x00\x00{}").unwrap();

    struct ChildCleanup(std::process::Child, Option<std::process::ChildStdin>);
    impl Drop for ChildCleanup {
        fn drop(&mut self) {
            drop(self.1.take());
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn_retrying_busy(cmd: &mut Command) -> std::process::Child {
        for attempt in 0..20 {
            match cmd.spawn() {
                Ok(child) => return child,
                Err(err) if err.raw_os_error() == Some(26) && attempt < 19 => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("failed to spawn CLI fixture child: {err}"),
            }
        }
        unreachable!()
    }

    let mut c_match = spawn_retrying_busy(
        Command::new(&real_electron)
            .args(["-c", "read d", "fake-electron", asar.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    );
    let stdin_match = c_match.stdin.take();
    let guard_match = ChildCleanup(c_match, stdin_match);

    let mut c_other = spawn_retrying_busy(
        Command::new(&real_electron)
            .args([
                "-c",
                "read d",
                "fake-electron",
                other_asar.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    );
    let stdin_other = c_other.stdin.take();
    let guard_other = ChildCleanup(c_other, stdin_other);

    for pid in [guard_match.0.id(), guard_other.0.id()] {
        for _ in 0..40 {
            if std::fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|b| String::from_utf8_lossy(&b).contains("app.asar"))
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    let identity = invoke(
        &home,
        &["application", "inspect-identity", "desktop:chat.desktop"],
        b"",
        0,
    );
    let identity_raw = serde_json::to_string(&identity).unwrap();
    assert!(!identity_raw.contains("override-value"));
    assert!(!identity_raw.contains("2080"));
    assert_eq!(identity["data"]["execution_authorized"], false);
    assert_eq!(identity["data"]["managed_launcher"], false);
    assert_eq!(identity["data"]["status"], "resolved_with_warnings");
    assert_eq!(identity["data"]["invocation_kind"], "wrapper_to_elf");
    assert_eq!(identity["data"]["runtime"]["runtime"], "electron");
    assert_eq!(
        identity["data"]["asar_evidence"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        identity["data"]["asar_evidence"][0]["header_magic_valid"],
        true
    );

    let instances = invoke(
        &home,
        &["application", "inspect-instances", "desktop:chat.desktop"],
        b"",
        0,
    );
    assert_eq!(instances["data"]["shared_executable"], true);
    let matched = instances["data"]["matched_instances"].as_array().unwrap();
    assert!(matched.iter().any(|p| p["pid"] == guard_match.0.id()));
    let distinct = instances["data"]["distinct_same_executable_instances"]
        .as_array()
        .unwrap();
    assert!(distinct.iter().any(|p| p["pid"] == guard_other.0.id()));

    drop(guard_match);
    drop(guard_other);
    assert_eq!(std::fs::read_to_string(&desktop).unwrap(), desktop_content);
}

#[test]
fn managed_launcher_cli_preview_status_and_fail_closed_guarded_launch() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let apps_dir = home.join(".local/share/applications");
    let opt_dir = home.join("opt/mlapp");
    std::fs::create_dir_all(&apps_dir).unwrap();
    std::fs::create_dir_all(&opt_dir).unwrap();

    let exe = opt_dir.join("app.py");
    std::fs::write(&exe, "#!/usr/bin/python3\nimport sys; sys.exit(0)\n").unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();

    let desktop = apps_dir.join("mlapp.desktop");
    let desktop_content = format!(
        "[Desktop Entry]\nType=Application\nName=MLApp\nExec={} %U\n",
        exe.display()
    );
    std::fs::write(&desktop, &desktop_content).unwrap();
    let app_id = "desktop:mlapp.desktop";

    let prof = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let pid = prof["data"]["id"].as_str().unwrap();
    let prev = prof["data"]["revision"].as_u64().unwrap().to_string();

    invoke(&home, &["group", "init", "--consent"], b"", 0);
    for cmd in ["init", "init-history", "init-policy", "init-detached"] {
        invoke(&home, &["subscription", cmd, "--consent"], b"", 0);
    }
    for cmd in ["init-probe-history", "init-session-history"] {
        invoke(&home, &["profile", cmd, "--consent"], b"", 0);
    }
    invoke(&home, &["application", "init", "--consent"], b"", 0);
    invoke(&home, &["application", "add", app_id, "--consent"], b"", 0);
    invoke(
        &home,
        &[
            "application",
            "set-rule",
            app_id,
            "--revision",
            "1",
            "--profile-id",
            pid,
            "--profile-revision",
            &prev,
            "--mode",
            "application_proxy",
            "--consent",
        ],
        b"",
        0,
    );

    let preview = invoke(
        &home,
        &["application", "preview-managed-launcher", app_id],
        b"",
        0,
    );
    assert_eq!(preview["data"]["installable"], true);
    assert_eq!(preview["data"]["execution_authorized"], false);
    assert_eq!(preview["data"]["managed_launcher"], false);
    let digest = preview["data"]["policy_manifest"]["identity_review_digest"]
        .as_str()
        .unwrap();

    let status = invoke(&home, &["application", "launcher-status"], b"", 0);
    assert_eq!(status["data"]["ledger_initialized"], false);
    assert_eq!(status["data"]["next_generation"], 1);
    assert_eq!(status["data"]["pending_recovery_count"], 0);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_roxiproxy"));
    cmd.env("HOME", &home)
        .env_remove("XDG_RUNTIME_DIR")
        .env("XDG_DATA_DIRS", home.join("empty-system-data"))
        .args([
            "--json",
            "application",
            "guarded-launch",
            app_id,
            "--expected-revision",
            "2",
            "--expected-identity-digest",
            digest,
            "--consent",
            "--",
            "https://example.test",
        ]);
    for key in [
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
    ] {
        cmd.env_remove(key);
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let launch_err: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(launch_err["error"]["code"], "UNSUPPORTED_OPERATION");
    assert_eq!(std::fs::read_to_string(&desktop).unwrap(), desktop_content);
}

#[test]
fn routing_policy_cli_whole_device_precedence_and_fail_closed_capabilities() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();

    let prof = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let pid = prof["data"]["id"].as_str().unwrap();
    let prev = prof["data"]["revision"].as_u64().unwrap().to_string();

    // Pre-v11 read-only inspection succeeds without mutating or requiring apps.
    let pre_show = invoke(&home, &["routing", "whole-device-show"], b"", 0);
    assert_eq!(pre_show["data"]["kind"], "whole_device");
    assert_eq!(pre_show["data"]["schema_initialized"], false);
    assert_eq!(pre_show["data"]["enabled"], false);
    assert_eq!(pre_show["data"]["requires_app_detection"], false);
    assert_eq!(pre_show["data"]["execution_authorized"], false);
    assert_eq!(pre_show["data"]["host_network_mutated"], false);

    // Consent & sequential v1..v10 migration preconditions enforced before v11.
    assert_eq!(
        invoke(&home, &["routing", "init"], b"", 1)["error"]["code"],
        "CONSENT_REQUIRED"
    );
    assert_eq!(
        invoke(&home, &["routing", "init", "--consent"], b"", 1)["error"]["code"],
        "PROVIDER_SCHEMA_UNSUPPORTED"
    );

    invoke(&home, &["group", "init", "--consent"], b"", 0);
    for cmd in ["init", "init-history", "init-policy", "init-detached"] {
        invoke(&home, &["subscription", cmd, "--consent"], b"", 0);
    }
    for cmd in ["init-probe-history", "init-session-history"] {
        invoke(&home, &["profile", cmd, "--consent"], b"", 0);
    }
    invoke(&home, &["application", "init", "--consent"], b"", 0);
    invoke(&home, &["application", "env-init", "--consent"], b"", 0);

    let init = invoke(&home, &["routing", "init", "--consent"], b"", 0);
    assert_eq!(init["data"]["kind"], "initialized");
    assert_eq!(init["data"]["schema_version"], 11);
    let rules = invoke(&home, &["routing", "rules-init", "--consent"], b"", 0);
    assert_eq!(rules["data"]["schema_version"], 12);
    let added = invoke(
        &home,
        &[
            "routing",
            "rules-add",
            "--action",
            "block",
            "--matcher",
            "exact:blocked.example",
            "--expected-revision",
            "1",
            "--consent",
        ],
        b"",
        0,
    );
    let id = added["data"]["rules"][0]["id"].as_str().unwrap();
    let decision = invoke(
        &home,
        &["routing", "rules-evaluate", "--domain", "blocked.example"],
        b"",
        0,
    );
    assert_eq!(decision["data"]["matched_rule_id"], id);
    assert_eq!(decision["data"]["target"], "blocked_fail_closed");
    assert_eq!(decision["data"]["execution_authorized"], false);
    let removed = invoke(
        &home,
        &[
            "routing",
            "rules-remove",
            "--rule-id",
            id,
            "--expected-revision",
            "2",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(removed["data"]["rules"], serde_json::json!([]));

    // Invalid QUIC without UDP rejects cleanly.
    let bad_set = invoke(
        &home,
        &[
            "routing",
            "whole-device-set",
            "--profile-id",
            pid,
            "--profile-revision",
            &prev,
            "--expected-revision",
            "1",
            "--allow-udp",
            "false",
            "--allow-quic",
            "true",
            "--consent",
        ],
        b"",
        1,
    );
    assert_eq!(bad_set["error"]["code"], "INVALID_PROFILE");

    // Configure standalone whole-device policy with zero detected/registered apps.
    let wd_set = invoke(
        &home,
        &[
            "routing",
            "whole-device-set",
            "--profile-id",
            pid,
            "--profile-revision",
            &prev,
            "--expected-revision",
            "1",
            "--lan-bypass",
            "true",
            "--allow-ipv6",
            "true",
            "--allow-udp",
            "true",
            "--allow-quic",
            "false",
            "--dns-mode",
            "provider_only",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(wd_set["data"]["schema_initialized"], true);
    assert_eq!(wd_set["data"]["enabled"], true);
    assert_eq!(wd_set["data"]["revision"], 2);
    assert_eq!(wd_set["data"]["profile_id"], pid);
    assert_eq!(wd_set["data"]["requires_app_detection"], false);
    assert_eq!(wd_set["data"]["execution_authorized"], false);
    assert_eq!(wd_set["data"]["host_network_mutated"], false);

    // Bound profile cannot be deleted while whole-device references it.
    assert_eq!(
        invoke(
            &home,
            &["profile", "delete", pid, "--revision", &prev, "--consent"],
            b"",
            1,
        )["error"]["code"],
        "INVALID_PROFILE"
    );

    // Plan standalone whole-device + unclassified app: SOCKS5 routes IPv4/IPv6/TCP/DNS and
    // fails closed on UDP/QUIC with zero silent direct fallback.
    let plan = invoke(
        &home,
        &["routing", "plan", "--app", "org.roxi.UnclassifiedApp"],
        b"",
        0,
    );
    assert_eq!(plan["data"]["kind"], "plan");
    assert_eq!(plan["data"]["schema_version"], 1);
    assert_eq!(plan["data"]["whole_device"]["schema_initialized"], true);
    assert_eq!(plan["data"]["whole_device_requires_app_detection"], false);
    assert_eq!(plan["data"]["execution_authorized"], false);
    assert_eq!(plan["data"]["host_network_mutated"], false);
    assert_eq!(plan["data"]["conflicts"], json!([]));
    let scopes = plan["data"]["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 2);
    for scope in scopes {
        assert_eq!(scope["source"], "whole_device");
        assert_eq!(scope["silent_direct_fallback"], false);
        assert_eq!(scope["verdicts"]["ipv4"], "routed_via_selected_provider");
        assert_eq!(scope["verdicts"]["ipv6"], "routed_via_selected_provider");
        assert_eq!(scope["verdicts"]["tcp"], "routed_via_selected_provider");
        assert_eq!(scope["verdicts"]["dns"], "routed_via_selected_provider");
        assert_eq!(scope["verdicts"]["udp"], "blocked_unsupported_fail_closed");
        assert_eq!(scope["verdicts"]["quic"], "blocked_unsupported_fail_closed");
    }

    // Clear whole-device policy with optimistic revision, after which profile delete works again.
    let cleared = invoke(
        &home,
        &[
            "routing",
            "whole-device-clear",
            "--expected-revision",
            "2",
            "--consent",
        ],
        b"",
        0,
    );
    assert_eq!(cleared["data"]["enabled"], false);
    assert_eq!(cleared["data"]["revision"], 3);
    assert!(cleared["data"]["profile_id"].is_null());

    invoke(
        &home,
        &["profile", "delete", pid, "--revision", &prev, "--consent"],
        b"",
        0,
    );
}

#[test]
fn routing_observability_cli_reports_configured_and_stale_fail_closed_states() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir(&home).unwrap();

    let prof = invoke(
        &home,
        &["profile", "create", "--consent"],
        &serde_json::to_vec(&spec()).unwrap(),
        0,
    );
    let pid = prof["data"]["id"].as_str().unwrap();
    let prev = prof["data"]["revision"].as_u64().unwrap().to_string();

    invoke(&home, &["group", "init", "--consent"], b"", 0);
    for cmd in ["init", "init-history", "init-policy", "init-detached"] {
        invoke(&home, &["subscription", cmd, "--consent"], b"", 0);
    }
    for cmd in ["init-probe-history", "init-session-history"] {
        invoke(&home, &["profile", cmd, "--consent"], b"", 0);
    }
    invoke(&home, &["application", "init", "--consent"], b"", 0);
    invoke(&home, &["application", "env-init", "--consent"], b"", 0);
    invoke(&home, &["routing", "init", "--consent"], b"", 0);

    invoke(
        &home,
        &[
            "routing",
            "whole-device-set",
            "--profile-id",
            pid,
            "--profile-revision",
            &prev,
            "--expected-revision",
            "1",
            "--consent",
        ],
        b"",
        0,
    );

    let obs = invoke(
        &home,
        &["routing", "observe", "--app", "org.roxi.Sample"],
        b"",
        0,
    );
    assert_eq!(obs["data"]["kind"], "observability");
    assert_eq!(obs["data"]["execution_authorized"], false);
    assert_eq!(obs["data"]["host_network_mutated"], false);
    let scopes = obs["data"]["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 2);
    for scope in scopes {
        assert_eq!(scope["state"], "configured");
        assert_eq!(scope["configured"], true);
        assert_eq!(scope["active"], false);
        assert_eq!(scope["effectively_routed"], false);
        assert_eq!(scope["silent_direct_fallback"], false);
    }

    // Advancing the bound profile revision makes every bound scope fail closed as stale.
    let mut updated_spec = spec();
    updated_spec["port"] = json!(1082);
    invoke(
        &home,
        &["profile", "update", pid, "--revision", &prev, "--consent"],
        &serde_json::to_vec(&updated_spec).unwrap(),
        0,
    );

    let stale = invoke(
        &home,
        &["routing", "observe", "--app", "org.roxi.Sample"],
        b"",
        0,
    );
    assert_eq!(stale["data"]["kind"], "observability");
    for scope in stale["data"]["scopes"].as_array().unwrap() {
        assert_eq!(scope["state"], "blocked_fail_closed");
        assert_eq!(scope["active"], false);
        assert_eq!(scope["effectively_routed"], false);
        assert_eq!(scope["silent_direct_fallback"], false);
        assert_eq!(scope["failure"]["domain"], "route");
        assert_eq!(scope["failure"]["code"], "route_stale_revision");
    }
}
