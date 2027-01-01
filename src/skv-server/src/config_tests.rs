use super::*;

#[test]
fn yaml_example_and_options() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let example = include_str!("../config.example.yaml");
    std::fs::write(&path, example).unwrap();
    let config = load_config(&path).unwrap();
    assert_eq!(config.port, 8080);
    assert_eq!(config.login_rate_limit.window_seconds, 60);
    assert_eq!(config.login_rate_limit.max_attempts, 5);
    assert_eq!(config.environment.as_deref(), Some("development"));
    assert_eq!(config.region.as_deref(), Some("local"));
    assert!(config.vault.is_none());

    let full = r#"
account:
  username: 'yaml-user'
  password: 'synthetic: # password'
login_rate_limit: {window_seconds: 30, max_attempts: 4}
vault:
  path: 'data/local.skv'
"#;
    std::fs::write(&path, full).unwrap();
    let config = load_config(&path).unwrap();
    assert_eq!(config.port, 8080);
    assert!(config.environment.is_none() && config.region.is_none());
    let vault = config.vault.unwrap();
    assert_eq!(vault.path.as_deref(), Some(Path::new("data/local.skv")));

    for removed in [
        "vault:
  path: 'data/local.skv'
  passphrase: 'synthetic secret'",
        "vault:
  path: 'data/local.skv'
  mode: 'initialize'",
        "client_credentials:
  pepper: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'",
    ] {
        let text = full.replace("vault:
  path: 'data/local.skv'", removed);
        std::fs::write(&path, text).unwrap();
        assert_eq!(load_config(&path).err(), Some("invalid server configuration"));
    }
}


fn base_config() -> String {
    "account:
  username: 'synthetic-admin'
  password: 'synthetic-password-for-kdf'
login_rate_limit:
  window_seconds: 60
  max_attempts: 5
".to_owned()
}

#[test]
fn vault_kdf_config_defaults_overrides_and_rejects_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, base_config()).unwrap();
    let config = load_config(&path).unwrap();
    assert_eq!(configured_kdf(config.vault.as_ref()).unwrap(), KdfParams::default());
    assert_eq!(KdfParams::default().memory_kib, 63_488);
    assert_eq!((KdfParams::default().time, KdfParams::default().lanes), (4, 4));

    let path_only = base_config() + "vault:
  path: 'data/local.skv'
";
    std::fs::write(&path, path_only).unwrap();
    let config = load_config(&path).unwrap();
    assert_eq!(configured_kdf(config.vault.as_ref()).unwrap(), KdfParams::default());

    for (mib, kib) in [(1, 1024), (62, 63_488), (128, 131_072), (1024, 1_048_576)] {
        let text = base_config() + &format!("vault:
  kdf:
    memory_mib: {mib}
");
        std::fs::write(&path, text).unwrap();
        let config = load_config(&path).unwrap();
        let params = configured_kdf(config.vault.as_ref()).unwrap();
        assert_eq!((params.memory_kib, params.time, params.lanes), (kib, 4, 4));
    }

    for invalid in [0, 1025, u32::MAX] {
        let text = base_config() + &format!("vault:
  kdf:
    memory_mib: {invalid}
");
        std::fs::write(&path, text).unwrap();
        let config = load_config(&path).unwrap();
        assert_eq!(configured_kdf(config.vault.as_ref()).err(), Some("invalid server configuration"));
    }

    for malformed in [
        base_config() + "vault:
  kdf:
    memory_mib: -1
",
        base_config() + "vault:
  kdf:
    memory_mib: 4294967296
",
        base_config() + "vault:
  kdf:
    memory_mib: '62'
",
        base_config() + "vault:
  kdf:
    memory_mib: 62
    time_cost: 1
",
        base_config() + "vault:
  kdf:
    memory_mib: 62
  unknown: true
",
    ] {
        std::fs::write(&path, malformed).unwrap();
        assert_eq!(load_config(&path).err(), Some("invalid server configuration"));
    }

    let vault_path = dir.path().join("vault.skv");
    let database = dir.path().join("config.yaml.sqlite3");
    std::fs::write(&vault_path, b"synthetic existing vault").unwrap();
    let bad_startup = serde_json::json!({
        "account": {"username": "synthetic-admin", "password": "synthetic-password-for-kdf"},
        "login_rate_limit": {"window_seconds": 60, "max_attempts": 5},
        "vault": {"path": vault_path.to_string_lossy(), "kdf": {"memory_mib": 0}}
    });
    std::fs::write(&path, bad_startup.to_string()).unwrap();
    assert_eq!(serve_from_config(&path).err(), Some("invalid server configuration"));
    assert_eq!(std::fs::read(&vault_path).unwrap(), b"synthetic existing vault");
    assert!(!database.exists());

    let missing_dir = tempfile::tempdir().unwrap();
    let missing_config = missing_dir.path().join("config.yaml");
    let missing_vault = missing_dir.path().join("missing.vault.skv");
    let bad_missing = serde_json::json!({
        "account": {"username": "synthetic-admin", "password": "synthetic-password-for-kdf"},
        "login_rate_limit": {"window_seconds": 60, "max_attempts": 5},
        "vault": {"path": missing_vault.to_string_lossy(), "kdf": {"memory_mib": 1025}}
    });
    std::fs::write(&missing_config, bad_missing.to_string()).unwrap();
    assert_eq!(serve_from_config(&missing_config).err(), Some("invalid server configuration"));
    assert!(!missing_vault.exists());
    assert!(!missing_dir.path().join("config.yaml.sqlite3").exists());
}

mod directory_tests;
mod multi_user;
