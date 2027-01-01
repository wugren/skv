use super::*;
use crate::{
    key_management::{
        KdfParams, KeyAlgorithm, LocalSecret, NewKeyMetadata,
        VaultUnlockOperation::*,
    },
    migration::Layout,
    storage::ServiceStorage,
    users::Users,
};
use std::fs;

fn kdf() -> KdfParams {
    KdfParams::from_memory_kib(1024).unwrap()
}
fn pass(value: &str) -> LocalSecret {
    LocalSecret::new(value.as_bytes().to_vec())
}
fn layout(root: &Path, names: &[String]) -> Layout {
    Layout::open(root.join("old.db"), root.join("old/vault.skv"), None, names).unwrap()
}
fn key() -> NewKeyMetadata {
    NewKeyMetadata {
        alias: "same".into(),
        comment: None,
    }
}

#[test]
fn directory_names() {
    use crate::migration::check_username;
    for name in ["alice", "张三", "Dev.Team", "Ops-1", &"a".repeat(128)] {
        assert!(check_username(name).is_ok(), "{name}");
    }
    for name in ["", ".", "..", ".writer", "../a", "a/b", r"a\b", "C:foo", "a\0b",
        "nul", "CoM1.txt", "LPT²", "a.", "a ", "a?", &"a".repeat(129)] {
        assert!(check_username(name).is_err(), "{name:?}");
    }
}

// Construct AppRuntime from a synthetic environment without mutating other tests.
fn app_fixture(root: &Path) -> Option<Arc<account::AppRuntime>> {
    if std::env::var_os("SKV_DIRECTORY_TEST").is_some() {
        let mut app = account::AppRuntime::from_env().unwrap().unwrap();
        app.data_dir = root.to_owned();
        return Some(Arc::new(app));
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", std::thread::current().name().unwrap()])
        .env("SKV_DIRECTORY_TEST", "app")
        .env("BUCKYOS_APP_DID", "did:web:skv.example")
        .env("BUCKYOS_APP_ID", "skv.example")
        .env("BUCKYOS_APP_INSTANCE_ID", "skv.example@alice")
        .env("BUCKYOS_OWNER_USER_ID", "alice")
        .env("BUCKYOS_DATA_DIR", std::env::temp_dir())
        .env("BUCKYOS_APP_TOKEN", "synthetic-assertion")
        .env("BUCKYOS_HOST_GATEWAY", "host.docker.internal")
        .env_remove("BUCKYOS_ZONE_HOST")
        .env("BUCKYOS_ZONE_CONFIG", serde_json::json!({
            "zone_document": serde_json::json!({"id":"did:bns:test","hostname":"zone.example"}).to_string()
        }).to_string())
        .output().unwrap();
    assert!(output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}");
    None
}

#[tokio::test]
async fn directory_layout() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let app = app_fixture(root);
    let names = if app.is_some() { vec!["alice", "bob"] } else { vec!["Dev.Team", "张三"] };
    let local = if app.is_some() { vec![] } else { names.iter().map(|n| n.to_string()).collect() };
    let open = || Layout::open(root.join("config.yaml.sqlite3"), root.join("vault/vault.skv"),
                               app.as_deref(), &local);
    for restart in [false, true] {
        let users = Users::open(open().unwrap(), kdf(), local.clone(), app.clone()).await.unwrap();
        for name in &names {
            let user = if app.is_some() {
                users.app_login(name, &format!("did:bns:{name}")).await.unwrap()
            } else {
                users.login(name).await.unwrap()
            };
            let home = root.join("users").join(name);
            assert_eq!(fs::read_to_string(home.join("identity")).unwrap(), *name);
            assert!(home.join("service.sqlite3").is_file());
            assert_eq!(user.vault.path(), home.join("vault/vault.skv"));
            let secret = pass(&format!("test-password-{name}"));
            if restart {
                assert_eq!(user.vault.state().name(), "locked");
                user.vault.submit(Unlock, secret).unwrap();
            } else {
                user.vault.submit(Initialize, secret).unwrap();
                user.vault.with_store(|s| s.create_key(KeyAlgorithm::Ed25519, key())).unwrap();
                assert!(user.vault.path().is_file());
            }
        }
    }
}

async fn write_login(path: &Path, time: i64) {
    let db = ServiceStorage::new(path);
    db.initialize().await.unwrap();
    sqlx::query("INSERT INTO skv_audit_events(recorded_at_ms,actor,action) VALUES (?, 'admin:alice', 'admin_login')")
        .bind(time).execute(&db.pool).await.unwrap();
    db.pool.close().await;
}

async fn login_times(path: &Path) -> Vec<i64> {
    let db = ServiceStorage::existing(path);
    let rows = sqlx::query_scalar("SELECT recorded_at_ms FROM skv_audit_events ORDER BY seq")
        .fetch_all(&db.pool).await.unwrap();
    db.pool.close().await;
    rows
}

#[tokio::test]
async fn directory_legacy() {
    let old = tempfile::tempdir().unwrap();
    let runtime = app_fixture(old.path());
    let hash_root = if runtime.is_some() {
        old.path().join("users")
    } else {
        old.path().join("config.yaml.sqlite3.users")
    };
    crate::key_management::storage::private_dir(&hash_root).unwrap();
    let namespace = if runtime.is_some() { "did:bns:test#skv.example@alice" } else { "local" };
    fs::write(hash_root.join(".instance"), namespace).unwrap();
    let hash = account::b64url_encode(&account::sha256(format!("{namespace}\0alice").as_bytes()));
    let trial = hash_root.join(hash);
    fs::create_dir(&trial).unwrap();
    fs::write(trial.join("identity"), "alice").unwrap();
    write_login(&trial.join("service.sqlite3"), 200).await;
    let trial_bytes = fs::read(trial.join("service.sqlite3")).unwrap();
    let legacy = old.path().join("config.yaml.sqlite3");
    write_login(&legacy, 100).await;
    let original = fs::read(&legacy).unwrap();
    let open_old = || Layout::open(legacy.clone(), old.path().join("vault/vault.skv"),
                                  runtime.as_deref(), &["alice".into()]);
    if runtime.is_some() {
        assert!(open_old().is_err());
        assert!(!hash_root.join("alice").exists());
        fs::rename(&hash_root, old.path().join("backup")).unwrap();
    }
    for restart in [false, true] {
        let data = open_old().unwrap();
        if runtime.is_some() {
            data.provision("bob").await.unwrap();
            assert!(!old.path().join("users/bob/upgraded").exists());
            assert!(login_times(&old.path().join("users/bob/service.sqlite3")).await.is_empty());
            assert_eq!(old.path().join("users/alice").exists(), restart);
        }
        data.provision("alice").await.unwrap();
        assert_eq!(fs::read(old.path().join("users/alice/upgraded")).unwrap(), b"alice");
        let personal = old.path().join("users/alice/service.sqlite3");
        if restart {
            assert_eq!(login_times(&personal).await, [100, 300]);
        } else {
            assert_eq!(login_times(&personal).await, [100]);
            write_login(&personal, 300).await;
        }
        assert_eq!(fs::read(&legacy).unwrap(), original);
    }
    let saved = if runtime.is_some() { old.path().join("backup").join(trial.file_name().unwrap()) } else { trial };
    assert_eq!(fs::read(saved.join("service.sqlite3")).unwrap(), trial_bytes);
}

#[tokio::test]
async fn directory_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    if let Some(app) = app_fixture(root) {
        let mut app = Arc::try_unwrap(app).ok().unwrap();
        let open = |a: &account::AppRuntime| {
            Layout::open(root.join("config.yaml.sqlite3"), root.join("vault/vault.skv"), Some(a), &[])
        };
        open(&app).unwrap().provision("alice").await.unwrap();
        let db = root.join("users/alice/service.sqlite3");
        let original = fs::read(&db).unwrap();
        app.app_id = "other.example".into();
        app.instance_id = "other.example@alice".into();
        assert!(open(&app).is_err());
        assert_eq!(fs::read(db).unwrap(), original);
        return;
    }
    let names = vec!["alice".into()];
    let data = layout(root, &names);
    data.provision("alice").await.unwrap();
    let home = root.join("users/alice");
    let original = fs::read(home.join("service.sqlite3")).unwrap();
    if root.join("users/ALICE").exists() {
        assert!(data.provision("ALICE").await.is_err());
    }
    fs::write(home.join("identity"), "bob").unwrap();
    assert!(data.provision("alice").await.is_err());
    assert!(data.registered().is_err());
    assert_eq!(fs::read(home.join("service.sqlite3")).unwrap(), original);
    fs::write(home.join("identity"), "alice").unwrap();
    let link = root.join("users/bob");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&home, &link).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(&home, &link).unwrap();
    assert!(data.provision("bob").await.is_err());
    assert!(data.registered().is_err());
    drop(data);
    assert!(Layout::open(root.join("other.db"), root.join("old/vault.skv"), None, &names).is_err());
    assert_eq!(fs::read(home.join("service.sqlite3")).unwrap(), original);
}


#[tokio::test]
async fn directory_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let old = root.join("old.db");
    let names = vec!["alice".into()];
    let db = ServiceStorage::new(&old);
    db.initialize().await.unwrap();
    db.pool.close().await;
    let backup = tempfile::tempdir().unwrap();
    fs::copy(&old, backup.path().join("old.db")).unwrap();
    let data = layout(root, &names);
    assert!(Layout::open(old.clone(), root.join("old/vault.skv"), None, &names).is_err());

    // Crash before publication: a partial staging directory must not be adopted.
    let stage = root.join("users/.preparing-incomplete");
    fs::create_dir(&stage).unwrap();
    fs::write(stage.join("service.sqlite3"), b"incomplete").unwrap();
    drop(data);
    let data = layout(root, &names);
    assert!(data.registered().unwrap().is_empty());
    data.provision("alice").await.unwrap();
    let home = root.join("users/alice");
    let db = ServiceStorage::existing(&home.join("service.sqlite3"));
    sqlx::query("CREATE TABLE added(n INTEGER)").execute(&db.pool).await.unwrap();
    db.pool.close().await;
    drop(data);

    // Crash between rename and the registration marker.
    let marker = root.join("users/.registered-alice");
    fs::remove_file(&marker).unwrap();
    layout(root, &names).provision("alice").await.unwrap();
    assert_eq!(fs::read(marker).unwrap(), b"alice");
    let db = ServiceStorage::existing(&home.join("service.sqlite3"));
    sqlx::query("SELECT n FROM added").execute(&db.pool).await.unwrap();
    db.pool.close().await;
    let snapshot = backup.path().join("old.db");
    assert_eq!(fs::read(old).unwrap(), fs::read(&snapshot).unwrap());
    let restored = ServiceStorage::existing(&snapshot);
    restored.initialize().await.unwrap();
    assert!(sqlx::query("SELECT n FROM added").execute(&restored.pool).await.is_err());
    restored.pool.close().await;
}
