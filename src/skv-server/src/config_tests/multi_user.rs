use super::*;
use crate::{
    key_management::{
        ExportSelection, KdfParams, KeyAlgorithm, LocalSecret, NewKeyMetadata, VaultUnlockError,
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
async fn open(root: &Path) -> Arc<Users> {
    let names = vec!["alice".into(), "bob".into()];
    Users::open(layout(root, &names), kdf(), names, None)
        .await
        .unwrap()
}
fn key() -> NewKeyMetadata {
    NewKeyMetadata {
        alias: "same".into(),
        comment: None,
    }
}

#[test]
fn configuration() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    let mut home = None;
    for list in ["alice, bob", "bob, alice"] {
        let accounts = list
            .split(", ")
            .map(|u| format!("  - {{username: {u}, password: synthetic}}"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(
            &file,
            format!(
                "accounts:\n{accounts}\nlogin_rate_limit: {{window_seconds: 60, max_attempts: 5}}"
            ),
        )
        .unwrap();
        let accounts = account::AdminAccountConfig::named_accounts(
            load_config(&file).unwrap().accounts.unwrap(),
            &file,
        )
        .unwrap();
        let names = accounts.usernames().map(str::to_owned).collect::<Vec<_>>();
        let current = layout(dir.path(), &names).home("alice");
        assert_eq!(home.get_or_insert(current.clone()), &current);
    }
    for invalid in [
        format!("{}accounts: []", base_config()),
        base_config().replace(
            "account:\n  username: 'synthetic-admin'\n  password: 'synthetic-password-for-kdf'",
            "accounts: [{username: x, password: p}, {username: x, password: q}]",
        ),
    ] {
        fs::write(&file, invalid).unwrap();
        assert_eq!(
            serve_from_config(&file),
            Err("invalid server configuration")
        );
    }
}

#[tokio::test]
async fn lifecycle_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let users = open(dir.path()).await;
    let a = users.login("alice").await.unwrap();
    let b = users.login("bob").await.unwrap();
    let va = &a.vault;
    let vb = &b.vault;
    va.submit(Initialize, pass("alice-password")).unwrap();
    vb.submit(Initialize, pass("bob-password")).unwrap();
    let src = crate::key_management::VaultSession::new(dir.path().join("source/vault.skv"), kdf());
    src.submit(Initialize, pass("source-password")).unwrap();
    let id = src
        .with_store(|s| s.create_key(KeyAlgorithm::Ed25519, key()))
        .unwrap()
        .id;
    let bundle = src
        .with_store(|s| {
            s.export_keys_with_kdf(ExportSelection::All, pass("archive-password"), kdf())
        })
        .unwrap();
    for vault in [va, vb] {
        let restore =
            |password| vault.with_store(|s| s.import_bundle_bytes(&bundle, pass(password)));
        assert!(restore("wrong-password").is_err());
        assert_eq!(restore("archive-password").unwrap()[0].id, id);
        assert!(restore("archive-password").unwrap().is_empty());
        assert!(vault.path().is_file() && vault.path().with_file_name("vault.guard").is_file());
    }
    assert_ne!(va.path(), vb.path());
    va.with_store(|s| s.delete_key(id)).unwrap();
    assert!(
        va.with_store(|s| s.import_bundle_bytes(&bundle, pass("archive-password")))
            .is_err()
    );
    assert!(vb.with_store(|s| s.get_key(id)).is_ok());
    drop((a, b, users));
    let users = open(dir.path()).await;
    let a = users.login("alice").await.unwrap();
    let b = users.login("bob").await.unwrap();
    assert_eq!(a.vault.state().name(), "locked");
    assert_eq!(b.vault.state().name(), "locked");
    for _ in 0..5 {
        assert!(matches!(
            b.vault.submit(Unlock, pass("alice-password")),
            Err(VaultUnlockError::Key(_))
        ));
    }
    assert!(matches!(
        b.vault.submit(Unlock, pass("bob-password")),
        Err(VaultUnlockError::TooManyAttempts)
    ));
    a.vault.submit(Unlock, pass("alice-password")).unwrap();
    assert_eq!(b.vault.state().name(), "locked");
    tokio::time::sleep(Duration::from_secs(61)).await;
    b.vault.submit(Unlock, pass("bob-password")).unwrap();
    assert!(b.vault.with_store(|s| s.get_key(id)).is_ok());
}

#[tokio::test]
async fn upgrade_and_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let old = root.join("old.db");
    let names = vec!["alice".into()];
    let db = ServiceStorage::new(&old);
    sqlx::query("CREATE TABLE unrelated(n INTEGER)")
        .execute(&db.pool)
        .await
        .unwrap();
    assert!(
        Layout::open(
            old.clone(),
            root.join("old/vault.skv"),
            None,
            &["bob".into(), "alice".into()]
        )
        .is_err()
    );
    let data = layout(root, &names);
    let home = data.home("alice");
    assert!(data.provision("alice").await.is_err());
    assert!(!home.exists());
    sqlx::query("DROP TABLE unrelated")
        .execute(&db.pool)
        .await
        .unwrap();
    db.initialize().await.unwrap();
    db.pool.close().await;
    let original = fs::read(&old).unwrap();
    fs::create_dir(&home).unwrap();
    assert!(data.provision("alice").await.is_err());
    fs::remove_dir(&home).unwrap();
    data.provision("alice").await.unwrap();
    assert!(home.join("upgraded").is_file());
    assert!(!home.join("vault/vault.skv").exists());
    let personal = ServiceStorage::existing(&home.join("service.sqlite3"));
    sqlx::query("CREATE TABLE added(n INTEGER)")
        .execute(&personal.pool)
        .await
        .unwrap();
    data.provision("alice").await.unwrap();
    assert!(
        sqlx::query("SELECT n FROM added")
            .execute(&personal.pool)
            .await
            .is_ok()
    );
    assert_eq!(fs::read(old).unwrap(), original);
    personal.pool.close().await;
}

#[tokio::test]
async fn limits_and_storage() {
    let dir = tempfile::tempdir().unwrap();
    let users = open(dir.path()).await;
    let a = users.login("alice").await.unwrap();
    let b = users.login("bob").await.unwrap();
    for (user, n) in [(&a, 1i64), (&b, 2)] {
        sqlx::query("CREATE TABLE fixture(id INTEGER PRIMARY KEY, value INTEGER)")
            .execute(&user.storage.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO fixture VALUES (1,?)")
            .bind(n)
            .execute(&user.storage.pool)
            .await
            .unwrap();
    }
    use crate::logging::{ClientId, EventKind, KeyId, LogEntry, LogFilter, Outcome, SigningMode};
    for (user, id) in [(&a, 1), (&b, 2)] {
        user.storage
            .logs
            .get()
            .unwrap()
            .add_log(LogEntry {
                occurred_at_ms: 1000,
                event_kind: EventKind::SignRequest,
                outcome: Outcome::Success,
                client_id: Some(ClientId([id; 16])),
                key_id: Some(KeyId([3; 16])),
                source_ip: None,
                duration_ms: Some(1),
                reason_code: None,
                signing_mode: Some(SigningMode::Bound),
            })
            .await
            .unwrap();
    }
    for (user, own, peer) in [(&a, "01", "02"), (&b, "02", "01")] {
        let mut csv = Vec::new();
        user.storage
            .logs
            .get()
            .unwrap()
            .export_csv(
                LogFilter {
                    from_ms: 0,
                    to_ms: 2000,
                    outcome: None,
                    client_id: None,
                    key_id: None,
                },
                &mut csv,
            )
            .await
            .unwrap();
        let text = String::from_utf8(csv).unwrap();
        assert!(text.contains(&own.repeat(16)) && !text.contains(&peer.repeat(16)));
    }
    let mut leases = Vec::new();
    for _ in 0..16 {
        leases.push(users.access("alice").await.unwrap());
    }
    assert_eq!(
        users.access("alice").await.err(),
        Some(http::StatusCode::TOO_MANY_REQUESTS)
    );
    assert!(users.access("bob").await.is_ok());
    drop(leases);
    assert!(users.access("alice").await.is_ok());
    let slots = users.kdf_slots.try_acquire_many(2).unwrap();
    assert!(users.kdf_slots.try_acquire().is_err());
    drop(slots);
    assert!(users.kdf_slots.try_acquire().is_ok());
    let db = a
        .vault
        .path()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("service.sqlite3");
    a.storage.pool.close().await;
    drop((a, b, users));
    fs::remove_file(&db).unwrap();
    let users = open(dir.path()).await;
    assert!(users.login("alice").await.is_err());
    assert!(!db.exists());
    let b = users.access("bob").await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT value FROM fixture WHERE id=1")
            .fetch_one(&b.user.storage.pool)
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn in_flight_lock() {
    let dir = tempfile::tempdir().unwrap();
    let users = open(dir.path()).await;
    users.login("alice").await.unwrap();
    users.login("bob").await.unwrap();
    let lease = users.access("alice").await.unwrap();
    lease
        .user
        .vault
        .submit(Initialize, pass("alice-password"))
        .unwrap();
    assert_eq!(users.lock("alice").await, Err(http::StatusCode::ACCEPTED));
    assert!(!lease.valid());
    assert!(users.access("alice").await.is_err());
    assert!(users.access("bob").await.is_ok());
    drop(lease);
    tokio::task::yield_now().await;
    assert_ne!(
        users
            .access("alice")
            .await
            .unwrap()
            .user
            .vault
            .state()
            .name(),
        "unlocked"
    );
}
