use super::*;

mod notifications;

async fn versions(pool: &SqlitePool) -> (i64, i64, i64) {
    (
        sqlx::query_scalar("PRAGMA application_id")
            .fetch_one(pool)
            .await
            .unwrap(),
        sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(pool)
            .await
            .unwrap(),
        sqlx::query_scalar("PRAGMA schema_version")
            .fetch_one(pool)
            .await
            .unwrap(),
    )
}

async fn assert_retained(storage: &ServiceStorage, original: (i64, i64, i64)) {
    // SQLite increments schema_version for DDL, including a drop/recreate.
    assert_eq!(versions(&storage.pool).await, original);
    let devices: Vec<(String, i64)> = sqlx::query_as("SELECT id, trust FROM skv_alarm_device_v1")
        .fetch_all(&storage.pool)
        .await
        .unwrap();
    assert_eq!(devices, [("demo-device".to_owned(), 2)]);
    assert!(storage.clients.get().is_none());
    assert!(storage.credentials().await.is_ok());
    assert!(storage.clients.get().is_some());
}

#[tokio::test]
async fn t002_retry_and_reopen_preserve_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.sqlite3");
    let storage = ServiceStorage::new(&path);

    // A malformed stored rule prevents the last initialization step from completing.
    client_credentials::initialize_schema(&storage.pool)
        .await
        .unwrap();
    AlarmPolicy::open(storage.pool.clone()).await.unwrap();
    sqlx::query("INSERT INTO skv_alarm_device_v1 (id, trust) VALUES ('demo-device', 2)")
        .execute(&storage.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO skv_alarm_rule_v1 (anomaly, config) VALUES ('demo', 'invalid-json')")
        .execute(&storage.pool)
        .await
        .unwrap();
    assert_eq!(
        storage.initialize().await,
        Err("could not initialize alarm policy")
    );
    let audit = storage.audit.get().unwrap().clone();
    let logs = storage.logs.get().unwrap();
    let alarms = storage.alarms.get().unwrap();
    assert!(storage.policy.get().is_none());
    let original = versions(&storage.pool).await;
    assert_eq!((original.0, original.1), (0x534b_5643, 2));

    sqlx::query("DELETE FROM skv_alarm_rule_v1 WHERE anomaly = 'demo'")
        .execute(&storage.pool)
        .await
        .unwrap();
    // Only the existing policy rows need reading. Re-running the credential
    // schema's BEGIN IMMEDIATE here would collide with this other writer.
    let writer = storage.pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    storage.initialize().await.unwrap();
    let policy = storage.policy.get().unwrap();
    storage.initialize().await.unwrap();
    writer.rollback().await.unwrap();
    assert!(Arc::ptr_eq(&audit, storage.audit.get().unwrap()));
    assert!(std::ptr::eq(logs, storage.logs.get().unwrap()));
    assert!(std::ptr::eq(alarms, storage.alarms.get().unwrap()));
    assert!(std::ptr::eq(policy, storage.policy.get().unwrap()));
    assert_retained(&storage, original).await;
    storage.pool.close().await;
    drop(audit);
    drop(storage);

    let reopened = ServiceStorage::new(&path);
    assert!(reopened.schema_ready.get().is_none());
    reopened.initialize().await.unwrap();
    assert!(reopened.schema_ready.get().is_some());
    assert_retained(&reopened, original).await;
    reopened.pool.close().await;
}

async fn assert_rejected(path: &Path) {
    let before = std::fs::read(path).unwrap();
    let storage = ServiceStorage::new(path);
    assert_eq!(
        storage.initialize().await,
        Err("could not initialize server database")
    );
    assert!(storage.audit.get().is_none());
    assert!(storage.schema_ready.get().is_none());
    assert!(storage.logs.get().is_none());
    assert!(storage.alarms.get().is_none());
    assert!(storage.policy.get().is_none());
    assert!(storage.clients.get().is_none());
    storage.pool.close().await;
    assert!(
        std::fs::read(path).unwrap() == before,
        "rejected file was modified"
    );
}

#[tokio::test]
async fn t003_reject_incompatible_databases_without_changes() {
    let dir = tempfile::tempdir().unwrap();
    let unknown = dir.path().join("unmarked.sqlite3");
    let foreign = ServiceStorage::new(&unknown);
    sqlx::query("CREATE TABLE unrelated AS SELECT 'synthetic-content' AS value")
        .execute(&foreign.pool)
        .await
        .unwrap();
    foreign.pool.close().await;
    assert_rejected(&unknown).await;

    let future = dir.path().join("unsupported.sqlite3");
    let newer = ServiceStorage::new(&future);
    client_credentials::initialize_schema(&newer.pool)
        .await
        .unwrap();
    sqlx::query("PRAGMA user_version = 3")
        .execute(&newer.pool)
        .await
        .unwrap();
    newer.pool.close().await;
    assert_rejected(&future).await;

    let corrupt = dir.path().join("damaged.sqlite3");
    std::fs::write(&corrupt, b"synthetic invalid SQLite file contents").unwrap();
    assert_rejected(&corrupt).await;
}
