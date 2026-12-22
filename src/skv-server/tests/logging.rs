#[path = "../src/logging/mod.rs"]
mod logging;

use logging::*;
use sqlx::{SqlitePool, sqlite::SqliteConnectOptions};
use std::path::Path;

const CLIENT: ClientId = ClientId([1; 16]);
const KEY: KeyId = KeyId([2; 16]);
const DAY: i64 = 86_400_000;

async fn connect(path: &Path) -> SqlitePool {
    SqlitePool::connect_with(SqliteConnectOptions::new().filename(path).create_if_missing(true))
        .await.unwrap()
}

async fn fixture() -> (tempfile::TempDir, SqlitePool, LogStore) {
    let dir = tempfile::tempdir().unwrap();
    let pool = connect(&dir.path().join("logs.db")).await;
    initialize_schema(&pool).await.unwrap();
    let store = LogStore::new(pool.clone());
    (dir, pool, store)
}

fn filter(from_ms: i64, to_ms: i64) -> LogFilter {
    LogFilter { from_ms, to_ms, outcome: None, client_id: None, key_id: None }
}

fn event(occurred_at_ms: i64, outcome: Outcome, duration_ms: Option<i64>) -> LogEntry {
    let reason_code = match outcome {
        Outcome::Success => None,
        Outcome::Denied => Some(ReasonCode::AccessDenied),
        Outcome::Error => Some(ReasonCode::ServiceFailure),
    };
    LogEntry {
        occurred_at_ms, event_kind: EventKind::SignRequest, outcome, duration_ms, reason_code,
        client_id: Some(CLIENT), source_ip: None, key_id: Some(KEY),
        signing_mode: Some(SigningMode::Bound),
    }
}

#[tokio::test]
async fn t001_combined_filters_pages_export_and_summary() {
    let (_dir, _pool, store) = fixture().await;
    store.add_log(event(999, Outcome::Denied, Some(90))).await.unwrap();
    let a = event(1_000, Outcome::Denied, Some(0));
    let b = event(1_000, Outcome::Denied, None);
    let c = event(1_500, Outcome::Denied, Some(7));
    for entry in [a, b, c] {
        store.add_log(entry).await.unwrap();
    }
    store.add_log(event(2_000, Outcome::Denied, Some(90))).await.unwrap();
    store.add_log(event(1_500, Outcome::Success, Some(2))).await.unwrap();
    store.add_log(LogEntry { client_id: Some(ClientId([3; 16])), ..event(1_500, Outcome::Denied, Some(3)) }).await.unwrap();
    store.add_log(LogEntry { key_id: Some(KeyId([4; 16])), ..event(1_500, Outcome::Denied, None) }).await.unwrap();
    store.add_log(LogEntry { event_kind: EventKind::Runtime, signing_mode: None, ..event(1_500, Outcome::Error, Some(500)) }).await.unwrap();

    let filter = LogFilter {
        outcome: Some(Outcome::Denied), client_id: Some(CLIENT), key_id: Some(KEY),
        ..filter(1_000, 2_000)
    };
    let page = store.query_logs(LogQuery { filter, limit: Some(2), cursor: None }).await.unwrap();
    assert_eq!(page.entries, [c, b]);
    let next = store.query_logs(LogQuery { filter, limit: Some(2), cursor: page.next_cursor }).await.unwrap();
    assert_eq!(next.entries, [a]);
    assert_eq!(next.next_cursor, None);

    let mut csv = Vec::new();
    store.export_csv(filter, &mut csv).await.unwrap();
    let csv = String::from_utf8(csv).unwrap();
    let rows = csv.lines().skip(1).map(|line| line.split(',').collect::<Vec<_>>()).collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    assert_eq!([rows[0][6], rows[1][6], rows[2][6]], ["7", "", "0"]);

    let summary = store.summarize(1_000, 2_000).await.unwrap();
    assert_eq!((summary.requests, summary.denied, summary.latency_samples), (6, 5, 4));
    assert_eq!(summary.requests_per_second, 6.0);
    assert_eq!(summary.mean_duration_ms, Some(3.0));
    assert_eq!(store.summarize(1, 2).await.unwrap().mean_duration_ms, None);
}

#[tokio::test]
async fn t002_diagnostic_surface_excludes_raw_event() {
    let (_dir, pool, store) = fixture().await;
    // The producer can supply only the allowlisted DTO, never these raw values.
    let raw = ["fixture-secret", "fixture-password", "fixture-private-key", "fixture-payload",
        "fixture-session", "198.51.100.79"];
    let source = (1_000, raw);
    store.add_log(LogEntry {
        client_id: None, key_id: None, ..event(source.0, Outcome::Denied, None)
    }).await.unwrap();
    let stored: (Option<Vec<u8>>, Option<Vec<u8>>, Option<i64>, String) = sqlx::query_as(
        "SELECT client_id, key_id, duration_ms, reason_code FROM skv_diagnostic_log_v1",
    ).fetch_one(&pool).await.unwrap();
    assert_eq!(stored, (None, None, None, "access_denied".into()));
    let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('skv_diagnostic_log_v1') ORDER BY cid")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(columns, ["log_id", "occurred_at_ms", "event_kind", "outcome", "client_id", "key_id", "duration_ms", "reason_code", "source_ip", "signing_mode"]);
    let page = store.query_logs(LogQuery { filter: filter(0, 2_000), limit: None, cursor: None }).await.unwrap();
    assert_eq!(page.entries.len(), 1);
    let detail = page.entries[0];
    assert_eq!((detail.client_id, detail.key_id, detail.duration_ms), (None, None, None));
    let summary = store.summarize(0, 2_000).await.unwrap();
    assert_eq!((summary.requests, summary.latency_samples, summary.mean_duration_ms), (1, 0, None));
    let mut csv = Vec::new();
    store.export_csv(filter(0, 2_000), &mut csv).await.unwrap();
    let surface = format!("{stored:?} {detail:?} {summary:?} {}", String::from_utf8(csv).unwrap());
    for value in source.1 {
        assert!(!surface.contains(value));
    }
}

#[tokio::test]
async fn t004_injected_pool_and_reopen() {
    let (dir, pool, store) = fixture().await;
    let fixture = event(500, Outcome::Error, Some(3));
    store.add_log(fixture).await.unwrap();
    let stored = sqlx::query_scalar::<_, i64>("SELECT occurred_at_ms FROM skv_diagnostic_log_v1")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(stored, fixture.occurred_at_ms);
    drop(store);
    assert!(!pool.is_closed());
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT 1").fetch_one(&pool).await.unwrap(), 1);
    pool.close().await;
    let reopened = connect(&dir.path().join("logs.db")).await;
    initialize_schema(&reopened).await.unwrap();
    let page = LogStore::new(reopened).query_logs(LogQuery { filter: filter(0, 1_000), limit: None, cursor: None }).await.unwrap();
    assert_eq!(page.entries, [fixture]);
}

#[tokio::test]
async fn t005_invalid_inputs_empty_database_and_storage_error() {
    let (_dir, pool, store) = fixture().await;
    let query = LogQuery { filter: filter(0, 2_000), limit: None, cursor: None };
    assert_eq!(store.query_logs(query).await.unwrap(), LogPage { entries: Vec::new(), next_cursor: None });
    assert_eq!(store.query_logs(LogQuery { filter: filter(2, 1), ..query }).await, Err(LogError::InvalidInput));
    for limit in [0, 501] {
        assert_eq!(store.query_logs(LogQuery { limit: Some(limit), ..query }).await, Err(LogError::InvalidInput));
    }
    let entry = event(1_000, Outcome::Denied, Some(8));
    assert_eq!(store.add_log(LogEntry { reason_code: None, ..entry }).await, Err(LogError::InvalidInput));
    assert!(store.query_logs(query).await.unwrap().entries.is_empty());
    store.add_log(entry).await.unwrap();
    store.add_log(entry).await.unwrap();
    let cursor = store.query_logs(LogQuery { limit: Some(1), ..query }).await.unwrap().next_cursor;
    assert!(cursor.is_some());
    assert_eq!(store.query_logs(LogQuery { cursor, filter: filter(0, 1_001), ..query }).await, Err(LogError::InvalidInput));
    pool.close().await;
    assert_eq!(store.add_log(entry).await, Err(LogError::Storage));
    assert_eq!(store.query_logs(query).await, Err(LogError::Storage));
}

#[tokio::test]
async fn t006_retention_cutoff_and_default() {
    let (_dir, pool, store) = fixture().await;
    let now = 100 * DAY;
    let cutoff = now - 7 * DAY;
    let add = |at| store.add_log(event(at, Outcome::Success, None));
    for timestamp in [now - 30 * DAY - 1, now - 30 * DAY, cutoff - 1, cutoff, cutoff + 1] {
        add(timestamp).await.unwrap();
    }
    let timestamps = || async {
        sqlx::query_scalar::<_, i64>("SELECT occurred_at_ms FROM skv_diagnostic_log_v1 ORDER BY occurred_at_ms")
            .fetch_all(&pool).await.unwrap()
    };
    assert_eq!(store.purge_expired(Retention::default(), now).await.unwrap(), 1);
    assert_eq!(timestamps().await, [now - 30 * DAY, cutoff - 1, cutoff, cutoff + 1]);
    assert_eq!(store.purge_expired(Retention::from_days(7).unwrap(), now).await.unwrap(), 2);
    assert_eq!(timestamps().await, [cutoff, cutoff + 1]);
    let ids = sqlx::query_scalar::<_, i64>("SELECT log_id FROM skv_diagnostic_log_v1 ORDER BY log_id")
        .fetch_all(&pool).await.unwrap();
    add(now).await.unwrap();
    let latest_id = sqlx::query_scalar::<_, i64>("SELECT MAX(log_id) FROM skv_diagnostic_log_v1")
        .fetch_one(&pool).await.unwrap();
    assert!(latest_id > ids[1]);
    assert_eq!(Retention::from_days(0), Err(LogError::InvalidInput));
}

#[tokio::test]
async fn t003_utc_windows_p99_and_buckets() {
    let now = 20_000 * DAY + 12_345;
    let (day_start, day_end) = utc_day_window(now);
    assert_eq!((day_start % DAY, day_end - day_start), (0, DAY));
    assert!(day_start <= now && now < day_end);

    let (bucket_start, bucket_end) = bucket_window(now);
    assert_eq!(bucket_start % BUCKET_MS, 0);
    assert_eq!(bucket_end % BUCKET_MS, 0);
    assert_eq!(bucket_end - bucket_start, 20 * BUCKET_MS);
    assert!(bucket_end <= now && now - bucket_end < BUCKET_MS);

    let (_dir, _pool, store) = fixture().await;
    for (at, outcome, duration) in [
        (day_start - 12 * 3_600_000, Outcome::Error, Some(32)),
        (day_start, Outcome::Success, Some(2)),
        (day_start + 10, Outcome::Success, Some(4)),
        (day_start + 11, Outcome::Denied, Some(8)),
        (day_start + 12, Outcome::Error, Some(16)),
    ] {
        store.add_log(event(at, outcome, duration)).await.unwrap();
    }
    store
        .add_log(LogEntry {
            event_kind: EventKind::Runtime,
            signing_mode: None,
            ..event(day_start + 13, Outcome::Error, Some(999))
        })
        .await
        .unwrap();
    let counts = store.outcome_counts(day_start, day_end).await.unwrap();
    assert_eq!(counts, OutcomeCounts { success: 2, denied: 1, error: 1 });
    assert_eq!(counts.total(), 4);
    let yesterday = store.outcome_counts(day_start - DAY, day_start).await.unwrap();
    assert_eq!(yesterday, OutcomeCounts { success: 0, denied: 0, error: 1 });
    let last_24h = store
        .outcome_counts(day_start + 12_345 - DAY, day_start + 12_345)
        .await
        .unwrap();
    assert_eq!(last_24h, OutcomeCounts { success: 2, denied: 1, error: 2 });
    let summary = store.summarize(day_start, day_end).await.unwrap();
    assert_eq!(summary.latency_samples, 4);
    assert_eq!(summary.mean_duration_ms, Some(7.5));
    let yesterday_summary = store.summarize(day_start - DAY, day_start).await.unwrap();
    assert_eq!(yesterday_summary.mean_duration_ms, Some(32.0));

    for duration in 1..=100i64 {
        store
            .add_log(event(day_start + 500, Outcome::Success, Some(duration)))
            .await
            .unwrap();
    }
    assert_eq!(
        store.p99_duration_ms(day_start + 500, day_start + 501).await.unwrap(),
        Some(99)
    );
    assert_eq!(
        store.p99_duration_ms(day_start + 600, day_start + 601).await.unwrap(),
        None
    );
    store
        .add_log(event(day_start + 700, Outcome::Success, None))
        .await
        .unwrap();
    assert_eq!(
        store.p99_duration_ms(day_start + 700, day_start + 701).await.unwrap(),
        None
    );

    for (at, outcome) in [
        (bucket_start, Outcome::Success),
        (bucket_start + BUCKET_MS, Outcome::Denied),
        (bucket_end - 1, Outcome::Error),
        (bucket_end, Outcome::Success),
    ] {
        store.add_log(event(at, outcome, Some(1))).await.unwrap();
    }
    let buckets = store
        .bucket_outcome_counts(bucket_start, bucket_end, BUCKET_MS)
        .await
        .unwrap();
    assert_eq!(buckets.len(), 20);
    assert_eq!(buckets[0], OutcomeCounts { success: 1, denied: 0, error: 0 });
    assert_eq!(buckets[1].denied, 1);
    assert_eq!(buckets[19].error, 1);
    assert_eq!(buckets.iter().map(|counts| counts.total()).sum::<i64>(), 3);
    assert!(store
        .bucket_outcome_counts(bucket_start, bucket_end, 0)
        .await
        .is_err());
}

#[tokio::test]
async fn fix025_nearest_rank() {
    let (_dir, _pool, store) = fixture().await;
    assert_eq!(store.p99_duration_ms(0, 10).await.unwrap(), None);
    store.add_log(event(1, Outcome::Success, None)).await.unwrap();
    store.add_log(LogEntry {
        event_kind: EventKind::Runtime, client_id: None, key_id: None,
        signing_mode: None,
        ..event(2, Outcome::Success, Some(999))
    }).await.unwrap();
    assert_eq!(store.p99_duration_ms(0, 10).await.unwrap(), None);
    for n in 1..=101 {
        store.add_log(event(3, Outcome::Success, Some(n))).await.unwrap();
        let rank = match n {
            2 | 10 | 99 => n,
            100 => 99,
            101 => 100,
            _ => continue,
        };
        assert_eq!(store.p99_duration_ms(0, 10).await.unwrap(), Some(rank), "n={n}");
    }
}


#[tokio::test]
async fn t007_vault_reason_codes_optional_mode_and_legacy_rejection() {
    assert_eq!(ReasonCode::parse("vault_locked").unwrap().code(), "vault_locked");
    assert_eq!(ReasonCode::parse("vault_uninitialized").unwrap().code(), "vault_uninitialized");
    assert_eq!(ReasonCode::parse("key_unavailable"), Err(LogError::Storage));

    let (_dir, pool, store) = fixture().await;
    let source: std::net::IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
    let keys_failure = LogEntry {
        occurred_at_ms: 10,
        event_kind: EventKind::SignRequest,
        outcome: Outcome::Error,
        client_id: Some(CLIENT),
        source_ip: Some(source),
        key_id: None,
        duration_ms: Some(5),
        reason_code: Some(ReasonCode::VaultLocked),
        signing_mode: None,
    };
    store.add_log(keys_failure).await.unwrap();
    let unbound_failure = LogEntry {
        occurred_at_ms: 20,
        reason_code: Some(ReasonCode::VaultUninitialized),
        signing_mode: Some(SigningMode::Unbound),
        ..keys_failure
    };
    store.add_log(unbound_failure).await.unwrap();

    let locked_rows = store
        .query_sign_logs(SignQuery {
            filter: filter(0, 100),
            source_ip: Some(source),
            reason_code: Some(ReasonCode::VaultLocked),
            limit: 10,
            before: None,
        })
        .await
        .unwrap()
        .0;
    assert_eq!(locked_rows.len(), 1);
    assert_eq!(locked_rows[0].1.reason_code, Some(ReasonCode::VaultLocked));
    assert_eq!(locked_rows[0].1.signing_mode, None);
    let uninit_rows = store
        .query_sign_logs(SignQuery {
            filter: filter(0, 100),
            source_ip: Some(source),
            reason_code: Some(ReasonCode::VaultUninitialized),
            limit: 10,
            before: None,
        })
        .await
        .unwrap()
        .0;
    assert_eq!(uninit_rows.len(), 1);
    assert_eq!(uninit_rows[0].1.signing_mode, Some(SigningMode::Unbound));

    let mut csv = Vec::new();
    store.export_csv(filter(0, 100), &mut csv).await.unwrap();
    let csv = String::from_utf8(csv).unwrap();
    assert!(csv.lines().any(|line| line.ends_with(",vault_locked,")));
    assert!(csv.lines().any(|line| line.ends_with(",vault_uninitialized,unbound")));
    assert!(!csv.contains("key_unavailable"));

    let old_insert = sqlx::query(
        "INSERT INTO skv_diagnostic_log_v1
         (occurred_at_ms, event_kind, outcome, reason_code, signing_mode)
         VALUES (1, 'sign_request', 'error', 'key_unavailable', 'bound')",
    )
    .execute(&pool)
    .await;
    assert!(old_insert.is_err());

    let invalid_runtime = LogEntry {
        occurred_at_ms: 30,
        event_kind: EventKind::Runtime,
        signing_mode: Some(SigningMode::Bound),
        ..keys_failure
    };
    assert_eq!(store.add_log(invalid_runtime).await, Err(LogError::InvalidInput));

    let legacy_dir = tempfile::tempdir().unwrap();
    let legacy_pool = connect(&legacy_dir.path().join("legacy.db")).await;
    sqlx::query(
        "CREATE TABLE skv_diagnostic_log_v1 (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at_ms INTEGER NOT NULL CHECK (occurred_at_ms >= 0),
            event_kind TEXT NOT NULL CHECK (event_kind IN ('sign_request', 'runtime')),
            outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
            client_id BLOB CHECK (client_id IS NULL OR length(client_id) = 16),
            key_id BLOB CHECK (key_id IS NULL OR length(key_id) = 16),
            duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
            reason_code TEXT CHECK (reason_code IN ('access_denied', 'key_unavailable', 'service_failure')),
            source_ip TEXT CHECK (source_ip IS NULL OR event_kind = 'sign_request'),
            signing_mode TEXT CHECK (signing_mode IS NULL OR signing_mode IN ('bound', 'unbound')),
            CHECK ((outcome = 'success' AND reason_code IS NULL)
                OR (outcome <> 'success' AND reason_code IS NOT NULL)),
            CHECK ((event_kind = 'sign_request' AND signing_mode IS NOT NULL)
                OR (event_kind = 'runtime' AND signing_mode IS NULL))
        ) STRICT",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO skv_diagnostic_log_v1
         (occurred_at_ms, event_kind, outcome, reason_code, source_ip, signing_mode)
         VALUES (1, 'sign_request', 'error', 'key_unavailable', '127.0.0.1', 'bound')",
    )
    .execute(&legacy_pool)
    .await
    .unwrap();
    assert_eq!(initialize_schema(&legacy_pool).await, Err(LogError::Storage));
    let schema: String = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'skv_diagnostic_log_v1'",
    )
    .fetch_one(&legacy_pool)
    .await
    .unwrap();
    assert!(schema.contains("'key_unavailable'"));
    assert!(!schema.contains("'vault_locked'"));
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM skv_diagnostic_log_v1")
        .fetch_one(&legacy_pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}
