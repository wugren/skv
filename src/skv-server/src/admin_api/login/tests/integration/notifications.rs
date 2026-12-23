use std::collections::HashMap;
use std::sync::{Mutex, Once, OnceLock};

use super::*;
use crate::alarm::{
    AlarmManager, AlarmManagerError, AlarmMessage, AlarmSendError, AlarmService, ChannelName,
    DeliveryOutcome,
};
use crate::key_management::{KeyAlgorithm, NewManagedKeyMetadata};

fn captures() -> &'static Mutex<HashMap<String, Vec<(String, String)>>> {
    static CAPTURES: OnceLock<Mutex<HashMap<String, Vec<(String, String)>>>> = OnceLock::new();
    CAPTURES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn drain(name: &str) -> Vec<(String, String)> {
    captures()
        .lock()
        .unwrap()
        .remove(name)
        .unwrap_or_default()
}

async fn wait_capture(name: &str, count: usize) -> Vec<(String, String)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let collected = {
            let mut guard = captures().lock().unwrap();
            let entry = guard.entry(name.to_owned()).or_default();
            if entry.len() >= count {
                std::mem::take(entry)
            } else if tokio::time::Instant::now() >= deadline {
                std::mem::take(entry)
            } else {
                Vec::new()
            }
        };
        if !collected.is_empty() || tokio::time::Instant::now() >= deadline {
            return collected;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct CaptureAlarm {
    name: ChannelName,
    config: Vec<u8>,
}

fn load_capture(
    name: ChannelName,
    config: &[u8],
) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
    Ok(Box::new(CaptureAlarm {
        name,
        config: config.to_vec(),
    }))
}

fn register_capture() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        AlarmManager::register_loader("notify_it_capture", load_capture).unwrap();
    });
}

#[async_trait::async_trait]
impl AlarmService for CaptureAlarm {
    fn register() -> Result<(), AlarmManagerError> {
        Ok(())
    }

    fn name(&self) -> &ChannelName {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "notify_it_capture"
    }

    fn encode_config(&self) -> Result<Vec<u8>, AlarmManagerError> {
        Ok(self.config.clone())
    }

    async fn send(&self, message: &AlarmMessage) -> Result<(), AlarmSendError> {
        if self.config == b"fail" {
            return Err(AlarmSendError::Rejected);
        }
        captures()
            .lock()
            .unwrap()
            .entry(self.name.as_str().to_owned())
            .or_default()
            .push((message.title().to_owned(), message.body().to_owned()));
        Ok(())
    }
}

fn alarm_manager(service: &Service) -> &crate::alarm::AlarmManager {
    service.storage.alarms.get().expect("alarm manager")
}

async fn add_channel(service: &Service, name: &str, config: &[u8]) {
    register_capture();
    alarm_manager(service)
        .add(Box::new(CaptureAlarm {
            name: ChannelName::new(name).unwrap(),
            config: config.to_vec(),
        }))
        .await
        .unwrap();
}

async fn add_paused_channel(service: &Service, name: &str) {
    add_channel(service, name, b"ok").await;
    let channel = ChannelName::new(name).unwrap();
    alarm_manager(service).pause(&channel).await.unwrap();
}

fn channel(name: &str) -> ChannelName {
    ChannelName::new(name).unwrap()
}

async fn admin_patch_raw(
    service: &Service,
    pair: &Value,
    path: &str,
    body: Value,
) -> reqwest::Response {
    service
        .client
        .patch(format!("{}{path}", service.url))
        .bearer_auth(access(pair))
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn admin_post_raw(
    service: &Service,
    pair: &Value,
    path: &str,
    body: Value,
) -> reqwest::Response {
    service
        .client
        .post(format!("{}{path}", service.url))
        .bearer_auth(access(pair))
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn admin_get_raw(service: &Service, pair: &Value, path: &str) -> reqwest::Response {
    service
        .client
        .get(format!("{}{path}", service.url))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap()
}

async fn key_patch(service: &Service, pair: &Value, id: &str, body: Value) -> (StatusCode, Value) {
    let response = admin_patch_raw(service, pair, &format!("/api/admin/v1/keys/{id}"), body).await;
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn audit_rows(service: &Service, action: &str) -> Vec<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT actor, object FROM main.skv_audit_events WHERE action = ? ORDER BY seq",
    )
    .bind(action)
    .fetch_all(&service.storage.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn integration_t003_key_notification_api_audit_persistence_and_cleanup() {
    let service = Service::start_with_keys(40, true).await;
    let pair = service.login(true).await;
    add_channel(&service, "k-a", b"ok").await;
    add_channel(&service, "k-b", b"ok").await;
    add_paused_channel(&service, "k-paused").await;
    let key = service
        .keys()
        .lock()
        .unwrap()
        .create_managed_key(
            KeyAlgorithm::Ed25519,
            NewManagedKeyMetadata {
                comment: Some("key comment".into()),
                purpose: Some("ops".into()),
                expires: None,
            },
        )
        .unwrap();
    let id = key.id.to_hex();
    let path = format!("/api/admin/v1/keys/{id}");

    let list: Value = admin_get_raw(&service, &pair, "/api/admin/v1/keys")
        .await
        .json()
        .await
        .unwrap();
    let row = list["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key_id"] == id)
        .unwrap();
    assert_eq!(row["notify_on_sign"], false);
    assert_eq!(row["notify_channels"], json!([]));
    let detail: Value = admin_get_raw(&service, &pair, &path)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["notify_on_sign"], false);
    assert_eq!(detail["notify_channels"], json!([]));
    assert_eq!(detail["comment"], "key comment");

    let unauth = service
        .client
        .patch(format!("{}{path}", service.url))
        .json(&json!({"notify_on_sign": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    for bad in [
        json!({}),
        json!({"notify_on_sign": null}),
        json!({"notify_on_sign": "true"}),
        json!({"notify_channels": null}),
        json!({"notify_channels": "k-a"}),
        json!({"notify_channels": ["k-a"], "extra": true}),
        json!({"notify_channels": ["/bad"]}),
        json!({"notify_channels": ["unknown-channel"]}),
        json!({"notify_on_sign": true, "notify_channels": []}),
    ] {
        let (status, body) = key_patch(&service, &pair, &id, bad.clone()).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{bad}: {body}"
        );
    }
    for (bad_id, status) in [
        ("bad", StatusCode::BAD_REQUEST),
        ("ffffffffffffffffffffffffffffffff", StatusCode::NOT_FOUND),
    ] {
        let (actual, _) = key_patch(
            &service,
            &pair,
            bad_id,
            json!({"notify_on_sign": true, "notify_channels": ["k-a"]}),
        )
        .await;
        assert_eq!(actual, status, "{bad_id}");
    }
    assert!(audit_rows(&service, "key_notification_changed").await.is_empty());

    let (status, updated) = key_patch(
        &service,
        &pair,
        &id,
        json!({"notify_on_sign": true, "notify_channels": [" k-a ", "k-b", "k-a"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["notify_on_sign"], true);
    assert_eq!(updated["notify_channels"], json!(["k-a", "k-b"]));
    assert_eq!(updated["key_id"], id);
    assert_eq!(updated["comment"], "key comment");
    assert_eq!(updated["purpose"], "ops");
    let audits = audit_rows(&service, "key_notification_changed").await;
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].0, "admin:admin");
    assert_eq!(audits[0].1.as_deref(), Some(format!("key:{}", b64url(&key.id.0)).as_str()));

    // Identical values are a successful no-op with no extra audit row.
    let (status, same) = key_patch(
        &service,
        &pair,
        &id,
        json!({"notify_on_sign": true, "notify_channels": ["k-a", "k-b"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(same["notify_channels"], json!(["k-a", "k-b"]));
    assert_eq!(audit_rows(&service, "key_notification_changed").await.len(), 1);

    let (status, partial) = key_patch(&service, &pair, &id, json!({"notify_on_sign": false})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(partial["notify_on_sign"], false);
    assert_eq!(partial["notify_channels"], json!(["k-a", "k-b"]));
    assert_eq!(audit_rows(&service, "key_notification_changed").await.len(), 2);

    let (status, paused_selection) =
        key_patch(&service, &pair, &id, json!({"notify_channels": ["k-paused"]})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(paused_selection["notify_channels"], json!(["k-paused"]));
    let (status, enabled_paused) =
        key_patch(&service, &pair, &id, json!({"notify_on_sign": true})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(enabled_paused["notify_on_sign"], true);

    // Audit failure returns the completed marker while the write remains effective.
    sqlx::query(
        "CREATE TRIGGER fail_key_notify_audit BEFORE INSERT ON main.skv_audit_events
         WHEN NEW.action = 'key_notification_changed'
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let (status, failed) =
        key_patch(&service, &pair, &id, json!({"notify_channels": ["k-a"]})).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        failed,
        json!({
            "error": "Service Unavailable",
            "operation_completed": true,
            "key_id": id,
        })
    );
    let detail: Value = admin_get_raw(&service, &pair, &path)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["notify_channels"], json!(["k-a"]));
    sqlx::query("DROP TRIGGER fail_key_notify_audit")
        .execute(&service.storage.pool)
        .await
        .unwrap();

    let dir = service.dir.clone();
    service.stop().await;
    let restarted = Service::start_with_keys_in(dir, 40, true).await;
    let pair = restarted.login(true).await;
    let path = format!("/api/admin/v1/keys/{id}");
    let detail: Value = admin_get_raw(&restarted, &pair, &path)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["notify_on_sign"], true);
    assert_eq!(detail["notify_channels"], json!(["k-a"]));
    let list: Value = admin_get_raw(&restarted, &pair, "/api/admin/v1/keys")
        .await
        .json()
        .await
        .unwrap();
    let row = list["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key_id"] == id)
        .unwrap();
    assert_eq!(row["notify_on_sign"], true);
    assert_eq!(row["notify_channels"], json!(["k-a"]));

    let deleted = restarted
        .client
        .delete(format!("{}{path}", restarted.url))
        .bearer_auth(access(&pair))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM skv_key_notification_v1 WHERE key_id = ?",
    )
    .bind(key.id.0.as_slice())
    .fetch_one(&restarted.storage.pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn integration_t003_key_notification_locked_and_storage_failures() {
    // Locked vault returns 423 and leaves the stored setting unchanged.
    let service = Service::start_with_keys(30, true).await;
    let pair = service.login(true).await;
    add_channel(&service, "k-lock", b"ok").await;
    let key = service
        .keys()
        .lock()
        .unwrap()
        .create_managed_key(
            KeyAlgorithm::Ed25519,
            NewManagedKeyMetadata {
                comment: None,
                purpose: None,
                expires: None,
            },
        )
        .unwrap();
    let id = key.id.to_hex();
    let dir = service.dir.clone();
    let vault_path = test_vault_path(dir.path());
    service.stop().await;
    let locked = Service::start_with_vault(dir, 30, true, false, true, vault_path).await;
    let pair = locked.login(true).await;
    let (status, body) = key_patch(
        &locked,
        &pair,
        &id,
        json!({"notify_on_sign": true, "notify_channels": ["k-lock"]}),
    )
    .await;
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body, json!({"error": "Locked", "state": "locked"}));
    locked.stop().await;

    // Notification storage failure maps to 503.
    let service = Service::start_with_keys(30, true).await;
    let pair = service.login(true).await;
    add_channel(&service, "k-503", b"ok").await;
    let key = service
        .keys()
        .lock()
        .unwrap()
        .create_managed_key(
            KeyAlgorithm::Ed25519,
            NewManagedKeyMetadata {
                comment: None,
                purpose: None,
                expires: None,
            },
        )
        .unwrap();
    let id = key.id.to_hex();
    let pool = service.storage.pool.clone();
    pool.close().await;
    let (status, body) = key_patch(
        &service,
        &pair,
        &id,
        json!({"notify_on_sign": true, "notify_channels": ["k-503"]}),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, json!({"error": "Service Unavailable"}));
    service.stop().await;
}

#[tokio::test]
async fn integration_t003_t006_notification_schema_unavailable_returns_503() {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    std::fs::create_dir_all(dir.path().join("storage")).unwrap();
    let db_path = database(dir.path());
    let old = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&db_path)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE TABLE skv_client_credentials (
           ak_id BLOB, client_id BLOB, environment TEXT, label TEXT, issued_by TEXT,
           issued_at INTEGER, expires_at INTEGER, rotated_at INTEGER, revoked_at INTEGER,
           state INTEGER, scopes INTEGER, all_keys INTEGER, key_ids BLOB, allowed_cidrs TEXT,
           device_id TEXT, rate_limit INTEGER, secret_digest BLOB, auth_revision INTEGER
         );
         PRAGMA application_id = 1397446211;
         PRAGMA user_version = 2;",
    )
    .execute(&old)
    .await
    .unwrap();
    old.close().await;

    let vault_path = test_vault_path(dir.path());
    let service = Service::start_with_vault(dir.clone(), 30, false, true, false, vault_path).await;
    assert!(service.storage.notifications.get().is_none());
    let pair = service.login(true).await;
    for path in [
        "/api/admin/v1/alarms/admin-login-notification",
        "/api/admin/v1/keys",
    ] {
        let response = service
            .client
            .get(format!("{}{path}", service.url))
            .bearer_auth(access(&pair))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"error": "Service Unavailable"}),
            "{path}"
        );
    }
    service.stop().await;
}

#[tokio::test]
async fn integration_t004_credential_notification_api_edit_compat_and_delete() {
    let service = Service::start_with_keys(60, true).await;
    let pair = service.login(true).await;
    add_channel(&service, "c-a", b"ok").await;
    add_channel(&service, "c-b", b"ok").await;
    add_paused_channel(&service, "c-paused").await;
    let base_path = "/api/admin/v1/client-credentials";
    let issue_body = |extra: Value| {
        let mut body = json!({
            "label": "notify-client",
            "environment": "development",
            "scopes": ["sign", "list_keys"],
            "allowed_keys": [],
        });
        if let Value::Object(map) = extra {
            for (key, value) in map {
                body[key] = value;
            }
        }
        body
    };
    for request in [
        service
            .client
            .post(format!("{}{base_path}", service.url))
            .json(&issue_body(json!({})))
            .send()
            .await
            .unwrap(),
        service
            .client
            .get(format!("{}{base_path}", service.url))
            .send()
            .await
            .unwrap(),
        service
            .client
            .patch(format!("{}{base_path}/{}", service.url, "a".repeat(32)))
            .json(&json!({"notify_on_sign": true}))
            .send()
            .await
            .unwrap(),
    ] {
        assert_eq!(request.status(), StatusCode::UNAUTHORIZED);
    }
    for bad in [
        json!({"notify_on_sign": null}),
        json!({"notify_on_sign": "yes"}),
        json!({"notify_channels": null}),
        json!({"notify_channels": "c-a"}),
        json!({"notify_on_sign": true, "notify_channels": []}),
        json!({"notify_channels": ["/bad"]}),
        json!({"notify_channels": ["unknown-channel"]}),
        json!({"notify_channels": [], "extra": true}),
    ] {
        let response =
            admin_post_raw(&service, &pair, base_path, issue_body(bad.clone())).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }

    let issued: Value = admin_post_raw(&service, &pair, base_path, issue_body(json!({})))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(issued["notify_on_sign"], false);
    assert_eq!(issued["notify_channels"], json!([]));
    assert!(issued["token"].is_string());

    let issued_notify: Value = admin_post_raw(
        &service,
        &pair,
        base_path,
        issue_body(json!({
            "notify_on_sign": true,
            "notify_channels": [" c-a ", "c-b", "c-a"],
        })),
    )
    .await
    .json()
    .await
    .unwrap();
    let ak = issued_notify["ak_id"].as_str().unwrap().to_owned();
    let token = issued_notify["token"].as_str().unwrap().to_owned();
    assert_eq!(issued_notify["notify_on_sign"], true);
    assert_eq!(issued_notify["notify_channels"], json!(["c-a", "c-b"]));
    assert_eq!(audit_rows(&service, "credential_issued").await.len(), 2);

    let detail_path = format!("{base_path}/{ak}");
    let detail: Value = admin_get_raw(&service, &pair, &detail_path)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["notify_on_sign"], true);
    assert_eq!(detail["notify_channels"], json!(["c-a", "c-b"]));
    let list: Value = admin_get_raw(&service, &pair, base_path)
        .await
        .json()
        .await
        .unwrap();
    let row = list["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ak_id"] == ak.as_str())
        .unwrap();
    assert_eq!(row["notify_on_sign"], true);
    assert_eq!(row["notify_channels"], json!(["c-a", "c-b"]));
    let agent_keys = |token: &str| {
        service
            .client
            .get(format!("{}/api/agent/v1/keys", service.url))
            .bearer_auth(token)
            .send()
    };
    assert_eq!(agent_keys(&token).await.unwrap().status(), StatusCode::OK);

    for bad in [
        json!({"notify_on_sign": null}),
        json!({"notify_on_sign": "yes"}),
        json!({"notify_channels": null}),
        json!({"notify_channels": "c-a"}),
        json!({"notify_channels": []}),
        json!({"notify_channels": ["/bad"]}),
        json!({"notify_channels": ["unknown-channel"]}),
        json!({"notify_on_sign": true, "notify_channels": []}),
    ] {
        let response = admin_patch_raw(&service, &pair, &detail_path, bad.clone()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    let response = admin_patch_raw(
        &service,
        &pair,
        &format!("{base_path}/{}", "f".repeat(32)),
        json!({"notify_on_sign": true, "notify_channels": ["c-a"]}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let (status, edited) = {
        let response = admin_patch_raw(
            &service,
            &pair,
            &detail_path,
            json!({"notify_on_sign": false}),
        )
        .await;
        (response.status(), response.json::<Value>().await.unwrap())
    };
    assert_eq!(status, StatusCode::OK);
    assert_eq!(edited["notify_on_sign"], false);
    assert_eq!(edited["notify_channels"], json!(["c-a", "c-b"]));
    assert!(edited.get("token").is_none());
    assert_eq!(audit_rows(&service, "client_policy_changed").await.len(), 1);
    assert_eq!(agent_keys(&token).await.unwrap().status(), StatusCode::OK);

    let response = admin_patch_raw(
        &service,
        &pair,
        &detail_path,
        json!({"notify_channels": ["c-b", "c-paused"]}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let edited: Value = response.json().await.unwrap();
    assert_eq!(edited["notify_channels"], json!(["c-b", "c-paused"]));
    assert_eq!(audit_rows(&service, "client_policy_changed").await.len(), 2);

    let dir = service.dir.clone();
    service.stop().await;
    let restarted = Service::start_in(dir, 60, true, false).await;
    let pair = restarted.login(true).await;
    let detail: Value = admin_get_raw(&restarted, &pair, &detail_path)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["notify_on_sign"], false);
    assert_eq!(detail["notify_channels"], json!(["c-b", "c-paused"]));

    let deleted = restarted
        .client
        .delete(format!("{}{base_path}/{ak}", restarted.url))
        .bearer_auth(access(&pair))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    let gone = admin_get_raw(&restarted, &pair, &detail_path).await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM skv_client_credentials WHERE ak_id = ?",
    )
    .bind(
        ak.as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<u8>>(),
    )
    .fetch_one(&restarted.storage.pool)
    .await
    .unwrap();
    assert_eq!(count, 0);
    assert_eq!(
        restarted
            .client
            .get(format!("{}/api/agent/v1/keys", restarted.url))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn integration_t006_admin_login_notification_settings_and_delivery() {
    let service = Service::start(60, true).await;
    add_channel(&service, "l-a", b"ok").await;
    add_channel(&service, "l-b", b"ok").await;
    add_paused_channel(&service, "l-paused").await;
    add_channel(&service, "l-fail", b"fail").await;
    for name in ["l-a", "l-b", "l-paused", "l-fail"] {
        drain(name);
    }
    let path = "/api/admin/v1/alarms/admin-login-notification";
    let pair = service.login(true).await;
    for response in [
        service
            .client
            .get(format!("{}{path}", service.url))
            .send()
            .await
            .unwrap(),
        service
            .client
            .patch(format!("{}{path}", service.url))
            .json(&json!({"notify_on_login": true}))
            .send()
            .await
            .unwrap(),
    ] {
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let initial: Value = admin_get_raw(&service, &pair, path)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(initial, json!({"notify_on_login": false, "notify_channels": []}));
    for bad in [
        json!({}),
        json!({"notify_on_login": null}),
        json!({"notify_on_login": "true"}),
        json!({"notify_channels": null}),
        json!({"notify_channels": "l-a"}),
        json!({"notify_channels": ["unknown-channel"]}),
        json!({"notify_channels": ["/bad"]}),
        json!({"notify_on_login": true, "notify_channels": []}),
        json!({"notify_on_login": true, "extra": true}),
    ] {
        let response = admin_patch_raw(&service, &pair, path, bad.clone()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    let response = admin_patch_raw(
        &service,
        &pair,
        path,
        json!({"notify_on_login": true, "notify_channels": [" l-a ", "l-paused", "l-a"]}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let configured: Value = response.json().await.unwrap();
    assert_eq!(configured["notify_on_login"], true);
    assert_eq!(configured["notify_channels"], json!(["l-a", "l-paused"]));
    let audits = audit_rows(&service, "admin_login_notification_changed").await;
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].0, "admin:admin");
    assert_eq!(audits[0].1.as_deref(), Some("management_account"));
    let noop = admin_patch_raw(
        &service,
        &pair,
        path,
        json!({"notify_on_login": true, "notify_channels": ["l-a", "l-paused"]}),
    )
    .await;
    assert_eq!(noop.status(), StatusCode::OK);
    assert_eq!(audit_rows(&service, "admin_login_notification_changed").await.len(), 1);

    sqlx::query(
        "CREATE TRIGGER fail_login_notify_audit BEFORE INSERT ON main.skv_audit_events
         WHEN NEW.action = 'admin_login_notification_changed'
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let failed = admin_patch_raw(&service, &pair, path, json!({"notify_channels": ["l-b"]})).await;
    assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        failed.json::<Value>().await.unwrap(),
        json!({
            "error": "Service Unavailable",
            "operation_completed": true,
        })
    );
    sqlx::query("DROP TRIGGER fail_login_notify_audit")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    let persisted: Value = admin_get_raw(&service, &pair, path)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(persisted["notify_channels"], json!(["l-b"]));

    // Restore selected channels including paused, then verify local login events.
    let restored = admin_patch_raw(
        &service,
        &pair,
        path,
        json!({"notify_channels": ["l-a", "l-paused"]}),
    )
    .await;
    assert_eq!(restored.status(), StatusCode::OK);
    drain("l-a");
    drain("l-b");
    drain("l-paused");
    service.login(true).await;
    let sent = wait_capture("l-a", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("event=admin_login_succeeded"));
    assert!(sent[0].1.contains("outcome=success"));
    assert!(sent[0].1.contains("subject=admin"));
    assert!(sent[0].1.contains("source_ip="));
    assert!(sent[0].1.contains("ts_ms="));
    assert!(!sent[0].1.contains(PASSWORD));
    assert!(drain("l-paused").is_empty());
    assert!(drain("l-b").is_empty());

    service.login(false).await;
    let sent = wait_capture("l-a", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("event=admin_login_failed"));
    assert!(sent[0].1.contains("outcome=failed"));
    assert!(sent[0].1.contains("subject=-"));
    assert!(!sent[0].1.contains(PASSWORD));

    // BuckyOS app login listener uses the same global setting.
    use skv_server::account::AppLoginListener;
    let listener = crate::admin_api::login::LoginAudit::new(service.storage.clone());
    listener
        .on_app_login(Some("bucky-owner"), Some("192.0.2.77".parse().unwrap()))
        .await;
    let sent = wait_capture("l-a", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("event=admin_login_succeeded"));
    assert!(sent[0].1.contains("subject=bucky-owner"));
    assert!(sent[0].1.contains("source_ip=192.0.2.77"));
    listener.on_app_login(None, None).await;
    let sent = wait_capture("l-a", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("event=admin_login_failed"));
    assert!(sent[0].1.contains("subject=-"));

    // Disabled setting suppresses notifications; delivery failures stay contained.
    let disabled = admin_patch_raw(&service, &pair, path, json!({"notify_on_login": false})).await;
    assert_eq!(disabled.status(), StatusCode::OK);
    let disabled: Value = disabled.json().await.unwrap();
    assert_eq!(disabled["notify_channels"], json!(["l-a", "l-paused"]));
    drain("l-a");
    service.login(true).await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(drain("l-a").is_empty());

    let failing = admin_patch_raw(
        &service,
        &pair,
        path,
        json!({"notify_on_login": true, "notify_channels": ["l-fail"]}),
    )
    .await;
    assert_eq!(failing.status(), StatusCode::OK);
    service.login(true).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if alarm_manager(&service)
            .recent_failures()
            .iter()
            .any(|delivery| {
                delivery.name == channel("l-fail")
                    && delivery.outcome == DeliveryOutcome::Failed(AlarmSendError::Rejected)
            })
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "missing failed login delivery");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let last = admin_patch_raw(
        &service,
        &pair,
        path,
        json!({"notify_on_login": false, "notify_channels": ["l-b"]}),
    )
    .await;
    assert_eq!(last.status(), StatusCode::OK);

    let dir = service.dir.clone();
    service.stop().await;
    let restarted = Service::start_in(dir, 60, true, false).await;
    let pair = restarted.login(true).await;
    let setting: Value = admin_get_raw(&restarted, &pair, path)
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(setting, json!({"notify_on_login": false, "notify_channels": ["l-b"]}));
}
