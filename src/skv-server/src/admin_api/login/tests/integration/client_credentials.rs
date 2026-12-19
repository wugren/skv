use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Response;
use serde_json::{Value, json};

use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};

use super::*;
use crate::{
    client_credentials,
    key_management::{KeyAlgorithm, KeyId, KeyInfo, NewManagedKeyMetadata},
    logging::{ClientId as LogClientId, EventKind, KeyId as LogKeyId, LogEntry, Outcome, ReasonCode, SigningMode},
};

mod grants;

const BASE: &str = "/api/admin/v1/client-credentials";
const KEY_HEX: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

async fn admin_get(service: &Service, pair: &Value, path: &str) -> Response {
    service
        .client
        .get(format!("{}{path}", service.url))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap()
}

async fn admin_post(service: &Service, pair: &Value, path: &str, body: Value) -> Response {
    service
        .client
        .post(format!("{}{path}", service.url))
        .bearer_auth(access(pair))
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn admin_patch(service: &Service, pair: &Value, path: &str, body: Value) -> Response {
    service
        .client
        .patch(format!("{}{path}", service.url))
        .bearer_auth(access(pair))
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn admin_delete(service: &Service, pair: &Value, path: &str) -> Response {
    service
        .client
        .delete(format!("{}{path}", service.url))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap()
}

async fn issue(service: &Service, pair: &Value, body: Value) -> Value {
    let response = admin_post(service, pair, BASE, body).await;
    let status = response.status();
    if status != StatusCode::OK {
        panic!("issue failed: {status}: {}", response.text().await.unwrap());
    }
    assert_eq!(response.headers()["cache-control"], "no-store");
    response.json().await.unwrap()
}

fn base_body(environment: &str, expires_at: Value) -> Value {
    json!({
        "label": "CI Runner · prod",
        "environment": environment,
        "expires_at": expires_at,
        "scopes": ["sign", "list_keys"],
        "allowed_keys": [KEY_HEX],
        "allowed_cidrs": ["10.24.8.0/24"],
        "device_id": "dev_fixture",
        "rate_limit": 600,
    })
}

fn client_id_bytes(value: &Value) -> [u8; 16] {
    let mut id = [0; 16];
    let text = value.as_str().unwrap();
    for (byte, pair) in id.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    id
}

async fn seed_usage(service: &Service, client_id: &Value) {
    let log = service.storage.logs.get().unwrap();
    let client_id = LogClientId(client_id_bytes(client_id));
    let key_id = LogKeyId(client_id_bytes(&json!(KEY_HEX)));
    for (occurred, outcome, reason) in [
        (1_000, Outcome::Success, None),
        (1_001, Outcome::Success, None),
        (1_002, Outcome::Denied, Some(ReasonCode::AccessDenied)),
    ] {
        log.add_log(LogEntry {
            occurred_at_ms: occurred,
            event_kind: EventKind::SignRequest,
            outcome,
            client_id: Some(client_id),
            source_ip: None,
            key_id: Some(key_id),
            duration_ms: Some(1),
            reason_code: reason,
            signing_mode: Some(SigningMode::Bound),
        })
        .await
        .unwrap();
    }
}

async fn verifies(service: &Service, token: &str, key: KeyId) -> bool {
    let (id, secret) = client_credentials::parse_token(token).unwrap();
    let manager = service
        .storage
        .credentials()
        .await
        .unwrap();
    let source = Some("10.24.8.5".parse().unwrap());
    let Ok(grant) = manager.verify_login(id, secret, source).await else {
        return false;
    };
    manager.check_sign_access(&grant, key).is_ok()
}

#[tokio::test]
async fn t001_issue_and_query() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;

    let first = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let token = first["token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("skv_ak_"));
    assert_eq!(first["environment"], "production");
    assert_eq!(first["status"], "active");
    assert_eq!(first["allowed_keys"], json!([KEY_HEX]));
    assert_eq!(first["allowed_cidrs"], json!(["10.24.8.0/24"]));
    assert_eq!(first["issued_by"], "admin");
    assert_ne!(first["ak_id"], first["client_id"]);
    assert!(first["ak_id"].as_str().unwrap().len() == 32);

    let mut second_body = base_body("staging", Value::Null);
    second_body["label"] = json!("Sandbox");
    second_body["allowed_keys"] = json!([]);
    second_body["allowed_cidrs"] = json!([]);
    second_body["device_id"] = Value::Null;
    second_body["rate_limit"] = Value::Null;
    let second = issue(&service, &pair, second_body).await;
    assert!(second["expires_at"].is_null());
    assert_eq!(second["status"], "active");
    assert_eq!(second["allowed_keys"], json!([]));

    seed_usage(&service, &first["client_id"]).await;

    let page: Value = admin_get(&service, &pair, &format!("{BASE}?limit=50"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(page["stats_available"], true);
    assert_eq!(page["summary"]["total"], 2);
    assert_eq!(page["summary"]["by_status"]["active"], 2);
    assert_eq!(page["summary"]["by_environment"]["production"], 1);
    assert_eq!(page["summary"]["by_environment"]["staging"], 1);
    assert_eq!(page["summary"]["without_expiry"], 1);
    let entries = page["credentials"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let first_entry = entries
        .iter()
        .find(|entry| entry["ak_id"] == first["ak_id"])
        .unwrap();
    assert_eq!(first_entry["signatures"], 2);
    assert_eq!(first_entry["denied"], 1);
    assert_eq!(first_entry["last_used_at_ms"], 1_002);
    let unused = entries
        .iter()
        .find(|entry| entry["ak_id"] == second["ak_id"])
        .unwrap();
    assert_eq!(unused["signatures"], 0);
    assert_eq!(unused["denied"], 0);
    assert!(unused["last_used_at_ms"].is_null());

    sqlx::query("ALTER TABLE skv_diagnostic_log_v1 RENAME TO skv_diagnostic_log_hidden")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    let unavailable: Value = admin_get(&service, &pair, &format!("{BASE}?limit=50"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(unavailable["stats_available"], false);
    assert!(unavailable["credentials"][0]["signatures"].is_null());
    assert!(unavailable["credentials"][0]["denied"].is_null());
    sqlx::query("ALTER TABLE skv_diagnostic_log_hidden RENAME TO skv_diagnostic_log_v1")
        .execute(&service.storage.pool)
        .await
        .unwrap();

    let filtered: Value = admin_get(
        &service,
        &pair,
        &format!("{BASE}?environment=production&source=10.24.8.0%2F24"),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(filtered["credentials"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["summary"]["total"], 2);

    let by_label: Value = admin_get(&service, &pair, &format!("{BASE}?label=runner"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(by_label["credentials"].as_array().unwrap().len(), 1);

    let by_status: Value = admin_get(&service, &pair, &format!("{BASE}?status=active"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(by_status["credentials"].as_array().unwrap().len(), 2);

    let one: Value = admin_get(&service, &pair, &format!("{BASE}?limit=1"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(one["credentials"].as_array().unwrap().len(), 1);
    let cursor = one["next_cursor"].as_str().unwrap();
    let rest: Value = admin_get(
        &service,
        &pair,
        &format!("{BASE}?limit=1&cursor={cursor}"),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(rest["credentials"].as_array().unwrap().len(), 1);
    assert!(rest["next_cursor"].is_null());

    let detail: Value = admin_get(
        &service,
        &pair,
        &format!("{BASE}/{}", first["ak_id"].as_str().unwrap()),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(detail["signatures"], 2);
    assert!(!detail.to_string().contains(&token));

    for (path, status) in [
        (format!("{BASE}/{}", "f".repeat(32)), StatusCode::NOT_FOUND),
        (format!("{BASE}/xyz"), StatusCode::BAD_REQUEST),
        (format!("{BASE}?environment=prod"), StatusCode::BAD_REQUEST),
        (format!("{BASE}?status=paused"), StatusCode::BAD_REQUEST),
        (format!("{BASE}?source=not-an-ip"), StatusCode::BAD_REQUEST),
        (format!("{BASE}?limit=0"), StatusCode::BAD_REQUEST),
        (format!("{BASE}?limit=201"), StatusCode::BAD_REQUEST),
        (format!("{BASE}?cursor=nope"), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(admin_get(&service, &pair, &path).await.status(), status);
    }
    assert_eq!(
        admin_get(&service, &pair, &format!("{BASE}?limit=200"))
            .await
            .status(),
        StatusCode::OK
    );

    for mut body in [
        json!({"label":" ", "environment":"production"}),
        json!({"label":"x", "environment":"prod"}),
        json!({"label":"x", "environment":"production", "expires_at": now_secs() - 1}),
        json!({"label":"x", "environment":"production", "scopes": ["admin"]}),
        json!({"label":"x", "environment":"production", "allowed_keys": ["nothex"]}),
        json!({"label":"x", "environment":"production", "allowed_cidrs": ["not-a-net"]}),
        json!({"label":"x", "environment":"production", "rate_limit": 0}),
        json!({"label":"x", "environment":"production", "unknown": true}),
    ] {
        if body.get("label") == Some(&json!(" ")) {
            body["label"] = json!(" \t ");
        }
        assert_eq!(
            admin_post(&service, &pair, BASE, body).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    let omitted = issue(
        &service,
        &pair,
        json!({"label": "Omitted keys", "environment": "development"}),
    )
    .await;
    assert_eq!(omitted["allowed_keys"], json!([]));
    assert_eq!(omitted["all_keys"], false);

    let service = Service::start_in(
        Arc::new(tempfile::tempdir().unwrap()),
        8,
        true,
        false,
    )
    .await;
    let pair = service.login(true).await;
    assert_eq!(
        admin_get(&service, &pair, BASE).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        admin_post(
            &service,
            &pair,
            BASE,
            json!({"label":"x","environment":"production"}),
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn t002_expiry_and_state() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let key = KeyId::parse_hex(KEY_HEX).unwrap();

    let short = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 1)),
    )
    .await;
    let short_id = short["ak_id"].as_str().unwrap().to_owned();
    let short_token = short["token"].as_str().unwrap().to_owned();
    tokio::time::sleep(Duration::from_millis(1_200)).await;

    let expired: Value = admin_get(&service, &pair, &format!("{BASE}/{short_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(expired["status"], "expired");
    assert_eq!(expired["expired"], true);
    assert!(!verifies(&service, &short_token, key).await);

    let enable_route = format!("{BASE}/{short_id}/enable");
    let disable_route = format!("{BASE}/{short_id}/disable");
    assert_eq!(
        admin_post(&service, &pair, &enable_route, json!({})).await.status(),
        StatusCode::CONFLICT
    );

    let disabled: Value = admin_post(&service, &pair, &disable_route, json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(
        disabled["status"], "expired",
        "an expired credential remains expired after disabling"
    );
    assert!(!verifies(&service, &short_token, key).await);
    let restored: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{short_id}"),
        json!({"expires_at": now_secs() + 3_600}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(
        restored["status"], "disabled",
        "extending expiry must not re-enable a disabled credential"
    );
    assert!(
        !verifies(&service, &short_token, key).await,
        "a disabled credential stays disabled after expiry restoration"
    );
    let enabled: Value = admin_post(&service, &pair, &enable_route, json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(enabled["status"], "active");
    assert!(
        verifies(&service, &short_token, key).await,
        "expired but not revoked credentials can be restored"
    );

    assert_eq!(
        admin_post(&service, &pair, &disable_route, json!({})).await.status(),
        StatusCode::OK
    );
    assert!(!verifies(&service, &short_token, key).await);
    assert_eq!(
        admin_post(&service, &pair, &enable_route, json!({})).await.status(),
        StatusCode::OK
    );
    assert!(verifies(&service, &short_token, key).await);

    assert_eq!(
        admin_patch(&service, &pair, &format!("{BASE}/{short_id}"), json!({}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        admin_patch(
            &service,
            &pair,
            &format!("{BASE}/{short_id}"),
            json!({"expires_at": now_secs() - 1}),
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let never: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{short_id}"),
        json!({"expires_at": null}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(never["expires_at"].is_null());

    let revoke_route = format!("{BASE}/{short_id}/revoke");
    let revoked: Value = admin_post(&service, &pair, &revoke_route, json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(revoked["status"], "revoked");
    assert!(!verifies(&service, &short_token, key).await);
    assert_eq!(
        admin_patch(
            &service,
            &pair,
            &format!("{BASE}/{short_id}"),
            json!({"expires_at": now_secs() + 60}),
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    for path in [
        enable_route.clone(),
        format!("{BASE}/{short_id}/rotate"),
    ] {
        assert_eq!(
            admin_post(&service, &pair, &path, json!({})).await.status(),
            StatusCode::CONFLICT
        );
    }
    assert_eq!(
        admin_post(&service, &pair, &revoke_route, json!({})).await.status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn t003_rotation_and_consistency() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let key = KeyId::parse_hex(KEY_HEX).unwrap();

    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap().to_owned();
    let old_token = issued["token"].as_str().unwrap().to_owned();
    let rotate_route = format!("{BASE}/{ak_id}/rotate");

    let rotated: Value = admin_post(&service, &pair, &rotate_route, json!({}))
        .await
        .json()
        .await
        .unwrap();
    let rotated_token = rotated["token"].as_str().unwrap().to_owned();
    assert_ne!(old_token, rotated_token);
    assert_eq!(rotated["ak_id"], ak_id);
    assert_eq!(rotated["environment"], "production");
    assert!(!verifies(&service, &old_token, key).await);
    assert!(verifies(&service, &rotated_token, key).await);

    sqlx::query(
        "CREATE TRIGGER fail_rotate BEFORE UPDATE ON skv_client_credentials
         BEGIN SELECT RAISE(ABORT, 'fixture write error'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(
        admin_post(&service, &pair, &rotate_route, json!({})).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    sqlx::query("DROP TRIGGER fail_rotate")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    assert!(
        verifies(&service, &rotated_token, key).await,
        "failed rotation keeps the previous secret"
    );

    sqlx::query(
        "CREATE TRIGGER fail_audit BEFORE INSERT ON main.skv_audit_events
         BEGIN SELECT RAISE(ABORT, 'fixture audit error'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let response = admin_post(&service, &pair, &format!("{BASE}/{ak_id}/disable"), json!({}))
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let completed: Value = response.json().await.unwrap();
    assert_eq!(completed["operation_completed"], true);
    assert_eq!(completed["ak_id"], ak_id);
    sqlx::query("DROP TRIGGER fail_audit")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    let disabled: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(disabled["status"], "disabled");
    assert!(!verifies(&service, &rotated_token, key).await);
    assert_eq!(
        admin_post(&service, &pair, &format!("{BASE}/{ak_id}/enable"), json!({}))
            .await
            .status(),
        StatusCode::OK
    );
    assert!(verifies(&service, &rotated_token, key).await);

    let (left, right) = tokio::join!(
        admin_post(&service, &pair, &rotate_route, json!({})),
        admin_post(&service, &pair, &rotate_route, json!({})),
    );
    assert_eq!(left.status(), StatusCode::OK);
    assert_eq!(right.status(), StatusCode::OK);
    let left: Value = left.json().await.unwrap();
    let right: Value = right.json().await.unwrap();
    let left = left["token"].as_str().unwrap();
    let right = right["token"].as_str().unwrap();
    assert_ne!(left, right);
    assert!(!verifies(&service, &rotated_token, key).await);
    let accepted = [
        verifies(&service, left, key).await,
        verifies(&service, right, key).await,
    ];
    assert_eq!(accepted.iter().filter(|value| **value).count(), 1);

    let current = if accepted[0] { left } else { right };
    let mut newest = current.to_owned();
    for _ in 0..2 {
        let response: Value = admin_post(&service, &pair, &rotate_route, json!({}))
            .await
            .json()
            .await
            .unwrap();
        newest = response["token"].as_str().unwrap().to_owned();
    }
    assert!(verifies(&service, &newest, key).await);

    let rows: Vec<(String, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT actor, action, object, source FROM main.skv_audit_events",
    )
    .fetch_all(&service.storage.pool)
    .await
    .unwrap();
    let audit = format!("{rows:?}");
    assert!(rows.iter().any(|row| row.1 == "credential_rotated"));
    assert!(!audit.contains(&newest));
    assert!(!audit.contains(&old_token));

    let dir = service.dir.clone();
    service.stop().await;
    let service = Service::start_in(dir, 20, true, false).await;
    let pair = service.login(true).await;
    let detail: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["environment"], "production");
    assert_eq!(detail["allowed_keys"], json!([KEY_HEX]));
    assert_eq!(detail["allowed_cidrs"], json!(["10.24.8.0/24"]));
    assert!(detail["expires_at"].as_i64().unwrap() > now_secs());
    assert!(verifies(&service, &newest, key).await);
    assert!(!verifies(&service, &old_token, key).await);
}

#[tokio::test]
async fn t004_access_boundary() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap();
    let client_token = issued["token"].as_str().unwrap();

    let expired = encode(
        &Header::new(Algorithm::EdDSA),
        &json!({"sub":"skv-server-admin","iat":1,"exp":901,"data":{"subject":"admin","nonce":"demo"}}),
        &EncodingKey::from_ed_der(&der()),
    )
    .unwrap();

    let routes = [
        ("GET", format!("{BASE}")),
        ("POST", format!("{BASE}")),
        ("GET", format!("{BASE}/{ak_id}")),
        ("PATCH", format!("{BASE}/{ak_id}")),
        ("POST", format!("{BASE}/{ak_id}/enable")),
        ("POST", format!("{BASE}/{ak_id}/disable")),
        ("POST", format!("{BASE}/{ak_id}/rotate")),
        ("POST", format!("{BASE}/{ak_id}/revoke")),
    ];
    for (method, path) in &routes {
        for token in [None, Some("invalid-token"), Some(expired.as_str())] {
            let mut request = match *method {
                "GET" => service.client.get(format!("{}{path}", service.url)),
                "PATCH" => service
                    .client
                    .patch(format!("{}{path}", service.url))
                    .json(&json!({"expires_at": null})),
                _ => service
                    .client
                    .post(format!("{}{path}", service.url))
                    .json(&json!({"label":"blocked","environment":"production"})),
            };
            if let Some(token) = token {
                request = request.bearer_auth(token);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            let body: Value = response.json().await.unwrap();
            assert_eq!(body, json!({"error": "Unauthorized"}));
        }
    }

    let refresh = pair["refresh_session"].as_str().unwrap();
    for token in [refresh, client_token] {
        for (method, path) in &routes {
            let request = match *method {
                "GET" => service.client.get(format!("{}{path}", service.url)),
                "PATCH" => service
                    .client
                    .patch(format!("{}{path}", service.url))
                    .json(&json!({"expires_at": null})),
                _ => service
                    .client
                    .post(format!("{}{path}", service.url))
                    .json(&json!({"label":"blocked","environment":"production"})),
            };
            assert_eq!(
                request.bearer_auth(token).send().await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
        }
    }

    let list: Value = admin_get(&service, &pair, BASE).await.json().await.unwrap();
    assert_eq!(list["credentials"].as_array().unwrap().len(), 1);
    assert!(!list.to_string().contains(client_token));
}

#[tokio::test]
async fn fix025_deadline_while_waiting_for_connection() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    let manager = service.storage.credentials().await.unwrap();
    let pool = &service.storage.pool;
    // Keep the request pending between HTTP validation and BEGIN IMMEDIATE.
    let mut held = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        held.push(pool.acquire().await.unwrap());
    }
    let deadline = now_secs() + 2;
    let response = admin_post(&service, &pair, BASE, base_body("production", json!(deadline)));
    tokio::pin!(response);
    let release = async move {
        while now_secs() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(held);
    };
    tokio::select! {
        early = &mut response => panic!("request did not wait: {}", early.status()),
        _ = release => {}
    }
    assert_eq!(response.await.status(), StatusCode::BAD_REQUEST);
    assert!(manager.list(None).await.unwrap().is_empty());
    let log = service.storage.audit.get().unwrap();
    assert!(log.query(AuditQuery {
        actor: None, action: Some(AuditAction::CredentialIssued), before_seq: None, limit: 10,
    }).await.unwrap().entries.is_empty());
}


#[tokio::test]
async fn t005_sign_unbound_scope_issue_query_and_rotation() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;

    let mut body = base_body("production", Value::Null);
    body["scopes"] = json!(["sign", "sign_unbound"]);
    let issued = issue(&service, &pair, body).await;
    assert_eq!(issued["scopes"], json!(["sign", "sign_unbound"]));
    let ak_id = issued["ak_id"].as_str().unwrap();
    let detail: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["scopes"], json!(["sign", "sign_unbound"]));

    let default = issue(
        &service,
        &pair,
        json!({"label": "default scopes", "environment": "development"}),
    )
    .await;
    assert_eq!(default["scopes"], json!(["sign"]));

    let rotated = admin_post(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}/rotate"),
        json!({}),
    )
    .await;
    assert_eq!(rotated.status(), StatusCode::OK);
    let rotated: Value = rotated.json().await.unwrap();
    assert_eq!(rotated["scopes"], json!(["sign", "sign_unbound"]));

    for scopes in [
        json!(["sign_unbound"]),
        json!(["sign", "sign_unbound", "unknown"]),
    ] {
        let mut invalid = base_body("production", Value::Null);
        invalid["scopes"] = scopes;
        assert_eq!(
            admin_post(&service, &pair, BASE, invalid).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    let console = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/console/clients.js"))
        .unwrap();
    assert!(console.contains("sign_unbound: '未绑定签名'"));
    assert!(console.contains("name=\"scopes\""));
    assert!(console.contains("value=\"${value}\""));
}


fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

struct TestHostKey {
    key: Ed25519SigningKey,
}

impl TestHostKey {
    fn new(seed: u8) -> Self {
        Self {
            key: Ed25519SigningKey::from_bytes(&[seed; 32]),
        }
    }

    fn blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        ssh_string(&mut out, b"ssh-ed25519");
        ssh_string(&mut out, self.key.verifying_key().as_bytes());
        out
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let signature = self.key.sign(data);
        ssh_string(&mut out, b"ssh-ed25519");
        ssh_string(&mut out, &signature.to_bytes());
        out
    }
}

fn login_data(
    session_id: &[u8],
    username: &str,
    key: &KeyInfo,
    host_key: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    ssh_string(&mut out, session_id);
    out.push(50);
    ssh_string(&mut out, username.as_bytes());
    ssh_string(&mut out, b"ssh-connection");
    ssh_string(
        &mut out,
        if host_key.is_some() {
            b"publickey-hostbound-v00@openssh.com"
        } else {
            b"publickey"
        },
    );
    out.push(1);
    ssh_string(&mut out, key.algorithm.name().as_bytes());
    ssh_string(&mut out, &key.public_key);
    if let Some(host_key) = host_key {
        ssh_string(&mut out, host_key);
    }
    out
}

async fn agent_get_keys(service: &Service, token: &str) -> (StatusCode, Value) {
    let response = service
        .client
        .get(format!("{}/api/agent/v1/keys", service.url))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn agent_post(
    service: &Service,
    path: &str,
    token: &str,
    body: &Value,
) -> (StatusCode, Value) {
    let response = service
        .client
        .post(format!("{}{path}", service.url))
        .bearer_auth(token)
        .json(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn create_agent_binding(
    service: &Service,
    token: &str,
    host: &TestHostKey,
    session: &[u8],
) -> String {
    let signature = host.sign(session);
    let body = json!({
        "host_key_blob": b64url(&host.blob()),
        "ssh_session_id": b64url(session),
        "host_signature": b64url(&signature),
        "is_forwarding": false,
    });
    let (status, value) = agent_post(service, "/api/agent/v1/bindings", token, &body).await;
    assert_eq!(status, StatusCode::OK, "binding failed: {value}");
    value["result"]["binding_id"].as_str().unwrap().to_owned()
}

async fn sign_with_binding(
    service: &Service,
    token: &str,
    binding_id: &str,
    key: &KeyInfo,
    session: &[u8],
    username: &str,
) -> (StatusCode, Value) {
    let data = login_data(session, username, key, None);
    let body = json!({
        "binding_id": binding_id,
        "public_key_blob": b64url(&key.public_key),
        "data": b64url(&data),
        "flags": 0,
    });
    agent_post(service, "/api/agent/v1/sign", token, &body).await
}

#[tokio::test]
async fn edit_t001_full_edit_success() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap().to_owned();
    let token = issued["token"].as_str().unwrap().to_owned();
    let client_id = issued["client_id"].clone();
    let issued_at = issued["issued_at"].clone();
    let key2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let new_expiry = now_secs() + 7_200;

    let response = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}"),
        json!({
            "label": "Renamed Runner",
            "environment": "staging",
            "expires_at": new_expiry,
            "scopes": ["sign", "read_pubkey"],
            "allowed_keys": [key2],
            "allowed_cidrs": ["192.0.2.0/24", "198.51.100.7/32", "10.24.8.0/24"],
            "device_id": "dev_updated",
            "rate_limit": 120,
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let updated: Value = response.json().await.unwrap();
    assert!(updated.get("token").is_none());
    assert_eq!(updated["ak_id"], ak_id);
    assert_eq!(updated["client_id"], client_id);
    assert_eq!(updated["issued_at"], issued_at);
    assert_eq!(updated["label"], "Renamed Runner");
    assert_eq!(updated["environment"], "staging");
    assert_eq!(updated["expires_at"], new_expiry);
    assert_eq!(updated["scopes"], json!(["sign", "read_pubkey"]));
    assert_eq!(updated["allowed_keys"], json!([key2]));
    assert_eq!(updated["all_keys"], false);
    assert_eq!(updated["allowed_cidrs"], json!(["192.0.2.0/24", "198.51.100.7/32", "10.24.8.0/24"]));
    assert_eq!(updated["device_id"], "dev_updated");
    assert_eq!(updated["rate_limit"], 120);
    assert_eq!(updated["status"], "active");

    let detail: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    for field in [
        "label",
        "environment",
        "expires_at",
        "scopes",
        "allowed_keys",
        "allowed_cidrs",
        "device_id",
        "rate_limit",
        "status",
    ] {
        assert_eq!(detail[field], updated[field], "detail mismatch for {field}");
    }
    let list: Value = admin_get(&service, &pair, BASE).await.json().await.unwrap();
    let listed = &list["credentials"][0];
    assert_eq!(listed["label"], "Renamed Runner");
    assert_eq!(listed["environment"], "staging");
    assert_eq!(listed["allowed_keys"], json!([key2]));
    assert_eq!(listed["allowed_cidrs"], json!(["192.0.2.0/24", "198.51.100.7/32", "10.24.8.0/24"]));

    assert!(verifies(&service, &token, KeyId::parse_hex(key2).unwrap()).await);
    assert!(!verifies(&service, &token, KeyId::parse_hex(KEY_HEX).unwrap()).await);
}

#[tokio::test]
async fn edit_t002_partial_and_clear() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap();

    let cleared: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}"),
        json!({"device_id": null, "rate_limit": null}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(cleared["device_id"].is_null());
    assert!(cleared["rate_limit"].is_null());
    assert_eq!(cleared["label"], issued["label"]);
    assert_eq!(cleared["environment"], issued["environment"]);
    assert_eq!(cleared["expires_at"], issued["expires_at"]);
    assert_eq!(cleared["scopes"], issued["scopes"]);
    assert_eq!(cleared["allowed_keys"], issued["allowed_keys"]);
    assert_eq!(cleared["allowed_cidrs"], issued["allowed_cidrs"]);

    let emptied: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}"),
        json!({"allowed_keys": [], "allowed_cidrs": []}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(emptied["allowed_keys"], json!([]));
    assert_eq!(emptied["allowed_cidrs"], json!([]));
    assert_eq!(emptied["label"], issued["label"]);
    assert_eq!(emptied["expires_at"], issued["expires_at"]);
    assert!(emptied["device_id"].is_null());
    assert!(emptied["rate_limit"].is_null());

    let never: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}"),
        json!({"expires_at": null}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(never["expires_at"].is_null());
    assert_eq!(never["label"], issued["label"]);
    assert_eq!(never["environment"], issued["environment"]);
    assert_eq!(never["scopes"], issued["scopes"]);
    assert_eq!(never["allowed_keys"], json!([]));
    assert_eq!(never["allowed_cidrs"], json!([]));

    let partial: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}"),
        json!({"label": "Only Label"}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(partial["label"], "Only Label");
    assert_eq!(partial["environment"], issued["environment"]);
    assert!(partial["expires_at"].is_null());
    assert_eq!(partial["scopes"], issued["scopes"]);
    assert_eq!(partial["allowed_keys"], json!([]));
    assert_eq!(partial["allowed_cidrs"], json!([]));
    assert!(partial["device_id"].is_null());
    assert!(partial["rate_limit"].is_null());
}

#[tokio::test]
async fn edit_t003_invalid_inputs() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap();
    let id_bytes = client_id_bytes(&issued["ak_id"]);
    let before: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    let revision_before: i64 = sqlx::query_scalar(
        "SELECT auth_revision FROM main.skv_client_credentials WHERE ak_id = ?",
    )
    .bind(id_bytes.as_slice())
    .fetch_one(&service.storage.pool)
    .await
    .unwrap();
    let audit_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM main.skv_audit_events")
        .fetch_one(&service.storage.pool)
        .await
        .unwrap();

    let too_long = "x".repeat(201);
    let bad_bodies = vec![
        json!({}),
        json!({"label": null}),
        json!({"label": ""}),
        json!({"label": "   "}),
        json!({"label": too_long}),
        json!({"label": "bad\nname"}),
        json!({"environment": "qa"}),
        json!({"environment": null}),
        json!({"scopes": ["admin"]}),
        json!({"scopes": ["sign_unbound"]}),
        json!({"scopes": ["sign", "unknown"]}),
        json!({"scopes": null}),
        json!({"allowed_keys": ["not-a-key"]}),
        json!({"allowed_keys": null}),
        json!({"allowed_cidrs": ["10.0.0.0/33"]}),
        json!({"allowed_cidrs": ["bad"]}),
        json!({"allowed_cidrs": null}),
        json!({"device_id": ""}),
        json!({"device_id": "   "}),
        json!({"rate_limit": 0}),
        json!({"expires_at": now_secs() - 1}),
        json!({"unknown": true}),
        json!({"rate_limit": "600"}),
    ];
    for body in bad_bodies {
        let response = admin_patch(&service, &pair, &format!("{BASE}/{ak_id}"), body.clone()).await;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for body {body}"
        );
    }

    let after: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(after, before);
    let revision_after: i64 = sqlx::query_scalar(
        "SELECT auth_revision FROM main.skv_client_credentials WHERE ak_id = ?",
    )
    .bind(id_bytes.as_slice())
    .fetch_one(&service.storage.pool)
    .await
    .unwrap();
    let audit_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM main.skv_audit_events")
        .fetch_one(&service.storage.pool)
        .await
        .unwrap();
    assert_eq!(revision_after, revision_before);
    assert_eq!(audit_after, audit_before);
}

#[tokio::test]
async fn edit_t004_auth_and_state_boundaries() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let key = KeyId::parse_hex(KEY_HEX).unwrap();

    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap().to_owned();
    let path = format!("{BASE}/{ak_id}");

    let response = service
        .client
        .patch(format!("{}{path}", service.url))
        .json(&json!({"label": "no auth"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = service
        .client
        .patch(format!("{}{path}", service.url))
        .bearer_auth("invalid-token")
        .json(&json!({"label": "bad auth"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let unknown = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        admin_patch(&service, &pair, &format!("{BASE}/{unknown}"), json!({"label": "x"}))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let revoked = issue(
        &service,
        &pair,
        json!({"label": "revoked target", "environment": "production", "expires_at": now_secs() + 3_600, "scopes": ["sign"], "allowed_keys": [KEY_HEX]}),
    )
    .await;
    let revoked_id = revoked["ak_id"].as_str().unwrap();
    assert_eq!(
        admin_post(&service, &pair, &format!("{BASE}/{revoked_id}/revoke"), json!({}))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        admin_patch(
            &service,
            &pair,
            &format!("{BASE}/{revoked_id}"),
            json!({"label": "should not apply"}),
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );
    let revoked_detail: Value = admin_get(&service, &pair, &format!("{BASE}/{revoked_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(revoked_detail["label"], "revoked target");
    assert_eq!(revoked_detail["status"], "revoked");

    let disabled = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let disabled_id = disabled["ak_id"].as_str().unwrap().to_owned();
    let disabled_token = disabled["token"].as_str().unwrap().to_owned();
    assert_eq!(
        admin_post(&service, &pair, &format!("{BASE}/{disabled_id}/disable"), json!({}))
            .await
            .status(),
        StatusCode::OK
    );
    let edited_disabled: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{disabled_id}"),
        json!({
            "label": "Disabled Edited",
            "environment": "staging",
            "scopes": ["sign", "read_pubkey"],
        }),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(edited_disabled["status"], "disabled");
    assert_eq!(edited_disabled["label"], "Disabled Edited");
    assert_eq!(edited_disabled["environment"], "staging");
    assert_eq!(edited_disabled["scopes"], json!(["sign", "read_pubkey"]));
    assert!(!verifies(&service, &disabled_token, key).await);

    let expiring = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 2)),
    )
    .await;
    let expiring_id = expiring["ak_id"].as_str().unwrap().to_owned();
    let expiring_token = expiring["token"].as_str().unwrap().to_owned();

    let dormant = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 2)),
    )
    .await;
    let dormant_id = dormant["ak_id"].as_str().unwrap().to_owned();
    let dormant_token = dormant["token"].as_str().unwrap().to_owned();
    assert_eq!(
        admin_post(&service, &pair, &format!("{BASE}/{dormant_id}/disable"), json!({}))
            .await
            .status(),
        StatusCode::OK
    );

    tokio::time::sleep(Duration::from_millis(2_300)).await;
    let expired: Value = admin_get(&service, &pair, &format!("{BASE}/{expiring_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(expired["status"], "expired");

    let restored: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{expiring_id}"),
        json!({"expires_at": now_secs() + 3_600, "label": "Restored"}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(restored["status"], "active");
    assert_eq!(restored["label"], "Restored");
    assert!(verifies(&service, &expiring_token, key).await);

    let restored_disabled: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{dormant_id}"),
        json!({"expires_at": now_secs() + 3_600}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(restored_disabled["status"], "disabled");
    assert!(!verifies(&service, &dormant_token, key).await);

    let detail: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["label"], issued["label"]);
}

#[tokio::test]
async fn edit_t005_immediate_effect_and_binding_invalidation() {
    let service = Service::start_with_keys(20, true).await;
    let pair = service.login(true).await;
    let key = {
        let keys = service.keys();
        let mut store = keys.lock().unwrap();
        store
            .create_managed_key(
                KeyAlgorithm::Ed25519,
                NewManagedKeyMetadata {
                    comment: Some("edit flow".to_owned()),
                    purpose: None,
                    expires: None,
                },
            )
            .unwrap()
    };
    let key_hex = key.id.to_hex();
    let issued = issue(
        &service,
        &pair,
        json!({
            "label": "Agent edit credential",
            "environment": "development",
            "expires_at": now_secs() + 3_600,
            "scopes": ["sign", "list_keys"],
            "allowed_keys": [key_hex.clone()],
            "allowed_cidrs": [],
            "device_id": "dev_agent",
            "rate_limit": 600,
        }),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap().to_owned();
    let token = issued["token"].as_str().unwrap().to_owned();
    let edit_path = format!("{BASE}/{ak_id}");

    let (status, value) = agent_get_keys(&service, &token).await;
    assert_eq!(status, StatusCode::OK, "keys failed: {value}");
    assert!(value["result"]["keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["key_id"].as_str() == Some(key_hex.as_str())));

    assert_eq!(
        admin_patch(&service, &pair, &edit_path, json!({"scopes": ["sign"]}))
            .await
            .status(),
        StatusCode::OK
    );
    let (status, value) = agent_get_keys(&service, &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    assert_eq!(
        admin_patch(&service, &pair, &edit_path, json!({"scopes": ["sign", "list_keys"]}))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(agent_get_keys(&service, &token).await.0, StatusCode::OK);

    let host = TestHostKey::new(37);
    let session = b"edit-flow-session";
    let binding1 = create_agent_binding(&service, &token, &host, session).await;
    let (status, value) =
        sign_with_binding(&service, &token, &binding1, &key, session, "alice").await;
    assert_eq!(status, StatusCode::OK, "initial sign failed: {value}");

    assert_eq!(
        admin_patch(&service, &pair, &edit_path, json!({"label": "Agent edit credential v2"}))
            .await
            .status(),
        StatusCode::OK
    );
    let (status, value) =
        sign_with_binding(&service, &token, &binding1, &key, session, "alice").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");
    let binding2 = create_agent_binding(&service, &token, &host, session).await;
    assert_eq!(
        sign_with_binding(&service, &token, &binding2, &key, session, "bob").await.0,
        StatusCode::OK
    );

    assert_eq!(
        admin_patch(&service, &pair, &edit_path, json!({"allowed_keys": []}))
            .await
            .status(),
        StatusCode::OK
    );
    let binding3 = create_agent_binding(&service, &token, &host, session).await;
    let (status, value) =
        sign_with_binding(&service, &token, &binding3, &key, session, "carol").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    assert_eq!(
        admin_patch(
            &service,
            &pair,
            &edit_path,
            json!({"allowed_keys": [key_hex.clone()]}),
        )
        .await
        .status(),
        StatusCode::OK
    );
    let binding4 = create_agent_binding(&service, &token, &host, session).await;
    assert_eq!(
        sign_with_binding(&service, &token, &binding4, &key, session, "dave").await.0,
        StatusCode::OK
    );

    assert_eq!(
        admin_patch(&service, &pair, &edit_path, json!({"allowed_cidrs": ["192.0.2.0/24"]}))
            .await
            .status(),
        StatusCode::OK
    );
    let (status, value) = agent_get_keys(&service, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "source denial: {value}");
    assert_eq!(value["error"]["code"], "AUTH_FAILED");
    assert_eq!(
        admin_patch(&service, &pair, &edit_path, json!({"allowed_cidrs": []}))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(agent_get_keys(&service, &token).await.0, StatusCode::OK);

    assert_eq!(
        admin_patch(&service, &pair, &edit_path, json!({"scopes": ["list_keys"]}))
            .await
            .status(),
        StatusCode::OK
    );
    let signature = host.sign(session);
    let bind_body = json!({
        "host_key_blob": b64url(&host.blob()),
        "ssh_session_id": b64url(session),
        "host_signature": b64url(&signature),
        "is_forwarding": false,
    });
    let (status, value) =
        agent_post(&service, "/api/agent/v1/bindings", &token, &bind_body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");
}

#[tokio::test]
async fn edit_t006_audit_and_failure() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap().to_owned();

    let response = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}"),
        json!({"label": "audited label", "device_id": "dev_audit"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT actor, action, object FROM main.skv_audit_events WHERE action = 'client_policy_changed'",
    )
    .fetch_all(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "admin:admin");
    assert_eq!(rows[0].1, "client_policy_changed");
    let object = format!(
        "credential:{}",
        URL_SAFE_NO_PAD.encode(client_id_bytes(&issued["ak_id"]))
    );
    assert_eq!(rows[0].2, object);

    sqlx::query(
        "CREATE TRIGGER fail_edit_audit BEFORE INSERT ON main.skv_audit_events
         BEGIN SELECT RAISE(ABORT, 'fixture audit error'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let response = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}"),
        json!({"label": "audit failed but applied"}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let completed: Value = response.json().await.unwrap();
    assert_eq!(completed["operation_completed"], true);
    assert_eq!(completed["ak_id"], ak_id);
    assert!(completed.get("token").is_none());
    sqlx::query("DROP TRIGGER fail_edit_audit")
        .execute(&service.storage.pool)
        .await
        .unwrap();

    let detail: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(detail["label"], "audit failed but applied");
    assert_eq!(detail["device_id"], "dev_audit");
    assert_eq!(detail["status"], "active");
}

#[tokio::test]
async fn edit_t007_old_expiry_removed_and_history() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap().to_owned();
    let before: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();

    let old = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}/expiry"),
        json!({"expires_at": null}),
    )
    .await;
    assert_eq!(old.status(), StatusCode::NOT_FOUND);
    let after: Value = admin_get(&service, &pair, &format!("{BASE}/{ak_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(after, before);
    let expiry_events: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM main.skv_audit_events WHERE action = 'client_expiry_changed'",
    )
    .fetch_one(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(expiry_events, 0);

    let edited: Value = admin_patch(
        &service,
        &pair,
        &format!("{BASE}/{ak_id}"),
        json!({"expires_at": null}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(edited["expires_at"].is_null());
    assert_eq!(edited["status"], "active");

    let object = format!(
        "credential:{}",
        URL_SAFE_NO_PAD.encode(client_id_bytes(&issued["ak_id"]))
    );
    sqlx::query(
        "INSERT INTO main.skv_audit_events (recorded_at_ms, actor, action, object, source)
         VALUES (?, ?, ?, ?, NULL)",
    )
    .bind(1_i64)
    .bind("admin:admin")
    .bind("client_expiry_changed")
    .bind(&object)
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let response = service
        .client
        .get(format!(
            "{}/api/admin/v1/audit-events?limit=10&action=client_expiry_changed",
            service.url
        ))
        .bearer_auth(access(&pair))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = response.json().await.unwrap();
    let entries = value["entries"].as_array().unwrap();
    assert!(entries.iter().any(|entry| entry["action"] == "client_expiry_changed"));
}

#[tokio::test]
async fn edit_t008_console_edit_contract() {
    let console =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/console/clients.js"))
            .unwrap();
    assert!(console.contains("编辑参数"));
    assert!(console.contains("data-action=\"edit\""));
    assert!(!console.contains("data-action=\"expiry\""));
    assert!(!console.contains("修改有效期"));
    assert!(console.contains("function edit(c, reload)"));
    assert!(console.contains("method: 'PATCH'"));
    assert!(console.contains("${path}/${encodeURIComponent(c.ak_id)}"));
    assert!(console.contains("panel.querySelector('[name=\"label\"]').value = c.label"));
    assert!(console.contains("panel.querySelector('[name=\"environment\"]').value = c.environment"));
    assert!(console.contains("panel.querySelector('[name=\"allowed_keys\"]').value"));
    assert!(console.contains("panel.querySelector('[name=\"allowed_cidrs\"]').value"));
    assert!(console.contains("panel.querySelector('[name=\"device_id\"]').value"));
    assert!(console.contains("panel.querySelector('[name=\"rate_limit\"]').value"));
    assert!(console.contains("c.expires_at == null ? 'never' : 'at'"));
    assert!(console.contains("bindKeyPicker(panel)"));
    assert!(console.contains("c.status === 'revoked'"));
    let edit_start = console.find("function edit(c, reload)").unwrap();
    let edit_end = console[edit_start..].find("\nfunction change(").unwrap() + edit_start;
    assert!(!console[edit_start..edit_end].contains("showToken"));
}



#[tokio::test]
async fn delete_t001_delete_success() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    let key = KeyId::parse_hex(KEY_HEX).unwrap();
    let issued = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap().to_owned();
    let token = issued["token"].as_str().unwrap().to_owned();

    let response = admin_delete(&service, &pair, &format!("{BASE}/{ak_id}")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body, json!({"deleted": true, "ak_id": ak_id}));
    assert!(body.get("token").is_none());

    let detail = admin_get(&service, &pair, &format!("{BASE}/{ak_id}")).await;
    assert_eq!(detail.status(), StatusCode::NOT_FOUND);
    let list: Value = admin_get(&service, &pair, BASE).await.json().await.unwrap();
    assert!(list["credentials"].as_array().unwrap().is_empty());
    assert!(!verifies(&service, &token, key).await);

    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT actor, action, object FROM main.skv_audit_events WHERE action = 'credential_deleted'",
    )
    .fetch_all(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "admin:admin");
    assert_eq!(rows[0].1, "credential_deleted");
    let object = format!(
        "credential:{}",
        URL_SAFE_NO_PAD.encode(client_id_bytes(&issued["ak_id"]))
    );
    assert_eq!(rows[0].2, object);
}

#[tokio::test]
async fn delete_t002_states_and_errors() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;

    let active = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let active_id = active["ak_id"].as_str().unwrap().to_owned();
    assert_eq!(
        admin_delete(&service, &pair, &format!("{BASE}/{active_id}"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        admin_delete(&service, &pair, &format!("{BASE}/{active_id}"))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let unknown = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        admin_delete(&service, &pair, &format!("{BASE}/{unknown}"))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let disabled = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let disabled_id = disabled["ak_id"].as_str().unwrap().to_owned();
    assert_eq!(
        admin_post(&service, &pair, &format!("{BASE}/{disabled_id}/disable"), json!({}))
            .await
            .status(),
        StatusCode::OK
    );

    let revoked = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let revoked_id = revoked["ak_id"].as_str().unwrap().to_owned();
    assert_eq!(
        admin_post(&service, &pair, &format!("{BASE}/{revoked_id}/revoke"), json!({}))
            .await
            .status(),
        StatusCode::OK
    );

    let expired = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 1)),
    )
    .await;
    let expired_id = expired["ak_id"].as_str().unwrap().to_owned();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let expired_detail: Value = admin_get(&service, &pair, &format!("{BASE}/{expired_id}"))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(expired_detail["status"], "expired");

    for id in [&disabled_id, &revoked_id, &expired_id] {
        assert_eq!(
            admin_delete(&service, &pair, &format!("{BASE}/{id}"))
                .await
                .status(),
            StatusCode::OK,
            "delete failed for {id}"
        );
        assert_eq!(
            admin_get(&service, &pair, &format!("{BASE}/{id}"))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    let protected = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let protected_id = protected["ak_id"].as_str().unwrap().to_owned();
    let protected_token = protected["token"].as_str().unwrap().to_owned();
    let path = format!("{BASE}/{protected_id}");
    let response = service
        .client
        .delete(format!("{}{path}", service.url))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = service
        .client
        .delete(format!("{}{path}", service.url))
        .bearer_auth("invalid-token")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    for token in [pair["refresh_session"].as_str().unwrap(), protected_token.as_str()] {
        let response = service
            .client
            .delete(format!("{}{path}", service.url))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        admin_get(&service, &pair, &path).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn delete_t003_binding_invalidation_failures_and_concurrency() {
    let service = Service::start_with_keys(20, true).await;
    let pair = service.login(true).await;
    let key = {
        let keys = service.keys();
        let mut store = keys.lock().unwrap();
        store
            .create_managed_key(
                KeyAlgorithm::Ed25519,
                NewManagedKeyMetadata {
                    comment: Some("delete flow".to_owned()),
                    purpose: None,
                    expires: None,
                },
            )
            .unwrap()
    };
    let key_hex = key.id.to_hex();
    let issued = issue(
        &service,
        &pair,
        json!({
            "label": "Delete binding credential",
            "environment": "development",
            "expires_at": now_secs() + 3_600,
            "scopes": ["sign", "list_keys"],
            "allowed_keys": [key_hex],
            "allowed_cidrs": [],
            "device_id": null,
            "rate_limit": null,
        }),
    )
    .await;
    let ak_id = issued["ak_id"].as_str().unwrap().to_owned();
    let token = issued["token"].as_str().unwrap().to_owned();
    let host = TestHostKey::new(43);
    let session = b"delete-binding-session";
    let binding = create_agent_binding(&service, &token, &host, session).await;
    let (status, value) =
        sign_with_binding(&service, &token, &binding, &key, session, "alice").await;
    assert_eq!(status, StatusCode::OK, "initial sign failed: {value}");
    assert_eq!(
        admin_delete(&service, &pair, &format!("{BASE}/{ak_id}"))
            .await
            .status(),
        StatusCode::OK
    );
    let (status, value) =
        sign_with_binding(&service, &token, &binding, &key, session, "alice").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value["error"]["code"], "AUTH_FAILED");
    let (status, value) = agent_get_keys(&service, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value["error"]["code"], "AUTH_FAILED");

    let rollback = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let rollback_id = rollback["ak_id"].as_str().unwrap().to_owned();
    let rollback_token = rollback["token"].as_str().unwrap().to_owned();
    let rollback_key = KeyId::parse_hex(KEY_HEX).unwrap();
    sqlx::query(
        "CREATE TRIGGER fail_delete BEFORE DELETE ON skv_client_credentials
         BEGIN SELECT RAISE(ABORT, 'fixture delete error'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let response = admin_delete(&service, &pair, &format!("{BASE}/{rollback_id}")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    sqlx::query("DROP TRIGGER fail_delete")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    assert_eq!(
        admin_get(&service, &pair, &format!("{BASE}/{rollback_id}"))
            .await
            .status(),
        StatusCode::OK
    );
    assert!(verifies(&service, &rollback_token, rollback_key).await);
    assert_eq!(
        admin_delete(&service, &pair, &format!("{BASE}/{rollback_id}"))
            .await
            .status(),
        StatusCode::OK
    );

    let audit_fail = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let audit_fail_id = audit_fail["ak_id"].as_str().unwrap().to_owned();
    sqlx::query(
        "CREATE TRIGGER fail_delete_audit BEFORE INSERT ON main.skv_audit_events
         BEGIN SELECT RAISE(ABORT, 'fixture audit error'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let response = admin_delete(&service, &pair, &format!("{BASE}/{audit_fail_id}")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let completed: Value = response.json().await.unwrap();
    assert_eq!(completed["operation_completed"], true);
    assert_eq!(completed["ak_id"], audit_fail_id);
    assert!(completed.get("token").is_none());
    sqlx::query("DROP TRIGGER fail_delete_audit")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    assert_eq!(
        admin_get(&service, &pair, &format!("{BASE}/{audit_fail_id}"))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let concurrent = issue(
        &service,
        &pair,
        base_body("production", json!(now_secs() + 3_600)),
    )
    .await;
    let concurrent_id = concurrent["ak_id"].as_str().unwrap().to_owned();
    let concurrent_path = format!("{BASE}/{concurrent_id}");
    let (left, right) = tokio::join!(
        admin_delete(&service, &pair, &concurrent_path),
        admin_delete(&service, &pair, &concurrent_path),
    );
    let mut statuses = [left.status(), right.status()];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::NOT_FOUND]);
    assert_eq!(
        admin_get(&service, &pair, &concurrent_path).await.status(),
        StatusCode::NOT_FOUND
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM main.skv_audit_events WHERE action = 'credential_deleted' AND object = ?",
    )
    .bind(format!(
        "credential:{}",
        URL_SAFE_NO_PAD.encode(client_id_bytes(&concurrent["ak_id"]))
    ))
    .fetch_one(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn delete_t004_console_contract() {
    let console =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/console/clients.js"))
            .unwrap();
    assert!(console.contains("data-action=\"edit\">编辑</button>"));
    assert!(console.contains("data-action=\"edit\">编辑参数</button>"));
    assert!(console.contains("data-action=\"delete\">删除</button>"));
    assert!(console.contains("c.status === 'revoked' ? '' : '<button type=\"button\" class=\"btn\" data-action=\"edit\">编辑</button>'"));

    let detail_start = console.find("function detail(c, reload)").unwrap();
    let detail_end = console.find("\nfunction act(").unwrap();
    let detail_block = &console[detail_start..detail_end];
    assert!(detail_block.contains("dialog('客户端授权详情'"));
    assert!(!detail_block.contains("drawer"));
    assert!(detail_block.contains("data-action=\"edit\">编辑参数</button>"));
    assert!(detail_block.contains("data-action=\"delete\">删除</button>"));

    let remove_start = console.find("function remove(c, reload)").unwrap();
    let remove_end = console.find("\nasync function loadDetail(").unwrap();
    let remove_block = &console[remove_start..remove_end];
    assert!(remove_block.contains("dialog('删除客户端授权'"));
    assert!(remove_block.contains("确认删除"));
    assert!(remove_block.contains("永久移除且无法恢复"));
    assert!(remove_block.contains("客户端将立即失效"));
    assert!(remove_block.contains("method: 'DELETE'"));
    assert!(remove_block.contains("toast('删除成功')"));
    assert!(remove_block.contains("reload()"));
    assert!(!remove_block.contains("showToken"));

    let act_start = console.find("function act(action, c, reload)").unwrap();
    let act_end = console.find("\nfunction remove(").unwrap();
    let act_block = &console[act_start..act_end];
    assert!(act_block.contains("action === 'edit'"));
    assert!(act_block.contains("action === 'delete'"));
    assert!(act_block.contains("remove(c, reload)"));
    assert!(act_block.contains("change(action, c, reload)"));

    let load_start = console.find("async function loadDetail(").unwrap();
    let load_end = load_start + console[load_start..].find("\nfunction showToken").unwrap();
    let load_block = &console[load_start..load_end];
    assert!(load_block.contains("api(`${path}/${encodeURIComponent(c.ak_id)}`)"));
    assert!(load_block.contains("document.querySelector('dialog[open]')"));
    assert!(console.contains("loadDetail(c, reload, button, action === 'edit' ? edit : detail)"));
    assert!(console.contains("act(action, c, reload)"));

    let reports =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/console/reports.js"))
            .unwrap();
    assert!(reports.contains("credential_deleted: '删除凭据'"));
}

