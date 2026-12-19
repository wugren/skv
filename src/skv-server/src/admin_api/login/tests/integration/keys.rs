use std::{fs, sync::Arc, time::{SystemTime, UNIX_EPOCH}};

use http::StatusCode;
use reqwest::Method;
use serde_json::{Value, json};

use super::*;
use crate::{
    audit::{AuditAction, AuditQuery},
    key_management::{
        ExportSelection, KeyAlgorithm, KeyError, KeyId, LocalSecret, NewManagedKeyMetadata,
        SshSignatureAlgorithm,
    },
    logging::{EventKind, KeyId as LogKeyId, LogEntry, Outcome, ReasonCode, SigningMode},
};

fn keys_url(service: &Service) -> String {
    format!("{}/api/admin/v1/keys", service.url)
}

fn key_url(service: &Service, id: &str) -> String {
    format!("{}/api/admin/v1/keys/{id}", service.url)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

async fn post_key(service: &Service, pair: &Value, body: Value) -> Value {
    let response = service
        .client
        .post(keys_url(service))
        .bearer_auth(access(pair))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let value: Value = response.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}: {value}");
    value
}

async fn list(service: &Service, pair: &Value, query: &str) -> (StatusCode, Value) {
    let response = service
        .client
        .get(format!("{}{query}", keys_url(service)))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap())
}

async fn detail(service: &Service, pair: &Value, id: &str) -> (StatusCode, Value) {
    let response = service
        .client
        .get(key_url(service, id))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap())
}

async fn delete(service: &Service, pair: &Value, id: &str) -> (StatusCode, Value) {
    let response = service
        .client
        .delete(key_url(service, id))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap())
}

fn ids(page: &Value) -> Vec<String> {
    page["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["key_id"].as_str().unwrap().to_owned())
        .collect()
}

fn find(page: &Value, id: &str) -> Value {
    page["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["key_id"] == id)
        .unwrap()
        .clone()
}

async fn seed_signs(service: &Service, id: KeyId, succeeded: usize, denied: usize) {
    let store = service.storage.logs.get().unwrap();
    let occurred_at_ms = now_ms();
    let base = LogEntry {
        occurred_at_ms,
        event_kind: EventKind::SignRequest,
        outcome: Outcome::Success,
        client_id: None,
        source_ip: None,
        key_id: Some(LogKeyId(id.0)),
        duration_ms: Some(1),
        reason_code: None,
        signing_mode: Some(SigningMode::Bound),
    };
    for _ in 0..succeeded {
        store.add_log(base).await.unwrap();
    }
    for _ in 0..denied {
        store
            .add_log(LogEntry {
                outcome: Outcome::Denied,
                reason_code: Some(ReasonCode::AccessDenied),
                ..base
            })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn t001_create_query_restart() {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let service = Service::start_with_keys_in(dir.clone(), 30, true).await;
    let pair = service.login(true).await;

    for body in [
        json!({"algorithm":"rsa-sha2-256","comment":"signature name"}),
        json!({"algorithm":"ssh-ed25519","comment":"past","expires_at":1}),
        json!({"algorithm":"ssh-ed25519","comment":"unknown","extra":true}),
        json!({"comment":"missing algorithm"}),
        json!({"algorithm":"ssh-ed25519","purpose":"bad\npurpose"}),
    ] {
        let response = service
            .client
            .post(keys_url(&service))
            .bearer_auth(access(&pair))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["summary"]["total"], 0);

    let expires = now_secs() + 3600;
    let ed = post_key(
        &service,
        &pair,
        json!({"algorithm":"ssh-ed25519","comment":"Deploy Key","purpose":"ssh-auth","expires_at":expires}),
    )
    .await;
    let ec = post_key(
        &service,
        &pair,
        json!({"algorithm":"ecdsa-sha2-nistp256","comment":"backup"}),
    )
    .await;
    let ed_id = ed["key_id"].as_str().unwrap().to_owned();
    let ec_id = ec["key_id"].as_str().unwrap().to_owned();
    assert_eq!(ed["algorithm"], "ssh-ed25519");
    assert!(ed["public_key"].as_str().unwrap().starts_with("ssh-ed25519 "));
    assert_eq!(ed["comment"], "Deploy Key");
    assert_eq!(ed["purpose"], "ssh-auth");
    assert_eq!(ed["expires_at"], expires);
    assert_eq!(ed["expired"], false);
    assert_eq!(ed["today_signatures"], 0);
    assert!(ed["alias"].as_str().unwrap().starts_with("key-"));
    assert_eq!(ec["expires_at"], Value::Null);
    assert_eq!(ec["purpose"], Value::Null);
    let ec_public = ec["public_key"].as_str().unwrap();
    assert!(ec_public.starts_with("ecdsa-sha2-nistp256 "));
    assert!(ec_public.ends_with('='));

    let (status, row) = detail(&service, &pair, &ed_id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row, ed);
    let (status, row) = detail(&service, &pair, &ed_id.to_uppercase()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row, ed);
    for id in ["abc", "00"] {
        let (status, _) = detail(&service, &pair, id).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{id}");
    }
    let (status, _) = detail(&service, &pair, &"00".repeat(16)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["summary"]["total"], 2);
    assert_eq!(page["summary"]["by_algorithm"]["ssh-ed25519"], 1);
    assert_eq!(page["summary"]["by_algorithm"]["ecdsa-sha2-nistp256"], 1);
    assert_eq!(page["summary"]["expired"], 0);
    assert_eq!(page["summary"]["without_expiry"], 1);
    assert_eq!(page["stats_available"], true);
    assert_eq!(ids(&page).len(), 2);

    for (query, expected) in [
        ("?comment=deploy".to_owned(), vec![ed_id.clone()]),
        ("?purpose=ssh-auth".to_owned(), vec![ed_id.clone()]),
        ("?algorithm=ssh-ed25519".to_owned(), vec![ed_id.clone()]),
        ("?expired=false".to_owned(), vec![ed_id.clone(), ec_id.clone()]),
        ("?expired=true".to_owned(), vec![]),
        ("?purpose=missing".to_owned(), vec![]),
    ] {
        let (status, page) = list(&service, &pair, &query).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        let returned = ids(&page);
        assert_eq!(returned.len(), expected.len(), "{query}");
        for id in expected {
            assert!(returned.contains(&id), "{query}");
        }
    }

    let (status, first) = list(&service, &pair, "?limit=1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&first).len(), 1);
    let cursor = first["next_cursor"].as_str().unwrap().to_owned();
    let (status, second) = list(&service, &pair, &format!("?limit=1&cursor={cursor}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&second).len(), 1);
    assert!(ids(&first) != ids(&second));
    assert_eq!(second["next_cursor"], Value::Null);
    for query in [
        "?limit=0",
        "?limit=201",
        "?cursor=x",
        "?cursor=1.zz",
        "?cursor=1.aaaaaaaa%E2%82%ACbbbbbbbbbbbbbbbbbbbbb",
        "?algorithm=rsa-sha2-512",
        "?expired=maybe",
    ] {
        let (status, _) = list(&service, &pair, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }

    seed_signs(&service, KeyId::parse_hex(&ed_id).unwrap(), 3, 1).await;
    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["stats_available"], true);
    let row = find(&page, &ed_id);
    assert_eq!(row["today_signatures"], 3);
    assert_eq!(find(&page, &ec_id)["today_signatures"], 0);
    let (status, row) = detail(&service, &pair, &ed_id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row["today_signatures"], 3);

    service.stop().await;
    let service = Service::start_with_keys_in(dir.clone(), 30, true).await;
    let pair = service.login(true).await;
    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["summary"]["total"], 2);
    let row = find(&page, &ed_id);
    assert_eq!(row["comment"], "Deploy Key");
    assert_eq!(row["purpose"], "ssh-auth");
    assert_eq!(row["expires_at"], expires);
    assert_eq!(row["public_key"], ed["public_key"]);
    assert_eq!(row["fingerprint"], ed["fingerprint"]);
    assert_eq!(row["expired"], false);
    assert_eq!(row["today_signatures"], 3);
    let (status, filtered) = list(&service, &pair, "?comment=deploy").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&filtered), vec![ed_id.clone()]);
}

#[tokio::test]
async fn t001_degraded_stats() {
    let service = Service::start_with_keys_in(Arc::new(tempfile::tempdir().unwrap()), 10, false).await;
    let pair = service.login(true).await;
    let store = service.keys();
    let key = store
        .lock()
        .unwrap()
        .create_managed_key(
            KeyAlgorithm::Ed25519,
            NewManagedKeyMetadata {
                comment: Some("degraded".into()),
                purpose: None,
                expires: None,
            },
        )
        .unwrap();
    let id = key.id.to_hex();

    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["stats_available"], false);
    let row = find(&page, &id);
    assert_eq!(row["today_signatures"], Value::Null);

    let (status, row) = detail(&service, &pair, &id).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row["today_signatures"], Value::Null);
}

#[tokio::test]
async fn t002_sign_boundary_delete() {
    let service = Service::start_with_keys(20, true).await;
    let pair = service.login(true).await;
    let expires = now_secs() + 120;
    let key = post_key(
        &service,
        &pair,
        json!({"algorithm":"ssh-ed25519","comment":"expiring","expires_at":expires}),
    )
    .await;
    let id = KeyId::parse_hex(key["key_id"].as_str().unwrap()).unwrap();
    let store = service.keys();
    {
        let store = store.lock().unwrap();
        store
            .sign_at(id, SshSignatureAlgorithm::Ed25519, b"before", expires - 1)
            .unwrap();
        assert!(matches!(
            store.sign_at(id, SshSignatureAlgorithm::Ed25519, b"boundary", expires),
            Err(KeyError::Expired)
        ));
    }
    let bundle = {
        let store = store.lock().unwrap();
        store
            .export_keys(
                ExportSelection::Ids(vec![id]),
                LocalSecret::new(b"synthetic package".to_vec()),
            )
            .unwrap()
    };
    let package = service.dir.path().join("backup.skvx");
    fs::write(&package, bundle).unwrap();

    let (status, body) = delete(&service, &pair, &id.to_hex()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({"deleted": true, "key_id": id.to_hex()}));
    {
        let store = store.lock().unwrap();
        assert!(matches!(
            store.sign_at(id, SshSignatureAlgorithm::Ed25519, b"after", expires - 1),
            Err(KeyError::NotFound)
        ));
        assert!(matches!(
            store.get_key(id),
            Err(KeyError::NotFound)
        ));
    }
    {
        let mut store = store.lock().unwrap();
        assert!(matches!(
            store.import_keys(&package, LocalSecret::new(b"synthetic package".to_vec())),
            Err(KeyError::Conflict)
        ));
    }
    let (status, _) = delete(&service, &pair, &id.to_hex()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = detail(&service, &pair, &id.to_hex()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn t003_concurrency_and_failure() {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let service = Service::start_with_keys_in(dir.clone(), 40, true).await;
    let pair = service.login(true).await;
    let key = post_key(
        &service,
        &pair,
        json!({"algorithm":"ssh-ed25519","comment":"concurrent"}),
    )
    .await;
    let id = KeyId::parse_hex(key["key_id"].as_str().unwrap()).unwrap();
    let store = service.keys();

    let signers: Vec<_> = (0..16u8)
        .map(|value| {
            let store = store.clone();
            tokio::task::spawn_blocking(move || {
                let payload = [value];
                store
                    .lock()
                    .unwrap()
                    .sign_at(id, SshSignatureAlgorithm::Ed25519, &payload, now_secs())
                    .map(|_| ())
                    .map_err(|error| match error {
                        KeyError::NotFound => (),
                        other => panic!("unexpected signing error: {other:?}"),
                    })
            })
        })
        .collect();
    tokio::task::yield_now().await;
    let (status, _) = delete(&service, &pair, &id.to_hex()).await;
    assert_eq!(status, StatusCode::OK);
    for signer in signers {
        signer.await.unwrap().unwrap();
    }
    assert!(matches!(
        store
            .lock()
            .unwrap()
            .sign_at(id, SshSignatureAlgorithm::Ed25519, b"after", now_secs()),
        Err(KeyError::NotFound)
    ));

    let kept = post_key(
        &service,
        &pair,
        json!({"algorithm":"ssh-ed25519","comment":"survives failure"}),
    )
    .await;
    let kept_id = kept["key_id"].as_str().unwrap().to_owned();
    fs::write(dir.path().join("vault.txn"), b"x").unwrap();
    let response = service
        .client
        .post(keys_url(&service))
        .bearer_auth(access(&pair))
        .json(&json!({"algorithm":"ssh-ed25519","comment":"must not appear"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (status, _) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    fs::remove_file(dir.path().join("vault.txn")).unwrap();

    drop(store);
    service.stop().await;
    let service = Service::start_with_keys_in(dir.clone(), 40, true).await;
    let pair = service.login(true).await;
    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&page), vec![kept_id.clone()]);
    let created = post_key(
        &service,
        &pair,
        json!({"algorithm":"ssh-ed25519","comment":"after recovery"}),
    )
    .await;
    assert_eq!(created["comment"], "after recovery");

    sqlx::query(
        "CREATE TRIGGER fail_key_audit BEFORE INSERT ON skv_audit_events
        BEGIN SELECT RAISE(ABORT, 'demo audit failure'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let response = service
        .client
        .post(keys_url(&service))
        .bearer_auth(access(&pair))
        .json(&json!({"algorithm":"ssh-ed25519","comment":"audit failure"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["operation_completed"], true);
    assert!(body["key_id"].is_string());
    sqlx::query("DROP TRIGGER fail_key_audit")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["summary"]["total"], 3);

    let audit_key = created["key_id"].as_str().unwrap().to_owned();
    sqlx::query(
        "CREATE TRIGGER fail_key_audit BEFORE INSERT ON skv_audit_events
        BEGIN SELECT RAISE(ABORT, 'demo audit failure'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let (status, body) = delete(&service, &pair, &audit_key).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["operation_completed"], true);
    assert_eq!(body["key_id"], audit_key);
    sqlx::query("DROP TRIGGER fail_key_audit")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["summary"]["total"], 2);
    let (status, _) = detail(&service, &pair, &audit_key).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let audit = service.storage.audit.get().unwrap().clone();
    let page = audit
        .query(AuditQuery {
            actor: None,
            action: None,
            limit: 200,
            before_seq: None,
        })
        .await
        .unwrap();
    assert!(page
        .entries
        .iter()
        .any(|entry| entry.action == AuditAction::KeyCreated));
    assert!(page
        .entries
        .iter()
        .any(|entry| entry.action == AuditAction::KeyDestroyed));
    let text = format!("{page:?}");
    assert!(!text.contains("PRIVATE"));
    assert!(!text.contains("key_sealed"));
    assert!(!text.contains("dek_wrapped"));
}

#[tokio::test]
async fn t004_access_boundary() {
    use crate::client_credentials::{
        self, CredentialPolicy, Environment, Expiry, IssueRequest,
    };

    let service = Service::start_with_keys(20, true).await;
    let pair = service.login(true).await;
    let key = post_key(
        &service,
        &pair,
        json!({"algorithm":"ssh-ed25519","comment":"protected"}),
    )
    .await;
    let id = key["key_id"].as_str().unwrap().to_owned();
    let manager = service
        .storage
        .credentials()
        .await
        .unwrap();
    let issued = manager
        .issue(IssueRequest {
            client_id: client_credentials::ClientId([12; 16]),
            environment: Environment::Production,
            label: "demo client".into(),
            issued_by: "demo-admin".into(),
            expiry: Expiry::Default,
            policy: CredentialPolicy::default(),
        })
        .await
        .unwrap();
    let expired = encode(&Header::new(Algorithm::EdDSA),
        &json!({"sub":"skv-server-admin","iat":1,"exp":901,"data":{"subject":"admin","nonce":"demo"}}),
        &EncodingKey::from_ed_der(&der())).unwrap();
    let refresh = pair["refresh_session"].as_str().unwrap().to_owned();
    let issued_token = issued.expose_token().to_owned();

    let cases = [
        (Method::GET, keys_url(&service), None),
        (Method::GET, key_url(&service, &id), None),
        (Method::POST, keys_url(&service), Some(json!({"algorithm":"ssh-ed25519"}))),
        (Method::DELETE, key_url(&service, &id), None),
    ];
    for (method, url, body) in cases {
        for token in [
            None,
            Some("invalid".to_owned()),
            Some(expired.clone()),
            Some(refresh.clone()),
            Some(issued_token.clone()),
        ] {
            let mut request = service.client.request(method.clone(), url.clone());
            if let Some(token) = &token {
                request = request.bearer_auth(token);
            }
            if let Some(body) = &body {
                request = request.json(body);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {url}");
            assert_eq!(
                response.json::<Value>().await.unwrap(),
                json!({"error": "Unauthorized"})
            );
        }
    }
    let response = service
        .client
        .get(keys_url(&service))
        .bearer_auth(access(&pair))
        .bearer_auth("invalid")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let (status, page) = list(&service, &pair, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&page), vec![id.clone()]);

    let (status, _) = delete(&service, &pair, &id).await;
    assert_eq!(status, StatusCode::OK);
    let created = post_key(
        &service,
        &pair,
        json!({"algorithm":"ecdsa-sha2-nistp256","comment":"valid caller"}),
    )
    .await;
    assert_eq!(created["comment"], "valid caller");
}
