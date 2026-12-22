use super::*;
use crate::logging::{ClientId, EventKind, KeyId, LogEntry, Outcome, ReasonCode, SigningMode};

const LIST: &str = "?from_ms=10&to_ms=20";
const CLIENT: &str = "abababababababababababababababab";
const KEY: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

fn request(service: &Service, suffix: &str) -> RequestBuilder {
    service.client.get(format!("{}/api/admin/v1/sign-logs{suffix}", service.url))
}

async fn get(service: &Service, pair: &Value, suffix: &str, status: StatusCode) -> Value {
    let res = request(service, suffix).bearer_auth(access(pair)).send().await.unwrap();
    assert_eq!(res.status(), status, "{suffix}");
    assert_eq!(res.headers()["cache-control"], "no-store");
    let value: Value = res.json().await.unwrap();
    if !status.is_success() {
        assert_eq!(value, json!({"error":status.canonical_reason()}));
    }
    value
}

async fn seed(service: &Service) {
    let store = service.storage.logs.get().unwrap();
    let success = LogEntry {
        occurred_at_ms: 10,
        event_kind: EventKind::SignRequest,
        outcome: Outcome::Success,
        client_id: Some(ClientId([0xab; 16])),
        key_id: Some(KeyId([0xcd; 16])),
        source_ip: Some("192.0.2.7".parse().unwrap()),
        duration_ms: Some(3),
        reason_code: None,
        signing_mode: Some(SigningMode::Bound),
    };
    for entry in [
        success,
        LogEntry { occurred_at_ms: 9, ..success },
        LogEntry { occurred_at_ms: 20, ..success },
        LogEntry {
            occurred_at_ms: 18, outcome: Outcome::Denied,
            reason_code: Some(ReasonCode::AccessDenied), client_id: None,
            duration_ms: None, source_ip: None, ..success
        },
        LogEntry {
            occurred_at_ms: 18, outcome: Outcome::Error, key_id: None,
            reason_code: Some(ReasonCode::ServiceFailure), ..success
        },
        LogEntry {
            occurred_at_ms: 19, event_kind: EventKind::Runtime, source_ip: None,
            signing_mode: None, ..success
        },
    ] {
        store.add_log(entry).await.unwrap();
    }
}

fn ids(page: &Value) -> Vec<i64> {
    page["entries"].as_array().unwrap().iter().map(|v| v["log_id"].as_i64().unwrap()).collect()
}

#[tokio::test]
async fn t001_list() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    seed(&service).await;
    for (query, expected) in [
        ("outcome=success".to_owned(), vec![1]),
        ("outcome=denied".to_owned(), vec![4]),
        ("outcome=error".to_owned(), vec![5]),
        (format!("client_id={CLIENT}"), vec![5, 1]),
        (format!("key_id={KEY}"), vec![4, 1]),
        ("source_ip=192.0.2.7".to_owned(), vec![5, 1]),
        ("reason_code=access_denied".to_owned(), vec![4]),
        (format!("client_id={CLIENT}&key_id={KEY}&source_ip=192.0.2.7"), vec![1]),
        ("outcome=success&reason_code=service_failure".to_owned(), vec![]),
    ] {
        let page = get(&service, &pair, &format!("{LIST}&{query}"), StatusCode::OK).await;
        assert_eq!(ids(&page), expected, "{query}");
        assert_eq!(page.get("next_cursor"), Some(&Value::Null));
    }
    let mut suffix = format!("{LIST}&limit=1");
    for id in [5, 4, 1] {
        let page = get(&service, &pair, &suffix, StatusCode::OK).await;
        assert_eq!(ids(&page), [id]);
        if id == 1 {
            assert_eq!(page.get("next_cursor"), Some(&Value::Null));
        } else {
            suffix = format!("{LIST}&limit=1&cursor={}", page["next_cursor"].as_str().unwrap());
        }
    }
}

#[tokio::test]
async fn t002_detail() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    seed(&service).await;
    let page = get(&service, &pair, LIST, StatusCode::OK).await;
    assert_eq!(ids(&page), [5, 4, 1]);
    for row in page["entries"].as_array().unwrap() {
        let suffix = format!("/{}", row["log_id"]);
        let detail = get(&service, &pair, &suffix, StatusCode::OK).await;
        assert_eq!(&detail, row);
    }
    for key in ["source_ip", "client_id", "duration_ms"] {
        assert_eq!(page["entries"][1].get(key), Some(&Value::Null));
    }
    for suffix in ["/6", "/999"] {
        get(&service, &pair, suffix, StatusCode::NOT_FOUND).await;
    }
}

#[tokio::test]
async fn t003_errors() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    for suffix in [
        "?from_ms=-1&to_ms=20", "?from_ms=20&to_ms=20", "?from_ms=20&to_ms=10",
        "?from_ms=10&to_ms=20&limit=", "?from_ms=10&to_ms=20&cursor=",
        "?from_ms=10&to_ms=20&limit=0", "?from_ms=10&to_ms=20&limit=501",
        "?from_ms=10&to_ms=20&cursor=x", "?from_ms=10&to_ms=20&cursor=20.1",
        "?from_ms=10&to_ms=20&cursor=12.0", "/0", "/-1", "/abc", "/9223372036854775808",
    ] {
        get(&service, &pair, suffix, StatusCode::BAD_REQUEST).await;
    }
    service.storage.pool.close().await;
    for suffix in [LIST, "/1"] {
        get(&service, &pair, suffix, StatusCode::SERVICE_UNAVAILABLE).await;
    }
}

#[tokio::test]
async fn t004_access() {
    use crate::client_credentials::{
        self, CredentialPolicy, Environment, Expiry, IssueRequest,
    };

    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    seed(&service).await;
    let manager = service.storage.credentials().await.unwrap();
    let issued = manager.issue(IssueRequest {
        client_id: client_credentials::ClientId([12; 16]),
        environment: Environment::Production,
        label: "demo client".into(),
        issued_by: "demo-admin".into(),
        expiry: Expiry::Default,
        policy: CredentialPolicy::default(),
    }).await.unwrap();
    let expired = encode(&Header::new(Algorithm::EdDSA),
        &json!({"sub":"skv-server-admin","iat":1,"exp":901,"data":{"subject":"admin","nonce":"demo"}}),
        &EncodingKey::from_ed_der(&der())).unwrap();

    // Detect even a same-value update on a row hidden from the signing page.
    for op in ["INSERT", "UPDATE", "DELETE"] {
        sqlx::query(&format!("CREATE TRIGGER no_{op} BEFORE {op} ON skv_diagnostic_log_v1
            BEGIN SELECT RAISE(ABORT, 'read only'); END"))
            .execute(&service.storage.pool).await.unwrap();
    }
    let expected = json!({
        "log_id": 1, "occurred_at_ms": 10, "event_kind": "sign_request", "outcome": "success",
        "client_id": CLIENT, "key_id": KEY, "source_ip": "192.0.2.7",
        "duration_ms": 3, "reason_code": null, "signing_mode": "bound"
    });
    for suffix in ["?from_ms=10&to_ms=11", "/1"] {
        let req = || request(&service, suffix);
        for denied in [
            req(), req().bearer_auth("invalid"), req().bearer_auth(&expired),
            req().bearer_auth(pair["refresh_session"].as_str().unwrap()),
            req().bearer_auth(issued.expose_token()),
            req().bearer_auth(access(&pair)).bearer_auth("invalid"),
        ] {
            let res = denied.send().await.unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(res.json::<Value>().await.unwrap(), json!({"error":"Unauthorized"}));
        }
        let body = get(&service, &pair, suffix, StatusCode::OK).await;
        if suffix == "/1" {
            assert_eq!(body, expected);
        } else {
            assert_eq!(body, json!({"entries":[expected],"next_cursor":null}));
        }
    }
}


#[tokio::test]
async fn t005_vault_reason_codes_and_signing_mode() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    let store = service.storage.logs.get().unwrap();
    let source: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    let locked = LogEntry {
        occurred_at_ms: 10,
        event_kind: EventKind::SignRequest,
        outcome: Outcome::Error,
        client_id: Some(ClientId([0xab; 16])),
        key_id: None,
        source_ip: Some(source),
        duration_ms: Some(2),
        reason_code: Some(ReasonCode::VaultLocked),
        signing_mode: None,
    };
    let uninitialized = LogEntry {
        occurred_at_ms: 11,
        reason_code: Some(ReasonCode::VaultUninitialized),
        signing_mode: Some(SigningMode::Unbound),
        ..locked
    };
    store.add_log(locked).await.unwrap();
    store.add_log(uninitialized).await.unwrap();

    let page = get(&service, &pair, &format!("{LIST}&reason_code=vault_locked"), StatusCode::OK).await;
    assert_eq!(ids(&page), vec![1]);
    assert_eq!(page["entries"][0]["reason_code"], "vault_locked");
    assert_eq!(page["entries"][0]["signing_mode"], Value::Null);
    assert_eq!(page["entries"][0]["event_kind"], "sign_request");

    let detail = get(&service, &pair, "/1", StatusCode::OK).await;
    assert_eq!(detail, page["entries"][0]);

    let page = get(&service, &pair, &format!("{LIST}&reason_code=vault_uninitialized"), StatusCode::OK).await;
    assert_eq!(ids(&page), vec![2]);
    assert_eq!(page["entries"][0]["reason_code"], "vault_uninitialized");
    assert_eq!(page["entries"][0]["signing_mode"], "unbound");
}

#[tokio::test]
async fn t006_removed_key_unavailable_rejected() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    get(&service, &pair, &format!("{LIST}&reason_code=key_unavailable"), StatusCode::BAD_REQUEST).await;
}
