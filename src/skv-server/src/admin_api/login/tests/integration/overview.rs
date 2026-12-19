use std::time::{SystemTime, UNIX_EPOCH};

use http::StatusCode;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::RequestBuilder;
use serde_json::{Value, json};

use super::*;
use crate::{
    client_credentials::{self, CredentialPolicy, Environment, Expiry, IssueRequest},
    logging::{EventKind, LogEntry, Outcome, ReasonCode, SigningMode},
};

const ROUTE: &str = "/api/admin/v1/overview";
const BASE: &str = "/api/admin/v1";

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn request(service: &Service) -> RequestBuilder {
    service.client.get(format!("{}{ROUTE}", service.url))
}

async fn get(service: &Service, pair: &Value) -> Value {
    let res = request(service)
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["cache-control"], "no-store");
    res.json().await.unwrap()
}

#[tokio::test]
async fn t002_overview_aggregates_states_and_pending() {
    #[cfg(target_os = "linux")]
    let service = Service::start_with_keys(8, true).await;
    #[cfg(not(target_os = "linux"))]
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;

    #[cfg(target_os = "linux")]
    {
        use crate::key_management::{KeyAlgorithm, NewManagedKeyMetadata};
        let keys = service.keys();
        let mut store = keys.lock().unwrap();
        store
            .create_managed_key(
                KeyAlgorithm::Ed25519,
                NewManagedKeyMetadata {
                    comment: Some("overview fixture".into()),
                    purpose: None,
                    expires: None,
                },
            )
            .unwrap();
    }

    let manager = service
        .storage
        .credentials()
        .await
        .unwrap();
    let mut ids = Vec::new();
    for id in 1..=4u8 {
        let expiry = if id == 2 {
            Expiry::ForSeconds(10 * 86_400)
        } else {
            Expiry::Default
        };
        let issued = manager
            .issue(IssueRequest {
                client_id: client_credentials::ClientId([id; 16]),
                environment: Environment::Production,
                label: format!("overview-client-{id}"),
                issued_by: "demo-admin".into(),
                expiry,
                policy: CredentialPolicy::default(),
            })
            .await
            .unwrap();
        ids.push(issued.credential.ak_id);
    }
    manager.disable(ids[2]).await.unwrap();
    manager.revoke(ids[3]).await.unwrap();

    for (id, name) in [("ch-on", "Enabled"), ("ch-off", "Paused")] {
        let res = service
            .client
            .post(format!("{}{BASE}/alarms/channels", service.url))
            .bearer_auth(access(&pair))
            .json(&json!({
                "id": id,
                "name": name,
                "type": "wecom",
                "config": {"webhook": "SKV_ALARM_OVERVIEW_TEST"},
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }
    let res = service
        .client
        .patch(format!("{}{BASE}/alarms/channels/ch-off", service.url))
        .bearer_auth(access(&pair))
        .json(&json!({"enabled": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let log = service.storage.logs.get().unwrap();
    let now = now_ms();
    let base = LogEntry {
        occurred_at_ms: now - 1_000,
        event_kind: EventKind::SignRequest,
        outcome: Outcome::Success,
        client_id: None,
        key_id: None,
        source_ip: None,
        duration_ms: Some(2),
        reason_code: None,
        signing_mode: Some(SigningMode::Bound),
    };
    for entry in [
        base,
        LogEntry {
            outcome: Outcome::Denied,
            reason_code: Some(ReasonCode::AccessDenied),
            ..base
        },
        LogEntry {
            outcome: Outcome::Error,
            reason_code: Some(ReasonCode::ServiceFailure),
            ..base
        },
    ] {
        log.add_log(entry).await.unwrap();
    }

    let body = get(&service, &pair).await;
    assert_eq!(body["generated_at_ms"].as_i64().is_some(), true);
    assert_eq!(body["runtime"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["runtime"]["process"]["pid"], std::process::id());
    assert_eq!(body["runtime"]["environment"], Value::Null);
    assert_eq!(body["runtime"]["region"], Value::Null);
    assert_eq!(body["runtime"]["listeners"].as_array().unwrap().len(), 3);
    assert_eq!(body["runtime"]["listeners"][1]["available"], false);
    assert_eq!(body["runtime"]["listeners"][1]["reason"], "not_observable");
    assert_eq!(body["runtime"]["listeners"][2]["reason"], "not_configured");

    #[cfg(target_os = "linux")]
    {
        assert_eq!(body["keys"]["available"], true);
        assert_eq!(body["keys"]["total"], 1);
        assert_eq!(body["keys"]["by_algorithm"]["ssh-ed25519"], 1);
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(body["keys"]["available"], false);
        assert_eq!(body["keys"]["reason"], "vault_unavailable");
    }

    assert_eq!(body["credentials"]["available"], true);
    assert_eq!(body["credentials"]["summary"]["by_status"]["active"], 2);
    assert_eq!(body["credentials"]["summary"]["by_status"]["disabled"], 1);
    assert_eq!(body["credentials"]["summary"]["by_status"]["revoked"], 1);
    assert_eq!(
        body["credentials"]["summary"]["expiring_within_30_days"],
        1
    );

    assert_eq!(body["alarms"]["available"], true);
    assert_eq!(body["alarms"]["total"], 2);
    assert_eq!(body["alarms"]["enabled"], 1);
    assert_eq!(body["alarms"]["paused"], 1);

    assert_eq!(body["signing"]["available"], true);
    assert_eq!(body["signing"]["last_24h"]["denied"], 1);
    assert_eq!(body["signing"]["last_24h"]["error"], 1);
    assert_eq!(body["signing"]["last_24h"]["failed"], 2);
    assert_eq!(body["signing"]["buckets_5m"].as_array().unwrap().len(), 20);

    let items = body["pending"]["items"].as_array().unwrap();
    let kind = |name: &str| items.iter().find(|item| item["kind"] == name);
    let sign_error = kind("sign_error").expect("sign error item");
    assert_eq!(sign_error["link"]["query"]["outcome"], "error");
    let sign_denied = kind("sign_denied").expect("sign denied item");
    assert_eq!(sign_denied["link"]["query"]["outcome"], "denied");
    assert!(kind("credentials_expiring").is_some());
    let paused = kind("alarm_channels_paused").expect("paused alarm item");
    assert_eq!(paused["link"]["query"]["state"], "paused");
    assert!(kind("admin_login_failed").is_none());

    let unavailable = body["pending"]["unavailable"].as_array().unwrap();
    for source in ["sign_logs", "audit_log", "credentials", "alarms"] {
        assert!(
            !unavailable.iter().any(|entry| entry["kind"] == source),
            "{source} should be available"
        );
    }

    let text = body.to_string();
    for secret in ["token", "webhook", "SKV_ALARM_"] {
        assert!(!text.contains(secret), "response leaked {secret}");
    }
}

#[tokio::test]
async fn t003_missing_sources_are_explicitly_unavailable() {
    let service = Service::start(8, false).await;
    let pair = service.login(true).await;
    let body = get(&service, &pair).await;

    assert_eq!(body["runtime"]["listeners"][0]["available"], true);
    assert_eq!(body["runtime"]["listeners"][1]["available"], false);
    assert_eq!(body["runtime"]["listeners"][1]["reason"], "not_observable");

    assert_eq!(body["signing"]["available"], false);
    assert_eq!(body["signing"]["reason"], "diagnostic_log_unavailable");
    assert_eq!(body["keys"]["available"], false);
    assert_eq!(body["keys"]["reason"], "vault_unavailable");
    assert_eq!(body["credentials"]["available"], false);
    assert_eq!(
        body["credentials"]["reason"],
        "credential_store_unavailable"
    );
    assert_eq!(body["alarms"]["available"], false);
    assert_eq!(body["alarms"]["reason"], "alarm_store_unavailable");

    assert!(body["pending"]["items"].as_array().unwrap().is_empty());
    let unavailable = body["pending"]["unavailable"].as_array().unwrap();
    for source in ["sign_logs", "audit_log", "keys", "credentials", "alarms"] {
        assert!(
            unavailable.iter().any(|entry| entry["kind"] == source),
            "{source} should be unavailable"
        );
    }
}

#[tokio::test]
async fn t004_access_boundary() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    let manager = service
        .storage
        .credentials()
        .await
        .unwrap();
    let issued = manager
        .issue(IssueRequest {
            client_id: client_credentials::ClientId([9; 16]),
            environment: Environment::Production,
            label: "overview boundary".into(),
            issued_by: "demo-admin".into(),
            expiry: Expiry::Default,
            policy: CredentialPolicy::default(),
        })
        .await
        .unwrap();
    let expired = encode(
        &Header::new(Algorithm::EdDSA),
        &json!({"sub":"skv-server-admin","iat":1,"exp":901,"data":{"subject":"admin","nonce":"demo"}}),
        &EncodingKey::from_ed_der(&der()),
    )
    .unwrap();

    for denied in [
        request(&service),
        request(&service).bearer_auth("invalid"),
        request(&service).bearer_auth(&expired),
        request(&service).bearer_auth(pair["refresh_session"].as_str().unwrap()),
        request(&service).bearer_auth(issued.expose_token()),
        request(&service)
            .bearer_auth(access(&pair))
            .bearer_auth("invalid"),
    ] {
        let res = denied.send().await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.json::<Value>().await.unwrap(),
            json!({"error": "Unauthorized"})
        );
    }

    let body = get(&service, &pair).await;
    assert_eq!(body["runtime"]["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn fix025_source_is_independent_of_log_rows() {
    for connected in [false, true] {
        let service = Service::start_with_source(
            std::sync::Arc::new(tempfile::tempdir().unwrap()), 8, true, false,
            connected,
        ).await;
        let pair = service.login(true).await;
        let empty = get(&service, &pair).await;
        assert_eq!(empty["signing"]["available"], connected);
        if connected {
            assert_eq!(empty["signing"]["last_24h"]["denied"], 0);
        } else {
            assert_eq!(empty["signing"]["reason"], "signing_events_unavailable");
            assert!(empty["signing"].get("today").is_none());
        }
        service.storage.logs.get().unwrap().add_log(LogEntry {
            occurred_at_ms: now_ms() - 1000, event_kind: EventKind::SignRequest,
            outcome: Outcome::Denied, client_id: None, key_id: None, source_ip: None,
            duration_ms: Some(1), reason_code: Some(ReasonCode::AccessDenied),
            signing_mode: Some(SigningMode::Bound),
        }).await.unwrap();
        let body = get(&service, &pair).await;
        assert_eq!(body["signing"]["available"], connected);
        assert_eq!(body["alarms"]["available"], true);
        assert_eq!(body["runtime"]["listeners"][0]["available"], true);
        let items = body["pending"]["items"].as_array().unwrap();
        assert_eq!(items.iter().any(|item| item["kind"] == "sign_denied"), connected);
        if connected {
            assert_eq!(body["signing"]["last_24h"]["denied"], 1);
        } else {
            assert!(body["pending"]["unavailable"].as_array().unwrap().iter()
                .any(|item| item["kind"] == "sign_logs" && item["reason"] == "signing_events_unavailable"));
        }
    }
}
