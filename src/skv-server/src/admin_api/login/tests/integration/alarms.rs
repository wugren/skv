use std::{
    env,
    sync::Once,
};

use http::StatusCode;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

use super::{access, der, Service};
use crate::alarm::{
    AlarmId, AlarmManager, AlarmManagerError, AlarmMessage, AlarmSendError, AlarmService,
};
use crate::audit::{AuditAction, AuditActor, AuditObject, AuditQuery};

const MISSING_SECRET: &str = "SKV_ALARM_IT021_MISSING";
const WEBHOOK_REF: &str = "SKV_ALARM_IT021_WEBHOOK";
const EMAIL_REF: &str = "SKV_ALARM_IT021_SMTP";

fn channels_url(service: &Service) -> String {
    format!("{}/api/admin/v1/alarms/channels", service.url)
}

fn detail_url(service: &Service, id: &str) -> String {
    format!("{}/api/admin/v1/alarms/channels/{id}", service.url)
}

fn test_url(service: &Service, id: &str) -> String {
    format!("{}/api/admin/v1/alarms/channels/{id}/test", service.url)
}

fn test_all_url(service: &Service) -> String {
    format!("{}/api/admin/v1/alarms/test", service.url)
}

fn webhook_body(id: &str, name: &str, kind: &str, reference: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "type": kind,
        "config": {"webhook": reference},
    })
}

fn email_body(id: &str, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "type": "email",
        "config": {
            "host": "smtp.example.com",
            "port": 465,
            "from": "alerts@example.com",
            "recipients": ["ops@example.com"],
            "credentials": EMAIL_REF,
        },
    })
}

async fn create(service: &Service, pair: &Value, body: Value) -> (StatusCode, Value) {
    let response = service
        .client
        .post(channels_url(service))
        .bearer_auth(access(pair))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn list(service: &Service, pair: &Value) -> Value {
    list_query(service, pair, "").await
}

async fn list_query(service: &Service, pair: &Value, query: &str) -> Value {
    let response = list_request(service, pair, query).await;
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

async fn list_status(service: &Service, pair: &Value, query: &str) -> StatusCode {
    list_request(service, pair, query).await.status()
}

async fn list_request(service: &Service, pair: &Value, query: &str) -> reqwest::Response {
    let url = if query.is_empty() {
        channels_url(service)
    } else {
        format!("{}?{query}", channels_url(service))
    };
    service
        .client
        .get(url)
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap()
}

fn route_request(service: &Service, method: &str, url: &str) -> reqwest::RequestBuilder {
    match method {
        "GET" => service.client.get(url),
        "PATCH" => service.client.patch(url).json(&json!({"enabled": false})),
        _ => service.client.post(url).json(&json!({})),
    }
}

async fn toggle(service: &Service, pair: &Value, id: &str, enabled: bool) -> (StatusCode, Value) {
    let response = service
        .client
        .patch(detail_url(service, id))
        .bearer_auth(access(pair))
        .json(&json!({"enabled": enabled}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn test_one(service: &Service, pair: &Value, id: &str) -> Value {
    let response = service
        .client
        .post(test_url(service, id))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

async fn test_all(service: &Service, pair: &Value) -> Value {
    let response = service
        .client
        .post(test_all_url(service))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

fn channel<'a>(page: &'a Value, id: &str) -> &'a Value {
    page["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == id)
        .unwrap_or_else(|| panic!("missing channel {id}: {page}"))
}

struct FakeAlarm {
    id: AlarmId,
    name: String,
    kind: &'static str,
    config: Vec<u8>,
    error: Option<AlarmSendError>,
}

fn fake_error(config: &[u8]) -> Option<AlarmSendError> {
    match config {
        b"timeout" => Some(AlarmSendError::Timeout),
        b"transport" => Some(AlarmSendError::Transport),
        b"transient" => Some(AlarmSendError::Transient),
        b"invalid_configuration" => Some(AlarmSendError::InvalidConfiguration),
        b"missing_credential" => Some(AlarmSendError::MissingCredential),
        b"rejected" | b"fail" => Some(AlarmSendError::Rejected),
        _ => None,
    }
}

impl FakeAlarm {
    fn new(id: &str, name: &str, config: &[u8]) -> Self {
        Self {
            id: AlarmId::new(id).unwrap(),
            name: name.into(),
            kind: "integration_fake",
            config: config.to_vec(),
            error: fake_error(config),
        }
    }
}

#[async_trait::async_trait]
impl AlarmService for FakeAlarm {
    fn register() -> Result<(), AlarmManagerError> {
        Ok(())
    }

    fn id(&self) -> &AlarmId {
        &self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        self.kind
    }

    fn encode_config(&self) -> Result<Vec<u8>, AlarmManagerError> {
        Ok(self.config.clone())
    }

    async fn send(&self, _message: &AlarmMessage) -> Result<(), AlarmSendError> {
        match self.error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

fn load_fake(
    id: AlarmId,
    name: String,
    config: &[u8],
) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
    Ok(Box::new(FakeAlarm {
        id,
        name,
        kind: "integration_fake",
        config: config.to_vec(),
        error: fake_error(config),
    }))
}

fn register_fake() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        AlarmManager::register_loader("integration_fake", load_fake).unwrap();
    });
}

fn manager(service: &Service) -> &AlarmManager {
    service.storage.alarms.get().expect("alarm manager")
}

async fn add_fake(service: &Service, id: &str, config: &[u8]) {
    register_fake();
    manager(service)
        .add(Box::new(FakeAlarm::new(id, id, config)))
        .await
        .unwrap();
}

async fn restart(service: Service) -> Service {
    let dir = service.dir.clone();
    service.stop().await;
    Service::start_in(dir, 10, true, false).await
}

#[tokio::test]
async fn t001_channel_list_and_toggle_persist() {
    let service = Service::start(10, true).await;
    let pair = service.login(true).await;
    assert_eq!(
        create(
            &service,
            &pair,
            webhook_body("alpha", "Alpha", "wecom", WEBHOOK_REF)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        create(
            &service,
            &pair,
            webhook_body("beta", "Beta", "feishu_lark", WEBHOOK_REF)
        )
        .await
        .0,
        StatusCode::OK
    );

    let page = list(&service, &pair).await;
    assert_eq!(page["summary"]["total"], 2);
    assert_eq!(page["summary"]["enabled"], 2);
    assert_eq!(channel(&page, "alpha")["name"], "Alpha");
    assert_eq!(channel(&page, "alpha")["kind"], "wecom");
    assert_eq!(channel(&page, "alpha")["state"], "enabled");
    let rendered = page.to_string();
    assert!(!rendered.contains("SKV_ALARM_"));
    assert!(!rendered.contains("webhook"));
    assert!(!rendered.contains("credentials"));

    let wecom = list_query(&service, &pair, "kind=wecom").await;
    assert_eq!(wecom["channels"].as_array().unwrap().len(), 1);
    assert_eq!(wecom["channels"][0]["id"], "alpha");
    let first = list_query(&service, &pair, "limit=1").await;
    assert_eq!(first["channels"].as_array().unwrap().len(), 1);
    assert_eq!(first["next_cursor"], "alpha");
    assert_eq!(
        list_query(&service, &pair, "cursor=alpha").await["channels"][0]["id"],
        "beta"
    );

    let (status, body) = toggle(&service, &pair, "alpha", false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "paused");
    assert_eq!(channel(&list(&service, &pair).await, "alpha")["state"], "paused");

    let paused = list_query(&service, &pair, "state=paused").await;
    assert_eq!(paused["channels"].as_array().unwrap().len(), 1);
    assert_eq!(paused["channels"][0]["id"], "alpha");
    let enabled = list_query(&service, &pair, "state=enabled").await;
    assert_eq!(enabled["channels"].as_array().unwrap().len(), 1);
    assert_eq!(enabled["channels"][0]["id"], "beta");

    for query in [
        "state=bogus",
        "kind=bogus",
        "limit=0",
        "limit=201",
        "cursor=bad!",
    ] {
        assert_eq!(
            list_status(&service, &pair, query).await,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }

    let (status, _) = toggle(&service, &pair, "alpha", true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(channel(&list(&service, &pair).await, "alpha")["state"], "enabled");

    let response = service
        .client
        .patch(detail_url(&service, "alpha"))
        .bearer_auth(access(&pair))
        .json(&json!({"enabled": false, "config": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(channel(&list(&service, &pair).await, "alpha")["state"], "enabled");

    let (status, _) = toggle(&service, &pair, "missing", true).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = toggle(&service, &pair, "alpha", false).await;
    assert_eq!(status, StatusCode::OK);
    let service = restart(service).await;
    let pair = service.login(true).await;
    let page = list(&service, &pair).await;
    assert_eq!(channel(&page, "alpha")["state"], "paused");
    assert_eq!(channel(&page, "beta")["state"], "enabled");
}

#[tokio::test]
async fn t002_single_channel_test_reports_outcome() {
    let service = Service::start(10, true).await;
    let pair = service.login(true).await;
    // The reference must resolve to no environment value.
    unsafe {
        env::remove_var(MISSING_SECRET);
    }
    assert_eq!(
        create(
            &service,
            &pair,
            webhook_body("missing", "Missing", "wecom", MISSING_SECRET)
        )
        .await
        .0,
        StatusCode::OK
    );
    let body = test_one(&service, &pair, "missing").await;
    assert_eq!(body["outcome"], "failed");
    assert_eq!(body["reason"], "missing_credential");
    assert!(!body.to_string().contains(MISSING_SECRET));

    assert_eq!(
        create(
            &service,
            &pair,
            webhook_body("paused", "Paused", "wecom", WEBHOOK_REF)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(toggle(&service, &pair, "paused", false).await.0, StatusCode::OK);
    let body = test_one(&service, &pair, "paused").await;
    assert_eq!(body["outcome"], "skipped_paused");
    assert!(body.get("reason").is_none());

    add_fake(&service, "fake-sent", b"ok").await;
    let body = test_one(&service, &pair, "fake-sent").await;
    assert_eq!(body["outcome"], "sent");
    assert!(!body.to_string().contains("SKV_ALARM_"));

    for (id, config, reason) in [
        ("fake-timeout", b"timeout".as_slice(), "timeout"),
        ("fake-transport", b"transport".as_slice(), "transport"),
        ("fake-transient", b"transient".as_slice(), "transient"),
        (
            "fake-invalid",
            b"invalid_configuration".as_slice(),
            "invalid_configuration",
        ),
        (
            "fake-missing",
            b"missing_credential".as_slice(),
            "missing_credential",
        ),
        ("fake-rejected", b"rejected".as_slice(), "rejected"),
    ] {
        add_fake(&service, id, config).await;
        let body = test_one(&service, &pair, id).await;
        assert_eq!(body["outcome"], "failed");
        assert_eq!(body["reason"], reason);
    }

    let response = service
        .client
        .post(test_url(&service, "unknown"))
        .bearer_auth(access(&pair))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn t003_all_enabled_channels_test_isolates_failures() {
    let service = Service::start(10, true).await;
    let pair = service.login(true).await;
    add_fake(&service, "fake-sent", b"ok").await;
    add_fake(&service, "fake-fail", b"fail").await;
    assert_eq!(
        create(
            &service,
            &pair,
            webhook_body("paused", "Paused", "wecom", WEBHOOK_REF)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(toggle(&service, &pair, "paused", false).await.0, StatusCode::OK);

    let body = test_all(&service, &pair).await;
    let entries = body["channels"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(
        entries.iter().all(|entry| entry["id"] != "paused"),
        "paused channel must not be attempted: {body}"
    );
    let sent = entries
        .iter()
        .find(|entry| entry["id"] == "fake-sent")
        .unwrap();
    assert_eq!(sent["outcome"], "sent");
    let failed = entries
        .iter()
        .find(|entry| entry["id"] == "fake-fail")
        .unwrap();
    assert_eq!(failed["outcome"], "failed");
    assert_eq!(failed["reason"], "rejected");
    assert_eq!(body["summary"]["sent"], 1);
    assert_eq!(body["summary"]["failed"], 1);
    assert_eq!(body["summary"]["skipped_paused"], 0);
}

#[tokio::test]
async fn t004_admin_access_and_audit_boundary() {
    let service = Service::start(10, true).await;
    let pair = service.login(true).await;

    let routes = [
        ("GET", channels_url(&service)),
        ("POST", channels_url(&service)),
        ("PATCH", detail_url(&service, "ghost")),
        ("POST", test_url(&service, "ghost")),
        ("POST", test_all_url(&service)),
    ];
    for (method, url) in &routes {
        let response = route_request(&service, method, url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {url}");
    }

    let expired = encode(
        &Header::new(Algorithm::EdDSA),
        &json!({"sub":"skv-server-admin","iat":1,"exp":901,"data":{"subject":"admin","nonce":"demo"}}),
        &EncodingKey::from_ed_der(&der()),
    )
    .unwrap();
    let refresh = pair["refresh_session"].as_str().unwrap().to_owned();
    for token in ["invalid-token".to_owned(), expired, refresh] {
        for (method, url) in &routes {
            let response = route_request(&service, method, url)
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {url}");
        }
    }

    let issued = service
        .client
        .post(format!("{}/api/admin/v1/client-credentials", service.url))
        .bearer_auth(access(&pair))
        .json(&json!({
            "label": "alarm-boundary",
            "environment": "production",
            "allowed_keys": [],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(issued.status(), StatusCode::OK);
    let issued: Value = issued.json().await.unwrap();
    let client_token = issued["token"].as_str().unwrap();
    for (method, url) in &routes {
        let response = route_request(&service, method, url)
            .bearer_auth(client_token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {url}");
    }

    assert_eq!(
        create(
            &service,
            &pair,
            webhook_body("alpha", "Alpha", "wecom", WEBHOOK_REF)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(toggle(&service, &pair, "alpha", false).await.0, StatusCode::OK);

    let audit = service.storage.audit.get().unwrap().clone();
    let page = audit
        .query(AuditQuery {
            actor: Some(AuditActor::Administrator("admin".into())),
            action: Some(AuditAction::AlarmChannelChanged),
            before_seq: None,
            limit: 200,
        })
        .await
        .unwrap();
    let expected = AlarmId::new("alpha").unwrap();
    assert!(page.entries.iter().any(|entry| {
        entry.object.as_ref() == Some(&AuditObject::AlarmChannel(expected.clone()))
    }));
    assert_eq!(
        page.entries
            .iter()
            .filter(|entry| {
                entry.object.as_ref() == Some(&AuditObject::AlarmChannel(expected.clone()))
            })
            .count(),
        2,
        "create and toggle each record one audit event"
    );

    let channels = list(&service, &pair).await;
    assert!(
        channels["channels"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["id"] != "ghost")
    );

    // A committed change with an unavailable audit log reports completion.
    sqlx::query("DROP TABLE skv_audit_events")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    let (status, body) = create(
        &service,
        &pair,
        webhook_body("audit-fail", "Audit Fail", "wecom", WEBHOOK_REF),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["operation_completed"], true);
    assert_eq!(body["id"], "audit-fail");
    assert_eq!(
        channel(&list(&service, &pair).await, "audit-fail")["state"],
        "enabled"
    );

    // Alarm storage that is not initialized rejects every operation.
    let cold = Service::start(2, false).await;
    let cold_pair = cold.login(true).await;
    let cold_requests = [
        ("GET", channels_url(&cold), json!(null)),
        (
            "POST",
            channels_url(&cold),
            webhook_body("cold", "Cold", "wecom", WEBHOOK_REF),
        ),
        ("PATCH", detail_url(&cold, "ghost"), json!({"enabled": false})),
        ("POST", test_url(&cold, "ghost"), json!(null)),
        ("POST", test_all_url(&cold), json!(null)),
    ];
    for (method, url, body) in cold_requests {
        let request = match method {
            "GET" => cold.client.get(&url),
            "PATCH" => cold.client.patch(&url).json(&body),
            _ => cold.client.post(&url).json(&body),
        };
        let response = request
            .bearer_auth(access(&cold_pair))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {url}"
        );
    }
}

#[tokio::test]
async fn t005_channel_creation_and_validation() {
    let service = Service::start(10, true).await;
    let pair = service.login(true).await;

    for body in [
        webhook_body("wecom", "WeCom", "wecom", WEBHOOK_REF),
        webhook_body("feishu", "Feishu", "feishu_lark", WEBHOOK_REF),
        email_body("mail", "Mail"),
    ] {
        assert_eq!(create(&service, &pair, body).await.0, StatusCode::OK);
    }
    let page = list(&service, &pair).await;
    for id in ["wecom", "feishu", "mail"] {
        assert_eq!(channel(&page, id)["state"], "enabled");
    }
    assert_eq!(page["summary"]["total"], 3);

    let (status, _) = create(
        &service,
        &pair,
        webhook_body("wecom", "Replaced", "wecom", WEBHOOK_REF),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(channel(&list(&service, &pair).await, "wecom")["name"], "WeCom");

    let (status, _) = create(
        &service,
        &pair,
        webhook_body("syslog", "Syslog", "syslog", WEBHOOK_REF),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = create(
        &service,
        &pair,
        webhook_body("plain", "Plain", "wecom", "https://example.com/hook"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = create(
        &service,
        &pair,
        json!({
            "id": "mail-broken",
            "name": "Mail Broken",
            "type": "email",
            "config": {
                "host": "smtp.example.com",
                "port": 465,
                "from": "alerts@example.com",
                "recipients": [],
                "credentials": EMAIL_REF,
            },
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let service = restart(service).await;
    let pair = service.login(true).await;
    let page = list(&service, &pair).await;
    assert_eq!(page["summary"]["total"], 3);
    for id in ["wecom", "feishu", "mail"] {
        assert_eq!(channel(&page, id)["state"], "enabled");
    }
}

#[tokio::test]
async fn fix025_concurrent_toggle_audits_only_changes() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    let id = "audit025";
    assert_eq!(create(&service, &pair, webhook_body(id, "Example", "wecom", WEBHOOK_REF)).await.0,
        StatusCode::OK);
    let pause = || toggle(&service, &pair, id, false);
    let (first, second, third) = tokio::join!(pause(), pause(), pause());
    for (status, body) in [first, second, third, pause().await] {
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["state"], "paused");
    }
    let audit = service.storage.audit.get().unwrap();
    let count = || async {
        audit.query(AuditQuery {
            actor: None, action: Some(AuditAction::AlarmChannelChanged),
            before_seq: None, limit: 50,
        }).await.unwrap().entries.len()
    };
    assert_eq!(count().await, 2, "one create and one pause");
    assert_eq!(toggle(&service, &pair, id, true).await.0, StatusCode::OK);
    assert_eq!(count().await, 3, "one resume");
    sqlx::query("DROP TABLE skv_audit_events").execute(&service.storage.pool).await.unwrap();
    let (status, body) = pause().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["operation_completed"], true);
    assert_eq!(body["id"], id);
    assert_eq!(pause().await.0, StatusCode::OK, "retry should be a no-op");
}
