use std::sync::Once;

use http::StatusCode;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

use super::{access, der, Service};
use crate::alarm::{
    AlarmManager, AlarmManagerError, AlarmMessage, AlarmSendError, AlarmService, ChannelName,
};
use crate::audit::{AuditAction, AuditActor, AuditObject, AuditQuery};

const WECOM_URL: &str =
    "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=it021-wecom-token";
const FEISHU_URL: &str = "https://open.feishu.cn/open-apis/bot/v2/hook/it021-feishu-token";

fn channels_url(service: &Service) -> String {
    format!("{}/api/admin/v1/alarms/channels", service.url)
}

fn encoded_component(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn detail_url(service: &Service, name: &str) -> String {
    format!(
        "{}/api/admin/v1/alarms/channels/{}",
        service.url,
        encoded_component(name)
    )
}

fn test_url(service: &Service, name: &str) -> String {
    format!(
        "{}/api/admin/v1/alarms/channels/{}/test",
        service.url,
        encoded_component(name)
    )
}

fn test_all_url(service: &Service) -> String {
    format!("{}/api/admin/v1/alarms/test", service.url)
}

fn webhook_body(name: &str, kind: &str, webhook: &str) -> Value {
    json!({
        "name": name,
        "type": kind,
        "config": {"webhook": webhook},
    })
}

fn feishu_body(name: &str, secret: Option<&str>) -> Value {
    let mut config = json!({"webhook": FEISHU_URL});
    if let Some(secret) = secret {
        config["secret"] = json!(secret);
    }
    json!({
        "name": name,
        "type": "feishu_lark",
        "config": config,
    })
}

fn email_config() -> Value {
    json!({
        "host": "smtp.example.com",
        "port": 465,
        "from": "alerts@example.com",
        "recipients": ["ops@example.com"],
        "username": "synthetic-user",
        "password": "synthetic-smtp-password",
    })
}

fn email_body(name: &str) -> Value {
    json!({
        "name": name,
        "type": "email",
        "config": email_config(),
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
    let mut url = reqwest::Url::parse(&channels_url(service)).unwrap();
    if !query.is_empty() {
        url.set_query(Some(query));
    }
    service
        .client
        .get(url)
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap()
}

async fn list_cursor(service: &Service, pair: &Value, cursor: &str, limit: u32) -> Value {
    let response = service
        .client
        .get(channels_url(service))
        .bearer_auth(access(pair))
        .query(&[("cursor", cursor), ("limit", &limit.to_string())])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

fn route_request(service: &Service, method: &str, url: &str) -> reqwest::RequestBuilder {
    match method {
        "GET" => service.client.get(url),
        "PATCH" => service.client.patch(url).json(&json!({"enabled": false})),
        _ => service.client.post(url).json(&json!({})),
    }
}

async fn toggle(service: &Service, pair: &Value, name: &str, enabled: bool) -> (StatusCode, Value) {
    let response = service
        .client
        .patch(detail_url(service, name))
        .bearer_auth(access(pair))
        .json(&json!({"enabled": enabled}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn test_one(service: &Service, pair: &Value, name: &str) -> Value {
    let response = service
        .client
        .post(test_url(service, name))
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

fn channel<'a>(page: &'a Value, name: &str) -> &'a Value {
    page["channels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == name)
        .unwrap_or_else(|| panic!("missing channel {name}: {page}"))
}

struct FakeAlarm {
    name: ChannelName,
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
        b"rejected" | b"fail" => Some(AlarmSendError::Rejected),
        _ => None,
    }
}

impl FakeAlarm {
    fn new(name: &str, config: &[u8]) -> Self {
        Self {
            name: ChannelName::new(name).unwrap(),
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

    fn name(&self) -> &ChannelName {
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
    name: ChannelName,
    config: &[u8],
) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
    Ok(Box::new(FakeAlarm {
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

async fn add_fake(service: &Service, name: &str, config: &[u8]) {
    register_fake();
    manager(service)
        .add(Box::new(FakeAlarm::new(name, config)))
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
            webhook_body("Alpha", "wecom", WECOM_URL)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        create(
            &service,
            &pair,
            webhook_body("Beta", "feishu_lark", FEISHU_URL)
        )
        .await
        .0,
        StatusCode::OK
    );

    let page = list(&service, &pair).await;
    assert_eq!(page["summary"]["total"], 2);
    assert_eq!(page["summary"]["enabled"], 2);
    assert_eq!(channel(&page, "Alpha")["kind"], "wecom");
    assert_eq!(channel(&page, "Alpha")["state"], "enabled");
    assert_eq!(channel(&page, "Beta")["kind"], "feishu_lark");
    assert_eq!(channel(&page, "Beta")["state"], "enabled");
    let rendered = page.to_string();
    assert!(!rendered.contains("it021-wecom-token"));
    assert!(!rendered.contains("it021-feishu-token"));
    assert!(!rendered.contains("SKV_ALARM_"));
    assert!(!rendered.contains("\"id\""));
    assert!(!rendered.contains("\"webhook\""));
    assert!(!rendered.contains("\"credentials\""));

    let wecom = list_query(&service, &pair, "kind=wecom").await;
    assert_eq!(wecom["channels"].as_array().unwrap().len(), 1);
    assert_eq!(wecom["channels"][0]["name"], "Alpha");
    let first = list_query(&service, &pair, "limit=1").await;
    assert_eq!(first["channels"].as_array().unwrap().len(), 1);
    assert_eq!(first["next_cursor"], "Alpha");
    assert_eq!(
        list_query(&service, &pair, "cursor=Alpha").await["channels"][0]["name"],
        "Beta"
    );

    let (status, body) = toggle(&service, &pair, "Alpha", false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["state"], "paused");
    assert_eq!(body["name"], "Alpha");
    assert!(body.get("id").is_none());
    assert_eq!(channel(&list(&service, &pair).await, "Alpha")["state"], "paused");

    let paused = list_query(&service, &pair, "state=paused").await;
    assert_eq!(paused["channels"].as_array().unwrap().len(), 1);
    assert_eq!(paused["channels"][0]["name"], "Alpha");
    let enabled = list_query(&service, &pair, "state=enabled").await;
    assert_eq!(enabled["channels"].as_array().unwrap().len(), 1);
    assert_eq!(enabled["channels"][0]["name"], "Beta");

    for query in [
        "state=bogus",
        "kind=bogus",
        "limit=0",
        "limit=201",
        "cursor=.",
    ] {
        assert_eq!(
            list_status(&service, &pair, query).await,
            StatusCode::BAD_REQUEST,
            "{query}"
        );
    }

    let (status, _) = toggle(&service, &pair, "Alpha", true).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(channel(&list(&service, &pair).await, "Alpha")["state"], "enabled");

    let response = service
        .client
        .patch(detail_url(&service, "Alpha"))
        .bearer_auth(access(&pair))
        .json(&json!({"enabled": false, "config": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(channel(&list(&service, &pair).await, "Alpha")["state"], "enabled");

    let (status, _) = toggle(&service, &pair, "missing", true).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = toggle(&service, &pair, "Alpha", false).await;
    assert_eq!(status, StatusCode::OK);
    let service = restart(service).await;
    let pair = service.login(true).await;
    let page = list(&service, &pair).await;
    assert_eq!(channel(&page, "Alpha")["state"], "paused");
    assert_eq!(channel(&page, "Beta")["state"], "enabled");
}

#[tokio::test]
async fn t002_single_channel_test_reports_outcome() {
    let service = Service::start(10, true).await;
    let pair = service.login(true).await;
    assert_eq!(
        create(
            &service,
            &pair,
            webhook_body("Paused", "wecom", WECOM_URL)
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(toggle(&service, &pair, "Paused", false).await.0, StatusCode::OK);
    let body = test_one(&service, &pair, "Paused").await;
    assert_eq!(body["name"], "Paused");
    assert_eq!(body["outcome"], "skipped_paused");
    assert!(body.get("reason").is_none());
    assert!(body.get("id").is_none());
    assert!(!body.to_string().contains("it021-wecom-token"));

    add_fake(&service, "fake-sent", b"ok").await;
    let body = test_one(&service, &pair, "fake-sent").await;
    assert_eq!(body["name"], "fake-sent");
    assert_eq!(body["outcome"], "sent");
    assert!(!body.to_string().contains("SKV_ALARM_"));

    for (name, config, reason) in [
        ("fake-timeout", b"timeout".as_slice(), "timeout"),
        ("fake-transport", b"transport".as_slice(), "transport"),
        ("fake-transient", b"transient".as_slice(), "transient"),
        (
            "fake-invalid",
            b"invalid_configuration".as_slice(),
            "invalid_configuration",
        ),
        ("fake-rejected", b"rejected".as_slice(), "rejected"),
    ] {
        add_fake(&service, name, config).await;
        let body = test_one(&service, &pair, name).await;
        assert_eq!(body["name"], name);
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
        create(&service, &pair, webhook_body("Paused", "wecom", WECOM_URL))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(toggle(&service, &pair, "Paused", false).await.0, StatusCode::OK);

    let body = test_all(&service, &pair).await;
    let entries = body["channels"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(
        entries.iter().all(|entry| entry["name"] != "Paused"),
        "paused channel must not be attempted: {body}"
    );
    let sent = entries
        .iter()
        .find(|entry| entry["name"] == "fake-sent")
        .unwrap();
    assert_eq!(sent["outcome"], "sent");
    let failed = entries
        .iter()
        .find(|entry| entry["name"] == "fake-fail")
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
        create(&service, &pair, webhook_body("Alpha", "wecom", WECOM_URL))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(toggle(&service, &pair, "Alpha", false).await.0, StatusCode::OK);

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
    let expected = ChannelName::new("Alpha").unwrap();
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
            .all(|entry| entry["name"] != "ghost")
    );

    // A committed change with an unavailable audit log reports completion.
    sqlx::query("DROP TABLE skv_audit_events")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    let (status, body) = create(
        &service,
        &pair,
        webhook_body("Audit Fail", "wecom", WECOM_URL),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["operation_completed"], true);
    assert_eq!(body["name"], "Audit Fail");
    assert!(body.get("id").is_none());
    assert_eq!(
        channel(&list(&service, &pair).await, "Audit Fail")["state"],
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
            webhook_body("Cold", "wecom", WECOM_URL),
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
        webhook_body("WeCom", "wecom", WECOM_URL),
        webhook_body("Feishu", "feishu_lark", FEISHU_URL),
        email_body("Mail"),
    ] {
        let (status, created) = create(&service, &pair, body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(created["state"], "enabled");
        assert!(created.get("id").is_none());
    }
    let page = list(&service, &pair).await;
    for name in ["WeCom", "Feishu", "Mail"] {
        assert_eq!(channel(&page, name)["state"], "enabled");
    }
    assert_eq!(page["summary"]["total"], 3);

    let (status, _) = create(
        &service,
        &pair,
        webhook_body("WeCom", "wecom", WECOM_URL),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(channel(&list(&service, &pair).await, "WeCom")["kind"], "wecom");

    let (status, _) = create(
        &service,
        &pair,
        webhook_body("Syslog", "syslog", WECOM_URL),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = create(
        &service,
        &pair,
        webhook_body("Plain", "wecom", "https://example.com/hook"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let mut broken_email = email_body("Mail Broken");
    broken_email["config"]["recipients"] = json!([]);
    assert_eq!(
        create(&service, &pair, broken_email).await.0,
        StatusCode::BAD_REQUEST
    );

    let service = restart(service).await;
    let pair = service.login(true).await;
    let page = list(&service, &pair).await;
    assert_eq!(page["summary"]["total"], 3);
    for name in ["WeCom", "Feishu", "Mail"] {
        assert_eq!(channel(&page, name)["state"], "enabled");
    }
}

#[tokio::test]
async fn t006_direct_names_paths_pagination_and_restore() {
    let service = Service::start(12, true).await;
    let pair = service.login(true).await;
    let first_name = "alpha 通知";
    let second_name = "beta 通知";
    let (status, created) = create(
        &service,
        &pair,
        webhook_body(first_name, "wecom", WECOM_URL),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["name"], first_name);
    assert_eq!(created["kind"], "wecom");
    assert_eq!(created["state"], "enabled");
    assert!(created.get("id").is_none());

    let (status, created) = create(
        &service,
        &pair,
        webhook_body(second_name, "feishu_lark", FEISHU_URL),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["name"], second_name);
    assert!(created.get("id").is_none());

    let (status, created) = create(&service, &pair, email_body("email 通知")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["name"], "email 通知");
    let rendered_created = created.to_string();
    assert!(!rendered_created.contains("synthetic-user"));
    assert!(!rendered_created.contains("synthetic-smtp-password"));

    let page = list_query(&service, &pair, "limit=1").await;
    let entries = page["channels"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], first_name);
    assert!(entries[0].get("id").is_none());
    assert_eq!(page["next_cursor"], first_name);

    let next_page = list_cursor(&service, &pair, page["next_cursor"].as_str().unwrap(), 1).await;
    assert_eq!(next_page["channels"][0]["name"], second_name);
    assert_eq!(next_page["next_cursor"], second_name);
    let last_page =
        list_cursor(&service, &pair, next_page["next_cursor"].as_str().unwrap(), 1).await;
    assert_eq!(last_page["channels"][0]["name"], "email 通知");
    assert!(last_page["next_cursor"].is_null());

    let (status, body) = toggle(&service, &pair, first_name, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["name"], first_name);
    assert_eq!(body["state"], "paused");
    assert!(body.get("id").is_none());
    let paused_test = test_one(&service, &pair, first_name).await;
    assert_eq!(paused_test["name"], first_name);
    assert_eq!(paused_test["outcome"], "skipped_paused");

    add_fake(&service, "fake-sent", b"ok").await;
    let sent = test_one(&service, &pair, "fake-sent").await;
    assert_eq!(sent["name"], "fake-sent");
    assert_eq!(sent["outcome"], "sent");
    assert!(sent.get("id").is_none());

    let service = restart(service).await;
    let pair = service.login(true).await;
    let page = list(&service, &pair).await;
    assert_eq!(page["summary"]["total"], 4);
    assert_eq!(page["summary"]["paused"], 1);
    assert_eq!(page["summary"]["enabled"], 3);
    assert_eq!(channel(&page, first_name)["state"], "paused");
    assert_eq!(channel(&page, second_name)["state"], "enabled");
    assert_eq!(channel(&page, "email 通知")["state"], "enabled");
    assert_eq!(channel(&page, "fake-sent")["state"], "enabled");
    let rendered = page.to_string();
    for sensitive in [
        "it021-wecom-token",
        "it021-feishu-token",
        "synthetic-user",
        "synthetic-smtp-password",
        "\"id\"",
    ] {
        assert!(!rendered.contains(sensitive), "leak: {sensitive}");
    }
}

#[tokio::test]
async fn t007_validation_duplicates_and_privacy_boundaries() {
    let service = Service::start(14, true).await;
    let pair = service.login(true).await;
    assert_eq!(
        create(&service, &pair, webhook_body("Alpha", "wecom", WECOM_URL))
            .await
            .0,
        StatusCode::OK
    );
    let audit = service.storage.audit.get().unwrap().clone();
    let audit_count = || async {
        audit
            .query(AuditQuery {
                actor: None,
                action: Some(AuditAction::AlarmChannelChanged),
                before_seq: None,
                limit: 200,
            })
            .await
            .unwrap()
            .entries
            .len()
    };
    assert_eq!(audit_count().await, 1);

    let long_name = "a".repeat(129);
    for name in ["", "   ", ".", "..", "a/b", "a\\b", "bad\nname", &long_name] {
        let (status, body) = create(
            &service,
            &pair,
            webhook_body(name, "wecom", WECOM_URL),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "name {name:?}: {body}");
    }

    let old_credentials = json!({
        "name": "old-credentials",
        "type": "email",
        "config": {
            "host": "smtp.example.com",
            "port": 465,
            "from": "alerts@example.com",
            "recipients": ["ops@example.com"],
            "credentials": "SKV_ALARM_IT021_SMTP",
        },
    });
    let mut empty_username = email_body("empty-username");
    empty_username["config"]["username"] = json!("");
    let mut empty_password = email_body("empty-password");
    empty_password["config"]["password"] = json!("");
    let mut missing_username = email_body("missing-username");
    missing_username["config"]
        .as_object_mut()
        .unwrap()
        .remove("username");
    let invalid_bodies = [
        (
            "explicit-id",
            json!({
                "id": "legacy-id",
                "name": "explicit-id",
                "type": "wecom",
                "config": {"webhook": WECOM_URL},
            }),
        ),
        ("env-ref", webhook_body("env-ref", "wecom", "SKV_ALARM_IT021_WEBHOOK")),
        ("http", webhook_body("http", "wecom", "http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x")),
        (
            "wrong-host",
            webhook_body("wrong-host", "wecom", "https://example.test/cgi-bin/webhook/send?key=x"),
        ),
        (
            "wrong-query",
            webhook_body(
                "wrong-query",
                "wecom",
                "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x&extra=1",
            ),
        ),
        ("mismatched-url", webhook_body("mismatched-url", "wecom", FEISHU_URL)),
        (
            "feishu-env",
            webhook_body("feishu-env", "feishu_lark", "SKV_ALARM_IT021_FEISHU"),
        ),
        ("unknown-type", webhook_body("unknown-type", "syslog", WECOM_URL)),
        ("old-credentials", old_credentials),
        ("empty-username", empty_username),
        ("empty-password", empty_password),
        ("missing-username", missing_username),
        (
            "unknown-field",
            json!({
                "name": "unknown-field",
                "type": "wecom",
                "config": {"webhook": WECOM_URL},
                "extra": true,
            }),
        ),
    ];
    for (label, body) in invalid_bodies {
        let (status, response) = create(&service, &pair, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {response}");
        let rendered = response.to_string();
        for sensitive in [
            "it021-wecom-token",
            "it021-feishu-token",
            "synthetic-user",
            "synthetic-smtp-password",
            "\"id\"",
        ] {
            assert!(!rendered.contains(sensitive), "{label} leak: {sensitive}");
        }
    }
    assert_eq!(audit_count().await, 1, "rejected creates must not audit");

    let (status, _) = create(&service, &pair, webhook_body("Alpha", "wecom", WECOM_URL)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(audit_count().await, 1, "duplicate create must not audit");

    let bad_percent = format!("{}/api/admin/v1/alarms/channels/%ZZ", service.url);
    assert_eq!(
        service
            .client
            .patch(&bad_percent)
            .bearer_auth(access(&pair))
            .json(&json!({"enabled": false}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    for invalid_segment in ["%2F", "%5C", "%00"] {
        let invalid = format!(
            "{}/api/admin/v1/alarms/channels/{invalid_segment}",
            service.url
        );
        assert_eq!(
            service
                .client
                .patch(&invalid)
                .bearer_auth(access(&pair))
                .json(&json!({"enabled": false}))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST,
            "{invalid_segment}"
        );
    }
    let missing = format!(
        "{}/api/admin/v1/alarms/channels/{}",
        service.url,
        encoded_component("missing name")
    );
    assert_eq!(
        service
            .client
            .patch(&missing)
            .bearer_auth(access(&pair))
            .json(&json!({"enabled": false}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    let page = list(&service, &pair).await;
    assert_eq!(page["summary"]["total"], 1);
    let rendered = page.to_string();
    for sensitive in ["it021-wecom-token", "synthetic-user", "synthetic-smtp-password"] {
        assert!(!rendered.contains(sensitive));
    }

    sqlx::query(
        "INSERT INTO skv_alarm_service_v1 (name, kind, config, enabled)
         VALUES ('Legacy Env', 'wecom', ?, 1)",
    )
    .bind(&br#"{"webhook":"SKV_ALARM_LEGACY"}"#[..])
    .execute(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(
        AlarmManager::open(service.storage.pool.clone()).await.err(),
        Some(AlarmManagerError::InvalidConfig)
    );
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT config FROM skv_alarm_service_v1 WHERE name = 'Legacy Env'",
    )
    .fetch_one(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(stored.as_slice(), &br#"{"webhook":"SKV_ALARM_LEGACY"}"#[..]);
}

#[tokio::test]
async fn t008_feishu_secret_creation_and_validation() {
    let service = Service::start(16, true).await;
    let pair = service.login(true).await;
    let secret = "it021-feishu-signing-secret";
    let (status, created) = create(
        &service,
        &pair,
        feishu_body("Feishu Signed", Some(&format!("  {secret}  "))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(created["name"], "Feishu Signed");
    assert_eq!(created["kind"], "feishu_lark");
    assert_eq!(created["state"], "enabled");
    assert!(created.get("id").is_none());
    let rendered_created = created.to_string();
    assert!(!rendered_created.contains(secret));
    assert!(!rendered_created.contains("it021-feishu-token"));

    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT config FROM skv_alarm_service_v1 WHERE name = 'Feishu Signed'",
    )
    .fetch_one(&service.storage.pool)
    .await
    .unwrap();
    let stored: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(stored["webhook"], FEISHU_URL);
    assert_eq!(stored["secret"], secret);

    let audit = service.storage.audit.get().unwrap().clone();
    let audit_count = || async {
        audit
            .query(AuditQuery {
                actor: None,
                action: Some(AuditAction::AlarmChannelChanged),
                before_seq: None,
                limit: 200,
            })
            .await
            .unwrap()
            .entries
            .len()
    };
    assert_eq!(audit_count().await, 1);
    let entries = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::AlarmChannelChanged),
            before_seq: None,
            limit: 200,
        })
        .await
        .unwrap()
        .entries;
    assert!(entries.iter().any(|entry| {
        entry.object.as_ref()
            == Some(&AuditObject::AlarmChannel(
                ChannelName::new("Feishu Signed").unwrap(),
            ))
    }));
    for entry in &entries {
        let rendered = format!("{entry:?}");
        assert!(!rendered.contains(secret));
        assert!(!rendered.contains("it021-feishu-token"));
    }

    let long_secret = "s".repeat(257);
    let invalid_bodies = [
        ("empty-secret", feishu_body("Empty Secret", Some(""))),
        ("blank-secret", feishu_body("Blank Secret", Some("   "))),
        (
            "control-secret",
            feishu_body("Control Secret", Some("bad\nsecret")),
        ),
        (
            "long-secret",
            feishu_body("Long Secret", Some(&long_secret)),
        ),
        (
            "wecom-secret",
            json!({
                "name": "WeCom Secret",
                "type": "wecom",
                "config": {"webhook": WECOM_URL, "secret": "unexpected"},
            }),
        ),
        (
            "feishu-unknown-field",
            json!({
                "name": "Feishu Unknown",
                "type": "feishu_lark",
                "config": {"webhook": FEISHU_URL, "secret": secret, "extra": true},
            }),
        ),
    ];
    for (label, body) in invalid_bodies {
        let (status, response) = create(&service, &pair, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {response}");
        let rendered = response.to_string();
        for sensitive in [secret, "it021-feishu-token", "unexpected"] {
            assert!(!rendered.contains(sensitive), "{label} leak: {sensitive}");
        }
    }
    let page = list(&service, &pair).await;
    assert_eq!(page["summary"]["total"], 1);
    let rendered = page.to_string();
    assert!(!rendered.contains(secret));
    assert!(!rendered.contains("it021-feishu-token"));
    assert_eq!(audit_count().await, 1, "rejected creates must not audit");

    let service = restart(service).await;
    let pair = service.login(true).await;
    let page = list(&service, &pair).await;
    assert_eq!(page["summary"]["total"], 1);
    assert_eq!(page["summary"]["enabled"], 1);
    assert_eq!(channel(&page, "Feishu Signed")["kind"], "feishu_lark");
    assert_eq!(channel(&page, "Feishu Signed")["state"], "enabled");
    let rendered = page.to_string();
    assert!(!rendered.contains(secret));
    assert!(!rendered.contains("it021-feishu-token"));
}

#[tokio::test]
async fn fix025_concurrent_toggle_audits_only_changes() {
    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    let name = "audit025";
    assert_eq!(
        create(&service, &pair, webhook_body(name, "wecom", WECOM_URL)).await.0,
        StatusCode::OK
    );
    let pause = || toggle(&service, &pair, name, false);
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
    assert_eq!(toggle(&service, &pair, name, true).await.0, StatusCode::OK);
    assert_eq!(count().await, 3, "one resume");
    sqlx::query("DROP TABLE skv_audit_events").execute(&service.storage.pool).await.unwrap();
    let (status, body) = pause().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["operation_completed"], true);
    assert_eq!(body["name"], name);
    assert!(body.get("id").is_none());
    assert_eq!(pause().await.0, StatusCode::OK, "retry should be a no-op");
}
