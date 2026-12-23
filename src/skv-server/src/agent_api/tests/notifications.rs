use super::*;
use std::collections::HashMap;
use std::sync::{Mutex, Once, OnceLock};

use crate::alarm::{
    AlarmManager, AlarmManagerError, AlarmMessage, AlarmSendError, AlarmService, ChannelName,
    DeliveryOutcome,
};
use crate::notification::{NotificationSetting, SettingPatch};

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
            if entry.len() >= count || tokio::time::Instant::now() >= deadline {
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
        AlarmManager::register_loader("notify_agent_capture", load_capture).unwrap();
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
        "notify_agent_capture"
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

fn channel(name: &str) -> ChannelName {
    ChannelName::new(name).unwrap()
}

#[tokio::test]
async fn integration_t005_sign_notification_success_failure_channels_and_isolation() {
    let service = TestService::start(true).await;
    register_capture();
    for name in ["s-a", "s-b", "s-paused", "s-other", "s-fail"] {
        drain(name);
    }
    let storage = service.storage.clone();
    let alarms = storage.alarms.get().expect("alarm manager");
    alarms.add(Box::new(CaptureAlarm {
        name: channel("s-a"),
        config: b"ok".to_vec(),
    })).await.unwrap();
    alarms.add(Box::new(CaptureAlarm {
        name: channel("s-b"),
        config: b"ok".to_vec(),
    })).await.unwrap();
    alarms.add(Box::new(CaptureAlarm {
        name: channel("s-paused"),
        config: b"ok".to_vec(),
    })).await.unwrap();
    alarms.add(Box::new(CaptureAlarm {
        name: channel("s-other"),
        config: b"ok".to_vec(),
    })).await.unwrap();
    alarms.add(Box::new(CaptureAlarm {
        name: channel("s-fail"),
        config: b"fail".to_vec(),
    })).await.unwrap();
    alarms.pause(&channel("s-paused")).await.unwrap();

    let key = service
        .add_key(KeyAlgorithm::Ed25519, Some("sensitive key"), None)
        .await;
    let other_key = service
        .add_key(KeyAlgorithm::Ed25519, Some("other key"), None)
        .await;
    let issue = |label: &'static str,
                 notify: NotificationSetting,
                 allowed: Vec<KeyId>|
     -> std::pin::Pin<
        Box<dyn std::future::Future<Output = (String, crate::client_credentials::AkId)> + Send>,
    > {
        let storage = service.storage.clone();
        Box::pin(async move {
            let policy = CredentialPolicy {
                scopes: Scopes::SIGN
                    .union(Scopes::SIGN_UNBOUND)
                    .union(Scopes::LIST_KEYS),
                allowed_keys: AllowedKeys::Only(allowed.into_iter().collect()),
                allowed_cidrs: Vec::new(),
                device_id: None,
                rate_limit: None,
                notify,
            };
            let issued = storage
                .credentials()
                .await
                .unwrap()
                .issue(IssueRequest {
                    client_id: client_credentials::random_client_id().unwrap(),
                    environment: Environment::Development,
                    label: label.into(),
                    issued_by: "admin".into(),
                    expiry: Expiry::Default,
                    policy,
                })
                .await
                .unwrap();
            (issued.expose_token().to_owned(), issued.credential.ak_id)
        })
    };
    let unbound_data = |session: &[u8]| login_data(session, "alice", &key, None);
    let unbound_body = |data: Vec<u8>| {
        json!({
            "public_key_blob": b64(&key.public_key),
            "data": b64(&data),
            "flags": 0,
        })
    };

    // Client-only setting: selected enabled channel only; paused skipped; bound mode.
    let (token_a, _) = issue(
        "client-only",
        NotificationSetting {
            enabled: true,
            channels: vec![channel("s-a"), channel("s-paused"), channel("s-missing")],
        },
        vec![key.id],
    )
    .await;
    let host = HostKey::new_ed25519(11);
    let session = b"notify-bound-session";
    let binding = create_binding(&service, &token_a, &host, session).await;
    let data = login_data(session, "alice", &key, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token_a,
            &sign_body(&binding, &key, &data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "sign failed: {value}");
    let sent = wait_capture("s-a", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("event=sign_succeeded"));
    assert!(sent[0].1.contains("outcome=success"));
    assert!(sent[0].1.contains("key_id="));
    assert!(sent[0].1.contains(&key.id.to_hex()));
    assert!(sent[0].1.contains("key_comment=sensitive key"));
    assert!(sent[0].1.contains("client_label=client-only"));
    assert!(sent[0].1.contains("signing_mode=bound"));
    assert!(sent[0].1.contains("reason_code=-"));
    let data_b64 = b64(&data);
    assert!(!sent[0].1.contains(&data_b64));
    assert!(!sent[0].1.contains(&token_a));
    assert!(drain("s-paused").is_empty());
    assert!(drain("s-other").is_empty());
    assert!(drain("s-b").is_empty());

    // Key-only setting with selected channel + paused; client disabled.
    {
        let store = service.storage.notifications().await.unwrap();
        store
            .update_key_setting(
                key.id,
                SettingPatch {
                    enabled: Some(true),
                    channels: Some(vec![channel("s-b"), channel("s-paused")]),
                },
            )
            .await
            .unwrap();
    }
    let (token_none, _) = issue(
        "client-off",
        NotificationSetting::default(),
        vec![key.id],
    )
    .await;
    let data = unbound_data(b"notify-unbound-session");
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token_none, &unbound_body(data))
        .await;
    assert_eq!(status, StatusCode::OK, "unbound sign failed: {value}");
    let sent = wait_capture("s-b", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("signing_mode=unbound"));
    assert!(sent[0].1.contains("client_label=client-off"));
    assert!(drain("s-a").is_empty());
    assert!(drain("s-paused").is_empty());

    // Both enabled: channel union deduplicates and sends one message per channel.
    {
        let store = service.storage.notifications().await.unwrap();
        store
            .update_key_setting(
                key.id,
                SettingPatch {
                    enabled: Some(true),
                    channels: Some(vec![channel("s-a"), channel("s-b")]),
                },
            )
            .await
            .unwrap();
    }
    let (token_both, _) = issue(
        "client-both",
        NotificationSetting {
            enabled: true,
            channels: vec![channel("s-a")],
        },
        vec![key.id],
    )
    .await;
    let data = unbound_data(b"notify-both-session");
    let (status, _, _) = service
        .post_json("/api/agent/v1/sign", &token_both, &unbound_body(data))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(wait_capture("s-a", 1).await.len(), 1);
    assert_eq!(wait_capture("s-b", 1).await.len(), 1);
    assert!(drain("s-other").is_empty());

    // Both disabled: no delivery.
    {
        let store = service.storage.notifications().await.unwrap();
        store
            .update_key_setting(
                key.id,
                SettingPatch {
                    enabled: Some(false),
                    channels: None,
                },
            )
            .await
            .unwrap();
    }
    let (token_off, _) = issue("client-none", NotificationSetting::default(), vec![key.id]).await;
    let data = unbound_data(b"notify-off-session");
    let (status, _, _) = service
        .post_json("/api/agent/v1/sign", &token_off, &unbound_body(data))
        .await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(150)).await;
    for name in ["s-a", "s-b", "s-paused", "s-other", "s-fail"] {
        assert!(drain(name).is_empty(), "{name}");
    }

    // Denied failure after credential auth notifies client-selected channel.
    let (token_denied, _) = issue(
        "client-denied",
        NotificationSetting {
            enabled: true,
            channels: vec![channel("s-a")],
        },
        vec![key.id],
    )
    .await;
    let data = login_data(b"notify-denied-session", "alice", &other_key, None);
    let body = json!({
        "public_key_blob": b64(&other_key.public_key),
        "data": b64(&data),
        "flags": 0,
    });
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token_denied, &body)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    let sent = wait_capture("s-a", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("event=sign_denied"));
    assert!(sent[0].1.contains("outcome=denied"));
    assert!(sent[0].1.contains("reason_code=access_denied"));
    assert!(sent[0].1.contains(&other_key.id.to_hex()));

    // Request error after auth notifies as error without reason code.
    let (status, _, _) = service.post_json("/api/agent/v1/sign", &token_denied, &json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let sent = wait_capture("s-a", 1).await;
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.contains("event=sign_error"));
    assert!(sent[0].1.contains("outcome=error"));
    assert!(sent[0].1.contains("reason_code=-"));
    assert!(sent[0].1.contains("key_id=-"));

    // Unauthenticated sign and non-sign endpoints never notify.
    let (status, _, _) = service
        .request(
            reqwest::Method::POST,
            "/api/agent/v1/sign",
            &[("content-type", "application/json")],
            Some(json!({}).to_string()),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = service.get_keys(&token_denied).await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(drain("s-a").is_empty());

    // Channel delivery failure does not change the successful signing response.
    {
        let store = service.storage.notifications().await.unwrap();
        store
            .update_key_setting(
                key.id,
                SettingPatch {
                    enabled: Some(true),
                    channels: Some(vec![channel("s-fail")]),
                },
            )
            .await
            .unwrap();
    }
    let data = unbound_data(b"notify-fail-channel-session");
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token_off, &unbound_body(data))
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(value["result"]["signature_blob"].as_str().is_some());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if service
            .storage
            .alarms
            .get()
            .unwrap()
            .recent_failures()
            .iter()
            .any(|delivery| {
                delivery.name == channel("s-fail")
                    && delivery.outcome == DeliveryOutcome::Failed(AlarmSendError::Rejected)
            })
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "missing failed delivery");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

