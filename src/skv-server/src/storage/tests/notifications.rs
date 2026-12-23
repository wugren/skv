use super::*;
use crate::alarm::{
    AlarmManager, AlarmManagerError, AlarmMessage, AlarmSendError, AlarmService, AlarmState,
    ChannelName,
};
use crate::client_credentials::{AkId, ClientId};
use crate::key_management::KeyId;
use crate::logging::{Outcome, ReasonCode, SigningMode};
use crate::notification::{
    LoginNotificationFacts, LoginNotificationOutcome, NotificationError, NotificationSetting,
    NotificationStore, SettingPatch, SignNotificationFacts, dispatch_login_notification,
    dispatch_sign_notification,
};
use std::collections::HashMap;
use std::sync::{Mutex, Once, OnceLock};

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
        AlarmManager::register_loader("notify_unit_capture", load_capture).unwrap();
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
        "notify_unit_capture"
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

async fn add_channel(manager: &AlarmManager, name: &str, config: &[u8]) {
    register_capture();
    manager
        .add(Box::new(CaptureAlarm {
            name: ChannelName::new(name).unwrap(),
            config: config.to_vec(),
        }))
        .await
        .unwrap();
}

async fn memory_pool() -> SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap()
}

fn channel(name: &str) -> ChannelName {
    ChannelName::new(name).unwrap()
}

#[tokio::test]
async fn unit_t001_notification_store_defaults_roundtrip_and_validation() {
    let pool = memory_pool().await;
    NotificationStore::initialize_schema(&pool).await.unwrap();
    let store = NotificationStore::open(pool.clone()).await.unwrap();
    let key = KeyId([7; 16]);
    let other = KeyId([8; 16]);
    assert_eq!(store.key_setting(key).await.unwrap(), NotificationSetting::default());
    assert_eq!(store.admin_login_setting().await.unwrap(), NotificationSetting::default());
    assert!(store.key_settings(&[]).await.unwrap().is_empty());

    assert_eq!(
        NotificationSetting::normalize_channels(vec![
            " alpha ".into(),
            "beta".into(),
            "alpha".into(),
        ])
        .unwrap(),
        vec![channel("alpha"), channel("beta")]
    );
    assert_eq!(
        NotificationSetting::normalize_channels(vec!["/bad".into()]),
        Err(NotificationError::InvalidConfig)
    );
    assert_eq!(
        NotificationSetting::normalize_channels(vec!["".into()]),
        Err(NotificationError::InvalidConfig)
    );
    let too_many = (0..129).map(|index| format!("chan-{index}")).collect::<Vec<_>>();
    assert_eq!(
        NotificationSetting::normalize_channels(too_many),
        Err(NotificationError::InvalidConfig)
    );
    assert_eq!(
        NotificationSetting::parse_channels_json("not-json"),
        Err(NotificationError::InvalidRecord)
    );
    assert_eq!(
        NotificationSetting::parse_channels_json("[\"/bad\"]"),
        Err(NotificationError::InvalidRecord)
    );
    let encoded = NotificationSetting::channels_json(&[channel("alpha"), channel("beta")]);
    assert_eq!(
        NotificationSetting::parse_channels_json(&encoded).unwrap(),
        vec![channel("alpha"), channel("beta")]
    );

    assert_eq!(
        store
            .update_key_setting(
                key,
                SettingPatch {
                    enabled: Some(true),
                    channels: Some(Vec::new()),
                }
            )
            .await,
        Err(NotificationError::InvalidConfig)
    );
    let (saved, changed) = store
        .update_key_setting(
            key,
            SettingPatch {
                enabled: Some(false),
                channels: Some(vec![channel("alpha"), channel("alpha"), channel("beta")]),
            },
        )
        .await
        .unwrap();
    assert!(changed);
    assert_eq!(
        saved,
        NotificationSetting {
            enabled: false,
            channels: vec![channel("alpha"), channel("beta")],
        }
    );
    assert_eq!(
        store.key_setting(key).await.unwrap(),
        saved
    );
    let (again, changed) = store
        .update_key_setting(
            key,
            SettingPatch {
                enabled: None,
                channels: Some(vec![channel("alpha"), channel("beta")]),
            },
        )
        .await
        .unwrap();
    assert!(!changed);
    assert_eq!(again, saved);
    let (enabled, changed) = store
        .update_key_setting(
            key,
            SettingPatch {
                enabled: Some(true),
                channels: None,
            },
        )
        .await
        .unwrap();
    assert!(changed);
    assert!(enabled.enabled);
    assert_eq!(enabled.channels, vec![channel("alpha"), channel("beta")]);
    let (other_setting, _) = store
        .update_key_setting(
            other,
            SettingPatch {
                enabled: Some(true),
                channels: Some(vec![channel("gamma")]),
            },
        )
        .await
        .unwrap();
    let all = store.key_settings(&[key, other]).await.unwrap();
    assert_eq!(all.get(&key), Some(&enabled));
    assert_eq!(all.get(&other), Some(&other_setting));
    assert!(!all.contains_key(&KeyId([9; 16])));

    store.delete_key_setting(key).await.unwrap();
    assert_eq!(store.key_setting(key).await.unwrap(), NotificationSetting::default());
    assert_eq!(store.key_setting(other).await.unwrap(), other_setting);
    store.delete_key_setting(other).await.unwrap();
    assert_eq!(store.key_setting(other).await.unwrap(), NotificationSetting::default());

    let (login, changed) = store
        .update_admin_login_setting(SettingPatch {
            enabled: Some(false),
            channels: Some(vec![channel("alpha")]),
        })
        .await
        .unwrap();
    assert!(changed);
    assert_eq!(login.channels, vec![channel("alpha")]);
    let (same, changed) = store
        .update_admin_login_setting(SettingPatch {
            enabled: None,
            channels: Some(vec![channel("alpha")]),
        })
        .await
        .unwrap();
    assert!(!changed);
    assert_eq!(same, login);
    let (login_on, changed) = store
        .update_admin_login_setting(SettingPatch {
            enabled: Some(true),
            channels: None,
        })
        .await
        .unwrap();
    assert!(changed);
    assert!(login_on.enabled);

    drop(store);
    let reopened = NotificationStore::open(pool).await.unwrap();
    assert_eq!(reopened.admin_login_setting().await.unwrap(), login_on);

    let missing = memory_pool().await;
    assert!(matches!(
        NotificationStore::open(missing).await,
        Err(NotificationError::Storage)
    ));
    let broken = memory_pool().await;
    sqlx::query("CREATE TABLE skv_key_notification_v1 (wrong TEXT)")
        .execute(&broken)
        .await
        .unwrap();
    assert!(matches!(
        NotificationStore::open(broken.clone()).await,
        Err(NotificationError::Storage)
    ));
    assert!(matches!(
        NotificationStore::initialize_schema(&broken).await,
        Err(NotificationError::Storage)
    ));
}

#[tokio::test]
async fn unit_t002_sign_notification_union_targeting_and_content() {
    let pool = memory_pool().await;
    let alarms = AlarmManager::open(pool.clone()).await.unwrap();
    NotificationStore::initialize_schema(&pool).await.unwrap();
    let store = NotificationStore::open(pool.clone()).await.unwrap();
    for name in ["unit-a", "unit-b", "unit-paused", "unit-other", "unit-fail"] {
        drain(name);
    }
    add_channel(&alarms, "unit-a", b"ok").await;
    add_channel(&alarms, "unit-b", b"ok").await;
    add_channel(&alarms, "unit-paused", b"ok").await;
    add_channel(&alarms, "unit-other", b"ok").await;
    add_channel(&alarms, "unit-fail", b"fail").await;
    let paused = channel("unit-paused");
    alarms.pause(&paused).await.unwrap();
    assert_eq!(
        alarms.list().await.iter().find(|item| item.name == paused).unwrap().state,
        AlarmState::Paused
    );

    let key = KeyId([0xab; 16]);
    let facts = |client_notify: NotificationSetting| SignNotificationFacts {
        client_id: ClientId([0x11; 16]),
        ak_id: AkId([0x22; 16]),
        client_label: "synthetic client".into(),
        key_id: Some(key),
        key_comment: Some("line\nbreak\tcomment".into()),
        signing_mode: Some(SigningMode::Bound),
        outcome: Outcome::Denied,
        reason_code: Some(ReasonCode::AccessDenied),
        source_ip: Some("192.0.2.9".parse().unwrap()),
        occurred_at_ms: 1_234_567,
        client_notify,
    };

    // Neither side enabled: no delivery.
    dispatch_sign_notification(
        Some(&store),
        Some(&alarms),
        facts(NotificationSetting::default()),
    )
    .await;
    for name in ["unit-a", "unit-b", "unit-paused", "unit-other"] {
        assert!(drain(name).is_empty(), "{name}");
    }

    // Client only: selected enabled channel only; paused/missing channels skipped.
    dispatch_sign_notification(
        Some(&store),
        Some(&alarms),
        facts(NotificationSetting {
            enabled: true,
            channels: vec![
                channel("unit-a"),
                channel("unit-paused"),
                channel("unit-missing"),
            ],
        }),
    )
    .await;
    let sent = drain("unit-a");
    assert_eq!(sent.len(), 1);
    assert!(drain("unit-paused").is_empty());
    assert!(drain("unit-other").is_empty());
    let (title, body) = &sent[0];
    assert!(title.contains("[Sign]"));
    assert!(body.contains("event=sign_denied"));
    assert!(body.contains("outcome=denied"));
    assert!(body.contains("reason_code=access_denied"));
    assert!(body.contains("key_id=abababababababababababababababab"));
    assert!(body.contains("key_comment=line break comment"));
    assert!(body.contains("client_id=11111111111111111111111111111111"));
    assert!(body.contains("ak_id=22222222222222222222222222222222"));
    assert!(body.contains("client_label=synthetic client"));
    assert!(body.contains("signing_mode=bound"));
    assert!(body.contains("source_ip=192.0.2.9"));
    assert!(body.contains("ts_ms=1234567"));
    assert!(!body.contains('\n'));
    assert!(!body.contains('\t'));

    // Key only: its own selected channel.
    store
        .update_key_setting(
            key,
            SettingPatch {
                enabled: Some(true),
                channels: Some(vec![channel("unit-b")]),
            },
        )
        .await
        .unwrap();
    dispatch_sign_notification(
        Some(&store),
        Some(&alarms),
        facts(NotificationSetting::default()),
    )
    .await;
    assert_eq!(drain("unit-b").len(), 1);
    assert!(drain("unit-a").is_empty());
    assert!(drain("unit-other").is_empty());

    // Both sides enabled: channel union, deduplicated; one message per channel.
    store
        .update_key_setting(
            key,
            SettingPatch {
                enabled: Some(true),
                channels: Some(vec![channel("unit-a"), channel("unit-b")]),
            },
        )
        .await
        .unwrap();
    dispatch_sign_notification(
        Some(&store),
        Some(&alarms),
        facts(NotificationSetting {
            enabled: true,
            channels: vec![channel("unit-a")],
        }),
    )
    .await;
    assert_eq!(drain("unit-a").len(), 1);
    assert_eq!(drain("unit-b").len(), 1);
    assert!(drain("unit-other").is_empty());

    // Delivery failure is contained and recorded by the alarm manager.
    store
        .update_key_setting(
            key,
            SettingPatch {
                enabled: Some(true),
                channels: Some(vec![channel("unit-fail")]),
            },
        )
        .await
        .unwrap();
    let mut success = facts(NotificationSetting::default());
    success.outcome = Outcome::Success;
    success.reason_code = None;
    success.signing_mode = Some(SigningMode::Unbound);
    dispatch_sign_notification(Some(&store), Some(&alarms), success).await;
    assert!(drain("unit-fail").is_empty());
    assert!(alarms.recent_failures().iter().any(|delivery| {
        delivery.name == channel("unit-fail")
            && delivery.outcome == crate::alarm::DeliveryOutcome::Failed(AlarmSendError::Rejected)
    }));
    assert!(drain("unit-a").is_empty());

    // Missing alarm/store dependencies are harmless.
    dispatch_sign_notification(None, None, facts(NotificationSetting::default())).await;
}

#[tokio::test]
async fn unit_t002_login_notification_targeting_and_content() {
    let pool = memory_pool().await;
    let alarms = AlarmManager::open(pool.clone()).await.unwrap();
    NotificationStore::initialize_schema(&pool).await.unwrap();
    let store = NotificationStore::open(pool.clone()).await.unwrap();
    for name in ["login-a", "login-b"] {
        drain(name);
    }
    add_channel(&alarms, "login-a", b"ok").await;
    add_channel(&alarms, "login-b", b"ok").await;
    let success = || LoginNotificationFacts {
        outcome: LoginNotificationOutcome::Succeeded {
            subject: "demo-admin".into(),
        },
        source_ip: Some("192.0.2.44".parse().unwrap()),
        occurred_at_ms: 9_876_543,
    };
    let failed = || LoginNotificationFacts {
        outcome: LoginNotificationOutcome::Failed,
        source_ip: None,
        occurred_at_ms: 9_876_544,
    };

    dispatch_login_notification(Some(&store), Some(&alarms), success()).await;
    assert!(drain("login-a").is_empty());

    store
        .update_admin_login_setting(SettingPatch {
            enabled: Some(true),
            channels: Some(vec![channel("login-a")]),
        })
        .await
        .unwrap();
    dispatch_login_notification(Some(&store), Some(&alarms), success()).await;
    dispatch_login_notification(Some(&store), Some(&alarms), failed()).await;
    let sent = drain("login-a");
    assert_eq!(sent.len(), 2);
    assert!(drain("login-b").is_empty());
    assert!(sent[0].0.contains("[AdminLogin]"));
    assert!(sent[0].1.contains("event=admin_login_succeeded"));
    assert!(sent[0].1.contains("outcome=success"));
    assert!(sent[0].1.contains("subject=demo-admin"));
    assert!(sent[0].1.contains("source_ip=192.0.2.44"));
    assert!(sent[0].1.contains("ts_ms=9876543"));
    assert!(sent[1].1.contains("event=admin_login_failed"));
    assert!(sent[1].1.contains("outcome=failed"));
    assert!(sent[1].1.contains("subject=-"));
    assert!(sent[1].1.contains("source_ip=-"));

    dispatch_login_notification(None, None, success()).await;
}
