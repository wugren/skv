use super::*;
use async_trait::async_trait;
use lettre::Message;
use reqwest::Url;
use serde_json::{Value, json};
use sqlx::{SqlitePool, sqlite::SqliteConnectOptions};
use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;

fn id(value: &str) -> AlarmId {
    AlarmId::new(value).unwrap()
}

struct Database {
    _directory: tempfile::TempDir,
    options: SqliteConnectOptions,
}

impl Database {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let options = SqliteConnectOptions::new()
            .filename(directory.path().join("alarm-tests.sqlite"))
            .create_if_missing(true);
        Self {
            _directory: directory,
            options,
        }
    }

    async fn connect(&self) -> SqlitePool {
        SqlitePool::connect_with(self.options.clone())
            .await
            .unwrap()
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Accept,
    Reject,
    RetryThenAccept,
    RetryAlways,
    Wait,
    WaitThenRetry,
    Timeout,
}

impl Mode {
    fn byte(self) -> u8 {
        self as u8
    }

    fn decode(value: &[u8]) -> Result<Self, AlarmManagerError> {
        match value {
            [0] => Ok(Self::Accept),
            [1] => Ok(Self::Reject),
            [2] => Ok(Self::RetryThenAccept),
            [3] => Ok(Self::RetryAlways),
            [4] => Ok(Self::Wait),
            [5] => Ok(Self::WaitThenRetry),
            [6] => Ok(Self::Timeout),
            _ => Err(AlarmManagerError::InvalidConfig),
        }
    }
}

#[derive(Default)]
struct Control {
    attempts: AtomicUsize,
    started: Notify,
    release: Notify,
}

impl Control {
    fn calls(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

struct Probe {
    id: AlarmId,
    name: String,
    kind: &'static str,
    mode: Mode,
    encoded_override: Option<Vec<u8>>,
    control: Arc<Control>,
}

impl Probe {
    const KIND: &'static str = "alarm_test_probe";

    fn new(name: &str, mode: Mode) -> (Self, Arc<Control>) {
        let control = Arc::new(Control::default());
        (
            Self {
                id: id(name),
                name: name.into(),
                kind: Self::KIND,
                mode,
                encoded_override: None,
                control: control.clone(),
            },
            control,
        )
    }

    fn load(
        id: AlarmId,
        name: String,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        let (id, mode) = if config == [200] {
            (self::id("unexpected-restored-id"), Mode::Accept)
        } else {
            (id, Mode::decode(config)?)
        };
        Ok(Box::new(Self {
            id,
            name,
            kind: Self::KIND,
            mode,
            encoded_override: None,
            control: Arc::new(Control::default()),
        }))
    }
}

#[async_trait]
impl AlarmService for Probe {
    fn register() -> Result<(), AlarmManagerError> {
        AlarmManager::register_loader(Self::KIND, Self::load)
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
        Ok(self
            .encoded_override
            .clone()
            .unwrap_or_else(|| vec![self.mode.byte()]))
    }

    async fn send(&self, _message: &AlarmMessage) -> Result<(), AlarmSendError> {
        let previous = self.control.attempts.fetch_add(1, Ordering::SeqCst);
        self.control.started.notify_one();
        match self.mode {
            Mode::Accept => Ok(()),
            Mode::Reject => Err(AlarmSendError::Rejected),
            Mode::RetryThenAccept if previous != 0 => Ok(()),
            Mode::RetryThenAccept | Mode::RetryAlways => Err(AlarmSendError::Transient),
            Mode::Wait | Mode::WaitThenRetry => {
                self.control.release.notified().await;
                if matches!(self.mode, Mode::WaitThenRetry) {
                    Err(AlarmSendError::Transient)
                } else {
                    Ok(())
                }
            }
            Mode::Timeout => std::future::pending().await,
        }
    }
}

fn register_probe() {
    static REGISTERED: OnceLock<()> = OnceLock::new();
    REGISTERED.get_or_init(|| Probe::register().unwrap());
}

async fn add(manager: &AlarmManager, name: &str, mode: Mode) -> Arc<Control> {
    let (probe, control) = Probe::new(name, mode);
    manager.add(Box::new(probe)).await.unwrap();
    control
}

fn context(device: &str, anomaly: Anomaly) -> TrustedAlarmContext {
    TrustedAlarmContext {
        device_id: id(device),
        client_id: id("synthetic-client"),
        login_key_id: id("synthetic-private-login-key-label"),
        key_id: id("synthetic-signing-key"),
        destination: AlarmDestination::Host(id("example.test"), 22),
        timestamp_ms: 1234,
        event_id: id("synthetic-event"),
        anomaly: Some(anomaly),
    }
}

struct RecordingIo {
    replies: Value,
    posts: Mutex<Vec<(Url, Value)>>,
    mail: Mutex<Vec<Vec<u8>>>,
}

impl RecordingIo {
    fn new(reply: Value) -> Self {
        Self {
            replies: reply,
            posts: Mutex::new(Vec::new()),
            mail: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl channels::DeliveryIo for RecordingIo {
    fn secret(&self, reference: &SecretRef) -> Result<String, AlarmSendError> {
        let reference: String = reference.clone().into();
        match reference.as_str() {
            "SKV_ALARM_TEST_FEISHU" => {
                Ok("https://open.feishu.cn/open-apis/bot/v2/hook/fake-token".into())
            }
            "SKV_ALARM_TEST_LARK" => {
                Ok("https://open.larksuite.com/open-apis/bot/v2/hook/lark-test-token".into())
            }
            "SKV_ALARM_TEST_WECOM" => {
                Ok("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake-wecom-token".into())
            }
            "SKV_ALARM_TEST_SMTP" => {
                Ok(r#"{"username":"synthetic","password":"smtp-secret-fixture"}"#.into())
            }
            "SKV_ALARM_TEST_UNTRUSTED" => {
                Ok("https://example.test/open-apis/bot/v2/hook/fake-token".into())
            }
            _ => Err(AlarmSendError::MissingCredential),
        }
    }

    async fn post(&self, url: Url, payload: Value) -> Result<Value, AlarmSendError> {
        self.posts.lock().unwrap().push((url, payload));
        Ok(self.replies.clone())
    }

    async fn smtp(
        &self,
        _config: &SmtpConfig,
        _credentials: channels::SmtpSecret,
        message: Message,
    ) -> Result<(), AlarmSendError> {
        self.mail.lock().unwrap().push(message.formatted());
        Ok(())
    }
}

fn mail_config() -> SmtpConfig {
    SmtpConfig {
        host: "smtp.example.test".into(),
        port: 465,
        from: "source@example.test".into(),
        recipients: vec!["destination@example.test".into()],
        credentials: SecretRef::new("SKV_ALARM_TEST_SMTP").unwrap(),
    }
}

mod unit {
    use super::*;

    #[test]
    fn t001_required_closed_rule_action() {
        let missing = r#"{"id":"rule","anomaly":"rate_spike","level":"p2"}"#;
        let unknown = r#"{"id":"rule","anomaly":"rate_spike","level":"p2","action":"alert_only"}"#;
        let supported =
            r#"{"id":"rule","anomaly":"rate_spike","level":"p2","action":"deny_and_alert"}"#;
        for input in [missing, unknown] {
            assert_eq!(
                AlarmRule::parse(input),
                Err(AlarmManagerError::InvalidConfig)
            );
        }
        assert_eq!(
            AlarmRule::parse(supported).unwrap().action,
            RuleAction::DenyAndAlert
        );
    }

    #[tokio::test]
    async fn t007_registration_and_invalid_config() {
        // Another alarm test may have initialized the process-wide built-in registry.
        assert!(matches!(
            FeishuLarkAlarm::register(),
            Ok(()) | Err(AlarmManagerError::DuplicateChannel)
        ));
        assert_eq!(
            FeishuLarkAlarm::register(),
            Err(AlarmManagerError::DuplicateChannel)
        );
        register_probe();
        assert_eq!(Probe::register(), Err(AlarmManagerError::DuplicateChannel));
        assert!(SecretRef::new("https://example.test/plain-token").is_err());
        let mut invalid = mail_config();
        invalid.recipients.clear();
        assert!(matches!(
            EmailAlarm::new(id("bad"), "missing recipients", invalid),
            Err(AlarmManagerError::InvalidConfig)
        ));

        let db = Database::new();
        let pool = db.connect().await;
        let manager = AlarmManager::open(pool.clone()).await.unwrap();
        add(&manager, "t007-first", Mode::Accept).await;
        add(&manager, "t007-second", Mode::Accept).await;
        let (duplicate, _) = Probe::new("t007-first", Mode::Reject);
        assert_eq!(
            manager.add(Box::new(duplicate)).await,
            Err(AlarmManagerError::DuplicateId)
        );
        let (mut unknown, _) = Probe::new("t007-unknown", Mode::Accept);
        unknown.kind = "alarm_test_unregistered";
        assert_eq!(
            manager.add(Box::new(unknown)).await,
            Err(AlarmManagerError::UnknownChannel)
        );
        for (name, value) in [("t007-invalid-record", 99), ("t007-invalid-roundtrip", 200)] {
            let (mut malformed, _) = Probe::new(name, Mode::Accept);
            malformed.encoded_override = Some(vec![value]);
            assert_eq!(
                manager.add(Box::new(malformed)).await,
                Err(AlarmManagerError::InvalidConfig)
            );
        }
        assert_eq!(manager.list().await.len(), 2);
        drop(manager);
        let reopened = AlarmManager::open(pool).await.unwrap();
        assert_eq!(
            reopened.test_send(&id("t007-first")).await.unwrap().outcome,
            DeliveryOutcome::Sent
        );
    }
}

mod dv {
    use super::*;

    #[tokio::test]
    async fn t003_cooldown_and_storm_summary() {
        let db = Database::new();
        let policy = AlarmPolicy::open(db.connect().await).await.unwrap();
        let input = context("t003-trusted", Anomaly::RateSpike);
        policy
            .set_device_trust(&input.device_id, DeviceTrust::Trusted)
            .await
            .unwrap();
        let start = Instant::now();
        for i in 0..=103 {
            let result = policy
                .evaluate_at(&input, start + Duration::from_secs(i))
                .await
                .unwrap();
            assert_eq!(result.action, Some(RuleAction::DenyAndAlert));
            match i {
                0 => assert!(result.notification.is_some()),
                100 => {
                    let summary = result.notification.unwrap();
                    assert!(summary.title().ends_with("summary"));
                    assert!(summary.body().contains("suppressed=100"));
                }
                _ => assert!(result.notification.is_none()),
            }
        }
        let renewed = policy
            .evaluate_at(&input, start + Duration::from_secs(601))
            .await
            .unwrap();
        let notification = renewed.notification.unwrap();
        assert!(!notification.title().ends_with("summary"));
        assert!(notification.body().contains("suppressed=99"));
        let replacement = AlarmRule::parse(
            r#"{"id":"t003-replacement","anomaly":"rate_spike","level":"p2","action":"deny_and_alert"}"#,
        ).unwrap();
        policy.put_rule(replacement).await.unwrap();
        let new_rule = policy
            .evaluate_at(&input, start + Duration::from_secs(602))
            .await
            .unwrap();
        assert_eq!(new_rule.action, Some(RuleAction::DenyAndAlert));
        let first = new_rule.notification.unwrap();
        assert!(first.body().contains("rule_id=t003-replacement"));
        assert!(first.body().contains("suppressed=0"));
    }

    #[tokio::test]
    async fn t004_trusted_identity_and_independent_decision() {
        register_probe();
        let db = Database::new();
        let pool = db.connect().await;
        let policy = AlarmPolicy::open(pool.clone()).await.unwrap();
        let manager = AlarmManager::open(pool.clone()).await.unwrap();
        let authenticated = context("t004-authenticated", Anomaly::RateSpike);
        let claimed_id = id("t004-self-asserted");
        let source_ip: std::net::IpAddr = "192.0.2.19".parse().unwrap();
        policy
            .set_device_trust(&claimed_id, DeviceTrust::Trusted)
            .await
            .unwrap();
        policy
            .set_device_trust(&id(&source_ip.to_string()), DeviceTrust::Trusted)
            .await
            .unwrap();
        policy
            .set_device_trust(&authenticated.device_id, DeviceTrust::Pending)
            .await
            .unwrap();
        let configured = AlarmRule::parse(
            r#"{"id":"t004-rule","anomaly":"new_device","level":"p2","action":"allow_and_alert"}"#,
        )
        .unwrap();
        policy.put_rule(configured).await.unwrap();
        drop(policy);
        let policy = AlarmPolicy::open(pool).await.unwrap();
        let result = policy.evaluate(&authenticated).await.unwrap();
        assert_eq!(result.action, Some(RuleAction::DenyAndAlert));
        let message = result.notification.unwrap();
        assert!(message.body().contains("device_id=t004-authenticated"));
        assert!(message.body().contains("rule_id=t004-rule"));
        assert!(!message.body().contains(claimed_id.as_str()));
        assert!(!message.body().contains(&source_ip.to_string()));
        assert!(
            manager
                .dispatch(&message, AlarmTargets::AllEnabled)
                .await
                .is_empty()
        );

        add(&manager, "t004-unavailable", Mode::Reject).await;
        let failed = manager.dispatch(&message, AlarmTargets::AllEnabled).await;
        assert_eq!(
            failed[0].outcome,
            DeliveryOutcome::Failed(AlarmSendError::Rejected)
        );
        assert!(result.action.unwrap().denies());
        assert!(
            policy
                .evaluate(&authenticated)
                .await
                .unwrap()
                .action
                .unwrap()
                .denies()
        );
    }

    #[tokio::test]
    async fn t005_concrete_channels_and_targeted_test() {
        let io = Arc::new(RecordingIo::new(json!({"code":0, "errcode":0})));
        let feishu = FeishuLarkAlarm::with_io(
            id("t005-feishu"),
            "Feishu".into(),
            SecretRef::new("SKV_ALARM_TEST_FEISHU").unwrap(),
            io.clone(),
        )
        .unwrap();
        let lark = FeishuLarkAlarm::with_io(
            id("t005-lark"),
            "Lark".into(),
            SecretRef::new("SKV_ALARM_TEST_LARK").unwrap(),
            io.clone(),
        )
        .unwrap();
        let wecom = WeComAlarm::with_io(
            id("t005-wecom"),
            "WeCom".into(),
            SecretRef::new("SKV_ALARM_TEST_WECOM").unwrap(),
            io.clone(),
        )
        .unwrap();
        let email = EmailAlarm::with_io(id("t005-email"), "SMTP".into(), mail_config(), io.clone())
            .unwrap();
        let message = AlarmMessage::test();
        for service in [&feishu as &dyn AlarmService, &lark, &wecom, &email] {
            service.send(&message).await.unwrap();
        }
        {
            let posts = io.posts.lock().unwrap();
            assert_eq!(posts.len(), 3);
            let text = format!("{}\n{}", message.title(), message.body());
            assert_eq!(posts[0].0.host_str(), Some("open.feishu.cn"));
            assert_eq!(posts[1].0.host_str(), Some("open.larksuite.com"));
            assert_eq!(
                posts[0].1,
                json!({"msg_type":"text","content":{"text":text}})
            );
            assert_eq!(posts[2].0.host_str(), Some("qyapi.weixin.qq.com"));
            assert_eq!(
                posts[2].1,
                json!({"msgtype":"text","text":{"content":text}})
            );
            let mail = io.mail.lock().unwrap();
            let payload = String::from_utf8_lossy(&mail[0]);
            assert!(payload.contains("destination@example.test"));
            assert!(payload.contains(message.title()) && payload.contains(message.body()));
            assert!(!payload.contains("smtp-secret-fixture"));
        }

        let db = Database::new();
        let manager = AlarmManager::open(db.connect().await).await.unwrap();
        manager.add(Box::new(feishu)).await.unwrap();
        manager.add(Box::new(wecom)).await.unwrap();
        manager.add(Box::new(email)).await.unwrap();
        let result = manager.test_send(&id("t005-wecom")).await.unwrap();
        assert_eq!(result.outcome, DeliveryOutcome::Sent);
        assert_eq!(io.posts.lock().unwrap().len(), 4);
        assert_eq!(
            io.posts.lock().unwrap()[3].0.host_str(),
            Some("qyapi.weixin.qq.com")
        );
        assert_eq!(io.mail.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn t006_extensions_targets_and_isolation() {
        register_probe();
        let db = Database::new();
        let pool = db.connect().await;
        let (sink, diagnostics) = std::sync::mpsc::sync_channel(8);
        let manager = AlarmManager::open_with_diagnostics(pool.clone(), sink)
            .await
            .unwrap();
        let good = add(&manager, "t006-good", Mode::Accept).await;
        let retry = add(&manager, "t006-retry", Mode::RetryThenAccept).await;
        let exhausted = add(&manager, "t006-exhausted", Mode::RetryAlways).await;
        let timed = add(&manager, "t006-timeout", Mode::Timeout).await;
        let paused = add(&manager, "t006-paused", Mode::Accept).await;
        manager.pause(&id("t006-paused")).await.unwrap();

        let message = AlarmMessage::test();
        let results = manager.dispatch(&message, AlarmTargets::AllEnabled).await;
        assert_eq!(
            results,
            vec![
                AlarmDelivery {
                    id: id("t006-exhausted"),
                    outcome: DeliveryOutcome::Failed(AlarmSendError::Transient)
                },
                AlarmDelivery {
                    id: id("t006-good"),
                    outcome: DeliveryOutcome::Sent
                },
                AlarmDelivery {
                    id: id("t006-retry"),
                    outcome: DeliveryOutcome::Sent
                },
                AlarmDelivery {
                    id: id("t006-timeout"),
                    outcome: DeliveryOutcome::Failed(AlarmSendError::Timeout)
                },
            ]
        );
        assert_eq!(
            [
                good.calls(),
                retry.calls(),
                exhausted.calls(),
                timed.calls(),
                paused.calls()
            ],
            [1, 2, 2, 1, 0]
        );
        let failures = manager.recent_failures();
        assert_eq!(failures.len(), 2);
        assert!(failures.contains(&results[0]) && failures.contains(&results[3]));
        let mut lines: Vec<_> = diagnostics.try_iter().collect();
        lines.sort();
        assert_eq!(
            lines,
            [
                "alarm high-priority delivery-failed id=t006-exhausted class=Transient",
                "alarm high-priority delivery-failed id=t006-timeout class=Timeout",
            ]
        );
        let selected = [
            id("t006-good"),
            id("t006-paused"),
            id("t006-good"),
            id("t006-missing"),
        ];
        let result = manager
            .dispatch(&message, AlarmTargets::Selected(&selected))
            .await;
        assert_eq!(
            result,
            vec![AlarmDelivery {
                id: id("t006-good"),
                outcome: DeliveryOutcome::Sent
            }]
        );

        let listed = manager.list().await;
        drop(manager);
        pool.close().await;
        let reopened = AlarmManager::open(db.connect().await).await.unwrap();
        assert_eq!(reopened.list().await, listed);
        assert_eq!(
            reopened
                .dispatch(&message, AlarmTargets::Selected(&selected))
                .await,
            result
        );
    }

    #[tokio::test]
    async fn t008_lifecycle_and_sqlite_reopen() {
        register_probe();
        let db = Database::new();
        let pool = db.connect().await;
        let manager = AlarmManager::open(pool.clone()).await.unwrap();
        let a = add(&manager, "t008-a", Mode::Accept).await;
        let b = add(&manager, "t008-b", Mode::Accept).await;
        manager.pause(&id("t008-a")).await.unwrap();
        let message = AlarmMessage::test();
        assert_eq!(
            manager
                .dispatch(&message, AlarmTargets::AllEnabled)
                .await
                .len(),
            1
        );
        assert_eq!([a.calls(), b.calls()], [0, 1]);
        assert_eq!(
            manager.test_send(&id("t008-a")).await.unwrap().outcome,
            DeliveryOutcome::SkippedPaused
        );
        drop(manager);
        pool.close().await;

        let pool = db.connect().await;
        let reopened = AlarmManager::open(pool.clone()).await.unwrap();
        assert_eq!(reopened.list().await[0].state, AlarmState::Paused);
        assert_eq!(
            reopened.dispatch(&message, AlarmTargets::AllEnabled).await[0].id,
            id("t008-b")
        );
        assert_eq!(
            reopened.test_send(&id("t008-a")).await.unwrap().outcome,
            DeliveryOutcome::SkippedPaused
        );
        reopened.resume(&id("t008-a")).await.unwrap();
        assert!(reopened.recent_failures().is_empty());
        let new_results = reopened.dispatch(&message, AlarmTargets::AllEnabled).await;
        assert_eq!(new_results.len(), 2);
        assert!(
            new_results
                .iter()
                .all(|r| r.outcome == DeliveryOutcome::Sent)
        );
        reopened.remove(&id("t008-b")).await.unwrap();
        drop(reopened);
        pool.close().await;

        let reopened = AlarmManager::open(db.connect().await).await.unwrap();
        assert_eq!(reopened.list().await[0].id, id("t008-a"));
        assert_eq!(reopened.list().await[0].state, AlarmState::Enabled);
        assert_eq!(
            reopened.test_send(&id("t008-b")).await,
            Err(AlarmManagerError::UnknownId)
        );
    }

    #[tokio::test]
    async fn t009_failed_database_write_does_not_publish() {
        register_probe();
        let db = Database::new();
        let pool = db.connect().await;
        let manager = AlarmManager::open(pool.clone()).await.unwrap();
        add(&manager, "t009-enabled", Mode::Accept).await;
        add(&manager, "t009-paused", Mode::Accept).await;
        manager.pause(&id("t009-paused")).await.unwrap();
        let before = manager.list().await;
        for operation in ["INSERT", "UPDATE", "DELETE"] {
            let sql = format!(
                "CREATE TRIGGER test_abort_{operation} BEFORE {operation} ON skv_alarm_service_v1
                 BEGIN SELECT RAISE(ABORT, 'synthetic write failure'); END"
            );
            sqlx::query(&sql).execute(&pool).await.unwrap();
        }
        let (candidate, _) = Probe::new("t009-unsaved", Mode::Accept);
        assert_eq!(
            manager.add(Box::new(candidate)).await,
            Err(AlarmManagerError::Storage)
        );
        assert_eq!(
            manager.pause(&id("t009-enabled")).await,
            Err(AlarmManagerError::Storage)
        );
        assert_eq!(
            manager.resume(&id("t009-paused")).await,
            Err(AlarmManagerError::Storage)
        );
        assert_eq!(
            manager.remove(&id("t009-enabled")).await,
            Err(AlarmManagerError::Storage)
        );
        assert_eq!(manager.list().await, before);
        assert_eq!(
            manager
                .test_send(&id("t009-enabled"))
                .await
                .unwrap()
                .outcome,
            DeliveryOutcome::Sent
        );
        drop(manager);
        pool.close().await;
        let reopened = AlarmManager::open(db.connect().await).await.unwrap();
        assert_eq!(reopened.list().await, before);
    }

    #[tokio::test]
    async fn t010_pause_remove_and_in_flight_delivery() {
        register_probe();
        let db = Database::new();
        let manager = AlarmManager::open(db.connect().await).await.unwrap();
        let wire = add(&manager, "t010-inflight", Mode::Wait).await;
        let bg = {
            let manager = manager.clone();
            tokio::spawn(async move { manager.test_send(&id("t010-inflight")).await.unwrap() })
        };
        wire.started.notified().await;
        manager.pause(&id("t010-inflight")).await.unwrap();
        assert_eq!(
            manager
                .test_send(&id("t010-inflight"))
                .await
                .unwrap()
                .outcome,
            DeliveryOutcome::SkippedPaused
        );
        wire.release.notify_one();
        assert_eq!(bg.await.unwrap().outcome, DeliveryOutcome::Sent);

        let other = add(&manager, "t010-other", Mode::Accept).await;
        for deleting in [false, true] {
            let name = if deleting {
                "t010-remove"
            } else {
                "t010-pause"
            };
            let wire = add(&manager, name, Mode::WaitThenRetry).await;
            let bg = {
                let manager = manager.clone();
                tokio::spawn(async move { manager.test_send(&id(name)).await.unwrap() })
            };
            wire.started.notified().await;
            let replacement = if deleting {
                manager.remove(&id(name)).await.unwrap();
                Some(add(&manager, name, Mode::Accept).await)
            } else {
                manager.pause(&id(name)).await.unwrap();
                manager.resume(&id(name)).await.unwrap();
                None
            };
            assert_eq!(
                manager.test_send(&id("t010-other")).await.unwrap().outcome,
                DeliveryOutcome::Sent
            );
            wire.release.notify_one();
            assert_eq!(bg.await.unwrap().outcome, DeliveryOutcome::SkippedPaused);
            assert_eq!(wire.calls(), 1);
            if let Some(replacement) = replacement {
                assert_eq!(replacement.calls(), 0);
            }
        }
        assert_eq!(other.calls(), 2);

        let mut queued = Vec::new();
        for i in 0..17 {
            let name = format!("t010-queued-{i}");
            let wire = add(&manager, &name, Mode::Wait).await;
            queued.push((id(&name), wire));
        }
        let ids = queued.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>();
        let bg = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .dispatch(&AlarmMessage::test(), AlarmTargets::Selected(&ids))
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            while queued.iter().filter(|(_, wire)| wire.calls() != 0).count() != 16 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let (paused, wire) = queued.iter().find(|(_, wire)| wire.calls() == 0).unwrap();
        manager.pause(paused).await.unwrap();
        for (_, wire) in &queued {
            wire.release.notify_one();
        }
        let outcomes = bg.await.unwrap();
        assert_eq!(wire.calls(), 0);
        assert_eq!(
            outcomes
                .iter()
                .filter(|r| r.outcome == DeliveryOutcome::Sent)
                .count(),
            16
        );
        assert_eq!(
            outcomes.iter().find(|r| &r.id == paused).unwrap().outcome,
            DeliveryOutcome::SkippedPaused
        );
    }

    #[tokio::test]
    async fn t011_secrets_only_in_transport() {
        let io = Arc::new(RecordingIo::new(
            json!({"errcode":42, "errmsg":"fake-wecom-token"}),
        ));
        let db = Database::new();
        let pool = db.connect().await;
        let (sink, diagnostics) = std::sync::mpsc::sync_channel(8);
        let manager = AlarmManager::open_with_diagnostics(pool.clone(), sink)
            .await
            .unwrap();
        let policy = AlarmPolicy::open(pool.clone()).await.unwrap();
        let input = context("t011-device", Anomaly::RateSpike);
        policy
            .set_device_trust(&input.device_id, DeviceTrust::Trusted)
            .await
            .unwrap();
        let alert = policy.evaluate(&input).await.unwrap().notification.unwrap();
        assert!(!alert.body().contains(input.login_key_id.as_str()));
        let webhook = WeComAlarm::with_io(
            id("t011-webhook"),
            "fixture".into(),
            SecretRef::new("SKV_ALARM_TEST_WECOM").unwrap(),
            io.clone(),
        )
        .unwrap();
        let smtp =
            EmailAlarm::with_io(id("t011-mail"), "fixture".into(), mail_config(), io.clone())
                .unwrap();
        let missing = FeishuLarkAlarm::with_io(
            id("t011-missing"),
            "missing".into(),
            SecretRef::new("SKV_ALARM_TEST_MISSING").unwrap(),
            io.clone(),
        )
        .unwrap();
        let invalid = FeishuLarkAlarm::with_io(
            id("t011-untrusted"),
            "invalid".into(),
            SecretRef::new("SKV_ALARM_TEST_UNTRUSTED").unwrap(),
            io.clone(),
        )
        .unwrap();
        for channel in [
            Box::new(webhook) as Box<dyn AlarmService>,
            Box::new(smtp),
            Box::new(missing),
            Box::new(invalid),
        ] {
            manager.add(channel).await.unwrap();
        }
        let results = manager.dispatch(&alert, AlarmTargets::AllEnabled).await;
        assert_eq!(results[0].outcome, DeliveryOutcome::Sent);
        assert_eq!(
            results[1].outcome,
            DeliveryOutcome::Failed(AlarmSendError::MissingCredential)
        );
        assert_eq!(
            results[2].outcome,
            DeliveryOutcome::Failed(AlarmSendError::InvalidConfiguration)
        );
        assert_eq!(
            results[3].outcome,
            DeliveryOutcome::Failed(AlarmSendError::Rejected)
        );
        let rows: Vec<Vec<u8>> = sqlx::query_scalar("SELECT config FROM skv_alarm_service_v1")
            .fetch_all(&pool)
            .await
            .unwrap();
        let db_rows = rows
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            db_rows.contains("SKV_ALARM_TEST_SMTP") && db_rows.contains("SKV_ALARM_TEST_WECOM")
        );
        let mut lines: Vec<_> = diagnostics.try_iter().collect();
        lines.sort();
        assert_eq!(
            lines,
            [
                "alarm high-priority delivery-failed id=t011-missing class=MissingCredential",
                "alarm high-priority delivery-failed id=t011-untrusted class=InvalidConfiguration",
                "alarm high-priority delivery-failed id=t011-webhook class=Rejected",
            ]
        );
        let exposed = format!(
            "{:?}{results:?}{:?}{db_rows}{lines:?}",
            manager.list().await,
            manager.recent_failures()
        );
        for secret in [
            "fake-wecom-token",
            "smtp-secret-fixture",
            "https://qyapi.weixin.qq.com",
        ] {
            assert!(!exposed.contains(secret));
        }
        let posts = io.posts.lock().unwrap();
        assert_eq!(posts.len(), 1);
        let body = posts[0].1.to_string();
        for raw in [
            input.login_key_id.as_str(),
            "fake-wecom-token",
            "smtp-secret-fixture",
            "raw-fixture-signature",
        ] {
            assert!(!body.contains(raw));
        }
        assert!(
            body.contains("decision=deny_and_alert") && body.contains("event_id=synthetic-event")
        );
    }
}
