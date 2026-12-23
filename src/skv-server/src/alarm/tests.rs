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

fn channel_name(value: &str) -> ChannelName {
    ChannelName::new(value).unwrap()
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
    name: ChannelName,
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
                name: channel_name(name),
                kind: Self::KIND,
                mode,
                encoded_override: None,
                control: control.clone(),
            },
            control,
        )
    }

    fn load(
        name: ChannelName,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        let (name, mode) = if config == [200] {
            (channel_name("unexpected-restored-name"), Mode::Accept)
        } else {
            (name, Mode::decode(config)?)
        };
        Ok(Box::new(Self {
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

    fn name(&self) -> &ChannelName {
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
    smtp_auth: Mutex<Vec<(String, String)>>,
}

impl RecordingIo {
    fn new(reply: Value) -> Self {
        Self {
            replies: reply,
            posts: Mutex::new(Vec::new()),
            mail: Mutex::new(Vec::new()),
            smtp_auth: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl channels::DeliveryIo for RecordingIo {
    async fn post(&self, url: Url, payload: Value) -> Result<Value, AlarmSendError> {
        self.posts.lock().unwrap().push((url, payload));
        Ok(self.replies.clone())
    }

    async fn smtp(
        &self,
        config: &SmtpConfig,
        message: Message,
    ) -> Result<(), AlarmSendError> {
        self.smtp_auth
            .lock()
            .unwrap()
            .push((config.username.clone(), config.password.clone()));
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
        username: "synthetic".into(),
        password: "smtp-secret-fixture".into(),
    }
}

const FEISHU_URL: &str = "https://open.feishu.cn/open-apis/bot/v2/hook/fake-token";
const LARK_URL: &str = "https://open.larksuite.com/open-apis/bot/v2/hook/lark-test-token";
const WECOM_URL: &str =
    "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake-wecom-token";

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
        let mut invalid = mail_config();
        invalid.recipients.clear();
        assert!(matches!(
            EmailAlarm::new(channel_name("bad"), invalid),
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
            reopened.test_send(&channel_name("t007-first")).await.unwrap().outcome,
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
            channel_name("t005-feishu"),
            FEISHU_URL.into(),
            None,
            io.clone(),
        )
        .unwrap();
        let lark = FeishuLarkAlarm::with_io(
            channel_name("t005-lark"),
            LARK_URL.into(),
            None,
            io.clone(),
        )
        .unwrap();
        let wecom = WeComAlarm::with_io(
            channel_name("t005-wecom"),
            WECOM_URL.into(),
            io.clone(),
        )
        .unwrap();
        let email = EmailAlarm::with_io(channel_name("t005-email"), mail_config(), io.clone())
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
            assert_eq!(
                io.smtp_auth.lock().unwrap().as_slice(),
                [("synthetic".to_string(), "smtp-secret-fixture".to_string())]
            );
        }

        let db = Database::new();
        let manager = AlarmManager::open(db.connect().await).await.unwrap();
        manager.add(Box::new(feishu)).await.unwrap();
        manager.add(Box::new(wecom)).await.unwrap();
        manager.add(Box::new(email)).await.unwrap();
        let result = manager.test_send(&channel_name("t005-wecom")).await.unwrap();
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
        manager.pause(&channel_name("t006-paused")).await.unwrap();

        let message = AlarmMessage::test();
        let results = manager.dispatch(&message, AlarmTargets::AllEnabled).await;
        assert_eq!(
            results,
            vec![
                AlarmDelivery {
                    name: channel_name("t006-exhausted"),
                    outcome: DeliveryOutcome::Failed(AlarmSendError::Transient)
                },
                AlarmDelivery {
                    name: channel_name("t006-good"),
                    outcome: DeliveryOutcome::Sent
                },
                AlarmDelivery {
                    name: channel_name("t006-retry"),
                    outcome: DeliveryOutcome::Sent
                },
                AlarmDelivery {
                    name: channel_name("t006-timeout"),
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
                "alarm high-priority delivery-failed name=t006-exhausted class=Transient",
                "alarm high-priority delivery-failed name=t006-timeout class=Timeout",
            ]
        );
        let selected = [
            channel_name("t006-good"),
            channel_name("t006-paused"),
            channel_name("t006-good"),
            channel_name("t006-missing"),
        ];
        let result = manager
            .dispatch(&message, AlarmTargets::Selected(&selected))
            .await;
        assert_eq!(
            result,
            vec![AlarmDelivery {
                name: channel_name("t006-good"),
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
        manager.pause(&channel_name("t008-a")).await.unwrap();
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
            manager.test_send(&channel_name("t008-a")).await.unwrap().outcome,
            DeliveryOutcome::SkippedPaused
        );
        drop(manager);
        pool.close().await;

        let pool = db.connect().await;
        let reopened = AlarmManager::open(pool.clone()).await.unwrap();
        assert_eq!(reopened.list().await[0].state, AlarmState::Paused);
        assert_eq!(
            reopened.dispatch(&message, AlarmTargets::AllEnabled).await[0].name,
            channel_name("t008-b")
        );
        assert_eq!(
            reopened.test_send(&channel_name("t008-a")).await.unwrap().outcome,
            DeliveryOutcome::SkippedPaused
        );
        reopened.resume(&channel_name("t008-a")).await.unwrap();
        assert!(reopened.recent_failures().is_empty());
        let new_results = reopened.dispatch(&message, AlarmTargets::AllEnabled).await;
        assert_eq!(new_results.len(), 2);
        assert!(
            new_results
                .iter()
                .all(|r| r.outcome == DeliveryOutcome::Sent)
        );
        reopened.remove(&channel_name("t008-b")).await.unwrap();
        drop(reopened);
        pool.close().await;

        let reopened = AlarmManager::open(db.connect().await).await.unwrap();
        assert_eq!(reopened.list().await[0].name, channel_name("t008-a"));
        assert_eq!(reopened.list().await[0].state, AlarmState::Enabled);
        assert_eq!(
            reopened.test_send(&channel_name("t008-b")).await,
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
        manager.pause(&channel_name("t009-paused")).await.unwrap();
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
            manager.pause(&channel_name("t009-enabled")).await,
            Err(AlarmManagerError::Storage)
        );
        assert_eq!(
            manager.resume(&channel_name("t009-paused")).await,
            Err(AlarmManagerError::Storage)
        );
        assert_eq!(
            manager.remove(&channel_name("t009-enabled")).await,
            Err(AlarmManagerError::Storage)
        );
        assert_eq!(manager.list().await, before);
        assert_eq!(
            manager
                .test_send(&channel_name("t009-enabled"))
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
            tokio::spawn(async move { manager.test_send(&channel_name("t010-inflight")).await.unwrap() })
        };
        wire.started.notified().await;
        manager.pause(&channel_name("t010-inflight")).await.unwrap();
        assert_eq!(
            manager
                .test_send(&channel_name("t010-inflight"))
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
                tokio::spawn(async move { manager.test_send(&channel_name(name)).await.unwrap() })
            };
            wire.started.notified().await;
            let replacement = if deleting {
                manager.remove(&channel_name(name)).await.unwrap();
                Some(add(&manager, name, Mode::Accept).await)
            } else {
                manager.pause(&channel_name(name)).await.unwrap();
                manager.resume(&channel_name(name)).await.unwrap();
                None
            };
            assert_eq!(
                manager.test_send(&channel_name("t010-other")).await.unwrap().outcome,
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
            queued.push((channel_name(&name), wire));
        }
        let names = queued.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>();
        let bg = {
            let manager = manager.clone();
            tokio::spawn(async move {
                manager
                    .dispatch(&AlarmMessage::test(), AlarmTargets::Selected(&names))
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
            outcomes.iter().find(|r| &r.name == paused).unwrap().outcome,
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
            channel_name("t011-webhook"),
            WECOM_URL.into(),
            io.clone(),
        )
        .unwrap();
        let smtp =
            EmailAlarm::with_io(channel_name("t011-mail"), mail_config(), io.clone()).unwrap();
        for channel in [
            Box::new(webhook) as Box<dyn AlarmService>,
            Box::new(smtp),
        ] {
            manager.add(channel).await.unwrap();
        }
        let results = manager.dispatch(&alert, AlarmTargets::AllEnabled).await;
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].name, channel_name("t011-mail"));
        assert_eq!(results[0].outcome, DeliveryOutcome::Sent);
        assert_eq!(results[1].name, channel_name("t011-webhook"));
        assert_eq!(
            results[1].outcome,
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
        assert!(db_rows.contains("fake-wecom-token") && db_rows.contains("smtp-secret-fixture"));
        let mut lines: Vec<_> = diagnostics.try_iter().collect();
        lines.sort();
        assert_eq!(
            lines,
            ["alarm high-priority delivery-failed name=t011-webhook class=Rejected"]
        );
        let exposed = format!(
            "{:?}{results:?}{:?}{lines:?}",
            manager.list().await,
            manager.recent_failures()
        );
        for secret in [
            "fake-wecom-token",
            "smtp-secret-fixture",
            "https://qyapi.weixin.qq.com",
            "synthetic",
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
        assert_eq!(
            io.smtp_auth.lock().unwrap().as_slice(),
            [("synthetic".to_string(), "smtp-secret-fixture".to_string())]
        );
    }

    #[test]
    fn t012_direct_config_and_channel_name_validation() {
        let trimmed = ChannelName::new("  值班 通知  ").unwrap();
        assert_eq!(trimmed.as_str(), "值班 通知");
        assert_eq!(trimmed, ChannelName::new("值班 通知").unwrap());
        for invalid in ["", "   ", ".", "..", "a/b", "a\\b", "a\nb"] {
            assert!(
                ChannelName::new(invalid).is_err(),
                "name should be rejected: {invalid:?}"
            );
        }
        assert!(ChannelName::new("a".repeat(129)).is_err());
        assert!(ChannelName::new("a".repeat(128)).is_ok());

        let io = Arc::new(RecordingIo::new(json!({"code":0, "errcode":0})));
        let feishu = FeishuLarkAlarm::with_io(
            channel_name("feishu"),
            FEISHU_URL.into(),
            None,
            io.clone(),
        )
        .unwrap();
        let lark = FeishuLarkAlarm::with_io(
            channel_name("lark"),
            LARK_URL.into(),
            None,
            io.clone(),
        )
        .unwrap();
        let wecom = WeComAlarm::with_io(channel_name("wecom"), WECOM_URL.into(), io.clone()).unwrap();
        let email = EmailAlarm::with_io(channel_name("mail"), mail_config(), io.clone()).unwrap();
        for (service, expected) in [
            (&feishu as &dyn AlarmService, FEISHU_URL),
            (&lark, LARK_URL),
            (&wecom, WECOM_URL),
        ] {
            let encoded = String::from_utf8(service.encode_config().unwrap()).unwrap();
            assert_eq!(encoded, format!("{{\"webhook\":\"{expected}\"}}"));
        }
        let encoded_email = String::from_utf8(email.encode_config().unwrap()).unwrap();
        assert!(encoded_email.contains("\"username\":\"synthetic\""));
        assert!(encoded_email.contains("\"password\":\"smtp-secret-fixture\""));
        assert!(!encoded_email.contains("credentials"));

        for invalid in [
            "SKV_ALARM_TEST_FEISHU",
            "http://open.feishu.cn/open-apis/bot/v2/hook/fake-token",
            "https://open.feishu.cn:8443/open-apis/bot/v2/hook/fake-token",
            "https://user@open.feishu.cn/open-apis/bot/v2/hook/fake-token",
            "https://open.feishu.cn/open-apis/bot/v2/hook/fake-token#frag",
            "https://open.feishu.cn/open-apis/bot/v2/hook/fake-token?x=1",
            "https://open.feishu.cn/open-apis/bot/v2/hook/",
            "https://example.test/open-apis/bot/v2/hook/fake-token",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake-wecom-token",
            "",
        ] {
            assert!(
                FeishuLarkAlarm::with_io(
                    channel_name("bad"),
                    invalid.into(),
                    None,
                    io.clone(),
                )
                .is_err(),
                "feishu should reject: {invalid:?}"
            );
        }
        for invalid in [
            "SKV_ALARM_TEST_WECOM",
            "http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake-wecom-token",
            "https://qyapi.weixin.qq.com:8443/cgi-bin/webhook/send?key=fake-wecom-token",
            "https://user:pass@qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake-wecom-token",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake-wecom-token#frag",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake&other=1",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/other?key=fake",
            "https://example.test/cgi-bin/webhook/send?key=fake",
            "",
        ] {
            assert!(
                WeComAlarm::with_io(channel_name("bad"), invalid.into(), io.clone()).is_err(),
                "wecom should reject: {invalid:?}"
            );
        }
        for (username, password) in [
            ("", "smtp-secret-fixture"),
            ("synthetic", ""),
            ("bad\nuser", "smtp-secret-fixture"),
            ("synthetic", "bad\npass"),
            ("a".repeat(257).as_str(), "smtp-secret-fixture"),
            ("synthetic", "a".repeat(4097).as_str()),
        ] {
            let mut config = mail_config();
            config.username = username.into();
            config.password = password.into();
            assert!(EmailAlarm::with_io(channel_name("bad-mail"), config, io.clone()).is_err());
        }
        let old_email = r#"{"host":"smtp.example.test","port":465,"from":"source@example.test","recipients":["destination@example.test"],"credentials":"SKV_ALARM_TEST_SMTP"}"#;
        assert!(serde_json::from_str::<SmtpConfig>(old_email).is_err());
        assert!(serde_json::from_str::<SmtpConfig>(r#"{"host":"smtp.example.test","port":465,"from":"source@example.test","recipients":["destination@example.test"],"username":"synthetic","password":"smtp-secret-fixture","extra":1}"#).is_err());
        assert!(io.posts.lock().unwrap().is_empty());
        assert!(io.mail.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn t015_feishu_secret_config_and_signing() {
        use base64::Engine as _;
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        use std::time::{SystemTime, UNIX_EPOCH};

        fn assert_signed_payload(
            payload: &Value,
            text: &str,
            secret: &str,
            before: u64,
            after: u64,
        ) {
            assert_eq!(payload["msg_type"], "text");
            assert_eq!(payload["content"]["text"], text);
            let timestamp = payload["timestamp"].as_str().unwrap();
            let parsed: u64 = timestamp.parse().unwrap();
            assert!(parsed >= before && parsed <= after);
            let mut mac =
                Hmac::<Sha256>::new_from_slice(format!("{timestamp}\n{secret}").as_bytes())
                    .unwrap();
            mac.update(b"");
            let expected = base64::engine::general_purpose::STANDARD
                .encode(mac.finalize().into_bytes());
            assert_eq!(payload["sign"], expected);
            assert!(!payload.to_string().contains(secret));
        }

        let io = Arc::new(RecordingIo::new(json!({"code":0, "errcode":0})));
        let feishu = FeishuLarkAlarm::with_io(
            channel_name("signed-feishu"),
            FEISHU_URL.into(),
            Some("  feishu-secret-fixture  ".into()),
            io.clone(),
        )
        .unwrap();
        let lark = FeishuLarkAlarm::with_io(
            channel_name("signed-lark"),
            LARK_URL.into(),
            Some("lark-secret-fixture".into()),
            io.clone(),
        )
        .unwrap();
        let encoded: Value =
            serde_json::from_slice(&feishu.encode_config().unwrap()).unwrap();
        assert_eq!(
            encoded,
            json!({"webhook": FEISHU_URL, "secret": "feishu-secret-fixture"})
        );

        for secret in [
            String::new(),
            "   ".into(),
            "bad\nsecret".into(),
            "bad\tsecret".into(),
            "a".repeat(257),
        ] {
            assert!(
                matches!(
                    FeishuLarkAlarm::with_io(
                        channel_name("bad-secret"),
                        FEISHU_URL.into(),
                        Some(secret),
                        io.clone(),
                    ),
                    Err(AlarmManagerError::InvalidConfig)
                ),
                "invalid secret should be rejected"
            );
        }
        assert!(
            FeishuLarkAlarm::with_io(
                channel_name("max-secret"),
                FEISHU_URL.into(),
                Some("a".repeat(256)),
                io.clone(),
            )
            .is_ok()
        );

        let message = AlarmMessage::test();
        let text = format!("{}\n{}", message.title(), message.body());
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        feishu.send(&message).await.unwrap();
        lark.send(&message).await.unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        {
            let posts = io.posts.lock().unwrap();
            assert_eq!(posts.len(), 2);
            assert_eq!(posts[0].0.host_str(), Some("open.feishu.cn"));
            assert_signed_payload(
                &posts[0].1,
                &text,
                "feishu-secret-fixture",
                before,
                after,
            );
            assert_eq!(posts[1].0.host_str(), Some("open.larksuite.com"));
            assert_signed_payload(&posts[1].1, &text, "lark-secret-fixture", before, after);
        }

        let db = Database::new();
        let manager = AlarmManager::open(db.connect().await).await.unwrap();
        manager.add(Box::new(feishu)).await.unwrap();
        assert!(!format!("{:?}", manager.list().await).contains("feishu-secret-fixture"));
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let result = manager
            .test_send(&channel_name("signed-feishu"))
            .await
            .unwrap();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(result.outcome, DeliveryOutcome::Sent);
        {
            let posts = io.posts.lock().unwrap();
            assert_eq!(posts.len(), 3);
            assert_signed_payload(
                &posts[2].1,
                &text,
                "feishu-secret-fixture",
                before,
                after,
            );
        }

        let db = Database::new();
        let pool = db.connect().await;
        drop(AlarmManager::open(pool.clone()).await.unwrap());
        for (name, config) in [
            (
                "feishu-compatible",
                r#"{"webhook":"https://open.feishu.cn/open-apis/bot/v2/hook/compatible-token"}"#,
            ),
            (
                "feishu-stored-secret",
                r#"{"webhook":"https://open.larksuite.com/open-apis/bot/v2/hook/stored-token","secret":"stored-secret"}"#,
            ),
        ] {
            sqlx::query(
                "INSERT INTO skv_alarm_service_v1 (name, kind, config, enabled)
                 VALUES (?, 'feishu_lark', ?, 1)",
            )
            .bind(name)
            .bind(config.as_bytes())
            .execute(&pool)
            .await
            .unwrap();
        }
        let reopened = AlarmManager::open(pool).await.unwrap();
        let names: Vec<String> = reopened
            .list()
            .await
            .into_iter()
            .map(|summary| summary.name.as_str().to_owned())
            .collect();
        assert_eq!(names, ["feishu-compatible", "feishu-stored-secret"]);
    }

    #[tokio::test]
    async fn t013_invalid_endpoint_rejected_without_post() {
        use channels::WebhookKind;
        let io = Arc::new(RecordingIo::new(json!({"code":0, "errcode":0})));
        for (kind, value) in [
            (WebhookKind::FeishuLark, "https://example.test/open-apis/bot/v2/hook/x"),
            (WebhookKind::FeishuLark, "http://open.feishu.cn/open-apis/bot/v2/hook/x"),
            (
                WebhookKind::WeCom,
                "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x&extra=1",
            ),
            (WebhookKind::WeCom, "https://example.test/cgi-bin/webhook/send?key=x"),
        ] {
            assert_eq!(
                kind.validate_url(value).unwrap_err(),
                AlarmSendError::InvalidConfiguration
            );
        }
        assert!(
            FeishuLarkAlarm::with_io(
                channel_name("bad"),
                "https://example.test/open-apis/bot/v2/hook/x".into(),
                None,
                io.clone()
            )
            .is_err()
        );
        assert!(
            WeComAlarm::with_io(
                channel_name("bad"),
                "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=x&extra=1".into(),
                io.clone()
            )
            .is_err()
        );
        assert!(io.posts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn t014_legacy_schema_and_configs_rejected() {
        let legacy_db = Database::new();
        let pool = legacy_db.connect().await;
        sqlx::query(
            "CREATE TABLE skv_alarm_service_v1 (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                config BLOB NOT NULL,
                enabled INTEGER NOT NULL CHECK(enabled IN (0, 1))
            )",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO skv_alarm_service_v1 (id, name, kind, config, enabled)
             VALUES ('old', 'Legacy', 'wecom', ?, 1)",
        )
        .bind(&br#"{"webhook":"SKV_ALARM_LEGACY"}"#[..])
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            AlarmManager::open(pool.clone()).await.err(),
            Some(AlarmManagerError::InvalidConfig)
        );
        let columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('skv_alarm_service_v1') ORDER BY cid")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(columns, ["id", "name", "kind", "config", "enabled"]);
        let rows: Vec<String> =
            sqlx::query_scalar("SELECT id || ':' || name FROM skv_alarm_service_v1")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(rows, ["old:Legacy"]);
        drop(pool);

        for (kind, config) in [
            ("wecom", r#"{"webhook":"SKV_ALARM_LEGACY"}"#.to_string()),
            (
                "email",
                r#"{"host":"smtp.example.test","port":465,"from":"source@example.test","recipients":["destination@example.test"],"credentials":"SKV_ALARM_SMTP"}"#.to_string(),
            ),
            ("feishu_lark", r#"{"webhook":"https://example.test/hook"}"#.to_string()),
            (
                "wecom",
                r#"{"webhook":"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=fake","secret":"unexpected"}"#.to_string(),
            ),
            (
                "feishu_lark",
                r#"{"webhook":"https://open.feishu.cn/open-apis/bot/v2/hook/fake","secret":""}"#.to_string(),
            ),
            (
                "feishu_lark",
                r#"{"webhook":"https://open.feishu.cn/open-apis/bot/v2/hook/fake","secret":"bad\nsecret"}"#.to_string(),
            ),
            (
                "feishu_lark",
                r#"{"webhook":"https://open.feishu.cn/open-apis/bot/v2/hook/fake","extra":1}"#.to_string(),
            ),
        ] {
            let db = Database::new();
            let pool = db.connect().await;
            drop(AlarmManager::open(pool.clone()).await.unwrap());
            sqlx::query(
                "INSERT INTO skv_alarm_service_v1 (name, kind, config, enabled)
                 VALUES ('legacy', ?, ?, 1)",
            )
            .bind(kind)
            .bind(config.as_bytes())
            .execute(&pool)
            .await
            .unwrap();
            assert_eq!(
                AlarmManager::open(pool.clone()).await.err(),
                Some(AlarmManagerError::InvalidConfig),
                "{kind}"
            );
            let stored: Vec<u8> =
                sqlx::query_scalar("SELECT config FROM skv_alarm_service_v1 WHERE name = 'legacy'")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(stored, config.as_bytes());
        }
    }
}
