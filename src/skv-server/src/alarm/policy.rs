use super::{AlarmId, AlarmManagerError, AlarmMessage};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

const STORM_WINDOW: Duration = Duration::from_secs(5 * 60);
const STORM_THRESHOLD: usize = 100;
const DEFAULT_COOLDOWN: u64 = 10 * 60;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AlarmLevel {
    P1,
    P2,
    P3,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RuleAction {
    AllowAndAlert,
    Deny,
    DenyAndAlert,
    Touch,
    DenyAndSuspendDevice,
    DenyAndRevokeLoginKey,
}

impl RuleAction {
    pub(crate) fn denies(self) -> bool {
        matches!(
            self,
            Self::Deny
                | Self::DenyAndAlert
                | Self::DenyAndSuspendDevice
                | Self::DenyAndRevokeLoginKey
        )
    }

    fn notifies(self) -> bool {
        self != Self::Deny
    }

    fn label(self) -> &'static str {
        match self {
            Self::AllowAndAlert => "allow_and_alert",
            Self::Deny => "deny",
            Self::DenyAndAlert => "deny_and_alert",
            Self::Touch => "touch",
            Self::DenyAndSuspendDevice => "deny_and_suspend_device",
            Self::DenyAndRevokeLoginKey => "deny_and_revoke_login_key",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Anomaly {
    NewDevice,
    ImpossibleTravel,
    ConcurrentCredential,
    DeviceKeyScope,
    FirstSensitiveUse,
    RateSpike,
    AuthenticationFailures,
    NewSensitiveDestination,
    CredentialExpiring,
    SshRejected,
}

impl Anomaly {
    fn key(self) -> &'static str {
        match self {
            Self::NewDevice => "new_device",
            Self::ImpossibleTravel => "impossible_travel",
            Self::ConcurrentCredential => "concurrent_credential",
            Self::DeviceKeyScope => "device_key_scope",
            Self::FirstSensitiveUse => "first_sensitive_use",
            Self::RateSpike => "rate_spike",
            Self::AuthenticationFailures => "authentication_failures",
            Self::NewSensitiveDestination => "new_sensitive_destination",
            Self::CredentialExpiring => "credential_expiring",
            Self::SshRejected => "sshd_rejected",
        }
    }

    fn default_rule(self) -> AlarmRule {
        use AlarmLevel::*;
        use RuleAction::*;
        let (level, action) = match self {
            Self::NewDevice | Self::DeviceKeyScope | Self::RateSpike => (P2, DenyAndAlert),
            Self::ImpossibleTravel => (P1, DenyAndSuspendDevice),
            Self::ConcurrentCredential => (P1, DenyAndRevokeLoginKey),
            Self::FirstSensitiveUse => (P2, Touch),
            Self::AuthenticationFailures => (P2, Deny),
            Self::NewSensitiveDestination | Self::CredentialExpiring | Self::SshRejected => {
                (P3, AllowAndAlert)
            }
        };
        AlarmRule {
            id: AlarmId(self.key().to_owned()),
            anomaly: self,
            level,
            action,
            cooldown_seconds: DEFAULT_COOLDOWN,
            targets: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AlarmRule {
    pub(crate) id: AlarmId,
    pub(crate) anomaly: Anomaly,
    pub(crate) level: AlarmLevel,
    pub(crate) action: RuleAction,
    #[serde(default = "default_cooldown")]
    pub(crate) cooldown_seconds: u64,
    #[serde(default)]
    pub(crate) targets: Option<Vec<AlarmId>>,
}

fn default_cooldown() -> u64 {
    DEFAULT_COOLDOWN
}

impl AlarmRule {
    pub(crate) fn parse(json: &str) -> Result<Self, AlarmManagerError> {
        let rule: Self =
            serde_json::from_str(json).map_err(|_| AlarmManagerError::InvalidConfig)?;
        rule.validate()?;
        Ok(rule)
    }

    fn validate(&self) -> Result<(), AlarmManagerError> {
        if !(1..=86_400).contains(&self.cooldown_seconds)
            || self
                .targets
                .as_ref()
                .is_some_and(|targets| targets.len() > 128)
        {
            return Err(AlarmManagerError::InvalidConfig);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeviceTrust {
    Unknown,
    Pending,
    Trusted,
    Suspended,
    Blocked,
}

impl DeviceTrust {
    fn code(self) -> i64 {
        match self {
            Self::Unknown => 0,
            Self::Pending => 1,
            Self::Trusted => 2,
            Self::Suspended => 3,
            Self::Blocked => 4,
        }
    }
}

impl TryFrom<i64> for DeviceTrust {
    type Error = AlarmManagerError;

    fn try_from(code: i64) -> Result<Self, Self::Error> {
        match code {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Pending),
            2 => Ok(Self::Trusted),
            3 => Ok(Self::Suspended),
            4 => Ok(Self::Blocked),
            _ => Err(AlarmManagerError::InvalidConfig),
        }
    }
}

pub(crate) enum AlarmDestination {
    Host(AlarmId, u16),
    Socket(SocketAddr),
}

impl std::fmt::Display for AlarmDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host(host, port) => write!(f, "{}:{port}", host.as_str()),
            Self::Socket(address) => write!(f, "{address}"),
        }
    }
}

/// Only the authenticated caller assembles these facts. Raw request claims and
/// network source addresses are outside the identity contract.
pub(crate) struct TrustedAlarmContext {
    pub(crate) device_id: AlarmId,
    pub(crate) client_id: AlarmId,
    pub(crate) login_key_id: AlarmId,
    pub(crate) key_id: AlarmId,
    pub(crate) destination: AlarmDestination,
    pub(crate) timestamp_ms: i64,
    pub(crate) event_id: AlarmId,
    pub(crate) anomaly: Option<Anomaly>,
}

pub(crate) struct AlarmDecision {
    pub(crate) action: Option<RuleAction>,
    pub(crate) notification: Option<AlarmMessage>,
    pub(crate) targets: Option<Vec<AlarmId>>,
}

struct RuleWindow {
    recent: VecDeque<(Instant, bool)>,
    devices: HashMap<AlarmId, (Instant, usize)>,
    storm_active: bool,
}

enum Notification {
    None,
    Event(usize),
    Summary(usize),
}

impl RuleWindow {
    fn new() -> Self {
        Self {
            recent: VecDeque::new(),
            devices: HashMap::new(),
            storm_active: false,
        }
    }

    fn observe(&mut self, now: Instant, id: &AlarmId, cooldown: Duration) -> Notification {
        while self
            .recent
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= STORM_WINDOW)
        {
            self.recent.pop_front();
        }
        if self.recent.len() < STORM_THRESHOLD {
            self.storm_active = false;
        }
        if self.recent.len() >= STORM_THRESHOLD {
            let suppressed = self
                .recent
                .iter()
                .filter(|(_, suppressed)| *suppressed)
                .count()
                + 1;
            self.record(now, true);
            if std::mem::replace(&mut self.storm_active, true) {
                return Notification::None;
            }
            return Notification::Summary(suppressed);
        }

        self.devices
            .retain(|_, (at, _)| now.saturating_duration_since(*at) < cooldown * 2);
        let outcome = match self.devices.entry(id.clone()) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let (previous, count) = entry.get_mut();
                if now.saturating_duration_since(*previous) < cooldown {
                    *count = count.saturating_add(1);
                    Notification::None
                } else {
                    let suppressed = std::mem::take(count);
                    *previous = now;
                    Notification::Event(suppressed)
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert((now, 0));
                Notification::Event(0)
            }
        };
        self.record(now, matches!(outcome, Notification::None));
        outcome
    }

    fn record(&mut self, now: Instant, suppressed: bool) {
        self.recent.push_back((now, suppressed));
        if self.recent.len() > STORM_THRESHOLD + 1 {
            self.recent.pop_front();
        }
    }
}

pub(crate) struct AlarmPolicy {
    pool: SqlitePool,
    windows: Mutex<HashMap<&'static str, (AlarmId, RuleWindow)>>,
}

impl AlarmPolicy {
    pub(crate) async fn open(pool: SqlitePool) -> Result<Self, AlarmManagerError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS skv_alarm_rule_v1 (
                anomaly TEXT PRIMARY KEY NOT NULL,
                config TEXT NOT NULL
            )",
        )
        .execute(&pool)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS skv_alarm_device_v1 (
                id TEXT PRIMARY KEY NOT NULL,
                trust INTEGER NOT NULL CHECK(trust BETWEEN 0 AND 4)
            )",
        )
        .execute(&pool)
        .await?;

        for row in sqlx::query("SELECT anomaly, config FROM skv_alarm_rule_v1")
            .fetch_all(&pool)
            .await?
        {
            let rule = AlarmRule::parse(row.try_get("config")?)?;
            if rule.anomaly.key() != row.try_get::<&str, _>("anomaly")? {
                return Err(AlarmManagerError::InvalidConfig);
            }
        }
        Ok(Self {
            pool,
            windows: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) async fn put_rule(&self, rule: AlarmRule) -> Result<(), AlarmManagerError> {
        rule.validate()?;
        let _serial = self.windows.lock().await;
        let config = serde_json::to_string(&rule).map_err(|_| AlarmManagerError::InvalidConfig)?;
        sqlx::query(
            "INSERT INTO skv_alarm_rule_v1 (anomaly, config) VALUES (?, ?)
             ON CONFLICT(anomaly) DO UPDATE SET config = excluded.config",
        )
        .bind(rule.anomaly.key())
        .bind(config)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Synchronizes an already authorized state decision from the device owner.
    pub(crate) async fn set_device_trust(
        &self,
        device: &AlarmId,
        state: DeviceTrust,
    ) -> Result<(), AlarmManagerError> {
        let _serial = self.windows.lock().await;
        sqlx::query(
            "INSERT INTO skv_alarm_device_v1 (id, trust) VALUES (?, ?)
             ON CONFLICT(id) DO UPDATE SET trust = excluded.trust",
        )
        .bind(device.as_str())
        .bind(state.code())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn evaluate(
        &self,
        context: &TrustedAlarmContext,
    ) -> Result<AlarmDecision, AlarmManagerError> {
        self.evaluate_inner(context, None).await
    }

    #[cfg(test)]
    pub(super) async fn evaluate_at(
        &self,
        context: &TrustedAlarmContext,
        now: Instant,
    ) -> Result<AlarmDecision, AlarmManagerError> {
        self.evaluate_inner(context, Some(now)).await
    }

    async fn evaluate_inner(
        &self,
        context: &TrustedAlarmContext,
        observed_at: Option<Instant>,
    ) -> Result<AlarmDecision, AlarmManagerError> {
        let mut windows = self.windows.lock().await;
        let trust: Option<i64> =
            sqlx::query_scalar("SELECT trust FROM skv_alarm_device_v1 WHERE id = ?")
                .bind(context.device_id.as_str())
                .fetch_optional(&self.pool)
                .await?;
        let trust = DeviceTrust::try_from(trust.unwrap_or(DeviceTrust::Unknown.code()))?;
        let anomaly = match trust {
            DeviceTrust::Unknown | DeviceTrust::Pending => Some(Anomaly::NewDevice),
            _ => context.anomaly,
        };
        let Some(anomaly) = anomaly else {
            return Ok(AlarmDecision {
                action: (trust != DeviceTrust::Trusted).then_some(RuleAction::Deny),
                notification: None,
                targets: None,
            });
        };
        let raw: Option<String> =
            sqlx::query_scalar("SELECT config FROM skv_alarm_rule_v1 WHERE anomaly = ?")
                .bind(anomaly.key())
                .fetch_optional(&self.pool)
                .await?;
        let rule = match raw {
            Some(config) => AlarmRule::parse(&config)?,
            None => anomaly.default_rule(),
        };
        if rule.anomaly != anomaly {
            return Err(AlarmManagerError::InvalidConfig);
        }
        let action = if trust != DeviceTrust::Trusted && !rule.action.denies() {
            if rule.action.notifies() {
                RuleAction::DenyAndAlert
            } else {
                RuleAction::Deny
            }
        } else {
            rule.action
        };
        let notification = if action.notifies() {
            let (active_rule, window) = windows
                .entry(anomaly.key())
                .or_insert_with(|| (rule.id.clone(), RuleWindow::new()));
            if *active_rule != rule.id {
                *active_rule = rule.id.clone();
                *window = RuleWindow::new();
            }
            // Take the runtime clock while holding the same gate that orders observations.
            window.observe(
                observed_at.unwrap_or_else(Instant::now),
                &context.device_id,
                Duration::from_secs(rule.cooldown_seconds),
            )
        } else {
            Notification::None
        };
        Ok(AlarmDecision {
            action: Some(action),
            notification: render(&rule, action, context, notification),
            targets: rule.targets,
        })
    }
}

fn render(
    rule: &AlarmRule,
    action: RuleAction,
    context: &TrustedAlarmContext,
    notification: Notification,
) -> Option<AlarmMessage> {
    let (summary, suppressed) = match notification {
        Notification::None => return None,
        Notification::Event(suppressed) => (false, suppressed),
        Notification::Summary(suppressed) => (true, suppressed),
    };
    let key = Sha256::digest(context.login_key_id.as_str().as_bytes());
    let masked = format!("{:02x}{:02x}{:02x}{:02x}…", key[0], key[1], key[2], key[3]);
    let title = if summary {
        format!("[{:?}] {} summary", rule.level, rule.id.as_str())
    } else {
        format!("[{:?}] {}", rule.level, rule.id.as_str())
    };
    let body = format!(
        "rule_id={} level={:?} device_id={} client_id={} ak_id={} key_id={} dest={} decision={} ts={} event_id={} suppressed={}\nReview the event with an authorized operator.",
        rule.id.as_str(),
        rule.level,
        context.device_id.as_str(),
        context.client_id.as_str(),
        masked,
        context.key_id.as_str(),
        context.destination,
        action.label(),
        context.timestamp_ms,
        context.event_id.as_str(),
        suppressed,
    );
    Some(AlarmMessage { title, body })
}
