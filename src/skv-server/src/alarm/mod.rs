mod channels;
mod manager;
mod policy;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

pub(crate) use channels::{EmailAlarm, FeishuLarkAlarm, SmtpConfig, WeComAlarm};
pub(crate) use manager::{
    AlarmDelivery, AlarmInstanceSummary, AlarmLoader, AlarmManager, DeliveryOutcome,
};
pub(crate) use policy::{
    AlarmDecision, AlarmDestination, AlarmLevel, AlarmPolicy, AlarmRule, Anomaly, DeviceTrust,
    RuleAction, TrustedAlarmContext,
};

#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct AlarmId(String);

impl AlarmId {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, AlarmManagerError> {
        Self::try_from(value.into())
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AlarmId {
    type Error = AlarmManagerError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !identifier(&value) {
            return Err(AlarmManagerError::InvalidConfig);
        }
        Ok(Self(value))
    }
}

impl From<AlarmId> for String {
    fn from(id: AlarmId) -> Self {
        id.0
    }
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct ChannelName(String);

impl ChannelName {
    pub(crate) fn new(value: impl Into<String>) -> Result<Self, AlarmManagerError> {
        let value = value.into();
        let trimmed = value.trim();
        let valid = !trimmed.is_empty()
            && trimmed.len() <= 128
            && !trimmed.chars().any(char::is_control)
            && !matches!(trimmed, "." | "..")
            && !trimmed.contains('/')
            && !trimmed.contains('\\');
        valid
            .then(|| Self(trimmed.to_owned()))
            .ok_or(AlarmManagerError::InvalidConfig)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ChannelName {
    type Error = AlarmManagerError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ChannelName> for String {
    fn from(name: ChannelName) -> Self {
        name.0
    }
}

#[derive(Clone)]
pub(crate) struct AlarmMessage {
    title: String,
    body: String,
}

impl AlarmMessage {
    pub(crate) fn new(title: impl Into<String>, body: impl Into<String>) -> Self {
        Self { title: title.into(), body: body.into() }
    }

    pub(crate) fn title(&self) -> &str {
        &self.title
    }

    pub(crate) fn body(&self) -> &str {
        &self.body
    }

    fn test() -> Self {
        Self {
            title: "SSH Agent alarm channel test".into(),
            body: "This is a test notification from SSH Agent.".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AlarmSendError {
    InvalidConfiguration,
    Timeout,
    Rejected,
    Transport,
    Transient,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AlarmManagerError {
    DuplicateId,
    UnknownId,
    DuplicateChannel,
    UnknownChannel,
    RegistryUnavailable,
    InvalidConfig,
    Storage,
}

impl std::fmt::Display for AlarmManagerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AlarmManagerError {}

impl From<sqlx::Error> for AlarmManagerError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AlarmState {
    Enabled,
    Paused,
}

pub(crate) enum AlarmTargets<'a> {
    AllEnabled,
    Selected(&'a [ChannelName]),
}

#[async_trait]
pub(crate) trait AlarmService: Send + Sync {
    fn register() -> Result<(), AlarmManagerError>
    where
        Self: Sized;

    fn name(&self) -> &ChannelName;
    fn kind(&self) -> &'static str;

    /// Stable, validated configuration. Secret values must stay out of the record.
    fn encode_config(&self) -> Result<Vec<u8>, AlarmManagerError>;

    /// Initiates one attempt when polled. Queueing and retries belong to the manager.
    async fn send(&self, message: &AlarmMessage) -> Result<(), AlarmSendError>;
}

impl AlarmManager {
    pub(crate) async fn open(pool: SqlitePool) -> Result<Self, AlarmManagerError> {
        channels::register_builtin_loaders()?;
        Self::restore(pool, None).await
    }

    #[cfg(test)]
    async fn open_with_diagnostics(
        pool: SqlitePool,
        sink: std::sync::mpsc::SyncSender<String>,
    ) -> Result<Self, AlarmManagerError> {
        channels::register_builtin_loaders()?;
        Self::restore(pool, Some(sink)).await
    }
}

#[cfg(test)]
mod tests;
