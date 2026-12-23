use crate::alarm::ChannelName;
use crate::key_management::KeyId;
use sqlx::{Row, SqlitePool};
use std::collections::{HashMap, HashSet};
use tokio::sync::Mutex;

pub(crate) const MAX_NOTIFY_CHANNELS: usize = 128;

const KEY_TABLE: &str = "skv_key_notification_v1";
const ADMIN_LOGIN_TABLE: &str = "skv_admin_login_notification_v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NotificationError {
    InvalidConfig,
    InvalidRecord,
    Storage,
}

impl std::fmt::Display for NotificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NotificationError {}

impl From<sqlx::Error> for NotificationError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct NotificationSetting {
    pub(crate) enabled: bool,
    pub(crate) channels: Vec<ChannelName>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SettingPatch {
    pub(crate) enabled: Option<bool>,
    pub(crate) channels: Option<Vec<ChannelName>>,
}

fn normalize_names(
    raw: Vec<String>,
    invalid: NotificationError,
) -> Result<Vec<ChannelName>, NotificationError> {
    let mut names = Vec::new();
    for value in raw {
        let name = ChannelName::new(value).map_err(|_| invalid)?;
        if !names.contains(&name) {
            names.push(name);
        }
        if names.len() > MAX_NOTIFY_CHANNELS {
            return Err(invalid);
        }
    }
    Ok(names)
}

fn canonical_names(
    raw: Vec<ChannelName>,
    invalid: NotificationError,
) -> Result<Vec<ChannelName>, NotificationError> {
    let mut names = Vec::new();
    for name in raw {
        if !names.contains(&name) {
            names.push(name);
        }
        if names.len() > MAX_NOTIFY_CHANNELS {
            return Err(invalid);
        }
    }
    Ok(names)
}

impl NotificationSetting {
    pub(crate) fn normalize_channels(
        raw: Vec<String>,
    ) -> Result<Vec<ChannelName>, NotificationError> {
        normalize_names(raw, NotificationError::InvalidConfig)
    }

    pub(crate) fn parse_channels_json(
        raw: &str,
    ) -> Result<Vec<ChannelName>, NotificationError> {
        let values: Vec<String> =
            serde_json::from_str(raw).map_err(|_| NotificationError::InvalidRecord)?;
        normalize_names(values, NotificationError::InvalidRecord)
    }

    pub(crate) fn channels_json(channels: &[ChannelName]) -> String {
        let names: Vec<&str> = channels.iter().map(ChannelName::as_str).collect();
        serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_owned())
    }

    fn merged(&self, patch: SettingPatch) -> Result<Self, NotificationError> {
        let enabled = patch.enabled.unwrap_or(self.enabled);
        let channels = match patch.channels {
            Some(channels) => canonical_names(channels, NotificationError::InvalidConfig)?,
            None => self.channels.clone(),
        };
        if enabled && channels.is_empty() {
            return Err(NotificationError::InvalidConfig);
        }
        Ok(Self { enabled, channels })
    }
}

pub(crate) struct NotificationStore {
    pool: SqlitePool,
    writes: Mutex<()>,
}

async fn verify_table(
    pool: &SqlitePool,
    table: &str,
    expected: &[&str],
) -> Result<(), NotificationError> {
    let rows = sqlx::query(&format!("PRAGMA table_info({table})"))
        .fetch_all(pool)
        .await?;
    let mut columns = Vec::with_capacity(rows.len());
    for row in rows {
        columns.push(row.try_get::<String, _>("name")?);
    }
    if columns.iter().map(String::as_str).eq(expected.iter().copied()) {
        Ok(())
    } else {
        Err(NotificationError::Storage)
    }
}

async fn verify_schema(pool: &SqlitePool) -> Result<(), NotificationError> {
    verify_table(
        pool,
        KEY_TABLE,
        &["key_id", "notify_on_sign", "notify_channels"],
    )
    .await?;
    verify_table(
        pool,
        ADMIN_LOGIN_TABLE,
        &["singleton", "notify_on_login", "notify_channels"],
    )
    .await
}

impl NotificationStore {
    pub(crate) async fn initialize_schema(pool: &SqlitePool) -> Result<(), NotificationError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS skv_key_notification_v1 (
                key_id BLOB PRIMARY KEY NOT NULL CHECK(length(key_id) = 16),
                notify_on_sign INTEGER NOT NULL CHECK(notify_on_sign IN (0, 1)),
                notify_channels TEXT NOT NULL
            ) STRICT",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS skv_admin_login_notification_v1 (
                singleton INTEGER PRIMARY KEY NOT NULL CHECK(singleton = 1),
                notify_on_login INTEGER NOT NULL CHECK(notify_on_login IN (0, 1)),
                notify_channels TEXT NOT NULL
            ) STRICT",
        )
        .execute(pool)
        .await?;
        verify_schema(pool).await
    }

    pub(crate) async fn open(pool: SqlitePool) -> Result<Self, NotificationError> {
        verify_schema(&pool).await?;
        Ok(Self {
            pool,
            writes: Mutex::new(()),
        })
    }

    fn decode_setting(
        enabled: i64,
        channels: &str,
    ) -> Result<NotificationSetting, NotificationError> {
        let enabled = match enabled {
            0 => false,
            1 => true,
            _ => return Err(NotificationError::InvalidRecord),
        };
        Ok(NotificationSetting {
            enabled,
            channels: NotificationSetting::parse_channels_json(channels)?,
        })
    }

    pub(crate) async fn key_setting(
        &self,
        key: KeyId,
    ) -> Result<NotificationSetting, NotificationError> {
        let row = sqlx::query(
            "SELECT notify_on_sign, notify_channels FROM skv_key_notification_v1 WHERE key_id = ?",
        )
        .bind(key.0.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(NotificationSetting::default());
        };
        Self::decode_setting(
            row.try_get("notify_on_sign")?,
            row.try_get("notify_channels")?,
        )
    }

    pub(crate) async fn key_settings(
        &self,
        keys: &[KeyId],
    ) -> Result<HashMap<KeyId, NotificationSetting>, NotificationError> {
        if keys.is_empty() {
            return Ok(HashMap::new());
        }
        let wanted: HashSet<KeyId> = keys.iter().copied().collect();
        let rows = sqlx::query(
            "SELECT key_id, notify_on_sign, notify_channels FROM skv_key_notification_v1",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut result = HashMap::new();
        for row in rows {
            let raw: Vec<u8> = row.try_get("key_id")?;
            let id = KeyId(
                raw.try_into()
                    .map_err(|_| NotificationError::InvalidRecord)?,
            );
            if !wanted.contains(&id) {
                continue;
            }
            let setting = Self::decode_setting(
                row.try_get("notify_on_sign")?,
                row.try_get("notify_channels")?,
            )?;
            result.insert(id, setting);
        }
        Ok(result)
    }

    pub(crate) async fn update_key_setting(
        &self,
        key: KeyId,
        patch: SettingPatch,
    ) -> Result<(NotificationSetting, bool), NotificationError> {
        let _writer = self.writes.lock().await;
        let current = self.key_setting(key).await?;
        let merged = current.merged(patch)?;
        if merged == current {
            return Ok((current, false));
        }
        sqlx::query(
            "INSERT INTO skv_key_notification_v1 (key_id, notify_on_sign, notify_channels)
             VALUES (?, ?, ?)
             ON CONFLICT(key_id) DO UPDATE SET
                notify_on_sign = excluded.notify_on_sign,
                notify_channels = excluded.notify_channels",
        )
        .bind(key.0.as_slice())
        .bind(i64::from(merged.enabled))
        .bind(NotificationSetting::channels_json(&merged.channels))
        .execute(&self.pool)
        .await?;
        Ok((merged, true))
    }

    pub(crate) async fn delete_key_setting(&self, key: KeyId) -> Result<(), NotificationError> {
        let _writer = self.writes.lock().await;
        sqlx::query("DELETE FROM skv_key_notification_v1 WHERE key_id = ?")
            .bind(key.0.as_slice())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub(crate) async fn admin_login_setting(
        &self,
    ) -> Result<NotificationSetting, NotificationError> {
        let row = sqlx::query(
            "SELECT notify_on_login, notify_channels
             FROM skv_admin_login_notification_v1 WHERE singleton = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(NotificationSetting::default());
        };
        Self::decode_setting(
            row.try_get("notify_on_login")?,
            row.try_get("notify_channels")?,
        )
    }

    pub(crate) async fn update_admin_login_setting(
        &self,
        patch: SettingPatch,
    ) -> Result<(NotificationSetting, bool), NotificationError> {
        let _writer = self.writes.lock().await;
        let current = self.admin_login_setting().await?;
        let merged = current.merged(patch)?;
        if merged == current {
            return Ok((current, false));
        }
        sqlx::query(
            "INSERT INTO skv_admin_login_notification_v1
                (singleton, notify_on_login, notify_channels)
             VALUES (1, ?, ?)
             ON CONFLICT(singleton) DO UPDATE SET
                notify_on_login = excluded.notify_on_login,
                notify_channels = excluded.notify_channels",
        )
        .bind(i64::from(merged.enabled))
        .bind(NotificationSetting::channels_json(&merged.channels))
        .execute(&self.pool)
        .await?;
        Ok((merged, true))
    }
}
