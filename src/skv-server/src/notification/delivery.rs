use crate::alarm::{AlarmManager, AlarmMessage, AlarmTargets, ChannelName};
use crate::client_credentials::{AkId, ClientId};
use crate::key_management::KeyId;
use crate::logging::{Outcome, ReasonCode, SigningMode};

use super::settings::{NotificationSetting, NotificationStore};

const MAX_FIELD_BYTES: usize = 512;

#[derive(Clone)]
pub(crate) struct SignNotificationFacts {
    pub(crate) client_id: ClientId,
    pub(crate) ak_id: AkId,
    pub(crate) client_label: String,
    pub(crate) key_id: Option<KeyId>,
    pub(crate) key_comment: Option<String>,
    pub(crate) signing_mode: Option<SigningMode>,
    pub(crate) outcome: Outcome,
    pub(crate) reason_code: Option<ReasonCode>,
    pub(crate) source_ip: Option<std::net::IpAddr>,
    pub(crate) occurred_at_ms: i64,
    pub(crate) client_notify: NotificationSetting,
}

pub(crate) enum LoginNotificationOutcome {
    Succeeded { subject: String },
    Failed,
}

pub(crate) struct LoginNotificationFacts {
    pub(crate) outcome: LoginNotificationOutcome,
    pub(crate) source_ip: Option<std::net::IpAddr>,
    pub(crate) occurred_at_ms: i64,
}

fn clean_field(value: &str) -> String {
    let normalized: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return "-".to_owned();
    }
    let mut out = String::new();
    let mut bytes = 0usize;
    for c in trimmed.chars() {
        let width = c.len_utf8();
        if bytes + width > MAX_FIELD_BYTES {
            out.push('…');
            break;
        }
        out.push(c);
        bytes += width;
    }
    out
}

fn push_channels(out: &mut Vec<ChannelName>, channels: &[ChannelName]) {
    for channel in channels {
        if !out.contains(channel) {
            out.push(channel.clone());
        }
    }
}

fn sign_message(facts: &SignNotificationFacts) -> AlarmMessage {
    let event = match facts.outcome {
        Outcome::Success => "sign_succeeded",
        Outcome::Denied => "sign_denied",
        Outcome::Error => "sign_error",
    };
    let key_id = facts
        .key_id
        .map(KeyId::to_hex)
        .unwrap_or_else(|| "-".to_owned());
    let key_comment = facts
        .key_comment
        .as_deref()
        .map(clean_field)
        .unwrap_or_else(|| "-".to_owned());
    let reason = facts
        .reason_code
        .map(ReasonCode::code)
        .unwrap_or("-");
    let mode = facts
        .signing_mode
        .map(SigningMode::code)
        .unwrap_or("-");
    let source = facts
        .source_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "-".to_owned());
    AlarmMessage::new(
        format!("[Sign] SSH Agent signing {}", facts.outcome.code()),
        format!(
            "event={event} outcome={} reason_code={reason} key_id={key_id} key_comment={key_comment} client_id={} ak_id={} client_label={} signing_mode={mode} source_ip={source} ts_ms={}",
            facts.outcome.code(),
            facts.client_id.to_hex(),
            facts.ak_id.to_hex(),
            clean_field(&facts.client_label),
            facts.occurred_at_ms,
        ),
    )
}

fn login_message(facts: &LoginNotificationFacts) -> AlarmMessage {
    let (event, outcome, subject) = match &facts.outcome {
        LoginNotificationOutcome::Succeeded { subject } => (
            "admin_login_succeeded",
            "success",
            subject.as_str(),
        ),
        LoginNotificationOutcome::Failed => ("admin_login_failed", "failed", "-"),
    };
    let source = facts
        .source_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "-".to_owned());
    AlarmMessage::new(
        format!("[AdminLogin] SSH Agent administrator login {outcome}"),
        format!(
            "event={event} outcome={outcome} subject={} source_ip={source} ts_ms={}",
            clean_field(subject),
            facts.occurred_at_ms,
        ),
    )
}

pub(crate) async fn dispatch_sign_notification(
    store: Option<&NotificationStore>,
    alarms: Option<&AlarmManager>,
    facts: SignNotificationFacts,
) {
    let key_setting = match (facts.key_id, store) {
        (Some(key), Some(store)) => match store.key_setting(key).await {
            Ok(setting) => setting,
            Err(_) => {
                sfo_log::error!(
                    target: "skv_server",
                    "Sign notification settings unavailable"
                );
                NotificationSetting::default()
            }
        },
        _ => NotificationSetting::default(),
    };
    let mut channels = Vec::new();
    if facts.client_notify.enabled {
        push_channels(&mut channels, &facts.client_notify.channels);
    }
    if key_setting.enabled {
        push_channels(&mut channels, &key_setting.channels);
    }
    if channels.is_empty() {
        return;
    }
    let Some(alarms) = alarms else {
        return;
    };
    let message = sign_message(&facts);
    let _ = alarms
        .dispatch(&message, AlarmTargets::Selected(&channels))
        .await;
}

pub(crate) async fn dispatch_login_notification(
    store: Option<&NotificationStore>,
    alarms: Option<&AlarmManager>,
    facts: LoginNotificationFacts,
) {
    let Some(store) = store else {
        return;
    };
    let setting = match store.admin_login_setting().await {
        Ok(setting) => setting,
        Err(_) => {
            sfo_log::error!(
                target: "skv_server",
                "Administrator login notification settings unavailable"
            );
            return;
        }
    };
    if !setting.enabled || setting.channels.is_empty() {
        return;
    }
    let Some(alarms) = alarms else {
        return;
    };
    let message = login_message(&facts);
    let _ = alarms
        .dispatch(&message, AlarmTargets::Selected(&setting.channels))
        .await;
}
