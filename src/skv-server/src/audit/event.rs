use std::net::IpAddr;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::alarm::{AlarmId, ChannelName};
use crate::client_credentials::{AkId, ClientId, SourceNet};
use crate::key_management::KeyId;

use super::{AuditError, Result};

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct AuditEvent {
    pub(crate) actor: AuditActor,
    pub(crate) action: AuditAction,
    pub(crate) object: Option<AuditObject>,
    pub(crate) source_ip: Option<IpAddr>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct AuditEntry {
    pub(crate) recorded_at_ms: i64,
    pub(crate) actor: AuditActor,
    pub(crate) action: AuditAction,
    pub(crate) object: Option<AuditObject>,
    pub(crate) source: Option<SourceNet>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AuditActor {
    Administrator(String),
    Client(ClientId),
    LocalUser(u32),
    System,
    Unknown,
}

impl AuditActor {
    pub(crate) fn encode(&self) -> Result<String> {
        Ok(match self {
            Self::Administrator(account) if valid_account(account) => format!("admin:{account}"),
            Self::Administrator(_) => return Err(AuditError::InvalidEvent),
            Self::Client(id) => format!("client:{}", URL_SAFE_NO_PAD.encode(id.0)),
            Self::LocalUser(uid) => format!("uid:{uid}"),
            Self::System => "system".into(),
            Self::Unknown => "unknown".into(),
        })
    }

    pub(crate) fn decode(encoded: &str) -> Result<Self> {
        match encoded.split_once(':') {
            Some(("admin", value)) if valid_account(value) => Ok(Self::Administrator(value.into())),
            Some(("client", value)) => Ok(Self::Client(ClientId(decode_id(value)?))),
            Some(("uid", value)) => value
                .parse::<u32>()
                .ok()
                .filter(|uid| uid.to_string() == value)
                .map(Self::LocalUser)
                .ok_or(AuditError::Storage),
            None if encoded == "system" => Ok(Self::System),
            None if encoded == "unknown" => Ok(Self::Unknown),
            _ => Err(AuditError::Storage),
        }
    }
}

fn valid_account(account: &str) -> bool {
    !account.trim().is_empty() && !account.chars().any(char::is_control)
}

macro_rules! audit_actions {
    ($($variant:ident => $code:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(crate) enum AuditAction { $($variant),+ }

        impl AuditAction {
            pub(crate) fn code(self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }

            pub(crate) fn decode(code: &str) -> Result<Self> {
                match code { $($code => Ok(Self::$variant),)+ _ => Err(AuditError::Storage) }
            }
        }
    };
}

audit_actions! {
    AdminLogin => "admin_login",
    AdminLoginFailed => "admin_login_failed",
    AdminLogout => "admin_logout",
    CredentialUse => "credential_use",
    AuthenticationDenied => "authentication_denied",
    AuthorizationDenied => "authorization_denied",
    SignSucceeded => "sign_succeeded",
    SignFailed => "sign_failed",
    ClientEnabled => "client_enabled",
    ClientDisabled => "client_disabled",
    CredentialIssued => "credential_issued",
    CredentialRotated => "credential_rotated",
    CredentialRevoked => "credential_revoked",
    CredentialDeleted => "credential_deleted",
    ClientExpiryChanged => "client_expiry_changed",
    ClientPolicyChanged => "client_policy_changed",
    KeyCreated => "key_created",
    KeyImported => "key_imported",
    KeyPrivateViewed => "key_private_viewed",
    KeyRotated => "key_rotated",
    KeyRevoked => "key_revoked",
    KeyDestroyed => "key_destroyed",
    KeyLocked => "key_locked",
    KeyUnlocked => "key_unlocked",
    VaultBackup => "vault_backup",
    VaultRestore => "vault_restore",
    VaultLocked => "vault_locked",
    VaultLockIncomplete => "vault_lock_incomplete",
    VaultLockFailed => "vault_lock_failed",
    VaultUnlockFailed => "vault_unlock_failed",
    VaultUnlocked => "vault_unlocked",
    VaultOpenedPlaintext => "vault_opened_plaintext",
    VaultDowngradedToPlaintext => "vault_downgraded_to_plaintext",
    DeviceAnomaly => "device_anomaly",
    DeviceTrustChanged => "device_trust_changed",
    AlarmRuleChanged => "alarm_rule_changed",
    AlarmChannelChanged => "alarm_channel_changed",
    KeyNotificationChanged => "key_notification_changed",
    AdminLoginNotificationChanged => "admin_login_notification_changed",
}

impl AuditAction {
    pub(super) fn accepts(self, object: Option<&AuditObject>) -> bool {
        match self {
            Self::AdminLogin | Self::AdminLoginFailed | Self::AdminLogout => {
                matches!(object, Some(AuditObject::ManagementAccount))
            }
            Self::AuthenticationDenied => {
                matches!(object, None | Some(AuditObject::Credential(_)))
            }
            Self::AuthorizationDenied => true,
            Self::SignFailed => matches!(object, None | Some(AuditObject::Key(_))),
            Self::CredentialUse
            | Self::CredentialIssued
            | Self::CredentialRotated
            | Self::CredentialRevoked
            | Self::CredentialDeleted
            | Self::ClientExpiryChanged
            | Self::ClientPolicyChanged => matches!(object, Some(AuditObject::Credential(_))),
            Self::ClientEnabled | Self::ClientDisabled => {
                matches!(object, Some(AuditObject::Client(_)))
            }
            Self::SignSucceeded
            | Self::KeyCreated
            | Self::KeyImported
            | Self::KeyPrivateViewed
            | Self::KeyRotated
            | Self::KeyRevoked
            | Self::KeyDestroyed
            | Self::KeyLocked
            | Self::KeyUnlocked
            | Self::KeyNotificationChanged => matches!(object, Some(AuditObject::Key(_))),
            Self::VaultBackup
            | Self::VaultRestore
            | Self::VaultLocked
            | Self::VaultLockIncomplete
            | Self::VaultLockFailed
            | Self::VaultUnlockFailed
            | Self::VaultUnlocked
            | Self::VaultOpenedPlaintext
            | Self::VaultDowngradedToPlaintext => matches!(object, Some(AuditObject::Vault)),
            Self::DeviceAnomaly | Self::DeviceTrustChanged => {
                matches!(object, Some(AuditObject::Device(_)))
            }
            Self::AlarmRuleChanged => matches!(object, Some(AuditObject::AlarmRule(_))),
            Self::AlarmChannelChanged => matches!(object, Some(AuditObject::AlarmChannel(_))),
            Self::AdminLoginNotificationChanged => {
                matches!(object, Some(AuditObject::ManagementAccount))
            }
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum AuditObject {
    ManagementAccount,
    Vault,
    Client(ClientId),
    Credential(AkId),
    Key(KeyId),
    Device(AlarmId),
    AlarmRule(AlarmId),
    AlarmChannel(ChannelName),
}

impl AuditObject {
    pub(crate) fn encode(&self) -> String {
        match self {
            Self::ManagementAccount => "management_account".into(),
            Self::Vault => "vault".into(),
            Self::Client(id) => format!("client:{}", URL_SAFE_NO_PAD.encode(id.0)),
            Self::Credential(id) => format!("credential:{}", URL_SAFE_NO_PAD.encode(id.0)),
            Self::Key(id) => format!("key:{}", URL_SAFE_NO_PAD.encode(id.0)),
            Self::Device(id) => format!("device:{}", id.as_str()),
            Self::AlarmRule(id) => format!("alarm_rule:{}", id.as_str()),
            Self::AlarmChannel(name) => format!("alarm_channel:{}", name.as_str()),
        }
    }

    pub(super) fn decode(encoded: &str) -> Result<Self> {
        fn alarm_id(value: &str) -> Result<AlarmId> {
            AlarmId::new(value).map_err(|_| AuditError::Storage)
        }

        match encoded.split_once(':') {
            Some(("client", value)) => Ok(Self::Client(ClientId(decode_id(value)?))),
            Some(("credential", value)) => Ok(Self::Credential(AkId(decode_id(value)?))),
            Some(("key", value)) => Ok(Self::Key(KeyId(decode_id(value)?))),
            Some(("device", value)) => Ok(Self::Device(alarm_id(value)?)),
            Some(("alarm_rule", value)) => Ok(Self::AlarmRule(alarm_id(value)?)),
            Some(("alarm_channel", value)) => Ok(Self::AlarmChannel(
                ChannelName::new(value).map_err(|_| AuditError::Storage)?,
            )),
            None if encoded == "management_account" => Ok(Self::ManagementAccount),
            None if encoded == "vault" => Ok(Self::Vault),
            _ => Err(AuditError::Storage),
        }
    }
}

fn decode_id(encoded: &str) -> Result<[u8; 16]> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(AuditError::Storage)
}

pub(super) fn source_network(ip: IpAddr) -> Result<SourceNet> {
    let ip = ip.to_canonical();
    let prefix = if ip.is_ipv4() { 24 } else { 64 };
    format!("{ip}/{prefix}")
        .parse()
        .map_err(|_| AuditError::InvalidEvent)
}

pub(super) fn decode_source(encoded: &str) -> Result<SourceNet> {
    let (address, _) = encoded.split_once('/').ok_or(AuditError::Storage)?;
    let ip = address.parse().map_err(|_| AuditError::Storage)?;
    let source = source_network(ip).map_err(|_| AuditError::Storage)?;
    if source.to_string() != encoded {
        return Err(AuditError::Storage);
    }
    Ok(source)
}
