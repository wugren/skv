use crate::key_management::KeyId;
use crate::notification::{MAX_NOTIFY_CHANNELS, NotificationSetting};
use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub(crate) type Result<T> = std::result::Result<T, CredentialError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CredentialError {
    Denied,
    InvalidInput,
    Clock,
    Random,
    IdCollision,
    NotFound,
    InvalidState,
    Storage,
    UnsupportedSchema,
    InvalidRecord,
    CacheUnavailable,
}

impl From<sqlx::Error> for CredentialError {
    fn from(_: sqlx::Error) -> Self {
        // Never expose SQL parameters or database-provided error text.
        Self::Storage
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct AkId(pub(crate) [u8; 16]);

impl AkId {
    pub(crate) fn to_hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub(crate) fn parse_hex(text: &str) -> Result<Self> {
        Ok(Self(parse_id_hex(text)?))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClientId(pub(crate) [u8; 16]);

impl ClientId {
    pub(crate) fn to_hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

fn parse_id_hex(text: &str) -> Result<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CredentialError::InvalidInput);
    }
    let mut id = [0; 16];
    for (byte, pair) in id.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let hi = (pair[0] as char).to_digit(16).ok_or(CredentialError::InvalidInput)?;
        let lo = (pair[1] as char).to_digit(16).ok_or(CredentialError::InvalidInput)?;
        *byte = ((hi << 4) | lo) as u8;
    }
    Ok(id)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Environment {
    Production,
    Staging,
    Development,
}

impl Environment {
    pub(crate) fn parse(name: &str) -> Result<Self> {
        match name {
            "production" => Ok(Self::Production),
            "staging" => Ok(Self::Staging),
            "development" => Ok(Self::Development),
            _ => Err(CredentialError::InvalidInput),
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Staging => "staging",
            Self::Development => "development",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Expiry {
    Default,
    ForSeconds(i64),
    At(i64),
    Never,
}

impl Expiry {
    pub(super) fn at(self, issued_at: i64) -> Result<Option<i64>> {
        let seconds = match self {
            Self::Default => 90 * 86_400,
            Self::ForSeconds(seconds) if seconds > 0 => seconds,
            Self::ForSeconds(_) => return Err(CredentialError::InvalidInput),
            Self::At(deadline) if deadline > issued_at => return Ok(Some(deadline)),
            Self::At(_) => return Err(CredentialError::InvalidInput),
            Self::Never => return Ok(None),
        };
        issued_at.checked_add(seconds).map(Some).ok_or(CredentialError::InvalidInput)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CredentialState {
    Active,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CredentialStatus {
    Active,
    Disabled,
    Expired,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Scopes(u8);

impl Scopes {
    pub(crate) const NONE: Self = Self(0);
    pub(crate) const SIGN: Self = Self(1);
    pub(crate) const LIST_KEYS: Self = Self(2);
    pub(crate) const READ_PUBKEY: Self = Self(4);
    pub(crate) const ADMIN: Self = Self(8);
    pub(crate) const SIGN_UNBOUND: Self = Self(16);

    pub(crate) fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub(crate) fn parse_name(name: &str) -> Result<Self> {
        match name {
            "sign" => Ok(Self::SIGN),
            "list_keys" => Ok(Self::LIST_KEYS),
            "read_pubkey" => Ok(Self::READ_PUBKEY),
            "sign_unbound" => Ok(Self::SIGN_UNBOUND),
            _ => Err(CredentialError::InvalidInput),
        }
    }

    pub(crate) fn names(self) -> Vec<&'static str> {
        [
            ("sign", Self::SIGN),
            ("list_keys", Self::LIST_KEYS),
            ("read_pubkey", Self::READ_PUBKEY),
            ("admin", Self::ADMIN),
            ("sign_unbound", Self::SIGN_UNBOUND),
        ]
        .into_iter()
        .filter(|(_, scope)| self.contains(*scope))
        .map(|(name, _)| name)
        .collect()
    }

    pub(super) fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }

    pub(super) fn bits(self) -> i64 {
        i64::from(self.0)
    }

    pub(super) fn from_bits(bits: i64) -> Result<Self> {
        if !(0..=31).contains(&bits) {
            return Err(CredentialError::InvalidRecord);
        }
        Ok(Self(bits as u8))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AllowedKeys {
    Only(BTreeSet<KeyId>),
    All,
}

impl AllowedKeys {
    pub(super) fn contains(&self, key: KeyId) -> bool {
        match self {
            Self::Only(keys) => keys.contains(&key),
            Self::All => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SourceNet {
    network: IpAddr,
    prefix: u8,
}

impl SourceNet {
    fn masked(address: IpAddr, prefix: u8) -> Option<IpAddr> {
        match address {
            IpAddr::V4(ip) if prefix <= 32 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                Some(IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask)))
            }
            IpAddr::V6(ip) if prefix <= 128 => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                Some(IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask)))
            }
            _ => None,
        }
    }

    pub(super) fn contains(self, ip: IpAddr) -> bool {
        Self::masked(ip, self.prefix) == Some(self.network)
    }
}

impl FromStr for SourceNet {
    type Err = CredentialError;

    fn from_str(value: &str) -> Result<Self> {
        let invalid = CredentialError::InvalidInput;
        let (text, prefix_text) = match value.split_once('/') {
            Some((text, prefix)) => (text, Some(prefix)),
            None => (value, None),
        };
        let ip: IpAddr = text.parse().map_err(|_| invalid)?;
        let prefix = match prefix_text {
            Some(value) if !value.is_empty() && value.bytes().all(|c| c.is_ascii_digit()) => {
                value.parse().map_err(|_| invalid)?
            }
            Some(_) => return Err(invalid),
            None if ip.is_ipv4() => 32,
            None => 128,
        };
        let network = Self::masked(ip, prefix).ok_or(invalid)?;
        Ok(Self { network, prefix })
    }
}

impl fmt::Display for SourceNet {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}/{}", self.network, self.prefix)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CredentialPolicy {
    pub(crate) scopes: Scopes,
    pub(crate) allowed_keys: AllowedKeys,
    pub(crate) allowed_cidrs: Vec<SourceNet>,
    pub(crate) device_id: Option<String>,
    pub(crate) rate_limit: Option<u32>,
    pub(crate) notify: NotificationSetting,
}

impl Default for CredentialPolicy {
    fn default() -> Self {
        Self {
            scopes: Scopes::SIGN,
            allowed_keys: AllowedKeys::Only(BTreeSet::new()),
            allowed_cidrs: Vec::new(),
            device_id: None,
            rate_limit: None,
            notify: NotificationSetting::default(),
        }
    }
}

impl CredentialPolicy {
    pub(super) fn validate(&self) -> Result<()> {
        let unique_channels: HashSet<_> = self.notify.channels.iter().collect();
        if self.device_id.as_ref().is_some_and(|id| id.trim().is_empty())
            || self.rate_limit == Some(0)
            || (self.scopes.contains(Scopes::SIGN_UNBOUND) && !self.scopes.contains(Scopes::SIGN))
            || self.notify.channels.len() > MAX_NOTIFY_CHANNELS
            || unique_channels.len() != self.notify.channels.len()
            || (self.notify.enabled && self.notify.channels.is_empty())
        {
            return Err(CredentialError::InvalidInput);
        }
        Ok(())
    }
}

pub(super) fn allows_source(networks: &[SourceNet], source: Option<IpAddr>) -> bool {
    networks.is_empty()
        || source.is_some_and(|ip| networks.iter().any(|net| net.contains(ip)))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ClientCredential {
    pub(crate) ak_id: AkId,
    pub(crate) client_id: ClientId,
    pub(crate) environment: Environment,
    pub(crate) label: String,
    pub(crate) issued_by: String,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: Option<i64>,
    pub(crate) rotated_at: Option<i64>,
    pub(crate) revoked_at: Option<i64>,
    pub(crate) state: CredentialState,
    pub(crate) policy: CredentialPolicy,
}

impl ClientCredential {
    pub(crate) fn status(&self, now: i64) -> CredentialStatus {
        match self.state {
            CredentialState::Revoked => CredentialStatus::Revoked,
            _ if expired(self.expires_at, now) => CredentialStatus::Expired,
            CredentialState::Active => CredentialStatus::Active,
            CredentialState::Disabled => CredentialStatus::Disabled,
        }
    }
}

pub(super) fn expired(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_some_and(|deadline| now >= deadline)
}

#[derive(Clone, Debug)]
pub(crate) struct IssueRequest {
    pub(crate) client_id: ClientId,
    pub(crate) environment: Environment,
    pub(crate) label: String,
    pub(crate) issued_by: String,
    pub(crate) expiry: Expiry,
    pub(crate) policy: CredentialPolicy,
}
