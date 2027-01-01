use std::{cell::Cell, fmt, future::Future, io, path::{Path, PathBuf}, time::Duration};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

// Matches the bounded JSON reader in sfo-account's login endpoint.
const MAX_LOGIN_BODY_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
pub struct AdminAccountConfig {
    pub(super) username: String,
    pub(super) password: Zeroizing<String>,
    #[serde(default, deserialize_with = "inline_key")]
    pub(super) signing_key: Option<Zeroizing<String>>,
    #[serde(skip)]
    pub(super) default_key_path: Option<PathBuf>,
    #[serde(skip)]
    pub(super) additional: Vec<AdminAccountConfig>,
    #[serde(skip)]
    pub(super) named: bool,
}

// Only omission enables the default. Explicit null must not silently switch keys.
fn inline_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Zeroizing::<String>::deserialize(deserializer).map(Some)
}

impl AdminAccountConfig {
    /// Multi-user servers publish one signing authority. Account names are stable local IDs.
    pub fn named_accounts(mut accounts: Vec<Self>, path: &Path) -> Result<Self, AdminAuthError> {
        let mut names = std::collections::HashSet::new();
        for account in &accounts {
            let name = &account.username;
            check_login_config(name, &account.password)?;
            if name.trim() != name || name.len() > 128 || name.chars().any(char::is_control)
                || !names.insert(name.as_str()) {
                return Err(AdminAuthError::InvalidConfig);
            }
        }
        let mut first = accounts.pop().ok_or(AdminAuthError::InvalidConfig)?;
        for account in &mut accounts {
            if let Some(value) = account.signing_key.take() {
                if first.signing_key.is_some() { return Err(AdminAuthError::InvalidConfig); }
                first.signing_key = Some(value);
            }
        }
        first.additional = accounts;
        first.named = true;
        Ok(first.with_config_path(path))
    }

    pub fn usernames(&self) -> impl Iterator<Item=&str> {
        std::iter::once(self.username.as_str()).chain(self.additional.iter().map(|a| a.username.as_str()))
    }

    /// Allow a missing inline key to use admin-signing.der beside this server config.
    pub fn with_config_path(mut self, path: &Path) -> Self {
        self.default_key_path = path.parent().map(|dir| dir.join("admin-signing.der"));
        self
    }
}

impl fmt::Debug for AdminAccountConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminAccountConfig").finish_non_exhaustive()
    }
}

pub struct AdminLoginRateLimitConfig {
    pub(super) window: Duration,
    pub(super) max_attempts: usize,
}

impl AdminLoginRateLimitConfig {
    pub fn new(window: Duration, max_attempts: usize) -> Result<Self, AdminAuthError> {
        if window.is_zero() || max_attempts == 0 {
            return Err(AdminAuthError::InvalidRateLimit);
        }
        Ok(Self {
            window,
            max_attempts,
        })
    }
}

pub(super) fn check_login_config(username: &str, password: &str) -> Result<(), AdminAuthError> {
    if username.trim().is_empty() || password.is_empty() {
        return Err(AdminAuthError::InvalidConfig);
    }
    #[derive(Serialize)]
    struct Wire<'a> {
        user_name: &'a str,
        password: &'a str,
        timestamp: u64,
        login_nonce: &'a str,
    }
    struct Remaining(usize);
    impl io::Write for Remaining {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or_else(|| io::Error::other("login body exceeds size limit"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    // Count the exact wire representation without retaining a second plaintext password.
    serde_json::to_writer(
        Remaining(MAX_LOGIN_BODY_BYTES),
        &Wire {
            user_name: username,
            password,
            timestamp: 0,
            // A canonical Base64url nonce for 32 bytes is always 43 characters.
            login_nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        },
    )
    .map_err(|_| AdminAuthError::InvalidConfig)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminAuthError {
    InvalidConfig,
    SigningKeyUnreadable,
    InvalidSigningKey,
    InvalidRateLimit,
    InvalidCredentials,
    InvalidToken,
    RateLimited,
    Unavailable,
}

impl fmt::Display for AdminAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "invalid administrator configuration",
            Self::SigningKeyUnreadable => "administrator signing key could not be read",
            Self::InvalidSigningKey => "invalid administrator signing key",
            Self::InvalidRateLimit => "invalid administrator login rate limit",
            Self::InvalidCredentials => "invalid administrator credentials",
            Self::InvalidToken => "invalid administrator token",
            Self::RateLimited => "administrator login rate limit reached",
            Self::Unavailable => "administrator authentication unavailable",
        })
    }
}

impl std::error::Error for AdminAuthError {}

tokio::task_local! { static AUTH_DEPENDENCY_FAILED: Cell<bool>; }

/// Restore infrastructure error semantics across the library's bool-valued hooks.
pub(super) async fn track_dependency<F: Future>(operation: F) -> (F::Output, bool) {
    AUTH_DEPENDENCY_FAILED
        .scope(Cell::new(false), async {
            let result = operation.await;
            (result, AUTH_DEPENDENCY_FAILED.with(Cell::get))
        })
        .await
}

pub(super) fn dependency_failed() -> bool {
    let _ = AUTH_DEPENDENCY_FAILED.try_with(|failed| failed.set(true));
    false
}
