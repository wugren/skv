use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use jsonwebtoken::{Algorithm, decode_header};
use serde::{Deserialize, Serialize};
use sfo_account::{
    AccountError, AccountErrorCode, AccountManager, AccountResult, DefaultAccountManager,
    SessionConfig, account_err,
};
use zeroize::Zeroizing;

use super::{
    config::{AdminAccountConfig, AdminAuthError, AdminLoginRateLimitConfig, track_dependency},
    credentials::{AdminIdentity, ConfiguredAccountStore, PasswordWorkers},
    proof::{
        FramePart, ProofKey, b64url_encode, framed, hkdf_sha256, hmac_sha256, sha256,
    },
    rate_limit::LoginRateLimiter,
};

const TOKEN_LIMIT: usize = 4096;
const ACCESS_SUB: &str = "skv-server-admin";
const REFRESH_SUB: &str = "skv-server-admin-refresh";
pub(super) const LOGIN_WINDOW_SECS: u64 = 30;
const MAX_REPLAY_ENTRIES: usize = 64;

#[derive(Clone)]
pub(crate) struct AdminAccountManager {
    pub(super) sessions: Arc<SessionPolicy>,
    pub(super) limits: Arc<LoginRateLimiter>,
    proof: ProofKey,
    credentials: ConfiguredAccountStore,
    replay: Arc<LoginReplayGuard>,
    #[cfg(test)]
    pub(super) workers: Arc<PasswordWorkers>,
}

impl AdminAccountManager {
    pub(crate) fn new(
        config: AdminAccountConfig,
        rate_limit: AdminLoginRateLimitConfig,
    ) -> Result<Self, AdminAuthError> {
        let key = super::signing_key::resolve(&config)?;
        let pem = key
            .to_pkcs8_pem(Default::default())
            .map_err(|_| AdminAuthError::InvalidSigningKey)?;
        let proof = ProofKey::generate()?;
        // Bind named sessions to this running configuration. Removed users cannot
        // present tokens issued before a restart, even with the same DER key.
        let suffix = if config.named { b64url_encode(&sha256(&proof.public_bytes())) } else { String::new() };
        let credentials = ConfiguredAccountStore::configured(config)?;
        let session_config = SessionConfig::default()
            .session_expires_in(Duration::from_secs(15 * 60))
            .refresh_expires_in(Duration::from_secs(7 * 86_400))
            // The library compares whole remaining seconds with a strict '<'.
            .refresh_threshold(Duration::from_secs(86_401))
            .session_sub(format!("{ACCESS_SUB}{suffix}"))
            .refresh_sub(format!("{REFRESH_SUB}{suffix}"));
        let workers = Arc::new(PasswordWorkers::new());
        let inner = DefaultAccountManager::new_eddsa_with_login_verifier_and_session_config(
            credentials.clone(),
            pem.as_bytes(),
            workers.clone(),
            session_config,
        )
        .map_err(|_| AdminAuthError::InvalidSigningKey)?;
        Ok(Self {
            sessions: Arc::new(SessionPolicy { inner }),
            limits: Arc::new(LoginRateLimiter::new(rate_limit)),
            proof,
            credentials,
            replay: Arc::new(LoginReplayGuard::new(MAX_REPLAY_ENTRIES)),
            #[cfg(test)]
            workers,
        })
    }

    pub(super) fn proof(&self) -> ProofKey {
        self.proof.clone()
    }

    pub(crate) async fn login_contract(
        &self,
        user: &str,
        digest: &str,
        timestamp: u64,
        nonce: &[u8; 32],
        now_secs: u64,
    ) -> AccountResult<ContractLogin> {
        validate_login_timestamp(timestamp, now_secs)?;
        let verified = self
            .credentials
            .verify_login(user, digest, timestamp)
            .map_err(|_| authentication_unavailable())?;
        if !verified {
            return Err(invalid_credentials());
        }
        match self
            .replay
            .reserve_for(user, timestamp, now_secs, Instant::now())
        {
            Reservation::Reserved => {}
            Reservation::Reused => return Err(invalid_credentials()),
            Reservation::Full => {
                return Err(account_err!(
                    AccountErrorCode::TooManyRequests,
                    "Too many login attempts; please try again later"
                ));
            }
        }
        let (result, failed) = track_dependency(
            self.sessions
                .inner
                .login(user, digest, timestamp, None),
        )
        .await;
        if failed {
            return Err(authentication_unavailable());
        }
        let (session, refresh_session) = result.map_err(signing_failure)?;
        super::events::mark_success(AdminIdentity::SUBJECT);
        let selected = self.credentials.select(user);
        let inner = Zeroizing::new(*selected.real_inner());
        let key = hkdf_sha256(inner.as_slice(), nonce, b"skv-login-v1/server-proof");
        let public = self.proof.public_bytes();
        let session_hash = sha256(session.as_bytes());
        let refresh_hash = sha256(refresh_session.as_bytes());
        let message = framed(&[
            FramePart::Str("skv-login-v1"),
            FramePart::Str(user),
            FramePart::U64(timestamp),
            FramePart::Bytes(nonce),
            FramePart::Bytes(&session_hash),
            FramePart::Bytes(&refresh_hash),
            FramePart::Bytes(&public),
        ]);
        let proof = hmac_sha256(key.as_slice(), &message);
        Ok(ContractLogin {
            actor: selected.subject().into(),
            session,
            refresh_session,
            proof_public_key: b64url_encode(&public),
            server_proof: b64url_encode(&proof),
        })
    }

    pub(crate) async fn refresh_contract(
        &self,
        refresh_token: &str,
        nonce: &[u8; 32],
    ) -> AccountResult<ContractRefresh> {
        let (session, refresh_session) = self.sessions.refresh_session(refresh_token).await?;
        let old_hash = sha256(refresh_token.as_bytes());
        let session_hash = sha256(session.as_bytes());
        let refresh_hash = sha256(refresh_session.as_bytes());
        let message = framed(&[
            FramePart::Str("skv-refresh-v1"),
            FramePart::Bytes(nonce),
            FramePart::Bytes(&old_hash),
            FramePart::Bytes(&session_hash),
            FramePart::Bytes(&refresh_hash),
        ]);
        let signature = self.proof.sign(&message).ok_or_else(authentication_unavailable)?;
        Ok(ContractRefresh {
            session,
            refresh_session,
            refresh_signature: b64url_encode(&signature),
        })
    }

    #[cfg(test)]
    pub(super) fn password_evaluations(&self) -> (usize, usize) {
        self.credentials.evaluations()
    }
}

#[derive(Serialize)]
pub(crate) struct ContractLogin {
    #[serde(skip)]
    pub(super) actor: String,
    pub(crate) session: String,
    pub(crate) refresh_session: String,
    pub(crate) proof_public_key: String,
    pub(crate) server_proof: String,
}

#[derive(Serialize)]
pub(crate) struct ContractRefresh {
    pub(crate) session: String,
    pub(crate) refresh_session: String,
    pub(crate) refresh_signature: String,
}

pub(super) fn validate_login_timestamp(timestamp: u64, now: u64) -> AccountResult<()> {
    if timestamp > now || now - timestamp > LOGIN_WINDOW_SECS {
        return Err(account_err!(
            AccountErrorCode::InvalidParam,
            "login timestamp is outside the allowed window"
        ));
    }
    Ok(())
}

pub(super) enum Reservation {
    Reserved,
    Reused,
    Full,
}

pub(super) struct LoginReplayGuard {
    max_entries: usize,
    entries: Mutex<Vec<(String, u64, Instant)>>,
}

impl LoginReplayGuard {
    pub(super) fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: Mutex::new(Vec::new()),
        }
    }

    #[cfg(test)]
    pub(super) fn reserve(&self, timestamp: u64, now_secs: u64, now_instant: Instant) -> Reservation {
        self.reserve_for("", timestamp, now_secs, now_instant)
    }

    fn reserve_for(
        &self,
        user: &str,
        timestamp: u64,
        now_secs: u64,
        now_instant: Instant,
    ) -> Reservation {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.retain(|(_, _, expires)| *expires > now_instant);
        if entries.iter().any(|(name, used, _)| name == user && *used == timestamp) {
            return Reservation::Reused;
        }
        if entries.len() >= self.max_entries {
            return Reservation::Full;
        }
        let remaining = timestamp
            .saturating_add(LOGIN_WINDOW_SECS)
            .saturating_sub(now_secs);
        entries.push((user.to_owned(), timestamp, now_instant + Duration::from_secs(remaining + 1)));
        Reservation::Reserved
    }
}

pub(super) struct SessionPolicy {
    inner: Arc<DefaultAccountManager<AdminIdentity, ConfiguredAccountStore>>,
}

#[async_trait::async_trait]
impl AccountManager<AdminIdentity> for SessionPolicy {
    async fn login(
        &self,
        name: &str,
        password: &str,
        timestamp: u64,
        captcha: Option<String>,
    ) -> AccountResult<(String, String)> {
        let (result, failed) =
            track_dependency(self.inner.login(name, password, timestamp, captcha)).await;
        if failed {
            return Err(authentication_unavailable());
        }
        let tokens = result.map_err(signing_failure)?;
        super::events::mark_success(AdminIdentity::SUBJECT);
        Ok(tokens)
    }

    async fn refresh_session(&self, token: &str) -> AccountResult<(String, String)> {
        gate(token)?;
        self.inner
            .refresh_session(token)
            .await
            .map_err(signing_failure)
    }

    async fn decode_session(&self, token: &str) -> AccountResult<AdminIdentity> {
        let exp = gate(token)?;
        let administrator = self.inner.decode_session(token).await?;
        check_expiry(exp)?;
        Ok(administrator.with_signed_nonce())
    }
}

fn invalid_credentials() -> AccountError {
    account_err!(
        AccountErrorCode::InvalidPassword,
        "Invalid username or password"
    )
}

fn invalid_token() -> AccountError {
    account_err!(AccountErrorCode::SessionInvalid)
}

fn authentication_unavailable() -> AccountError {
    account_err!(
        AccountErrorCode::IoError,
        "administrator authentication unavailable"
    )
}

fn signing_failure(error: AccountError) -> AccountError {
    // Failed is encoded as 0 by sfo-account, which Hyper also uses for success.
    if error.code() == AccountErrorCode::Failed {
        account_err!(
            AccountErrorCode::AccountSignerError,
            "could not issue administrator session"
        )
    } else {
        error
    }
}

fn check_expiry(exp: u64) -> AccountResult<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| authentication_unavailable())?
        .as_secs();
    if exp <= now {
        Err(account_err!(AccountErrorCode::SessionExpired))
    } else {
        Ok(())
    }
}

fn gate(token: &str) -> AccountResult<u64> {
    if token.len() > TOKEN_LIMIT
        || !decode_header(token).is_ok_and(|header| header.alg == Algorithm::EdDSA)
    {
        return Err(invalid_token());
    }
    // Unverified input can only reject. The library must still authenticate the
    // original bytes using its configured key and require the proper session sub.
    #[derive(Deserialize)]
    struct Required {
        exp: u64,
        #[serde(rename = "data")]
        _identity: AdminIdentity,
    }
    let payload = token.split('.').nth(1).ok_or_else(invalid_token)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| invalid_token())?;
    let claims: Required = serde_json::from_slice(&bytes).map_err(|_| invalid_token())?;
    check_expiry(claims.exp)?;
    Ok(claims.exp)
}
