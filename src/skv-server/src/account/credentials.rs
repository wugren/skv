use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sfo_account::{
    Account, AccountError, AccountErrorCode, AccountResult, AccountStore, LoginPasswordVerifier,
    account_err,
};
use subtle::{Choice, ConstantTimeEq};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use super::config::{AdminAuthError, check_login_config, dependency_failed};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdentity {
    subject: String,
    // Supplied only after verification of an instance-bound App session.
    #[serde(skip)]
    operator: Option<Arc<str>>,
    #[serde(default)]
    nonce: SessionNonce,
    #[serde(skip)]
    password: Option<Arc<PasswordCheck>>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(transparent)]
struct SessionNonce {
    signed: Option<String>,
    #[serde(skip)]
    reuse_signed: bool,
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static FAIL_SESSION_ENCODING: ();
}

impl Serialize for SessionNonce {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.reuse_signed {
            return self.signed.serialize(serializer);
        }
        #[cfg(test)]
        if FAIL_SESSION_ENCODING.try_with(|_| ()).is_ok() {
            return Err(serde::ser::Error::custom("session entropy unavailable"));
        }
        // The manager's clock has seconds resolution. Each signed token still needs a fresh nonce.
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| serde::ser::Error::custom("session entropy unavailable"))?;
        serializer.serialize_str(&URL_SAFE_NO_PAD.encode(nonce))
    }
}

impl std::fmt::Debug for AdminIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminIdentity")
            .field("subject", &self.subject)
            .finish()
    }
}

impl AdminIdentity {
    pub(super) const SUBJECT: &'static str = "admin";

    pub fn subject(&self) -> &str {
        self.operator.as_deref().unwrap_or(&self.subject)
    }

    pub(super) fn app(operator: Arc<str>) -> Self {
        Self {
            subject: "admin".into(),
            operator: Some(operator),
            nonce: SessionNonce::default(),
            password: None,
        }
    }

    pub(super) fn with_signed_nonce(mut self) -> Self {
        // Verified account information can serialize without a new entropy read.
        self.nonce.reuse_signed = true;
        self
    }

    fn check_password(
        &self,
        digest: &str,
        timestamp_salt: &[u8],
    ) -> Result<bool, AdminAuthError> {
        match &self.password {
            Some(check) => check.verify(digest, timestamp_salt),
            None => Ok(false),
        }
    }
}

impl Account for AdminIdentity {
    type Id = &'static str;

    fn account_id(&self) -> &Self::Id {
        &Self::SUBJECT
    }

    fn account_name(&self) -> &str {
        self.subject()
    }

    fn verify_password(&self, password: &str, timestamp_salt: &[u8]) -> bool {
        self.check_password(password, timestamp_salt).unwrap_or(false)
    }
}

struct PasswordCheck {
    inner: Zeroizing<[u8; 32]>,
    is_real: Choice,
    #[cfg(test)]
    evaluations: std::sync::atomic::AtomicUsize,
}

impl PasswordCheck {
    fn new(password: Option<&str>) -> Result<Arc<Self>, AdminAuthError> {
        let mut inner = Zeroizing::new([0u8; 32]);
        match password {
            Some(password) => {
                *inner = Sha256::digest(password.as_bytes()).into();
            }
            None => getrandom::getrandom(inner.as_mut()).map_err(|_| AdminAuthError::Unavailable)?,
        }
        Ok(Arc::new(Self {
            inner,
            is_real: Choice::from(u8::from(password.is_some())),
            #[cfg(test)]
            evaluations: Default::default(),
        }))
    }

    fn inner(&self) -> &[u8; 32] {
        &self.inner
    }

    fn verify(&self, digest: &str, timestamp_salt: &[u8]) -> Result<bool, AdminAuthError> {
        #[cfg(test)]
        self.evaluations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(presented) = decode_lower_hex_32(digest) else {
            return Ok(false);
        };
        let mut hasher = Sha256::new();
        hasher.update(self.inner.as_slice());
        hasher.update(timestamp_salt);
        let expected: [u8; 32] = hasher.finalize().into();
        Ok(bool::from(expected.ct_eq(&presented) & self.is_real))
    }
}

fn decode_lower_hex_32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |byte: u8| -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        out[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

#[derive(Clone)]
pub(super) struct ConfiguredAccountStore {
    username: Arc<str>,
    real: AdminIdentity,
    dummy: AdminIdentity,
    others: Arc<std::collections::HashMap<String, ConfiguredAccountStore>>,
}

impl ConfiguredAccountStore {
    pub(super) fn new(
        username: String,
        password: Zeroizing<String>,
    ) -> Result<Self, AdminAuthError> {
        check_login_config(&username, &password)?;
        Ok(Self {
            username: username.into(),
            others: Arc::default(),
            real: AdminIdentity {
                subject: "admin".into(),
                operator: None,
                nonce: SessionNonce::default(),
                password: Some(PasswordCheck::new(Some(&password))?),
            },
            dummy: AdminIdentity {
                subject: "admin".into(),
                operator: None,
                nonce: SessionNonce::default(),
                password: Some(PasswordCheck::new(None)?),
            },
        })
    }

    pub(super) fn configured(config: super::AdminAccountConfig) -> Result<Self, AdminAuthError> {
        let mut primary = Self::new(config.username, config.password)?;
        if config.named {
            primary.real.subject = primary.username.to_string();
            for item in config.additional {
                let mut other = Self::new(item.username, item.password)?;
                other.real.subject = other.username.to_string();
                Arc::make_mut(&mut primary.others).insert(other.real.subject.clone(), other);
            }
        }
        Ok(primary)
    }

    pub(super) fn select(&self, name: &str) -> &Self {
        self.others.get(name).unwrap_or(self)
    }

    pub(super) fn subject(&self) -> &str { self.real.subject() }

    pub(super) fn verify_login(
        &self,
        name: &str,
        digest: &str,
        timestamp: u64,
    ) -> Result<bool, AdminAuthError> {
        let store = self.select(name);
        let account = if bool::from(store.username.as_bytes().ct_eq(name.as_bytes())) {
            &store.real
        } else {
            &store.dummy
        };
        account.check_password(digest, timestamp.to_string().as_bytes())
    }

    pub(super) fn real_inner(&self) -> &[u8; 32] {
        self.real
            .password
            .as_ref()
            .expect("real account always carries a password check")
            .inner()
    }

    #[cfg(test)]
    pub(super) fn evaluations(&self) -> (usize, usize) {
        use std::sync::atomic::Ordering;
        let count = |a: &AdminIdentity| {
            a.password
                .as_ref()
                .unwrap()
                .evaluations
                .load(Ordering::Relaxed)
        };
        (count(&self.real), count(&self.dummy))
    }
}

pub(super) struct PasswordWorkers {
    slots: Arc<Semaphore>,
}

impl PasswordWorkers {
    pub(super) fn new() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(2)),
        }
    }

    #[cfg(test)]
    pub(super) fn close_for_test(&self) {
        self.slots.close();
    }
}

#[async_trait::async_trait]
impl LoginPasswordVerifier<AdminIdentity> for PasswordWorkers {
    async fn verify(&self, account: &AdminIdentity, password: &str, salt: &[u8]) -> bool {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return dependency_failed();
        };
        let Ok(slot) = Arc::clone(&self.slots).acquire_owned().await else {
            return dependency_failed();
        };
        let account = account.clone();
        let password = Zeroizing::new(password.to_owned());
        let salt = salt.to_vec();
        let computed = runtime
            .spawn_blocking(move || {
                let _slot = slot;
                account.check_password(&password, &salt)
            })
            .await;
        match computed {
            Ok(Ok(valid)) => valid,
            _ => dependency_failed(),
        }
    }

    async fn verify_dummy(&self, _password: &str, _salt: &[u8]) -> bool {
        // 0.2.2 never calls this on a miss. get_account_by_name supplies a rejecting
        // account so the library invokes the actual verifier for either kind of login.
        false
    }
}

fn read_only() -> AccountError {
    account_err!(
        AccountErrorCode::AccountStoreError,
        "administrator account is configuration-only"
    )
}

#[async_trait::async_trait]
impl AccountStore<AdminIdentity> for ConfiguredAccountStore {
    async fn get_account(&self, id: &&'static str) -> AccountResult<Option<AdminIdentity>> {
        Ok((*id == *self.real.account_id()).then(|| self.real.clone()))
    }

    async fn get_account_by_name(&self, name: &str) -> AccountResult<Option<AdminIdentity>> {
        let store = self.select(name);
        let account = if bool::from(store.username.as_bytes().ct_eq(name.as_bytes())) {
            &store.real
        } else {
            &store.dummy
        };
        Ok(Some(account.clone()))
    }

    async fn remove_account(&self, _: &&'static str) -> AccountResult<()> {
        Err(read_only())
    }
    async fn add_account(&self, _: &AdminIdentity) -> AccountResult<&'static str> {
        Err(read_only())
    }
    async fn update_account(&self, _: &AdminIdentity) -> AccountResult<()> {
        Err(read_only())
    }
}
