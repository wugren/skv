use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::client_credentials::{AkId, ClientId};
use crate::key_management::KeyId;

const MAX_BINDINGS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BindingError {
    Replay,
    Denied,
    Unavailable,
}

#[derive(Clone, Copy)]
pub(crate) struct GrantKey {
    pub ak_id: AkId,
    pub client_id: ClientId,
    pub revision: i64,
    pub expires_at: Option<i64>,
}

#[derive(Clone)]
pub(crate) struct CreatedBinding {
    pub id: String,
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LeaseError {
    Replay,
    Denied,
    Unavailable,
}

pub(crate) struct SignLease {
    id: [u8; 32],
    digest: [u8; 32],
}

struct Binding {
    grant: GrantKey,
    session_id: Vec<u8>,
    host_key: Vec<u8>,
    expires_at: u64,
    in_progress: HashSet<[u8; 32]>,
    used: HashSet<[u8; 32]>,
}

impl Binding {
    fn expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    fn same_session(&self, grant: &GrantKey, session_id: &[u8], now: u64) -> bool {
        !self.expired(now)
            && self.grant.ak_id == grant.ak_id
            && self.grant.client_id == grant.client_id
            && self.grant.revision == grant.revision
            && self.session_id == session_id
    }

    fn matches_grant(&self, grant: &GrantKey, now: u64) -> bool {
        !self.expired(now)
            && self.grant.ak_id == grant.ak_id
            && self.grant.client_id == grant.client_id
            && self.grant.revision == grant.revision
    }
}

pub(crate) struct BindingStore {
    entries: Mutex<HashMap<[u8; 32], Binding>>,
}

impl BindingStore {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, HashMap<[u8; 32], Binding>>, BindingError> {
        self.entries.lock().map_err(|_| BindingError::Unavailable)
    }

    fn random_id() -> Result<[u8; 32], BindingError> {
        let mut id = [0u8; 32];
        getrandom::getrandom(&mut id).map_err(|_| BindingError::Unavailable)?;
        Ok(id)
    }

    pub(crate) fn clear(&self) -> Result<(), BindingError> {
        self.lock()?.clear();
        Ok(())
    }

    pub(crate) fn create(
        &self,
        grant: &GrantKey,
        session_id: Vec<u8>,
        host_key: Vec<u8>,
        now: u64,
    ) -> Result<CreatedBinding, BindingError> {
        if session_id.is_empty() || host_key.is_empty() {
            return Err(BindingError::Denied);
        }
        let mut entries = self.lock()?;
        entries.retain(|_, binding| !binding.expired(now));
        if entries.values().any(|binding| binding.same_session(grant, &session_id, now)) {
            return Err(BindingError::Replay);
        }
        if entries.len() >= MAX_BINDINGS {
            return Err(BindingError::Unavailable);
        }
        let mut expires_at = now.saturating_add(300);
        if let Some(credential_expiry) = grant.expires_at {
            let Ok(credential_expiry) = u64::try_from(credential_expiry) else {
                return Err(BindingError::Denied);
            };
            expires_at = expires_at.min(credential_expiry);
        }
        if expires_at <= now {
            return Err(BindingError::Denied);
        }
        let mut id = Self::random_id()?;
        while entries.contains_key(&id) {
            id = Self::random_id()?;
        }
        entries.insert(
            id,
            Binding {
                grant: *grant,
                session_id,
                host_key,
                expires_at,
                in_progress: HashSet::new(),
                used: HashSet::new(),
            },
        );
        Ok(CreatedBinding {
            id: crate::agent_api::http::b64url(&id),
            expires_at,
        })
    }

    pub(crate) fn session_and_host(
        &self,
        id: &str,
        grant: &GrantKey,
        now: u64,
    ) -> Result<(Vec<u8>, Vec<u8>), BindingError> {
        let id = decode_id(id).ok_or(BindingError::Denied)?;
        let entries = self.lock()?;
        let binding = entries.get(&id).ok_or(BindingError::Denied)?;
        if !binding.matches_grant(grant, now) {
            return Err(BindingError::Denied);
        }
        Ok((binding.session_id.clone(), binding.host_key.clone()))
    }

    pub(crate) fn decode_id(text: &str) -> Option<[u8; 32]> {
        decode_id(text)
    }

    pub(crate) fn begin_sign(
        &self,
        id: &str,
        grant: &GrantKey,
        key_id: KeyId,
        data: &[u8],
        now: u64,
    ) -> Result<SignLease, LeaseError> {
        let id = decode_id(id).ok_or(LeaseError::Denied)?;
        let digest = digest_for(key_id, data);
        let mut entries = self.lock().map_err(|_| LeaseError::Unavailable)?;
        entries.retain(|_, binding| !binding.expired(now));
        let binding = entries.get_mut(&id).ok_or(LeaseError::Denied)?;
        if !binding.matches_grant(grant, now) {
            return Err(LeaseError::Denied);
        }
        if binding.in_progress.contains(&digest) || binding.used.contains(&digest) {
            return Err(LeaseError::Replay);
        }
        binding.in_progress.insert(digest);
        Ok(SignLease { id, digest })
    }

    pub(crate) fn release_unexecuted(&self, lease: SignLease) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if let Some(binding) = entries.get_mut(&lease.id) {
            binding.in_progress.remove(&lease.digest);
        }
    }

    pub(crate) fn commit_executed(&self, lease: SignLease) {
        if let Ok(mut entries) = self.entries.lock() {
            if let Some(binding) = entries.get_mut(&lease.id) {
                binding.in_progress.remove(&lease.digest);
                binding.used.insert(lease.digest);
            }
        }
    }
}

fn decode_id(text: &str) -> Option<[u8; 32]> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    if text.is_empty() || text.len() > 43 {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(text.as_bytes()).ok()?;
    if bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&bytes) != text {
        return None;
    }
    bytes.try_into().ok()
}

fn digest_for(key_id: KeyId, data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(key_id.0);
    hasher.update((data.len() as u64).to_be_bytes());
    hasher.update(data);
    hasher.finalize().into()
}
