mod policy;
mod storage;
mod token;

#[cfg(test)]
mod tests;

pub(crate) use policy::{
    AkId, AllowedKeys, ClientCredential, ClientId, CredentialError, CredentialPolicy,
    CredentialState, CredentialStatus, Environment, Expiry, IssueRequest, Scopes, SourceNet,
};
pub(crate) use token::{IssuedCredential, parse_token, random_client_id};

use self::policy::{Result, allows_source, expired};
use self::storage::Record;
use crate::alarm::ChannelName;
use crate::key_management::KeyId;
use crate::notification::NotificationSetting;
use sqlx::SqlitePool;
use std::collections::{BTreeSet, HashMap};
use std::future::{Future, ready};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

const MAX_RANDOM_ATTEMPTS: usize = 4;
type Clock = dyn Fn() -> Result<i64> + Send + Sync;

pub(crate) async fn validate_snapshot(db: &mut sqlx::SqliteConnection) -> Result<()> {
    storage::require_schema(db).await
}

pub(crate) async fn initialize_schema(pool: &SqlitePool) -> Result<()> {
    storage::initialize(pool).await
}

#[derive(Debug, Clone)]
pub(crate) struct AuthenticatedCredential {
    instance: Arc<()>,
    ak_id: AkId,
    revision: i64,
    expires_at: Option<i64>,
    source: Option<IpAddr>,
    client_id: ClientId,
    device_id: Option<String>,
    scopes: Scopes,
    allowed_keys: AllowedKeys,
    label: String,
    notify: NotificationSetting,
}

impl AuthenticatedCredential {
    pub(crate) fn ak_id(&self) -> AkId { self.ak_id }
    pub(crate) fn client_id(&self) -> ClientId { self.client_id }
    pub(crate) fn revision(&self) -> i64 { self.revision }
    pub(crate) fn expires_at(&self) -> Option<i64> { self.expires_at }
    pub(crate) fn has_scope(&self, scope: Scopes) -> bool { self.scopes.contains(scope) }
    pub(crate) fn device_id(&self) -> Option<&str> { self.device_id.as_deref() }
    pub(crate) fn scopes(&self) -> Scopes { self.scopes }
    pub(crate) fn allowed_keys(&self) -> &AllowedKeys { &self.allowed_keys }
    pub(crate) fn label(&self) -> &str { &self.label }
    pub(crate) fn notify(&self) -> &NotificationSetting { &self.notify }
}

struct Authorization {
    revision: i64,
    state: CredentialState,
    expires_at: Option<i64>,
    scopes: Scopes,
    keys: AllowedKeys,
    sources: Vec<SourceNet>,
}

impl Authorization {
    fn from_record(row: &Record) -> Self {
        Self {
            revision: row.revision,
            state: row.info.state,
            expires_at: row.info.expires_at,
            scopes: row.info.policy.scopes,
            keys: row.info.policy.allowed_keys.clone(),
            sources: row.info.policy.allowed_cidrs.clone(),
        }
    }

    fn is_current(&self, revision: i64, now: i64, source: Option<IpAddr>) -> bool {
        self.revision == revision
            && self.state == CredentialState::Active
            && !expired(self.expires_at, now)
            && allows_source(&self.sources, source)
    }
}

enum Entry {
    Pending,
    Ready(Authorization),
}

#[derive(Clone, Copy)]
enum PendingAt {
    BeforeRead,
    BeforeWrite,
}

pub(crate) struct CredentialEdit {
    pub(crate) label: Option<String>,
    pub(crate) environment: Option<Environment>,
    pub(crate) expires_at: Option<Option<i64>>,
    pub(crate) scopes: Option<Scopes>,
    pub(crate) allowed_keys: Option<BTreeSet<KeyId>>,
    pub(crate) allowed_cidrs: Option<Vec<SourceNet>>,
    pub(crate) device_id: Option<Option<String>>,
    pub(crate) rate_limit: Option<Option<u32>>,
    pub(crate) notify_on_sign: Option<bool>,
    pub(crate) notify_channels: Option<Vec<ChannelName>>,
}

/// The service shares a single instance for each credential database.
/// All credential writes must go through that instance.
pub(crate) struct ClientCredentialManager {
    pool: SqlitePool,
    cache: RwLock<HashMap<AkId, Entry>>,
    writes: Mutex<()>,
    instance: Arc<()>,
    clock: Arc<Clock>,
}

impl ClientCredentialManager {
    pub(crate) async fn new(pool: SqlitePool) -> Result<Self> {
        Self::new_with_clock(pool, Arc::new(system_now)).await
    }

    async fn new_with_clock(
        pool: SqlitePool, clock: Arc<Clock>,
    ) -> Result<Self> {
        let mut db = pool.acquire().await?;
        storage::require_schema(&mut db).await?;
        let mut cache = HashMap::new();
        for row in storage::all(&mut db).await? {
            if cache.insert(row.info.ak_id, Entry::Ready(Authorization::from_record(&row))).is_some() {
                return Err(CredentialError::InvalidRecord);
            }
        }
        drop(db);
        Ok(Self {
            pool, cache: RwLock::new(cache), writes: Mutex::new(()),
            instance: Arc::new(()), clock,
        })
    }

    fn now(&self) -> Result<i64> {
        let value = (self.clock)()?;
        if value < 0 { Err(CredentialError::Clock) } else { Ok(value) }
    }

    fn set_entry(&self, id: AkId, entry: Option<Entry>) -> Result<()> {
        let mut cache = self.cache.write().map_err(|_| CredentialError::CacheUnavailable)?;
        match entry {
            Some(entry) => { cache.insert(id, entry); }
            None => { cache.remove(&id); }
        }
        Ok(())
    }

    pub(crate) async fn issue(&self, request: IssueRequest) -> Result<IssuedCredential> {
        self.issue_with_random(request, token::random_bytes).await
    }

    async fn issue_with_random(
        &self, request: IssueRequest, mut random: impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<IssuedCredential> {
        if request.label.trim().is_empty() || request.issued_by.trim().is_empty() {
            return Err(CredentialError::InvalidInput);
        }
        request.policy.validate()?;
        let _writer = self.writes.lock().await;
        let mut candidates = (0..MAX_RANDOM_ATTEMPTS).map(|_| -> Result<_> {
            let mut id = [0; 16];
            random(&mut id)?;
            Ok((AkId(id), token::make_secret(&mut random)?))
        });
        // The usual issuance path need not acquire a connection if entropy fails.
        let first = candidates.next().ok_or(CredentialError::Random)??;
        let mut connection = storage::write_connection(&self.pool).await?;
        let mut tx = connection.begin().await?;
        // The manager, pool and SQLite writer may all have queued this issuance.
        let issued_at = self.now()?;
        let expires_at = request.expiry.at(issued_at)?;
        for candidate in std::iter::once(Ok(first)).chain(candidates) {
            let (id, secret) = candidate?;
            let row = Record {
                info: ClientCredential {
                    ak_id: id, client_id: request.client_id,
                    environment: request.environment, label: request.label.clone(),
                    issued_by: request.issued_by.clone(), issued_at, expires_at,
                    rotated_at: None, revoked_at: None, state: CredentialState::Active,
                    policy: request.policy.clone(),
                },
                digest: Some(token::digest(&secret)),
                revision: 1,
            };
            if storage::insert(&mut tx, &row).await? {
                self.set_entry(id, Some(Entry::Pending))?;
                tx.commit().await?;
                connection.settled();
                self.set_entry(id, Some(Entry::Ready(Authorization::from_record(&row))))?;
                return Ok(IssuedCredential::new(row.info, &secret));
            }
        }
        tx.rollback().await?;
        connection.settled();
        Err(CredentialError::IdCollision)
    }

    pub(crate) async fn get(&self, id: AkId) -> Result<Option<ClientCredential>> {
        let mut db = self.pool.acquire().await?;
        Ok(storage::get(&mut db, id).await?.map(|row| row.info))
    }

    pub(crate) async fn list(&self, state: Option<CredentialStatus>) -> Result<Vec<ClientCredential>> {
        let mut db = self.pool.acquire().await?;
        let rows = storage::all(&mut db).await?;
        let now = self.now()?;
        Ok(rows.into_iter().map(|row| row.info)
            .filter(|info| state.is_none_or(|s| s == info.status(now))).collect())
    }

    pub(crate) async fn update_policy(&self, id: AkId, policy: CredentialPolicy) -> Result<ClientCredential> {
        policy.validate()?;
        self.mutate(id, |row, _| {
            Self::not_revoked(row)?;
            row.info.policy = policy;
            Ok(())
        }).await.map(|(info, ())| info)
    }

    pub(crate) async fn add_allowed_key(
        &self, id: AkId, key: KeyId, key_expires: Option<u64>,
    ) -> Result<bool> {
        // Read the clock under the SQLite writer lock, after any queueing.
        let change = self.mutate_if_changed(id, PendingAt::BeforeWrite, |row, now| {
            if row.info.status(now) != CredentialStatus::Active
                || !row.info.policy.scopes.contains(Scopes::SIGN)
                || key_expires.is_some_and(|deadline| now as u64 >= deadline)
            {
                return Err(CredentialError::InvalidState);
            }
            match &mut row.info.policy.allowed_keys {
                AllowedKeys::All => Ok(None),
                AllowedKeys::Only(keys) => Ok(keys.insert(key).then_some(())),
            }
        }, ready(())).await?;
        Ok(change.is_some())
    }

    pub(crate) async fn update_credential(
        &self, id: AkId, edit: CredentialEdit,
    ) -> Result<ClientCredential> {
        self.mutate(id, |row, now| {
            Self::not_revoked(row)?;
            if let Some(label) = edit.label {
                if label.trim().is_empty() {
                    return Err(CredentialError::InvalidInput);
                }
                row.info.label = label;
            }
            if let Some(environment) = edit.environment {
                row.info.environment = environment;
            }
            if let Some(expires_at) = edit.expires_at {
                // An expired-but-not-revoked credential can be restored, but a
                // deadline that is already past is not a valid extension.
                if expires_at.is_some_and(|deadline| deadline <= now) {
                    return Err(CredentialError::InvalidInput);
                }
                row.info.expires_at = expires_at;
            }
            let mut policy = row.info.policy.clone();
            if let Some(scopes) = edit.scopes {
                policy.scopes = scopes;
            }
            if let Some(allowed_keys) = edit.allowed_keys {
                policy.allowed_keys = AllowedKeys::Only(allowed_keys);
            }
            if let Some(allowed_cidrs) = edit.allowed_cidrs {
                policy.allowed_cidrs = allowed_cidrs;
            }
            if let Some(device_id) = edit.device_id {
                policy.device_id = device_id;
            }
            if let Some(rate_limit) = edit.rate_limit {
                policy.rate_limit = rate_limit;
            }
            if let Some(enabled) = edit.notify_on_sign {
                policy.notify.enabled = enabled;
            }
            if let Some(channels) = edit.notify_channels {
                policy.notify.channels = channels;
            }
            policy.validate()?;
            row.info.policy = policy;
            Ok(())
        }).await.map(|(info, ())| info)
    }

    pub(crate) async fn disable(&self, id: AkId) -> Result<ClientCredential> {
        self.mutate(id, |row, _| {
            Self::not_revoked(row)?;
            row.info.state = CredentialState::Disabled;
            Ok(())
        }).await.map(|(info, ())| info)
    }

    pub(crate) async fn enable(&self, id: AkId) -> Result<ClientCredential> {
        self.mutate(id, |row, now| {
            if row.info.state != CredentialState::Disabled || expired(row.info.expires_at, now) {
                return Err(CredentialError::InvalidState);
            }
            row.info.state = CredentialState::Active;
            Ok(())
        }).await.map(|(info, ())| info)
    }

    pub(crate) async fn revoke(&self, id: AkId) -> Result<ClientCredential> {
        self.mutate(id, |row, now| {
            Self::not_revoked(row)?;
            row.info.state = CredentialState::Revoked;
            row.info.revoked_at = Some(now.max(row.info.issued_at));
            row.digest = None;
            Ok(())
        }).await.map(|(info, ())| info)
    }

    pub(crate) async fn delete(&self, id: AkId) -> Result<()> {
        let _writer = self.writes.lock().await;
        let mut connection = storage::write_connection(&self.pool).await?;
        let mut tx = connection.begin().await?;
        self.set_entry(id, Some(Entry::Pending))?;
        let Some(row) = storage::get(&mut tx, id).await? else {
            tx.rollback().await?;
            connection.settled();
            self.set_entry(id, None)?;
            return Err(CredentialError::NotFound);
        };
        let previous = Authorization::from_record(&row);
        let result = storage::delete(&mut tx, id).await;
        if let Err(error) = result {
            if tx.rollback().await.is_ok() {
                connection.settled();
                self.set_entry(id, Some(Entry::Ready(previous)))?;
            }
            return Err(error);
        }
        tx.commit().await?;
        connection.settled();
        drop(connection);
        self.set_entry(id, None)?;
        Ok(())
    }

    pub(crate) async fn rotate(&self, id: AkId) -> Result<IssuedCredential> {
        let (info, secret) = self.mutate(id, |row, now| {
            Self::not_revoked(row)?;
            if expired(row.info.expires_at, now) {
                return Err(CredentialError::InvalidState);
            }
            let previous = row.digest.ok_or(CredentialError::InvalidRecord)?;
            for _ in 0..MAX_RANDOM_ATTEMPTS {
                let secret = token::make_secret(&mut token::random_bytes)?;
                let digest = token::digest(&secret);
                if !token::digest_matches(&previous, &digest) {
                    row.digest = Some(digest);
                    row.info.rotated_at = Some(now.max(row.info.issued_at));
                    return Ok(secret);
                }
            }
            Err(CredentialError::Random)
        }).await?;
        Ok(IssuedCredential::new(info, &secret))
    }

    fn not_revoked(row: &Record) -> Result<()> {
        if row.info.state == CredentialState::Revoked {
            Err(CredentialError::InvalidState)
        } else {
            Ok(())
        }
    }

    async fn mutate<T>(
        &self, id: AkId, apply: impl FnOnce(&mut Record, i64) -> Result<T>,
    ) -> Result<(ClientCredential, T)> {
        self.mutate_then_publish(id, apply, ready(())).await
    }

    async fn mutate_then_publish<T>(
        &self,
        id: AkId,
        apply: impl FnOnce(&mut Record, i64) -> Result<T>,
        before_publish: impl Future<Output = ()>,
    ) -> Result<(ClientCredential, T)> {
        self.mutate_if_changed(id, PendingAt::BeforeRead, |row, now| apply(row, now).map(Some), before_publish)
            .await?.ok_or(CredentialError::InvalidRecord)
    }

    async fn mutate_if_changed<T>(
        &self,
        id: AkId,
        pending_at: PendingAt,
        apply: impl FnOnce(&mut Record, i64) -> Result<Option<T>>,
        before_publish: impl Future<Output = ()>,
    ) -> Result<Option<(ClientCredential, T)>> {
        let _writer = self.writes.lock().await;
        let mut connection = storage::write_connection(&self.pool).await?;
        let mut tx = connection.begin().await?;
        // Pending remains unavailable until a known rollback, commit, or fresh read.
        if matches!(pending_at, PendingAt::BeforeRead) {
            self.set_entry(id, Some(Entry::Pending))?;
        }
        let Some(mut row) = storage::get(&mut tx, id).await? else {
            tx.rollback().await?;
            connection.settled();
            self.set_entry(id, None)?;
            return Err(CredentialError::NotFound);
        };
        let previous = Authorization::from_record(&row);
        let previous_revision = row.revision;
        let prepared = self.now().and_then(|now| apply(&mut row, now)).and_then(|output| {
            if output.is_some() {
                row.revision = previous_revision.checked_add(1).ok_or(CredentialError::InvalidRecord)?;
            }
            Ok(output)
        });
        let result = match prepared {
            Ok(None) => {
                // A no-op must not suspend active bindings, even briefly.
                tx.rollback().await?;
                connection.settled();
                return Ok(None);
            }
            Ok(Some(output)) => {
                if matches!(pending_at, PendingAt::BeforeWrite) {
                    self.set_entry(id, Some(Entry::Pending))?;
                }
                storage::replace(&mut tx, &row, previous_revision).await.map(|()| output)
            }
            Err(error) => Err(error),
        };
        let output = match result {
            Ok(output) => output,
            Err(error) => {
                if tx.rollback().await.is_ok() {
                    connection.settled();
                    self.set_entry(id, Some(Entry::Ready(previous)))?;
                }
                return Err(error);
            }
        };
        tx.commit().await?;
        connection.settled();
        drop(connection);
        before_publish.await;
        self.set_entry(id, Some(Entry::Ready(Authorization::from_record(&row))))?;
        Ok(Some((row.info, output)))
    }

    pub(crate) async fn verify_login(
        &self, id: AkId, secret: &str, source: Option<IpAddr>,
    ) -> Result<AuthenticatedCredential> {
        self.verify(id, secret, source).await.map_err(|_| CredentialError::Denied)
    }

    async fn verify(
        &self, id: AkId, secret: &str, source: Option<IpAddr>,
    ) -> Result<AuthenticatedCredential> {
        if !token::secret_is_canonical(secret) {
            return Err(CredentialError::Denied);
        }
        let mut db = self.pool.acquire().await?;
        let row = storage::get(&mut db, id).await?.ok_or(CredentialError::Denied)?;
        let digest = row.digest.ok_or(CredentialError::Denied)?;
        if !token::digest_matches(&digest, &token::digest(secret)) {
            return Err(CredentialError::Denied);
        }

        let cache = self.cache.read().map_err(|_| CredentialError::CacheUnavailable)?;
        let now = self.now()?;
        match cache.get(&id) {
            Some(Entry::Ready(entry)) if entry.is_current(row.revision, now, source) => {
                let info = row.info;
                Ok(AuthenticatedCredential {
                    instance: Arc::clone(&self.instance), ak_id: id, revision: row.revision,
                    expires_at: info.expires_at, source,
                    client_id: info.client_id, device_id: info.policy.device_id,
                    scopes: info.policy.scopes, allowed_keys: info.policy.allowed_keys,
                    label: info.label, notify: info.policy.notify,
                })
            }
            _ => Err(CredentialError::Denied),
        }
    }

    pub(crate) fn check_sign_access(&self, grant: &AuthenticatedCredential, key: KeyId) -> Result<()> {
        if !Arc::ptr_eq(&self.instance, &grant.instance) {
            return Err(CredentialError::Denied);
        }
        let cache = self.cache.read().map_err(|_| CredentialError::Denied)?;
        let now = self.now().map_err(|_| CredentialError::Denied)?;
        match cache.get(&grant.ak_id) {
            Some(Entry::Ready(entry)) if entry.is_current(grant.revision, now, grant.source)
                && entry.scopes.contains(Scopes::SIGN) && entry.keys.contains(key) => Ok(()),
            _ => Err(CredentialError::Denied),
        }
    }
}

fn system_now() -> Result<i64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| CredentialError::Clock)?;
    i64::try_from(elapsed.as_secs()).map_err(|_| CredentialError::Clock)
}
