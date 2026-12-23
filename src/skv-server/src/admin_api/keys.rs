pub(super) mod private;

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use http::{Method, StatusCode};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sfo_http::{
    errors::HttpResult,
    http_server::{HttpServer, Request},
    hyper_server::{HyperHttpServer, HyperRequest, HyperResponse},
};
use skv_server::account::{AdminAuthenticator, AdminIdentity};
use tokio::time::timeout;

use crate::{
    audit::{AuditAction, AuditActor, AuditEvent, AuditObject},
    key_management::{
        KeyAlgorithm, KeyError, KeyId, KeyInfo, MAX_COMMENT, MAX_PURPOSE,
        NewManagedKeyMetadata, VaultAccessError, VaultSession, VaultState,
    },
    notification::{NotificationError, NotificationSetting, SettingPatch},
    storage::{ServiceStorage, SharedAudit, report_storage_error},
};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
const DAY_MS: i64 = 86_400_000;
const AUDIT_TIMEOUT: Duration = Duration::from_millis(500);

type Failure = (StatusCode, Value);

fn failure(status: StatusCode) -> Failure {
    (status, json!({"error": status.canonical_reason()}))
}

fn locked_failure(state: VaultState) -> Failure {
    let status = StatusCode::from_u16(423).expect("423 is a valid HTTP status");
    (status, json!({"error": "Locked", "state": state.name()}))
}

fn access_failure(error: VaultAccessError) -> Failure {
    match error {
        VaultAccessError::Locked(state) => locked_failure(state),
        VaultAccessError::Key(error) => failure(status(error)),
    }
}

fn completed_failure(key_id: &str) -> Failure {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "error": StatusCode::SERVICE_UNAVAILABLE.canonical_reason(),
            "operation_completed": true,
            "key_id": key_id,
        }),
    )
}

fn respond(result: Result<Value, Failure>) -> HttpResult<HyperResponse> {
    match result {
        Ok(value) => super::response_with(StatusCode::OK, value),
        Err((status, body)) => super::response_with(status, body),
    }
}

fn status(error: KeyError) -> StatusCode {
    match error {
        KeyError::InvalidInput | KeyError::InvalidFormat | KeyError::AlgorithmMismatch => {
            StatusCode::BAD_REQUEST
        }
        KeyError::NotFound => StatusCode::NOT_FOUND,
        KeyError::Conflict | KeyError::AlreadyExists | KeyError::Expired => StatusCode::CONFLICT,
        KeyError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

// serde_qs treats empty Option values as absent. Only missing fields should default to None.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    #[serde(default, deserialize_with = "present")]
    comment: Option<String>,
    #[serde(default, deserialize_with = "present")]
    algorithm: Option<String>,
    #[serde(default, deserialize_with = "present")]
    purpose: Option<String>,
    #[serde(default, deserialize_with = "present")]
    expired: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    limit: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    cursor: Option<String>,
}

struct Filter {
    comment: Option<String>,
    algorithm: Option<KeyAlgorithm>,
    purpose: Option<String>,
    expired: Option<bool>,
    limit: usize,
    cursor: Option<(u64, KeyId)>,
}

impl ListParams {
    fn into_filter(self) -> Result<Filter, Failure> {
        let limit = self.limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(failure(StatusCode::BAD_REQUEST));
        }
        let comment = self
            .comment
            .map(|text| {
                if text.len() > MAX_COMMENT {
                    Err(failure(StatusCode::BAD_REQUEST))
                } else {
                    Ok(text.to_lowercase())
                }
            })
            .transpose()?;
        let algorithm = self
            .algorithm
            .as_deref()
            .map(KeyAlgorithm::parse)
            .transpose()
            .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
        let purpose = self
            .purpose
            .map(|text| {
                if text.len() > MAX_PURPOSE || text.chars().any(char::is_control) {
                    Err(failure(StatusCode::BAD_REQUEST))
                } else {
                    Ok(text)
                }
            })
            .transpose()?;
        let cursor = self
            .cursor
            .as_deref()
            .map(parse_cursor)
            .transpose()
            .map_err(|()| failure(StatusCode::BAD_REQUEST))?;
        Ok(Filter {
            comment,
            algorithm,
            purpose,
            expired: self.expired,
            limit: limit as usize,
            cursor,
        })
    }
}

fn parse_cursor(text: &str) -> Result<(u64, KeyId), ()> {
    let (created, id) = text.split_once('.').ok_or(())?;
    if created.is_empty() || !created.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let created = created.parse().map_err(|_| ())?;
    Ok((created, KeyId::parse_hex(id).map_err(|_| ())?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    algorithm: String,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    purpose: Option<String>,
    #[serde(default)]
    expires_at: Option<i64>,
}

fn clock() -> Result<(u64, i64), Failure> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))?;
    let now_ms = i64::try_from(elapsed.as_millis())
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))?;
    Ok((elapsed.as_secs(), now_ms))
}

fn today_window(now_ms: i64) -> (i64, i64) {
    let start = now_ms - now_ms.rem_euclid(DAY_MS);
    (start, start + DAY_MS)
}

fn matches(key: &KeyInfo, filter: &Filter, now: u64) -> bool {
    if filter.algorithm.is_some_and(|algorithm| key.algorithm != algorithm) {
        return false;
    }
    if let Some(purpose) = &filter.purpose {
        if key.purpose.as_deref() != Some(purpose.as_str()) {
            return false;
        }
    }
    if let Some(comment) = &filter.comment {
        let Some(text) = key.comment.as_deref() else {
            return false;
        };
        if !text.to_lowercase().contains(comment) {
            return false;
        }
    }
    if let Some(expired) = filter.expired {
        if key.expires.is_some_and(|deadline| now >= deadline) != expired {
            return false;
        }
    }
    true
}

fn key_json(
    key: &KeyInfo,
    today_signatures: Option<i64>,
    now: u64,
    notify: &NotificationSetting,
) -> Value {
    json!({
        "key_id": key.id.to_hex(),
        "alias": key.alias.clone(),
        "algorithm": key.algorithm.name(),
        "comment": key.comment.clone(),
        "purpose": key.purpose.clone(),
        "fingerprint": key.fingerprint.clone(),
        "public_key": format!("{} {}", key.algorithm.name(), STANDARD.encode(&key.public_key)),
        "created_at": key.created,
        "expires_at": key.expires,
        "expired": key.expires.is_some_and(|deadline| now >= deadline),
        "today_signatures": today_signatures,
        "notify_on_sign": notify.enabled,
        "notify_channels": notify.channels.iter().map(|channel| channel.as_str()).collect::<Vec<_>>(),
    })
}

fn notify_failure(error: NotificationError) -> Failure {
    match error {
        NotificationError::InvalidConfig => failure(StatusCode::BAD_REQUEST),
        _ => failure(StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn summary(keys: &[KeyInfo], now: u64) -> Value {
    let count = |algorithm| keys.iter().filter(|key| key.algorithm == algorithm).count();
    json!({
        "total": keys.len(),
        "by_algorithm": {
            "ssh-ed25519": count(KeyAlgorithm::Ed25519),
            "ecdsa-sha2-nistp256": count(KeyAlgorithm::EcdsaP256),
            "ssh-rsa": count(KeyAlgorithm::Rsa),
        },
        "expired": keys.iter().filter(|key| key.expires.is_some_and(|deadline| now >= deadline)).count(),
        "without_expiry": keys.iter().filter(|key| key.expires.is_none()).count(),
    })
}

async fn counts(
    storage: &ServiceStorage,
    from_ms: i64,
    to_ms: i64,
) -> (Option<HashMap<[u8; 16], i64>>, bool) {
    let Some(log) = storage.logs.get() else {
        return (None, false);
    };
    match log.sign_counts_by_key(from_ms, to_ms).await {
        Ok(counts) => (Some(counts), true),
        Err(_) => (None, false),
    }
}

async fn record_audit(
    audit: &SharedAudit,
    identity: &AdminIdentity,
    action: AuditAction,
    id: KeyId,
) -> bool {
    let Some(log) = audit.get() else {
        report_storage_error("key audit unavailable");
        return false;
    };
    let event = AuditEvent {
        actor: AuditActor::Administrator(identity.subject().to_owned()),
        action,
        object: Some(AuditObject::Key(id)),
        source_ip: None,
    };
    match timeout(AUDIT_TIMEOUT, log.record(event)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            report_storage_error("key audit write failed");
            false
        }
        Err(_) => {
            report_storage_error("key audit write timed out");
            false
        }
    }
}

async fn list(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let filter = request
        .query::<ListParams>()
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?
        .into_filter()?;
    let (now_secs, now_ms) = clock()?;
    let session = vault.clone();
    let all = tokio::task::spawn_blocking(move || {
        session
            .with_store(|store| store.list_keys())
            .map_err(access_failure)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))??;

    let summary = summary(&all, now_secs);
    let (from_ms, to_ms) = today_window(now_ms);
    let (sign_counts, stats_available) = counts(storage.as_ref(), from_ms, to_ms).await;

    let mut selected: Vec<&KeyInfo> = all
        .iter()
        .filter(|key| matches(key, &filter, now_secs))
        .collect();
    selected.sort_by(|left, right| {
        right
            .created
            .cmp(&left.created)
            .then_with(|| right.id.cmp(&left.id))
    });
    if let Some((created, id)) = filter.cursor {
        selected.retain(|key| {
            key.created < created || (key.created == created && key.id < id)
        });
    }
    let more = selected.len() > filter.limit;
    let page = &selected[..selected.len().min(filter.limit)];
    let store = storage
        .notifications()
        .await
        .map_err(notify_failure)?;
    let ids: Vec<KeyId> = page.iter().map(|key| key.id).collect();
    let settings = store
        .key_settings(&ids)
        .await
        .map_err(notify_failure)?;
    let entries: Vec<Value> = page
        .iter()
        .map(|key| {
            let setting = settings.get(&key.id).cloned().unwrap_or_default();
            key_json(
                key,
                sign_counts
                    .as_ref()
                    .map(|counts| counts.get(&key.id.0).copied().unwrap_or(0)),
                now_secs,
                &setting,
            )
        })
        .collect();
    let next_cursor = more
        .then(|| page.last().map(|key| format!("{}.{}", key.created, key.id.to_hex())))
        .flatten();
    Ok(json!({
        "keys": entries,
        "next_cursor": next_cursor,
        "summary": summary,
        "stats_available": stats_available,
    }))
}

async fn detail(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = request
        .param("key_id")
        .map_err(|_| failure(StatusCode::BAD_REQUEST))
        .and_then(|raw| KeyId::parse_hex(raw).map_err(|_| failure(StatusCode::BAD_REQUEST)))?;
    let (now_secs, now_ms) = clock()?;
    let session = vault.clone();
    let key = tokio::task::spawn_blocking(move || {
        session
            .with_store(|store| store.get_key(id))
            .map_err(access_failure)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))??;
    let store = storage
        .notifications()
        .await
        .map_err(notify_failure)?;
    let setting = store
        .key_setting(key.id)
        .await
        .map_err(notify_failure)?;
    let (from_ms, to_ms) = today_window(now_ms);
    let (counts, _) = counts(storage.as_ref(), from_ms, to_ms).await;
    Ok(key_json(
        &key,
        counts.map(|counts| counts.get(&key.id.0).copied().unwrap_or(0)),
        now_secs,
        &setting,
    ))
}

fn managed_metadata(
    comment: Option<String>,
    purpose: Option<String>,
    expires_at: Option<i64>,
    now_secs: u64,
) -> Result<NewManagedKeyMetadata, Failure> {
    if comment.as_ref().is_some_and(|text| {
        text.len() > MAX_COMMENT || text.contains('\0')
    }) {
        return Err(failure(StatusCode::BAD_REQUEST));
    }
    if purpose.as_ref().is_some_and(|text| {
        text.len() > MAX_PURPOSE || text.chars().any(char::is_control)
    }) {
        return Err(failure(StatusCode::BAD_REQUEST));
    }
    let expires = match expires_at {
        Some(value) => {
            let value = u64::try_from(value).map_err(|_| failure(StatusCode::BAD_REQUEST))?;
            if value <= now_secs {
                return Err(failure(StatusCode::BAD_REQUEST));
            }
            Some(value)
        }
        None => None,
    };
    Ok(NewManagedKeyMetadata { comment, purpose, expires })
}

async fn create(
    mut request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let body: CreateBody = request
        .body_json()
        .await
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let algorithm =
        KeyAlgorithm::parse(&body.algorithm).map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let (now_secs, _) = clock()?;
    let metadata = managed_metadata(body.comment, body.purpose, body.expires_at, now_secs)?;
    let session = vault.clone();
    let key = tokio::task::spawn_blocking(move || {
        session
            .with_store(|store| store.create_managed_key(algorithm, metadata))
            .map_err(access_failure)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))??;

    if !record_audit(&storage.audit, &identity, AuditAction::KeyCreated, key.id).await {
        return Err(completed_failure(&key.id.to_hex()));
    }
    Ok(key_json(&key, Some(0), now_secs, &NotificationSetting::default()))
}

async fn delete(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = request
        .param("key_id")
        .map_err(|_| failure(StatusCode::BAD_REQUEST))
        .and_then(|raw| KeyId::parse_hex(raw).map_err(|_| failure(StatusCode::BAD_REQUEST)))?;
    let session = vault.clone();
    tokio::task::spawn_blocking(move || {
        session
            .with_store(|store| store.delete_key(id))
            .map_err(access_failure)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))??;
    match storage.notifications().await {
        Ok(store) => {
            if store.delete_key_setting(id).await.is_err() {
                report_storage_error("key notification cleanup failed");
            }
        }
        Err(_) => report_storage_error("key notification cleanup unavailable"),
    }

    if !record_audit(&storage.audit, &identity, AuditAction::KeyDestroyed, id).await {
        return Err(completed_failure(&id.to_hex()));
    }
    Ok(json!({"deleted": true, "key_id": id.to_hex()}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchKeyBody {
    #[serde(default, deserialize_with = "present")]
    notify_on_sign: Option<Option<bool>>,
    #[serde(default, deserialize_with = "present")]
    notify_channels: Option<Option<Vec<String>>>,
}

async fn patch(
    mut request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = request
        .param("key_id")
        .map_err(|_| failure(StatusCode::BAD_REQUEST))
        .and_then(|raw| KeyId::parse_hex(raw).map_err(|_| failure(StatusCode::BAD_REQUEST)))?;
    let body: PatchKeyBody = request
        .body_json()
        .await
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    if body.notify_on_sign.is_none() && body.notify_channels.is_none() {
        return Err(failure(StatusCode::BAD_REQUEST));
    }
    let enabled = match body.notify_on_sign {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(value)) => Some(value),
    };
    let channels = match body.notify_channels {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(raw)) => {
            let channels = super::notifications::parse_channels(raw)?;
            super::notifications::validate_channels_exist(storage.as_ref(), &channels).await?;
            Some(channels)
        }
    };
    let session = vault.clone();
    let key = tokio::task::spawn_blocking(move || {
        session
            .with_store(|store| store.get_key(id))
            .map_err(access_failure)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))??;
    let store = storage
        .notifications()
        .await
        .map_err(notify_failure)?;
    let (notify, changed) = store
        .update_key_setting(id, SettingPatch { enabled, channels })
        .await
        .map_err(notify_failure)?;
    if changed
        && !record_audit(
            &storage.audit,
            &identity,
            AuditAction::KeyNotificationChanged,
            id,
        )
        .await
    {
        return Err(completed_failure(&id.to_hex()));
    }
    let (now_secs, now_ms) = clock()?;
    let (from_ms, to_ms) = today_window(now_ms);
    let (counts, _) = counts(storage.as_ref(), from_ms, to_ms).await;
    Ok(key_json(
        &key,
        counts.map(|counts| counts.get(&key.id.0).copied().unwrap_or(0)),
        now_secs,
        &notify,
    ))
}

pub(super) fn register(
    server: &mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
) {
    let list_route = "/api/admin/v1/keys";
    let detail_route = "/api/admin/v1/keys/:key_id";
    {
        let auth = auth.clone();
        let storage = storage.clone();
        let vault = vault.clone();
        server.serve(list_route, Method::GET, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            let vault = vault.clone();
            async move { respond(list(request, &auth, &storage, &vault).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        let vault = vault.clone();
        server.serve(detail_route, Method::GET, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            let vault = vault.clone();
            async move { respond(detail(request, &auth, &storage, &vault).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        let vault = vault.clone();
        server.serve(list_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            let vault = vault.clone();
            async move { respond(create(request, &auth, &storage, &vault).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        let vault = vault.clone();
        server.serve(detail_route, Method::PATCH, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            let vault = vault.clone();
            async move { respond(patch(request, &auth, &storage, &vault).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        let vault = vault.clone();
        server.serve(detail_route, Method::DELETE, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            let vault = vault.clone();
            async move { respond(delete(request, &auth, &storage, &vault).await) }
        });
    }
}
